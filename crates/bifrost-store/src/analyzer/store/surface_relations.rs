//! Typed, per-file inputs to unit derivations. Publication wiring owns retirement.
use super::resolution::resolution_bundle_epoch;
use crate::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::go_facts::{GO_SOURCE_FACTS_VERSION, GO_SOURCE_HEADER_SQL};
use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;
use rusqlite::{
    Connection, OptionalExtension, Transaction, TransactionBehavior, params, types::Value,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug)]
pub enum ColumnKind {
    Value,
    Ref(u32),
    Excluded,
    /// The view preserves the store-global ID for joins. Hash its content instead:
    /// identity_digest is unique. ResolutionLookupSemanticRecipe::new_in_domain
    /// hashes the language domain, namespace and spelling, so the digest covers
    /// all recipe fields read by Go without depending on interning order.
    IdentityRef,
}
#[derive(Clone, Copy, Debug)]
pub enum Membership {
    Own(u32, &'static str),
    Member(u32, &'static str),
}
impl Membership {
    fn parts(self) -> (u32, &'static str) {
        match self {
            Self::Own(s, c) | Self::Member(s, c) => (s, c),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub enum RelationSource {
    Table(&'static str),
    /// A structured, same-blob SELECT. Its complete SQL definition enters
    /// list_digest, so changing an edge definition invalidates older products.
    Derived(&'static str),
    /// Same-blob construction SQL, materialized before the consumer runs.
    /// Unlike Derived, generated accessors never evaluate its raw fact reads.
    Materialized(&'static str),
}
impl RelationSource {
    fn sql_source(self, relation_name: &str) -> String {
        match self {
            Self::Table(table) => format!("main.{table}"),
            Self::Derived(sql) => format!("({sql})"),
            Self::Materialized(_) => format!("temp.{relation_name}_source"),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Relation {
    pub name: &'static str,
    pub source: RelationSource,
    pub language: &'static str,
    pub membership: Membership,
    pub seed: Option<&'static str>,
    pub columns: &'static [(&'static str, ColumnKind)],
}
use ColumnKind::{Excluded as X, IdentityRef as I, Ref as R, Value as V};
use Membership::{Member as M, Own as O};
// Spaces: site=0, semantic=1, declaration=2, Go type=3, occurrence=4,
// import=5, node=6. Numbers are persisted only inside this list's namespace.
pub static GO_RELATIONS: &[Relation] = &[
    Relation {
        name: "surface_go_members",
        source: RelationSource::Table("resolution_package_members"),
        language: "go",
        membership: O(0, "source_site"),
        seed: Some("1"),
        columns: &[
            ("source_site", R(0)),
            ("definition_key", R(1)),
            ("lookup_key", R(1)),
            ("namespace", V),
        ],
    },
    Relation {
        name: "surface_go_catalog",
        source: RelationSource::Table("resolution_semantic_catalog"),
        language: "go",
        membership: O(1, "local_key"),
        seed: None,
        columns: &[("local_key", R(1)), ("shared_identity", I)],
    },
    Relation {
        name: "surface_go_aliases",
        source: RelationSource::Table("source_go_aliases"),
        language: "go",
        membership: O(2, "declaration_id"),
        seed: Some("1"),
        columns: &[("name", V), ("target_type_id", R(3))],
    },
    Relation {
        name: "surface_go_types",
        source: RelationSource::Table("source_go_types"),
        language: "go",
        membership: O(3, "type_id"),
        seed: None,
        columns: &[("type_id", R(3)), ("kind", V), ("occurrence_id", R(4))],
    },
    Relation {
        name: "surface_go_type_names",
        source: RelationSource::Table("source_go_type_names"),
        language: "go",
        membership: M(3, "type_id"),
        seed: None,
        columns: &[("type_id", R(3)), ("ordinal", V), ("name", V)],
    },
    Relation {
        name: "surface_go_occurrences",
        source: RelationSource::Table("source_occurrences"),
        language: "go",
        membership: O(4, "occurrence_id"),
        seed: None,
        columns: &[("occurrence_id", R(4)), ("start_byte", X), ("end_byte", X)],
    },
    Relation {
        name: "surface_go_sites",
        source: RelationSource::Table("resolution_sites"),
        language: "go",
        membership: O(0, "site"),
        seed: None,
        columns: &[
            ("site", R(0)),
            ("role", V),
            ("start_byte", X),
            ("end_byte", X),
        ],
    },
    Relation {
        name: "surface_go_paths",
        source: RelationSource::Table("resolution_paths"),
        language: "go",
        membership: M(0, "start_node"),
        seed: None,
        columns: &[
            ("start_node", R(0)),
            ("end_node", R(6)),
            ("end_lead_identity", I),
            ("root_terminal", I),
        ],
    },
    Relation {
        name: "surface_go_imports",
        source: RelationSource::Table("source_imports"),
        language: "go",
        membership: O(5, "import_id"),
        seed: Some("1"),
        columns: &[
            ("import_id", R(5)),
            ("alias", V),
            ("declaration_start_byte", X),
            ("declaration_end_byte", X),
        ],
    },
    Relation {
        name: "surface_go_import_segments",
        source: RelationSource::Table("source_import_segments"),
        language: "go",
        membership: M(5, "import_id"),
        seed: None,
        columns: &[("import_id", R(5)), ("ordinal", V), ("segment", V)],
    },
    Relation {
        name: "surface_go_import_bindings",
        source: RelationSource::Table("resolution_go_package_imports"),
        language: "go",
        membership: O(1, "definition_key"),
        seed: Some("1"),
        columns: &[
            ("definition_key", R(1)),
            ("kind", V),
            ("start_byte", X),
            ("end_byte", X),
        ],
    },
    // UNIT_IMPORTS_SQL matches every import against all binding rows of the same
    // blob by exact declaration range, with no kind filter or innermost choice.
    // M2 reads this bridge view instead of performing that range join itself.
    Relation {
        name: "surface_go_import_binding_pairs",
        source: RelationSource::Derived(
            "SELECT imports.blob_id, imports.import_id, bindings.definition_key
             FROM main.source_imports imports
             JOIN main.resolution_go_package_imports bindings
               ON bindings.blob_id=imports.blob_id
              AND bindings.start_byte=imports.declaration_start_byte
              AND bindings.end_byte=imports.declaration_end_byte",
        ),
        language: "go",
        membership: M(5, "import_id"),
        seed: None,
        columns: &[("import_id", R(5)), ("definition_key", R(1))],
    },
    // UNIT_ALIAS_EXPORTS_SQL takes ALL role=0 sites of this blob contained in
    // each alias target occurrence. It does not choose the innermost site.
    // M2 reads this bridge view instead of performing that containment join.
    // Skip occurrence decoding for blobs with no alias target. OFFSET keeps
    // the existence probe before json_each instead of flattening it into the
    // inner loop. The site schema ensures start_byte <= end_byte.
    Relation {
        name: "surface_go_alias_target_sites",
        source: RelationSource::Derived(
            "SELECT occurrence.blob_id, target.occurrence_id, sites.site
             FROM main.source_occurrences occurrence
             CROSS JOIN main.source_go_types target
               ON target.blob_id=occurrence.blob_id AND target.occurrence_id=occurrence.occurrence_id
             CROSS JOIN main.source_go_aliases aliases
               ON aliases.blob_id=target.blob_id AND aliases.target_type_id=target.type_id
             CROSS JOIN main.resolution_sites sites
               ON sites.blob_id=target.blob_id AND sites.role=0
              AND sites.start_byte>=occurrence.start_byte
              AND sites.start_byte<=occurrence.end_byte
              AND sites.end_byte<=occurrence.end_byte
             WHERE EXISTS (SELECT 1 FROM main.source_go_aliases gate
                           WHERE gate.blob_id=occurrence.blob_id
                             AND +gate.target_type_id IS NOT NULL LIMIT 1 OFFSET 0)",
        ),
        language: "go",
        membership: M(4, "occurrence_id"),
        seed: None,
        columns: &[("occurrence_id", R(4)), ("site", R(0))],
    },
];

// The native Go hierarchy summary's per-blob input surface (design 7509 G4).
// It is a second list, not an extension of GO_RELATIONS: the persisted Go unit
// summary keys stay on GO_RELATIONS until the H5 flip, and this list's rows are
// published only while BIFROST_TRIAL_NATIVE_GO_HIERARCHY is set in a
// test/test-support build.
//
// Seeds are by ROW KIND, never by lexical position. Rows that matter but sit
// inside a function body are seeds in their own right: type declarations
// (including local types), interface types wherever they are written (a field's
// inline interface, a `var x interface{...}` literal, a parameter type),
// embeddings, aliases and methods/interface methods. Every other row is reached
// from one of those declarations through a typed reference, so a body-only
// edit that adds no declaration-level row leaves the fingerprint unchanged.
// Positions are Excluded: the closure uses surface ordinals, which do not move
// when unrelated occurrences are inserted before a declaration.
//
// Imports are seeded rather than declaration-reachable. A file's import alias
// table is part of its declaration surface, and the alias binding is what gives
// a qualified type spelling its meaning; over-including an unused import only
// loses fingerprint precision, never soundness. Narrowing this is part of the
// conditional Fingerprint Sufficiency work, which changes the list digest when
// it lands.
//
// Spaces: site=0, semantic=1, declaration=2, type=3, occurrence=4, import=5,
// node=6. Numbers are persisted only inside this list's namespace.
pub static GO_HIERARCHY_RELATIONS: &[Relation] = &[
    // Seed: every type-declaration row, including local types in bodies.
    Relation {
        name: "surface_go_hierarchy_type_declarations",
        source: RelationSource::Table("source_go_type_declarations"),
        language: "go",
        membership: O(2, "declaration_id"),
        seed: Some("1"),
        columns: &[
            ("declaration_id", R(2)),
            ("name", V),
            ("type_id", R(3)),
            ("file_scope", V),
        ],
    },
    // Seed: every interface type row, wherever it appears. Other type rows are
    // reached from the declarations that write them.
    Relation {
        name: "surface_go_hierarchy_types",
        source: RelationSource::Table("source_go_types"),
        language: "go",
        membership: O(3, "type_id"),
        seed: Some("b.kind=13"),
        columns: &[
            ("type_id", R(3)),
            ("occurrence_id", R(4)),
            ("kind", V),
            ("child1", R(3)),
            ("child2", R(3)),
            ("detail_occurrence_id", R(4)),
            ("text", V),
            ("direction", V),
            ("has_named_children", V),
        ],
    },
    // Seed: every embedding row, for any owner including a local type. This is
    // also the seed for a struct type that only an embedding makes relevant.
    Relation {
        name: "surface_go_hierarchy_embeddings",
        source: RelationSource::Table("source_go_embeddings"),
        language: "go",
        membership: O(3, "owner_type_id"),
        seed: Some("1"),
        columns: &[
            ("owner_type_id", R(3)),
            ("ordinal", V),
            ("occurrence_id", R(4)),
            ("type_id", R(3)),
        ],
    },
    // Seed: every alias row, including local aliases in bodies.
    Relation {
        name: "surface_go_hierarchy_aliases",
        source: RelationSource::Table("source_go_aliases"),
        language: "go",
        membership: O(2, "declaration_id"),
        seed: Some("1"),
        columns: &[
            ("declaration_id", R(2)),
            ("name", V),
            ("target_type_id", R(3)),
        ],
    },
    // Seed: every method and interface method. The body and result occurrence
    // ids are deliberately absent: they identify body syntax, and the parameter
    // and result type forms are the signature surface.
    Relation {
        name: "surface_go_hierarchy_callables",
        source: RelationSource::Table("source_go_callables"),
        language: "go",
        membership: O(2, "declaration_id"),
        seed: Some("b.is_method=1"),
        columns: &[
            ("declaration_id", R(2)),
            ("name", V),
            ("owner_type_id", R(3)),
            ("receiver_type_id", R(3)),
            ("is_method", V),
            ("parameters_present", V),
            ("file_scope", V),
        ],
    },
    // Closure of a type: its written name, its component types and its fields.
    Relation {
        name: "surface_go_hierarchy_type_names",
        source: RelationSource::Table("source_go_type_names"),
        language: "go",
        membership: M(3, "type_id"),
        seed: None,
        columns: &[("type_id", R(3)), ("ordinal", V), ("name", V)],
    },
    Relation {
        name: "surface_go_hierarchy_type_children",
        source: RelationSource::Table("source_go_type_children"),
        language: "go",
        membership: M(3, "type_id"),
        seed: None,
        columns: &[("type_id", R(3)), ("ordinal", V), ("child_id", R(3))],
    },
    Relation {
        name: "surface_go_hierarchy_fields",
        source: RelationSource::Table("source_go_fields"),
        language: "go",
        membership: M(3, "owner_type_id"),
        seed: None,
        columns: &[
            ("owner_type_id", R(3)),
            ("declaration_id", R(2)),
            ("type_id", R(3)),
            ("name", V),
            ("embedded", V),
            ("tag", V),
        ],
    },
    // Closure of a callable: its parameter and result type forms.
    Relation {
        name: "surface_go_hierarchy_callable_parameters",
        source: RelationSource::Table("source_go_callable_parameters"),
        language: "go",
        membership: M(2, "declaration_id"),
        seed: None,
        columns: &[
            ("declaration_id", R(2)),
            ("result", V),
            ("ordinal", V),
            ("group_occurrence_id", R(4)),
            ("name_occurrence_id", R(4)),
            ("type_id", R(3)),
            ("variadic", V),
        ],
    },
    Relation {
        name: "surface_go_hierarchy_occurrences",
        source: RelationSource::Table("source_occurrences"),
        language: "go",
        membership: O(4, "occurrence_id"),
        seed: None,
        columns: &[("occurrence_id", R(4)), ("start_byte", X), ("end_byte", X)],
    },
    // A file's import alias table. The binding pairs bridge an import to the
    // resolution definition it binds, exactly as the Go unit summary reads it.
    Relation {
        name: "surface_go_hierarchy_imports",
        source: RelationSource::Table("source_imports"),
        language: "go",
        membership: O(5, "import_id"),
        seed: Some("1"),
        columns: &[
            ("import_id", R(5)),
            ("alias", V),
            ("declaration_start_byte", X),
            ("declaration_end_byte", X),
        ],
    },
    Relation {
        name: "surface_go_hierarchy_import_segments",
        source: RelationSource::Table("source_import_segments"),
        language: "go",
        membership: M(5, "import_id"),
        seed: None,
        columns: &[("import_id", R(5)), ("ordinal", V), ("segment", V)],
    },
    Relation {
        name: "surface_go_hierarchy_import_bindings",
        source: RelationSource::Table("resolution_go_package_imports"),
        language: "go",
        membership: O(1, "definition_key"),
        seed: Some("1"),
        columns: &[
            ("definition_key", R(1)),
            ("kind", V),
            ("start_byte", X),
            ("end_byte", X),
        ],
    },
    Relation {
        name: "surface_go_hierarchy_import_binding_pairs",
        source: RelationSource::Derived(
            "SELECT imports.blob_id, imports.import_id, bindings.definition_key
             FROM main.source_imports imports
             JOIN main.resolution_go_package_imports bindings
               ON bindings.blob_id=imports.blob_id
              AND bindings.start_byte=imports.declaration_start_byte
              AND bindings.end_byte=imports.declaration_end_byte",
        ),
        language: "go",
        membership: M(5, "import_id"),
        seed: None,
        columns: &[("import_id", R(5)), ("definition_key", R(1))],
    },
    // The typed resolution rows keyed by a declaration's definition: its
    // package member, native bridge and semantic site, then the semantic
    // catalog identity, generic formals and declared type slots.
    Relation {
        name: "surface_go_hierarchy_members",
        source: RelationSource::Table("resolution_package_members"),
        language: "go",
        membership: O(0, "source_site"),
        seed: None,
        columns: &[
            ("source_site", R(0)),
            ("definition_key", R(1)),
            ("lookup_key", R(1)),
            ("namespace", V),
        ],
    },
    Relation {
        name: "surface_go_hierarchy_native_bridges",
        source: RelationSource::Table("source_native_declaration_bridges"),
        language: "go",
        membership: M(2, "declaration_id"),
        seed: None,
        columns: &[("declaration_id", R(2)), ("source_site", R(0))],
    },
    Relation {
        name: "surface_go_hierarchy_sites",
        source: RelationSource::Table("resolution_sites"),
        language: "go",
        membership: O(0, "site"),
        seed: None,
        columns: &[
            ("site", R(0)),
            ("role", V),
            ("start_byte", X),
            ("end_byte", X),
        ],
    },
    Relation {
        name: "surface_go_hierarchy_semantic_sites",
        source: RelationSource::Table("resolution_semantic_sites"),
        language: "go",
        membership: M(0, "source_site"),
        seed: None,
        columns: &[
            ("source_site", R(0)),
            ("namespace", V),
            ("semantic_role", V),
            ("semantic_key", R(1)),
        ],
    },
    Relation {
        name: "surface_go_hierarchy_catalog",
        source: RelationSource::Table("resolution_semantic_catalog"),
        language: "go",
        membership: O(1, "local_key"),
        seed: None,
        columns: &[("local_key", R(1)), ("shared_identity", I)],
    },
    Relation {
        name: "surface_go_hierarchy_generic_formals",
        source: RelationSource::Table("resolution_generic_formals"),
        language: "go",
        membership: M(1, "owner_definition"),
        seed: None,
        columns: &[
            ("owner_definition", R(1)),
            ("ordinal", V),
            ("parameter_definition", R(1)),
        ],
    },
    Relation {
        name: "surface_go_hierarchy_declaration_types",
        source: RelationSource::Table("resolution_declaration_types"),
        language: "go",
        membership: M(1, "definition"),
        seed: None,
        // The slot is a dense intra-file type-slot id that renumbers when any
        // body adds one. The role and the row multiset per definition are the
        // declaration-level fact; the slot identity is excluded like positions.
        columns: &[("definition", R(1)), ("role", V), ("slot", X)],
    },
    Relation {
        name: "surface_go_hierarchy_paths",
        source: RelationSource::Table("resolution_paths"),
        language: "go",
        membership: M(0, "start_node"),
        seed: None,
        columns: &[
            ("start_node", R(0)),
            ("end_node", R(6)),
            ("end_lead_identity", I),
            ("root_terminal", I),
        ],
    },
];

// Python module syntax allocates its module slots before function inventories.
// Ordinary body reads, locals, calls, nested functions and lambdas cannot change
// their dense rank. A function-body global write can allocate a module slot and
// is itself a surface seed: deleting or moving it must change the fingerprint.
// All body imports are seeds too: STAGE_IMPORTS/STAGE_SEGMENTS read them.
// Spaces: slot=0, import=1, event=2, source marker=3, export=4, path=5.
pub static PYTHON_RELATIONS: &[Relation] = &[
    Relation {
        name: "surface_python_slots",
        // Import closure reaches local slots too. Preserve the module-membership
        // predicate read by STAGE_MODULE_NAMES without exposing dense scope IDs.
        source: RelationSource::Derived(
            "SELECT blob_id,slot,name,(scope=0) AS module_scope FROM main.resolution_binding_slots",
        ),
        language: "python",
        membership: O(0, "slot"),
        seed: Some("module_scope=1"),
        columns: &[("slot", R(0)), ("name", V), ("module_scope", V)],
    },
    Relation {
        name: "surface_python_imports",
        source: RelationSource::Table("python_binding_imports"),
        language: "python",
        membership: O(1, "import_site"),
        seed: Some("1"),
        columns: &[
            ("import_site", R(1)),
            ("relative_level", V),
            ("form", V),
            ("route", V),
            ("module_segments", V),
            ("binding_event", R(2)),
        ],
    },
    Relation {
        name: "surface_python_events",
        source: RelationSource::Table("resolution_binding_events"),
        language: "python",
        membership: O(2, "event"),
        seed: None,
        columns: &[("event", R(2)), ("slot", R(0))],
    },
    Relation {
        name: "surface_python_source",
        source: RelationSource::Table("python_binding_source"),
        language: "python",
        membership: O(3, "blob_id"),
        seed: Some("1"),
        columns: &[("format", V), ("export_curated", V), ("export_wildcard", V)],
    },
    Relation {
        name: "surface_python_exports",
        source: RelationSource::Table("python_binding_export_operations"),
        language: "python",
        membership: O(4, "ordinal"),
        seed: Some("1"),
        columns: &[("kind", V), ("members", V)],
    },
    Relation {
        name: "surface_python_path_extensions",
        source: RelationSource::Table("python_package_path_extensions"),
        language: "python",
        membership: O(5, "ordinal"),
        seed: Some("1"),
        columns: &[("directory", V)],
    },
];

// Rust spaces: site=0, semantic=1, declaration=2, occurrence=3, import=4,
// native scope=5, module scope=7, module route=8, macro=9,
// import target=12, attribute=13, unit=14.
// Seeds include items in every lexical context, modules, imports, impl headers,
// macro definitions/classifications, item expansions and inner attributes.
// Initializer values and alias targets are not unconditional seeds.
// Consumer ownership and event order are constructed once before fingerprinting
// or staging. Only their materialized, coordinate-free outputs enter accessors.
// Native node keys remain construction locators, never fingerprint values.
// Both writers preserve the native facts.sites index: fact_lowering.rs builds
// LoweredSemanticSite from identifier.site; prepare_site_rows writes site().get().
// prepare_gap_rows writes identities.gap_reasons' site.get() (including sites
// without a lowered semantic). REASON_OWNERS_SQL in rust_crate_access.rs joins
// site.site=gap.site: these two relations jointly own the native site space.
const RUST_SITE_OWNERS: &[(&str, &str)] = &[
    ("resolution_sites", "site"),
    ("resolution_gap_reasons", "site"),
];

pub static RUST_RELATIONS: &[Relation] = &[
    Relation {
        name: "surface_rust_resolution_additional_definition_namespaces",
        source: RelationSource::Table("resolution_additional_definition_namespaces"),
        language: "rust",
        membership: O(1, "definition_semantic_key"),
        seed: None,
        columns: &[("definition_semantic_key", R(1)), ("namespace", V)],
    },
    Relation {
        name: "surface_rust_resolution_inherent_implementations",
        source: RelationSource::Table("resolution_inherent_implementations"),
        language: "rust",
        membership: O(0, "impl_site"),
        seed: Some("1"),
        columns: &[
            ("impl_declaration_id", R(2)),
            ("impl_end_byte", X),
            ("impl_site", R(0)),
            ("impl_start_byte", X),
            ("position", V),
            ("relation_key", X),
            ("segment", V),
            ("terminal_spelling", V),
        ],
    },
    Relation {
        name: "surface_rust_resolution_member_owner_properties",
        source: RelationSource::Table("resolution_member_owner_properties"),
        language: "rust",
        membership: O(1, "definition_semantic_key"),
        seed: None,
        columns: &[
            ("definition_semantic_key", R(1)),
            ("owner_definition_semantic_key", R(1)),
        ],
    },
    Relation {
        name: "surface_rust_resolution_rust_declaration_authorities",
        source: RelationSource::Table("resolution_rust_declaration_authorities"),
        language: "rust",
        membership: O(1, "semantic_key"),
        seed: Some("1"),
        columns: &[
            ("cfg_condition", V),
            ("declaration", R(2)),
            ("semantic_key", R(1)),
            ("source_site", R(0)),
        ],
    },
    Relation {
        name: "surface_rust_resolution_semantic_sites",
        source: RelationSource::Table("resolution_semantic_sites"),
        language: "rust",
        membership: O(0, "source_site"),
        seed: None,
        columns: &[
            ("namespace", V),
            ("semantic_key", R(1)),
            ("semantic_role", V),
            ("source_site", R(0)),
        ],
    },
    Relation {
        name: "surface_rust_resolution_rust_structural_trait_impls",
        source: RelationSource::Table("resolution_rust_structural_trait_impls"),
        language: "rust",
        membership: O(1, "relation_key"),
        seed: Some("1"),
        columns: &[
            ("impl_end_byte", X),
            ("impl_site", R(0)),
            ("impl_start_byte", X),
            ("relation_key", R(1)),
            ("trait_terminal_spelling", V),
        ],
    },
    Relation {
        name: "surface_rust_resolution_trait_implementations",
        source: RelationSource::Table("resolution_trait_implementations"),
        language: "rust",
        membership: O(1, "relation_key"),
        seed: Some("1"),
        columns: &[
            ("impl_end_byte", X),
            ("impl_site", R(0)),
            ("impl_start_byte", X),
            ("position", V),
            ("relation_key", R(1)),
            ("segment", V),
            ("side", V),
            ("terminal_spelling", V),
        ],
    },
    Relation {
        name: "surface_rust_source_declaration_units",
        source: RelationSource::Table("source_declaration_units"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[("declaration_id", R(2)), ("unit_key", R(14))],
    },
    Relation {
        name: "surface_rust_source_declaration_visibilities",
        source: RelationSource::Table("source_declaration_visibilities"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[("declaration_id", R(2))],
    },
    Relation {
        name: "surface_rust_source_declarations",
        source: RelationSource::Table("source_declarations"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        // Block-local items can have neither a unit row nor a shared identity.
        // Their spelling still participates in selected-definition reads.
        columns: &[
            ("declaration_id", R(2)),
            ("end_byte", X),
            ("lexical_identifier", V),
            ("start_byte", X),
        ],
    },
    Relation {
        name: "surface_rust_source_import_segments",
        source: RelationSource::Table("source_import_segments"),
        language: "rust",
        membership: O(4, "import_id"),
        seed: None,
        columns: &[("import_id", R(4)), ("ordinal", V), ("segment", V)],
    },
    Relation {
        name: "surface_rust_source_imports",
        source: RelationSource::Table("source_imports"),
        language: "rust",
        membership: O(4, "import_id"),
        seed: Some("1"),
        columns: &[
            ("alias", V),
            ("alias_occurrence_id", R(3)),
            ("declaration_end_byte", X),
            ("declaration_occurrence_id", R(3)),
            ("declaration_start_byte", X),
            ("identifier", V),
            ("import_id", R(4)),
            ("is_global", V),
            ("is_macro_use", V),
            ("is_wildcard", V),
            ("path_kind", V),
            ("target_occurrence_id", R(3)),
        ],
    },
    Relation {
        name: "surface_rust_source_native_declaration_bridges",
        source: RelationSource::Table("source_native_declaration_bridges"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[("declaration_id", R(2)), ("source_site", R(0))],
    },
    Relation {
        name: "surface_rust_source_rust_alias_items",
        source: RelationSource::Table("source_rust_alias_items"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[("context_occurrence_id", R(3)), ("declaration_id", R(2))],
    },
    Relation {
        name: "surface_rust_source_rust_callable_items",
        source: RelationSource::Table("source_rust_callable_items"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[("context_occurrence_id", R(3)), ("declaration_id", R(2))],
    },
    Relation {
        name: "surface_rust_source_rust_constructor_fields",
        source: RelationSource::Table("source_rust_constructor_fields"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[("declaration_id", R(2)), ("visibility", V)],
    },
    Relation {
        name: "surface_rust_source_rust_declaration_properties",
        source: RelationSource::Table("source_rust_declaration_properties"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: Some("1"),
        columns: &[
            ("cfg_condition", V),
            ("constructor_non_exhaustive", V),
            ("declaration_id", R(2)),
            ("declaration_kind", V),
            ("generated_surface", V),
            ("macro_exported", V),
            ("nearest_declaration_boundary", V),
            ("visibility", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_impl_items",
        source: RelationSource::Table("source_rust_impl_items"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: Some("1"),
        columns: &[
            ("context_occurrence_id", R(3)),
            ("declaration_id", R(2)),
            ("target_type_occurrence_id", R(3)),
            ("trait_type_occurrence_id", R(3)),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_import_contexts",
        source: RelationSource::Table("source_rust_import_contexts"),
        language: "rust",
        membership: O(3, "declaration_occurrence_id"),
        seed: None,
        columns: &[
            ("cfg_condition", V),
            ("declaration_occurrence_id", R(3)),
            ("local_scope_end_byte", X),
            ("local_scope_occurrence_id", X),
            ("local_scope_start_byte", X),
            ("macro_use_names", V),
            ("macro_use_scope", V),
            ("native_scope", R(5)),
            ("owner_module", V),
            ("owner_scope_end_byte", X),
            ("owner_scope_occurrence_id", X),
            ("owner_scope_start_byte", X),
            ("visibility", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_import_module_segments",
        source: RelationSource::Table("source_rust_import_module_segments"),
        language: "rust",
        membership: O(12, "import_ordinal"),
        seed: None,
        columns: &[("import_ordinal", R(12)), ("ordinal", V), ("segment", V)],
    },
    Relation {
        name: "surface_rust_source_rust_import_targets",
        source: RelationSource::Table("source_rust_import_targets"),
        language: "rust",
        membership: O(12, "ordinal"),
        seed: Some("1"),
        columns: &[
            ("bound_name", V),
            ("cfg_condition", V),
            ("imported_name", V),
            ("is_extern_crate", V),
            ("is_glob", V),
            ("is_macro_use", V),
            ("leading_absolute", V),
            ("local_end", X),
            ("local_start", X),
            ("macro_use_names", V),
            ("macro_use_scope", V),
            ("module_path", V),
            ("native_scope", R(5)),
            ("ordinal", R(12)),
            ("owner_module", V),
            ("source_import_id", R(4)),
            ("visibility", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_inner_attributes",
        source: RelationSource::Table("source_rust_inner_attributes"),
        language: "rust",
        membership: O(13, "ordinal"),
        seed: Some("1"),
        columns: &[("name", V), ("ordinal", R(13))],
    },
    Relation {
        name: "surface_rust_source_rust_item_macro_expansions",
        source: RelationSource::Table("source_rust_item_macro_expansions"),
        language: "rust",
        membership: O(3, "invocation_occurrence_id"),
        seed: Some("1"),
        columns: &[
            ("context_occurrence_id", R(3)),
            ("expansion_kind", V),
            ("invocation_end_byte", X),
            ("invocation_occurrence_id", R(3)),
            ("invocation_start_byte", X),
            ("root_occurrence_id", R(3)),
            ("source_position", X),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_item_macros",
        source: RelationSource::Table("source_rust_item_macros"),
        language: "rust",
        membership: O(9, "ordinal"),
        seed: Some("1"),
        columns: &[
            ("arguments_only", V),
            ("declaration_id", R(2)),
            ("declares_no_item", V),
            ("decoration_cfg", V),
            ("lang", V),
            ("macro_name", V),
            ("ordinal", R(9)),
            ("passthrough", V),
            ("writes_only_impls", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_item_syntax",
        source: RelationSource::Table("source_rust_item_syntax"),
        language: "rust",
        membership: O(3, "occurrence_id"),
        seed: None,
        columns: &[("has_error", V), ("occurrence_id", R(3))],
    },
    Relation {
        name: "surface_rust_source_rust_macro_arms",
        source: RelationSource::Table("source_rust_macro_arms"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[("declaration_id", R(2)), ("transcriber_identifiers", V)],
    },
    Relation {
        name: "surface_rust_source_rust_macro_definitions",
        source: RelationSource::Table("source_rust_macro_definitions"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: Some("1"),
        columns: &[("context_occurrence_id", R(3)), ("declaration_id", R(2))],
    },
    Relation {
        name: "surface_rust_source_rust_macro_ident_roles",
        source: RelationSource::Table("source_rust_macro_ident_roles"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[
            ("arm_ordinal", V),
            ("declaration_id", R(2)),
            ("name", V),
            ("ordinal", V),
            ("role", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_macro_pattern_nodes",
        source: RelationSource::Table("source_rust_macro_pattern_nodes"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[
            ("arm_ordinal", V),
            ("binding_name", V),
            ("declaration_id", R(2)),
            ("delimiter", V),
            ("fragment_kind", V),
            ("literal_kind", V),
            ("literal_text", V),
            ("node_kind", V),
            ("operator", V),
            ("ordinal", V),
            ("separator", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_macro_inputs",
        source: RelationSource::Table("source_rust_macro_inputs"),
        language: "rust",
        membership: O(3, "invocation_occurrence_id"),
        seed: None,
        columns: &[
            ("cfg_condition", V),
            ("invocation_occurrence_id", R(3)),
            ("native_gap_site", R(0)),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_macro_invocations",
        source: RelationSource::Table("source_rust_macro_invocations"),
        language: "rust",
        membership: O(3, "occurrence_id"),
        seed: None,
        columns: &[("macro_name", V), ("occurrence_id", R(3))],
    },
    Relation {
        name: "surface_rust_source_rust_module_declarations",
        source: RelationSource::Table("source_rust_module_declarations"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: Some("1"),
        columns: &[
            ("body_end_byte", X),
            ("body_occurrence_id", R(3)),
            ("body_start_byte", X),
            ("declaration_id", R(2)),
            ("implicit_prelude", V),
            ("macro_use", V),
            ("module_name", V),
            ("path_attribute", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_module_inventory",
        source: RelationSource::Table("source_rust_module_inventory"),
        language: "rust",
        membership: M(7, "parent_scope_ordinal"),
        seed: None,
        columns: &[("declaration_id", R(2)), ("parent_scope_ordinal", R(7))],
    },
    Relation {
        name: "surface_rust_source_rust_module_route_gates",
        source: RelationSource::Table("source_rust_module_route_gates"),
        language: "rust",
        membership: O(8, "route_ordinal"),
        seed: None,
        columns: &[("invocation_occurrence_id", R(3)), ("route_ordinal", R(8))],
    },
    Relation {
        name: "surface_rust_source_rust_module_routes",
        source: RelationSource::Table("source_rust_module_routes"),
        language: "rust",
        membership: O(8, "ordinal"),
        seed: Some("1"),
        columns: &[
            ("declaration_id", R(2)),
            ("ordinal", R(8)),
            ("scope_ordinal", R(7)),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_module_scopes",
        source: RelationSource::Table("source_rust_module_scopes"),
        language: "rust",
        membership: O(7, "ordinal"),
        seed: Some("1"),
        columns: &[
            ("declaration_id", R(2)),
            ("ordinal", R(7)),
            ("parent_ordinal", R(7)),
            ("resolution_scope", R(5)),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_type_segments",
        source: RelationSource::Table("source_rust_type_segments"),
        language: "rust",
        membership: O(3, "type_occurrence_id"),
        seed: None,
        columns: &[("occurrence_id", R(3)), ("type_occurrence_id", R(3))],
    },
    Relation {
        name: "surface_rust_source_rust_types",
        source: RelationSource::Table("source_rust_types"),
        language: "rust",
        membership: O(3, "occurrence_id"),
        seed: None,
        columns: &[("leading_absolute", V), ("occurrence_id", R(3))],
    },
    Relation {
        name: "surface_rust_source_rust_value_items",
        source: RelationSource::Table("source_rust_value_items"),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: None,
        columns: &[("context_occurrence_id", R(3)), ("declaration_id", R(2))],
    },
    Relation {
        name: "surface_rust_catalog",
        source: RelationSource::Table("resolution_semantic_catalog"),
        language: "rust",
        membership: O(1, "local_key"),
        seed: None,
        columns: &[("local_key", R(1)), ("shared_identity", I)],
    },
    Relation {
        name: "surface_rust_units",
        source: RelationSource::Table("code_units"),
        language: "rust",
        membership: O(14, "unit_key"),
        seed: None,
        columns: &[("unit_key", R(14)), ("identifier", V), ("exact_fqn", V)],
    },
    Relation {
        name: "surface_rust_member_scopes",
        source: RelationSource::Materialized(
            "SELECT p.blob_id,p.definition_semantic_key,n.source_scope,p.scope_kind FROM main.resolution_member_scope_properties p JOIN main.resolution_node_catalog n ON n.blob_id=p.blob_id AND n.local_key=p.scope_head_node_key WHERE p.blob_id=?1",
        ),
        language: "rust",
        membership: M(1, "definition_semantic_key"),
        seed: None,
        columns: &[
            ("definition_semantic_key", R(1)),
            ("source_scope", R(5)),
            ("scope_kind", V),
        ],
    },
    Relation {
        // The module a trait or inherent impl header is placed in. A header a
        // macro replays has no impl declaration row at its call site, so
        // `surface_rust_declaration_owners` cannot place it; its own byte span
        // does, with the innermost-module rule of that relation.
        name: "surface_rust_impl_owners",
        source: RelationSource::Materialized(
            "WITH impls AS (SELECT blob_id,impl_site,impl_start_byte,impl_end_byte FROM main.resolution_trait_implementations WHERE blob_id=?1 UNION SELECT blob_id,impl_site,impl_start_byte,impl_end_byte FROM main.resolution_inherent_implementations WHERE blob_id=?1), blob_modules AS MATERIALIZED (SELECT ordinal,body_start,body_end FROM main.rust_module_scopes WHERE blob_id=?1), placed AS MATERIALIZED (SELECT impl.blob_id,impl.impl_site,impl.impl_start_byte,impl.impl_end_byte,(SELECT MAX(inner_module.body_start) FROM blob_modules AS inner_module WHERE impl.impl_start_byte>=inner_module.body_start AND impl.impl_end_byte<=inner_module.body_end) AS deepest_start FROM impls AS impl) SELECT DISTINCT placed.blob_id,placed.impl_site,COALESCE(module.ordinal,0) AS module_scope FROM placed LEFT JOIN blob_modules AS module ON module.body_start=placed.deepest_start AND placed.impl_start_byte>=module.body_start AND placed.impl_end_byte<=module.body_end",
        ),
        language: "rust",
        membership: O(0, "impl_site"),
        seed: Some("1"),
        columns: &[("impl_site", R(0)), ("module_scope", R(7))],
    },
    Relation {
        name: "surface_rust_gaps",
        source: RelationSource::Table("resolution_gap_reasons"),
        language: "rust",
        membership: M(0, "site"),
        seed: None,
        columns: &[("site", R(0)), ("origin", V)],
    },
    Relation {
        name: "surface_rust_lexical_declarations",
        source: RelationSource::Materialized(include_str!("surface_rust_lexical_declarations.sql")),
        language: "rust",
        membership: M(5, "scope"),
        seed: Some("1"),
        columns: &[
            ("scope", R(5)),
            ("semantic_key", R(1)),
            ("namespace", V),
            ("spelling", V),
        ],
    },
    Relation {
        name: "surface_rust_declaration_owners",
        // The declaration is the membership identity. A NULL owner_scope retains
        // unknown native attachment in the admitted row and its fingerprint;
        // lexical consumers must not treat it as a known module/root scope.
        source: RelationSource::Materialized(include_str!("surface_rust_declaration_owners.sql")),
        language: "rust",
        membership: O(2, "declaration_id"),
        seed: Some("1"),
        columns: &[
            ("declaration_id", R(2)),
            ("module_scope", R(7)),
            ("owner_scope", R(5)),
        ],
    },
    Relation {
        name: "surface_rust_import_owners",
        source: RelationSource::Materialized(include_str!("surface_rust_import_owners.sql")),
        language: "rust",
        membership: O(12, "import_ordinal"),
        seed: Some("1"),
        columns: &[
            ("import_ordinal", R(12)),
            ("module_scope", R(7)),
            ("owner_scope", R(5)),
            ("module_import", V),
            ("extern_root_eligible", V),
        ],
    },
    Relation {
        name: "surface_rust_lexical_owners",
        source: RelationSource::Materialized(include_str!("surface_rust_lexical_owners.sql")),
        language: "rust",
        membership: O(5, "scope"),
        seed: Some("1"),
        columns: &[
            ("scope", R(5)),
            ("parent_scope", R(5)),
            ("module_scope", R(7)),
            ("member_body", V),
        ],
    },
    Relation {
        name: "surface_rust_expansion_owners",
        source: RelationSource::Materialized(include_str!("surface_rust_expansion_owners.sql")),
        language: "rust",
        membership: O(3, "invocation"),
        seed: Some("1"),
        columns: &[
            ("invocation", R(3)),
            ("module_scope", R(7)),
            ("context", R(3)),
            ("item_position", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_item_contexts",
        source: RelationSource::Table("source_rust_item_contexts"),
        language: "rust",
        membership: O(3, "occurrence_id"),
        // Every item context that owns a declaration is admitted, so an empty
        // `struct S;` or `trait T {}` stays visible to macro and open-inventory
        // ancestry. Body-only block contexts stay unseeded.
        seed: Some("b.owner_declaration_id IS NOT NULL"),
        columns: &[
            ("occurrence_id", R(3)),
            ("parent_occurrence_id", R(3)),
            ("owner_declaration_id", R(2)),
            ("context_kind", V),
            ("start_byte", X),
            ("end_byte", X),
            ("ordinal", X),
        ],
    },
    Relation {
        name: "surface_rust_resolution_rust_reference_contexts",
        source: RelationSource::Table("resolution_rust_reference_contexts"),
        language: "rust",
        membership: O(1, "semantic_key"),
        seed: Some(
            "b.semantic_key IN (SELECT impl.impl_site FROM main.resolution_trait_implementations impl WHERE impl.blob_id=?1)",
        ),
        columns: &[("semantic_key", R(1)), ("source_occurrence", R(3))],
    },
    Relation {
        name: "surface_rust_macro_events",
        source: RelationSource::Materialized(include_str!("surface_rust_macro_events.sql")),
        language: "rust",
        membership: M(3, "context"),
        seed: Some("1"),
        columns: &[
            ("context", R(3)),
            ("event", R(3)),
            ("event_kind", V),
            ("order_in_context", V),
            ("definition", R(2)),
        ],
    },
    Relation {
        name: "surface_rust_include_edges",
        source: RelationSource::Materialized(include_str!("surface_rust_include_edges.sql")),
        language: "rust",
        membership: O(3, "invocation"),
        seed: Some("1"),
        columns: &[
            ("invocation", R(3)),
            ("including_owner", R(3)),
            ("relative_path", V),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_item_import_contexts",
        source: RelationSource::Table("source_rust_item_import_contexts"),
        language: "rust",
        membership: M(3, "context_occurrence_id"),
        seed: Some("1"),
        columns: &[("context_occurrence_id", R(3))],
    },
    Relation {
        name: "surface_rust_source_rust_item_body_children",
        source: RelationSource::Table("source_rust_item_body_children"),
        language: "rust",
        membership: M(2, "owner_declaration_id"),
        seed: None,
        columns: &[
            ("owner_declaration_id", R(2)),
            ("occurrence_id", R(3)),
            ("declaration_id", R(2)),
            ("syntax_kind", V),
            ("ordinal", X),
            ("start_byte", X),
            ("end_byte", X),
        ],
    },
    Relation {
        name: "surface_rust_source_rust_item_generic_parameters",
        source: RelationSource::Table("source_rust_item_generic_parameters"),
        language: "rust",
        membership: M(2, "declaration_id"),
        seed: None,
        columns: &[
            ("declaration_id", R(2)),
            ("occurrence_id", R(3)),
            ("syntax_kind", V),
            ("name_occurrence_id", R(3)),
            ("name", V),
            ("ordinal", V),
            ("start_byte", X),
            ("end_byte", X),
        ],
    },
];

struct SurfaceDescription<'a> {
    relations: &'a [Relation],
    language: Language,
    source_header: &'static str,
    source_version: i64,
    auxiliary_version: Option<i64>,
    header_version: i64,
}
const PYTHON_SOURCE_HEADER: &str = "SELECT b.id FROM blobs b
 JOIN blob_meta m ON m.blob_id=b.id
 JOIN source_fact_manifests f ON f.blob_id=b.id
 JOIN source_fact_readiness r ON r.blob_id=b.id
 JOIN python_binding_source p ON p.blob_id=b.id
 WHERE b.blob_oid=?1 AND b.generation=?2 AND b.lang='python'
 AND f.facts_version=?4 AND f.publication_state='complete'
 AND m.is_complete=1 AND r.available=1 AND p.format=?3";
macro_rules! rust_source_header {
    ($oid:literal, $generation:literal, $header_version:literal, $source_version:literal) => {
        concat!(
            "SELECT b.id FROM blobs b
 JOIN blob_meta m ON m.blob_id=b.id
 JOIN source_fact_manifests f ON f.blob_id=b.id
 JOIN source_fact_readiness r ON r.blob_id=b.id
 WHERE b.blob_oid=",
            $oid,
            " AND b.generation=",
            $generation,
            " AND b.lang='rust'
 AND f.facts_version=",
            $source_version,
            " AND ",
            $header_version,
            "=",
            $source_version,
            " AND f.publication_state='complete'
 AND m.is_complete=1 AND r.available=1"
        )
    };
}
const RUST_SOURCE_HEADER: &str = rust_source_header!("?1", "?2", "?3", "?4");
pub(super) const RUST_BATCH_SOURCE_HEADER: &str =
    rust_source_header!("blob.blob_oid", "blob.generation", "?4", "?4");
fn description(language: &str) -> Option<SurfaceDescription<'static>> {
    match language {
        "go" => Some(SurfaceDescription {
            relations: GO_RELATIONS,
            language: Language::Go,
            source_header: GO_SOURCE_HEADER_SQL,
            source_version: structural_format_identity(Language::Go).facts_version,
            auxiliary_version: Some(GO_SOURCE_FACTS_VERSION),
            header_version: GO_SOURCE_FACTS_VERSION,
        }),
        "rust" => Some(SurfaceDescription {
            relations: RUST_RELATIONS,
            language: Language::Rust,
            source_header: RUST_SOURCE_HEADER,
            source_version: structural_format_identity(Language::Rust).facts_version,
            auxiliary_version: None,
            header_version: structural_format_identity(Language::Rust).facts_version,
        }),
        "python" => Some(SurfaceDescription {
            relations: PYTHON_RELATIONS,
            language: Language::Python,
            source_header: PYTHON_SOURCE_HEADER,
            source_version: structural_format_identity(Language::Python).facts_version,
            auxiliary_version: None,
            header_version: super::python_binding_rows::NATIVE_SOURCE_FORMAT,
        }),
        _ => None,
    }
}

/// The Go hierarchy summary's surface description: the same language, source
/// header and versions as `description("go")`, over `GO_HIERARCHY_RELATIONS`.
#[cfg(any(test, feature = "test-support"))]
fn go_hierarchy_description() -> SurfaceDescription<'static> {
    SurfaceDescription {
        relations: GO_HIERARCHY_RELATIONS,
        ..description("go").expect("Go surface description")
    }
}

/// Whether the test-support hierarchy trial is enabled.
#[cfg(any(test, feature = "test-support"))]
fn go_hierarchy_trial_enabled() -> bool {
    #[cfg(test)]
    if let Some(value) = GO_HIERARCHY_TRIAL_OVERRIDE.with(std::cell::Cell::get) {
        return value;
    }
    std::env::var_os("BIFROST_TRIAL_NATIVE_GO_HIERARCHY").is_some()
}

// Test-only override for the trial gate. The environment read stays the only
// non-test switch, so a lib test never mutates process-wide state; the
// measurement binary (feature `test-support`, not `cfg(test)`) still reads the
// environment.
#[cfg(test)]
thread_local! {
    static GO_HIERARCHY_TRIAL_OVERRIDE: std::cell::Cell<Option<bool>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn cancel_go_hierarchy_after_first_commit_for_test() {
    GO_HIERARCHY_CANCEL_AFTER_COMMIT.set(true);
}

#[cfg(test)]
struct GoHierarchyTrialGuard(Option<bool>);

#[cfg(test)]
impl GoHierarchyTrialGuard {
    fn set(value: bool) -> Self {
        let previous = GO_HIERARCHY_TRIAL_OVERRIDE.with(|slot| slot.replace(Some(value)));
        Self(previous)
    }
}

#[cfg(test)]
impl Drop for GoHierarchyTrialGuard {
    fn drop(&mut self) {
        GO_HIERARCHY_TRIAL_OVERRIDE.with(|slot| slot.set(self.0));
    }
}

/// Bound the rows added by surface publication without writing any facts.
/// Keep this separate from the fragment's logical rows: publication adds its
/// measured surface cost to those rows after ensure_surface_set_tx.
pub(super) fn prepared_surface_cost(
    blob: &super::PreparedParsedBlobRows,
) -> super::PersistedMutationCost {
    let Some(resolution) = blob.resolution.as_ref() else {
        return super::PersistedMutationCost::default();
    };
    let mut cost = prepared_surface_cost_for_bundle(blob.lang(), resolution, &blob.state);
    if blob.lang() == "rust" {
        // Combined publication already knows the exact admitted units; retain
        // its existing batching cost while the resolution-only path bounds them.
        cost.logical_rows = cost
            .logical_rows
            .saturating_sub(rust_candidate_unit_bound(&blob.state))
            .saturating_add(blob.units.len());
    }
    cost
}

pub(super) fn prepared_surface_cost_for_bundle(
    lang: &str,
    resolution: &super::PreparedResolutionBundle,
    state: &super::FileState,
) -> super::PersistedMutationCost {
    let Some(description) = description(lang) else {
        return super::PersistedMutationCost::default();
    };
    let ids = if description.language == Language::Python {
        // PYTHON_RELATIONS seeds module slots, imports, the source header,
        // export operations and path extensions. Only imports add edges:
        // import -> binding event -> slot. Count distinct IDs in each space,
        // exactly as the publisher's ranks map does, including local slots
        // reached by imports and events shared by more than one import.
        let facts = &state.resolution_facts;
        let mut slots = facts
            .binding_slots
            .iter()
            .filter_map(|slot| {
                let site = &facts.sites[slot.declaration.index()];
                (site.scope.get() == 0).then_some(slot.declaration)
            })
            .collect::<BTreeSet<_>>();
        let events = facts
            .python_imports
            .iter()
            .filter_map(|import| import.binding_event)
            .collect::<BTreeSet<_>>();
        for event in &facts.binding_events {
            if events.contains(&event.ordinal) {
                slots.insert(event.slot);
            }
        }
        slots
            .len()
            .saturating_add(events.len())
            .saturating_add(facts.python_imports.len())
            .saturating_add(usize::from(!facts.scopes.is_empty()))
            .saturating_add(facts.python_export_operations.len())
            .saturating_add(facts.python_package_path_extensions.len())
    } else {
        // Bound the union of the ref_owners spaces, not every logical row.
        // Seed-only Go aliases use declaration IDs from the same source arena;
        // all other seeds either have a self-Ref checked by publication or are
        // subsets of these owner families. Closure only admits backed IDs.
        // Duplicate owners (sites/scopes in particular) conservatively overcount.
        let facts = state.source_facts.as_ref();
        let common = super::saturating_sum([
            resolution.surface_owner_rows(),
            facts.map_or(0, |facts| facts.occurrences.occurrence_count()),
            facts.map_or(0, |facts| facts.occurrences.declaration_count()),
            facts.map_or(0, |facts| facts.imports.len()),
        ]);
        if description.language == Language::Go {
            common.saturating_add(
                facts
                    .and_then(|facts| facts.go.as_ref())
                    .map_or(0, |go| go.types.len()),
            )
        } else {
            let modules = facts.and_then(|facts| facts.rust_modules.as_ref());
            super::saturating_sum([
                common,
                modules.map_or(0, |modules| modules.scopes.len()),
                modules.map_or(0, |modules| modules.routes.len()),
                modules.map_or(0, |modules| modules.inner_attributes.len()),
                state.rust_usage_facts.module_routes.item_macros.len(),
                state.rust_usage_facts.import_targets.len(),
                rust_candidate_unit_bound(state),
            ])
        }
    };
    super::PersistedMutationCost {
        logical_rows: 1usize.saturating_add(ids),
        payload_bytes: resolution.producer_epoch().len().saturating_add(64),
    }
}

fn rust_candidate_unit_bound(state: &super::FileState) -> usize {
    super::saturating_sum([
        state.declarations.len(),
        state.top_level_declarations.len(),
        state.definition_lookup_units.len(),
        state.raw_supertypes.len(),
        state.signatures.len(),
        state.signature_metadata.len(),
        state.signature_metadata_signature_ordinals.len(),
        state.cpp_template_metadata.len(),
        state.ranges.len(),
        state.children.len(),
        super::saturating_sum(state.children.values().map(Vec::len)),
        state.type_aliases.len(),
        state.ruby_method_dispatch_modes.len(),
        state.scala_traits.len(),
        state.scala_exports.len(),
        state.materialization_records.len(),
    ])
}

// The same storage-language generation fence applies when publishing a
// surface and when subsequently reading it, within the caller's snapshot.
fn active_blob_generation_sql(blob: &str) -> String {
    format!(
        "{blob}.generation=COALESCE((SELECT generation FROM main.analysis_epochs AS current_epoch WHERE current_epoch.lang={blob}.lang),0)"
    )
}

// A surface is reusable only while its manifest, generation and publication
// still match the authority from which it was built. Embed trusted binary-owned
// identity bytes so this predicate works in both parameterized queries and views.
pub(super) fn current_surface_sql(surface: &str, blob: &str) -> String {
    current_surface_sql_with_epochs(surface, blob, None)
}

fn current_surface_sql_with_epochs(
    surface: &str,
    blob: &str,
    epoch_params: Option<[&str; 3]>,
) -> String {
    let identities = [
        ("go", Language::Go),
        ("python", Language::Python),
        ("rust", Language::Rust),
    ]
    .map(|(name, language)| (name, structural_format_identity(language)));
    let witness =
        |identity: brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity| {
            identity
                .witness
                .map(|w| format!("x'{}'", lower_hex_string(&w)))
                .unwrap_or_else(|| "NULL".to_owned())
        };
    // A build whose languages share one structural identity needs one
    // version/tag comparison; the producer epoch below still selects the
    // language-specific bundle, so this stays per-language safe.
    let identity_check = if identities.windows(2).all(|pair| pair[0].1 == pair[1].1) {
        let (_, identity) = identities[0];
        format!(
            "{surface}.source_facts_version={} AND {surface}.format_tag IS {}",
            identity.facts_version,
            witness(identity)
        )
    } else {
        let arms = identities
            .iter()
            .map(|(name, identity)| {
                format!(
                    "WHEN '{name}' THEN ({surface}.source_facts_version={} AND {surface}.format_tag IS {})",
                    identity.facts_version,
                    witness(*identity)
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        format!("CASE {blob}.lang {arms} ELSE 0 END")
    };
    // The active bundle epoch is part of the stored admission fact, so the
    // reader only compares against its own constant; a changed active epoch
    // recomputes the affected surfaces in the admission maintenance trigger.
    let epoch_arms = identities
        .iter()
        .enumerate()
        .map(|(index, (name, _))| {
            let epoch = epoch_params
                .map(|params| params[index].to_owned())
                .unwrap_or_else(|| {
                    format!(
                        "'{}'",
                        resolution_bundle_epoch(match *name {
                            "go" => Language::Go,
                            "python" => Language::Python,
                            _ => Language::Rust,
                        })
                        .replace(char::from(39), "''")
                    )
                });
            let go_version = if *name == "go" {
                format!(" AND {surface}.go_source_version={GO_SOURCE_FACTS_VERSION}")
            } else {
                format!(" AND {surface}.go_source_version IS NULL")
            };
            format!("WHEN '{name}' THEN ({surface}.producer_epoch={epoch}{go_version})")
        })
        .collect::<Vec<_>>()
        .join(" ");
    let epoch_check = format!("CASE {blob}.lang {epoch_arms} ELSE 0 END");
    // The admission joins run once when surface rows are written or their
    // inputs change (the admission maintenance triggers and view). A reader therefore
    // compares only the admitted data facts with its own format/epoch
    // constants; generation and the active epoch are part of the stored flag.
    format!(
        "({surface}.admitted=1
        AND {identity_check}
        AND {epoch_check})"
    )
}

// Keep bootstrap and selected readers on the same member-to-blob join.
/// Coordinate translation can follow a different Rust blob only with a
/// witness from the current surface catalog. Exact attachments need no catalog.
pub(super) fn rust_member_attachment_equals_sql(member: &str, blob: &str, list: &str) -> String {
    let recorded_input = member_input_equals_sql(member, blob, list);
    let current_surface = current_surface_sql("current", blob);
    let prior_surface = current_surface_sql("prior", "prior_blob");
    format!(
        "({blob}.id = {member}.blob_id
          OR ({member}.blob_id IS NOT NULL AND EXISTS(
            SELECT 1 FROM main.surface_sets AS prior
            CROSS JOIN main.surface_sets AS current
              ON current.blob_id = {blob}.id AND current.list_digest = prior.list_digest
             AND current.fingerprint = prior.fingerprint AND {current_surface}
            JOIN main.blobs prior_blob ON prior_blob.id=prior.blob_id
            WHERE prior.blob_id = {member}.blob_id AND prior.list_digest = {list}
              AND {prior_surface}))
          OR ({member}.blob_id IS NULL AND {recorded_input}))"
    )
}

fn member_blob_translation_sql(files: &str, rust_list: &str) -> String {
    let rust_equal = rust_member_attachment_equals_sql("members", "blobs", rust_list);
    format!(
        r#"SELECT members.summary_id, members.member_ordinal, members.rel_path, blobs.id AS blob_id, blobs.blob_oid,
                 files.workspace_id, files.lang, files.generation, files.file_version_id, files.revision
         FROM main.resolution_unit_summary_members AS members
         JOIN main.resolution_unit_summaries AS summaries
           ON summaries.summary_id = members.summary_id
         JOIN {files} AS files
           ON files.lang = summaries.lang AND files.rel_path = members.rel_path
         JOIN main.blobs AS blobs
           ON blobs.blob_oid = files.blob_oid AND blobs.lang = files.lang
          AND blobs.parse_variant = files.parse_variant
          AND blobs.generation = files.generation
          AND (files.lang <> 'rust' OR {rust_equal})"#
    )
}

pub(super) fn member_blobs_at_revision_sql() -> String {
    format!(
        "{} WHERE members.summary_id=?1 AND files.workspace_id=?2
        AND files.generation=?3 AND files.valid_from<=?4
        AND (files.valid_until IS NULL OR ?4<files.valid_until)
        ORDER BY members.member_ordinal",
        member_blob_translation_sql(
            "(SELECT versions.*, ?4 AS revision, COALESCE(versions.decision_digest, x'') AS parse_variant FROM main.workspace_file_versions versions WHERE versions.input_kind='source')",
            &format!("x'{}'", lower_hex_string(&surface_list_digest("rust"))),
        )
    )
}

/// One MemberInput witness for persisted liveness and selected-mount coverage.
/// Plain equality deliberately rejects legacy NULL/NULL member inputs.
fn member_input_equals_sql(recorded: &str, blob: &str, list: &str) -> String {
    let current_surface = current_surface_sql("sets", blob);
    format!(
        "(EXISTS(SELECT 1 FROM main.surface_sets AS sets
                   WHERE sets.blob_id = {blob}.id AND sets.list_digest = {list}
                     AND sets.fingerprint = {recorded}.member_surface_fingerprint AND {current_surface})
          OR ({recorded}.member_no_facts_oid = {blob}.blob_oid
              AND NOT EXISTS(SELECT 1 FROM main.source_fact_manifests AS source
                             WHERE source.blob_id = {blob}.id)
              AND NOT EXISTS(SELECT 1 FROM main.surface_sets AS sets
                             WHERE sets.blob_id = {blob}.id
                               AND sets.list_digest = {list})))"
    )
}

/// The liveness gate of a Go or Python unit summary, written once. A summary is
/// live only while every member's recorded input equals the input of the blob now
/// selected for that member at the revision (the join of
/// `member_blob_translation_sql`, read from `main` so it runs on any connection):
/// a recorded fingerprint must equal the fingerprint of the blob's current-list
/// set, and a recorded no-facts OID needs the same OID and no current-list set.
/// A member without a selected blob, a legacy row that recorded neither input,
/// and a blob whose set is missing all fail the comparison, so the summary is not
/// live and readers report their existing unavailable or incomplete result instead
/// of translating old surface ordinals through a repaired blob's new set.
/// `summary`, `workspace`, `generation` and `revision` are SQL expressions of the
/// caller; every access is an indexed probe per member.
pub(super) fn members_current_sql(
    lang: &str,
    summary: &str,
    workspace: &str,
    generation: &str,
    revision: &str,
) -> String {
    let relations = match lang {
        "go" => GO_RELATIONS,
        "python" => PYTHON_RELATIONS,
        _ => unreachable!("only converted unit languages record member inputs"),
    };
    let list = lower_hex_string(&list_digest(relations));
    let equal = member_input_equals_sql("recorded", "blobs", &format!("x'{list}'"));
    format!(
        "NOT EXISTS(
           SELECT 1 FROM main.resolution_unit_summary_members AS recorded
           WHERE recorded.summary_id = {summary}
             AND NOT EXISTS(
               SELECT 1 FROM main.workspace_file_versions AS files
               JOIN main.blobs AS blobs
                 ON blobs.blob_oid = files.blob_oid AND blobs.lang = files.lang
                AND blobs.generation = files.generation
                AND blobs.parse_variant = COALESCE(files.decision_digest, x'')
               WHERE files.workspace_id = {workspace} AND files.lang = '{lang}'
                 AND files.generation = {generation} AND files.input_kind = 'source'
                 AND files.rel_path = recorded.rel_path
                 AND files.valid_from <= {revision}
                 AND (files.valid_until IS NULL OR {revision} < files.valid_until)
                 AND {equal}))"
    )
}

/// Attached member-blob proof for a Rust summary read directly from `main`.
///
/// This uses the same exact or surface-verified Rust attachment as the selected
/// member-blob view, so the writer-side head admission check and the
/// connection-local selection cannot drift. Every expression is a SQL fragment;
/// accesses are indexed probes per member.
pub(super) fn rust_members_attached_sql(
    summary: &str,
    workspace: &str,
    generation: &str,
    revision: &str,
) -> String {
    let list = format!("x'{}'", lower_hex_string(&list_digest(RUST_RELATIONS)));
    let equal = rust_member_attachment_equals_sql("recorded", "blobs", &list);
    format!(
        "NOT EXISTS(
           SELECT 1 FROM main.resolution_unit_summary_members AS recorded
           WHERE recorded.summary_id = {summary}
             AND NOT EXISTS(
               SELECT 1 FROM main.workspace_file_versions AS files
               JOIN main.blobs AS blobs
                 ON blobs.blob_oid = files.blob_oid AND blobs.lang = files.lang
                AND blobs.generation = files.generation
                AND blobs.parse_variant = COALESCE(files.decision_digest, x'')
               WHERE files.workspace_id = {workspace} AND files.lang = 'rust'
                 AND files.generation = {generation} AND files.input_kind = 'source'
                 AND files.rel_path = recorded.rel_path
                 AND files.valid_from <= {revision}
                 AND (files.valid_until IS NULL OR {revision} < files.valid_until)
                 AND {equal}))"
    )
}

/// Both directions of one selected member set, including role. Input equality
/// remains the existing members_current_sql predicate above.
pub(super) fn member_set_current_sql(summary: &str, current: &str) -> String {
    format!(
        "NOT EXISTS(SELECT 1 FROM ({current}) selected
              WHERE NOT EXISTS(SELECT 1 FROM main.resolution_unit_summary_members recorded
                WHERE recorded.summary_id={summary} AND recorded.rel_path=selected.rel_path
                  AND recorded.source_role=selected.source_role))
      AND NOT EXISTS(SELECT 1 FROM main.resolution_unit_summary_members recorded
              WHERE recorded.summary_id={summary} AND NOT EXISTS(
                SELECT 1 FROM ({current}) selected WHERE selected.rel_path=recorded.rel_path
                  AND selected.source_role=recorded.source_role))"
    )
}

impl super::AnalyzerStore {
    /// Resolve summary members before selected mounts exist, at one workspace revision.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn member_blobs_at_revision(
        &self,
        summary: i64,
        snapshot: &super::WorkspaceSnapshotId,
    ) -> super::Result<Vec<(String, String)>> {
        let conn = self.read_conn()?;
        let sql = member_blobs_at_revision_sql();
        Ok(conn
            .prepare(&sql)?
            .query_map(
                params![
                    summary,
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision
                ],
                |row| Ok((row.get(2)?, row.get(4)?)),
            )?
            .collect::<rusqlite::Result<_>>()?)
    }
}

/// The list digest that keys one language's `surface_sets` rows. Summary
/// writers bind it and translate dense ids with a correlated seek on
/// `surface_sets (blob_id, list_digest)` then the `surface_ids` primary key,
/// so they never materialize `temp.surface_dense`.
pub(super) fn surface_list_digest(lang: &str) -> [u8; 32] {
    list_digest(
        description(lang)
            .unwrap_or_else(|| panic!("no surface description for {lang}"))
            .relations,
    )
}

pub(super) fn surface_dense_sql() -> String {
    let go = lower_hex_string(&list_digest(GO_RELATIONS));
    let python = lower_hex_string(&list_digest(PYTHON_RELATIONS));
    let rust = lower_hex_string(&list_digest(RUST_RELATIONS));
    let current_surface = current_surface_sql("sets", "blobs");
    format!(
        "SELECT sets.blob_id, ids.id_space, ids.surface_ordinal, ids.dense_id
         FROM main.surface_sets AS sets
         JOIN main.blobs AS blobs ON blobs.id = sets.blob_id
         JOIN main.surface_ids AS ids ON ids.set_id = sets.set_id
         WHERE sets.list_digest = CASE blobs.lang
           WHEN 'go' THEN x'{go}' WHEN 'python' THEN x'{python}'
           WHEN 'rust' THEN x'{rust}' END AND {current_surface}"
    )
}

fn admitted_surface_sets_sql(
    projection: &str,
    filter: &str,
    epoch_params: Option<[&str; 3]>,
) -> String {
    let current = current_surface_sql_with_epochs("sets", "blob", epoch_params);
    format!(
        "SELECT {projection} FROM main.surface_sets sets JOIN main.blobs blob ON blob.id=sets.blob_id WHERE {filter} AND {current}"
    )
}

pub(super) fn admitted_summary_surface_sets_sql() -> String {
    admitted_surface_sets_sql("sets.*", "1", None)
}

/// Install the shared summary coordinate bridges on a selected connection.
/// Foreign rows are coordinate-free name facts; these views translate own rows.
/// These are flattened views: querying one member or one blob does not stage
/// translations for unrelated units. No rows or memory survive the query.
pub(super) fn create_summary_translation_views(conn: &Connection) -> rusqlite::Result<()> {
    let surface_dense = surface_dense_sql();
    let current_rust_surface = current_surface_sql("sets", "surface_blob");
    let rust_list = lower_hex_string(&list_digest(RUST_RELATIONS));
    let rust_derivation =
        lower_hex_string(&super::rust_unit_summaries::rust_unit_summary_derivation_identity());
    let member_blobs = member_blob_translation_sql(
        "temp.selected_workspace_file_versions",
        &format!("x'{rust_list}'"),
    );
    let go_list = lower_hex_string(&list_digest(GO_RELATIONS));
    let python_list = lower_hex_string(&list_digest(PYTHON_RELATIONS));
    let list = format!(
        "CASE summaries.lang WHEN 'go' THEN x'{go_list}' WHEN 'python' THEN x'{python_list}' END"
    );
    let equal = member_input_equals_sql("members", "mounted_blob", &list);
    conn.execute_batch(&format!(
        "CREATE TEMP VIEW IF NOT EXISTS selected_rust_base_root_route_coverage AS
         SELECT publication.authority_digest, publication.derivation_identity, publication.expected_file_count,
                publication.workspace_id, publication.generation, publication.revision
 FROM temp.selected_workspace_revisions AS selected
 CROSS JOIN main.rust_placement_root_route_publications AS publication
  USING(workspace_id,lang,generation,revision)
 LEFT JOIN main.workspace_revision_incarnations AS incarnation
  USING(workspace_id,lang,generation,revision)
 WHERE selected.lang='rust' AND publication.incarnation=COALESCE(incarnation.incarnation,0)
 AND publication.derivation_identity=x'{rust_derivation}'
 AND EXISTS(SELECT 1 FROM temp.selected_rust_roster_state NOT INDEXED WHERE roster_bindings_valid=1)
 AND NOT EXISTS(SELECT 1 FROM temp.selected_rust_missing_summaries)
 AND NOT EXISTS(SELECT 1 FROM main.rust_package_route_active_attempts AS active
                WHERE active.workspace_id=publication.workspace_id
                  AND active.generation=publication.generation AND active.revision=publication.revision)
 AND EXISTS(SELECT 1 FROM main.rust_unit_manifest_binding_receipts AS receipt
            WHERE receipt.workspace_id=publication.workspace_id AND receipt.lang=publication.lang
              AND receipt.generation=publication.generation AND receipt.revision=publication.revision
              AND receipt.roster='cargo' AND receipt.derivation_identity=publication.derivation_identity)
 AND EXISTS(SELECT 1 FROM main.rust_unit_manifest_binding_receipts AS receipt
            WHERE receipt.workspace_id=publication.workspace_id AND receipt.lang=publication.lang
              AND receipt.generation=publication.generation AND receipt.revision=publication.revision
              AND receipt.roster='detached' AND receipt.derivation_identity=publication.derivation_identity);
         CREATE TEMP VIEW IF NOT EXISTS selected_rust_root_route_coverage AS
 SELECT authority_digest,derivation_identity,expected_file_count,workspace_id,generation,revision
 FROM temp.selected_rust_base_root_route_coverage
 WHERE NOT EXISTS(SELECT 1 FROM temp.selected_resolution_overlay_masks AS overlay
                  WHERE overlay.storage_language='rust')
 AND NOT EXISTS(SELECT 1 FROM temp.selected_resolution_mounts AS overlay
                WHERE overlay.storage_language='rust' AND overlay.file_version_id IS NULL);
         CREATE TEMP VIEW IF NOT EXISTS selected_unit_member_blobs AS
         {member_blobs};
         CREATE TEMP VIEW IF NOT EXISTS selected_unit_member_paths AS
         SELECT members.summary_id, members.member_ordinal, members.rel_path,
                mounts.blob_id AS mount_blob_id, mounts.mount_ordinal,
                ({equal} AND (summaries.lang <> 'go' OR mounts.file_version_id IS NOT NULL OR EXISTS(SELECT 1 FROM temp.selected_go_transient_placements placement WHERE placement.mount_ordinal=mounts.mount_ordinal))) AS covered
         FROM main.resolution_unit_summary_members AS members
         JOIN main.resolution_unit_summaries AS summaries
           ON summaries.summary_id = members.summary_id
         JOIN temp.selected_resolution_mounts AS mounts
           ON mounts.storage_language = summaries.lang
          AND mounts.persisted_relative_path = members.rel_path
         JOIN main.blobs AS mounted_blob ON mounted_blob.id = mounts.blob_id;
         CREATE TEMP VIEW IF NOT EXISTS selected_unit_member_mounts AS
         SELECT summary_id, member_ordinal, rel_path, mount_blob_id AS blob_id, mount_ordinal
         FROM temp.selected_unit_member_paths WHERE covered;
         CREATE TEMP VIEW IF NOT EXISTS surface_dense AS
         {surface_dense};
         -- Persisted placements (and their descendants) whose declaring edge or
         -- own module scope the selected root no longer proves; filled once by
         -- the selected placement fill and empty on every connection that has
         -- no overlay. `module_path` and `rel_path` name the module and the file
         -- of the placement, for the gap rows below.
         CREATE TEMP TABLE IF NOT EXISTS selected_rust_unplaced_placements(
           summary_id INTEGER NOT NULL,
           container_path TEXT NOT NULL,
           member_ordinal INTEGER NOT NULL,
           module_path TEXT,
           rel_path TEXT NOT NULL,
           PRIMARY KEY(summary_id, container_path, member_ordinal)
         ) WITHOUT ROWID, STRICT;
         -- Module and include edges that the selected content of a changed
         -- declaring file `rel_path` holds and the persisted topology lacks (a new
         -- `mod x;`, a new `include!`, a `#[path]` retarget, a re-activated cfg
         -- gate); filled once by the selected placement fill and empty on every
         -- connection that has no overlay. `child_module` is NULL for an include,
         -- whose `target_path` names the included file. `macro_use` says the edge
         -- moves textual macro scope into the parent (`#[macro_use] mod x;`, an
         -- include). An inline module is a row too: its scope has no persisted
         -- placement to align with. A `mod x;` edge has one row per file it can
         -- mount in `target_path` (`x.rs` and `x/mod.rs`, or the `#[path]` value,
         -- by the module walk's own rule `cr_module_candidates`); an inline module
         -- and an edge whose path leaves the workspace have a NULL `target_path`.
         CREATE TEMP TABLE IF NOT EXISTS selected_rust_added_edges(
           summary_id INTEGER NOT NULL,
           parent_module TEXT NOT NULL,
           child_module TEXT,
           target_path TEXT,
           rel_path TEXT NOT NULL,
           macro_use INTEGER NOT NULL
         ) STRICT;
         CREATE INDEX IF NOT EXISTS temp.selected_rust_added_edges_child
           ON selected_rust_added_edges(summary_id, child_module);
         CREATE INDEX IF NOT EXISTS temp.selected_rust_added_edges_macro_use
           ON selected_rust_added_edges(summary_id, macro_use);
         CREATE INDEX IF NOT EXISTS temp.selected_rust_added_edges_file
           ON selected_rust_added_edges(rel_path);
         CREATE INDEX IF NOT EXISTS temp.selected_rust_added_edges_target_path
           ON selected_rust_added_edges(target_path) WHERE target_path IS NOT NULL;
         -- Every overlay topology gap, in the shape of the persisted gaps (the
         -- module path is the subject): an `unplaced_module` row for each module the
         -- selection unplaced and for each child module it added, and an
         -- `open_export_inventory` row on the parent module (the host module of an
         -- added include) because its inventory now names a module or file that no
         -- persisted export row covers. Filled once by the selected placement fill
         -- from the two tables above.
         CREATE TEMP TABLE IF NOT EXISTS selected_rust_overlay_gaps(
           summary_id INTEGER NOT NULL,
           gap_kind TEXT NOT NULL,
           subject TEXT NOT NULL,
           detail BLOB NOT NULL
         ) STRICT;
         CREATE INDEX IF NOT EXISTS temp.selected_rust_overlay_gaps_subject
           ON selected_rust_overlay_gaps(summary_id, subject);
         -- Every overlay topology gap, in the persisted gap shape. A reader of the
         -- persisted gap table unions this view as a second arm. It is a plain
         -- select over one table so that SQLite flattens it into the reader's join
         -- and seeks the index above; a view that unions the two sources is
         -- materialized whole and gets an automatic index.
         CREATE TEMP VIEW IF NOT EXISTS selected_rust_unplaced_gaps AS
         SELECT summary_id, gap_kind, subject, detail
         FROM temp.selected_rust_overlay_gaps;
         CREATE TEMP VIEW IF NOT EXISTS selected_rust_member_surface_sets AS
         SELECT member.summary_id, member.member_ordinal, member.blob_id, member.rel_path,
                member.source_role, member.unit_key, member.file_version_id, sets.set_id
         FROM temp.selected_rust_unit_members AS member
         CROSS JOIN main.surface_sets AS sets
           ON sets.blob_id=member.blob_id AND sets.list_digest=x'{rust_list}'
         JOIN main.blobs AS surface_blob ON surface_blob.id=sets.blob_id
         WHERE {current_rust_surface};
         -- Publication-coordinate readers include writers and exact-input
         -- route evidence. Selected readers use selected_rust_summary_placements
         -- for scope and enum coordinates in the selected attachment.
         CREATE TEMP VIEW IF NOT EXISTS rust_unit_summary_placements AS
         SELECT p.summary_id, a.module_path, p.member_ordinal, a.source_kind,
                p.scope_surface_ordinal, a.enum_definition_surface_ordinal,
                CASE c.parent_container_path WHEN '' THEN 'crate' ELSE c.parent_container_path END AS parent_module_path,
                (SELECT ids.dense_id FROM main.surface_ids AS ids
                 WHERE ids.set_id = (SELECT sets.set_id FROM main.surface_sets AS sets
                   WHERE sets.blob_id = (SELECT m.blob_id FROM main.resolution_unit_summary_members AS m
                     WHERE m.summary_id=p.summary_id AND m.member_ordinal=p.member_ordinal)
                     AND sets.list_digest=x'{rust_list}')
                   AND ids.id_space=7 AND ids.surface_ordinal=p.scope_surface_ordinal) AS scope_ordinal,
                (SELECT properties.scope_head_node_key
                   FROM main.resolution_member_scope_properties AS properties
                   CROSS JOIN main.surface_sets AS sets
                    ON sets.blob_id=properties.blob_id AND sets.list_digest=x'{rust_list}'
                   CROSS JOIN main.surface_ids AS ids
                    ON ids.set_id=sets.set_id AND ids.id_space=1
                   AND ids.surface_ordinal=a.enum_definition_surface_ordinal
                   AND ids.dense_id=properties.definition_semantic_key
                  WHERE properties.blob_id=(SELECT m.blob_id FROM main.resolution_unit_summary_members AS m
                    WHERE m.summary_id=p.summary_id AND m.member_ordinal=p.member_ordinal)
                    AND properties.scope_kind='type_body') AS enum_scope_node_key
         FROM main.resolution_unit_summary_placements AS p
         JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS a USING(summary_id,container_path,member_ordinal)
         JOIN main.resolution_unit_summary_containers AS c USING(summary_id,container_path)
         WHERE NOT EXISTS (SELECT 1 FROM temp.selected_rust_unplaced_placements AS unplaced
                           WHERE unplaced.summary_id=p.summary_id
                             AND unplaced.container_path=p.container_path
                             AND unplaced.member_ordinal=p.member_ordinal);
         CREATE TEMP VIEW IF NOT EXISTS selected_rust_summary_placements AS
         SELECT p.summary_id, p.module_path, p.member_ordinal, p.source_kind,
                p.parent_module_path, p.enum_definition_surface_ordinal, attachment.blob_id, attachment.rel_path,
                (SELECT ids.dense_id FROM main.surface_ids AS ids
                  WHERE ids.set_id=attachment.set_id AND ids.id_space=7
                    AND ids.surface_ordinal=p.scope_surface_ordinal) AS scope_ordinal,
                (SELECT properties.scope_head_node_key FROM main.surface_ids AS ids
                 CROSS JOIN main.resolution_member_scope_properties AS properties
                   ON properties.blob_id=attachment.blob_id
                  AND properties.definition_semantic_key=ids.dense_id
                  AND properties.scope_kind='type_body'
                 WHERE ids.set_id=attachment.set_id AND ids.id_space=1
                   AND ids.surface_ordinal=p.enum_definition_surface_ordinal) AS enum_scope_node_key
         FROM temp.rust_unit_summary_placements AS p
         CROSS JOIN temp.selected_rust_member_surface_sets AS attachment
           ON attachment.summary_id=p.summary_id AND attachment.member_ordinal=p.member_ordinal;
         -- The overlay compares the persisted base walk, before applying its
         -- own unplacements. Use summary coordinates, never the overlay-filtered
         -- selected placement view as the baseline.
         CREATE TEMP VIEW IF NOT EXISTS selected_rust_placement_sources AS
         SELECT unit.summary_id,unit.unit_key AS crate_key,attributes.module_path AS container_path,
                attributes.source_kind,member.rel_path,member.blob_id,
                (SELECT dense_id FROM temp.surface_dense ids WHERE ids.blob_id=member.blob_id
                  AND ids.id_space=7 AND ids.surface_ordinal=placement.scope_surface_ordinal) AS scope_ordinal,
                CASE container.parent_container_path WHEN '' THEN 'crate' ELSE container.parent_container_path END AS parent_container_path,
                attributes.placement,container_attributes.kind,context.cfg_atoms
         FROM temp.selected_rust_unit_summaries unit
         JOIN temp.selected_rust_roster_bindings binding ON binding.unit_key=unit.unit_key AND binding.eligible=1
         JOIN main.resolution_unit_summary_placements placement ON placement.summary_id=unit.summary_id
         JOIN main.rust_resolution_unit_summary_placement_attributes_surface attributes
           USING(summary_id,container_path,member_ordinal)
         JOIN main.resolution_unit_summary_members member USING(summary_id,member_ordinal)
         JOIN main.resolution_unit_summary_containers container USING(summary_id,container_path)
         JOIN main.rust_resolution_unit_summary_container_attributes container_attributes USING(summary_id,container_path)
         JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=unit.summary_id
         WHERE NOT EXISTS(SELECT 1 FROM temp.selected_rust_unverified_summaries unverified
                          WHERE unverified.summary_id=unit.summary_id);

"
    ))
}

pub fn list_digest(relations: &[Relation]) -> [u8; 32] {
    let identity = relations.first().map(|first| {
        structural_format_identity(
            description(first.language)
                .expect("surface language")
                .language,
        )
    });
    list_digest_with_identity(relations, identity)
}

fn list_digest_with_identity(
    relations: &[Relation],
    identity: Option<brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity>,
) -> [u8; 32] {
    let mut h = CanonicalHasher::new(b"bifrost-surface-list:v1");
    for r in relations {
        h.value(r.name.as_bytes());
        match r.source {
            RelationSource::Table(table) => {
                h.value(&[0]);
                h.value(table.as_bytes());
            }
            // Length-delimited exact SQL is the canonical definition of this
            // static entry; even an SQL edit preserving columns changes the list.
            RelationSource::Derived(sql) | RelationSource::Materialized(sql) => {
                h.value(&[if matches!(r.source, RelationSource::Materialized(_)) {
                    2
                } else {
                    1
                }]);
                h.value(sql.as_bytes());
            }
        }
        h.value(r.language.as_bytes());
        let (s, c) = r.membership.parts();
        h.value(&s.to_be_bytes());
        h.value(c.as_bytes());
        h.value(&[matches!(r.membership, Membership::Own(..)) as u8]);
        h.value(&[r.seed.is_some() as u8]);
        h.value(r.seed.unwrap_or_default().as_bytes());
        h.value(&(r.columns.len() as u64).to_be_bytes());
        for (c, k) in r.columns {
            h.value(c.as_bytes());
            match k {
                ColumnKind::Value => h.value(&[0]),
                ColumnKind::Ref(s) => {
                    h.value(&[1]);
                    h.value(&s.to_be_bytes());
                    let language = description(r.language)
                        .expect("surface language has an owner list")
                        .language;
                    for (table, column) in ref_owners(language, *s) {
                        h.value(table.as_bytes());
                        h.value(column.as_bytes());
                    }
                }
                ColumnKind::Excluded => h.value(&[2]),
                ColumnKind::IdentityRef => h.value(&[3]),
            }
        }
    }
    // Preserve the established list bytes for the baseline format. Tokenized
    // formats must not reuse surface rows built for a different witness.
    if let Some(identity) = identity
        && let Some(witness) = identity.witness
    {
        h.value(b"structural-format-identity");
        h.value(&identity.facts_version.to_be_bytes());
        h.value(&witness);
    }
    h.finish()
}

// Schema construction and publication follow catalog order, so a projection
// can consume an earlier projection. The SELECTs are never accessor definitions.
fn create_materialized_sources(conn: &Connection, relations: &[Relation]) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS surface_published_blob(blob_id INTEGER PRIMARY KEY) WITHOUT ROWID, STRICT",
    )?;
    for relation in relations {
        if let RelationSource::Materialized(_) = relation.source {
            // Accessor installation declares only the projected schema. It must
            // not prepare construction reads before the publisher is invoked.
            let columns = relation
                .columns
                .iter()
                .map(|(column, kind)| match kind {
                    // Id columns compare with INTEGER surface_ids columns, so an
                    // untyped column would keep the planner from seeking its index.
                    ColumnKind::Ref(_) => format!("{column} INTEGER"),
                    _ => (*column).to_owned(),
                })
                .collect::<Vec<_>>()
                .join(",");
            // Views seek a projection row by its owner id within a blob, so the
            // owner column follows blob_id in the index.
            let (_, owner) = relation.membership.parts();
            conn.execute_batch(&format!(
                "CREATE TEMP TABLE IF NOT EXISTS {name}_source(blob_id INTEGER,{columns})",
                name = relation.name,
            ))?;
            conn.execute_batch(&format!(
                "CREATE INDEX IF NOT EXISTS temp.{name}_source_owner ON {name}_source(blob_id,{owner})",
                name = relation.name,
            ))?;
        }
    }
    Ok(())
}

/// Stage the materialized projections of `blobs`, replacing only those blobs'
/// rows. The temp tables are shared by every publisher on a connection: an
/// operation publishes its whole blob set, and a lazy `ensure_surface_set` for
/// one more blob publishes that blob while fingerprinting it. A truncate-all
/// here would let the lazy publication silently empty the operation's rows.
/// Replacing per blob is correct because a blob's rows are a pure function of
/// its immutable facts, and every view joins `surface_sets` on its own
/// blob_id, so rows of blobs outside a set are never read. The refusal check
/// is scoped to `blobs` for the same reason: another publisher's blob must not
/// make this publication fail, and this publication's blobs always do.
fn publish_materialized_sources(
    conn: &Connection,
    relations: &[Relation],
    blobs: &[i64],
) -> rusqlite::Result<()> {
    for relation in relations {
        if let RelationSource::Materialized(sql) = relation.source {
            let mut delete = conn.prepare_cached(&format!(
                "DELETE FROM temp.{}_source WHERE blob_id=?1",
                relation.name
            ))?;
            let mut insert =
                conn.prepare_cached(&format!("INSERT INTO temp.{}_source {sql}", relation.name,))?;
            let (_, owner) = relation.membership.parts();
            let mut unknown = conn.prepare_cached(&format!(
                "SELECT 1 FROM temp.{}_source WHERE blob_id=?1 AND {owner} IS NULL LIMIT 1",
                relation.name
            ))?;
            for blob in blobs {
                delete.execute([blob])?;
                insert.execute([blob])?;
                if unknown.exists([blob])? {
                    return Err(rusqlite::Error::UserFunctionError(Box::new(
                        UnknownSurfaceOwner {
                            relation: relation.name,
                            blob_id: *blob,
                        },
                    )));
                }
            }
        }
    }
    Ok(())
}

/// Construct the shared Rust consumer projections before entering the closure
/// read guard. This replaces operation-local staging, including on a newly
/// opened connection; a persisted surface set does not imply staged rows exist.
/// Fingerprint publication uses the same catalog SELECTs. Accessor views read
/// the materialization, never the construction SQL or its geometry.
///
/// No rows survive in main, and no recompute/snapshot choice is assumed. The
/// caller owns the operation's connection and must not replace these rows while
/// a consumer is running. It must also keep the main fact/set snapshot fixed
/// across publication and consumption (normally in the enclosing transaction),
/// so dense rows cannot be translated through a different set's ordinals.
/// Failure restores the previous complete staging.
///
/// Residency is bounded: after this call the staging tables hold exactly the
/// rows of `blobs` (recorded in `surface_published_blob`), so a warm connection
/// does not accumulate rows of blobs from earlier operations or earlier edits.
/// A later fingerprint publication adds one transient blob and removes it again.
pub fn publish_rust_consumer_projections(conn: &Connection, blobs: &[i64]) -> rusqlite::Result<()> {
    conn.execute_batch("SAVEPOINT rust_surface_projection_publication")?;
    match create_materialized_sources(conn, RUST_RELATIONS)
        .and_then(|()| publish_materialized_sources(conn, RUST_RELATIONS, blobs))
        .and_then(|()| record_published_blobs(conn, RUST_RELATIONS, blobs))
    {
        Ok(()) => conn.execute_batch("RELEASE rust_surface_projection_publication"),
        Err(error) => {
            conn.execute_batch("ROLLBACK TO rust_surface_projection_publication; RELEASE rust_surface_projection_publication")?;
            Err(error)
        }
    }
}

/// Make the staged rows exactly those of `blobs`: record them as the
/// operation's published set and evict every other blob's rows.
fn record_published_blobs(
    conn: &Connection,
    relations: &[Relation],
    blobs: &[i64],
) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM temp.surface_published_blob", [])?;
    let mut record = conn
        .prepare_cached("INSERT OR IGNORE INTO temp.surface_published_blob(blob_id) VALUES(?1)")?;
    for blob in blobs {
        record.execute([blob])?;
    }
    evict_unpublished_blobs(conn, relations)
}

/// Delete the staged rows of every blob outside the operation's published set.
fn evict_unpublished_blobs(conn: &Connection, relations: &[Relation]) -> rusqlite::Result<()> {
    for relation in relations {
        if let RelationSource::Materialized(_) = relation.source {
            conn.prepare_cached(&format!(
                "DELETE FROM temp.{}_source WHERE blob_id NOT IN (SELECT blob_id FROM temp.surface_published_blob)",
                relation.name
            ))?
            .execute([])?;
        }
    }
    Ok(())
}

/// Delete one transient blob's staged rows unless the operation published it.
/// The predicate is a key seek on the (blob_id, owner) index, so a fingerprint
/// does not scan the operation's resident rows.
fn evict_transient_blob(
    conn: &Connection,
    relations: &[Relation],
    blob_id: i64,
) -> rusqlite::Result<()> {
    for relation in relations {
        if let RelationSource::Materialized(_) = relation.source {
            conn.prepare_cached(&format!(
                "DELETE FROM temp.{}_source WHERE blob_id=?1 AND blob_id NOT IN (SELECT blob_id FROM temp.surface_published_blob)",
                relation.name
            ))?
            .execute([blob_id])?;
        }
    }
    Ok(())
}

/// Generate views for exactly this binary's list, without exposing coordinates.
pub fn create_surface_views(conn: &Connection, relations: &[Relation]) -> rusqlite::Result<()> {
    create_materialized_sources(conn, relations)?;
    let digest = lower_hex_string(&list_digest(relations));
    let current_surface = current_surface_sql("sets", "surface_blob");
    for r in relations {
        let (space, column) = r.membership.parts();
        let mut projections = vec!["b.blob_id".to_owned(), "owner.surface_ordinal".to_owned()];
        for (column, kind) in r.columns {
            let expression = match kind {
                ColumnKind::Excluded => continue,
                ColumnKind::Ref(s) => format!(
                    "CASE WHEN b.{column}<0 THEN b.{column} ELSE (SELECT surface_ordinal FROM main.surface_ids WHERE set_id=sets.set_id AND id_space={s} AND dense_id=b.{column}) END"
                ),
                _ => format!("b.{column}"),
            };
            projections.push(format!("{expression} AS {column}"));
        }
        let source = match r.source {
            RelationSource::Table(table) => format!("main.{table}"),
            RelationSource::Derived(sql) => format!("({sql})"),
            RelationSource::Materialized(_) => format!("temp.{}_source", r.name),
        };
        conn.execute_batch(&format!("DROP VIEW IF EXISTS temp.{name}; CREATE TEMP VIEW {name} AS SELECT {projection} FROM {source} b JOIN main.surface_sets sets ON sets.blob_id=b.blob_id AND sets.list_digest=x'{digest}' JOIN main.blobs surface_blob ON surface_blob.id=sets.blob_id AND {current_surface} JOIN main.surface_ids owner ON owner.set_id=sets.set_id AND owner.id_space={space} AND owner.dense_id=b.{column}",name=r.name,projection=projections.join(","),source=source))?;
    }
    Ok(())
}

fn hash_value(h: &mut CanonicalHasher, v: &Value) {
    match v {
        Value::Null => h.value(&[0]),
        Value::Integer(n) => {
            h.value(&[1]);
            h.value(&n.to_be_bytes());
        }
        Value::Real(n) => {
            h.value(&[2]);
            h.value(&n.to_bits().to_be_bytes());
        }
        Value::Text(s) => {
            h.value(&[3]);
            h.value(s.as_bytes());
        }
        Value::Blob(b) => {
            h.value(&[4]);
            h.value(b);
        }
    }
}

fn ref_owners(language: Language, space: u32) -> &'static [(&'static str, &'static str)] {
    match (language, space) {
        (Language::Rust, 0) => RUST_SITE_OWNERS,
        (Language::Go, 0) => &[("resolution_sites", "site")],
        (Language::Go | Language::Rust, 1) => &[("resolution_semantic_catalog", "local_key")],
        (Language::Go | Language::Rust, 2) => &[("source_declarations", "declaration_id")],
        (Language::Go, 3) => &[("source_go_types", "type_id")],
        (Language::Go, 4) | (Language::Rust, 3) => &[("source_occurrences", "occurrence_id")],
        (Language::Go, 5) | (Language::Rust, 4) => &[("source_imports", "import_id")],
        (Language::Go, 6) => &[("resolution_node_catalog", "local_key")],
        (Language::Rust, 5) => &[("resolution_node_catalog", "source_scope")],
        (Language::Rust, 7) => &[("source_rust_module_scopes", "ordinal")],
        (Language::Rust, 8) => &[("source_rust_module_routes", "ordinal")],
        (Language::Rust, 9) => &[("source_rust_item_macros", "ordinal")],
        (Language::Rust, 12) => &[("source_rust_import_targets", "ordinal")],
        (Language::Rust, 13) => &[("source_rust_inner_attributes", "ordinal")],
        (Language::Rust, 14) => &[("code_units", "unit_key")],
        (Language::Python, 0) => &[("resolution_binding_slots", "slot")],
        (Language::Python, 1) => &[("python_binding_imports", "import_site")],
        (Language::Python, 2) => &[("resolution_binding_events", "event")],
        _ => unreachable!("no Ref owner for {language:?} space {space}"),
    }
}

/// A referenced fact is absent from the owning relation in this blob.
#[derive(Debug, PartialEq, Eq)]
pub struct DanglingSurfaceRef {
    pub blob_id: i64,
    pub id_space: u32,
    pub dense_id: i64,
}
impl std::fmt::Display for DanglingSurfaceRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dangling surface reference: {self:?}")
    }
}
impl std::error::Error for DanglingSurfaceRef {}

/// A relation's required membership identity is unknown in this publication.
/// In particular, an include with a NULL invocation must not disappear from
/// the fingerprint or acquire a made-up root/occurrence identity.
/// Nullable attachment references are different: their NULL value remains in
/// the admitted row and fingerprint, and consumers needing that attachment must
/// report it unknown rather than infer a scope from publication success.
#[derive(Debug)]
pub struct UnknownSurfaceOwner {
    pub relation: &'static str,
    pub blob_id: i64,
}
impl std::fmt::Display for UnknownSurfaceOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "unknown surface owner: {self:?}")
    }
}
impl std::error::Error for UnknownSurfaceOwner {}

fn is_refusal(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::UserFunctionError(cause) if cause.is::<DanglingSurfaceRef>() || cause.is::<UnknownSurfaceOwner>())
}

pub(super) const RUST_SURFACE_BLOB_OID_SQL: &str =
    "SELECT blob_oid FROM blobs WHERE id = ?1 AND lang = 'rust'";

pub(super) fn guard_rust_surface_write(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
    extra_owner: Option<&super::WorkspaceId>,
) -> rusqlite::Result<Option<super::writer::RustResolutionWriteGuard>> {
    let Some(epochs) = super::writer::rust_resolution_epoch_for_connection(tx) else {
        return Ok(None);
    };
    let Some(oid) = tx
        .prepare_cached(RUST_SURFACE_BLOB_OID_SQL)?
        .query_row([blob_id], |row| row.get::<_, String>(0))
        .optional()?
    else {
        return Ok(None);
    };
    if surface_set_current(tx, blob_id, "rust")? {
        return Ok(None);
    }
    Ok(Some(super::writer::enter_rust_blob_write_guard(
        tx,
        &epochs,
        std::slice::from_ref(&oid),
        extra_owner,
        super::writer::UnreferencedRustBlobGuard::Global,
    )?))
}

/// Compute and atomically replace this list's set. Absent facts have no set.
/// Callers replacing facts must delete *all* sets before publishing those facts.
/// A dangling Ref retires this blob's sets and returns UserFunctionError carrying
/// DanglingSurfaceRef. Other database errors roll back this operation.
pub fn ensure_surface_set(
    conn: &mut Connection,
    blob_id: i64,
) -> rusqlite::Result<Option<[u8; 32]>> {
    let _rust_write;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    _rust_write = guard_rust_surface_write(&tx, blob_id, None)?;
    let result = compute_surface_set_tx(&tx, blob_id);
    if result.as_ref().err().is_none_or(is_refusal) {
        tx.commit()?;
    }
    result.map(|result| result.0)
}

/// Publish within the fact writer's transaction, so readers never see stale sets.
///
/// Under the trial switch this is the writer-side ensure at reconcile: the
/// hierarchy list is fingerprinted first (so a hierarchy refusal falls back to
/// the whole-blob identity without retiring the primary set), then the primary
/// list. Reconcile already calls this per member, so no separate hook exists in
/// the shared summary driver. Production takes the first branch and issues the
/// same statements as before.
pub(super) fn ensure_surface_set_tx(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
) -> rusqlite::Result<(Option<[u8; 32]>, super::PersistedMutationCost)> {
    surface_publication_result(compute_surface_set_tx(tx, blob_id))
}

/// Explicit trial-only publication of the Go hierarchy set for a blob whose
/// primary set the master write paths already own. PR2's read seam is the only
/// intended caller: nothing in production, publication or reconcile calls it, so
/// every primary write path stays byte-identical to master with the trial on or
/// off.
///
/// The publisher pins the owner. The blob and its admitted GO_RELATIONS set must
/// both exist, and stale-list retirement keeps the primary digest. A hierarchy
/// refusal (or an absent admitted identity) is rolled back to a savepoint, so a
/// failed hierarchy publication can never discard the primary set. Other errors
/// are propagated.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn ensure_go_hierarchy_set_tx(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
) -> rusqlite::Result<Option<[u8; 32]>> {
    if !go_hierarchy_trial_enabled() {
        return Ok(None);
    }
    let Some((oid, generation, description)) = surface_input(tx, blob_id)? else {
        return Ok(None);
    };
    if description.language != Language::Go {
        return Ok(None);
    }
    let primary = list_digest(GO_RELATIONS);
    if admitted_surface_fingerprint(tx, blob_id, &primary)?.is_none() {
        // The publisher never creates the owner set; a blob without an admitted
        // primary set is outside the hierarchy surface's contract.
        return Ok(None);
    }
    if !go_hierarchy_refused_blobs(tx, &[blob_id])?.is_empty() {
        return Ok(None);
    }
    create_materialized_sources(tx, GO_HIERARCHY_RELATIONS)?;
    tx.execute_batch("SAVEPOINT go_hierarchy_trial")?;
    let result = compute_surface_input_tx(
        tx,
        blob_id,
        &oid,
        generation,
        go_hierarchy_description(),
        &mut HashMap::default(),
    );
    let fingerprint = match result {
        Ok((Some(fingerprint), _)) => fingerprint,
        Ok((None, _)) => {
            rollback_go_hierarchy_trial(tx)?;
            return Ok(None);
        }
        Err(error) if is_refusal(&error) => {
            // Dynamic surface refusals are not preflighted and may repeat a capped writer attempt per query.
            rollback_go_hierarchy_trial(tx)?;
            return Ok(None);
        }
        Err(error) => {
            rollback_go_hierarchy_trial(tx)?;
            return Err(error);
        }
    };
    if let Err(error) = retire_unlisted_go_surface_lists_tx(tx, blob_id) {
        rollback_go_hierarchy_trial(tx)?;
        return Err(error);
    }
    tx.execute_batch("RELEASE go_hierarchy_trial")?;
    Ok(Some(fingerprint))
}

#[cfg(any(test, feature = "test-support"))]
fn rollback_go_hierarchy_trial(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    tx.execute_batch("ROLLBACK TO go_hierarchy_trial; RELEASE go_hierarchy_trial")
}

/// Delete a Go blob's surface sets whose list digest is neither list this
/// binary publishes. Another binary's list survives fact-staleness retirement
/// (that retirement is keyed by the publication facts, not the list digest) but
/// it is stale for this binary's Go lists; retiring it here bounds a store to
/// the live lists instead of accumulating one set per historical list
/// definition. The rows still disappear with their blob through the
/// `surface_sets.blob_id` cascade.
#[cfg(any(test, feature = "test-support"))]
fn retire_unlisted_go_surface_lists_tx(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
) -> rusqlite::Result<()> {
    let primary = list_digest(GO_RELATIONS);
    let hierarchy = list_digest(GO_HIERARCHY_RELATIONS);
    tx.prepare_cached("DELETE FROM surface_sets WHERE blob_id=?1 AND list_digest NOT IN (?2,?3)")?
        .execute(params![blob_id, primary.as_slice(), hierarchy.as_slice()])?;
    Ok(())
}

/// Reuse the temporary projection schema while publishing a transaction's
/// planned batch. Each fingerprint still stages and evicts one blob at a time.
#[derive(Default)]
pub(super) struct SurfaceBatch {
    initialized: Vec<Language>,
    identity_digests: HashMap<i64, Vec<u8>>,
}

impl SurfaceBatch {
    pub(super) fn ensure_tx(
        &mut self,
        tx: &Transaction<'_>,
        blob_id: i64,
        key: &super::BlobKey,
        generation: super::GenerationId,
    ) -> rusqlite::Result<(Option<[u8; 32]>, super::PersistedMutationCost)> {
        let Some(description) = description(&key.lang) else {
            return Ok((None, super::PersistedMutationCost::default()));
        };
        if !self.initialized.contains(&description.language) {
            create_materialized_sources(tx, description.relations)?;
            self.initialized.push(description.language);
        }
        surface_publication_result(compute_surface_input_tx(
            tx,
            blob_id,
            &key.oid.to_string(),
            generation.get(),
            description,
            &mut self.identity_digests,
        ))
    }
}

fn surface_publication_result(
    result: rusqlite::Result<(Option<[u8; 32]>, super::PersistedMutationCost)>,
) -> rusqlite::Result<(Option<[u8; 32]>, super::PersistedMutationCost)> {
    match result {
        Err(error) if is_refusal(&error) => {
            // The refused set was retired; keep the fact publication.
            Ok((None, super::PersistedMutationCost::default()))
        }
        result => result,
    }
}

fn surface_input(
    conn: &Connection,
    blob_id: i64,
) -> rusqlite::Result<Option<(String, i64, SurfaceDescription<'static>)>> {
    // Use the same scalar admission as Go fact readers, including current,
    // complete source and Go manifests and canonical source readiness. Metadata
    // and a complete resolution interior alone can survive a lost manifest.
    // The resolution bundle must also match this binary's producer and the
    // store's active producer; complete interiors can survive an epoch advance.
    let blob = conn
        .prepare_cached("SELECT blob_oid,generation,lang FROM blobs WHERE id=?1")?
        .query_row([blob_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .optional()?;
    Ok(blob.and_then(|(oid, generation, language)| {
        description(&language).map(|description| (oid, generation, description))
    }))
}

fn compute_surface_set_tx(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
) -> rusqlite::Result<(Option<[u8; 32]>, super::PersistedMutationCost)> {
    let Some((oid, generation, description)) = surface_input(tx, blob_id)? else {
        return Ok((None, super::PersistedMutationCost::default()));
    };
    create_materialized_sources(tx, description.relations)?;
    compute_surface_input_tx(
        tx,
        blob_id,
        &oid,
        generation,
        description,
        &mut HashMap::default(),
    )
}

/// Exercise alternate relation catalogs against the production fingerprint path.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn ensure_surface_set_for_relations(
    conn: &mut Connection,
    blob_id: i64,
    relations: &[Relation],
) -> rusqlite::Result<Option<[u8; 32]>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some((oid, generation, description)) = surface_input(&tx, blob_id)? else {
        return Ok(None);
    };
    create_materialized_sources(&tx, relations)?;
    let result = compute_surface_input_tx(
        &tx,
        blob_id,
        &oid,
        generation,
        SurfaceDescription {
            relations,
            ..description
        },
        &mut HashMap::default(),
    );
    if result.as_ref().err().is_none_or(is_refusal) {
        tx.commit()?;
    }
    result.map(|result| result.0)
}

type SurfaceIdentity = (i64, i64, Option<i64>, String, i64);

// One admission predicate for point and set-based readers. Its original
// projection is retained for the point reader; EXISTS ignores that projection.
pub(super) fn admitted_surface_identity_sql(
    header: &str,
    blob: &str,
    epoch: &str,
    witness: &str,
) -> String {
    let current_generation = active_blob_generation_sql("b");
    format!(
        "SELECT b.generation,?4 AS source_facts_version,?3 AS go_source_version,
                             i.producer_epoch,m.publication_witness
                      FROM ({header}) admitted
                      JOIN blobs b ON b.id=admitted.id
                      JOIN blob_meta m ON m.blob_id=b.id
                      JOIN source_fact_manifests format_manifest ON format_manifest.blob_id=b.id
                      JOIN resolution_fragment_interiors i ON i.blob_id=b.id
                      JOIN resolution_producer_epochs active
                        ON active.lang=b.lang AND active.producer_epoch=i.producer_epoch
                      WHERE b.id={blob} AND {current_generation}
                        AND i.publication_state='complete'
                        AND i.producer_epoch={epoch}
                        AND m.publication_witness IS NOT NULL
                        AND m.source_facts_version=?4
                        AND format_manifest.structural_format_identity IS {witness}"
    )
}

fn admitted_surface_identity(
    conn: &Connection,
    blob_id: i64,
    oid: &str,
    generation: i64,
    description: &SurfaceDescription<'_>,
) -> rusqlite::Result<Option<SurfaceIdentity>> {
    let identity = {
        conn.prepare_cached(&admitted_surface_identity_sql(
            description.source_header,
            "?6",
            "?7",
            "?5",
        ))?
        .query_row(
            params![
                oid,
                generation,
                description.header_version,
                description.source_version,
                structural_format_identity(description.language)
                    .witness
                    .as_ref()
                    .map(|w| w.as_slice()),
                blob_id,
                resolution_bundle_epoch(description.language)
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    description.auxiliary_version,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?
    };
    Ok(identity)
}

#[cfg(test)]
pub(super) fn member_has_admitted_facts(conn: &Connection, blob_id: i64) -> rusqlite::Result<bool> {
    let Some((oid, generation, description)) = surface_input(conn, blob_id)? else {
        return Ok(false);
    };
    Ok(admitted_surface_identity(conn, blob_id, &oid, generation, &description)?.is_some())
}

pub(super) fn surface_set_current(
    conn: &Connection,
    blob_id: i64,
    language: &str,
) -> rusqlite::Result<bool> {
    let Some(description) = description(language) else {
        return Ok(true);
    };
    Ok(admitted_surface_fingerprint(conn, blob_id, &list_digest(description.relations))?.is_some())
}

/// Return a stored fingerprint only when the same read snapshot admits its
/// source format and the surface publication still matches that authority.
pub(super) fn admitted_surface_fingerprint(
    conn: &Connection,
    blob_id: i64,
    digest: &[u8; 32],
) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.prepare_cached(admitted_surface_fingerprint_sql())?
        .query_row(
            params![
                blob_id,
                digest,
                resolution_bundle_epoch(Language::Go),
                resolution_bundle_epoch(Language::Python),
                resolution_bundle_epoch(Language::Rust)
            ],
            |row| row.get(0),
        )
        .optional()
}

/// Read current surface fingerprints for a bounded group of blob IDs under
/// the same admission predicate as the single-blob reader.
pub(super) fn admitted_surface_fingerprints(
    conn: &Connection,
    blob_ids: &[i64],
    digest: &[u8; 32],
) -> rusqlite::Result<HashMap<i64, Vec<u8>>> {
    static SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        admitted_surface_sets_sql(
            "sets.blob_id,sets.fingerprint",
            "sets.blob_id IN (SELECT value FROM json_each(?1)) AND sets.list_digest=?2",
            Some(["?3", "?4", "?5"]),
        )
    });
    let mut result = HashMap::default();
    for chunk in blob_ids.chunks(256) {
        let ids = serde_json::to_string(chunk).expect("blob IDs are JSON integers");
        let mut statement = conn.prepare_cached(&SQL)?;
        let rows = statement.query_map(
            params![
                ids,
                digest,
                resolution_bundle_epoch(Language::Go),
                resolution_bundle_epoch(Language::Python),
                resolution_bundle_epoch(Language::Rust)
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        for row in rows {
            let (id, fingerprint) = row?;
            result.insert(id, fingerprint);
        }
    }
    Ok(result)
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct GoHierarchyPublication {
    pub published: usize,
    pub already_present: usize,
    pub refused: usize,
    pub skipped_by_cap: usize,
    pub busy: bool,
    pub cancelled: bool,
    pub writer_jobs: usize,
}

// The measured xcrypto writer cost was 161 ms for 15 published blobs; at that
// observed average, 32 attempts cost about 344 ms of writer CPU. Admission
// still scans the snapshot in chunks of 256 before this cap is applied.
#[cfg(any(test, feature = "test-support"))]
const GO_HIERARCHY_PUBLICATION_CAP: usize = 32;

#[cfg(any(test, feature = "test-support"))]
const GO_HIERARCHY_BLOBS_SQL: &str = "SELECT DISTINCT blobs.id, blobs.blob_oid, blobs.lang, blobs.parse_variant FROM main.workspace_file_versions files JOIN main.blobs blobs ON blobs.blob_oid=files.blob_oid AND blobs.lang=files.lang AND blobs.parse_variant=COALESCE(files.decision_digest,x'') WHERE files.workspace_id=?1 AND files.lang='go' AND files.generation=?2 AND files.input_kind='source' AND files.valid_from<=?3 AND (files.valid_until IS NULL OR files.valid_until>?3) ORDER BY blobs.id";

// Local declarations and unstructured anonymous interfaces can change the
// hierarchy without changing the captured facts. Share this guard between the
// reader census and writer transaction so those blobs retain OID fallback.
#[cfg(any(test, feature = "test-support"))]
const GO_HIERARCHY_REFUSED_SQL: &str = "SELECT ids.value FROM json_each(?1) AS ids WHERE EXISTS(
 SELECT 1 FROM main.source_go_type_declarations AS declaration
 WHERE declaration.blob_id=ids.value AND declaration.file_scope=0
 UNION ALL
 SELECT 1 FROM main.source_declarations AS declaration
 WHERE declaration.blob_id=ids.value AND declaration.lexical_kind='block_local_item'
 UNION ALL
 SELECT 1 FROM main.source_go_types AS ty
 WHERE ty.blob_id=ids.value AND ty.kind=13 AND ty.has_named_children=1
 AND (ty.text IS NULL OR length(ty.text)=0)
 AND NOT EXISTS(SELECT 1 FROM main.source_go_callables AS callable WHERE callable.blob_id=ty.blob_id AND callable.owner_type_id=ty.type_id)
 AND NOT EXISTS(SELECT 1 FROM main.source_go_embeddings AS embedding WHERE embedding.blob_id=ty.blob_id AND embedding.owner_type_id=ty.type_id))";

#[cfg(any(test, feature = "test-support"))]
fn go_hierarchy_refused_blobs(conn: &Connection, ids: &[i64]) -> rusqlite::Result<HashSet<i64>> {
    let mut refused = HashSet::default();
    for chunk in ids.chunks(256) {
        let values = serde_json::to_string(chunk).expect("blob IDs serialize");
        let mut statement = conn.prepare_cached(GO_HIERARCHY_REFUSED_SQL)?;
        for row in statement.query_map([values], |row| row.get(0))? {
            refused.insert(row?);
        }
    }
    Ok(refused)
}

#[cfg(any(test, feature = "test-support"))]
fn hierarchy_blob_key(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<super::BlobKey> {
    let oid: String = row.get(column)?;
    let oid = git2::Oid::from_str(&oid).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })?;
    Ok(super::BlobKey {
        oid,
        lang: row.get(column + 1)?,
        variant: row.get(column + 2)?,
    })
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static GO_HIERARCHY_CANCEL_AFTER_COMMIT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static GO_HIERARCHY_WRITER_JOBS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static GO_HIERARCHY_WRITER_CPU: std::cell::Cell<std::time::Duration> = const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

#[cfg(any(test, feature = "test-support"))]
pub fn create_go_hierarchy_translation_views(conn: &Connection) -> rusqlite::Result<()> {
    let digest = lower_hex_string(&list_digest(GO_HIERARCHY_RELATIONS));
    let current = current_surface_sql("sets", "blobs");
    conn.execute_batch(&format!(
        "DROP VIEW IF EXISTS temp.surface_go_hierarchy_dense;
         CREATE TEMP VIEW surface_go_hierarchy_dense AS
         SELECT sets.blob_id, ids.id_space, ids.surface_ordinal, ids.dense_id
         FROM main.surface_sets AS sets
         JOIN main.blobs AS blobs ON blobs.id=sets.blob_id
         JOIN main.surface_ids AS ids ON ids.set_id=sets.set_id
         WHERE sets.list_digest=x'{digest}' AND {current};"
    ))
}

#[cfg(any(test, feature = "test-support"))]
impl super::AnalyzerStore {
    pub fn go_hierarchy_writer_jobs_for_test(&self) -> usize {
        GO_HIERARCHY_WRITER_JOBS.get()
    }

    pub fn go_hierarchy_writer_cpu_for_test(&self) -> std::time::Duration {
        GO_HIERARCHY_WRITER_CPU.get()
    }

    pub fn ensure_go_hierarchy_sets(
        &self,
        snapshot: &brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> crate::analyzer::store::Result<GoHierarchyPublication> {
        let mut outcome = GoHierarchyPublication::default();
        if !go_hierarchy_trial_enabled() {
            return Ok(outcome);
        }
        let mut missing = {
            let snapshots = [(snapshot.lang.clone(), snapshot.clone())]
                .into_iter()
                .collect();
            let mut conn = self.revision_read(&snapshots)?;
            conn.with_read_transaction(|tx| {
                let mut stmt = tx.prepare_cached(GO_HIERARCHY_BLOBS_SQL)?;
                let blobs: Vec<(i64, super::BlobKey)> = stmt
                    .query_map(
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.get(),
                            snapshot.revision
                        ],
                        |row| Ok((row.get(0)?, hierarchy_blob_key(row, 1)?)),
                    )?
                    .collect::<rusqlite::Result<_>>()?;
                let ids: Vec<_> = blobs.iter().map(|(id, _)| *id).collect();
                let present =
                    admitted_surface_fingerprints(tx, &ids, &list_digest(GO_HIERARCHY_RELATIONS))?;
                outcome.already_present = present.len();
                let missing_blobs: Vec<_> = blobs
                    .into_iter()
                    .filter(|(id, _)| !present.contains_key(id))
                    .collect();
                let missing_ids: Vec<_> = missing_blobs.iter().map(|(id, _)| *id).collect();
                let primary =
                    admitted_surface_fingerprints(tx, &missing_ids, &list_digest(GO_RELATIONS))?;
                let eligible: Vec<_> = missing_blobs
                    .into_iter()
                    .filter(|(id, _)| primary.contains_key(id))
                    .collect();
                let eligible_ids: Vec<_> = eligible.iter().map(|(id, _)| *id).collect();
                let refused = go_hierarchy_refused_blobs(tx, &eligible_ids)?;
                outcome.refused = refused.len();
                Ok(eligible
                    .into_iter()
                    .filter(|(id, _)| !refused.contains(id))
                    .collect::<Vec<_>>())
            })?
        };
        if cancellation.is_cancelled() {
            outcome.cancelled = true;
            return Ok(outcome);
        }
        if missing.is_empty() || brokk_bifrost_core::attribution::store_writes_forbidden() {
            return Ok(outcome);
        }
        outcome.skipped_by_cap = missing.len().saturating_sub(GO_HIERARCHY_PUBLICATION_CAP);
        missing.truncate(GO_HIERARCHY_PUBLICATION_CAP);
        if cancellation.is_cancelled() {
            outcome.cancelled = true;
            return Ok(outcome);
        }
        let token = cancellation.clone();
        let cancel_after_commit = GO_HIERARCHY_CANCEL_AFTER_COMMIT.replace(false);
        outcome.writer_jobs = 1;
        GO_HIERARCHY_WRITER_JOBS.set(GO_HIERARCHY_WRITER_JOBS.get() + 1);
        let (result, cpu) = self.conn.execute(move |conn| {
            let started = brokk_bifrost_core::profiling::thread_cpu_time();
            let prior: i64 = conn.query_row("PRAGMA busy_timeout", [], |r| r.get(0))?;
            conn.busy_timeout(std::time::Duration::ZERO)?;
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> rusqlite::Result<GoHierarchyPublication> {
                    let mut result = outcome;
                    for (id, key) in missing {
                        if token.is_cancelled() {
                            result.cancelled = true;
                            break;
                        }
                        let attempted = (|| -> rusqlite::Result<Option<bool>> {
                            let tx =
                                conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                            let current = tx
                                .query_row(
                                    "SELECT blob_oid, lang, parse_variant FROM blobs WHERE id=?1",
                                    [id],
                                    |row| hierarchy_blob_key(row, 0),
                                )
                                .optional()?;
                            if current.as_ref() != Some(&key) {
                                return Ok(None);
                            }
                            let published = ensure_go_hierarchy_set_tx(&tx, id)?.is_some();
                            if token.is_cancelled() {
                                return Ok(None);
                            }
                            tx.commit()?;
                            if published && cancel_after_commit {
                                token.cancel();
                            }
                            Ok(Some(published))
                        })();
                        match attempted {
                            Ok(Some(true)) => {
                                result.published += 1;
                            }
                            Ok(Some(false)) => result.refused += 1,
                            Ok(None) => {}
                            Err(rusqlite::Error::SqliteFailure(error, _))
                                if matches!(
                                    error.code,
                                    rusqlite::ErrorCode::DatabaseBusy
                                        | rusqlite::ErrorCode::DatabaseLocked
                                        | rusqlite::ErrorCode::ReadOnly
                                ) =>
                            {
                                result.busy = true;
                                break;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    result.cancelled |= token.is_cancelled();
                    Ok(result)
                },
            ));
            let restored = conn.busy_timeout(std::time::Duration::from_millis(prior as u64));
            let result = match result {
                Ok(result) => {
                    restored?;
                    result
                }
                Err(panic) => {
                    if let Err(error) = restored {
                        eprintln!("failed to restore writer busy timeout after panic: {error}");
                    }
                    std::panic::resume_unwind(panic)
                }
            };
            Ok::<_, rusqlite::Error>((
                result,
                brokk_bifrost_core::profiling::thread_cpu_time() - started,
            ))
        })?;
        GO_HIERARCHY_WRITER_CPU.set(GO_HIERARCHY_WRITER_CPU.get() + cpu);
        Ok(result?)
    }
}

pub(super) fn admitted_surface_fingerprint_sql() -> &'static str {
    // Bind producer epochs on each call so test-only epoch overrides and their
    // restoration do not freeze an obsolete authority in the static SQL.
    static SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        admitted_surface_sets_sql(
            "sets.fingerprint",
            "sets.blob_id=?1 AND sets.list_digest=?2",
            Some(["?3", "?4", "?5"]),
        )
    });
    SQL.as_str()
}

/// Fingerprint one blob. Its projection rows are staged only to be read, so
/// they are evicted again afterwards (success or refusal) unless the blob
/// belongs to the operation's published set; the rows an operation published
/// stay, and at most one transient blob is resident beyond them.
fn compute_surface_input_tx(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
    oid: &str,
    generation: i64,
    description: SurfaceDescription<'_>,
    identity_digests: &mut HashMap<i64, Vec<u8>>,
) -> rusqlite::Result<(Option<[u8; 32]>, super::PersistedMutationCost)> {
    let relations = description.relations;
    let result =
        stage_and_fingerprint_tx(tx, blob_id, oid, generation, description, identity_digests);
    evict_transient_blob(tx, relations, blob_id)?;
    result
}

fn encode_surface_row(row: Vec<Value>) -> Vec<u8> {
    let mut bytes = Vec::new();
    for v in row {
        match v {
            Value::Null => bytes.push(0),
            Value::Integer(n) => {
                bytes.push(1);
                bytes.extend(n.to_be_bytes());
            }
            Value::Real(n) => {
                bytes.push(2);
                bytes.extend(n.to_bits().to_be_bytes());
            }
            Value::Text(s) => {
                bytes.push(3);
                bytes.extend((s.len() as u64).to_be_bytes());
                bytes.extend(s.as_bytes());
            }
            Value::Blob(b) => {
                bytes.push(4);
                bytes.extend((b.len() as u64).to_be_bytes());
                bytes.extend(b);
            }
        }
    }
    bytes
}

// Keep the module-scope view on the one edited blob. Its rows are used
// only in this per-file proof, so a transient index adds no access path.
fn spelling_edit_module_scopes(query: &str) -> String {
    query
        .replace(
            "main.rust_module_scopes AS module",
            "(SELECT * FROM main.rust_module_scopes WHERE blob_id=?1) AS module",
        )
        .replace("ON module.blob_id=", "ON +module.blob_id=")
}

// The placed input is restricted to ?1. Retaining the blob key on the
// LEFT JOIN lets SQLite seek the persisted module while preserving missing rows.
fn spelling_edit_import_owners(query: &str) -> String {
    spelling_edit_module_scopes(query)
        .replace("ON +module.blob_id=placed.blob_id AND module.ordinal=placed.module_scope",
                 "ON import_module.blob_id=?1 AND import_module.blob_id=placed.blob_id AND import_module.ordinal=placed.module_scope")
        .replace("main.source_rust_module_scopes AS module", "main.source_rust_module_scopes AS import_module")
        .replace("placed.owner_scope=module.resolution_scope", "placed.owner_scope=import_module.resolution_scope")
}

// Only terminal spellings may change. Qualifiers and explicit aliases
// establish routes that unchanged files can name, so keep them exact.
fn spelling_edit_column(relation: &str, column: &str) -> Option<&'static str> {
    match (relation, column) {
        ("surface_rust_source_declarations", "lexical_identifier")
        | ("surface_rust_lexical_declarations", "spelling")
        | ("surface_rust_units", "identifier" | "exact_fqn")
        | ("surface_rust_resolution_inherent_implementations", "terminal_spelling")
        | ("surface_rust_resolution_rust_structural_trait_impls", "trait_terminal_spelling")
        | ("surface_rust_resolution_trait_implementations", "terminal_spelling") => Some("1"),
        ("surface_rust_source_imports", "identifier") => {
            Some("NOT b.is_wildcard AND b.path_kind IS NOT 'extern_crate'")
        }
        ("surface_rust_source_rust_import_targets", "imported_name") => {
            Some("NOT b.is_glob AND NOT b.is_extern_crate")
        }
        ("surface_rust_source_rust_import_targets", "bound_name") => Some(
            "NOT b.is_glob AND NOT b.is_extern_crate AND b.bound_name IS b.imported_name
             AND NOT EXISTS(SELECT 1 FROM main.source_imports imported
                WHERE imported.blob_id=b.blob_id AND imported.import_id=b.source_import_id
                  AND imported.alias IS NOT NULL)",
        ),
        ("surface_rust_source_import_segments", "segment") => Some(
            "EXISTS(SELECT 1 FROM main.source_imports imported
                WHERE imported.blob_id=b.blob_id AND imported.import_id=b.import_id
                  AND NOT imported.is_wildcard AND imported.path_kind IS NOT 'extern_crate'
                  AND imported.identifier=b.segment)
             AND NOT EXISTS(SELECT 1 FROM main.source_import_segments following
                WHERE following.blob_id=b.blob_id AND following.import_id=b.import_id
                  AND following.ordinal>b.ordinal)",
        ),
        _ => None,
    }
}

type SpellingEditColumn = (&'static str, ColumnKind, Option<&'static str>);

fn spelling_edit_relation_query(relation: &Relation) -> (String, Vec<SpellingEditColumn>, usize) {
    let (space, owner) = relation.membership.parts();
    let mut projections = vec!["owner.surface_ordinal".to_owned()];
    let columns: Vec<_> = relation
        .columns
        .iter()
        .filter(|(_, kind)| !matches!(kind, ColumnKind::Excluded))
        .map(|&(column, kind)| (column, kind, spelling_edit_column(relation.name, column)))
        .collect();
    for &(column, kind, spelling) in &columns {
        match kind {
            ColumnKind::Excluded => unreachable!("excluded columns have no projection"),
            ColumnKind::Ref(space) => projections.push(format!(
                "CASE WHEN b.{column}<0 THEN b.{column} ELSE
                 (SELECT surface_ordinal FROM main.surface_ids WHERE set_id=?2
                   AND id_space={space} AND dense_id=b.{column}) END"
            )),
            ColumnKind::IdentityRef => {
                projections.push(format!(
                    "(SELECT CASE WHEN spelling IN (?3,?4) THEN json_array(semantic_language,namespace)
                       ELSE id END FROM main.resolution_identities WHERE id=b.{column})"
                ));
                projections.push(format!(
                    "EXISTS(SELECT 1 FROM main.resolution_identities
                       WHERE id=b.{column} AND spelling=?4)"
                ));
            }
            ColumnKind::Value => {
                projections.push(format!("b.{column}"));
                if let Some(predicate) = spelling {
                    projections.push(format!("CASE WHEN {predicate} THEN 1 ELSE 0 END"));
                }
            }
        }
    }
    let (prefix, source) = match relation.source {
        RelationSource::Materialized(query) => {
            let declarations = include_str!("surface_rust_lexical_declarations.sql");
            let owners = include_str!("surface_rust_declaration_owners.sql").replace(
                "temp.surface_rust_lexical_declarations_source",
                "rename_lexical_declarations",
            );
            let owners = spelling_edit_module_scopes(&owners);
            let imports =
                spelling_edit_import_owners(include_str!("surface_rust_import_owners.sql"));
            let query = query
                .replace(
                    "temp.surface_rust_lexical_declarations_source",
                    "rename_lexical_declarations",
                )
                .replace(
                    "temp.surface_rust_declaration_owners_source",
                    "rename_declaration_owners",
                )
                .replace(
                    "temp.surface_rust_import_owners_source",
                    "rename_import_owners",
                );
            // The file-local parent CTE has no persistent index. Keep the
            // durable node join keyed and avoid transient automatic indexes.
            let query = if relation.name == "surface_rust_lexical_owners" {
                query.replace(
                    "parents.blob_id=owners.blob_id AND parents.scope=owners.scope",
                    "+parents.blob_id=owners.blob_id AND +parents.scope=owners.scope",
                )
            } else {
                query
            };
            let query = if relation.name == "surface_rust_import_owners" {
                spelling_edit_import_owners(&query)
            } else if query.contains("main.rust_module_scopes AS module") {
                spelling_edit_module_scopes(&query)
            } else {
                query
            };
            (
                format!(
                    "WITH rename_lexical_declarations AS ({declarations}),
                rename_declaration_owners AS ({owners}), rename_import_owners AS ({imports})"
                ),
                format!("({query})"),
            )
        }
        _ => (String::new(), relation.source.sql_source(relation.name)),
    };
    let parameters = if relation
        .columns
        .iter()
        .any(|(_, k)| matches!(k, ColumnKind::IdentityRef))
    {
        4
    } else {
        2
    };
    // Computational relations already bind their fragment inside the
    // CTE. Do not provoke an automatic index on that file-local result.
    let blob = if matches!(relation.source, RelationSource::Materialized(_)) {
        "+b.blob_id"
    } else {
        "b.blob_id"
    };
    let sql = format!(
        "{prefix} SELECT {} FROM {source} b
         CROSS JOIN main.surface_ids owner ON owner.set_id=?2 AND owner.id_space={space}
         AND owner.dense_id=b.{owner} WHERE {blob}=?1",
        projections.join(",")
    );
    (sql, columns, parameters)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn spelling_edit_relation_sql(name: &str) -> String {
    let relation = RUST_RELATIONS.iter().find(|r| r.name == name).unwrap();
    spelling_edit_relation_query(relation).0
}

// Use the producer's surface vocabulary and stable coordinates. Compare typed
// rows as multisets, including ownership and cfg facts and duplicate imports.
pub(super) fn rust_surface_is_spelling_edit(
    conn: &Connection,
    base: i64,
    replacement: i64,
    names: &[String; 2],
) -> rusqlite::Result<bool> {
    let [old_name, new_name] = names;
    let digest = list_digest(RUST_RELATIONS);
    let current = current_surface_sql("sets", "blob");
    let sql = format!(
        "SELECT sets.set_id FROM main.surface_sets sets JOIN main.blobs blob ON blob.id=sets.blob_id WHERE sets.blob_id=?1 AND sets.list_digest=?2 AND {current}"
    );
    let read_set = |blob| {
        conn.prepare_cached(&sql)?
            .query_row(params![blob, digest], |r| r.get::<_, i64>(0))
            .optional()
    };
    let (Some(base_set), Some(replacement_set)) = (read_set(base)?, read_set(replacement)?) else {
        return Ok(false);
    };
    // The available macro facts are evidence of routing, not a proof that an
    // edit preserves the transcriber. Leave changed macro files open.
    for blob in [base, replacement] {
        if conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM main.source_rust_macro_definitions WHERE blob_id=?1)
                 OR EXISTS(SELECT 1 FROM main.source_rust_item_macro_expansions WHERE blob_id=?1)",
            )?
            .query_row([blob], |r| r.get::<_, bool>(0))?
        {
            return Ok(false);
        }
    }
    for relation in RUST_RELATIONS {
        let (sql, columns, parameters) = spelling_edit_relation_query(relation);
        let mut query = conn.prepare_cached(&sql)?;
        // Require the new spelling to be absent from every editable base slot.
        // Folding the replacement's new spelling back to the old one then
        // allows unchanged old spellings without admitting a swap or collision.
        let mut read =
            |blob: i64, set: i64, is_base: bool| -> rusqlite::Result<Option<Vec<Vec<u8>>>> {
                let args = [
                    Value::Integer(blob),
                    Value::Integer(set),
                    Value::Text(old_name.clone()),
                    Value::Text(new_name.clone()),
                ];
                let mut rows = query.query(rusqlite::params_from_iter(&args[..parameters]))?;
                let mut encoded = Vec::new();
                while let Some(row) = rows.next()? {
                    let mut values = vec![row.get::<_, Value>(0)?];
                    let mut has_new_spelling = false;
                    let mut index = 1;
                    for &(column, kind, spelling) in &columns {
                        let mut normalized = row.get::<_, Value>(index)?;
                        index += 1;
                        if matches!(kind, ColumnKind::IdentityRef) {
                            has_new_spelling |= row.get::<_, bool>(index)?;
                            index += 1;
                        } else if spelling.is_some() {
                            let may_rename = row.get::<_, bool>(index)?;
                            index += 1;
                            if may_rename && let Value::Text(text) = &mut normalized {
                                if column == "exact_fqn" {
                                    // This is the stored CodeUnit name, not source syntax.
                                    *text = text
                                        .split('.')
                                        .map(|part| {
                                            if part == new_name.as_str() {
                                                has_new_spelling = true;
                                                old_name.as_str()
                                            } else {
                                                part
                                            }
                                        })
                                        .collect::<Vec<_>>()
                                        .join(".");
                                } else if text.as_str() == new_name.as_str() {
                                    has_new_spelling = true;
                                    text.clone_from(old_name);
                                }
                            }
                        }
                        values.push(normalized);
                    }
                    if is_base && has_new_spelling {
                        return Ok(None);
                    }
                    encoded.push(encode_surface_row(values));
                }
                encoded.sort_unstable();
                Ok(Some(encoded))
            };
        let Some(base_rows) = read(base, base_set, true)? else {
            return Ok(false);
        };
        if Some(base_rows) != read(replacement, replacement_set, false)? {
            return Ok(false);
        }
    }
    Ok(true)
}
pub(super) fn seed_query_sql(r: &Relation) -> String {
    let (_, owner) = r.membership.parts();
    let cols = r
        .columns
        .iter()
        .map(|(c, _)| format!("b.{c}"))
        .collect::<Vec<_>>()
        .join(",");
    let seed = r.seed.unwrap_or("0");
    format!(
        "SELECT b.{owner}, ({seed}), {cols} FROM {} b WHERE b.blob_id=?1",
        r.source.sql_source(r.name)
    )
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn relation_materialized_sql(relations: &[Relation], name: &str) -> &'static str {
    match relations
        .iter()
        .find(|relation| relation.name == name)
        .unwrap()
        .source
    {
        RelationSource::Materialized(sql) => sql,
        _ => panic!("surface relation {name} is not materialized"),
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn relation_seed_query_sql(relations: &[Relation], name: &str) -> String {
    let relation = relations
        .iter()
        .find(|relation| relation.name == name)
        .unwrap_or_else(|| panic!("no surface relation named {name}"));
    seed_query_sql(relation)
}

use brokk_bifrost_core::hash::{HashMap, HashSet};

#[cfg(any(test, feature = "test-support"))]
pub(super) struct SurfaceOwnerPlanPin {
    pub name: String,
    pub sql: String,
    #[cfg(test)]
    pub owner: &'static str,
    pub width: usize,
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn surface_owner_plan_pins() -> Vec<SurfaceOwnerPlanPin> {
    let mut pins = Vec::new();
    let mut owners = BTreeSet::new();
    for relations in [
        RUST_RELATIONS,
        GO_RELATIONS,
        GO_HIERARCHY_RELATIONS,
        PYTHON_RELATIONS,
    ] {
        let language = description(relations[0].language).unwrap().language;
        for r in relations {
            if can_demand_load_by_owner(r) {
                for width in super::row_batch::ROWS_PER_STATEMENT {
                    pins.push(SurfaceOwnerPlanPin {
                        name: format!("surface_demand_{}_{width}", r.name),
                        sql: demand_query_sql(r, width),
                        #[cfg(test)]
                        owner: r.membership.parts().1,
                        width,
                    });
                }
            }
            for (_, kind) in r.columns {
                if let ColumnKind::Ref(space) = kind {
                    owners.extend(ref_owners(language, *space));
                }
            }
        }
    }
    for &(table, column) in owners {
        if !is_high_cardinality_owner_table(table, column) {
            continue;
        }
        for width in super::row_batch::ROWS_PER_STATEMENT {
            pins.push(SurfaceOwnerPlanPin {
                name: format!("surface_ref_owner_{table}_{column}_{width}"),
                sql: owner_query_sql(table, column, width),
                #[cfg(test)]
                owner: column,
                width,
            });
        }
    }
    pins.push(SurfaceOwnerPlanPin {
        name: "surface_ref_owner_source_occurrence_arenas_count".to_owned(),
        sql: SOURCE_OCCURRENCE_COUNT_SQL.to_owned(),
        #[cfg(test)]
        owner: "blob_id",
        width: 0,
    });
    pins
}

const SOURCE_OCCURRENCE_COUNT_SQL: &str =
    "SELECT json_array_length(spans) FROM main.source_occurrence_arenas WHERE blob_id=?1";

const SURFACE_IDENTITY_DIGEST_CACHE_CAP: usize = 16_384;

fn is_high_cardinality_owner_table(table: &str, column: &str) -> bool {
    matches!(
        (table, column),
        ("resolution_semantic_catalog", "local_key")
            | ("resolution_semantic_sites", "source_site")
            | ("resolution_gap_reasons", "site")
            | ("resolution_sites", "site")
            | ("resolution_binding_events", "event")
    )
}

fn can_demand_load_by_owner(r: &Relation) -> bool {
    r.seed.is_none()
        && matches!(r.source, RelationSource::Table(table)
            if is_high_cardinality_owner_table(table, r.membership.parts().1))
}

fn owner_predicate(column: &str, count: usize) -> String {
    if count == 1 {
        format!("{column}=?2")
    } else {
        format!(
            "{column} IN ({})",
            (2..=count + 1)
                .map(|n| format!("?{n}"))
                .collect::<Vec<_>>()
                .join(",")
        )
    }
}

fn demand_query_sql(r: &Relation, count: usize) -> String {
    format!(
        "{} AND {}",
        seed_query_sql(r),
        owner_predicate(&format!("b.{}", r.membership.parts().1), count)
    )
}

fn owner_query_sql(table: &str, column: &str, count: usize) -> String {
    format!(
        "SELECT {column} FROM main.{table} WHERE blob_id=?1 AND {}",
        owner_predicate(column, count)
    )
}

fn for_owner_chunks(
    ids: &[i64],
    mut visit: impl FnMut(&[i64]) -> rusqlite::Result<()>,
) -> rusqlite::Result<()> {
    let mut rest = ids;
    for width in super::row_batch::ROWS_PER_STATEMENT {
        let mut chunks = rest.chunks_exact(width);
        for chunk in chunks.by_ref() {
            visit(chunk)?;
        }
        rest = chunks.remainder();
    }
    Ok(())
}

#[derive(Default)]
struct SurfaceOwnerVerification {
    verified_owners: HashMap<u32, HashSet<i64>>,
    loaded_full_owners: HashSet<(u32, &'static str, &'static str)>,
    occurrence_count: Option<Option<i64>>,
}

fn verify_surface_refs(
    tx: &Transaction<'_>,
    blob_id: i64,
    language: Language,
    pending: &[(u32, i64)],
    relations: &[Relation],
    rows: &[Vec<(i64, Vec<Value>)>],
    verification: &mut SurfaceOwnerVerification,
) -> rusqlite::Result<()> {
    let SurfaceOwnerVerification {
        verified_owners: verified,
        loaded_full_owners,
        occurrence_count,
    } = verification;
    let mut candidates: BTreeMap<u32, BTreeSet<i64>> = BTreeMap::new();
    for &(space, id) in pending {
        if !verified
            .get(&space)
            .is_some_and(|owners| owners.contains(&id))
        {
            candidates.entry(space).or_default().insert(id);
        }
    }
    for (space, candidates) in candidates {
        let found = verified.entry(space).or_default();
        let owners = ref_owners(language, space);
        for &(table, column) in owners {
            let remaining = candidates
                .iter()
                .copied()
                .filter(|id| !found.contains(id))
                .collect::<Vec<_>>();
            if remaining.is_empty() {
                break;
            }
            if !is_high_cardinality_owner_table(table, column) {
                if let Some(index) = relations.iter().position(|r| {
                    !can_demand_load_by_owner(r)
                        && matches!(r.source, RelationSource::Table(source) if source == table)
                        && r.membership.parts().1 == column
                }) {
                    if loaded_full_owners.insert((space, table, column)) {
                        found.extend(rows[index].iter().map(|(owner, _)| *owner));
                    }
                    continue;
                }
                if (table, column) == ("source_occurrences", "occurrence_id") {
                    let count = match *occurrence_count {
                        Some(count) => count,
                        None => {
                            let arena_backed = tx.prepare_cached(
                                "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='view' AND name='source_occurrences') AND EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='source_occurrence_arenas')"
                            )?.query_row([], |row| row.get::<_, bool>(0))?;
                            let count = if arena_backed {
                                Some(
                                    tx.prepare_cached(SOURCE_OCCURRENCE_COUNT_SQL)?
                                        .query_row([blob_id], |row| row.get::<_, i64>(0))
                                        .optional()?
                                        .unwrap_or(0),
                                )
                            } else {
                                None
                            };
                            *occurrence_count = Some(count);
                            count
                        }
                    };
                    if let Some(count) = count {
                        found.extend(remaining.into_iter().filter(|&id| id >= 0 && id < count));
                        continue;
                    }
                }
                if loaded_full_owners.insert((space, table, column)) {
                    let sql = format!(
                        "SELECT {column} FROM main.{table} WHERE blob_id=?1 AND {column} IS NOT NULL"
                    );
                    found.extend(
                        tx.prepare_cached(&sql)?
                            .query_map([blob_id], |row| row.get::<_, i64>(0))?
                            .collect::<rusqlite::Result<Vec<_>>>()?,
                    );
                }
                continue;
            }
            for_owner_chunks(&remaining, |chunk| {
                let mut statement =
                    tx.prepare_cached(&owner_query_sql(table, column, chunk.len()))?;
                found.extend(
                    statement
                        .query_map(
                            rusqlite::params_from_iter(
                                std::iter::once(blob_id).chain(chunk.iter().copied()),
                            ),
                            |row| row.get::<_, i64>(0),
                        )?
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                );
                Ok(())
            })?;
        }
    }
    Ok(())
}

fn stage_and_fingerprint_tx(
    tx: &rusqlite::Transaction<'_>,
    blob_id: i64,
    oid: &str,
    generation: i64,
    description: SurfaceDescription<'_>,
    identity_digests: &mut HashMap<i64, Vec<u8>>,
) -> rusqlite::Result<(Option<[u8; 32]>, super::PersistedMutationCost)> {
    let relations = description.relations;
    let identity = admitted_surface_identity(tx, blob_id, oid, generation, &description)?;
    let Some((generation, facts, go, epoch, witness)) = identity else {
        tx.prepare_cached("DELETE FROM surface_sets WHERE blob_id=?1")?
            .execute([blob_id])?;
        return Ok((None, super::PersistedMutationCost::default()));
    };
    let digest = list_digest(relations);
    // Retire every list of stale facts; matching lists belong to other binaries
    // and must survive. The immediate transaction serializes concurrent writers.
    tx.prepare_cached(
        "DELETE FROM surface_sets WHERE blob_id=?1 AND (generation<>?2 OR source_facts_version<>?3 OR go_source_version IS NOT ?4 OR producer_epoch<>?5 OR publication_witness<>?6)",
    )?
    .execute(params![blob_id,generation,facts,go,epoch,witness])?;
    if let Some(fingerprint) = tx
        .prepare_cached("SELECT fingerprint FROM surface_sets WHERE blob_id=?1 AND list_digest=?2")?
        .query_row(params![blob_id, digest], |row| row.get::<_, Vec<u8>>(0))
        .optional()?
    {
        let fingerprint = fingerprint
            .try_into()
            .expect("surface_sets constrains fingerprints to 32 bytes");
        return Ok((Some(fingerprint), super::PersistedMutationCost::default()));
    }
    if let Err(error) = publish_materialized_sources(tx, relations, &[blob_id]) {
        if is_refusal(&error) {
            tx.prepare_cached("DELETE FROM surface_sets WHERE blob_id=?1")?
                .execute([blob_id])?;
        }
        return Err(error);
    }
    #[cfg(any(debug_assertions, test))]
    assert_eq!(
        tx.prepare_cached("SELECT generation FROM main.blobs WHERE id=?1")?
            .query_row([blob_id], |row| row.get::<_, i64>(0))?,
        generation
    );
    let mut ids: BTreeMap<u32, BTreeSet<i64>> = BTreeMap::new();
    let mut frontier: BTreeMap<u32, Vec<i64>> = BTreeMap::new();
    let mut rows = Vec::new();
    for r in relations {
        let (space, _) = r.membership.parts();
        let mut values = Vec::new();
        if !can_demand_load_by_owner(r) {
            let mut stmt = tx.prepare_cached(&seed_query_sql(r))?;
            let mut query = stmt.query([blob_id])?;
            while let Some(row) = query.next()? {
                let owner = row.get::<_, i64>(0)?;
                if row.get::<_, bool>(1)? && ids.entry(space).or_default().insert(owner) {
                    frontier.entry(space).or_default().push(owner);
                }
                values.push((
                    owner,
                    (0..r.columns.len())
                        .map(|i| row.get::<_, Value>(i + 2))
                        .collect::<rusqlite::Result<Vec<_>>>()?,
                ));
            }
        }
        rows.push(values);
    }
    let mut verification = SurfaceOwnerVerification::default();
    while !frontier.is_empty() {
        let mut wave = std::mem::take(&mut frontier);
        for owners in wave.values_mut() {
            owners.sort_unstable();
        }
        let mut pending_refs = Vec::new();
        for (r, rows) in relations.iter().zip(&mut rows) {
            let Some(new_owners) = wave.get(&r.membership.parts().0) else {
                continue;
            };
            let first = rows.len();
            if can_demand_load_by_owner(r) {
                for_owner_chunks(new_owners, |chunk| {
                    let mut statement = tx.prepare_cached(&demand_query_sql(r, chunk.len()))?;
                    rows.extend(
                        statement
                            .query_map(
                                rusqlite::params_from_iter(
                                    std::iter::once(blob_id).chain(chunk.iter().copied()),
                                ),
                                |row| {
                                    Ok((
                                        row.get::<_, i64>(0)?,
                                        (0..r.columns.len())
                                            .map(|i| row.get::<_, Value>(i + 2))
                                            .collect::<rusqlite::Result<Vec<_>>>()?,
                                    ))
                                },
                            )?
                            .collect::<rusqlite::Result<Vec<_>>>()?,
                    );
                    Ok(())
                })?;
            }
            let admitted = if can_demand_load_by_owner(r) {
                &rows[first..]
            } else {
                &rows[..]
            };
            for (owner, values) in admitted {
                if new_owners.binary_search(owner).is_err() {
                    continue;
                }
                for ((_, kind), value) in r.columns.iter().zip(values) {
                    if let (ColumnKind::Ref(space), Value::Integer(id)) = (kind, value)
                        && *id >= 0
                    {
                        pending_refs.push((*space, *id));
                    }
                }
            }
        }
        verify_surface_refs(
            tx,
            blob_id,
            description.language,
            &pending_refs,
            relations,
            &rows,
            &mut verification,
        )?;
        for (space, id) in pending_refs {
            if !verification
                .verified_owners
                .get(&space)
                .is_some_and(|owners| owners.contains(&id))
            {
                tx.prepare_cached("DELETE FROM surface_sets WHERE blob_id=?1")?
                    .execute([blob_id])?;
                return Err(rusqlite::Error::UserFunctionError(Box::new(
                    DanglingSurfaceRef {
                        blob_id,
                        id_space: space,
                        dense_id: id,
                    },
                )));
            }
            if ids.entry(space).or_default().insert(id) {
                frontier.entry(space).or_default().push(id);
            }
        }
    }
    // Trait relation identities are allocated in the semantic catalog. Rank
    // them after the ordinary space-1 facts, by surviving impl occurrence.
    let mut relations_by_site = BTreeMap::<_, BTreeSet<_>>::new();
    let mut relation_sites = BTreeMap::new();
    let refuse_relation_owner = || {
        tx.prepare_cached("DELETE FROM surface_sets WHERE blob_id=?1")?
            .execute([blob_id])?;
        Err(rusqlite::Error::UserFunctionError(Box::new(
            UnknownSurfaceOwner {
                relation: "surface_rust_resolution_trait_implementations",
                blob_id,
            },
        )))
    };
    for (relation, rows) in relations.iter().zip(&rows) {
        if !matches!(
            relation.name,
            "surface_rust_resolution_rust_structural_trait_impls"
                | "surface_rust_resolution_trait_implementations"
        ) {
            continue;
        }
        for (key, values) in rows {
            // Both projections use impl_site as their second column.
            let Value::Integer(site) = values[1] else {
                unreachable!("trait impl projection has a mandatory impl site");
            };
            if relation_sites
                .insert(*key, site)
                .is_some_and(|old| old != site)
            {
                return refuse_relation_owner();
            }
            relations_by_site.entry(site).or_default().insert(*key);
        }
    }
    let mut ranks: HashMap<_, _> = ids
        .iter()
        .flat_map(|(s, ids)| {
            let relation_sites = &relation_sites;
            ids.iter()
                .filter(move |id| *s != 1 || !relation_sites.contains_key(*id))
                .enumerate()
                .map(move |(rank, id)| ((*s, *id), rank as i64))
        })
        .collect();
    let mut rank = ids.get(&1).map_or(0, BTreeSet::len) - relation_sites.len();
    for keys in relations_by_site.into_values() {
        if keys.len() == 1 {
            let key = keys.into_iter().next().expect("one relation at this site");
            ranks.insert((1, key), rank as i64);
            rank += 1;
            continue;
        }
        // Lowering persists a fragment-local digest of the producer's replay
        // relation ID. The catalog's dense key depends on unrelated identities.
        let mut replay = BTreeMap::new();
        let mut identity = tx.prepare_cached(
            "SELECT identity_digest FROM resolution_semantic_catalog
             WHERE blob_id=?1 AND local_key=?2",
        )?;
        for key in keys {
            let Some(discriminator) = identity
                .query_row(params![blob_id, key], |row| {
                    row.get::<_, Option<Vec<u8>>>(0)
                })
                .optional()?
                .flatten()
            else {
                return refuse_relation_owner();
            };
            if replay.insert(discriminator, key).is_some() {
                return refuse_relation_owner();
            }
        }
        for key in replay.into_values() {
            ranks.insert((1, key), rank as i64);
            rank += 1;
        }
    }
    let mut h = CanonicalHasher::new(b"bifrost-surface-fingerprint:v1");
    h.value(&digest);
    for (r, rows) in relations.iter().zip(&rows) {
        h.value(r.name.as_bytes());
        let (space, _) = r.membership.parts();
        let mut canonical = Vec::new();
        for (owner, values) in rows {
            let Some(rank) = ranks.get(&(space, *owner)) else {
                continue;
            };
            let mut translated = vec![Value::Integer(*rank)];
            for ((_, kind), value) in r.columns.iter().zip(values) {
                match (kind, value) {
                    (ColumnKind::Excluded, _) => {}
                    (ColumnKind::Ref(s), Value::Integer(id)) if *id >= 0 => {
                        let rank = ranks
                            .get(&(*s, *id))
                            .expect("every surface Ref resolves after closure");
                        translated.push(Value::Integer(i64::from(*s)));
                        translated.push(Value::Integer(*rank));
                    }
                    (ColumnKind::IdentityRef, Value::Integer(id)) => {
                        let digest = if let Some(digest) = identity_digests.get(id) {
                            digest.clone()
                        } else {
                            let digest = tx
                                .prepare_cached(
                                    "SELECT identity_digest FROM resolution_identities WHERE id=?1",
                                )?
                                .query_row([id], |row| row.get::<_, Vec<u8>>(0))?;
                            if identity_digests.len() < SURFACE_IDENTITY_DIGEST_CACHE_CAP {
                                identity_digests.insert(*id, digest.clone());
                            }
                            digest
                        };
                        translated.push(Value::Blob(digest));
                    }
                    _ => translated.push(value.clone()),
                }
            }
            canonical.push(translated);
        }
        // Member rows have no own ID: owner rank then the full typed row gives a
        // deterministic multiset order, keeping duplicate rows in the fingerprint.
        let mut encoded = canonical
            .into_iter()
            .map(encode_surface_row)
            .collect::<Vec<_>>();
        encoded.sort();
        h.value(&(encoded.len() as u64).to_be_bytes());
        for row in encoded {
            hash_value(&mut h, &Value::Blob(row));
        }
    }
    let fingerprint = h.finish();
    tx.prepare_cached("INSERT INTO surface_sets(blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?
        .execute(params![blob_id,generation,facts,go,epoch,witness,digest,fingerprint])?;
    let cost = super::PersistedMutationCost {
        logical_rows: 1 + ranks.len(),
        payload_bytes: epoch.len() + 64,
    };
    let set = tx.last_insert_rowid();
    let cancellation = crate::CancellationToken::new();
    let mut chunk = Vec::with_capacity(super::row_batch::ROWS_PER_STATEMENT[0]);
    let mut sorted_ids = ids
        .into_iter()
        .flat_map(|(space, ids)| ids.into_iter().map(move |id| (space, id)));
    loop {
        chunk.extend(
            sorted_ids
                .by_ref()
                .take(super::row_batch::ROWS_PER_STATEMENT[0])
                .map(|(space, id)| (set, space, id, ranks[&(space, id)])),
        );
        if chunk.is_empty() {
            break;
        }
        assert!(super::row_batch::insert_typed_rows(
            tx,
            "INSERT INTO surface_ids VALUES",
            "(?, ?, ?, ?)",
            &chunk,
            &cancellation
        )?);
        chunk.clear();
    }
    Ok((Some(fingerprint), cost))
}

// Core validates this schema at cache_db.rs:3223 (current_schema_shape_is_valid).
#[cfg(any(test, feature = "test-support"))]
static FENCE_SCHEMA: std::sync::LazyLock<(BTreeSet<String>, BTreeSet<String>)> =
    std::sync::LazyLock::new(|| {
        let conn = Connection::open_in_memory().expect("open fence schema inventory");
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .expect("create fence schema inventory");
        let tables = conn.prepare("SELECT name FROM main.sqlite_schema AS schema WHERE type='table' AND name NOT IN ('surface_sets','surface_ids') AND EXISTS(SELECT 1 FROM pragma_table_info(schema.name) WHERE name='blob_id')").unwrap().query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<BTreeSet<String>>>().unwrap();
        let views = conn
            .prepare("SELECT name FROM main.sqlite_schema WHERE type='view'")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<String>>>()
            .unwrap();
        (tables, views)
    });

#[cfg(any(test, feature = "test-support"))]
fn catalog_source_views(relations: &[Relation]) -> BTreeSet<String> {
    FENCE_SCHEMA.1.iter().filter(|name| relations.iter().any(|relation| matches!(relation.source, RelationSource::Table(source) if source == name.as_str()))).cloned().collect()
}

/// Deny direct reads of catalog relation sources while allowing generated views.
#[cfg(any(test, feature = "test-support"))]
pub fn install_surface_authorizer(
    conn: &Connection,
    relations: &'static [Relation],
) -> rusqlite::Result<()> {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    // A relation source can be a catalog view: source_occurrences,
    // source_rust_import_targets and source_rust_import_module_segments are
    // views, not base tables. FENCE_SCHEMA records the production catalog, so
    // a fixture that materializes a source as a table would otherwise fall
    // outside the denied set. Name every relation source explicitly.
    let denied: BTreeSet<String> = FENCE_SCHEMA
        .0
        .iter()
        .cloned()
        .chain(
            relations
                .iter()
                .filter_map(|relation| match relation.source {
                    RelationSource::Table(source) => Some(source.to_owned()),
                    RelationSource::Materialized(_) => Some(format!("{}_source", relation.name)),
                    RelationSource::Derived(_) => None,
                }),
        )
        .collect();
    // SQLite reports the innermost view as accessor. It cannot distinguish
    // a direct source-view read from a generated surface view using that view.
    // derivation_sql_uses_only_generated_source_views checks the direct case.
    let source_views = catalog_source_views(relations);
    super::connection_authorizer::compose_guard(conn, move |context: AuthContext<'_>| {
        if let AuthAction::Read { table_name, .. } = context.action
            && denied.contains(table_name)
            && !context.accessor.is_some_and(|accessor| {
                source_views.contains(accessor)
                    // These views expose only admission metadata, while their
                    // nested reads verify the publication behind a surface.
                    || matches!(accessor, "source_fact_readiness" | "source_declaration_visibility_readiness" | "surface_go_admitted")
                    || relations.iter().any(|relation| accessor == relation.name)
            })
        {
            return Authorization::Deny;
        }
        Authorization::Allow
    })
}

/// Scope the test-only derivation read fence to the deriving connection.
#[cfg(any(test, feature = "test-support"))]
pub(super) struct SurfaceReadGuard<'a> {
    _restore: super::connection_authorizer::Restore<'a>,
}

#[cfg(any(test, feature = "test-support"))]
impl<'a> SurfaceReadGuard<'a> {
    pub(super) fn new(
        conn: &'a Connection,
        relations: &'static [Relation],
    ) -> rusqlite::Result<Self> {
        conn.flush_prepared_statement_cache();
        let restore = super::connection_authorizer::restore_guard_on_drop(conn);
        install_surface_authorizer(conn, relations)?;
        Ok(Self { _restore: restore })
    }
}

#[cfg(test)]
mod rust_surface_write_epoch_tests {
    use super::super::{AnalyzerStore, WorkspaceFileRow, WorkspaceId};
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    fn fixture(source: &str) -> (AnalyzerStore, git2::Oid, i64, super::super::GenerationId) {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let generation = store
            .ensure_language_epoch_value("rust", "surface-guard-test")
            .unwrap();
        store
            .ensure_resolution_producer_epoch("rust", Language::Rust)
            .unwrap();
        let oid = super::super::rust_crates::tests::publish_member_with_source(
            &store, generation, source,
        );
        let oid_text = oid.to_string();
        let id = store.conn.execute(move |conn| {
            conn.query_row(
                "SELECT id FROM blobs WHERE blob_oid=?1 AND lang='rust'",
                [oid_text],
                |row| row.get(0),
            )
            .unwrap()
        });
        (store, oid, id, generation)
    }

    fn add_consumer(store: &AnalyzerStore, blob_id: i64, seal: bool) {
        store.conn.execute_fixture(move |conn| {
            conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'test',zeroblob(32),1,zeroblob(32),'complete');").unwrap();
            if seal {
                conn.execute("INSERT INTO rust_placement_root_route_seals VALUES(1,'src/lib.rs',?1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0)", [blob_id]).unwrap();
            } else {
                conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,?1,'src/lib.rs','declared')", [blob_id]).unwrap();
                conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'rust',1,1)", ["b".repeat(64)]).unwrap();
                conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(?1,'rust',1,zeroblob(32),1,1)", ["b".repeat(64)]).unwrap();
            }
        });
    }

    #[test]
    #[hardwon(
        "#3737: missing Rust member surfaces must invalidate carried sibling readiness while current surfaces do not"
    )]
    fn rust_member_surface_repair_scopes_shared_and_unshared_writes() {
        let (store, oid, id, _generation) = fixture("// shared\n");
        add_consumer(&store, id, false);
        let sibling = WorkspaceId("b".repeat(64));
        let no_mount: bool = store.conn.execute(move |conn| conn.query_row("SELECT NOT EXISTS(SELECT 1 FROM workspace_file_versions WHERE workspace_id=?1 AND blob_oid=?2)", params!["b".repeat(64), oid.to_string()], |row| row.get(0)).unwrap());
        assert!(no_mount);
        let before = store
            .rust_resolution_write_epoch_for_workspace(&sibling)
            .unwrap();
        let fingerprint = store
            .conn
            .execute(move |conn| {
                super::super::unit_summaries::member_surface_fingerprint(conn, "rust", id)
            })
            .unwrap();
        assert!(fingerprint.is_some());
        let after = store
            .rust_resolution_write_epoch_for_workspace(&sibling)
            .unwrap();
        assert!(after > before);
        let any = store.rust_resolution_write_epoch();
        assert_eq!(
            store
                .conn
                .execute(
                    move |conn| super::super::unit_summaries::member_surface_fingerprint(
                        conn, "rust", id
                    )
                )
                .unwrap(),
            fingerprint
        );
        assert_eq!(store.rust_resolution_write_epoch(), any);
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&sibling),
            Some(after)
        );

        let (store, oid, id, generation) = fixture("// unshared\n");
        let owner = WorkspaceId("a".repeat(64));
        store
            .sync_workspace_inputs_for_workspace(
                &owner,
                "rust",
                generation,
                &[WorkspaceFileRow {
                    rel_path: "src/lib.rs".into(),
                    blob_oid: oid,
                    decision: None,
                }],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
            )
            .unwrap();
        let a = store
            .rust_resolution_write_epoch_for_workspace(&owner)
            .unwrap();
        let b = store
            .rust_resolution_write_epoch_for_workspace(&sibling)
            .unwrap();
        assert!(
            store
                .conn
                .execute(
                    move |conn| super::super::unit_summaries::member_surface_fingerprint(
                        conn, "rust", id
                    )
                )
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .rust_resolution_write_epoch_for_workspace(&owner)
                .unwrap()
                > a
        );
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&sibling),
            Some(b)
        );
    }

    #[test]
    #[hardwon("#16067: a missing surface set nested a transaction in its caller's")]
    fn a_missing_surface_inside_a_transaction_is_stale_and_publishes_outside_it() {
        use super::super::unit_summaries::member_surface_fingerprint;
        let (store, _oid, id, _generation) = fixture("// nested\n");
        store.conn.execute(move |conn| {
            let tx = conn.unchecked_transaction().unwrap();
            let error = member_surface_fingerprint(&tx, "rust", id).unwrap_err();
            assert!(error.is_stale_resolution(), "{error}");
            tx.rollback().unwrap();
            let published = member_surface_fingerprint(conn, "rust", id).unwrap();
            assert!(published.is_some());
            let tx = conn.unchecked_transaction().unwrap();
            assert_eq!(
                member_surface_fingerprint(&tx, "rust", id).unwrap(),
                published,
                "an admitted set needs no write"
            );
        });
    }

    #[test]
    #[hardwon(
        "#3737: standalone Rust surface repair must invalidate seal consumers only on mutation"
    )]
    fn rust_standalone_surface_repair_invalidates_seal_consumers() {
        let (store, _oid, id, _generation) = fixture("// sealed\n");
        add_consumer(&store, id, true);
        let sibling = WorkspaceId("b".repeat(64));
        let before = store
            .rust_resolution_write_epoch_for_workspace(&sibling)
            .unwrap();
        let fingerprint = store
            .conn
            .execute(move |conn| ensure_surface_set(conn, id))
            .unwrap();
        assert!(fingerprint.is_some());
        let after = store
            .rust_resolution_write_epoch_for_workspace(&sibling)
            .unwrap();
        assert!(after > before);
        let any = store.rust_resolution_write_epoch();
        assert_eq!(
            store
                .conn
                .execute(move |conn| ensure_surface_set(conn, id))
                .unwrap(),
            fingerprint
        );
        assert_eq!(store.rust_resolution_write_epoch(), any);
        assert_eq!(
            store.rust_resolution_write_epoch_for_workspace(&sibling),
            Some(after)
        );
    }
}

#[cfg(test)]
mod summary_translation_tests {
    use super::*;

    fn fixture_surface_authority(conn: &Connection) {
        conn.execute_batch("CREATE TABLE analysis_epochs(lang TEXT PRIMARY KEY, generation INTEGER NOT NULL);
          CREATE TABLE source_fact_manifests(blob_id INTEGER PRIMARY KEY, facts_version INTEGER, structural_format_identity BLOB, publication_state TEXT, occurrence_count INTEGER, declaration_count INTEGER, declaration_unit_count INTEGER);
          CREATE TABLE blob_meta(blob_id INTEGER PRIMARY KEY, is_complete INTEGER, publication_witness INTEGER, source_facts_version INTEGER);
          CREATE TABLE source_fact_readiness(blob_id INTEGER PRIMARY KEY, available INTEGER);
          CREATE TABLE resolution_fragment_interiors(blob_id INTEGER PRIMARY KEY, producer_epoch TEXT, publication_state TEXT);
          CREATE TABLE resolution_producer_epochs(lang TEXT PRIMARY KEY, producer_epoch TEXT);
          CREATE TABLE source_go_manifests(blob_id INTEGER PRIMARY KEY, facts_version INTEGER, logical_rows INTEGER, payload_bytes INTEGER, membership_digest BLOB, has_build_constraints INTEGER, build_selection_facts_version INTEGER);
          CREATE TABLE python_binding_source(blob_id INTEGER PRIMARY KEY, format INTEGER);").unwrap();
        // Use the current production admission predicate. Reduced fixtures
        // have a plain readiness table and need their own maintenance triggers.
        brokk_bifrost_core::cache_db::test_install_schema_objects(
            conn,
            &["surface_admitted_sources"],
        );
        for table in [
            "source_fact_manifests",
            "blob_meta",
            "resolution_fragment_interiors",
            "source_fact_readiness",
        ] {
            for (event, blob) in [
                ("INSERT", "NEW.blob_id"),
                ("UPDATE", "NEW.blob_id"),
                ("DELETE", "OLD.blob_id"),
            ] {
                conn.execute_batch(&format!(
                    "CREATE TRIGGER fixture_{table}_admission_after_{event} AFTER {event} ON {table}
                     BEGIN
                       UPDATE surface_sets
                          SET admitted = EXISTS(SELECT 1 FROM surface_admitted_sources src WHERE src.set_id = surface_sets.set_id),
                              format_tag = (SELECT structural_format_identity FROM source_fact_manifests WHERE blob_id = surface_sets.blob_id)
                        WHERE blob_id = {blob};
                     END;"
                ))
                .unwrap();
            }
        }
        for (event, lang) in [
            ("INSERT", "NEW.lang"),
            ("UPDATE", "NEW.lang"),
            ("DELETE", "OLD.lang"),
        ] {
            conn.execute_batch(&format!(
                "CREATE TRIGGER fixture_analysis_epochs_admission_after_{event} AFTER {event} ON analysis_epochs
                 BEGIN
                   UPDATE surface_sets
                      SET admitted = EXISTS(SELECT 1 FROM surface_admitted_sources src WHERE src.set_id = surface_sets.set_id),
                           format_tag = (SELECT structural_format_identity FROM source_fact_manifests WHERE blob_id = surface_sets.blob_id)
                    WHERE blob_id IN (SELECT id FROM blobs WHERE lang = {lang});
                 END;"
            ))
            .unwrap();
        }
        conn.execute_batch(
            "CREATE TRIGGER fixture_blobs_admission_after_generation_update
               AFTER UPDATE OF generation ON blobs
             BEGIN
               UPDATE surface_sets
                  SET admitted = EXISTS(SELECT 1 FROM surface_admitted_sources src WHERE src.set_id = surface_sets.set_id),
                       format_tag = (SELECT structural_format_identity FROM source_fact_manifests WHERE blob_id = surface_sets.blob_id)
                WHERE blob_id = NEW.id;
             END;
             CREATE TRIGGER fixture_surface_sets_admission_after_insert AFTER INSERT ON surface_sets
             BEGIN
               UPDATE surface_sets
                  SET admitted = EXISTS(SELECT 1 FROM surface_admitted_sources src WHERE src.set_id = NEW.set_id),
                      format_tag = (SELECT structural_format_identity FROM source_fact_manifests WHERE blob_id = surface_sets.blob_id)
                WHERE set_id = NEW.set_id;
             END;
             CREATE TRIGGER fixture_surface_sets_admission_after_generation_update
               AFTER UPDATE OF generation ON surface_sets
             BEGIN
               UPDATE surface_sets
                  SET admitted = EXISTS(SELECT 1 FROM surface_admitted_sources src WHERE src.set_id = NEW.set_id),
                       format_tag = (SELECT structural_format_identity FROM source_fact_manifests WHERE blob_id = surface_sets.blob_id)
                WHERE set_id = NEW.set_id;
             END;",
        )
        .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19921: Go alias containment rescanned the occurrence arena for every site"
    )]
    fn go_alias_containment_matches_original_with_bounded_work() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_occurrence_arenas(blob_id INTEGER PRIMARY KEY, spans TEXT);
          CREATE VIEW source_occurrences AS SELECT a.blob_id, CAST(e.key AS INTEGER) occurrence_id,
            json_extract(e.value,'$[0]') start_byte, json_extract(e.value,'$[1]') end_byte
            FROM source_occurrence_arenas a, json_each(a.spans) e;
          CREATE TABLE source_go_aliases(blob_id INTEGER, declaration_id INTEGER, target_type_id INTEGER, PRIMARY KEY(blob_id,declaration_id)) WITHOUT ROWID;
          CREATE TABLE source_go_types(blob_id INTEGER, type_id INTEGER, occurrence_id INTEGER, PRIMARY KEY(blob_id,type_id), UNIQUE(blob_id,occurrence_id)) WITHOUT ROWID;
          CREATE INDEX source_go_aliases_fk_target_type_id ON source_go_aliases(target_type_id);
          CREATE TABLE resolution_sites(blob_id INTEGER, site INTEGER, role INTEGER, start_byte INTEGER, end_byte INTEGER, PRIMARY KEY(blob_id,site)) WITHOUT ROWID;
          CREATE INDEX resolution_sites_reference_range ON resolution_sites(blob_id,start_byte,end_byte,role,site);
          INSERT INTO source_occurrence_arenas VALUES(1, (WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<2047) SELECT json_group_array(json_array(x*10,x*10+10)) FROM n)),(2,'[[10,20],[10,20],[12,18]]'),(3,'[]');
          INSERT INTO source_go_aliases VALUES(1,0,0),(1,1,1),(2,0,0),(2,1,1),(2,2,2),(2,3,0),(2,4,NULL),(3,0,0);
          INSERT INTO source_go_types VALUES(1,0,0),(1,1,1000),(2,0,0),(2,1,1),(2,2,2),(3,0,0);
          INSERT INTO resolution_sites VALUES(1,0,0,0,10),(1,1,0,10000,10010),(2,0,0,10,20),(2,1,0,12,18),(2,2,0,20,20),(2,3,1,10,20),(2,4,0,NULL,NULL);").unwrap();
        conn.execute_batch("INSERT INTO source_occurrence_arenas VALUES(4, (WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<28178) SELECT json_group_array(json_array(x*10,x*10+10)) FROM n));
          WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<1999) INSERT INTO source_go_types SELECT 4,x,x FROM n;
          WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<1999) INSERT INTO source_go_aliases SELECT 4,x,x FROM n;
          INSERT INTO resolution_sites VALUES(4,0,0,0,10);
          INSERT INTO source_occurrence_arenas SELECT 5,spans FROM source_occurrence_arenas WHERE blob_id=4;
          INSERT INTO source_occurrence_arenas SELECT 6,spans FROM source_occurrence_arenas WHERE blob_id=4;
          INSERT INTO source_go_aliases VALUES(6,0,NULL);
          INSERT INTO source_go_types SELECT 5,type_id,occurrence_id FROM source_go_types WHERE blob_id=4;
          INSERT INTO source_go_types SELECT 6,type_id,occurrence_id FROM source_go_types WHERE blob_id=4;
          INSERT INTO resolution_sites VALUES(5,0,0,0,10),(6,0,0,0,10);").unwrap();
        let old = "SELECT target.blob_id,target.occurrence_id,sites.site FROM source_go_aliases aliases
          JOIN source_go_types target ON target.blob_id=aliases.blob_id AND target.type_id=aliases.target_type_id
          JOIN source_occurrences occurrence ON occurrence.blob_id=target.blob_id AND occurrence.occurrence_id=target.occurrence_id
          JOIN resolution_sites sites ON sites.blob_id=target.blob_id AND sites.role=0
            AND sites.start_byte>=occurrence.start_byte AND sites.end_byte<=occurrence.end_byte";
        let RelationSource::Derived(new) = GO_RELATIONS
            .iter()
            .find(|r| r.name == "surface_go_alias_target_sites")
            .unwrap()
            .source
        else {
            panic!("expected derived relation")
        };
        let read = |sql: &str, blob: i64| {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT * FROM ({sql}) WHERE blob_id=?1 ORDER BY 1,2,3"
                ))
                .unwrap();
            let rows = stmt
                .query_map([blob], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            (rows, stmt.get_status(rusqlite::StatementStatus::VmStep))
        };
        for blob in 1..=3 {
            let (expected, _) = read(old, blob);
            let (actual, steps) = read(new, blob);
            assert_eq!(actual, expected, "blob {blob}");
            if blob == 1 {
                assert!(steps < 1_000_000, "{steps} VM steps");
            }
            if blob == 2 {
                assert_eq!(actual.len(), 10);
            }
            if blob == 3 {
                assert!(actual.is_empty());
            }
        }
        let (heavy_rows, heavy_steps) = read(new, 4);
        assert_eq!(heavy_rows, vec![(4, 0, 0)]);
        assert!(
            heavy_steps < 5_000_000,
            "{heavy_steps} VM steps for 2,000 aliases"
        );
        let mut mixed = conn
            .prepare(&format!(
                "SELECT * FROM ({new}) WHERE blob_id IN (4,5,6) ORDER BY 1,2,3"
            ))
            .unwrap();
        let mixed_rows = mixed
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(mixed_rows, heavy_rows);
        let mixed_steps = mixed.get_status(rusqlite::StatementStatus::VmStep);
        assert!(
            mixed_steps < heavy_steps + 1_000,
            "mixed batch: {mixed_steps} VM steps, heavy blob: {heavy_steps}"
        );
        for blob in [5, 6] {
            let (expected, old_steps) = read(old, blob);
            let (actual, steps) = read(new, blob);
            assert_eq!(actual, expected, "blob {blob}");
            assert!(actual.is_empty());
            assert!(
                steps < 1_000,
                "blob {blob}: {steps} VM steps (old {old_steps})"
            );
        }
        for sql in [old, new] {
            let cancelled = crate::CancellationToken::new();
            cancelled.cancel();
            let result = super::super::resolution::with_resolution_read_progress_handler(
                &conn,
                &cancelled,
                |conn| {
                    conn.prepare(&format!("SELECT * FROM ({sql}) WHERE blob_id=1"))?
                        .query_map([], |_| Ok(()))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    Ok(())
                },
            );
            assert!(result.unwrap_err().is_sqlite_interrupted());
            assert_eq!(read(sql, 1).0.len(), 2);
        }
    }

    fn fixture_surface_admit(conn: &Connection, blob: i64, language: Language) {
        let identity = structural_format_identity(language);
        let epoch = resolution_bundle_epoch(language);
        conn.execute(
            "INSERT OR IGNORE INTO analysis_epochs SELECT lang,generation FROM blobs WHERE id=?1",
            [blob],
        )
        .unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO resolution_producer_epochs VALUES(?1,?2)",
            params![
                match language {
                    Language::Go => "go",
                    Language::Python => "python",
                    Language::Rust => "rust",
                    _ => unreachable!(),
                },
                epoch
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests VALUES(?1,?2,?3,'complete',0,0,0)",
            params![
                blob,
                identity.facts_version,
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_meta VALUES(?1,1,1,?2)",
            params![blob, identity.facts_version],
        )
        .unwrap();
        conn.execute("INSERT INTO source_fact_readiness VALUES(?1,1)", [blob])
            .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors VALUES(?1,?2,'complete')",
            params![blob, epoch],
        )
        .unwrap();
        if language == Language::Go {
            conn.execute(
                "INSERT INTO source_go_manifests VALUES(?1,?2,0,0,NULL,0,0)",
                params![blob, GO_SOURCE_FACTS_VERSION],
            )
            .unwrap();
        }
    }

    #[test]
    fn surface_list_keys_preserve_baseline_and_include_full_witness() {
        use brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity;
        let baseline = StructuralFormatIdentity::new(61, None);
        let first = StructuralFormatIdentity::new(61, Some([1; 32]));
        let second = StructuralFormatIdentity::new(61, Some([2; 32]));
        let old = list_digest_with_identity(RUST_RELATIONS, None);
        assert_eq!(
            old,
            list_digest_with_identity(RUST_RELATIONS, Some(baseline))
        );
        assert_ne!(old, list_digest_with_identity(RUST_RELATIONS, Some(first)));
        assert_ne!(
            list_digest_with_identity(RUST_RELATIONS, Some(first)),
            list_digest_with_identity(RUST_RELATIONS, Some(second))
        );
    }

    #[test]
    fn surface_guard_permits_nested_readiness_but_denies_direct_facts() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        create_surface_views(&conn, GO_RELATIONS).unwrap();
        install_surface_authorizer(&conn, GO_RELATIONS).unwrap();
        assert!(
            conn.prepare("SELECT * FROM temp.surface_go_imports WHERE blob_id=1")
                .is_ok()
        );
        assert!(
            conn.prepare("SELECT * FROM main.source_imports WHERE blob_id=1")
                .is_err()
        );
    }

    #[test]
    fn cached_surface_fingerprint_binds_each_producer_epoch_per_call() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT, lang TEXT, parse_variant BLOB, generation INTEGER);
            INSERT INTO blobs VALUES(1,'go-oid','go',x'',1),(2,'py-oid','python',x'',1),(3,'rs-oid','rust',x'',1);").unwrap();
        brokk_bifrost_core::cache_db::test_install_schema_objects(
            &conn,
            &["surface_sets", "surface_ids"],
        );
        fixture_surface_authority(&conn);
        let digest = [3u8; 32];
        let languages = [Language::Go, Language::Python, Language::Rust];
        let epochs = languages.map(resolution_bundle_epoch);
        for (index, language) in languages.into_iter().enumerate() {
            let blob = index as i64 + 1;
            fixture_surface_admit(&conn, blob, language);
            let identity = structural_format_identity(language);
            let go_version = (language == Language::Go).then_some(GO_SOURCE_FACTS_VERSION);
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(?1,?1,1,?2,?3,?4,1,?5,?6)",
                params![
                    blob,
                    identity.facts_version,
                    go_version,
                    epochs[index],
                    digest.as_slice(),
                    [7u8; 32].as_slice()
                ],
            )
            .unwrap();
            assert_eq!(
                admitted_surface_fingerprint(&conn, blob, &digest).unwrap(),
                Some(vec![7; 32])
            );
            let mut overridden = epochs;
            overridden[index] = "different-test-producer";
            let lookup = |current: [&str; 3]| {
                conn.prepare_cached(admitted_surface_fingerprint_sql())
                    .unwrap()
                    .query_row(
                        params![blob, digest.as_slice(), current[0], current[1], current[2]],
                        |row| row.get::<_, Vec<u8>>(0),
                    )
                    .optional()
                    .unwrap()
            };
            assert_eq!(
                lookup(overridden),
                None,
                "the bound {language:?} epoch must be honored"
            );
            assert_eq!(
                lookup(epochs),
                Some(vec![7; 32]),
                "restoring the epoch must reuse the same SQL safely"
            );
        }
        let bulk = admitted_surface_fingerprints(&conn, &[1, 2, 3], &digest).unwrap();
        for blob in 1..=3 {
            assert_eq!(
                bulk.get(&blob).cloned(),
                admitted_surface_fingerprint(&conn, blob, &digest).unwrap()
            );
        }
        conn.execute(
            "UPDATE surface_sets SET producer_epoch='stale' WHERE blob_id=2",
            [],
        )
        .unwrap();
        let bulk = admitted_surface_fingerprints(&conn, &[1, 2, 3], &digest).unwrap();
        assert!(!bulk.contains_key(&2));
        assert!(
            admitted_surface_fingerprint(&conn, 2, &digest)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            bulk.len(),
            2,
            "stale epoch must not hide other admitted members"
        );
    }

    #[test]
    fn surface_readiness_plan_seeks_one_blob() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        use super::super::planner_statistics::pinned_plans::{pinned, plan_rows};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let query = pinned("admitted_surface_fingerprint");
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            let plan = plan_rows(&conn, &query).unwrap_or_else(|error| panic!("{state}: {error}"));
            for table in ["sets", "blob"] {
                assert!(
                    plan.iter()
                        .any(|line| line.starts_with(&format!("SEARCH {table} "))),
                    "{state}: {table} was not sought: {plan:?}"
                );
            }
            assert!(
                plan.iter().all(|line| !line.contains("MATERIALIZE")
                    && !line.starts_with("SCAN ")
                    && !line.contains("AUTOMATIC")
                    && !line.contains("TEMP B-TREE")),
                "{state}: surface readiness must seek without materialization: {plan:?}"
            );
        }
    }

    #[test]
    fn surface_generation_rotation_is_snapshot_local_for_fingerprint_and_translation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("surface-generation.sqlite");
        let mut writer = Connection::open(&path).unwrap();
        writer.pragma_update(None, "journal_mode", "WAL").unwrap();
        writer.execute_batch("CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT, lang TEXT, parse_variant BLOB, generation INTEGER);
            INSERT INTO blobs VALUES(1,'oid','python',x'',1);").unwrap();
        brokk_bifrost_core::cache_db::test_install_schema_objects(
            &writer,
            &["surface_sets", "surface_ids"],
        );
        fixture_surface_authority(&writer);
        fixture_surface_admit(&writer, 1, Language::Python);
        writer
            .execute(
                "INSERT INTO python_binding_source VALUES(1,?1)",
                [super::super::python_binding_rows::NATIVE_SOURCE_FORMAT],
            )
            .unwrap();
        let digest = surface_list_digest("python");
        let identity = structural_format_identity(Language::Python);
        writer
            .execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(1,1,1,?1,NULL,?2,1,?3,?4)",
                params![
                    identity.facts_version,
                    resolution_bundle_epoch(Language::Python),
                    digest.as_slice(),
                    [7u8; 32].as_slice()
                ],
            )
            .unwrap();
        writer
            .execute("INSERT INTO surface_ids VALUES(1,0,42,0)", [])
            .unwrap();
        assert_eq!(ensure_surface_set(&mut writer, 1).unwrap(), Some([7; 32]));
        let reader = Connection::open(&path).unwrap();
        let translation = format!(
            "SELECT dense_id FROM ({}) WHERE blob_id=1 AND id_space=0 AND surface_ordinal=0",
            surface_dense_sql()
        );
        let fingerprint =
            |conn: &Connection| admitted_surface_fingerprint(conn, 1, &digest).unwrap();
        let translated = |conn: &Connection| {
            conn.query_row(&translation, [], |row| row.get::<_, i64>(0))
                .optional()
                .unwrap()
        };
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(fingerprint(&reader), Some(vec![7; 32]));
        assert_eq!(translated(&reader), Some(42));
        writer
            .execute(
                "UPDATE analysis_epochs SET generation=2 WHERE lang='python'",
                [],
            )
            .unwrap();
        // A reader with a held WAL snapshot retains its old coherent authority.
        assert_eq!(fingerprint(&reader), Some(vec![7; 32]));
        assert_eq!(translated(&reader), Some(42));
        // A newly opened snapshot refuses the retired generation despite the
        // matching set, manifest, publication and producer witnesses.
        let fresh = Connection::open(&path).unwrap();
        assert!(fingerprint(&fresh).is_none());
        assert_eq!(translated(&fresh), None);
        reader.execute_batch("COMMIT").unwrap();
        assert!(fingerprint(&reader).is_none());
        assert_eq!(translated(&reader), None);
        writer
            .execute(
                "UPDATE analysis_epochs SET generation=1 WHERE lang='python'",
                [],
            )
            .unwrap();
        assert_eq!(fingerprint(&reader), Some(vec![7; 32]));
        assert_eq!(translated(&reader), Some(42));
        // Missing epoch rows retain the established generation-zero default.
        writer.execute_batch("DELETE FROM analysis_epochs; UPDATE blobs SET generation=0; UPDATE surface_sets SET generation=0;").unwrap();
        assert_eq!(fingerprint(&reader), Some(vec![7; 32]));
        assert_eq!(translated(&reader), Some(42));
        // The derivation fallback must not recreate or return an old surface.
        // Its refusal may retire that row, which an already pinned reader
        // still sees in its original WAL snapshot.
        reader.execute_batch("BEGIN").unwrap();
        assert_eq!(fingerprint(&reader), Some(vec![7; 32]));
        writer
            .execute("INSERT INTO analysis_epochs VALUES('python',1)", [])
            .unwrap();
        let error =
            super::super::unit_summaries::member_input_for_derivation(&fresh, "python", 1, "oid")
                .unwrap_err();
        assert!(error.is_missing_required_source_facts(), "{error:?}");
        assert!(fingerprint(&fresh).is_none());
        assert_eq!(translated(&fresh), None);
        assert_eq!(fingerprint(&reader), Some(vec![7; 32]));
        assert_eq!(translated(&reader), Some(42));
        reader.execute_batch("COMMIT").unwrap();
        assert!(fingerprint(&reader).is_none());
    }

    #[test]
    fn selected_member_witness_rejects_null_and_translates_mount_dense_ids() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT, lang TEXT, parse_variant BLOB, generation INTEGER);
             CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY, lang TEXT);
             CREATE TABLE resolution_unit_summary_members(summary_id INTEGER, member_ordinal INTEGER, rel_path TEXT,
               member_surface_fingerprint BLOB, member_no_facts_oid TEXT, PRIMARY KEY(summary_id,member_ordinal)) WITHOUT ROWID;
             CREATE TABLE workspace_file_versions(file_version_id INTEGER PRIMARY KEY, workspace_id TEXT, lang TEXT,
               generation INTEGER, input_kind TEXT, rel_path TEXT, blob_oid TEXT, valid_from INTEGER, valid_until INTEGER, decision_digest BLOB);
             CREATE TEMP TABLE selected_workspace_file_versions(lang TEXT, rel_path TEXT, blob_oid TEXT, parse_variant BLOB, generation INTEGER, workspace_id TEXT, file_version_id INTEGER, revision INTEGER);
             CREATE TEMP TABLE selected_go_transient_placements(mount_ordinal INTEGER PRIMARY KEY, file_version_id INTEGER);
             CREATE TEMP TABLE selected_resolution_mounts(mount_ordinal INTEGER PRIMARY KEY, storage_language TEXT, persisted_relative_path TEXT,
               blob_id INTEGER, file_version_id INTEGER, UNIQUE(storage_language,persisted_relative_path));
             INSERT INTO resolution_unit_summaries VALUES(1,'python');
             INSERT INTO resolution_unit_summary_members VALUES(1,0,'client.py',NULL,NULL);
             INSERT INTO blobs VALUES(1,'old','python',x'',1),(2,'new','python',x'',1),(3,'missing','python',x'',1);
             INSERT INTO workspace_file_versions VALUES(1,'workspace','python',1,'source','client.py','old',1,NULL,NULL);
             INSERT INTO selected_workspace_file_versions VALUES('python','client.py','old',x'',1,'workspace',1,1);
             INSERT INTO selected_resolution_mounts VALUES(0,'python','client.py',1,1);",
        ).unwrap();
        brokk_bifrost_core::cache_db::test_install_schema_objects(
            &conn,
            &["surface_sets", "surface_ids"],
        );
        fixture_surface_authority(&conn);
        let digest = surface_list_digest("python");
        for blob in [1, 2] {
            fixture_surface_admit(&conn, blob, Language::Python);
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(?1,?1,1,?3,NULL,?4,1,?2,zeroblob(32))",
                params![
                    blob,
                    digest.as_slice(),
                    structural_format_identity(Language::Python).facts_version,
                    resolution_bundle_epoch(Language::Python)
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO surface_ids VALUES(?1,1,?2,0)",
                params![blob, blob * 10],
            )
            .unwrap();
        }
        create_summary_translation_views(&conn).unwrap();
        let current = members_current_sql("python", "1", "'workspace'", "1", "1");
        let current = format!("SELECT {current}");
        assert!(
            !conn
                .query_row(&current, [], |r| r.get::<_, bool>(0))
                .unwrap()
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM selected_unit_member_mounts",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        conn.execute_batch(
            "UPDATE resolution_unit_summary_members SET member_surface_fingerprint=zeroblob(32)",
        )
        .unwrap();
        assert!(
            conn.query_row(&current, [], |r| r.get::<_, bool>(0))
                .unwrap()
        );
        let dense = "SELECT dense.dense_id FROM selected_unit_member_mounts member JOIN surface_dense dense
          ON dense.blob_id=member.blob_id AND dense.id_space=1 AND dense.surface_ordinal=0 WHERE member.summary_id=1 AND member.member_ordinal=0";
        assert_eq!(
            conn.query_row(dense, [], |r| r.get::<_, i64>(0)).unwrap(),
            10
        );
        conn.execute_batch("UPDATE selected_resolution_mounts SET blob_id=2,file_version_id=NULL")
            .unwrap();
        assert_eq!(
            conn.query_row(dense, [], |r| r.get::<_, i64>(0)).unwrap(),
            20
        );
        // The manifest and publication still match, but a required child has
        // become unavailable. Neither point reads nor translation may use it.
        assert!(
            admitted_surface_fingerprint(&conn, 2, &digest)
                .unwrap()
                .is_some()
        );
        conn.execute(
            "UPDATE source_fact_readiness SET available=0 WHERE blob_id=2",
            [],
        )
        .unwrap();
        assert!(
            admitted_surface_fingerprint(&conn, 2, &digest)
                .unwrap()
                .is_none()
        );
        assert!(
            super::super::unit_summaries::member_input_selected(&conn, "python", 2, "new")
                .unwrap()
                .is_none()
        );
        assert!(
            conn.query_row(dense, [], |r| r.get::<_, i64>(0))
                .optional()
                .unwrap()
                .is_none()
        );
        conn.execute(
            "UPDATE source_fact_readiness SET available=1 WHERE blob_id=2",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(dense, [], |r| r.get::<_, i64>(0)).unwrap(),
            20
        );
        // A matching digest is insufficient if the source format or the
        // publication that certified the surface has changed.
        conn.execute("UPDATE source_fact_manifests SET structural_format_identity=zeroblob(32) WHERE blob_id=2", []).unwrap();
        assert!(
            conn.query_row(dense, [], |r| r.get::<_, i64>(0))
                .optional()
                .unwrap()
                .is_none()
        );
        let identity = structural_format_identity(Language::Python);
        conn.execute(
            "UPDATE source_fact_manifests SET structural_format_identity=?1 WHERE blob_id=2",
            [identity.witness.as_ref().map(|w| w.as_slice())],
        )
        .unwrap();
        conn.execute(
            "UPDATE blob_meta SET publication_witness=2 WHERE blob_id=2",
            [],
        )
        .unwrap();
        assert!(
            conn.query_row(dense, [], |r| r.get::<_, i64>(0))
                .optional()
                .unwrap()
                .is_none()
        );
        conn.execute(
            "UPDATE blob_meta SET publication_witness=1 WHERE blob_id=2",
            [],
        )
        .unwrap();
        // Exercise the production bare-B reader with a mount-local import ID.
        // Equal fingerprints preserve ordinal zero, not dense IDs 10 and 20.
        conn.execute_batch("CREATE TABLE python_unit_summary_imports(summary_id INTEGER,member_ordinal INTEGER,import_surface_ordinal INTEGER,
          importer_container TEXT,target_container TEXT,module_name TEXT,relative_level INTEGER,requested_name TEXT,bound_name TEXT,form TEXT,state TEXT);
          CREATE TABLE resolution_root_import_segments(blob_id INTEGER,import_site INTEGER);
          CREATE TABLE resolution_import_selectors(blob_id INTEGER,site INTEGER,source_name TEXT);
          CREATE TABLE python_unit_summary_providers(summary_id INTEGER,container_path TEXT,module_name TEXT,root_slot INTEGER,state TEXT);
          CREATE TABLE python_unit_summary_spellings(summary_id INTEGER,source_root TEXT,module_name TEXT,target_container TEXT,admitted INTEGER);
          INSERT INTO python_unit_summary_imports VALUES(1,0,0,'client','model','model',0,'pick','pick','from','activation_open')").unwrap();
        let route = super::super::resolution_operation::python_demand::PYTHON_IMPORT_STARTS_SQL;
        assert_eq!(
            conn.query_row(route, params![1, "client", 20, 2], |row| row
                .get::<_, String>(0))
                .unwrap(),
            "model"
        );
        assert!(
            conn.query_row(route, params![1, "client", 10, 2], |row| row
                .get::<_, String>(0))
                .optional()
                .unwrap()
                .is_none()
        );
        conn.execute_batch("UPDATE selected_resolution_mounts SET blob_id=3")
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM selected_unit_member_mounts",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        conn.execute_batch("UPDATE selected_resolution_mounts SET blob_id=2; UPDATE surface_sets SET fingerprint=randomblob(32) WHERE blob_id=2").unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM selected_unit_member_mounts",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM selected_unit_member_paths", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            1
        );
        // No-facts OIDs cover only the same content, with no current surface set.
        conn.execute_batch("DELETE FROM surface_sets WHERE blob_id=1;
          DELETE FROM source_fact_manifests WHERE blob_id=1;
          UPDATE resolution_unit_summary_members SET member_surface_fingerprint=NULL,member_no_facts_oid='old';
          UPDATE selected_resolution_mounts SET blob_id=1,file_version_id=1").unwrap();
        assert!(
            conn.query_row(&current, [], |r| r.get::<_, bool>(0))
                .unwrap()
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM selected_unit_member_mounts",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        conn.execute_batch("UPDATE selected_resolution_mounts SET blob_id=2,file_version_id=NULL")
            .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM selected_unit_member_mounts",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11183: nested catalog source views must be fenced without admitting direct derivation reads"
    )]
    fn derivation_sql_uses_only_generated_source_views() {
        for (relations, sql_source) in [
            (GO_RELATIONS, include_str!("go_unit_summaries.rs")),
            (PYTHON_RELATIONS, include_str!("python_unit_summaries.rs")),
        ] {
            for view in catalog_source_views(relations) {
                // Checking the whole module includes every SQL constant and
                // format string executed by stage, inputs, and derive.
                assert!(
                    !sql_source.contains(&view),
                    "derivation SQL directly names catalog view {view}"
                );
            }
        }
    }

    #[test]
    fn summary_bridges_select_current_blob_and_current_surface_list() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT, lang TEXT,
                parse_variant BLOB, generation INTEGER, UNIQUE(blob_oid,lang,parse_variant));
             CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY, lang TEXT);
             CREATE TABLE resolution_unit_summary_members(summary_id INTEGER, member_ordinal INTEGER,
                rel_path TEXT, blob_id INTEGER, member_surface_fingerprint BLOB,
                member_no_facts_oid TEXT, PRIMARY KEY(summary_id,member_ordinal)) WITHOUT ROWID;
             CREATE TEMP TABLE selected_workspace_file_versions(lang TEXT, rel_path TEXT, blob_oid TEXT,
                parse_variant BLOB, generation INTEGER, workspace_id TEXT, file_version_id INTEGER, revision INTEGER, PRIMARY KEY(lang,rel_path)) WITHOUT ROWID;",
        ).unwrap();
        brokk_bifrost_core::cache_db::test_install_schema_objects(
            &conn,
            &["surface_sets", "surface_ids"],
        );
        fixture_surface_authority(&conn);
        create_summary_translation_views(&conn).unwrap();
        create_summary_translation_views(&conn).unwrap();
        let digest = list_digest(GO_RELATIONS);
        for unit in 1..=4_i64 {
            conn.execute(
                "INSERT INTO resolution_unit_summaries VALUES(?1,'go')",
                [unit],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path) VALUES(?1,0,?2)",
                params![unit, format!("{unit}.go")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blobs VALUES(?1,?2,'go',x'',1)",
                params![unit, format!("oid{unit}")],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO selected_workspace_file_versions VALUES('go',?1,?2,x'',1,'workspace',?3,1)",
                params![format!("{unit}.go"), format!("oid{unit}"), unit],
            )
            .unwrap();
            fixture_surface_admit(&conn, unit, Language::Go);
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(?1,?1,1,?3,?4,?5,1,?2,zeroblob(32))",
                params![
                    unit,
                    digest.as_slice(),
                    structural_format_identity(Language::Go).facts_version,
                    GO_SOURCE_FACTS_VERSION,
                    resolution_bundle_epoch(Language::Go)
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO surface_ids VALUES(?1,0,?2,0)",
                params![unit, unit * 10],
            )
            .unwrap();
        }
        assert_eq!(
            super::super::unit_summaries::member_input_selected(&conn, "go", 1, "oid1").unwrap(),
            Some(
                super::super::unit_summaries::member_input_for_derivation(&conn, "go", 1, "oid1")
                    .unwrap()
            )
        );
        // A retained set from a different binary must never supply a translation.
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) VALUES(5,1,1,1,NULL,'epoch',1,zeroblob(32),zeroblob(32))",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO surface_ids VALUES(5,0,999,0)", [])
            .unwrap();
        let read = || {
            conn.query_row(
                "SELECT dense_id FROM selected_unit_member_blobs AS members
             JOIN surface_dense AS ids ON ids.blob_id=members.blob_id
             WHERE summary_id=1 AND member_ordinal=0 AND id_space=0 AND surface_ordinal=0",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(read(), 10);
        // Keeping the summary while selecting new file facts rebinds coordinates.
        conn.execute(
            "UPDATE selected_workspace_file_versions SET blob_oid='oid2' WHERE rel_path='1.go'",
            [],
        )
        .unwrap();
        assert_eq!(read(), 20);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11581: the member bridge silently yielded no rows without the summary header and selected revision"
    )]
    fn selected_member_bridge_requires_the_summary_header_and_selected_revision() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(id INTEGER PRIMARY KEY, blob_oid TEXT, lang TEXT,
                parse_variant BLOB, generation INTEGER, UNIQUE(blob_oid,lang,parse_variant));
             CREATE TABLE workspace_file_versions(
                file_version_id INTEGER PRIMARY KEY, workspace_id TEXT NOT NULL,
                lang TEXT NOT NULL, generation INTEGER NOT NULL, rel_path TEXT NOT NULL,
                blob_oid TEXT NOT NULL, projection_digest TEXT,
                input_kind TEXT NOT NULL DEFAULT 'source', valid_from INTEGER NOT NULL,
                valid_until INTEGER, decision_digest BLOB);
             CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY, lang TEXT NOT NULL);
             CREATE TABLE resolution_unit_summary_members(summary_id INTEGER, member_ordinal INTEGER,
                rel_path TEXT, blob_id INTEGER, member_surface_fingerprint BLOB,
                member_no_facts_oid TEXT, PRIMARY KEY(summary_id,member_ordinal)) WITHOUT ROWID;",
        )
        .unwrap();
        brokk_bifrost_core::cache_db::test_install_schema_objects(
            &conn,
            &["surface_sets", "surface_ids"],
        );
        fixture_surface_authority(&conn);
        crate::analyzer::store::ensure_revisioned_workspace_views(&conn).unwrap();
        let workspace = "a".repeat(64);
        let oid = "0".repeat(40);
        conn.execute(
            "INSERT INTO temp.selected_workspace_revisions VALUES(?1,'python',0,1)",
            [&workspace],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summaries VALUES(1,'python')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path) VALUES(1,0,'pkg/model.py')",
            [],
        )
        .unwrap();
        conn.execute("INSERT INTO blobs VALUES(1,?1,'python',x'',0)", [&oid])
            .unwrap();
        conn.execute(
            "INSERT INTO workspace_file_versions(file_version_id,workspace_id,lang,generation,rel_path,blob_oid,projection_digest,input_kind,valid_from)
             VALUES(1,?1,'python',0,'pkg/model.py',?2,?3,'source',1)",
            params![workspace, oid, "0".repeat(64)],
        )
        .unwrap();
        let count = || {
            conn.query_row(
                "SELECT count(*) FROM selected_unit_member_blobs WHERE summary_id=1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(
            count(),
            1,
            "the header and selected revision must translate the member"
        );
        conn.execute("DELETE FROM resolution_unit_summaries", [])
            .unwrap();
        assert_eq!(
            count(),
            0,
            "a member without its summary header has no blob translation"
        );
        conn.execute(
            "INSERT INTO resolution_unit_summaries VALUES(1,'python')",
            [],
        )
        .unwrap();
        conn.execute("DELETE FROM temp.selected_workspace_revisions", [])
            .unwrap();
        assert_eq!(
            count(),
            0,
            "a member without a selected revision has no blob translation"
        );
    }
}

#[cfg(test)]
mod lexical_owner_plan_tests {
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_test_macros::hardwon;

    use super::super::AnalyzerStore;
    use super::super::planner_statistics::pinned_plans::{
        explain_pin, pinned, prepare_pin_context,
    };

    #[test]
    #[hardwon("#14394: lexical-owner hops scanned every blob path per hop and stalled a cold warm")]
    fn lexical_owner_hops_seek_paths_by_start_node() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut conn = store.conn.lock().unwrap();
        store
            .select_writer_workspace_snapshots(&conn, &Default::default())
            .unwrap();
        prepare_pin_context(&conn);
        let query = pinned("surface_rust_lexical_owners");
        super::super::sealed_families::fixture_rows(&mut conn, |conn| {
            conn.execute_batch("PRAGMA foreign_keys=OFF;
          INSERT INTO blobs(id,blob_oid,lang) VALUES (1,printf('%040x',1),'rust'),(2,printf('%040x',2),'rust'),(3,printf('%040x',3),'rust');
          INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros,resolution_scope) VALUES (1,0,'',0,10),(2,0,'',0,10);
          INSERT INTO surface_ids VALUES (1,5,10,0),(1,7,0,0),(1,12,1,0);
          INSERT INTO source_rust_import_contexts(blob_id,declaration_occurrence_id,declaration_start_byte,declaration_end_byte,owner_module,visibility,cfg_condition,native_scope)
            VALUES (1,1,0,1,'','private','true',10),(3,1,0,1,'','private','true',10);
          INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,declaration_occurrence_id,declaration_start_byte,declaration_end_byte)
            VALUES (1,1,'use x',0,0,1,0,1),(3,1,'use z',0,0,1,0,1);
          INSERT INTO rust_import_targets(blob_id,lang,ordinal,module_path,source_context_occurrence_id,source_import_id,is_glob,leading_absolute,is_extern_crate,is_macro_use,cfg_condition)
            VALUES (1,'rust',1,'x',1,1,NULL,NULL,NULL,NULL,NULL),(3,'rust',1,'z',1,1,NULL,NULL,NULL,NULL,NULL);
          INSERT INTO rust_import_targets(blob_id,lang,ordinal,module_path,owner_module,owner_start,owner_end,visibility)
            VALUES (2,'rust',1,'y','',0,10,'private');
          INSERT INTO temp.surface_rust_declaration_owners_source(blob_id,declaration_id,module_scope,owner_scope) VALUES(1,1,0,20);
          INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope)
            VALUES (1,1,zeroblob(32),20),(1,2,unhex(printf('%064x',1)),NULL),(1,3,unhex(printf('%064x',2)),10),
                   (2,1,zeroblob(32),10),(2,3,unhex(printf('%064x',2)),30);
          INSERT INTO resolution_paths(blob_id,path,start_node,start_lead_scoped,end_node,end_lead_scoped,body)
            VALUES (1,1,1,0,2,0,jsonb('[]')),(1,2,2,0,3,0,jsonb('[]')),
                   (2,1,1,0,3,0,jsonb('[]'));").unwrap()
        });
        let old_sql = query.sql.replace("FROM hops CROSS JOIN main.resolution_node_catalog AS node", "FROM hops JOIN main.resolution_node_catalog AS node")
            .replace("CROSS JOIN parents ON parents.blob_id=owners.blob_id", "JOIN parents ON parents.blob_id=owners.blob_id")
            .replace("CROSS JOIN main.source_rust_module_scopes AS module\n    ON module.blob_id=owners.blob_id", "JOIN main.source_rust_module_scopes AS module\n    ON module.blob_id=owners.blob_id")
            .replace("FROM owners\nCROSS JOIN main.source_rust_module_scopes AS module", "FROM owners\nJOIN main.source_rust_module_scopes AS module");
        for state in [
            Some(PlannerStatisticsState::BOTH[0]),
            Some(PlannerStatisticsState::BOTH[1]),
            None,
        ] {
            if let Some(state) = state {
                state.install(&conn);
            } else {
                conn.execute_batch("ANALYZE").unwrap();
            }
            let rows = |sql: &str| -> Vec<Vec<rusqlite::types::Value>> {
                let mut stmt = conn.prepare(sql).unwrap();
                stmt.query_map([1], |row| (0..5).map(|i| row.get(i)).collect())
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap()
            };
            let mut actual = rows(&query.sql);
            actual.sort_by_key(|row| format!("{row:?}"));
            let mut old = rows(&old_sql);
            old.sort_by_key(|row| format!("{row:?}"));
            assert_eq!(actual, old, "{state:?}");
            assert_eq!(actual.len(), 2, "{state:?}: {actual:?}");
            let old_plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {old_sql}"))
                .unwrap()
                .query_map([1], |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            eprintln!("lexical old state={state:?} plan={old_plan:#?}");
            let spelling = pinned("surface_rust_spelling_edit_lexical_owners");
            let read_spelling = |sql: &str| -> Vec<Vec<rusqlite::types::Value>> {
                conn.prepare(sql)
                    .unwrap()
                    .query_map([1, 1], |row| (0..5).map(|i| row.get(i)).collect())
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap()
            };
            let spelling_rows = read_spelling(&spelling.sql);
            assert_eq!(
                spelling_rows.len(),
                1,
                "{state:?}: spelling edit must read the root scope"
            );
            let old_spelling = spelling.sql.replace("ON import_module.blob_id=?1 AND import_module.blob_id=placed.blob_id AND import_module.ordinal=placed.module_scope", "ON +import_module.blob_id=placed.blob_id AND import_module.ordinal=placed.module_scope");
            assert_ne!(old_spelling, spelling.sql);
            assert_eq!(
                spelling_rows,
                read_spelling(&old_spelling),
                "{state:?}: spelling edit results"
            );
            let old_imports =
                super::spelling_edit_module_scopes(include_str!("surface_rust_import_owners.sql"));
            let new_imports =
                super::spelling_edit_import_owners(include_str!("surface_rust_import_owners.sql"));
            assert_ne!(old_imports, new_imports);
            let read_imports = |sql: &str, blob| -> Vec<Vec<rusqlite::types::Value>> {
                conn.prepare(sql)
                    .unwrap()
                    .query_map([blob], |row| (0..6).map(|i| row.get(i)).collect())
                    .unwrap()
                    .collect::<rusqlite::Result<_>>()
                    .unwrap()
            };
            for (blob, expected) in [
                (1, rusqlite::types::Value::Integer(1)),
                (3, rusqlite::types::Value::Null),
            ] {
                let imports = read_imports(&new_imports, blob);
                assert_eq!(
                    imports.len(),
                    1,
                    "{state:?}: blob {blob} import path must run"
                );
                assert_eq!(
                    imports[0][4], expected,
                    "{state:?}: blob {blob} module_import"
                );
                assert_eq!(
                    imports,
                    read_imports(&old_imports, blob),
                    "{state:?}: blob {blob} import owner results"
                );
            }
            let spelling_plan = explain_pin(&conn, &spelling);
            let assert_scoped = |steps: &[String], alias: &str, keys: &str| {
                assert!(
                    !steps.iter().any(|step| step == &format!("SCAN {alias}")
                        || step.starts_with(&format!("SCAN {alias} "))),
                    "{state:?}: {alias}: {steps:?}"
                );
                assert!(
                    steps
                        .iter()
                        .any(|step| step.starts_with(&format!("SEARCH {alias} "))
                            && step.contains(keys)),
                    "{state:?}: {alias} missing {keys}: {steps:?}"
                );
            };
            // Declaration/import CTEs precede the lexical-owner recursion.
            let hops = spelling_plan
                .iter()
                .position(|step| step == "MATERIALIZE hops" || step == "CO-ROUTINE hops")
                .unwrap();
            assert_scoped(&spelling_plan, "node", "blob_id=? AND local_key=?");
            assert!(
                !spelling_plan
                    .iter()
                    .any(|step| step == "SCAN import_module"
                        || step.starts_with("SCAN import_module ")),
                "{state:?}: {spelling_plan:?}"
            );
            let import_pin = pinned("surface_rust_spelling_edit_import_owners");
            let import_plan = explain_pin(&conn, &import_pin);
            assert_scoped(&import_plan, "import_module", "blob_id=? AND ordinal=?");
            let import_count = conn
                .prepare(&import_pin.sql)
                .unwrap()
                .query_map([1, 1], |row| row.get::<_, i64>(0))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                import_count,
                [0],
                "{state:?}: spelling edit import path must run"
            );
            let owner_plan = &spelling_plan[hops..];
            assert_scoped(owner_plan, "module", "blob_id=? AND ordinal=?");
            assert_scoped(owner_plan, "node", "blob_id=? AND local_key=?");
            let plan = explain_pin(&conn, &query);
            eprintln!("lexical state={state:?} plan={plan:#?}");
            assert_scoped(&plan, "module", "blob_id=? AND ordinal=?");
            assert_scoped(&plan, "node", "blob_id=? AND local_key=?");
            // The base and recursive hop steps each read one node's paths. A
            // blob-wide path range inside the recursion is quadratic per file.
            let path_steps = plan
                .iter()
                .filter(|step| step.starts_with("SEARCH path ") || step.starts_with("SCAN path"))
                .collect::<Vec<_>>();
            assert_eq!(path_steps.len(), 2, "{state:?}: {plan:?}");
            for step in path_steps {
                assert!(
                    step.contains("resolution_paths_forward (blob_id=? AND start_node=?"),
                    "{state:?}: {step} in {plan:?}"
                );
            }
        }
    }
}

#[cfg(test)]
mod demand_load_tests {
    use super::*;
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;

    fn schema() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        conn.execute_batch("PRAGMA foreign_keys=OFF; UPDATE blob_publication_witness_sequence SET store_nonce=zeroblob(16) WHERE id=1").unwrap();
        conn
    }

    fn assert_owner_not_null(
        conn: &Connection,
        table: &str,
        column: &str,
        state: PlannerStatisticsState,
    ) {
        // These views project the backing target's non-null ordinal unchanged.
        let (table, column) = match (table, column) {
            ("source_rust_import_targets", "ordinal")
            | ("source_rust_import_module_segments", "import_ordinal") => {
                ("rust_import_targets", "ordinal")
            }
            pair => pair,
        };
        let not_null: bool = conn
            .query_row(
                "SELECT \"notnull\" FROM pragma_table_info(?1) WHERE name=?2",
                params![table, column],
                |row| row.get(0),
            )
            .unwrap();
        assert!(not_null, "{state:?}: {table}.{column}");
    }

    #[test]
    fn demand_load_and_ref_owner_queries_use_leading_owner_indexes() {
        use super::super::planner_statistics::pinned_plans::{
            PinnedQuery, explain_pin, pinned_queries, prepare_pin_context,
        };
        let conn = schema();
        prepare_pin_context(&conn);
        let registered: HashMap<String, PinnedQuery> = pinned_queries()
            .into_iter()
            .map(|pin| (pin.name.clone(), pin))
            .collect();
        let entries = surface_owner_plan_pins();
        assert_eq!(entries.len(), 40);
        for relations in [
            RUST_RELATIONS,
            GO_RELATIONS,
            GO_HIERARCHY_RELATIONS,
            PYTHON_RELATIONS,
        ] {
            create_materialized_sources(&conn, relations).unwrap();
        }
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for entry in &entries {
                let pin = registered
                    .get(&entry.name)
                    .unwrap_or_else(|| panic!("missing registered pin {}", entry.name));
                assert_eq!(pin.sql, entry.sql, "{}", entry.name);
                let plan = explain_pin(&conn, pin);
                let owner = entry.owner;
                let prefix = if entry.width == 0 {
                    // The occurrence arena's integer blob key aliases rowid.
                    "USING INTEGER PRIMARY KEY (rowid=?".to_owned()
                } else {
                    format!("(blob_id=? AND {owner}=?")
                };
                assert!(
                    plan.iter()
                        .any(|step| step.starts_with("SEARCH ") && step.contains(&prefix)),
                    "{state:?}: {}: {plan:?}",
                    entry.name
                );
                assert!(
                    !plan.iter().any(|step| step.contains("AUTOMATIC")
                        || step.contains("SCAN")
                        || step.contains("TEMP B-TREE")),
                    "{state:?}: {}: {plan:?}",
                    entry.name
                );
            }
            for relations in [
                RUST_RELATIONS,
                GO_RELATIONS,
                GO_HIERARCHY_RELATIONS,
                PYTHON_RELATIONS,
            ] {
                let mut spaces = BTreeSet::new();
                for r in relations {
                    for (_, kind) in r.columns {
                        if let ColumnKind::Ref(space) = kind {
                            spaces.insert(*space);
                        }
                    }
                    if !can_demand_load_by_owner(r) {
                        continue;
                    }
                    let owner = r.membership.parts().1;
                    if let RelationSource::Table(table) = r.source {
                        assert_owner_not_null(&conn, table, owner, state);
                    }
                }
                let language = description(relations[0].language).unwrap().language;
                for space in spaces {
                    for &(table, column) in ref_owners(language, space) {
                        if table == "source_occurrences" {
                            continue;
                        }
                        if (table, column) == ("resolution_node_catalog", "source_scope") {
                            // This nullable owner is deliberately constrained by non-null probe binds.
                            let sql: String = conn
                                .query_row(
                                    "SELECT sql FROM sqlite_schema WHERE name=?1",
                                    [table],
                                    |row| row.get(0),
                                )
                                .unwrap();
                            assert!(
                                sql.contains("CHECK(source_scope IS NULL OR source_scope >= 0)"),
                                "{state:?}: {sql}"
                            );
                        } else {
                            assert_owner_not_null(&conn, table, column, state);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn occurrence_count_matches_view_even_for_malformed_children() {
        for spans in [
            None,
            Some("[]"),
            Some("[[0,1,1,1,0],[2,3,1,1,0]]"),
            Some("[[0,1,1,1,0],[0,1,1,1,0]]"),
            Some("[123, {\"bad\":1}, [0,1,1,1,0]]"),
        ] {
            let mut conn = schema();
            if let Some(spans) = spans {
                conn.execute(
                    "INSERT INTO source_occurrence_arenas VALUES(1,jsonb(?1))",
                    [spans],
                )
                .unwrap();
            }
            let expected = conn
                .prepare("SELECT occurrence_id FROM source_occurrences WHERE blob_id=1")
                .unwrap()
                .query_map([], |row| row.get::<_, i64>(0))
                .unwrap()
                .collect::<rusqlite::Result<HashSet<_>>>()
                .unwrap();
            let tx = conn.transaction().unwrap();
            let mut verification = SurfaceOwnerVerification::default();
            verify_surface_refs(
                &tx,
                1,
                Language::Rust,
                &[(3, 0), (3, 1), (3, 2), (3, 3)],
                &[],
                &[],
                &mut verification,
            )
            .unwrap();
            assert_eq!(verification.verified_owners[&3], expected, "{spans:?}");
            assert_eq!(
                verification.occurrence_count,
                Some(Some(expected.len() as i64))
            );
            // A second wave uses the same count and retains all verified owners.
            verify_surface_refs(
                &tx,
                1,
                Language::Rust,
                &[(3, 0), (3, 4)],
                &[],
                &[],
                &mut verification,
            )
            .unwrap();
            assert_eq!(verification.verified_owners[&3], expected);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3737: arena-only occurrence verification broke sparse source_occurrences table fixtures"
    )]
    fn source_occurrence_table_verification_preserves_sparse_ids() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE source_occurrences(blob_id INTEGER NOT NULL, occurrence_id INTEGER NOT NULL, PRIMARY KEY(blob_id, occurrence_id));
            INSERT INTO source_occurrences VALUES(1,0),(1,2),(2,1);").unwrap();
        let tx = conn.transaction().unwrap();
        let mut verification = SurfaceOwnerVerification::default();
        verify_surface_refs(
            &tx,
            1,
            Language::Rust,
            &[(3, 0), (3, 1), (3, 2)],
            &[],
            &[],
            &mut verification,
        )
        .unwrap();
        assert!(verification.verified_owners[&3].contains(&0));
        assert!(verification.verified_owners[&3].contains(&2));
        assert!(!verification.verified_owners[&3].contains(&1));
        assert_eq!(verification.occurrence_count, Some(None));
        assert!(verification.loaded_full_owners.contains(&(
            3,
            "source_occurrences",
            "occurrence_id"
        )));
    }

    #[test]
    fn complete_low_cardinality_owners_are_reused_across_waves() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        let mut conn = schema();
        conn.execute_batch("INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,start_byte,end_byte,start_line,end_line,provenance) VALUES(1,1,0,0,1,1,1,0),(1,2,1,2,3,1,1,0);
            INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope,kind) VALUES(1,1,zeroblob(32),42,1),(1,2,unhex(printf('%064x',2)),43,1),(1,3,unhex(printf('%064x',3)),NULL,1);").unwrap();
        let relations = [Relation {
            name: "fixture_declarations",
            source: RelationSource::Table("source_declarations"),
            language: "rust",
            membership: O(2, "declaration_id"),
            seed: Some("1"),
            columns: &[("declaration_id", R(2))],
        }];
        let rows = vec![
            conn.prepare(&seed_query_sql(&relations[0]))
                .unwrap()
                .query_map([1], |row| {
                    Ok((row.get::<_, i64>(0)?, vec![row.get::<_, Value>(2)?]))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap(),
        ];
        // Eager declarations must never be queried again, even in the first wave.
        conn.authorizer(Some(|context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Read {
                    table_name: "source_declarations",
                    ..
                }
            ) {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))
        .unwrap();
        let tx = conn.transaction().unwrap();
        let mut verification = SurfaceOwnerVerification::default();
        verify_surface_refs(
            &tx,
            1,
            Language::Rust,
            &[(2, 1), (5, 42)],
            &relations,
            &rows,
            &mut verification,
        )
        .unwrap();
        assert!(verification.verified_owners[&2].contains(&1));
        assert!(verification.verified_owners[&5].contains(&42));
        assert_eq!(verification.loaded_full_owners.len(), 2);
        // Neither the cached eager relation nor the one-shot nullable owner scan
        // may issue SQL in a later wave, including when proving an ID absent.
        tx.flush_prepared_statement_cache();
        tx.authorizer(Some(|context: AuthContext<'_>| {
            if matches!(
                context.action,
                AuthAction::Read {
                    table_name: "source_declarations" | "resolution_node_catalog",
                    ..
                }
            ) {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }))
        .unwrap();
        verify_surface_refs(
            &tx,
            1,
            Language::Rust,
            &[(2, 2), (5, 43), (5, 99)],
            &relations,
            &rows,
            &mut verification,
        )
        .unwrap();
        assert!(verification.verified_owners[&2].contains(&2));
        assert!(verification.verified_owners[&5].contains(&43));
        assert!(!verification.verified_owners[&5].contains(&99));
        assert_eq!(verification.loaded_full_owners.len(), 2);
    }

    const CLOSURE: &[Relation] = &[
        Relation {
            name: "fixture_sites",
            source: RelationSource::Table("resolution_sites"),
            language: "rust",
            membership: O(0, "site"),
            seed: Some("b.site=1"),
            columns: &[("site", R(0))],
        },
        Relation {
            name: "fixture_edges",
            source: RelationSource::Table("resolution_semantic_sites"),
            language: "rust",
            membership: O(0, "source_site"),
            seed: None,
            columns: &[("semantic_key", R(1))],
        },
        Relation {
            name: "fixture_catalog",
            source: RelationSource::Table("resolution_semantic_catalog"),
            language: "rust",
            membership: O(1, "local_key"),
            seed: None,
            columns: &[("import_source_site", R(0)), ("shared_identity", I)],
        },
    ];

    fn fixture(conn: &Connection) {
        // Supply publication admission separately from the closure fixture. No
        // source-manifest producer is under test here.
        let identity = structural_format_identity(Language::Rust);
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust',?1)",
            [resolution_bundle_epoch(Language::Rust)],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang) VALUES(1,printf('%040x',1),'rust'),(2,printf('%040x',2),'rust');").unwrap();
        conn.execute(
            "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,source_facts_version,is_complete)
            SELECT id,'rust',0,'crate',0,0,0,0,0,0,0,0,?1,1 FROM blobs",
            [identity.facts_version],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state)
            SELECT id,?1,?2,0,0,0,0,0,0,0,1,0,'building' FROM blobs",
            params![identity.facts_version, identity.witness.as_ref().map(|w| w.as_slice())],
        )
        .unwrap();
        conn.execute_batch("UPDATE source_fact_manifests SET publication_state='complete'")
            .unwrap();
        conn.execute_batch("INSERT INTO resolution_identities(id,identity_digest) VALUES(1,zeroblob(32)),(2,unhex(printf('%064x',2)));
            INSERT INTO resolution_sites(blob_id,site,role,namespace) SELECT id,1,0,0 FROM blobs UNION ALL SELECT id,2,0,0 FROM blobs;
            INSERT INTO resolution_semantic_sites(blob_id,source_site,namespace,semantic_role,semantic_key) SELECT id,1,'value','reference',10 FROM blobs UNION ALL SELECT id,2,'value','reference',20 FROM blobs;
            INSERT INTO resolution_semantic_catalog(blob_id,local_key,identity_digest,import_source_site,import_start_byte,import_end_byte,import_route_kind) SELECT id,10,zeroblob(32),2,0,1,'named' FROM blobs;
            INSERT INTO resolution_semantic_catalog(blob_id,local_key,shared_identity) SELECT id,20,2 FROM blobs;").unwrap();
    }

    fn input(relations: &[Relation]) -> SurfaceDescription<'_> {
        let identity = structural_format_identity(Language::Rust);
        SurfaceDescription {
            relations,
            language: Language::Rust,
            source_header: "SELECT id FROM blobs WHERE blob_oid=?1 AND generation=?2 AND ?3=?4",
            source_version: identity.facts_version,
            header_version: identity.facts_version,
            auxiliary_version: None,
        }
    }

    fn prepare_fixture(conn: &Connection) {
        fixture(conn);
        conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) SELECT id,'rust','rust',?1,zeroblob(32),0,1,0,'complete' FROM blobs", [resolution_bundle_epoch(Language::Rust)]).unwrap();
        conn.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    }

    fn ids(conn: &Connection, blob: i64) -> Vec<(i64, i64, i64)> {
        conn.prepare("SELECT id_space,dense_id,surface_ordinal FROM surface_ids JOIN surface_sets USING(set_id) WHERE blob_id=?1 ORDER BY id_space,dense_id").unwrap().query_map([blob], |row| Ok((row.get(0)?,row.get(1)?,row.get(2)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap()
    }

    #[test]
    fn multihop_closure_ignores_unadmitted_dangling_rows_and_retires_admitted_dangling_sets() {
        let mut conn = schema();
        prepare_fixture(&conn);
        let tx = conn.transaction().unwrap();
        let mut digests = HashMap::default();
        let oid = format!("{:040x}", 1);
        let compute = |digests: &mut HashMap<_, _>| {
            stage_and_fingerprint_tx(&tx, 1, &oid, 0, input(CLOSURE), digests)
        };
        let fp = compute(&mut digests).unwrap().0.unwrap();
        assert_eq!(ids(&tx, 1), [(0, 1, 0), (0, 2, 1), (1, 10, 0), (1, 20, 1)]);
        // An explicit canonical encoding pins the expected surviving rows, not
        // just parity between two executions of the same worklist.
        let mut expected = CanonicalHasher::new(b"bifrost-surface-fingerprint:v1");
        expected.value(&list_digest(CLOSURE));
        let digest = {
            let mut d = vec![0; 32];
            d[31] = 2;
            d
        };
        let canonical = [
            vec![
                vec![Value::Integer(0), Value::Integer(0), Value::Integer(0)],
                vec![Value::Integer(1), Value::Integer(0), Value::Integer(1)],
            ],
            vec![
                vec![Value::Integer(0), Value::Integer(1), Value::Integer(0)],
                vec![Value::Integer(1), Value::Integer(1), Value::Integer(1)],
            ],
            vec![
                vec![
                    Value::Integer(0),
                    Value::Integer(0),
                    Value::Integer(1),
                    Value::Null,
                ],
                vec![Value::Integer(1), Value::Null, Value::Blob(digest)],
            ],
        ];
        for (r, rows) in CLOSURE.iter().zip(canonical) {
            expected.value(r.name.as_bytes());
            let mut rows = rows.into_iter().map(encode_surface_row).collect::<Vec<_>>();
            rows.sort();
            expected.value(&(rows.len() as u64).to_be_bytes());
            for row in rows {
                hash_value(&mut expected, &Value::Blob(row));
            }
        }
        assert_eq!(fp, expected.finish());
        tx.execute_batch(
            "DELETE FROM surface_sets WHERE blob_id=1;
            INSERT INTO resolution_semantic_sites VALUES(1,99,'value','reference',9999);",
        )
        .unwrap();
        assert_eq!(compute(&mut digests).unwrap().0, Some(fp));
        // Keep another list for the same publication: refusal must retire it too.
        tx.execute_batch("UPDATE surface_sets SET list_digest=zeroblob(32) WHERE blob_id=1;
            UPDATE resolution_semantic_sites SET semantic_key=999 WHERE blob_id=1 AND source_site=2;").unwrap();
        let error = compute(&mut digests).unwrap_err();
        let rusqlite::Error::UserFunctionError(error) = error else {
            panic!("{error}");
        };
        let error = error.downcast_ref::<DanglingSurfaceRef>().unwrap();
        assert_eq!((error.blob_id, error.id_space, error.dense_id), (1, 1, 999));
        assert!(ids(&tx, 1).is_empty());
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM surface_sets WHERE blob_id=1",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn surface_ids_flush_across_64_8_1_boundaries() {
        let mut conn = schema();
        prepare_fixture(&conn);
        conn.execute_batch(
            "DELETE FROM resolution_sites;
            WITH RECURSIVE n(id) AS (VALUES(0) UNION ALL SELECT id+1 FROM n WHERE id<72)
            INSERT INTO resolution_sites(blob_id,site,role,namespace) SELECT 1,id,0,0 FROM n;",
        )
        .unwrap();
        let relations = [Relation {
            seed: Some("1"),
            ..CLOSURE[0]
        }];
        let tx = conn.transaction().unwrap();
        let (fp, cost) = stage_and_fingerprint_tx(
            &tx,
            1,
            &format!("{:040x}", 1),
            0,
            input(&relations),
            &mut HashMap::default(),
        )
        .unwrap();
        assert!(fp.is_some());
        assert_eq!(cost.logical_rows, 74);
        assert_eq!(ids(&tx, 1), (0..73).map(|n| (0, n, n)).collect::<Vec<_>>());
    }

    #[test]
    fn batch_identity_digest_cache_reuses_entries_across_blobs_in_one_transaction() {
        let mut conn = schema();
        prepare_fixture(&conn);
        let tx = conn.transaction().unwrap();
        let mut batch = SurfaceBatch::default();
        let first = compute_surface_input_tx(
            &tx,
            1,
            &format!("{:040x}", 1),
            0,
            input(CLOSURE),
            &mut batch.identity_digests,
        )
        .unwrap()
        .0
        .unwrap();
        assert_eq!(batch.identity_digests.len(), 1);
        assert_eq!(batch.identity_digests[&2].len(), 32);
        tx.flush_prepared_statement_cache();
        tx.authorizer(Some(|context: rusqlite::hooks::AuthContext<'_>| {
            if matches!(
                context.action,
                rusqlite::hooks::AuthAction::Read {
                    table_name: "resolution_identities",
                    ..
                }
            ) {
                rusqlite::hooks::Authorization::Deny
            } else {
                rusqlite::hooks::Authorization::Allow
            }
        }))
        .unwrap();
        let second = compute_surface_input_tx(
            &tx,
            2,
            &format!("{:040x}", 2),
            0,
            input(CLOSURE),
            &mut batch.identity_digests,
        )
        .unwrap()
        .0
        .unwrap();
        assert_eq!(second, first);
        assert_eq!(batch.identity_digests.len(), 1);
        assert_eq!(ids(&tx, 2), ids(&tx, 1));
    }
}

#[cfg(test)]
mod surface_owners_and_trait_context_plan_tests {
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    use brokk_bifrost_test_macros::hardwon;
    use rusqlite::StatementStatus;

    use super::super::AnalyzerStore;
    use super::super::planner_statistics::pinned_plans::{
        explain_pin, pinned, prepare_pin_context,
    };
    use super::*;

    const CLIFF_LEGACY_DECLARATION: &str = r#"WITH items AS (
  SELECT blob_id, declaration_id FROM main.source_rust_declaration_properties WHERE blob_id=?1
  UNION
  SELECT blob_id, declaration FROM main.resolution_rust_declaration_authorities WHERE blob_id=?1
  UNION
  SELECT blob_id, declaration_id FROM main.source_rust_items WHERE blob_id=?1 AND item_kind='impl'
), blob_modules AS MATERIALIZED (
  SELECT ordinal, body_start, body_end
  FROM main.rust_module_scopes
  WHERE blob_id=?1
), native_owners AS MATERIALIZED (
  SELECT DISTINCT authority.blob_id, authority.declaration, lexical.scope
  FROM temp.surface_rust_lexical_declarations_source AS lexical
  CROSS JOIN main.resolution_rust_declaration_authorities AS authority
    ON authority.blob_id=lexical.blob_id AND authority.semantic_key=lexical.semantic_key
  WHERE lexical.blob_id=?1
), resolved_owners AS (
  SELECT native.blob_id, native.declaration AS declaration_id, native.scope AS owner_scope
  FROM native_owners AS native
  LEFT JOIN main.source_rust_items AS impl_item
    ON impl_item.item_kind='impl' AND impl_item.blob_id=native.blob_id AND impl_item.declaration_id=native.declaration
  WHERE impl_item.declaration_id IS NULL
  UNION ALL
  SELECT item.blob_id, item.declaration_id,
         CASE WHEN impl_item.declaration_id IS NOT NULL THEN impl.enclosing_scope
              ELSE NULL END AS owner_scope
  FROM items AS item
  LEFT JOIN main.source_rust_items AS impl_item
    ON impl_item.item_kind='impl' AND impl_item.blob_id=item.blob_id AND impl_item.declaration_id=item.declaration_id
  LEFT JOIN main.resolution_rust_impl_declarations AS impl
    ON impl.blob_id=item.blob_id AND impl.declaration=item.declaration_id
  WHERE impl_item.declaration_id IS NOT NULL
     OR item.declaration_id NOT IN (SELECT declaration FROM native_owners)
)
SELECT DISTINCT resolved.blob_id, resolved.declaration_id,
       COALESCE(module.ordinal, 0) AS module_scope,
       resolved.owner_scope
FROM resolved_owners AS resolved
JOIN main.source_declarations AS declaration USING(blob_id, declaration_id)
LEFT JOIN blob_modules AS module
  ON declaration.start_byte>=module.body_start
 AND declaration.end_byte<=module.body_end
 AND NOT EXISTS(SELECT 1 FROM blob_modules AS inner_module
                WHERE declaration.start_byte>=inner_module.body_start
                  AND declaration.end_byte<=inner_module.body_end
                  AND inner_module.body_start>module.body_start)
-- NULL impl.enclosing_scope is unknown, including replayed impls. Never infer
-- its owner from the impl subject reference or replace it with a root identity.
"#;
    const CLIFF_LEGACY_IMPL: &str = r#"WITH impls AS (SELECT blob_id,impl_site,impl_start_byte,impl_end_byte FROM main.resolution_trait_implementations WHERE blob_id=?1 UNION SELECT blob_id,impl_site,impl_start_byte,impl_end_byte FROM main.resolution_inherent_implementations WHERE blob_id=?1) SELECT DISTINCT impl.blob_id,impl.impl_site,COALESCE(module.ordinal,0) AS module_scope FROM impls AS impl LEFT JOIN main.rust_module_scopes AS module ON module.blob_id=impl.blob_id AND impl.impl_start_byte>=module.body_start AND impl.impl_end_byte<=module.body_end AND NOT EXISTS(SELECT 1 FROM main.rust_module_scopes AS inner_module WHERE inner_module.blob_id=impl.blob_id AND impl.impl_start_byte>=inner_module.body_start AND impl.impl_end_byte<=inner_module.body_end AND inner_module.body_start>module.body_start)"#;
    const CLIFF_LEGACY_IMPORT: &str = r#"WITH placed AS (
  SELECT imports.blob_id, imports.ordinal AS import_ordinal,
         imports.native_scope AS owner_scope, imports.local_start IS NULL AS extern_root_eligible,
         COALESCE(module.ordinal, 0) AS module_scope
  FROM main.source_rust_import_targets AS imports
  LEFT JOIN main.source_imports AS declaration
    ON declaration.blob_id=imports.blob_id AND declaration.import_id=imports.source_import_id
  LEFT JOIN main.rust_module_scopes AS module
    ON module.blob_id=imports.blob_id AND declaration.declaration_start_byte>=module.body_start
   AND declaration.declaration_end_byte<=module.body_end
   AND NOT EXISTS(SELECT 1 FROM main.rust_module_scopes AS inner_module
                  WHERE inner_module.blob_id=imports.blob_id
                    AND declaration.declaration_start_byte>=inner_module.body_start
                    AND declaration.declaration_end_byte<=inner_module.body_end
                    AND inner_module.body_start>module.body_start)
  WHERE imports.blob_id=?1
)
SELECT placed.blob_id, placed.import_ordinal, placed.module_scope, placed.owner_scope,
       placed.owner_scope=module.resolution_scope AS module_import,
       placed.extern_root_eligible
FROM placed
LEFT JOIN main.source_rust_module_scopes AS module
  ON +module.blob_id=placed.blob_id AND module.ordinal=placed.module_scope
"#;
    const CLIFF_LEGACY_EXPANSION: &str = r#"SELECT expansion.blob_id, expansion.invocation_occurrence_id AS invocation,
       COALESCE(module.ordinal, 0) AS module_scope,
       expansion.context_occurrence_id AS context,
       expansion.source_position IN (0, 1) AS item_position
FROM main.source_rust_item_macro_expansions AS expansion
LEFT JOIN main.rust_module_scopes AS module
  ON module.blob_id=expansion.blob_id AND expansion.invocation_start_byte>=module.body_start
 AND expansion.invocation_end_byte<=module.body_end
 AND NOT EXISTS(SELECT 1 FROM main.rust_module_scopes AS inner_module
                WHERE inner_module.blob_id=expansion.blob_id
                  AND expansion.invocation_start_byte>=inner_module.body_start
                  AND expansion.invocation_end_byte<=inner_module.body_end
                  AND inner_module.body_start>module.body_start)
WHERE expansion.blob_id=?1
"#;

    const CLIFF_NAMES: [&str; 4] = [
        "surface_rust_declaration_owners",
        "surface_rust_impl_owners",
        "surface_rust_import_owners",
        "surface_rust_expansion_owners",
    ];

    fn cliff_fixture(conn: &Connection, blobs: i64, modules: i64) {
        setup_sql_fixture(conn);
        seed_sql_fixture(conn, 4);
        conn.execute("WITH RECURSIVE b(id) AS (VALUES(3) UNION ALL SELECT id+1 FROM b WHERE id<?1) INSERT INTO blobs(id,blob_oid,lang) SELECT id,printf('%040x',id),'rust' FROM b WHERE id<=?1", [blobs]).unwrap();
        conn.execute_batch("INSERT OR IGNORE INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) SELECT id,1,0,0,1000,0,2,1,0,1,1,1,1,0,0,1 FROM blobs;
          INSERT OR IGNORE INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros) SELECT id,0,'',0 FROM blobs;
          INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,declaration_occurrence_id,declaration_start_byte,declaration_end_byte) SELECT id,1,'use x',0,0,1,10,11 FROM blobs;
          INSERT INTO rust_import_targets(blob_id,lang,ordinal,source_import_id,module_path,owner_module,owner_start,owner_end,visibility,is_glob,leading_absolute,is_extern_crate,is_macro_use) SELECT id,'rust',1,1,'x','',0,1000,'private',NULL,NULL,NULL,NULL FROM blobs;
          INSERT INTO rust_import_targets(blob_id,lang,ordinal,source_import_id,module_path,local_start,local_end,owner_module,owner_start,owner_end,visibility) SELECT id,'rust',2,NULL,'x',5,15,'',0,1000,'private' FROM blobs;
          INSERT INTO rust_import_targets(blob_id,lang,ordinal,source_import_id,module_path,owner_module,owner_start,owner_end,visibility,is_glob,leading_absolute,is_extern_crate,is_macro_use) SELECT id,'rust',3,999,'x','',0,1000,'private',NULL,NULL,NULL,NULL FROM blobs;
          INSERT INTO source_rust_item_macro_expansions(blob_id,invocation_occurrence_id,context_occurrence_id,source_position,expansion_kind,invocation_start_byte,invocation_end_byte) SELECT id,1,0,0,1,10,11 FROM blobs;
          INSERT INTO source_rust_item_macro_expansions(blob_id,invocation_occurrence_id,context_occurrence_id,source_position,expansion_kind,invocation_start_byte,invocation_end_byte) SELECT id,2,0,2,1,2000,2001 FROM blobs;
          INSERT INTO resolution_inherent_implementations(blob_id,relation_key,position,terminal_spelling,impl_site,impl_start_byte,impl_end_byte) SELECT id,999,0,'T',999,2000,2001 FROM blobs;
          UPDATE source_declarations SET start_byte=2000,end_byte=2001 WHERE declaration_id=4;").unwrap();
        for m in 1..=modules {
            conn.execute("INSERT INTO source_rust_module_declarations(blob_id,declaration_id,module_name,body_occurrence_id,body_provenance,macro_use,test_gated,body_start_byte,body_end_byte) SELECT id,10000+?1,'m',10000+?1,0,0,0,?1,1000 FROM blobs", [m]).unwrap();
            conn.execute("INSERT INTO source_rust_module_scopes(blob_id,ordinal,parent_ordinal,declaration_id,module_name,imports_macros) SELECT id,?1,0,10000+?1,'m',0 FROM blobs", [m]).unwrap();
        }
        conn.execute_batch("UPDATE source_declarations SET start_byte=100,end_byte=101 WHERE declaration_id!=4;
          UPDATE resolution_trait_implementations SET impl_start_byte=100,impl_end_byte=101;
          UPDATE source_imports SET declaration_start_byte=100,declaration_end_byte=101;
          UPDATE source_rust_item_macro_expansions SET invocation_start_byte=100,invocation_end_byte=101 WHERE invocation_occurrence_id=1;").unwrap();
    }

    #[test]
    #[hardwon(
        "#15564: global module materialization and correlated deepest-module searches caused store and module scaling cliffs"
    )]
    fn surface_module_scope_cliffs() {
        let mut failures = Vec::new();
        for state in PlannerStatisticsState::BOTH {
            for (axis, sizes) in [("B", [64, 128, 256]), ("M", [16, 32, 64])] {
                let mut counts = [[0; 3]; 4];
                for (i, size) in sizes.into_iter().enumerate() {
                    let store = AnalyzerStore::open_ephemeral().unwrap();
                    let conn = store.conn.lock().unwrap();
                    cliff_fixture(
                        &conn,
                        if axis == "B" { size } else { 2 },
                        if axis == "M" { size } else { 2 },
                    );
                    seal_sql_fixture(&conn);
                    state.install(&conn);
                    for (q, name) in CLIFF_NAMES.iter().enumerate() {
                        let query = pinned(name);
                        let mut stmt = conn.prepare(&query.sql).unwrap();
                        let mut rows = stmt.query([1]).unwrap();
                        let mut n = 0;
                        while rows.next().unwrap().is_some() {
                            n += 1;
                        }
                        assert!(n > 0);
                        drop(rows);
                        counts[q][i] = stmt.get_status(StatementStatus::VmStep);
                    }
                }
                for (name, steps) in CLIFF_NAMES.iter().zip(counts) {
                    eprintln!("#15564 {state:?} {axis} {name}: {steps:?}");
                    let bad = if axis == "B" {
                        f64::from(steps[2]) / f64::from(steps[0]) >= 1.15
                    } else {
                        steps
                            .windows(2)
                            .any(|w| f64::from(w[1]) / f64::from(w[0]) >= 2.5)
                    };
                    if bad {
                        failures.push((state, axis, name, steps));
                    }
                }
            }
        }
        assert!(failures.is_empty(), "module scope cliffs: {failures:?}");
    }

    #[test]
    #[hardwon("#15564: grouping every declaration-module pair buffered N times nesting depth rows")]
    fn surface_module_scope_declarations_scale() {
        for state in PlannerStatisticsState::BOTH {
            for depth in [1, 16] {
                let mut steps = Vec::new();
                for n in [256, 512, 1024] {
                    let store = AnalyzerStore::open_ephemeral().unwrap();
                    let conn = store.conn.lock().unwrap();
                    cliff_fixture(&conn, 2, depth);
                    conn.execute("WITH RECURSIVE ids(id) AS (VALUES(5) UNION ALL SELECT id+1 FROM ids WHERE id<?1)
                      INSERT INTO source_declarations(blob_id,declaration_id,occurrence_id,start_byte,end_byte,start_line,end_line,provenance)
                      SELECT 1,id,id,100,101,1,1,0 FROM ids", [n]).unwrap();
                    conn.execute_batch("INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition)
                      SELECT blob_id,declaration_id,'private','true' FROM source_declarations WHERE blob_id=1 AND declaration_id>=5;
                      INSERT INTO resolution_rust_declaration_authorities(blob_id,semantic_key,source_site,declaration,module_context,cfg_condition)
                      SELECT blob_id,declaration_id,declaration_id,declaration_id,0,jsonb('[]') FROM source_declarations WHERE blob_id=1 AND declaration_id>=5;
                      INSERT INTO temp.surface_rust_lexical_declarations_source(blob_id,scope,semantic_key,namespace,spelling)
                      SELECT blob_id,100,declaration_id,'type','T' FROM source_declarations WHERE blob_id=1 AND declaration_id>=5;").unwrap();
                    seal_sql_fixture(&conn);
                    state.install(&conn);
                    let query = pinned(DECLARATION_OWNERS);
                    let mut statement = conn.prepare(&query.sql).unwrap();
                    let mut rows = statement.query([1]).unwrap();
                    let mut count = 0;
                    while rows.next().unwrap().is_some() {
                        count += 1;
                    }
                    assert_eq!(count, n);
                    drop(rows);
                    steps.push(statement.get_status(StatementStatus::VmStep));
                }
                eprintln!("#15564 declarations {state:?} N=[256,512,1024] D={depth}: {steps:?}");
                assert!(
                    steps
                        .windows(2)
                        .all(|w| f64::from(w[1]) / f64::from(w[0]) < 2.5),
                    "nonlinear declaration scaling: {steps:?}"
                );
            }
        }
    }

    fn cliff_observed(
        conn: &Connection,
        sql: &str,
        blob: i64,
    ) -> (Vec<Vec<Value>>, BTreeSet<Read>) {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        use std::sync::{Arc, Mutex};
        let reads = Arc::new(Mutex::new(BTreeSet::new()));
        let capture = Arc::clone(&reads);
        let restore = super::super::connection_authorizer::restore_guard_on_drop(conn);
        super::super::connection_authorizer::compose_guard(conn, move |ctx: AuthContext<'_>| {
            if let AuthAction::Read {
                table_name,
                column_name,
            } = ctx.action
            {
                capture.lock().unwrap().insert((
                    ctx.database_name.map(str::to_owned),
                    table_name.to_owned(),
                    column_name.to_owned(),
                ));
            }
            Authorization::Allow
        })
        .unwrap();
        let mut stmt = conn.prepare(sql).unwrap();
        let columns = stmt.column_count();
        let mut rows = stmt
            .query_map([blob], |row| {
                (0..columns)
                    .map(|i| row.get(i))
                    .collect::<rusqlite::Result<Vec<Value>>>()
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        rows.sort_by_key(|row| format!("{row:?}"));
        drop(restore);
        (rows, Arc::into_inner(reads).unwrap().into_inner().unwrap())
    }

    #[test]
    #[hardwon(
        "#15564+#15394+#15462: deepest module ties, narrower siblings, missing imports and roots must preserve exact rows and authorizer reads"
    )]
    fn surface_module_scope_parity() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        cliff_fixture(&conn, 8, 2);
        conn.execute_batch("INSERT INTO source_rust_module_declarations(blob_id,declaration_id,module_name,body_occurrence_id,body_provenance,macro_use,test_gated,body_start_byte,body_end_byte) VALUES (1,20001,'tie',20001,0,0,0,2,900),(1,20002,'short',20002,0,0,0,2,50);
          INSERT INTO source_rust_module_scopes(blob_id,ordinal,parent_ordinal,declaration_id,module_name,imports_macros) VALUES (1,3,0,20001,'tie',0),(1,4,0,20002,'short',0);
          INSERT INTO source_imports(blob_id,import_id,statement,is_wildcard,is_global,declaration_occurrence_id,declaration_start_byte,declaration_end_byte) VALUES (1,4,'use x',0,0,4,2000,2001);
          INSERT INTO rust_import_targets(blob_id,lang,ordinal,source_import_id,module_path,owner_module,owner_start,owner_end,visibility,is_glob,leading_absolute,is_extern_crate,is_macro_use) VALUES (1,'rust',4,4,'x','',0,1000,'private',NULL,NULL,NULL,NULL);").unwrap();
        seal_sql_fixture(&conn);
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (name, legacy) in CLIFF_NAMES.into_iter().zip([
                CLIFF_LEGACY_DECLARATION,
                CLIFF_LEGACY_IMPL,
                CLIFF_LEGACY_IMPORT,
                CLIFF_LEGACY_EXPANSION,
            ]) {
                for blob in [1, 2] {
                    let query = pinned(name);
                    let (rows, reads) = cliff_observed(&conn, &query.sql, blob);
                    let (old, old_reads) = cliff_observed(&conn, legacy, blob);
                    assert_eq!(rows, old, "{name} {state:?} blob={blob}");
                    let added = reads.difference(&old_reads).collect::<Vec<_>>();
                    let removed = old_reads.difference(&reads).collect::<Vec<_>>();
                    assert!(
                        added.is_empty() && removed.is_empty(),
                        "{name} {state:?}: added={added:?}, removed={removed:?}"
                    );
                    assert!(rows.iter().all(|r| r[0] == Value::Integer(blob)));
                    assert!(
                        rows.iter().any(|r| r[2] == Value::Integer(0)),
                        "missing root {name}"
                    );
                    if blob == 1 {
                        assert!(
                            rows.iter().any(|r| r[2] == Value::Integer(2)),
                            "missing deepest {name}"
                        );
                        assert!(
                            rows.iter().any(|r| r[2] == Value::Integer(3)),
                            "missing tie {name}"
                        );
                        assert!(
                            rows.iter().all(|r| r[2] != Value::Integer(4)),
                            "narrow sibling leaked {name}"
                        );
                    }
                    eprintln!(
                        "#15564 parity {name} {state:?} blob={blob}: {} rows; added={added:?}, removed={removed:?}",
                        rows.len()
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#15564: every Rust owner query must seek blob-local primary keys on fresh and populated stores"
    )]
    fn surface_module_scope_plans() {
        for populated in [false, true] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            store
                .select_writer_workspace_snapshots(&conn, &Default::default())
                .unwrap();
            prepare_pin_context(&conn);
            if populated {
                cliff_fixture(&conn, 64, 16);
                seal_sql_fixture(&conn);
            }
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                for name in CLIFF_NAMES {
                    let plan = explain_pin(&conn, &pinned(name));
                    eprintln!("#15564 {name} {state:?} populated={populated}: {plan:#?}");
                    for forbidden in [
                        "SCAN source_facts",
                        "MATERIALIZE rust_module_scopes",
                        "MATERIALIZE main.rust_module_scopes",
                        "USE TEMP B-TREE FOR GROUP BY",
                        "SCAN declaration",
                        "SCAN source_declarations",
                    ] {
                        assert!(
                            !plan.iter().any(|s| s.contains(forbidden)),
                            "{name}: {forbidden}: {plan:#?}"
                        );
                    }
                    for required in [
                        "MATERIALIZE blob_modules",
                        "MATERIALIZE placed",
                        "AUTOMATIC COVERING INDEX (body_start=?)",
                        "SEARCH source_facts USING PRIMARY KEY (blob_id=?)",
                        "SEARCH manifest USING INTEGER PRIMARY KEY (rowid=?)",
                        "SEARCH scope USING PRIMARY KEY (blob_id=?)",
                    ] {
                        assert!(
                            plan.iter().any(|s| s.contains(required)),
                            "{name}: {required}: {plan:#?}"
                        );
                    }
                    let required: &[&str] = match name {
                        "surface_rust_declaration_owners" => &[
                            "SEARCH declaration USING PRIMARY KEY (blob_id=? AND declaration_id=?)",
                        ],
                        "surface_rust_impl_owners" => &[
                            "SEARCH main.resolution_trait_implementations USING PRIMARY KEY (blob_id=?)",
                            "SEARCH main.resolution_inherent_implementations USING PRIMARY KEY (blob_id=?)",
                        ],
                        "surface_rust_expansion_owners" => {
                            &["SEARCH expansion USING PRIMARY KEY (blob_id=?)"]
                        }
                        _ => &["SEARCH target USING PRIMARY KEY (blob_id=?)"],
                    };
                    for &required in required {
                        assert!(
                            plan.iter().any(|s| s.contains(required)),
                            "{name}: {required}: {plan:#?}"
                        );
                    }
                }
            }
        }
    }

    const DECLARATION_OWNERS: &str = "surface_rust_declaration_owners";
    const REFERENCE_CONTEXTS: &str = "surface_rust_resolution_rust_reference_contexts";

    fn setup_sql_fixture(conn: &Connection) {
        super::super::connection_authorizer::clear_fixture_authorizer(conn);
        // The SQL fixtures exercise the production schema with hand-selected
        // coordinates, including missing facts a complete publisher cannot emit.
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             CREATE TEMP TABLE fixture_keys(id INTEGER PRIMARY KEY);",
        )
        .unwrap();
        create_materialized_sources(conn, RUST_RELATIONS).unwrap();
    }

    fn seed_sql_fixture(conn: &Connection, n: i64) {
        conn.execute(
            "WITH RECURSIVE keys(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM keys WHERE id<?1)
             INSERT INTO fixture_keys SELECT id FROM keys",
            [n],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES (1,printf('%040x',1),'rust'),(2,printf('%040x',2),'rust');
             INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES (1,1,0,0,90,0,2,1,0,1,1,1,1,0,0,1),(2,1,0,0,90,0,2,1,0,1,1,1,1,0,0,1);
             INSERT INTO source_rust_module_scopes(blob_id,ordinal,module_name,imports_macros)
             VALUES (1,0,'',0),(2,0,'',0);

             INSERT INTO source_declarations
               (blob_id,declaration_id,occurrence_id,start_byte,end_byte,start_line,end_line,provenance)
             SELECT blobs.id,fixture_keys.id,fixture_keys.id,10,11,1,1,0
             FROM blobs CROSS JOIN fixture_keys;
             INSERT INTO source_rust_declaration_properties(blob_id,declaration_id,visibility,cfg_condition)
             SELECT blob_id,declaration_id,'private','true' FROM source_declarations;
             INSERT INTO resolution_rust_declaration_authorities
               (blob_id,semantic_key,source_site,declaration,module_context,cfg_condition)
             SELECT blob_id,declaration_id,declaration_id,declaration_id,0,jsonb('[]')
             FROM source_declarations;
             INSERT INTO temp.surface_rust_lexical_declarations_source(blob_id,scope,semantic_key,namespace,spelling)
             SELECT blobs.id,blobs.id*100,fixture_keys.id,'type','T'
             FROM blobs CROSS JOIN fixture_keys;

             INSERT INTO resolution_rust_reference_contexts
               (blob_id,semantic_key,source_site,source_occurrence,module_context,cfg_condition)
             SELECT blobs.id,fixture_keys.id,fixture_keys.id,fixture_keys.id+10,0,jsonb('[]')
             FROM blobs CROSS JOIN fixture_keys;
             INSERT INTO resolution_trait_implementations
               (blob_id,relation_key,side,position,terminal_spelling,impl_site,impl_start_byte,impl_end_byte)
             SELECT blobs.id,fixture_keys.id,'subject',0,'T',fixture_keys.id,10,11
             FROM blobs CROSS JOIN fixture_keys WHERE fixture_keys.id % 2 = blobs.id % 2;",
        )
        .unwrap();
    }

    fn seal_sql_fixture(conn: &Connection) {
        // Only the direct SQL fixtures bypass the manifest publication gate.
        conn.execute_batch("DROP TRIGGER source_fact_manifests_must_start_building")
            .unwrap();
        let identity = structural_format_identity(Language::Rust);
        conn.execute(
            "INSERT INTO source_fact_manifests
               (blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,
                declaration_unit_count,node_count,role_count,occurrence_role_count,
                logical_rows,payload_bytes,publication_state)
             SELECT id,?1,?2,100,0,0,0,0,0,0,1,0,'complete' FROM blobs",
            params![identity.facts_version, identity.witness.as_ref().map(|w| w.as_slice())],
        )
        .unwrap();
    }

    #[test]
    #[hardwon("#15469: per-blob Rust surface owners and trait seeds took quadratic VM work")]
    fn surface_queries_scale_with_blob_rows() {
        let queries = [
            ("#8", pinned(DECLARATION_OWNERS)),
            ("#9", pinned(REFERENCE_CONTEXTS)),
        ];
        let owners = &queries[0].1;
        let contexts = &queries[1].1;
        let root_only_blob = [Value::Integer(2)];
        let mut failures = Vec::new();
        let mut containment_failures = Vec::new();
        for state in PlannerStatisticsState::BOTH {
            let mut counts = [[0; 3]; 2];
            for (size, n) in [1024, 2048, 4096].into_iter().enumerate() {
                let store = AnalyzerStore::open_ephemeral().unwrap();
                let conn = store.conn.lock().unwrap();
                setup_sql_fixture(&conn);
                seed_sql_fixture(&conn, n);
                // Both blobs have the same declarations and owner incidence.
                // Blob 1 adds two nested modules containing every declaration.
                conn.execute_batch(
                    "INSERT INTO source_rust_module_declarations
                       (blob_id,declaration_id,module_name,body_occurrence_id,body_provenance,
                        macro_use,test_gated,body_start_byte,body_end_byte)
                     VALUES (1,10001,'outer',10001,0,0,0,5,80),
                            (1,10002,'inner',10002,0,0,0,8,70);
                     INSERT INTO source_rust_module_scopes
                       (blob_id,ordinal,parent_ordinal,declaration_id,module_name,imports_macros)
                     VALUES (1,1,0,10001,'outer',0),(1,2,1,10002,'inner',0);",
                )
                .unwrap();
                seal_sql_fixture(&conn);
                state.install(&conn);
                let vm_steps = |sql: &str, params: &[Value]| {
                    let mut statement = conn.prepare(sql).unwrap();
                    let mut rows = statement.query(rusqlite::params_from_iter(params)).unwrap();
                    let mut count = 0;
                    while rows.next().unwrap().is_some() {
                        count += 1;
                    }
                    drop(rows);
                    assert_eq!(count, n, "{state}, N={n}, {params:?}: {sql}");
                    statement.get_status(StatementStatus::VmStep)
                };
                let single_path = [
                    vm_steps(&owners.sql, &owners.params),
                    vm_steps(&owners.sql, &root_only_blob),
                ];
                conn.execute_batch(
                    "INSERT INTO temp.surface_rust_lexical_declarations_source
                       (blob_id,scope,semantic_key,namespace,spelling)
                     SELECT blob_id,scope,semantic_key,'value',spelling
                     FROM temp.surface_rust_lexical_declarations_source;",
                )
                .unwrap();
                let two_paths = [
                    vm_steps(&owners.sql, &owners.params),
                    vm_steps(&owners.sql, &root_only_blob),
                ];
                // Extra paths cost lexical reads and deduplication in either
                // blob. They must add no further work from the inline modules.
                let additional_work =
                    [two_paths[0] - single_path[0], two_paths[1] - single_path[1]];
                eprintln!(
                    "#8 {state:?} N={n} (nested, root-only) single path: {single_path:?}; two paths: {two_paths:?}; added: {additional_work:?}"
                );
                if additional_work[0] != additional_work[1] {
                    containment_failures.push((state, n, additional_work));
                }
                counts[0][size] = two_paths[0];
                counts[1][size] = vm_steps(&contexts.sql, &contexts.params);
            }
            for ((name, _), [small, medium, large]) in queries.iter().zip(counts) {
                let ratios = [
                    f64::from(medium) / f64::from(small),
                    f64::from(large) / f64::from(medium),
                ];
                eprintln!(
                    "{name} {state:?} VM steps: {small}, {medium}, {large}; ratios: {ratios:?}"
                );
                if ratios.iter().any(|&ratio| ratio >= 2.5) {
                    failures.push((name, state, ratios));
                }
            }
        }
        assert!(failures.is_empty(), "quadratic scaling: {failures:?}");
        assert!(
            containment_failures.is_empty(),
            "duplicate lexical paths amplified module containment work: {containment_failures:?}"
        );
    }

    #[test]
    #[hardwon(
        "#15469: Rust surface plans scanned native owners and correlated trait implementation ranges"
    )]
    fn surface_queries_keep_blob_local_seeks() {
        let queries = [
            (
                pinned(DECLARATION_OWNERS),
                // The split drives one arm from native and builds the list
                // once from native_owners. Neither is a repeated right scan.
                &[
                    "SCAN native LEFT-JOIN",
                    "SCAN source_facts",
                    "MATERIALIZE rust_module_scopes",
                    "MATERIALIZE main.rust_module_scopes",
                ][..],
                &[
                    "LIST SUBQUERY",
                    "SEARCH source_facts USING PRIMARY KEY (blob_id=?)",
                    "SEARCH manifest USING INTEGER PRIMARY KEY (rowid=?)",
                    "SEARCH scope USING PRIMARY KEY (blob_id=?)",
                    "SEARCH authority USING PRIMARY KEY (blob_id=? AND semantic_key=?)",
                    "SEARCH declaration USING PRIMARY KEY (blob_id=? AND declaration_id=?)",
                    "SEARCH impl_item USING COVERING INDEX source_rust_items_fk_declaration_id (blob_id=? AND declaration_id=? AND item_kind=?)",
                    "SEARCH impl USING PRIMARY KEY (blob_id=? AND declaration=?)",
                ][..],
            ),
            (
                pinned(REFERENCE_CONTEXTS),
                &["CORRELATED SCALAR SUBQUERY"][..],
                &[
                    "SEARCH b USING PRIMARY KEY (blob_id=?)",
                    "LIST SUBQUERY",
                    "SEARCH impl USING PRIMARY KEY (blob_id=?)",
                ][..],
            ),
        ];
        let mut failures = Vec::new();
        for populated in [false, true] {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let conn = store.conn.lock().unwrap();
            store
                .select_writer_workspace_snapshots(&conn, &Default::default())
                .unwrap();
            prepare_pin_context(&conn);
            if populated {
                setup_sql_fixture(&conn);
                seed_sql_fixture(&conn, 128);
                seal_sql_fixture(&conn);
            }
            for state in PlannerStatisticsState::BOTH {
                state.install(&conn);
                for (query, forbidden, required) in &queries {
                    let plan = explain_pin(&conn, query);
                    let name = query.name.as_str();
                    eprintln!("{name} {state:?} populated={populated}: {plan:#?}");
                    for &step in *forbidden {
                        if plan.iter().any(|detail| detail.contains(step)) {
                            failures.push((name, populated, state, "unexpected", step));
                        }
                    }
                    for &step in *required {
                        if !plan.iter().any(|detail| detail.contains(step)) {
                            failures.push((name, populated, state, "missing", step));
                        }
                    }
                }
            }
        }
        assert!(failures.is_empty(), "plan regressions: {failures:#?}");
    }

    const LEGACY_OWNERS: &str = r#"WITH items AS (
  SELECT blob_id, declaration_id FROM main.source_rust_declaration_properties WHERE blob_id=?1
  UNION
  SELECT blob_id, declaration FROM main.resolution_rust_declaration_authorities WHERE blob_id=?1
  UNION
  SELECT blob_id, declaration_id FROM main.source_rust_items WHERE blob_id=?1 AND item_kind='impl'
), native_owners AS (
  SELECT authority.blob_id, authority.declaration, lexical.scope
  FROM main.resolution_rust_declaration_authorities AS authority
  JOIN temp.surface_rust_lexical_declarations_source AS lexical
    ON lexical.blob_id=authority.blob_id AND lexical.semantic_key=authority.semantic_key
  WHERE authority.blob_id=?1
)
SELECT DISTINCT item.blob_id, item.declaration_id,
       COALESCE(module.ordinal, 0) AS module_scope,
       CASE WHEN impl_item.declaration_id IS NOT NULL THEN impl.enclosing_scope
            ELSE native.scope END AS owner_scope
FROM items AS item
JOIN main.source_declarations AS declaration USING(blob_id, declaration_id)
LEFT JOIN main.rust_module_scopes AS module
  ON module.blob_id=item.blob_id AND declaration.start_byte>=module.body_start
 AND declaration.end_byte<=module.body_end
 AND NOT EXISTS(SELECT 1 FROM main.rust_module_scopes AS inner_module
                WHERE inner_module.blob_id=item.blob_id
                  AND declaration.start_byte>=inner_module.body_start
                  AND declaration.end_byte<=inner_module.body_end
                  AND inner_module.body_start>module.body_start)
LEFT JOIN main.source_rust_items AS impl_item
  ON impl_item.item_kind='impl' AND impl_item.blob_id=item.blob_id AND impl_item.declaration_id=item.declaration_id
LEFT JOIN main.resolution_rust_impl_declarations AS impl
  ON impl.blob_id=item.blob_id AND impl.declaration=item.declaration_id
LEFT JOIN native_owners AS native
  ON native.blob_id=item.blob_id AND native.declaration=item.declaration_id
-- NULL impl.enclosing_scope is unknown, including replayed impls. Never infer
-- its owner from the impl subject reference or replace it with a root identity.
"#;
    const LEGACY_TRAIT_SEED: &str = "EXISTS(SELECT 1 FROM main.resolution_trait_implementations impl WHERE impl.blob_id=b.blob_id AND impl.impl_site=b.semantic_key)";

    type SurfaceRow = (i64, i64, i64, Option<i64>);
    type Read = (Option<String>, String, String);

    fn observed(conn: &Connection, sql: &str, blob: i64) -> (Vec<SurfaceRow>, BTreeSet<Read>) {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        use std::sync::{Arc, Mutex};
        let reads = Arc::new(Mutex::new(BTreeSet::new()));
        let recorded = Arc::clone(&reads);
        let restore = super::super::connection_authorizer::restore_guard_on_drop(conn);
        super::super::connection_authorizer::compose_guard(
            conn,
            move |context: AuthContext<'_>| {
                if let AuthAction::Read {
                    table_name,
                    column_name,
                } = context.action
                {
                    recorded.lock().unwrap().insert((
                        context.database_name.map(str::to_owned),
                        table_name.to_owned(),
                        column_name.to_owned(),
                    ));
                }
                Authorization::Allow
            },
        )
        .unwrap();
        let rows = query_surface_rows(conn, sql, blob);
        drop(restore);
        (rows, Arc::into_inner(reads).unwrap().into_inner().unwrap())
    }

    fn query_surface_rows(conn: &Connection, sql: &str, blob: i64) -> Vec<SurfaceRow> {
        conn.prepare(sql)
            .unwrap()
            .query_map([blob], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    #[test]
    #[hardwon(
        "#15469: splitting Rust owners and trait seeds preserves row multiplicity and SQL reads"
    )]
    fn surface_queries_preserve_rows_and_authorizer_reads() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        setup_sql_fixture(&conn);
        seed_sql_fixture(&conn, 9);
        conn.execute_batch(
            "UPDATE source_declarations SET start_byte=25,end_byte=26
               WHERE blob_id=1 AND declaration_id=2;
             UPDATE source_declarations SET start_byte=95,end_byte=96
               WHERE blob_id=1 AND declaration_id=9;
             INSERT INTO source_rust_module_declarations
               (blob_id,declaration_id,module_name,body_occurrence_id,body_provenance,
                macro_use,test_gated,body_start_byte,body_end_byte)
             VALUES (1,21,'outer',21,0,0,0,15,80),
                    (1,22,'inner',22,0,0,0,20,70),
                    (1,23,'tied',23,0,0,0,20,60);
             INSERT INTO source_rust_module_scopes
               (blob_id,ordinal,parent_ordinal,declaration_id,module_name,imports_macros)
             VALUES (1,1,0,21,'outer',0),(1,2,1,22,'inner',0),(1,3,1,23,'tied',0);
             DELETE FROM temp.surface_rust_lexical_declarations_source
               WHERE blob_id=1 AND semantic_key IN (3,8);
             INSERT INTO temp.surface_rust_lexical_declarations_source
             VALUES (1,101,2,'type','T'),(1,100,2,'value','T'),(1,101,2,'value','T');
             INSERT INTO source_rust_items(item_kind,blob_id,declaration_id,context_occurrence_id)
             VALUES ('impl',1,4,4),('impl',1,5,5),('impl',1,6,6);
             INSERT INTO resolution_rust_impl_declarations
             VALUES (1,4,140),(1,5,NULL),(1,7,170),(1,8,180);
             INSERT INTO resolution_rust_declaration_authorities
               (blob_id,semantic_key,source_site,declaration,module_context,cfg_condition)
             VALUES (1,10,10,10,0,jsonb('[]'));
             INSERT INTO temp.surface_rust_lexical_declarations_source
             VALUES (1,100,10,'type','Missing');
             INSERT INTO resolution_trait_implementations
               (blob_id,relation_key,side,position,segment,terminal_spelling,impl_site,impl_start_byte,impl_end_byte)
             VALUES (1,1,'subject',1,NULL,'T',1,10,11),(1,1,'trait',0,'m',NULL,1,10,11),
                    (1,1,'trait',1,NULL,'Trait',1,10,11);",
        )
        .unwrap();
        seal_sql_fixture(&conn);

        let expected_owners = [
            (1, 1, 0, Some(100)),
            (1, 2, 2, Some(100)),
            (1, 2, 2, Some(101)),
            (1, 2, 3, Some(100)),
            (1, 2, 3, Some(101)),
            (1, 3, 0, None),
            (1, 4, 0, Some(140)),
            (1, 5, 0, None),
            (1, 6, 0, None),
            (1, 7, 0, Some(100)),
            (1, 8, 0, None),
            (1, 9, 0, Some(100)),
        ];
        let owners = pinned(DECLARATION_OWNERS);
        let trait_contexts = pinned(REFERENCE_CONTEXTS);
        let legacy_trait_contexts = format!(
            "SELECT b.semantic_key, ({LEGACY_TRAIT_SEED}), b.semantic_key, b.source_occurrence
             FROM main.resolution_rust_reference_contexts b WHERE b.blob_id=?1"
        );
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (blob, expected) in [
                (1, expected_owners.to_vec()),
                (2, (1..=9).map(|id| (2, id, 0, Some(200))).collect()),
            ] {
                let (mut rows, reads) = observed(&conn, &owners.sql, blob);
                let (mut legacy, legacy_reads) = observed(&conn, LEGACY_OWNERS, blob);
                rows.sort_unstable();
                legacy.sort_unstable();
                assert_eq!(rows, expected, "{state}, blob {blob}");
                assert_eq!(rows, legacy, "{state}, blob {blob}");
                assert!(!reads.is_empty());
                assert_eq!(reads, legacy_reads, "{state}, blob {blob}");
            }
            for (blob, has_impls) in [(1, true), (2, true), (2, false)] {
                if !has_impls {
                    conn.execute_batch(
                        "SAVEPOINT empty_impls;
                         DELETE FROM resolution_trait_implementations;",
                    )
                    .unwrap();
                }
                let expected = (1..=9)
                    .map(|id| {
                        (
                            id,
                            i64::from(has_impls && id % 2 == blob % 2),
                            id,
                            Some(id + 10),
                        )
                    })
                    .collect::<Vec<_>>();
                let (rows, reads) = observed(&conn, &trait_contexts.sql, blob);
                let (legacy, legacy_reads) = observed(&conn, &legacy_trait_contexts, blob);
                assert_eq!(rows, expected, "{state}, blob {blob}, impls={has_impls}");
                assert_eq!(rows, legacy, "{state}, blob {blob}, impls={has_impls}");
                assert!(!reads.is_empty());
                assert_eq!(
                    reads, legacy_reads,
                    "{state}, blob {blob}, impls={has_impls}"
                );
                if !has_impls {
                    conn.execute_batch("ROLLBACK TO empty_impls; RELEASE empty_impls;")
                        .unwrap();
                }
            }
        }
    }

    #[test]
    #[hardwon("#15469: a warm Rust surface must rebuild its admitted IDs for the new list digest")]
    fn rust_surface_publication_bypasses_legacy_list_digest() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let mut conn = store.conn.lock().unwrap();
        setup_sql_fixture(&conn);
        seed_sql_fixture(&conn, 2);
        let epoch = resolution_bundle_epoch(Language::Rust);
        conn.execute(
            "INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust',?1)",
            [epoch],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors
               (blob_id,lang,semantic_language,producer_epoch,interior_digest,
                expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
             VALUES (1,'rust','rust',?1,zeroblob(32),0,1,0,'complete')",
            [epoch],
        )
        .unwrap();
        let rust_version = structural_format_identity(Language::Rust).facts_version;
        conn.execute_batch(&format!(
            "INSERT INTO blob_meta
               (blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,
                signature_count,signature_metadata_count,supertype_count,child_count,
                import_statement_count,type_identifier_count,is_complete,source_facts_version)
             VALUES (1,'rust',0,'crate',0,0,0,0,0,0,0,0,1,{rust_version});
             UPDATE source_rust_manifests SET impl_count=1 WHERE blob_id=1;
             INSERT INTO source_rust_items(item_kind,blob_id,declaration_id,context_occurrence_id)
             VALUES ('impl',1,2,0);
             INSERT INTO resolution_rust_impl_declarations VALUES (1,2,42);
             INSERT INTO resolution_node_catalog(blob_id,local_key,identity_digest,source_scope,kind)
             VALUES (1,10,zeroblob(32),42,1);
             DELETE FROM resolution_rust_declaration_authorities WHERE blob_id=1;
             INSERT INTO resolution_sites(blob_id,site,role,namespace) VALUES (1,1,0,0);
             INSERT INTO resolution_semantic_catalog(blob_id,local_key,identity_digest)
             VALUES (1,1,zeroblob(32)),(1,2,unhex(printf('%064x',2)));
             INSERT INTO source_occurrence_arenas VALUES (1,jsonb('[[10,11,1,1,0],[10,11,1,1,0]]'));
             UPDATE resolution_rust_reference_contexts SET source_occurrence=1 WHERE blob_id=1;",
        ))
        .unwrap();
        seal_sql_fixture(&conn);
        create_surface_views(&conn, RUST_RELATIONS).unwrap();
        publish_rust_consumer_projections(&conn, &[1]).unwrap();

        let mut legacy = RUST_RELATIONS.to_vec();
        for relation in &mut legacy {
            match relation.name {
                DECLARATION_OWNERS => {
                    relation.source = RelationSource::Materialized(LEGACY_OWNERS);
                }
                REFERENCE_CONTEXTS => relation.seed = Some(LEGACY_TRAIT_SEED),
                _ => {}
            }
        }
        let legacy_digest = list_digest(&legacy);
        let current_digest = list_digest(RUST_RELATIONS);
        assert_ne!(legacy_digest, current_digest);
        assert!(
            ensure_surface_set_for_relations(&mut conn, 1, &legacy)
                .unwrap()
                .is_some()
        );
        let legacy_id: i64 = conn
            .query_row(
                "SELECT set_id FROM surface_sets WHERE blob_id=1 AND list_digest=?1",
                [legacy_digest.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE surface_sets SET fingerprint=zeroblob(32) WHERE set_id=?1",
            [legacy_id],
        )
        .unwrap();

        const OWNER_VIEW: &str = "SELECT blob_id,declaration_id,module_scope,owner_scope
             FROM temp.surface_rust_declaration_owners WHERE blob_id=?1 ORDER BY declaration_id";
        const CONTEXT_VIEW: &str =
            "SELECT blob_id,surface_ordinal,semantic_key,source_occurrence
             FROM temp.surface_rust_resolution_rust_reference_contexts WHERE blob_id=?1 ORDER BY surface_ordinal";
        assert!(query_surface_rows(&conn, OWNER_VIEW, 1).is_empty());
        assert!(query_surface_rows(&conn, CONTEXT_VIEW, 1).is_empty());
        let fingerprint = ensure_surface_set(&mut conn, 1).unwrap().unwrap();
        assert_ne!(fingerprint, [0; 32]);
        let (set_id, stored_fingerprint): (i64, Vec<u8>) = conn
            .query_row(
                "SELECT set_id,fingerprint FROM surface_sets WHERE blob_id=1 AND list_digest=?1",
                [current_digest.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_ne!(set_id, legacy_id);
        assert_eq!(stored_fingerprint, fingerprint);
        let ids = conn
            .prepare(
                "SELECT id_space,dense_id,surface_ordinal FROM surface_ids
             WHERE set_id=?1 AND id_space IN (1,2,3,5,7) ORDER BY id_space,dense_id",
            )
            .unwrap()
            .query_map([set_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            ids,
            [
                (1, 1, 0),
                (2, 1, 0),
                (2, 2, 1),
                (3, 0, 0),
                (3, 1, 1),
                (5, 42, 0),
                (7, 0, 0)
            ]
        );
        assert_eq!(
            query_surface_rows(&conn, OWNER_VIEW, 1),
            [(1, 0, 0, None), (1, 1, 0, Some(0))]
        );
        assert_eq!(
            query_surface_rows(&conn, CONTEXT_VIEW, 1),
            [(1, 0, 0, Some(1))]
        );
        assert_eq!(
            conn.query_row(
                "SELECT fingerprint FROM surface_sets WHERE set_id=?1",
                [legacy_id],
                |row| row.get::<_, Vec<u8>>(0)
            )
            .unwrap(),
            [0; 32]
        );
        assert_eq!(ensure_surface_set(&mut conn, 1).unwrap(), Some(fingerprint));
    }
}

#[cfg(test)]
mod admission_maintenance_tests {
    use super::super::AnalyzerStore;
    use super::*;

    /// One surface set whose admission is decided by the current production view and
    /// kept current by its triggers. Every authority mutation must refuse the
    /// surface, and restoring the input must admit it again without rewriting
    /// the surface row.
    #[test]
    fn surface_admission_follows_every_authority_input_and_fails_closed() {
        use rusqlite::hooks::{AuthContext, Authorization};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             DROP TRIGGER source_fact_manifests_no_direct_delete;
             DROP TRIGGER source_fact_manifests_no_reopen;",
        )
        .unwrap();
        let identity = structural_format_identity(Language::Python);
        let epoch = resolution_bundle_epoch(Language::Python);
        let digest = surface_list_digest("python");
        let fingerprint = [7_u8; 32];
        let read = |blob| admitted_surface_fingerprint(&conn, blob, &digest).unwrap();
        let flags = |set| {
            conn.query_row(
                "SELECT admitted, format_tag FROM surface_sets WHERE set_id=?1",
                [set],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
            )
            .unwrap()
        };
        let witness_of = |blob: i64| -> i64 {
            conn.query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                [blob],
                |row| row.get(0),
            )
            .unwrap()
        };
        let add_authority = |blob: i64, version: i64, witness: Option<&[u8]>| {
            conn.execute(
                "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                    stored_unit_count,range_count,signature_count,signature_metadata_count,
                    supertype_count,child_count,import_statement_count,type_identifier_count,
                    is_complete,source_facts_version,publication_witness,python_source_version)
                 VALUES(?1,'python',0,'pkg',0,0,0,0,0,0,0,0,1,?2,7,1)",
                params![blob, version],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,
                    source_bytes,occurrence_count,declaration_count,declaration_unit_count,
                    node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,
                    publication_state)
                 VALUES(?1,?2,?3,1,0,0,0,0,0,0,1,0,'building')",
                params![blob, version, witness],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_language_manifests(family,blob_id,facts_version,logical_rows,payload_bytes) VALUES(6,?1,1,1,0)",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                    interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,'python','python',?2,zeroblob(32),0,1,0,'complete')",
                params![blob, epoch],
            )
            .unwrap();
            conn.execute(
                "UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=?1",
                [blob],
            )
            .unwrap();
        };

        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,printf('%040x',1),'python')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python',?1)",
            [epoch],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('python','zero',0)",
            [],
        )
        .unwrap();
        add_authority(
            1,
            identity.facts_version,
            identity.witness.as_ref().map(|w| w.as_slice()),
        );
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                producer_epoch,publication_witness,list_digest,fingerprint)
             VALUES(1,1,0,?1,NULL,?2,?4,?3,?5)",
            params![identity.facts_version, epoch, digest.as_slice(), witness_of(1), fingerprint.as_slice()],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));
        assert_eq!(
            flags(1),
            (1, identity.witness.map(|witness| witness.to_vec()))
        );

        // A witness change on the surface row alone must invalidate and then
        // re-admit it; no blob_meta write is involved.
        let stored_witness: i64 = conn
            .query_row(
                "SELECT publication_witness FROM surface_sets WHERE set_id=1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "UPDATE surface_sets SET publication_witness=?1 WHERE set_id=1",
            [stored_witness + 1],
        )
        .unwrap();
        assert_eq!(read(1), None, "surface publication witness");
        conn.execute(
            "UPDATE surface_sets SET publication_witness=?1 WHERE set_id=1",
            [stored_witness],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));

        conn.execute("UPDATE blob_meta SET is_complete=0 WHERE blob_id=1", [])
            .unwrap();
        assert_eq!(read(1), None, "withdrawn blob");
        conn.execute("UPDATE blob_meta SET is_complete=1 WHERE blob_id=1", [])
            .unwrap();
        // Re-completing a withdrawn blob mints a fresh witness; a valid
        // republish carries it onto the surface row before the next admission
        // recompute.
        conn.execute(
            "UPDATE surface_sets SET publication_witness=?1 WHERE set_id=1",
            [witness_of(1)],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));

        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='building' WHERE blob_id=1",
            [],
        )
        .unwrap();
        assert_eq!(read(1), None, "building manifest");
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1",
            [],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));

        conn.execute(
            "UPDATE resolution_fragment_interiors SET publication_state='building' WHERE blob_id=1",
            [],
        )
        .unwrap();
        assert_eq!(read(1), None, "building interior");
        conn.execute(
            "UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=1",
            [],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));

        conn.execute(
            "DELETE FROM source_language_manifests WHERE family=6 AND blob_id=1",
            [],
        )
        .unwrap();
        assert_eq!(read(1), None, "readiness lost");
        conn.execute(
            "INSERT INTO source_language_manifests(family,blob_id,facts_version,logical_rows,payload_bytes) VALUES(6,1,1,1,0)",
            [],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));

        conn.execute("DELETE FROM source_fact_manifests WHERE blob_id=1", [])
            .unwrap();
        assert_eq!(read(1), None, "missing manifest");
        conn.execute(
            "INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,
                source_bytes,occurrence_count,declaration_count,declaration_unit_count,
                node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,
                publication_state)
             VALUES(1,?1,?2,1,0,0,0,0,0,0,1,0,'building')",
            params![
                identity.facts_version,
                identity.witness.as_ref().map(|w| w.as_slice())
            ],
        )
        .unwrap();
        conn.execute(
            "UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1",
            [],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));

        conn.execute(
            "UPDATE analysis_epochs SET epoch='one', generation=1 WHERE lang='python'",
            [],
        )
        .unwrap();
        assert_eq!(read(1), None, "retired generation");
        conn.execute(
            "UPDATE analysis_epochs SET generation=0 WHERE lang='python'",
            [],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));

        conn.execute(
            "UPDATE resolution_producer_epochs SET producer_epoch='foreign' WHERE lang='python'",
            [],
        )
        .unwrap();
        assert_eq!(read(1), None, "stale producer epoch");
        conn.execute(
            "UPDATE resolution_producer_epochs SET producer_epoch=?1 WHERE lang='python'",
            [epoch],
        )
        .unwrap();
        assert_eq!(read(1), Some(fingerprint.to_vec()));

        // A complete authority tagged with a foreign format is admissible as
        // data (the flag is binary-independent) but never matches this
        // binary's format constants.
        let marker =
            brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity::TOKENIZED_MARKER;
        let untagged_version = if identity.facts_version >= marker {
            identity.facts_version - marker
        } else {
            identity.facts_version
        };
        let tagged = marker + untagged_version;
        let witness = [1_u8; 32];
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(2,printf('%040x',2),'python')",
            [],
        )
        .unwrap();
        add_authority(2, tagged, Some(witness.as_slice()));
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                producer_epoch,publication_witness,list_digest,fingerprint)
             VALUES(2,2,0,?1,NULL,?2,?4,?3,?5)",
            params![tagged, epoch, digest.as_slice(), witness_of(2), fingerprint.as_slice()],
        )
        .unwrap();
        assert_eq!(flags(2), (1, Some(witness.to_vec())));
        assert_eq!(read(2), None, "foreign format tag");

        // A malformed identity never publishes, so no surface can see it.
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang) VALUES(3,printf('%040x',3),'python')",
            [],
        )
        .unwrap();
        assert!(
            conn.execute(
                "INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,
                    source_bytes,occurrence_count,declaration_count,declaration_unit_count,
                    node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,
                    publication_state)
                 VALUES(3,61,x'01',1,0,0,0,0,0,0,1,0,'building')",
                [],
            )
            .is_err(),
            "malformed structural format identity must be refused at publication"
        );
    }
}

#[cfg(test)]
mod admission_trigger_coverage_tests {
    use super::super::AnalyzerStore;
    use super::*;
    use std::sync::{Arc, Mutex};

    /// The stored admission flag is only as fresh as its trigger coverage.
    /// Ask SQLite which main tables `SELECT * FROM surface_admitted_sources`
    /// actually reads (views are expanded by SQLite, not scanned textually),
    /// then require every input table to carry recompute triggers.
    #[test]
    fn every_admission_input_table_has_recompute_triggers() {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            conn.query_row("PRAGMA recursive_triggers", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            1,
            "the store writer enables recursive triggers"
        );
        let reads = Arc::new(Mutex::new(BTreeSet::new()));
        let captured = Arc::clone(&reads);
        conn.authorizer(Some(move |context: AuthContext<'_>| {
            if let AuthAction::Read {
                table_name,
                column_name,
            } = context.action
                && matches!(context.database_name, None | Some("main"))
            {
                captured
                    .lock()
                    .unwrap()
                    .insert((table_name.to_owned(), column_name.to_owned()));
            }
            Authorization::Allow
        }))
        .unwrap();
        {
            let mut statement = conn
                .prepare("SELECT * FROM main.surface_admitted_sources")
                .unwrap();
            let mut rows = statement.query([]).unwrap();
            let _ = rows.next().unwrap();
        }
        conn.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();

        let main_tables = conn
            .prepare("SELECT name FROM main.sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        let triggers = conn
            .prepare("SELECT name FROM main.sqlite_schema WHERE type='trigger'")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        let reads = reads.lock().unwrap().clone();
        let read_tables = reads
            .iter()
            .filter(|(table, _)| main_tables.contains(table))
            .map(|(table, _)| table.clone())
            .collect::<BTreeSet<_>>();

        // Guards against a future SQLite or view change silently dropping the
        // expansion through source_fact_readiness.
        for required in [
            "source_fact_manifests",
            "blob_meta",
            "source_declaration_visibility_manifests",
            "source_language_manifests",
            "source_rust_manifests",
            "source_rust_items",
            "source_rust_impl_census_boundaries",
            "resolution_fragment_interiors",
            "analysis_epochs",
            "resolution_producer_epochs",
            "blobs",
            "surface_sets",
        ] {
            assert!(
                read_tables.contains(required),
                "admission view expansion did not report {required}"
            );
        }

        let surface_columns = reads
            .iter()
            .filter(|(table, _)| table == "surface_sets")
            .map(|(_, column)| column.clone())
            .collect::<BTreeSet<_>>();
        assert!(!surface_columns.is_empty());
        let trigger_sql: String = conn
            .query_row(
                "SELECT sql FROM main.sqlite_schema WHERE type='trigger'
                  AND name='surface_sets_admission_after_update'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let of_columns = trigger_sql
            .split_once("UPDATE OF")
            .expect("surface update trigger has an OF list")
            .1
            .split_once(" ON ")
            .expect("surface update trigger names its table")
            .0
            .split(',')
            .map(|column| column.trim().to_owned())
            .collect::<BTreeSet<_>>();
        for column in &surface_columns {
            assert!(
                of_columns.contains(column),
                "surface_sets admission update trigger is missing column {column}"
            );
        }

        for table in &read_tables {
            let required: Vec<String> = match table.as_str() {
                "blobs" => vec!["blobs_admission_after_generation_update".to_owned()],
                "surface_sets" => vec![
                    "surface_sets_admission_after_insert".to_owned(),
                    "surface_sets_admission_after_update".to_owned(),
                ],
                _ => ["insert", "update", "delete"]
                    .map(|event| format!("{table}_admission_after_{event}"))
                    .to_vec(),
            };
            for trigger in required {
                assert!(
                    triggers.contains(&trigger),
                    "{table} is missing admission trigger {trigger}"
                );
            }
        }
    }

    /// A tagged surface must keep its format tag even when admission becomes
    /// valid only through a trigger that is not the manifest trigger. The
    /// original bug recomputed `admitted` in the epoch, generation and census
    /// triggers without copying `format_tag`, leaving admitted=1 with a NULL
    /// tag and making the reader reject a valid surface.
    #[test]
    fn tagged_surface_keeps_format_tag_when_each_input_finishes_last() {
        use brokk_bifrost_store_api::structural_vocabulary::StructuralFormatIdentity;
        use rusqlite::Connection;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             PRAGMA recursive_triggers=ON;
             DROP TRIGGER source_fact_manifests_must_start_building;
             DROP TRIGGER source_fact_manifests_no_direct_delete;
             DROP TRIGGER source_fact_manifests_no_reopen;
             UPDATE blob_publication_witness_sequence SET store_nonce=zeroblob(16) WHERE id=1;",
        )
        .unwrap();

        let tagged = StructuralFormatIdentity::TOKENIZED_MARKER + 61;
        let witness = [0x5a_u8; 32];
        let flags = |set: i64| {
            conn.query_row(
                "SELECT admitted, format_tag FROM surface_sets WHERE set_id=?1",
                [set],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Option<Vec<u8>>>(1)?)),
            )
            .unwrap()
        };
        let insert_manifest = |blob: i64| {
            conn.execute(
                "INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,
                    source_bytes,occurrence_count,declaration_count,declaration_unit_count,
                    node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,
                    publication_state)
                 VALUES(?1,?2,?3,1,0,0,0,0,0,0,1,0,'complete')",
                params![blob, tagged, witness.as_slice()],
            )
            .unwrap();
        };
        // Seed every authority input except the one named by the scenario,
        // then insert that input last. Markers are inserted before the
        // manifest because Rust marker tables refuse post-seal inserts.
        let seed = |blob: i64,
                    lang: &str,
                    blob_generation: i64,
                    epoch: &str,
                    with_manifest: bool,
                    with_epoch: bool,
                    with_census: bool| {
            conn.execute(
                "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,printf('%040x',?1),?2,?3)",
                params![blob, lang, blob_generation],
            )
            .unwrap();
            let (marker_column, marker_value) = match lang {
                "python" => (",python_source_version", ",1"),
                "go" => (",go_source_version", ",1"),
                _ => ("", ""),
            };
            conn.execute(
                &format!(
                    "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                        stored_unit_count,range_count,signature_count,signature_metadata_count,
                        supertype_count,child_count,import_statement_count,type_identifier_count,
                        is_complete,source_facts_version,publication_witness{marker_column})
                     VALUES(?1,?2,0,'pkg',0,0,0,0,0,0,0,0,1,?3,NULL{marker_value})"
                ),
                params![blob, lang, tagged],
            )
            .unwrap();
            let publication_witness: i64 = conn
                .query_row(
                    "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                    [blob],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                    interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,?2,?2,?3,zeroblob(32),0,1,0,'complete')",
                params![blob, lang, epoch],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES(?1,'e',?2)",
                params![lang, blob_generation - if lang == "ruby" { 1 } else { 0 }],
            )
            .unwrap();
            match lang {
                "python" => {
                    conn.execute(
                        "INSERT INTO source_language_manifests(family,blob_id,facts_version,logical_rows,payload_bytes) VALUES(6,?1,1,1,0)",
                        [blob],
                    )
                    .unwrap();
                }
                "go" => {
                    conn.execute(
                        "INSERT INTO source_language_manifests(family,has_build_constraints,build_selection_facts_version,blob_id,facts_version,logical_rows,payload_bytes) VALUES(2,0,0,?1,1,1,0)",
                        [blob],
                    )
                    .unwrap();
                }
                _ => {}
            }
            if with_epoch {
                conn.execute(
                    "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES(?1,?2)",
                    params![lang, epoch],
                )
                .unwrap();
            }
            if with_manifest {
                insert_manifest(blob);
            }
            if with_census {
                conn.execute(
                    "INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(?1,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1)",
                    [blob],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                    producer_epoch,publication_witness,list_digest,fingerprint)
                 VALUES(?1,?1,?2,?3,?4,?5,?6,?7,zeroblob(32))",
                params![
                    blob,
                    blob_generation,
                    tagged,
                    (lang == "go").then_some(1_i64),
                    epoch,
                    publication_witness,
                    [blob as u8; 32].as_slice()
                ],
            )
            .unwrap();
        };

        // Tagged manifest last: the surface starts without a manifest, so its
        // tag is NULL until the manifest trigger recomputes both columns.
        seed(1, "python", 0, "epoch-python", false, true, false);
        assert_eq!(flags(1), (0, None));
        insert_manifest(1);
        assert_eq!(flags(1), (1, Some(witness.to_vec())));

        // Producer epoch activated last.
        seed(2, "go", 0, "epoch-go", true, false, false);
        assert_eq!(flags(2), (0, Some(witness.to_vec())));
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('go','epoch-go')",
            [],
        )
        .unwrap();
        assert_eq!(flags(2), (1, Some(witness.to_vec())));

        // Active generation catches up last.
        seed(3, "ruby", 1, "epoch-ruby", true, true, false);
        assert_eq!(flags(3), (0, Some(witness.to_vec())));
        conn.execute(
            "UPDATE analysis_epochs SET generation=1 WHERE lang='ruby'",
            [],
        )
        .unwrap();
        assert_eq!(flags(3), (1, Some(witness.to_vec())));

        // Rust census row inserted last.
        seed(4, "rust", 0, "epoch-rust", true, true, false);
        assert_eq!(flags(4), (0, Some(witness.to_vec())));
        conn.execute(
            "INSERT INTO source_rust_manifests(blob_id,module_facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance,item_facts_version,logical_rows,payload_bytes,macro_facts_version,type_forms_version,macro_contexts_version,census_version,impl_count,boundary_count,arguments_version) VALUES(4,1,0,0,0,0,2,1,0,1,1,1,1,0,0,1)",
            [],
        )
        .unwrap();
        assert_eq!(flags(4), (1, Some(witness.to_vec())));
    }

    /// A generation rotation must only recompute surfaces whose blob is in
    /// the old or new generation; retained history stays untouched.
    #[test]
    fn analysis_generation_rotation_only_touches_affected_generations() {
        use rusqlite::Connection;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             PRAGMA recursive_triggers=ON;
             DROP TRIGGER source_fact_manifests_must_start_building;
             UPDATE blob_publication_witness_sequence SET store_nonce=zeroblob(16) WHERE id=1;
             INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('python','one',1);
             INSERT INTO blobs(id,blob_oid,lang,generation) VALUES
               (10,printf('%040x',10),'python',0),
               (11,printf('%040x',11),'python',1);",
        )
        .unwrap();
        for blob in [10_i64, 11] {
            let blob_generation: i64 = conn
                .query_row("SELECT generation FROM blobs WHERE id=?1", [blob], |row| {
                    row.get(0)
                })
                .unwrap();
            conn.execute(
                "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                    stored_unit_count,range_count,signature_count,signature_metadata_count,
                    supertype_count,child_count,import_statement_count,type_identifier_count,
                    is_complete,source_facts_version,python_source_version)
                 VALUES(?1,'python',0,'pkg',0,0,0,0,0,0,0,0,1,61,1)",
                [blob],
            )
            .unwrap();
            let publication_witness: i64 = conn
                .query_row(
                    "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                    [blob],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute(
                "INSERT INTO source_language_manifests(family,blob_id,facts_version,logical_rows,payload_bytes) VALUES(6,?1,1,1,0)",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,
                    declaration_count,declaration_unit_count,node_count,role_count,
                    occurrence_role_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,61,1,0,0,0,0,0,0,1,0,'complete')",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                    interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,'python','python','epoch-python',zeroblob(32),0,1,0,'complete')",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                    producer_epoch,publication_witness,list_digest,fingerprint)
                 VALUES(?1,?1,?2,61,NULL,'epoch-python',?3,?4,zeroblob(32))",
                params![blob, blob_generation, publication_witness, [blob as u8; 32].as_slice()],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','epoch-python')",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=10",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=11",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        let before = conn
            .query_row(
                "SELECT rowid,admitted,generation,source_facts_version,go_source_version,producer_epoch,
                        publication_witness,hex(format_tag),hex(fingerprint)
                   FROM surface_sets WHERE set_id=10",
                [],
                |row| Ok((0..9).map(|index| row.get::<_, rusqlite::types::Value>(index)).collect::<Result<Vec<_>,_>>()),
            )
            .unwrap();
        let changes_before = conn.total_changes();
        conn.execute(
            "UPDATE analysis_epochs SET generation=2 WHERE lang='python'",
            [],
        )
        .unwrap();
        let changes = conn.total_changes() - changes_before;
        assert_eq!(changes, 2, "epoch row plus the admitted gen-1 surface");
        let after = conn
            .query_row(
                "SELECT rowid,admitted,generation,source_facts_version,go_source_version,producer_epoch,
                        publication_witness,hex(format_tag),hex(fingerprint)
                   FROM surface_sets WHERE set_id=10",
                [],
                |row| Ok((0..9).map(|index| row.get::<_, rusqlite::types::Value>(index)).collect::<Result<Vec<_>,_>>()),
            )
            .unwrap();
        assert_eq!(before, after, "generation-0 surface was not touched");
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=11",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "gen-1 surface retired"
        );

        // Missing analysis_epochs means generation 0 is current. An inserted
        // epoch row must retire that surface, and deleting the row must
        // restore it; both triggers must include the default generation 0.
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(12,printf('%040x',12),'ruby',0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                stored_unit_count,range_count,signature_count,signature_metadata_count,
                supertype_count,child_count,import_statement_count,type_identifier_count,
                is_complete,source_facts_version)
             VALUES(12,'ruby',0,'pkg',0,0,0,0,0,0,0,0,1,61)",
            [],
        )
        .unwrap();
        let ruby_witness: i64 = conn
            .query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=12",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,
                declaration_count,declaration_unit_count,node_count,role_count,
                occurrence_role_count,logical_rows,payload_bytes,publication_state)
             VALUES(12,61,1,0,0,0,0,0,0,1,0,'complete')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
             VALUES(12,'ruby','ruby','epoch-ruby',zeroblob(32),0,1,0,'complete')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('ruby','epoch-ruby')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                producer_epoch,publication_witness,list_digest,fingerprint)
             VALUES(12,12,0,61,NULL,'epoch-ruby',?1,?2,zeroblob(32))",
            params![ruby_witness, [12_u8; 32].as_slice()],
        )
        .unwrap();
        let ruby_admitted = || {
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=12",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(ruby_admitted(), 1, "missing epoch row defaults to gen 0");
        conn.execute(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('ruby','one',1)",
            [],
        )
        .unwrap();
        assert_eq!(ruby_admitted(), 0, "inserted epoch retires gen 0");
        conn.execute("DELETE FROM analysis_epochs WHERE lang='ruby'", [])
            .unwrap();
        assert_eq!(ruby_admitted(), 1, "deleted epoch restores gen 0");

        // Moving an analysis_epochs row to another language must recompute
        // both the old language (which falls back to generation 0) and the
        // new language at its own generation.
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(13,printf('%040x',13),'go',3)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                stored_unit_count,range_count,signature_count,signature_metadata_count,
                supertype_count,child_count,import_statement_count,type_identifier_count,
                is_complete,source_facts_version,go_source_version)
             VALUES(13,'go',0,'pkg',0,0,0,0,0,0,0,0,1,61,?1)",
            [GO_SOURCE_FACTS_VERSION],
        )
        .unwrap();
        let go_witness: i64 = conn
            .query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=13",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO source_language_manifests(family,has_build_constraints,build_selection_facts_version,blob_id,facts_version,logical_rows,payload_bytes) VALUES(2,0,0,13,?1,1,0)",
            [GO_SOURCE_FACTS_VERSION],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,
                declaration_count,declaration_unit_count,node_count,role_count,
                occurrence_role_count,logical_rows,payload_bytes,publication_state)
             VALUES(13,61,1,0,0,0,0,0,0,1,0,'complete')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
             VALUES(13,'go','go','epoch-go',zeroblob(32),0,1,0,'complete')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('go','epoch-go')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                producer_epoch,publication_witness,list_digest,fingerprint)
             VALUES(13,13,3,61,?1,'epoch-go',?2,?3,zeroblob(32))",
            params![GO_SOURCE_FACTS_VERSION, go_witness, [13_u8; 32].as_slice()],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=13",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        conn.execute(
            "UPDATE analysis_epochs SET lang='go', epoch='three', generation=3 WHERE lang='python'",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=10",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "old language falls back to generation 0"
        );
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=13",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "new language admits its generation"
        );

        // The same key-change rule for resolution_producer_epochs.
        conn.execute(
            "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(14,printf('%040x',14),'php',0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                stored_unit_count,range_count,signature_count,signature_metadata_count,
                supertype_count,child_count,import_statement_count,type_identifier_count,
                is_complete,source_facts_version)
             VALUES(14,'php',0,'pkg',0,0,0,0,0,0,0,0,1,61)",
            [],
        )
        .unwrap();
        let php_witness: i64 = conn
            .query_row(
                "SELECT publication_witness FROM blob_meta WHERE blob_id=14",
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,
                declaration_count,declaration_unit_count,node_count,role_count,
                occurrence_role_count,logical_rows,payload_bytes,publication_state)
             VALUES(14,61,1,0,0,0,0,0,0,1,0,'complete')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
             VALUES(14,'php','php','epoch-ruby',zeroblob(32),0,1,0,'complete')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                producer_epoch,publication_witness,list_digest,fingerprint)
             VALUES(14,14,0,61,NULL,'epoch-ruby',?1,?2,zeroblob(32))",
            params![php_witness, [14_u8; 32].as_slice()],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=14",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        conn.execute(
            "UPDATE resolution_producer_epochs SET lang='php' WHERE lang='ruby'",
            [],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=12",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "old language loses the moved epoch"
        );
        assert_eq!(
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=14",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "new language gains the moved epoch"
        );
    }

    /// INSERT OR REPLACE with recursive triggers off skips the displaced
    /// row's DELETE trigger. BEFORE INSERT must clear the displaced key's
    /// surfaces, and AFTER INSERT admits the new key's surfaces.
    #[test]
    fn replace_insert_retires_displaced_epoch_and_generation() {
        use rusqlite::Connection;
        let open = || {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(include_str!(
                "../../../../bifrost-core/migrations/cache/current-schema.sql"
            ))
            .unwrap();
            conn.execute_batch(
                "PRAGMA foreign_keys=OFF;
                 PRAGMA recursive_triggers=ON;
                 DROP TRIGGER source_fact_manifests_must_start_building;
                 UPDATE blob_publication_witness_sequence SET store_nonce=zeroblob(16) WHERE id=1;",
            )
            .unwrap();
            conn
        };
        let seed = |conn: &Connection, blob: i64, lang: &str, generation: i64, epoch: &str| {
            conn.execute(
                "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,printf('%040x',?1),?2,?3)",
                params![blob, lang, generation],
            )
            .unwrap();
            let (version_column, version_value) = if lang == "python" {
                (",python_source_version", ",1")
            } else {
                ("", "")
            };
            conn.execute(
                &format!(
                    "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                        stored_unit_count,range_count,signature_count,signature_metadata_count,
                        supertype_count,child_count,import_statement_count,type_identifier_count,
                        is_complete,source_facts_version{version_column})
                     VALUES(?1,?2,0,'pkg',0,0,0,0,0,0,0,0,1,61{version_value})"
                ),
                params![blob, lang],
            )
            .unwrap();
            let publication_witness: i64 = conn
                .query_row(
                    "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                    [blob],
                    |row| row.get(0),
                )
                .unwrap();
            if lang == "python" {
                conn.execute(
                    "INSERT INTO source_language_manifests(family,blob_id,facts_version,logical_rows,payload_bytes) VALUES(6,?1,1,1,0)",
                    [blob],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,
                    declaration_count,declaration_unit_count,node_count,role_count,
                    occurrence_role_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,61,1,0,0,0,0,0,0,1,0,'complete')",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                    interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,?2,?2,?3,zeroblob(32),0,1,0,'complete')",
                params![blob, lang, epoch],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                    producer_epoch,publication_witness,list_digest,fingerprint)
                 VALUES(?1,?1,?2,61,NULL,?3,?4,?5,zeroblob(32))",
                params![blob, generation, epoch, publication_witness, [blob as u8; 32].as_slice()],
            )
            .unwrap();
        };
        let admitted = |conn: &Connection, set: i64| {
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=?1",
                [set],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };

        let conn = open();
        conn.execute(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('python','zero',0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','old')",
            [],
        )
        .unwrap();
        seed(&conn, 20, "python", 0, "old");
        seed(&conn, 21, "python", 0, "new");
        assert_eq!((admitted(&conn, 20), admitted(&conn, 21)), (1, 0));
        conn.pragma_update(None, "recursive_triggers", false)
            .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','new')",
            [],
        )
        .unwrap();
        assert_eq!((admitted(&conn, 20), admitted(&conn, 21)), (0, 1));

        let conn = open();
        conn.execute(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('python','one',1)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','epoch')",
            [],
        )
        .unwrap();
        seed(&conn, 30, "python", 1, "epoch");
        seed(&conn, 31, "python", 2, "epoch");
        assert_eq!((admitted(&conn, 30), admitted(&conn, 31)), (1, 0));
        conn.pragma_update(None, "recursive_triggers", false)
            .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO analysis_epochs(lang,epoch,generation) VALUES('python','two',2)",
            [],
        )
        .unwrap();
        assert_eq!((admitted(&conn, 30), admitted(&conn, 31)), (0, 1));

        // UPDATE OR REPLACE onto an occupied language: the destination's
        // admitted generation and the source language must both retire, and
        // the new destination generation must admit.
        let conn = open();
        conn.execute_batch(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES
               ('python','p',1),('ruby','r',2);
             INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES
               ('python','p'),('ruby','r');",
        )
        .unwrap();
        seed(&conn, 40, "python", 1, "p");
        seed(&conn, 41, "ruby", 2, "r");
        seed(&conn, 42, "python", 2, "p");
        assert_eq!(
            (
                admitted(&conn, 40),
                admitted(&conn, 41),
                admitted(&conn, 42)
            ),
            (1, 1, 0)
        );
        conn.pragma_update(None, "recursive_triggers", false)
            .unwrap();
        conn.execute(
            "UPDATE OR REPLACE analysis_epochs SET lang='python', epoch='r', generation=2 WHERE lang='ruby'",
            [],
        )
        .unwrap();
        assert_eq!(
            (
                admitted(&conn, 40),
                admitted(&conn, 41),
                admitted(&conn, 42)
            ),
            (0, 0, 1)
        );
        let analysis_flags = (
            admitted(&conn, 40),
            admitted(&conn, 41),
            admitted(&conn, 42),
        );
        conn.execute(
            "INSERT OR IGNORE INTO analysis_epochs(lang,epoch,generation) VALUES('python','ignored',9)",
            [],
        )
        .unwrap();
        assert_eq!(
            analysis_flags,
            (
                admitted(&conn, 40),
                admitted(&conn, 41),
                admitted(&conn, 42)
            )
        );
        conn.execute(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('python','ignored',9)
             ON CONFLICT(lang) DO NOTHING",
            [],
        )
        .unwrap();
        assert_eq!(
            analysis_flags,
            (
                admitted(&conn, 40),
                admitted(&conn, 41),
                admitted(&conn, 42)
            )
        );

        let conn = open();
        conn.execute_batch(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES
               ('python','dest'),('ruby','new');",
        )
        .unwrap();
        seed(&conn, 50, "python", 0, "dest");
        seed(&conn, 51, "ruby", 0, "new");
        seed(&conn, 52, "python", 0, "new");
        assert_eq!(
            (
                admitted(&conn, 50),
                admitted(&conn, 51),
                admitted(&conn, 52)
            ),
            (1, 1, 0)
        );
        conn.pragma_update(None, "recursive_triggers", false)
            .unwrap();
        conn.execute(
            "UPDATE OR REPLACE resolution_producer_epochs SET lang='python', producer_epoch='new' WHERE lang='ruby'",
            [],
        )
        .unwrap();
        assert_eq!(
            (
                admitted(&conn, 50),
                admitted(&conn, 51),
                admitted(&conn, 52)
            ),
            (0, 0, 1)
        );
        let producer_flags = (
            admitted(&conn, 50),
            admitted(&conn, 51),
            admitted(&conn, 52),
        );
        conn.execute(
            "INSERT OR IGNORE INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','ignored')",
            [],
        )
        .unwrap();
        assert_eq!(
            producer_flags,
            (
                admitted(&conn, 50),
                admitted(&conn, 51),
                admitted(&conn, 52)
            )
        );
        conn.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','ignored')
             ON CONFLICT(lang) DO NOTHING",
            [],
        )
        .unwrap();
        assert_eq!(
            producer_flags,
            (
                admitted(&conn, 50),
                admitted(&conn, 51),
                admitted(&conn, 52)
            )
        );
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#16766: moving a per-language manifest row left the previous blob's surface admitted"
    )]
    #[test]
    fn moving_go_manifest_withdraws_the_original_blob_surface() {
        use rusqlite::Connection;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             PRAGMA recursive_triggers=ON;
             DROP TRIGGER source_fact_manifests_must_start_building;
             UPDATE blob_publication_witness_sequence SET store_nonce=zeroblob(16) WHERE id=1;
             INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('go','e',0);
             INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('go','epoch-go');",
        )
        .unwrap();
        let seed = |blob: i64, with_marker: bool| {
            conn.execute(
                "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,printf('%040x',?1),'go',0)",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                    stored_unit_count,range_count,signature_count,signature_metadata_count,
                    supertype_count,child_count,import_statement_count,type_identifier_count,
                    is_complete,source_facts_version,go_source_version)
                 VALUES(?1,'go',0,'pkg',0,0,0,0,0,0,0,0,1,61,?2)",
                params![blob, GO_SOURCE_FACTS_VERSION],
            )
            .unwrap();
            let publication_witness: i64 = conn
                .query_row(
                    "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                    [blob],
                    |row| row.get(0),
                )
                .unwrap();
            if with_marker {
                conn.execute(
                    "INSERT INTO source_language_manifests(family,has_build_constraints,build_selection_facts_version,blob_id,facts_version,logical_rows,payload_bytes) VALUES(2,0,0,?1,1,1,0)",
                    [blob],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,
                    declaration_count,declaration_unit_count,node_count,role_count,
                    occurrence_role_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,61,1,0,0,0,0,0,0,1,0,'complete')",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                    interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,'go','go','epoch-go',zeroblob(32),0,1,0,'complete')",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                    producer_epoch,publication_witness,list_digest,fingerprint)
                 VALUES(?1,?1,0,61,?2,'epoch-go',?3,?4,zeroblob(32))",
                params![
                    blob,
                    GO_SOURCE_FACTS_VERSION,
                    publication_witness,
                    [blob as u8; 32].as_slice()
                ],
            )
            .unwrap();
        };
        let admitted = |set: i64| {
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=?1",
                [set],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        seed(1, true);
        seed(2, false);
        assert_eq!((admitted(1), admitted(2)), (1, 0));
        conn.execute(
            "UPDATE source_language_manifests SET blob_id=2 WHERE blob_id=1 AND family=2",
            [],
        )
        .unwrap();
        assert_eq!(admitted(1), 0, "original blob loses its manifest");
        assert_eq!(admitted(2), 1, "destination blob gains the manifest");
    }

    #[brokk_bifrost_test_macros::hardwon(
        "#16766: moving one surface set copied its admission onto the old blob's siblings"
    )]
    #[test]
    fn moving_a_surface_set_preserves_each_siblings_own_admission() {
        use rusqlite::Connection;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .unwrap();
        conn.execute_batch(
            "PRAGMA foreign_keys=OFF;
             PRAGMA recursive_triggers=ON;
             DROP TRIGGER source_fact_manifests_must_start_building;
             UPDATE blob_publication_witness_sequence SET store_nonce=zeroblob(16) WHERE id=1;
             INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('python','e',0);
             INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python','epoch');",
        )
        .unwrap();
        let seed_blob = |blob: i64| {
            conn.execute(
                "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,printf('%040x',?1),'python',0)",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                    stored_unit_count,range_count,signature_count,signature_metadata_count,
                    supertype_count,child_count,import_statement_count,type_identifier_count,
                    is_complete,source_facts_version,python_source_version)
                 VALUES(?1,'python',0,'pkg',0,0,0,0,0,0,0,0,1,61,1)",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_language_manifests(family,blob_id,facts_version,logical_rows,payload_bytes) VALUES(6,?1,1,1,0)",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO source_fact_manifests(blob_id,facts_version,source_bytes,occurrence_count,
                    declaration_count,declaration_unit_count,node_count,role_count,
                    occurrence_role_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,61,1,0,0,0,0,0,0,1,0,'complete')",
                [blob],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,
                    interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state)
                 VALUES(?1,'python','python','epoch',zeroblob(32),0,1,0,'complete')",
                [blob],
            )
            .unwrap();
        };
        let seed_set = |set: i64, blob: i64, source_version: i64| {
            let publication_witness: i64 = conn
                .query_row(
                    "SELECT publication_witness FROM blob_meta WHERE blob_id=?1",
                    [blob],
                    |row| row.get(0),
                )
                .unwrap();
            conn.execute(
                "INSERT INTO surface_sets(set_id,blob_id,generation,source_facts_version,go_source_version,
                    producer_epoch,publication_witness,list_digest,fingerprint)
                 VALUES(?1,?2,0,?3,NULL,'epoch',?4,?5,zeroblob(32))",
                params![
                    set,
                    blob,
                    source_version,
                    publication_witness,
                    [set as u8; 32].as_slice()
                ],
            )
            .unwrap();
        };
        let admitted = |set: i64| {
            conn.query_row(
                "SELECT admitted FROM surface_sets WHERE set_id=?1",
                [set],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };

        // Admitted sibling + refused moved set.
        seed_blob(1);
        seed_blob(2);
        seed_set(100, 1, 61);
        seed_set(101, 1, 62);
        assert_eq!((admitted(100), admitted(101)), (1, 0));
        conn.execute("UPDATE surface_sets SET blob_id=2 WHERE set_id=101", [])
            .unwrap();
        assert_eq!(admitted(100), 1, "sibling keeps its own admission");
        assert_eq!(admitted(101), 0, "moved set is still refused");

        // Refused sibling + admitted moved set.
        seed_blob(3);
        seed_blob(4);
        // Use the same publication witness so the moved valid set stays
        // admissible at its destination.
        conn.execute(
            "UPDATE blob_meta SET publication_witness=(SELECT publication_witness FROM blob_meta WHERE blob_id=3) WHERE blob_id=4",
            [],
        )
        .unwrap();
        seed_set(200, 3, 62);
        seed_set(201, 3, 61);
        assert_eq!((admitted(200), admitted(201)), (0, 1));
        conn.execute("UPDATE surface_sets SET blob_id=4 WHERE set_id=201", [])
            .unwrap();
        assert_eq!(admitted(200), 0, "sibling stays refused");
        assert_eq!(admitted(201), 1, "moved set keeps its own admission");
    }
}

#[cfg(test)]
mod hierarchy_surface_tests {
    use super::*;
    use crate::analyzer::resolution::{
        BindingFragmentId, lower_resolution_facts_for_selection, test_shared_names,
    };
    use crate::analyzer::store::AnalyzerStore;
    use crate::analyzer::store::resolution::resolution_bundle_epoch;
    use crate::analyzer::store::resolution::{IdentityInterner, insert_prepared_bundle_tx};
    use crate::analyzer::store::resolution_prepare::{
        ResolutionInteriorPreparation, prepare_resolution_bundle_with_source_facts,
    };
    use crate::analyzer::store::source_facts::{SourceDeclarationLinks, insert_source_facts_tx};
    use brokk_bifrost_core::analyzer::Language;
    use brokk_bifrost_core::analyzer::ProjectFile;
    use brokk_bifrost_core::cancellation::CancellationToken;
    use brokk_bifrost_store_api::language_adapter::SourceFactWriterKind;
    use brokk_bifrost_store_api::structural_vocabulary::structural_format_identity;

    /// Declaration-level surface used by the mutation pairs below. Every class
    /// the fingerprint must distinguish has one written row here.
    const BASE: &str = r#"package pkg

import (
	"io"
	"time"
)

type Reader interface {
	Read(p []byte) (int, error)
}

type Base struct {
	R    io.Reader
	When time.Time
}

type Embed struct{}

type Holder struct {
	Base
	Embed
}

type Alias = Base

type Generic[T any] struct {
	Value T
}

func (b Base) Read(p []byte) (int, error) { return 0, nil }

func (b *Base) Close() error { return nil }

func use() {
	var r io.Reader
	_ = r
}
"#;

    fn publish_go(conn: &mut Connection, blob_id: i64, source: &str) {
        let root = tempfile::tempdir().expect("temporary project root");
        let rel_path = "pkg/a.go";
        let file = ProjectFile::new(root.path(), rel_path);
        let tree = brokk_bifrost_go::parse::parse_go(source).expect("Go source parses");
        let parsed = brokk_bifrost_go::declarations::try_parse_go_file(&file, source, &tree)
            .expect("Go package identity");
        let source_facts = parsed.source_facts.as_ref().expect("Go source facts");
        let identity = structural_format_identity(Language::Go);
        let epoch = resolution_bundle_epoch(Language::Go);
        let lowered = lower_resolution_facts_for_selection(
            BindingFragmentId::for_test(rel_path.as_bytes()),
            test_shared_names(),
            Language::Go,
            &parsed.resolution_facts,
        );
        let cancellation = CancellationToken::new();
        let prepared = prepare_resolution_bundle_with_source_facts(
            &lowered,
            &HashMap::default(),
            Some(source_facts),
            Some(source),
            &cancellation,
        )
        .expect("prepare the Go resolution bundle");
        let ResolutionInteriorPreparation::Prepared(bundle) = prepared else {
            panic!("uncancelled Go bundle preparation must complete");
        };
        let native_bridges = source_facts.native_declaration_sources.len();
        let tx = conn.transaction().expect("publish transaction");
        tx.execute(
            "INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(?1,?2,'go',0)",
            params![blob_id, format!("{blob_id:040x}")],
        )
        .expect("blob row");
        tx.execute(
            "INSERT INTO analysis_epochs(lang,epoch,generation) VALUES('go','fixture',0)
             ON CONFLICT(lang) DO NOTHING",
            [],
        )
        .expect("analysis epoch");
        tx.execute(
            "INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('go',?1)
             ON CONFLICT(lang) DO NOTHING",
            [epoch],
        )
        .expect("producer epoch");
        tx.execute(
            "INSERT INTO blob_meta(
               blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,
               signature_count,signature_metadata_count,supertype_count,child_count,
               import_statement_count,type_identifier_count,is_complete,source_facts_version,
               go_source_version,metadata_bridges_required,native_bridges_required)
             VALUES(?1,'go',0,'pkg',0,0,0,0,0,0,0,0,1,?2,1,1,?3)",
            params![
                blob_id,
                identity.facts_version,
                i64::from(native_bridges > 0)
            ],
        )
        .expect("blob meta");
        let mut interner = IdentityInterner::default();
        assert!(
            insert_prepared_bundle_tx(&tx, blob_id, "go", &bundle, &mut interner, &cancellation)
                .expect("resolution bundle insertion")
        );
        insert_source_facts_tx(
            Some(SourceFactWriterKind::Go),
            &tx,
            blob_id,
            identity,
            source_facts,
            SourceDeclarationLinks {
                declaration_units: &[],
                metadata_links: &[],
            },
            &cancellation,
        )
        .expect("source fact insertion");
        tx.commit().expect("publish Go facts");
    }

    fn store_with_sources(sources: Vec<String>) -> (AnalyzerStore, Vec<i64>) {
        let store = AnalyzerStore::open_ephemeral().expect("ephemeral store");
        let blob_ids = (1..=sources.len() as i64).collect::<Vec<_>>();
        let ids = blob_ids.clone();
        store.conn.execute_fixture(move |conn| {
            for (blob_id, source) in ids.iter().zip(&sources) {
                publish_go(conn, *blob_id, source);
            }
        });
        (store, blob_ids)
    }

    fn hierarchy_snapshot(
        store: &AnalyzerStore,
        blobs: &[i64],
    ) -> brokk_bifrost_store_api::snapshot::WorkspaceSnapshotId {
        use brokk_bifrost_store_api::snapshot::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        let workspace = "a".repeat(64);
        let conn = store.conn.lock().expect("store connection");
        conn.execute("INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(?1,'go',0,1)", [&workspace]).expect("workspace revision");
        for id in blobs {
            conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,projection_digest,valid_from) VALUES(?1,'go',0,?2,?3,'source',?4,1)", params![workspace, format!("{id}.go"), format!("{id:040x}"), "b".repeat(64)]).expect("workspace file");
        }
        WorkspaceSnapshotId {
            workspace_id: WorkspaceId(workspace),
            lang: "go".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 1,
        }
    }

    #[test]
    fn hierarchy_seam_publishes_once_and_skips_forbidden_writes() {
        struct Forbids;
        impl brokk_bifrost_core::attribution::StatementObserver for Forbids {
            fn statement(&self, _: &str) {}
            fn forbids_store_writes(&self) -> bool {
                true
            }
        }
        let (store, blobs) = store_with_sources(vec![BASE.to_owned()]);
        let snapshot = hierarchy_snapshot(&store, &blobs);
        primary_fingerprint(&mut store.conn.lock().expect("store"), blobs[0]);
        let token = CancellationToken::new();
        let _trial = GoHierarchyTrialGuard::set(true);
        {
            let _guard =
                brokk_bifrost_core::attribution::observe_statements(std::sync::Arc::new(Forbids));
            let result = store
                .ensure_go_hierarchy_sets(&snapshot, &token)
                .expect("forbidden fallback");
            assert_eq!(result.writer_jobs, 0);
            assert_eq!(result.already_present, 0);
        }
        let first = store
            .ensure_go_hierarchy_sets(&snapshot, &token)
            .expect("first publication");
        assert_eq!((first.writer_jobs, first.published), (1, 1));
        let second = store
            .ensure_go_hierarchy_sets(&snapshot, &token)
            .expect("warm publication");
        assert_eq!((second.writer_jobs, second.already_present), (0, 1));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7509: refused blobs must not consume publication capacity"
    )]
    fn hierarchy_cap_counts_only_publishable_blobs() {
        let publishable = GO_HIERARCHY_PUBLICATION_CAP + 1;
        let mut sources = vec!["package pkg\nfunc f(){ type T struct{}; _ = T{} }\n".to_owned(); 2];
        sources.extend(vec![BASE.to_owned(); publishable]);
        let (store, blobs) = store_with_sources(sources);
        let snapshot = hierarchy_snapshot(&store, &blobs);
        {
            let mut conn = store.conn.lock().unwrap();
            for id in &blobs {
                primary_fingerprint(&mut conn, *id);
            }
        }
        let _trial = GoHierarchyTrialGuard::set(true);
        let token = CancellationToken::new();
        let first = store.ensure_go_hierarchy_sets(&snapshot, &token).unwrap();
        assert_eq!(
            (first.published, first.refused, first.skipped_by_cap),
            (GO_HIERARCHY_PUBLICATION_CAP, 2, 1)
        );
        let second = store.ensure_go_hierarchy_sets(&snapshot, &token).unwrap();
        assert_eq!(second.published, 1);
        assert_eq!(
            store
                .ensure_go_hierarchy_sets(&snapshot, &token)
                .unwrap()
                .writer_jobs,
            0
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7509: republished facts could leave a refusal cached despite equal primary identity"
    )]
    fn hierarchy_republished_refusal_is_retried() {
        let local = "package pkg\ntype Base struct{}\nfunc f(){ type Alias = Base; var x struct{ Alias }; _ = x }\n";
        let clean = "package pkg\ntype Base struct{}\nfunc f(){ var x Base; _ = x }\n";
        let (store, blobs) = store_with_sources(vec![local.to_owned()]);
        let snapshot = hierarchy_snapshot(&store, &blobs);
        let old_primary = primary_fingerprint(&mut store.conn.lock().unwrap(), blobs[0]);
        let _trial = GoHierarchyTrialGuard::set(true);
        let token = CancellationToken::new();
        let refused = store.ensure_go_hierarchy_sets(&snapshot, &token).unwrap();
        assert_eq!((refused.writer_jobs, refused.refused), (0, 1));
        let blob_id = blobs[0];
        store.conn.execute_fixture(move |conn| {
            conn.execute("DELETE FROM blobs WHERE id=?1", [blob_id])
                .unwrap();
            publish_go(conn, blob_id, clean);
            assert_eq!(primary_fingerprint(conn, blob_id), old_primary);
        });
        let result = store.ensure_go_hierarchy_sets(&snapshot, &token).unwrap();
        assert_eq!((result.writer_jobs, result.published), (1, 1));
    }

    #[test]
    fn hierarchy_seam_busy_falls_back_then_retries() {
        let (store, blobs) = store_with_sources(vec![BASE.to_owned()]);
        let snapshot = hierarchy_snapshot(&store, &blobs);
        let path = {
            let mut conn = store.conn.lock().expect("store");
            primary_fingerprint(&mut conn, blobs[0]);
            super::super::reader_source_path(&conn).expect("store path")
        };
        let lock = Connection::open(path).expect("second connection");
        lock.execute_batch("BEGIN IMMEDIATE")
            .expect("hold write lock");
        let _trial = GoHierarchyTrialGuard::set(true);
        let token = CancellationToken::new();
        let start = std::time::Instant::now();
        let result = store
            .ensure_go_hierarchy_sets(&snapshot, &token)
            .expect("busy fallback");
        assert!(result.busy);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        assert_eq!(result.published, 0);
        lock.execute_batch("ROLLBACK").expect("release write lock");
        let result = store
            .ensure_go_hierarchy_sets(&snapshot, &token)
            .expect("retry");
        assert_eq!(result.published, 1);
    }

    #[test]
    fn hierarchy_seam_cancellation_keeps_committed_blobs() {
        let (store, blobs) = store_with_sources(vec![BASE.to_owned(), BASE.to_owned()]);
        let snapshot = hierarchy_snapshot(&store, &blobs);
        {
            let mut conn = store.conn.lock().expect("store");
            for id in &blobs {
                primary_fingerprint(&mut conn, *id);
            }
        }
        let _trial = GoHierarchyTrialGuard::set(true);
        let token = CancellationToken::new();
        GO_HIERARCHY_CANCEL_AFTER_COMMIT.set(true);
        let result = store
            .ensure_go_hierarchy_sets(&snapshot, &token)
            .expect("cancelled publication");
        assert!(result.cancelled);
        assert_eq!(result.published, 1);
        let conn = store.conn.lock().expect("store");
        assert_eq!(
            set_count(&conn, blobs[0], list_digest(GO_HIERARCHY_RELATIONS)),
            1
        );
        assert_eq!(
            set_count(&conn, blobs[1], list_digest(GO_HIERARCHY_RELATIONS)),
            0
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7509: cancellation on the final committed blob was reported as complete"
    )]
    fn hierarchy_seam_cancellation_on_last_blob_keeps_commit() {
        let (store, blobs) = store_with_sources(vec![BASE.to_owned()]);
        let snapshot = hierarchy_snapshot(&store, &blobs);
        primary_fingerprint(&mut store.conn.lock().unwrap(), blobs[0]);
        let _trial = GoHierarchyTrialGuard::set(true);
        let token = CancellationToken::new();
        GO_HIERARCHY_CANCEL_AFTER_COMMIT.set(true);
        let result = store.ensure_go_hierarchy_sets(&snapshot, &token).unwrap();
        assert!(result.cancelled);
        assert_eq!(result.published, 1);
        assert_eq!(
            set_count(
                &store.conn.lock().unwrap(),
                blobs[0],
                list_digest(GO_HIERARCHY_RELATIONS)
            ),
            1
        );
    }

    #[test]
    fn hierarchy_seam_disabled_runs_no_statements() {
        struct Observer(std::sync::atomic::AtomicUsize);
        impl brokk_bifrost_core::attribution::StatementObserver for Observer {
            fn statement(&self, _: &str) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let (store, blobs) = store_with_sources(vec![BASE.to_owned()]);
        let snapshot = hierarchy_snapshot(&store, &blobs);
        let _trial = GoHierarchyTrialGuard::set(false);
        let observer = std::sync::Arc::new(Observer(std::sync::atomic::AtomicUsize::new(0)));
        let _guard = brokk_bifrost_core::attribution::observe_statements(observer.clone());
        let result = store
            .ensure_go_hierarchy_sets(&snapshot, &CancellationToken::new())
            .expect("disabled seam");
        assert_eq!(result.writer_jobs, 0);
        assert_eq!(observer.0.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn hierarchy_translation_coexists_with_primary_translation() {
        let (store, blobs) = store_with_sources(vec![BASE.to_owned()]);
        let mut conn = store.conn.lock().expect("store");
        let _trial = GoHierarchyTrialGuard::set(true);
        primary_fingerprint(&mut conn, blobs[0]);
        hierarchy_fingerprint(&mut conn, blobs[0]);
        create_summary_translation_views(&conn).expect("primary views");
        create_go_hierarchy_translation_views(&conn).expect("hierarchy views");
        create_go_hierarchy_translation_views(&conn).expect("replace hierarchy views");
        for (view, digest) in [
            ("surface_dense", list_digest(GO_RELATIONS)),
            (
                "surface_go_hierarchy_dense",
                list_digest(GO_HIERARCHY_RELATIONS),
            ),
        ] {
            let sql = format!(
                "SELECT count(*), count(*) FILTER (WHERE EXISTS(SELECT 1 FROM surface_sets sets JOIN surface_ids ids ON ids.set_id=sets.set_id WHERE sets.blob_id=v.blob_id AND sets.list_digest=?1 AND ids.id_space=v.id_space AND ids.surface_ordinal=v.surface_ordinal AND ids.dense_id=v.dense_id)) FROM temp.{view} v WHERE v.blob_id=?2"
            );
            let (all, matched): (i64, i64) = conn
                .query_row(&sql, params![digest.as_slice(), blobs[0]], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .expect("view translation");
            assert!(all > 0);
            assert_eq!(all, matched);
        }
    }

    fn primary_fingerprint(conn: &mut Connection, blob_id: i64) -> [u8; 32] {
        ensure_surface_set(conn, blob_id)
            .expect("primary surface ensure")
            .expect("admitted facts must yield a primary fingerprint")
    }

    fn hierarchy_fingerprint(conn: &mut Connection, blob_id: i64) -> [u8; 32] {
        let tx = conn.transaction().expect("hierarchy transaction");
        let fingerprint = ensure_go_hierarchy_set_tx(&tx, blob_id)
            .expect("explicit hierarchy ensure")
            .expect("trial-on admitted facts must yield a hierarchy fingerprint");
        tx.commit().expect("commit hierarchy ensure");
        fingerprint
    }

    type FingerprintPair = ([u8; 32], [u8; 32]);

    fn pair_fingerprints(base: &str, changed: &str) -> (FingerprintPair, FingerprintPair) {
        let (store, blobs) = store_with_sources(vec![base.to_owned(), changed.to_owned()]);
        let mut conn = store.conn.lock().expect("store connection");
        let primary = (
            primary_fingerprint(&mut conn, blobs[0]),
            primary_fingerprint(&mut conn, blobs[1]),
        );
        let _trial = GoHierarchyTrialGuard::set(true);
        let hierarchy = (
            hierarchy_fingerprint(&mut conn, blobs[0]),
            hierarchy_fingerprint(&mut conn, blobs[1]),
        );
        (primary, hierarchy)
    }

    fn assert_hierarchy_moves(name: &str, base: &str, changed: &str) {
        let (_, hierarchy) = pair_fingerprints(base, changed);
        assert_ne!(
            hierarchy.0, hierarchy.1,
            "{name}: the hierarchy fingerprint did not move"
        );
    }

    fn assert_all_fingerprints_equal(name: &str, base: &str, changed: &str) {
        let (primary, hierarchy) = pair_fingerprints(base, changed);
        assert_eq!(
            primary.0, primary.1,
            "{name}: the primary list fingerprint moved"
        );
        assert_eq!(
            hierarchy.0, hierarchy.1,
            "{name}: the hierarchy list fingerprint moved"
        );
    }

    #[test]
    fn hierarchy_fingerprint_moves_for_every_declaration_class() {
        let method_added = BASE.replace(
            "func (b *Base) Close() error { return nil }",
            "func (b *Base) Close() error { return nil }\n\nfunc (b Base) Extra() {}",
        );
        assert_hierarchy_moves("method added", BASE, &method_added);

        let method_removed = BASE.replace(
            "func (b Base) Read(p []byte) (int, error) { return 0, nil }\n\n",
            "",
        );
        assert_hierarchy_moves("method removed", BASE, &method_removed);

        let method_resigned = BASE.replace(
            "func (b Base) Read(p []byte) (int, error) { return 0, nil }",
            "func (b Base) Read(p []byte, n int) (int, error) { return 0, nil }",
        );
        assert_hierarchy_moves("method re-signed", BASE, &method_resigned);

        let receiver_form = BASE.replace(
            "func (b *Base) Close() error { return nil }",
            "func (b Base) Close() error { return nil }",
        );
        assert_hierarchy_moves("receiver form", BASE, &receiver_form);

        let field_type = BASE.replace("When time.Time", "When int64");
        assert_hierarchy_moves("field type", BASE, &field_type);

        let embedding_added = BASE.replace(
            "type Holder struct {\n\tBase\n\tEmbed\n}",
            "type Holder struct {\n\tBase\n\tEmbed\n\tio.Reader\n}",
        );
        assert_hierarchy_moves("embedding added", BASE, &embedding_added);

        let alias_target = BASE.replace("type Alias = Base", "type Alias = Embed");
        assert_hierarchy_moves("alias target", BASE, &alias_target);

        let type_kind = BASE.replace("type Embed struct{}", "type Embed int");
        assert_hierarchy_moves("type kind", BASE, &type_kind);

        let interface_element = BASE.replace(
            "type Reader interface {\n\tRead(p []byte) (int, error)\n}",
            "type Reader interface {\n\tRead(p []byte) (int, error)\n\tClose() error\n}",
        );
        assert_hierarchy_moves("interface element", BASE, &interface_element);

        let import_binding = BASE.replace(
            "import (\n\t\"io\"\n\t\"time\"\n)",
            "import (\n\t\"io\"\n\t\"time\"\n\t\"strings\"\n)",
        );
        assert_hierarchy_moves("import added", BASE, &import_binding);

        let generic_parameters = BASE.replace(
            "type Generic[T any] struct {\n\tValue T\n}",
            "type Generic[T any, U any] struct {\n\tValue T\n\tOther U\n}",
        );
        assert_hierarchy_moves("generic parameter list", BASE, &generic_parameters);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7509: local aliases can change promoted methods without changing source facts"
    )]
    fn local_alias_refuses_hierarchy_publication() {
        let source = "package pkg\ntype B struct{}\ntype C struct{}\nfunc f() { type A = B; var x struct { A }; _ = x }\n";
        let without_struct =
            "package pkg\ntype B struct{}\nfunc f() { type A = B; var x A; _ = x }\n";
        let (store, blobs) = store_with_sources(vec![
            source.to_owned(),
            source.replace("A = B", "A = C"),
            without_struct.to_owned(),
        ]);
        let mut conn = store.conn.lock().expect("store connection");
        let _trial = GoHierarchyTrialGuard::set(true);
        for (index, blob_id) in blobs.into_iter().enumerate() {
            let primary = primary_fingerprint(&mut conn, blob_id);
            let (aliases, local_types): (i64, i64) = conn.query_row("SELECT (SELECT count(*) FROM source_declarations WHERE blob_id=?1 AND lexical_kind='block_local_item'), (SELECT count(*) FROM source_go_type_declarations WHERE blob_id=?1 AND file_scope=0)", [blob_id], |row| Ok((row.get(0)?, row.get(1)?))).unwrap();
            assert_eq!((aliases, local_types), (1, i64::from(index < 2)));
            let tx = conn.transaction().expect("hierarchy transaction");
            assert!(
                ensure_go_hierarchy_set_tx(&tx, blob_id)
                    .expect("publisher")
                    .is_none()
            );
            tx.commit().expect("commit publisher");
            assert_eq!(
                set_count(&conn, blob_id, list_digest(GO_HIERARCHY_RELATIONS)),
                0
            );
            assert_eq!(
                stored_fingerprint(&conn, blob_id, list_digest(GO_RELATIONS)),
                primary
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7509: empty interfaces are fully represented without member rows"
    )]
    fn empty_interface_publishes_hierarchy() {
        let (store, blobs) =
            store_with_sources(vec!["package pkg\ntype Empty interface{}\n".to_owned()]);
        let mut conn = store.conn.lock().expect("store connection");
        let _trial = GoHierarchyTrialGuard::set(true);
        primary_fingerprint(&mut conn, blobs[0]);
        hierarchy_fingerprint(&mut conn, blobs[0]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7509: a body-local anonymous interface left the hierarchy fingerprint unchanged"
    )]
    fn body_local_anonymous_interface_refuses_hierarchy_publication() {
        let local = BASE.replace(
            "\tvar r io.Reader\n\t_ = r\n",
            "\tvar r io.Reader\n\t_ = r\n\tvar x interface{ F() }\n\t_ = x\n",
        );
        let edited = local.replace("F()", "G()");
        let (store, blobs) = store_with_sources(vec![local, edited]);
        let mut conn = store.conn.lock().expect("store connection");
        let primary = list_digest(GO_RELATIONS);
        let hierarchy = list_digest(GO_HIERARCHY_RELATIONS);
        let _trial = GoHierarchyTrialGuard::set(true);
        for blob_id in &blobs {
            // The primary path is the master one and must publish regardless.
            let primary_fingerprint = primary_fingerprint(&mut conn, *blob_id);
            let tx = conn.transaction().expect("hierarchy transaction");
            let published =
                ensure_go_hierarchy_set_tx(&tx, *blob_id).expect("fail-closed publisher");
            tx.commit().expect("commit publisher");
            assert!(published.is_none(), "blob {blob_id} must fail closed");
            assert_eq!(set_count(&conn, *blob_id, hierarchy), 0);
            assert_eq!(set_count(&conn, *blob_id, primary), 1);
            assert_eq!(
                stored_fingerprint(&conn, *blob_id, primary),
                primary_fingerprint,
                "the primary set must be untouched"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7509: the fail-closed probe must not refuse signature anonymous interfaces or miss their method rename"
    )]
    fn signature_anonymous_interface_publishes_and_moves() {
        const SIGNATURE: &str =
            "package pkg\n\ntype T struct{}\n\nfunc (t T) M(x interface{ F() error }) {}\n";
        let renamed = SIGNATURE.replace("F() error", "G() error");
        let (store, blobs) = store_with_sources(vec![SIGNATURE.to_owned(), renamed]);
        let mut conn = store.conn.lock().expect("store connection");
        let _trial = GoHierarchyTrialGuard::set(true);
        let mut fingerprints = Vec::new();
        for blob_id in &blobs {
            primary_fingerprint(&mut conn, *blob_id);
            fingerprints.push(hierarchy_fingerprint(&mut conn, *blob_id));
        }
        assert_ne!(
            fingerprints[0], fingerprints[1],
            "a signature anonymous interface method rename must move the fingerprint"
        );
    }

    #[test]
    fn body_comment_and_format_edits_leave_the_hierarchy_fingerprint_equal() {
        let body_edit = BASE.replace(
            "func use() {\n\tvar r io.Reader\n\t_ = r\n}",
            "func use() {\n\trenamed := 2 + 3\n\tif renamed > 0 {\n\t\t_ = renamed\n\t}\n\tvar reader io.Reader\n\t_ = reader\n\t_ = reader\n}",
        );
        assert_all_fingerprints_equal("body-only edit", BASE, &body_edit);

        let comment_edit = BASE.replace(
            "type Base struct {",
            "// note added by the comment edit\n// another note\ntype Base struct {",
        );
        assert_all_fingerprints_equal("comment edit", BASE, &comment_edit);

        let format_edit = BASE.replace(
            "type Base struct {\n\tR    io.Reader\n\tWhen time.Time\n}",
            "type Base struct {\n\tR io.Reader\n\n\tWhen time.Time\n}",
        );
        assert_all_fingerprints_equal("format edit", BASE, &format_edit);
    }

    #[test]
    fn hierarchy_derivation_fence_enumerates_every_list_source() {
        let conn = Connection::open_in_memory().expect("in-memory schema");
        conn.execute_batch(include_str!(
            "../../../../bifrost-core/migrations/cache/current-schema.sql"
        ))
        .expect("current schema");
        create_surface_views(&conn, GO_HIERARCHY_RELATIONS).expect("hierarchy surface views");
        install_surface_authorizer(&conn, GO_HIERARCHY_RELATIONS).expect("surface authorizer");
        for relation in GO_HIERARCHY_RELATIONS {
            let view = format!("SELECT * FROM temp.{} WHERE blob_id=1", relation.name);
            let mut statement = conn.prepare(&view).unwrap_or_else(|error| {
                panic!(
                    "generated hierarchy view {} is not readable: {error}",
                    relation.name
                )
            });
            let mut rows = statement.query([]).unwrap_or_else(|error| {
                panic!("generated view {} does not run: {error}", relation.name)
            });
            while rows.next().expect("generated view row").is_some() {}
            if let RelationSource::Table(source) = relation.source
                && FENCE_SCHEMA.0.contains(source)
            {
                // A relation may project a catalog view instead of a table
                // (`source_occurrences`); the authorizer cannot distinguish a
                // direct read of that view from a generated view using it, so
                // the module-scan check owns that case. A base table must be
                // unreachable without its generated view.
                let direct = format!("SELECT * FROM main.{source} WHERE blob_id=1");
                assert!(
                    conn.prepare(&direct).is_err(),
                    "derivation source {source} of {} is readable directly",
                    relation.name
                );
            }
        }
    }

    fn set_count(conn: &Connection, blob_id: i64, digest: [u8; 32]) -> i64 {
        conn.query_row(
            "SELECT count(*) FROM surface_sets WHERE blob_id=?1 AND list_digest=?2",
            params![blob_id, digest.as_slice()],
            |row| row.get(0),
        )
        .expect("surface set count")
    }

    fn stored_fingerprint(conn: &Connection, blob_id: i64, digest: [u8; 32]) -> [u8; 32] {
        let bytes: Vec<u8> = conn
            .query_row(
                "SELECT fingerprint FROM surface_sets WHERE blob_id=?1 AND list_digest=?2",
                params![blob_id, digest.as_slice()],
                |row| row.get(0),
            )
            .expect("stored surface fingerprint");
        bytes.try_into().expect("32-byte surface fingerprint")
    }

    #[test]
    fn hierarchy_publisher_publishes_and_retires_lists_after_primary_reconcile() {
        let _trial = GoHierarchyTrialGuard::set(true);
        let (store, blobs) = store_with_sources(vec![BASE.to_owned()]);
        let blob_id = blobs[0];
        let mut conn = store.conn.lock().expect("store connection");
        let primary = list_digest(GO_RELATIONS);
        let hierarchy = list_digest(GO_HIERARCHY_RELATIONS);

        // Reconcile the primary exactly as production does, then publish the
        // hierarchy list explicitly.
        let primary_before = primary_fingerprint(&mut conn, blob_id);
        let hierarchy_before = hierarchy_fingerprint(&mut conn, blob_id);
        assert_eq!(set_count(&conn, blob_id, primary), 1);
        assert_eq!(set_count(&conn, blob_id, hierarchy), 1);
        assert_eq!(stored_fingerprint(&conn, blob_id, primary), primary_before);
        assert_eq!(
            stored_fingerprint(&conn, blob_id, hierarchy),
            hierarchy_before
        );

        // A repeated publisher call is a no-op for both live lists.
        assert_eq!(hierarchy_fingerprint(&mut conn, blob_id), hierarchy_before);
        assert_eq!(set_count(&conn, blob_id, primary), 1);
        assert_eq!(set_count(&conn, blob_id, hierarchy), 1);
        assert_eq!(stored_fingerprint(&conn, blob_id, primary), primary_before);

        // A set from another binary's list definition is stale for this binary.
        conn.execute(
            "INSERT INTO surface_sets(
               blob_id,generation,source_facts_version,go_source_version,producer_epoch,
               publication_witness,list_digest,fingerprint)
             SELECT blob_id,generation,source_facts_version,go_source_version,producer_epoch,
                    publication_witness,?2,?3
             FROM surface_sets WHERE blob_id=?1 AND list_digest=?4",
            params![
                blob_id,
                [9u8; 32].as_slice(),
                [7u8; 32].as_slice(),
                primary.as_slice()
            ],
        )
        .expect("stale list set");
        assert_eq!(set_count(&conn, blob_id, [9u8; 32]), 1);
        let _ = hierarchy_fingerprint(&mut conn, blob_id);
        assert_eq!(set_count(&conn, blob_id, [9u8; 32]), 0);
        assert_eq!(set_count(&conn, blob_id, primary), 1);
        assert_eq!(set_count(&conn, blob_id, hierarchy), 1);
        assert_eq!(stored_fingerprint(&conn, blob_id, primary), primary_before);
        assert_eq!(
            stored_fingerprint(&conn, blob_id, hierarchy),
            hierarchy_before
        );
    }

    #[test]
    fn gc_cycles_keep_both_lists_and_retire_them_with_their_blob() {
        let temp = tempfile::tempdir().expect("temporary repository");
        let root = temp.path().canonicalize().expect("canonical root");
        let repo = brokk_bifrost_core::gitblob::test_repo::init_repo(&root);
        let db = root.join("cache.sqlite");
        let store = AnalyzerStore::open_persistent(&db).expect("persistent store");
        let primary = list_digest(GO_RELATIONS);
        let hierarchy = list_digest(GO_HIERARCHY_RELATIONS);
        let counts = |store: &AnalyzerStore| -> (i64, i64, i64) {
            let conn = store.checkout_read_conn().expect("read connection");
            (
                set_count(&conn, 1, primary),
                set_count(&conn, 1, hierarchy),
                conn.query_row("SELECT count(*) FROM blobs WHERE id=1", [], |row| {
                    row.get(0)
                })
                .expect("blob count"),
            )
        };
        store.conn.execute_fixture(move |conn| {
            let _trial = GoHierarchyTrialGuard::set(true);
            publish_go(conn, 1, BASE);
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
                 VALUES(printf('%064x',1),'go',0,1)",
                [],
            )
            .expect("workspace revision");
            conn.execute(
                "INSERT INTO workspace_file_versions(
                   file_version_id,workspace_id,lang,generation,rel_path,blob_oid,
                   projection_digest,valid_from)
                 VALUES(1,printf('%064x',1),'go',0,'pkg/a.go',?1,printf('%064x',1),1)",
                [format!("{:040x}", 1)],
            )
            .expect("workspace file version");
            conn.execute(
                "INSERT INTO workspace_heads VALUES(printf('%064x',1),'go',0,1)",
                [],
            )
            .expect("workspace head");
            conn.execute(
                "INSERT INTO workspace_resolution_content_roots(
                   workspace_id,lang,generation,revision,blob_id)
                 VALUES(printf('%064x',1),'go',0,1,1)",
                [],
            )
            .expect("workspace content root");
            let fingerprint = ensure_surface_set(conn, 1).expect("primary ensure");
            assert!(fingerprint.is_some());
            let tx = conn.transaction().expect("hierarchy transaction");
            ensure_go_hierarchy_set_tx(&tx, 1)
                .expect("explicit hierarchy ensure")
                .expect("trial-on admitted facts must yield a hierarchy fingerprint");
            tx.commit().expect("commit hierarchy ensure");
            assert_eq!(set_count(conn, 1, primary), 1);
            assert_eq!(set_count(conn, 1, hierarchy), 1);
        });
        assert_eq!(counts(&store), (1, 1, 1));
        for cycle in 0..2 {
            brokk_bifrost_core::cache_gc::force_gc(&db, &repo, &root)
                .unwrap_or_else(|error| panic!("GC cycle {cycle} failed: {error:?}"));
            assert_eq!(
                counts(&store),
                (1, 1, 1),
                "GC cycle {cycle} must keep both lists and the live blob"
            );
        }
        store.conn.execute_fixture(|conn| {
            conn.execute("DELETE FROM workspace_resolution_content_roots", [])
                .expect("retire the content root");
            conn.execute("DELETE FROM workspace_heads", [])
                .expect("retire the workspace head");
            conn.execute("DELETE FROM workspace_file_versions", [])
                .expect("retire the file version");
            conn.execute("DELETE FROM workspace_revisions", [])
                .expect("retire the workspace revision");
        });
        brokk_bifrost_core::cache_gc::force_gc(&db, &repo, &root)
            .expect("GC after retiring the blob");
        assert_eq!(
            counts(&store),
            (0, 0, 0),
            "a retired blob takes both surface lists with it"
        );
    }
}
