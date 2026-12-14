//! The input read spec for a native Rust crate derivation attempt.
//!
//! The loader reads source facts and selected foreign summaries directly. The
//! recording authorizer in test and test-support builds checks every `main`
//! read against `INPUT_SPEC` and `OTHER_INPUTS`; an unlisted relation or
//! column fails the attempt. Recording is whole-relation, including rows later
//! filtered out, so invalidation covers every input that can affect an answer.
//!
//! Column kinds say what a value means across a re-allocation of ids, which is
//! what an incremental derivation has to know to compare two attempts:
//! `DenseId(space)` is allocated per blob in first-use order, so an edit can
//! renumber it; `SharedIdentity` is a `resolution_identities` id, equal across
//! blobs and stable by spelling; coordinates move with every edit above them;
//! `Value` is allocation independent. `logical_key` marks a column that is
//! part of a key that survives re-allocation of ids; a relation with
//! `LogicalKey::None` has no such key, and nothing here guesses one.
use super::IdSpace;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Value,
    DenseId(IdSpace),
    /// A dense id, or one of the listed sentinels that no edit renumbers.
    DenseIdOrSentinel(IdSpace, &'static [i64]),
    /// The position of a child row among its parent's children (`ordinal` of
    /// a path segment, a generic parameter, a macro arm, a constructor field):
    /// not an id, but it shifts with an edit to a sibling.
    Position,
    /// A dense id whose space is chosen by another column of the row.
    DenseIdBy(&'static str),
    /// An allocation of the store with no meaning outside it.
    Surrogate,
    SharedIdentity,
    ByteCoordinate,
    LineCoordinate,
    ColumnCoordinate,
    /// A JSON array of byte offsets.
    JsonByteCoordinates,
    /// A digest of a blob-local identity.
    LocalDigest,
}

#[derive(Clone, Copy, Debug)]
pub struct Column {
    pub name: &'static str,
    pub kind: Kind,
    /// Whether the column is a component of a key that survives id re-allocation.
    pub logical_key: bool,
}

impl Column {
    const fn new(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind,
            logical_key: false,
        }
    }
    const fn key(name: &'static str, kind: Kind) -> Self {
        Self {
            name,
            kind,
            logical_key: true,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum LogicalKey {
    /// The listed columns identify a row independently of id allocation. They
    /// are candidate components, not a uniqueness proof: duplicates, scopes
    /// and macro expansions can make equal keys repeat.
    Columns(&'static [&'static str]),
    /// No allocation-independent key was identified.
    None,
}

#[derive(Clone, Copy, Debug)]
pub struct Relation {
    pub name: &'static str,
    /// The columns that name the owning blob. Empty for a shared relation.
    pub blob_key: &'static [&'static str],
    /// The relations a view reads. Empty for a table.
    pub view_footprint: &'static [&'static str],
    pub logical_key: LogicalKey,
    pub columns: &'static [Column],
}

impl Relation {
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|column| column.name == name)
    }
}

pub fn relation(name: &str) -> Option<&'static Relation> {
    INPUT_SPEC.iter().find(|relation| relation.name == name)
}

/// What a relation outside `INPUT_SPEC` is for. None of them holds per-file
/// facts; each is verified by its own mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtherInput {
    /// `blobs`: translates a blob id to its content identity.
    BlobCatalog,
    /// The producer epoch that gates which facts are current.
    ProducerEpoch,
    /// Published summaries of dependency units, covered by the verified
    /// foreign frontier and the topology content key.
    ForeignSummary,
}

pub const OTHER_INPUTS: &[(&str, OtherInput)] = &[
    ("blobs", OtherInput::BlobCatalog),
    ("resolution_producer_epochs", OtherInput::ProducerEpoch),
];

/// Families of relations, by name prefix, that are `OtherInput`s. The published
/// summary tables are one family per layer; a new table of a layer is a foreign
/// summary input without a spec edit, which is what the layer means.
pub const OTHER_INPUT_FAMILIES: &[(&str, OtherInput)] = &[
    // The generic unit summaries: header, versions, members, exports, imports,
    // reads, consumed units.
    ("resolution_unit_summar", OtherInput::ForeignSummary),
    // The Rust layer of the unit summaries.
    ("rust_resolution_unit_summary_", OtherInput::ForeignSummary),
    // The Rust inventory layer: name coverage and seals.
    ("rust_summary_inventory_", OtherInput::ForeignSummary),
];

/// What a relation outside `INPUT_SPEC` is, by exact name or by family.
pub fn other_input(name: &str) -> Option<OtherInput> {
    OTHER_INPUTS
        .iter()
        .find(|(other, _)| *other == name)
        .map(|(_, kind)| *kind)
        .or_else(|| {
            OTHER_INPUT_FAMILIES
                .iter()
                .find(|(prefix, _)| name.starts_with(prefix))
                .map(|(_, kind)| *kind)
        })
}

/// An input of a derivation attempt that is not a column of a persisted
/// relation. Each one is part of the key of a retained or compared attempt and
/// is verified by the named mechanism instead of by a recorded read.
#[derive(Clone, Copy, Debug)]
pub struct NonColumnInput {
    pub name: &'static str,
    pub verified_by: &'static str,
}

pub const NON_COLUMN_INPUTS: &[NonColumnInput] = &[
    NonColumnInput {
        name: "selected unit and target (crate key, kind, name, root path)",
        verified_by: "PreparedCrate, part of the raw input digest",
    },
    NonColumnInput {
        name: "cfg atoms and features",
        verified_by: "the cfg argument of derive_exports, part of the raw input digest",
    },
    NonColumnInput {
        name: "edition",
        verified_by: "PreparedCrate target edition, part of the raw input digest",
    },
    NonColumnInput {
        name: "direct dependencies, dev edges and the extern prelude",
        verified_by: "PreparedCrate dependencies, part of the raw input digest",
    },
    NonColumnInput {
        name: "member list, placements and walk rows",
        verified_by: "the Member slice from the module walk, part of the raw input digest",
    },
    NonColumnInput {
        name: "path probes and source listing failures",
        verified_by: "walk evidence, part of the raw input digest",
    },
    NonColumnInput {
        name: "placement gaps",
        verified_by: "the Gap slice from the module walk, staged into cr_gaps",
    },
    NonColumnInput {
        name: "macro gate decisions",
        verified_by: "the ItemMacroDecision slice from the module walk, staged into cr_item_macro_decisions",
    },
    NonColumnInput {
        name: "foreign summaries, selected topologies and frontier",
        verified_by: "verified foreign frontier and the topology content key",
    },
    NonColumnInput {
        name: "scheduled units and live topology selection",
        verified_by: "the immutable frozen topology selection shared by both attempts",
    },
    NonColumnInput {
        name: "workspace snapshot (generation and revision)",
        verified_by: "the pinned revision of the pass",
    },
    NonColumnInput {
        name: "SQL function closures (cr_cfg, cr_visibility, cr_join, ...)",
        verified_by: "deterministic functions of their arguments; crate derivation version",
    },
    NonColumnInput {
        name: "derivation version and lever tokens",
        verified_by: "derivation_identity, part of the raw input digest",
    },
];

pub const INPUT_SPEC: &[Relation] = &[
    Relation {
        name: "code_units",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["kind", "identifier"]),
        columns: &[
            Column::new("lang", Kind::Value),
            Column::new("unit_key", Kind::DenseId(IdSpace::CodeUnit)),
            Column::key("kind", Kind::Value),
            Column::new("short_name", Kind::Value),
            Column::key("identifier", Kind::Value),
            Column::new("content_qualifier", Kind::Value),
            Column::new("exact_fqn", Kind::Value),
            Column::new("normalized_fqn", Kind::Value),
            Column::new("simple_type_name", Kind::Value),
            Column::new("signature", Kind::Value),
            Column::new("synthetic", Kind::Value),
            Column::new("is_type_alias", Kind::Value),
            Column::new("top_level_ordinal", Kind::DenseId(IdSpace::TopLevelOrdinal)),
            Column::new("in_declarations", Kind::Value),
            Column::new("in_definition_lookup", Kind::Value),
            Column::new("in_test_region", Kind::Value),
            Column::new("fq_anchor_kind", Kind::Value),
            Column::new("fq_anchor_pop", Kind::Value),
            Column::new("fq_package_tail_segments", Kind::Value),
            Column::new("exact_fqn_tail", Kind::Value),
            Column::new("normalized_fqn_tail", Kind::Value),
            Column::new("exact_parent_fqn_tail", Kind::Value),
            Column::new("normalized_parent_fqn_tail", Kind::Value),
            Column::new("package_fqn_tail", Kind::Value),
            Column::new("fq_segment_bytes", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_additional_definition_namespaces",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["namespace"]),
        columns: &[
            Column::new(
                "definition_semantic_key",
                Kind::DenseId(IdSpace::SemanticKey),
            ),
            Column::key("namespace", Kind::Value),
            Column::new("hoisting", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_gap_reasons",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("reason", Kind::Value),
            Column::new("site", Kind::DenseId(IdSpace::Site)),
            Column::new("origin", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_inherent_implementations",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["segment", "terminal_spelling"]),
        columns: &[
            Column::new("relation_key", Kind::DenseId(IdSpace::RelationKey)),
            Column::new("position", Kind::Value),
            Column::key("segment", Kind::Value),
            Column::key("terminal_spelling", Kind::Value),
            Column::new("impl_site", Kind::DenseId(IdSpace::Site)),
            Column::new("impl_start_byte", Kind::ByteCoordinate),
            Column::new("impl_end_byte", Kind::ByteCoordinate),
            Column::new("impl_declaration_id", Kind::DenseId(IdSpace::Declaration)),
        ],
    },
    Relation {
        name: "resolution_member_owner_properties",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new(
                "definition_semantic_key",
                Kind::DenseId(IdSpace::SemanticKey),
            ),
            Column::new(
                "owner_definition_semantic_key",
                Kind::DenseId(IdSpace::SemanticKey),
            ),
            Column::new(
                "owner_scope_head_node_key",
                Kind::DenseId(IdSpace::ResolutionNode),
            ),
            Column::new("member_kind", Kind::Value),
            Column::new("member_access", Kind::Value),
            Column::new("qualifier_compatibility", Kind::Value),
            Column::new("member_name", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_member_scope_properties",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new(
                "definition_semantic_key",
                Kind::DenseId(IdSpace::SemanticKey),
            ),
            Column::new(
                "scope_head_node_key",
                Kind::DenseId(IdSpace::ResolutionNode),
            ),
            Column::new("scope_kind", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_node_catalog",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["kind"]),
        columns: &[
            Column::new("local_key", Kind::DenseId(IdSpace::ResolutionNode)),
            Column::new("identity_digest", Kind::LocalDigest),
            Column::new("source_scope", Kind::DenseId(IdSpace::NativeScope)),
            Column::key("kind", Kind::Value),
            Column::new("semantic_local_key", Kind::DenseId(IdSpace::SemanticKey)),
            Column::new("semantic_shared_identity", Kind::SharedIdentity),
            Column::new("target_local_key", Kind::DenseId(IdSpace::ResolutionNode)),
            Column::new("target_boundary_key", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_paths",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("path", Kind::DenseId(IdSpace::ResolutionPath)),
            Column::new(
                "start_node",
                Kind::DenseIdOrSentinel(IdSpace::ResolutionNode, &[-1]),
            ),
            Column::new("start_lead_local", Kind::DenseId(IdSpace::SemanticKey)),
            Column::new("start_lead_identity", Kind::SharedIdentity),
            Column::new("start_lead_scoped", Kind::Value),
            Column::new(
                "end_node",
                Kind::DenseIdOrSentinel(IdSpace::ResolutionNode, &[-1]),
            ),
            Column::new("end_lead_local", Kind::DenseId(IdSpace::SemanticKey)),
            Column::new("end_lead_identity", Kind::SharedIdentity),
            Column::new("end_lead_scoped", Kind::Value),
            Column::new("root_terminal", Kind::SharedIdentity),
            Column::new("body", Kind::Value),
            Column::new("end_fixed_key", Kind::Value),
            Column::new("end_open_tail", Kind::Value),
            Column::new(
                "activation_ordinal",
                Kind::DenseId(IdSpace::ActivationOrdinal),
            ),
        ],
    },
    Relation {
        name: "resolution_root_route_segments",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["segment", "terminal_spelling"]),
        columns: &[
            Column::new("path_key", Kind::DenseId(IdSpace::ResolutionPath)),
            Column::new("position", Kind::Value),
            Column::key("segment", Kind::Value),
            Column::key("terminal_spelling", Kind::Value),
            Column::new("reference_source_site", Kind::DenseId(IdSpace::Site)),
            Column::new("reference_start_byte", Kind::ByteCoordinate),
            Column::new("reference_end_byte", Kind::ByteCoordinate),
        ],
    },
    Relation {
        name: "resolution_rust_declaration_authorities",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("semantic_key", Kind::DenseId(IdSpace::SemanticKey)),
            Column::new("source_site", Kind::DenseId(IdSpace::Site)),
            Column::new("declaration", Kind::DenseId(IdSpace::Declaration)),
            Column::new("visibility", Kind::Value),
            Column::new("module_context", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("module_declaration", Kind::DenseId(IdSpace::Declaration)),
            Column::new("cfg_condition", Kind::Value),
            Column::new("activation_reason", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_rust_reference_contexts",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("semantic_key", Kind::DenseId(IdSpace::SemanticKey)),
            Column::new("source_site", Kind::DenseId(IdSpace::Site)),
            Column::new("source_occurrence", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("module_context", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("module_declaration", Kind::DenseId(IdSpace::Declaration)),
            Column::new("cfg_condition", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_semantic_catalog",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("local_key", Kind::DenseId(IdSpace::SemanticKey)),
            Column::new("identity_digest", Kind::LocalDigest),
            Column::new("shared_identity", Kind::SharedIdentity),
            Column::new("import_source_site", Kind::DenseId(IdSpace::Site)),
            Column::new("import_start_byte", Kind::ByteCoordinate),
            Column::new("import_end_byte", Kind::ByteCoordinate),
            Column::new("import_route_kind", Kind::Value),
        ],
    },
    Relation {
        name: "resolution_semantic_sites",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["namespace"]),
        columns: &[
            Column::new("source_site", Kind::DenseId(IdSpace::Site)),
            Column::key("namespace", Kind::Value),
            Column::new("semantic_role", Kind::Value),
            Column::new("semantic_key", Kind::DenseId(IdSpace::SemanticKey)),
        ],
    },
    Relation {
        name: "resolution_trait_implementations",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["segment", "terminal_spelling"]),
        columns: &[
            Column::new("relation_key", Kind::DenseId(IdSpace::RelationKey)),
            Column::new("side", Kind::Value),
            Column::new("position", Kind::Value),
            Column::key("segment", Kind::Value),
            Column::key("terminal_spelling", Kind::Value),
            Column::new("impl_site", Kind::DenseId(IdSpace::Site)),
            Column::new("impl_start_byte", Kind::ByteCoordinate),
            Column::new("impl_end_byte", Kind::ByteCoordinate),
        ],
    },
    Relation {
        name: "rust_import_targets",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["module_path", "bound_name", "imported_name"]),
        columns: &[
            Column::new("declaration_start_byte", Kind::ByteCoordinate),
            Column::new("declaration_end_byte", Kind::ByteCoordinate),
            Column::new("target_start_byte", Kind::ByteCoordinate),
            Column::new("target_end_byte", Kind::ByteCoordinate),
            Column::new("alias_start_byte", Kind::ByteCoordinate),
            Column::new("alias_end_byte", Kind::ByteCoordinate),
            Column::new("lang", Kind::Value),
            Column::new("ordinal", Kind::DenseId(IdSpace::ImportOrdinal)),
            Column::new("source_import_id", Kind::DenseId(IdSpace::ImportId)),
            Column::new(
                "source_context_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::key("module_path", Kind::Value),
            Column::key("bound_name", Kind::Value),
            Column::key("imported_name", Kind::Value),
            Column::new("is_glob", Kind::Value),
            Column::new("visibility", Kind::Value),
            Column::new("owner_module", Kind::Value),
            Column::new("owner_start", Kind::ByteCoordinate),
            Column::new("owner_end", Kind::ByteCoordinate),
            Column::new("local_start", Kind::ByteCoordinate),
            Column::new("local_end", Kind::ByteCoordinate),
            Column::new("cfg_condition", Kind::Value),
            Column::new("is_extern_crate", Kind::Value),
            Column::new("is_macro_use", Kind::Value),
            Column::new("leading_absolute", Kind::Value),
            Column::new(
                "declaration_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("target_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("alias_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
        ],
    },
    Relation {
        name: "rust_include_edges",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("lang", Kind::Value),
            Column::new("ordinal", Kind::DenseId(IdSpace::IncludeOrdinal)),
            Column::new("relative_path", Kind::Value),
            Column::new("file_name", Kind::Value),
            Column::new("include_start", Kind::ByteCoordinate),
            Column::new(
                "invocation_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
        ],
    },
    Relation {
        name: "rust_item_macros",
        blob_key: &["blob_id"],
        view_footprint: &[
            "source_declarations",
            "source_rust_declaration_properties",
            "source_rust_item_contexts",
            "source_rust_item_macros",
            "source_rust_macro_definitions",
        ],
        logical_key: LogicalKey::Columns(&["macro_name"]),
        columns: &[
            Column::new("lang", Kind::Value),
            Column::new("ordinal", Kind::DenseId(IdSpace::ItemMacroOrdinal)),
            Column::key("macro_name", Kind::Value),
            Column::new("visible_after", Kind::ByteCoordinate),
            Column::new("scope_start", Kind::ByteCoordinate),
            Column::new("scope_end", Kind::ByteCoordinate),
            Column::new("passthrough", Kind::Value),
            Column::new("exported", Kind::Value),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("arguments_only", Kind::Value),
            Column::new("decoration_cfg", Kind::Value),
            Column::new("declares_no_item", Kind::Value),
            Column::new("writes_only_impls", Kind::Value),
        ],
    },
    Relation {
        name: "source_declaration_units",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("unit_key", Kind::DenseId(IdSpace::CodeUnit)),
        ],
    },
    Relation {
        name: "source_declaration_visibilities",
        blob_key: &["blob_id"],
        view_footprint: &["source_declarations"],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("visibility", Kind::Value),
        ],
    },
    Relation {
        name: "source_declarations",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["lexical_identifier"]),
        columns: &[
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("name_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("lexical_kind", Kind::Value),
            Column::key("lexical_identifier", Kind::Value),
            Column::new("start_byte", Kind::ByteCoordinate),
            Column::new("end_byte", Kind::ByteCoordinate),
            Column::new("start_line", Kind::LineCoordinate),
            Column::new("end_line", Kind::LineCoordinate),
            Column::new("name_start_byte", Kind::ByteCoordinate),
            Column::new("name_end_byte", Kind::ByteCoordinate),
            Column::new("name_start_line", Kind::LineCoordinate),
            Column::new("name_end_line", Kind::LineCoordinate),
            Column::new("provenance", Kind::Value),
            Column::new("visibility", Kind::Value),
        ],
    },
    Relation {
        name: "source_import_segments",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["segment"]),
        columns: &[
            Column::new("import_id", Kind::DenseId(IdSpace::ImportId)),
            Column::new("ordinal", Kind::Position),
            Column::key("segment", Kind::Value),
        ],
    },
    Relation {
        name: "source_imports",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["identifier"]),
        columns: &[
            Column::new("import_id", Kind::DenseId(IdSpace::ImportId)),
            Column::new("statement", Kind::Value),
            Column::new("is_wildcard", Kind::Value),
            Column::new("is_global", Kind::Value),
            Column::new("is_macro_use", Kind::Value),
            Column::key("identifier", Kind::Value),
            Column::new("alias", Kind::Value),
            Column::new("path_kind", Kind::Value),
            Column::new(
                "declaration_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("target_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("alias_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("has_structured_path", Kind::Value),
            Column::new("declaration_start_byte", Kind::ByteCoordinate),
            Column::new("declaration_end_byte", Kind::ByteCoordinate),
            Column::new("target_start_byte", Kind::ByteCoordinate),
            Column::new("target_end_byte", Kind::ByteCoordinate),
            Column::new("alias_start_byte", Kind::ByteCoordinate),
            Column::new("alias_end_byte", Kind::ByteCoordinate),
        ],
    },
    Relation {
        name: "source_native_declaration_bridges",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("source_site", Kind::DenseId(IdSpace::Site)),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
        ],
    },
    Relation {
        name: "source_rust_constructor_fields",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("ordinal", Kind::Position),
            Column::new("visibility", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_declaration_properties",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("visibility", Kind::Value),
            Column::new("cfg_condition", Kind::Value),
            Column::new("constructor_non_exhaustive", Kind::Value),
            Column::new("declaration_kind", Kind::Value),
            Column::new("macro_exported", Kind::Value),
            Column::new("trait_impl_member", Kind::Value),
            Column::new("has_impl_or_trait_ancestor", Kind::Value),
            Column::new("nearest_declaration_boundary", Kind::Value),
            Column::new("generated_surface", Kind::Value),
            Column::new("derive_helper_attributes", Kind::Value),
            Column::new("builtin_derives", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_import_contexts",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("declaration_start_byte", Kind::ByteCoordinate),
            Column::new("declaration_end_byte", Kind::ByteCoordinate),
            Column::new(
                "declaration_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("owner_module", Kind::Value),
            Column::new(
                "owner_scope_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new(
                "local_scope_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("visibility", Kind::Value),
            Column::new("cfg_condition", Kind::Value),
            Column::new("native_scope", Kind::DenseId(IdSpace::NativeScope)),
            Column::new("owner_scope_start_byte", Kind::ByteCoordinate),
            Column::new("owner_scope_end_byte", Kind::ByteCoordinate),
            Column::new("local_scope_start_byte", Kind::ByteCoordinate),
            Column::new("local_scope_end_byte", Kind::ByteCoordinate),
            Column::new("macro_use_scope", Kind::DenseId(IdSpace::NativeScope)),
            Column::new("macro_use_names", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_import_module_segments",
        blob_key: &["blob_id"],
        view_footprint: &[
            "rust_import_targets",
            "source_import_segments",
            "source_imports",
        ],
        logical_key: LogicalKey::Columns(&["segment"]),
        columns: &[
            Column::new("lang", Kind::Value),
            Column::new("import_ordinal", Kind::DenseId(IdSpace::ImportOrdinal)),
            Column::new("ordinal", Kind::Position),
            Column::key("segment", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_import_targets",
        blob_key: &["blob_id"],
        view_footprint: &[
            "rust_import_targets",
            "source_fact_manifests",
            "source_import_segments",
            "source_imports",
            "source_rust_import_contexts",
        ],
        logical_key: LogicalKey::Columns(&["module_path", "bound_name", "imported_name"]),
        columns: &[
            Column::new("lang", Kind::Value),
            Column::new("ordinal", Kind::DenseId(IdSpace::ImportOrdinal)),
            Column::key("module_path", Kind::Value),
            Column::key("bound_name", Kind::Value),
            Column::key("imported_name", Kind::Value),
            Column::new("is_glob", Kind::Value),
            Column::new("visibility", Kind::Value),
            Column::new("owner_module", Kind::Value),
            Column::new("owner_start", Kind::ByteCoordinate),
            Column::new("owner_end", Kind::ByteCoordinate),
            Column::new("local_start", Kind::ByteCoordinate),
            Column::new("local_end", Kind::ByteCoordinate),
            Column::new("cfg_condition", Kind::Value),
            Column::new("is_extern_crate", Kind::Value),
            Column::new("is_macro_use", Kind::Value),
            Column::new("leading_absolute", Kind::Value),
            Column::new(
                "declaration_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("target_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("alias_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("source_import_id", Kind::DenseId(IdSpace::ImportId)),
            Column::new("native_scope", Kind::DenseId(IdSpace::NativeScope)),
            Column::new("macro_use_scope", Kind::DenseId(IdSpace::NativeScope)),
            Column::new("macro_use_names", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_inner_attributes",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["name"]),
        columns: &[
            Column::new("ordinal", Kind::DenseId(IdSpace::InnerAttributeOrdinal)),
            Column::key("name", Kind::Value),
            Column::new("arguments", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_alias_items",
        blob_key: &["blob_id"],
        view_footprint: &["source_rust_items"],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("context_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new(
                "target_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
        ],
    },
    Relation {
        name: "source_rust_callable_items",
        blob_key: &["blob_id"],
        view_footprint: &["source_rust_items"],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("parameters_start_byte", Kind::ByteCoordinate),
            Column::new("parameters_end_byte", Kind::ByteCoordinate),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("context_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new(
                "parameters_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new(
                "return_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
        ],
    },
    Relation {
        name: "source_rust_impl_items",
        blob_key: &["blob_id"],
        view_footprint: &["source_rust_items"],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("body_start_byte", Kind::ByteCoordinate),
            Column::new("body_end_byte", Kind::ByteCoordinate),
            Column::new("negation_start_byte", Kind::ByteCoordinate),
            Column::new("negation_end_byte", Kind::ByteCoordinate),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("context_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new(
                "trait_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("negation_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new(
                "target_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("body_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
        ],
    },
    Relation {
        name: "source_rust_value_items",
        blob_key: &["blob_id"],
        view_footprint: &["source_rust_items"],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("context_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new(
                "declared_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
        ],
    },
    Relation {
        name: "source_rust_items",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("item_kind", Kind::Value),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("context_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new(
                "target_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new(
                "trait_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("negation_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("body_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new(
                "parameters_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new(
                "return_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new(
                "declared_type_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("body_start_byte", Kind::ByteCoordinate),
            Column::new("body_end_byte", Kind::ByteCoordinate),
            Column::new("negation_start_byte", Kind::ByteCoordinate),
            Column::new("negation_end_byte", Kind::ByteCoordinate),
            Column::new("parameters_start_byte", Kind::ByteCoordinate),
            Column::new("parameters_end_byte", Kind::ByteCoordinate),
        ],
    },
    Relation {
        name: "source_rust_item_contexts",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("ordinal", Kind::DenseId(IdSpace::ItemContextOrdinal)),
            Column::new("parent_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("owner_declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("context_kind", Kind::Value),
            Column::new("start_byte", Kind::ByteCoordinate),
            Column::new("end_byte", Kind::ByteCoordinate),
            Column::new("provenance", Kind::Value),
            Column::new("expanding_attribute_starts", Kind::JsonByteCoordinates),
        ],
    },
    Relation {
        name: "source_rust_item_generic_parameters",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["syntax_kind", "name"]),
        columns: &[
            Column::new("start_byte", Kind::ByteCoordinate),
            Column::new("end_byte", Kind::ByteCoordinate),
            Column::new("name_start_byte", Kind::ByteCoordinate),
            Column::new("name_end_byte", Kind::ByteCoordinate),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("ordinal", Kind::Position),
            Column::new("occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::key("syntax_kind", Kind::Value),
            Column::new("name_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::key("name", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_item_import_contexts",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new(
                "declaration_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("context_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
        ],
    },
    Relation {
        name: "source_rust_item_macro_expansions",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new(
                "invocation_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("context_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("source_position", Kind::Value),
            Column::new("expansion_kind", Kind::Value),
            Column::new("root_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("invocation_start_byte", Kind::ByteCoordinate),
            Column::new("invocation_end_byte", Kind::ByteCoordinate),
        ],
    },
    Relation {
        name: "source_rust_item_macros",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["macro_name"]),
        columns: &[
            Column::new("lang", Kind::Value),
            Column::new("ordinal", Kind::DenseId(IdSpace::ItemMacroOrdinal)),
            Column::key("macro_name", Kind::Value),
            Column::new("passthrough", Kind::Value),
            Column::new("arguments_only", Kind::Value),
            Column::new("decoration_cfg", Kind::Value),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("declares_no_item", Kind::Value),
            Column::new("writes_only_impls", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_item_syntax",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("has_error", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_macro_arms",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("start_byte", Kind::ByteCoordinate),
            Column::new("end_byte", Kind::ByteCoordinate),
            Column::new("provenance", Kind::Value),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("ordinal", Kind::Position),
            Column::new("occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("pattern_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("transcriber_identifiers", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_macro_definitions",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("ordinal", Kind::DenseId(IdSpace::MacroDefinitionOrdinal)),
            Column::new("is_macro_rules", Kind::Value),
            Column::new("context_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
        ],
    },
    Relation {
        name: "source_rust_macro_inputs",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["macro_name"]),
        columns: &[
            Column::new(
                "invocation_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("start_byte", Kind::ByteCoordinate),
            Column::new("source", Kind::Value),
            Column::new("native_gap_site", Kind::DenseId(IdSpace::Site)),
            Column::new("native_scope", Kind::DenseId(IdSpace::NativeScope)),
            Column::new("invocation_start_byte", Kind::ByteCoordinate),
            Column::new("cfg_condition", Kind::Value),
            Column::key("macro_name", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_macro_invocations",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["macro_name"]),
        columns: &[
            Column::new("provenance", Kind::Value),
            Column::new("occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::key("macro_name", Kind::Value),
            Column::new("start_byte", Kind::ByteCoordinate),
            Column::new("end_byte", Kind::ByteCoordinate),
        ],
    },
    Relation {
        name: "source_rust_module_declarations",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["module_name", "path_attribute"]),
        columns: &[
            Column::new("body_provenance", Kind::Value),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::key("module_name", Kind::Value),
            Column::new("body_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::key("path_attribute", Kind::Value),
            Column::new("implicit_prelude", Kind::Value),
            Column::new("macro_use", Kind::Value),
            Column::new("test_gated", Kind::Value),
            Column::new("body_start_byte", Kind::ByteCoordinate),
            Column::new("body_end_byte", Kind::ByteCoordinate),
        ],
    },
    Relation {
        name: "source_rust_module_inventory",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["module_name"]),
        columns: &[
            Column::new("ordinal", Kind::DenseId(IdSpace::ModuleInventoryOrdinal)),
            Column::new(
                "parent_scope_ordinal",
                Kind::DenseId(IdSpace::ModuleScopeOrdinal),
            ),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::key("module_name", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_module_route_gates",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("route_ordinal", Kind::DenseId(IdSpace::RouteOrdinal)),
            Column::new("gate_ordinal", Kind::DenseId(IdSpace::GateOrdinal)),
            Column::new(
                "invocation_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
        ],
    },
    Relation {
        name: "source_rust_module_routes",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("ordinal", Kind::DenseId(IdSpace::RouteOrdinal)),
            Column::new("scope_ordinal", Kind::DenseId(IdSpace::ModuleScopeOrdinal)),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::new("imports_macros", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_module_scopes",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["module_name"]),
        columns: &[
            Column::new("ordinal", Kind::DenseId(IdSpace::ModuleScopeOrdinal)),
            Column::new("parent_ordinal", Kind::DenseId(IdSpace::ModuleScopeOrdinal)),
            Column::new("declaration_id", Kind::DenseId(IdSpace::Declaration)),
            Column::key("module_name", Kind::Value),
            Column::new("imports_macros", Kind::Value),
            Column::new("resolution_scope", Kind::DenseId(IdSpace::NativeScope)),
        ],
    },
    Relation {
        name: "source_rust_type_segments",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["name"]),
        columns: &[
            Column::new("start_byte", Kind::ByteCoordinate),
            Column::new("end_byte", Kind::ByteCoordinate),
            Column::new("provenance", Kind::Value),
            Column::new("type_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("ordinal", Kind::Position),
            Column::new("occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::key("name", Kind::Value),
        ],
    },
    Relation {
        name: "source_rust_types",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("start_byte", Kind::ByteCoordinate),
            Column::new("end_byte", Kind::ByteCoordinate),
            Column::new("provenance", Kind::Value),
            Column::new("unsupported_start_byte", Kind::ByteCoordinate),
            Column::new("unsupported_end_byte", Kind::ByteCoordinate),
            Column::new("unsupported_provenance", Kind::Value),
            Column::new("compound_start_byte", Kind::ByteCoordinate),
            Column::new("compound_end_byte", Kind::ByteCoordinate),
            Column::new("compound_provenance", Kind::Value),
            Column::new("type_parameters_start_byte", Kind::ByteCoordinate),
            Column::new("type_parameters_end_byte", Kind::ByteCoordinate),
            Column::new("type_parameters_provenance", Kind::Value),
            Column::new("occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new("path_kind", Kind::Value),
            Column::new("leading_absolute", Kind::Value),
            Column::new(
                "unsupported_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
            Column::new("unsupported_syntax_kind", Kind::Value),
            Column::new("compound_occurrence_id", Kind::DenseId(IdSpace::Occurrence)),
            Column::new(
                "type_parameters_occurrence_id",
                Kind::DenseId(IdSpace::Occurrence),
            ),
        ],
    },
    // Not part of the extracted trace list: the join footprint of
    // `source_rust_import_targets` reads the manifest's size as the top
    // boundary of the byte coordinates it normalizes.
    Relation {
        name: "source_fact_manifests",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[Column::new("source_bytes", Kind::ByteCoordinate)],
    },
    // Surface sets: the native enum census maps a native scope to its
    // surface ordinal. The ordinal is a dense id space of its own, and a set is
    // ensured lazily and retired with its blob, so it is an input of the
    // attempt that no per-blob publication stamp covers.
    Relation {
        name: "surface_sets",
        blob_key: &["blob_id"],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("set_id", Kind::Surrogate),
            Column::new("list_digest", Kind::Value),
            Column::new("fingerprint", Kind::Value),
            Column::new("generation", Kind::Value),
            Column::new("publication_witness", Kind::Value),
        ],
    },
    Relation {
        name: "surface_ids",
        // Keyed by its set, which names the blob.
        blob_key: &[],
        view_footprint: &[],
        logical_key: LogicalKey::None,
        columns: &[
            Column::new("set_id", Kind::Surrogate),
            Column::new("id_space", Kind::Value),
            Column::new("dense_id", Kind::DenseIdBy("id_space")),
            Column::new("surface_ordinal", Kind::DenseId(IdSpace::SurfaceOrdinal)),
        ],
    },
    // The shared catalog the identity columns point into. It has no blob key:
    // one row serves every blob, and its spelling is the stable identity.
    Relation {
        name: "resolution_identities",
        blob_key: &[],
        view_footprint: &[],
        logical_key: LogicalKey::Columns(&["namespace", "spelling"]),
        columns: &[
            Column::new("id", Kind::SharedIdentity),
            Column::new("identity_digest", Kind::Value),
            Column::key("namespace", Kind::Value),
            Column::key("spelling", Kind::Value),
        ],
    },
];
