//! The id registry of Rust crate derivation (#15039 S1).
//!
//! Every column of a `cr_*` TEMP relation, and every column of an output
//! family that the spool holds, that carries an id appears here with what the
//! id means; so does every JSON leaf that carries one. An incremental
//! derivation that re-allocates ids rewrites exactly the registered ones, and
//! two derivations are compared by translating exactly the registered ones
//! (`parity`). Completeness is a closed-world test, not a review: the tests
//! enumerate the TEMP schema (`pragma table_info`) and walk every JSON column
//! of a derived corpus with `json_tree`, and fail on an integer column or leaf
//! that is neither registered nor listed as a plain value.
use super::{IdSpace, Surrogate};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdKind {
    /// An integer that is not an id: a flag, a count, a position, a rank in a
    /// relation's own order.
    Value,
    /// An id of one allocation space.
    Space(IdSpace),
    /// An id of one space, or one of the listed sentinels, which are never
    /// renumbered (`0` for the module owner, `-1` for the extern prelude).
    SpaceOrSentinel(IdSpace, &'static [i64]),
    /// A signed id: a non-negative value is an id of `space`, one of the
    /// sentinels stays as it is, and any other negative value is an encoding
    /// computed from dense ids, so it is recomputed, never remapped.
    Signed {
        space: IdSpace,
        sentinels: &'static [i64],
        negative: NegativeEncoding,
    },
    /// The space depends on the value of another column of the same row.
    Tagged {
        /// The column of the same row that selects the arm.
        discriminator: &'static str,
        /// The kind for each value of the discriminator, rendered as text (an
        /// integer in decimal, NULL as `NULL`).
        arms: &'static [(&'static str, IdKind)],
        /// The kind for a value with no arm.
        otherwise: &'static IdKind,
    },
    /// An allocation with no meaning outside the attempt or the store.
    Surrogate(Surrogate),
    /// A value computed from dense ids, such as a rank in an ordered set.
    DerivedFromDense,
    /// A byte coordinate in a source file.
    Byte,
}

/// What a negative value of a `Signed` id encodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegativeEncoding {
    /// The numeric mask scope of a named import: `-1 - row_number()` over the
    /// imports ordered by (blob id, import ordinal, module path). It depends
    /// on blob ids and on every other import, so an edit anywhere can move it.
    MaskRank,
    /// A synthetic import ordinal of an impl header path: `-2 - 4 * k` for the
    /// subject path of relation key `k`, `-3 - 4 * k` for its trait path.
    ImplRelationKey,
}

/// Which blob a per-blob dense id belongs to: two blobs allocate the same dense
/// ids independently, so renaming one blob's declaration 1 must not touch
/// another blob's declaration 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobOwner {
    /// Not a per-blob dense id: a blob id, a surrogate, a value, a shared
    /// identity. A dense id with no owning blob in its row (an unplaced
    /// evidence key) is also reported with `None` to a rename callback.
    Independent,
    /// The blob id held by another column of the same row, or by a sibling
    /// member of the same JSON object.
    Column(&'static str),
    /// The blob placed at the source path held by another column of the same
    /// row (or sibling JSON member), in the attempt's own crate: the row's
    /// `cr_authority_source_paths` entry.
    SourcePath(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct IdColumn {
    /// A `cr_*` TEMP table or an output family.
    pub relation: &'static str,
    pub column: &'static str,
    pub kind: IdKind,
    pub owner: BlobOwner,
}

#[derive(Clone, Copy, Debug)]
pub struct JsonLeaf {
    /// The object key of the leaf; an array element is named by the key of
    /// its enclosing object member, or `[]` at the top of the document.
    pub key: &'static str,
    pub kind: IdKind,
    pub owner: BlobOwner,
}

#[derive(Clone, Copy, Debug)]
pub struct JsonColumn {
    pub relation: &'static str,
    pub column: &'static str,
    pub leaves: &'static [JsonLeaf],
}

impl JsonColumn {
    pub fn leaf(&self, key: &str) -> Option<IdKind> {
        self.leaves
            .iter()
            .find(|leaf| leaf.key == key)
            .map(|leaf| leaf.kind)
    }

    pub fn leaf_owner(&self, key: &str) -> BlobOwner {
        self.leaves
            .iter()
            .find(|leaf| leaf.key == key)
            .map_or(BlobOwner::Independent, |leaf| leaf.owner)
    }
}

/// Integer JSON leaf keys that are values, in every JSON column.
pub const VALUE_ONLY_JSON_KEYS: &[&str] = &[
    // The activation status of a placement gap (`walk_crate_modules`): 1 is
    // active, other values are the unknown and capped states.
    "activation",
];

/// A native scope, by the blob column that names its owner. Blob 0 or NULL is a
/// synthetic owner: the module owner (scope 0), the extern prelude (scope -1)
/// and the owners of numeric mask scopes. Any other blob is a real file, in
/// which scope 0 is the file's root scope and is renumbered like every other.
const SCOPE_BY_BLOB: IdKind = IdKind::Tagged {
    discriminator: "blob_id",
    arms: &[("0", SYNTHETIC_SCOPE), ("NULL", SYNTHETIC_SCOPE)],
    otherwise: &REAL_SCOPE,
};

/// As `SCOPE_BY_BLOB`, for the provider of a provenance step.
const SCOPE_BY_PROVIDER_BLOB: IdKind = IdKind::Tagged {
    discriminator: "provider_blob_id",
    arms: &[("0", SYNTHETIC_SCOPE), ("NULL", SYNTHETIC_SCOPE)],
    otherwise: &REAL_SCOPE,
};

const SYNTHETIC_SCOPE: IdKind = IdKind::Signed {
    space: IdSpace::NativeScope,
    sentinels: &[0, -1],
    negative: NegativeEncoding::MaskRank,
};

const REAL_SCOPE: IdKind = IdKind::Signed {
    space: IdSpace::NativeScope,
    sentinels: &[],
    negative: NegativeEncoding::MaskRank,
};

pub const ID_COLUMNS: &[IdColumn] = &[
    // Captured foreign rows: the generic slots hold what the reader's execution
    // column of that position holds, so the kind depends on the reader (its
    // `family_index`). The ids are the dependency's own, read from its published
    // summary. A test compares these arms with the readers' slot tables.
    // Output families, as the spool holds them.
    IdColumn {
        relation: "binding_owners",
        column: "blob_id",
        kind: IdKind::SpaceOrSentinel(IdSpace::Blob, &[0]),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_owners",
        column: "native_scope",
        kind: SCOPE_BY_BLOB,
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "binding_owners",
        column: "closed",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_names",
        column: "complete",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_alternatives",
        column: "declaration_blob_id",
        kind: IdKind::SpaceOrSentinel(IdSpace::Blob, &[0]),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_alternatives",
        column: "declaration_site",
        kind: IdKind::Tagged {
            discriminator: "declaration_blob_id",
            arms: &[("0", IdKind::Value), ("NULL", IdKind::Value)],
            otherwise: &IdKind::Space(IdSpace::Site),
        },
        owner: BlobOwner::Column("declaration_blob_id"),
    },
    IdColumn {
        relation: "binding_alternatives",
        column: "declaration_id",
        kind: IdKind::Space(IdSpace::Declaration),
        owner: BlobOwner::Column("declaration_blob_id"),
    },
    IdColumn {
        relation: "binding_alternatives",
        column: "target_occurrences",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_blockers",
        column: "evidence_key",
        kind: IdKind::Tagged {
            discriminator: "evidence_kind",
            arms: &[
                ("declaration", IdKind::Space(IdSpace::Declaration)),
                ("macro", IdKind::Space(IdSpace::Occurrence)),
                ("import", IdKind::Space(IdSpace::ImportOrdinal)),
            ],
            otherwise: &IdKind::Value,
        },
        owner: BlobOwner::SourcePath("evidence_rel_path"),
    },
    IdColumn {
        relation: "binding_blockers",
        column: "evidence_occurrences",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_blockers",
        column: "inventory_only",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_blocker_origins",
        column: "blocker_row_ordinal",
        kind: IdKind::Surrogate(Surrogate::BlockerRank),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_blocker_origins",
        column: "gap_id",
        kind: IdKind::Surrogate(Surrogate::GapRowid),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_name_coverage",
        column: "complete",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_name_coverage",
        column: "explicit_target_occurrences",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "container_sources",
        column: "blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "container_sources",
        column: "scope_ordinal",
        kind: IdKind::Space(IdSpace::ModuleScopeOrdinal),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "container_sources",
        column: "enum_scope_node_key",
        kind: IdKind::Space(IdSpace::ResolutionNode),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "exports",
        column: "declaration_blob_id",
        kind: IdKind::SpaceOrSentinel(IdSpace::Blob, &[0]),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "exports",
        column: "declaration_site",
        kind: IdKind::Tagged {
            discriminator: "declaration_blob_id",
            arms: &[("0", IdKind::Value), ("NULL", IdKind::Value)],
            otherwise: &IdKind::Space(IdSpace::Site),
        },
        owner: BlobOwner::Column("declaration_blob_id"),
    },
    IdColumn {
        relation: "exports",
        column: "target_occurrences",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "macro_items",
        column: "blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "macro_items",
        column: "invocation_occurrence_id",
        kind: IdKind::Space(IdSpace::Occurrence),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "macro_items",
        column: "declaration_id",
        kind: IdKind::Space(IdSpace::Declaration),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "macro_items",
        column: "module_item",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "decided_item_macros",
        column: "blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "decided_item_macros",
        column: "invocation_occurrence_id",
        kind: IdKind::Space(IdSpace::Occurrence),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "imports",
        column: "blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "imports",
        column: "import_ordinal",
        kind: IdKind::Space(IdSpace::ImportOrdinal),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "imports",
        column: "binder_scope",
        kind: SCOPE_BY_BLOB,
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "binding_provenance",
        column: "blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_provenance",
        column: "binder_scope",
        kind: SCOPE_BY_BLOB,
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "binding_provenance",
        column: "import_ordinal",
        kind: IdKind::Space(IdSpace::ImportOrdinal),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "binding_provenance",
        column: "provider_blob_id",
        kind: IdKind::SpaceOrSentinel(IdSpace::Blob, &[0]),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_provenance",
        column: "provider_binder_scope",
        kind: SCOPE_BY_PROVIDER_BLOB,
        owner: BlobOwner::Column("provider_blob_id"),
    },
    IdColumn {
        relation: "globs",
        column: "blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "globs",
        column: "import_ordinal",
        kind: IdKind::Space(IdSpace::ImportOrdinal),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "globs",
        column: "binder_scope",
        kind: SCOPE_BY_BLOB,
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "trait_impls",
        column: "subject_declaration_blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "trait_impls",
        column: "subject_declaration_site",
        kind: IdKind::Space(IdSpace::Site),
        owner: BlobOwner::Column("subject_declaration_blob_id"),
    },
    IdColumn {
        relation: "trait_impls",
        column: "trait_declaration_blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "trait_impls",
        column: "trait_declaration_site",
        kind: IdKind::Space(IdSpace::Site),
        owner: BlobOwner::Column("trait_declaration_blob_id"),
    },
    IdColumn {
        relation: "trait_impls",
        column: "impl_blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "trait_impls",
        column: "impl_site",
        kind: IdKind::Space(IdSpace::Site),
        owner: BlobOwner::Column("impl_blob_id"),
    },
    IdColumn {
        relation: "trait_impls",
        column: "impl_declaration_id",
        kind: IdKind::Space(IdSpace::Declaration),
        owner: BlobOwner::Column("impl_blob_id"),
    },
    IdColumn {
        relation: "inherent_impls",
        column: "subject_declaration_blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "inherent_impls",
        column: "subject_declaration_site",
        kind: IdKind::Space(IdSpace::Site),
        owner: BlobOwner::Column("subject_declaration_blob_id"),
    },
    IdColumn {
        relation: "inherent_impls",
        column: "impl_blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "inherent_impls",
        column: "impl_site",
        kind: IdKind::Space(IdSpace::Site),
        owner: BlobOwner::Column("impl_blob_id"),
    },
    IdColumn {
        relation: "inherent_impls",
        column: "impl_declaration_id",
        kind: IdKind::Space(IdSpace::Declaration),
        owner: BlobOwner::Column("impl_blob_id"),
    },
    IdColumn {
        relation: "unresolved_inherent_impls",
        column: "impl_blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "unresolved_inherent_impls",
        column: "impl_site",
        kind: IdKind::Space(IdSpace::Site),
        owner: BlobOwner::Column("impl_blob_id"),
    },
    IdColumn {
        relation: "unresolved_inherent_impls",
        column: "impl_declaration_id",
        kind: IdKind::Space(IdSpace::Declaration),
        owner: BlobOwner::Column("impl_blob_id"),
    },
    IdColumn {
        relation: "unresolved_trait_impls",
        column: "impl_blob_id",
        kind: IdKind::Space(IdSpace::Blob),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "unresolved_trait_impls",
        column: "impl_site",
        kind: IdKind::Space(IdSpace::Site),
        owner: BlobOwner::Column("impl_blob_id"),
    },
    IdColumn {
        relation: "unresolved_trait_impls",
        column: "impl_declaration_id",
        kind: IdKind::Space(IdSpace::Declaration),
        owner: BlobOwner::Column("impl_blob_id"),
    },
    IdColumn {
        relation: "unresolved_trait_impls",
        column: "declaration_blob_id",
        kind: IdKind::SpaceOrSentinel(IdSpace::Blob, &[0]),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "unresolved_trait_impls",
        column: "declaration_site",
        kind: IdKind::Tagged {
            discriminator: "declaration_blob_id",
            arms: &[("0", IdKind::Value), ("NULL", IdKind::Value)],
            otherwise: &IdKind::Space(IdSpace::Site),
        },
        owner: BlobOwner::Column("declaration_blob_id"),
    },
    IdColumn {
        relation: "binding_inventory_decisions",
        column: "gap_id",
        kind: IdKind::Surrogate(Surrogate::GapRowid),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_inventory_decisions",
        column: "equal_ordinal",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_inventory_decisions",
        column: "blob_id",
        kind: IdKind::SpaceOrSentinel(IdSpace::Blob, &[0]),
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_inventory_decisions",
        column: "declaration_id",
        kind: IdKind::Space(IdSpace::Declaration),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "binding_inventory_decisions",
        column: "invocation_occurrence",
        kind: IdKind::Space(IdSpace::Occurrence),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "binding_inventory_decisions",
        column: "import_ordinal",
        kind: IdKind::Space(IdSpace::ImportOrdinal),
        owner: BlobOwner::Column("blob_id"),
    },
    IdColumn {
        relation: "binding_inventory_decisions",
        column: "decided",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
    IdColumn {
        relation: "binding_inventory_decisions",
        column: "replay_covered",
        kind: IdKind::Value,
        owner: BlobOwner::Independent,
    },
];

/// The gap detail document: the member blob of the gap's source (0 for a gap
/// with no member), and the coordinates of the declaration, macro invocation or
/// import it concerns, which depend on the kind of gap.
const GAP_DETAIL_LEAVES: &[JsonLeaf] = &[
    JsonLeaf {
        key: "member_blob",
        kind: IdKind::SpaceOrSentinel(IdSpace::Blob, &[0]),
        owner: BlobOwner::Independent,
    },
    JsonLeaf {
        key: "declaration_id",
        kind: IdKind::Space(IdSpace::Declaration),
        owner: BlobOwner::Column("member_blob"),
    },
    JsonLeaf {
        key: "invocation_occurrence",
        kind: IdKind::Space(IdSpace::Occurrence),
        owner: BlobOwner::Column("member_blob"),
    },
    JsonLeaf {
        key: "import_ordinal",
        kind: IdKind::Space(IdSpace::ImportOrdinal),
        owner: BlobOwner::Column("member_blob"),
    },
    // The binder scope of an owner-wide gap (member blob 0) is the module
    // owner's scope 0; in a gap of a file it is a real scope.
    JsonLeaf {
        key: "binder_scope",
        kind: IdKind::Tagged {
            discriminator: "member_blob",
            arms: &[("0", SYNTHETIC_SCOPE)],
            otherwise: &REAL_SCOPE,
        },
        owner: BlobOwner::Column("member_blob"),
    },
    // An impl gap names its impl's file by path.
    JsonLeaf {
        key: "impl_site",
        kind: IdKind::Space(IdSpace::Site),
        owner: BlobOwner::SourcePath("impl_rel_path"),
    },
    // A pending foreign witness: the declaring blob and site, and a binding
    // target's blob.
    JsonLeaf {
        key: "blob",
        kind: IdKind::SpaceOrSentinel(IdSpace::Blob, &[0]),
        owner: BlobOwner::Independent,
    },
    JsonLeaf {
        key: "site",
        kind: IdKind::Tagged {
            discriminator: "blob",
            arms: &[("0", IdKind::Value)],
            otherwise: &IdKind::Space(IdSpace::Site),
        },
        owner: BlobOwner::Column("blob"),
    },
];

pub const JSON_COLUMNS: &[JsonColumn] = &[
    // A JSON array of `cr_gaps` rowids.
    JsonColumn {
        relation: "gaps",
        column: "detail",
        leaves: GAP_DETAIL_LEAVES,
    },
    JsonColumn {
        relation: "gaps",
        column: "inventory_detail",
        leaves: GAP_DETAIL_LEAVES,
    },
    JsonColumn {
        relation: "binding_inventory_decisions",
        column: "detail",
        leaves: GAP_DETAIL_LEAVES,
    },
];

impl IdKind {
    /// The kind of a cell whose discriminator column holds `discriminator`.
    pub fn resolve(self, discriminator: &str) -> IdKind {
        match self {
            IdKind::Tagged {
                arms, otherwise, ..
            } => arms
                .iter()
                .find(|(value, _)| *value == discriminator)
                .map_or(*otherwise, |(_, kind)| *kind),
            other => other,
        }
    }
}

/// The output families collected into the spool for fresh-attempt comparison.
pub const OUTPUT_FAMILIES: &[&str] = &[
    "binding_owners",
    "binding_names",
    "binding_alternatives",
    "binding_blockers",
    "binding_blocker_origins",
    "binding_name_coverage",
    "public_module_reachability",
    "containers",
    "container_sources",
    "exports",
    "macro_items",
    "decided_item_macros",
    "reexports",
    "glob_reexports",
    "imports",
    "binding_provenance",
    "globs",
    "trait_impls",
    "inherent_impls",
    "unresolved_inherent_impls",
    "unresolved_trait_impls",
    "gaps",
    "binding_inventory_decisions",
];

impl IdKind {
    /// Whether an integer value is one this kind can hold. `discriminator` is
    /// the rendered value of the discriminating column, for a `Tagged` kind.
    pub fn accepts(self, value: i64, discriminator: Option<&str>) -> bool {
        match self {
            IdKind::Value | IdKind::Byte | IdKind::DerivedFromDense | IdKind::Surrogate(_) => true,
            IdKind::Space(_) => value >= 0,
            IdKind::SpaceOrSentinel(_, sentinels) => value >= 0 || sentinels.contains(&value),
            // The mask scopes number from -2 downwards; an impl header's
            // synthetic ordinal is -2 - 4k or -3 - 4k.
            IdKind::Signed {
                sentinels,
                negative,
                ..
            } => {
                value >= 0
                    || sentinels.contains(&value)
                    || match negative {
                        NegativeEncoding::MaskRank => value <= -2,
                        NegativeEncoding::ImplRelationKey => value <= -2,
                    }
            }
            tagged @ IdKind::Tagged { .. } => {
                let kind =
                    tagged.resolve(discriminator.expect("a tagged kind needs its discriminator"));
                !matches!(kind, IdKind::Tagged { .. }) && kind.accepts(value, None)
            }
        }
    }
}

pub fn registered(relation: &str, column: &str) -> Option<IdKind> {
    ID_COLUMNS
        .iter()
        .find(|entry| entry.relation == relation && entry.column == column)
        .map(|entry| entry.kind)
}

/// The kind of a column; a column that is not registered is a value.
pub fn id_kind(relation: &str, column: &str) -> IdKind {
    registered(relation, column).unwrap_or(IdKind::Value)
}

pub fn json_column(relation: &str, column: &str) -> Option<&'static JsonColumn> {
    JSON_COLUMNS
        .iter()
        .find(|entry| entry.relation == relation && entry.column == column)
}

/// The column names of an output family, in declaration order.
pub fn output_columns(family: &str) -> Vec<String> {
    use crate::analyzer::store::rust_unit_summaries::staged::{RELATIONS, SPOOL_ONLY};
    let declaration = RELATIONS
        .iter()
        .chain(SPOOL_ONLY.iter())
        .find(|(name, _)| *name == family)
        .unwrap_or_else(|| panic!("{family} is not a spool family"))
        .1;
    // The declarations are engine constants, not source text.
    declaration
        .split(',')
        .map(|column| column.split_whitespace().next().unwrap().to_owned())
        .collect()
}

/// Replace the integer leaves of a JSON document for which `f(leaf key, value)`
/// returns a replacement. A leaf is named by the object key that holds it; an
/// array element is named by the key of the member that holds the array, and
/// `[]` at the top of the document. The walk is iterative: the depth of a
/// document is data.
pub fn map_integer_leaves(
    document: &mut serde_json::Value,
    f: &mut dyn FnMut(&str, i64) -> Option<serde_json::Value>,
) {
    let mut stack: Vec<(&mut serde_json::Value, String)> = vec![(document, "[]".to_owned())];
    while let Some((value, key)) = stack.pop() {
        match value {
            serde_json::Value::Object(map) => {
                for (name, member) in map.iter_mut() {
                    stack.push((member, name.clone()));
                }
            }
            serde_json::Value::Array(items) => {
                for item in items.iter_mut() {
                    stack.push((item, key.clone()));
                }
            }
            serde_json::Value::Number(number) => {
                if let Some(replacement) = number.as_i64().and_then(|id| f(&key, id)) {
                    *value = replacement;
                }
            }
            _ => {}
        }
    }
}

/// One integer leaf of a JSON document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntegerLeaf {
    /// The SQLite JSON path of the leaf, for `json_replace`, which keeps the
    /// document's key order and layout.
    pub path: String,
    /// The leaf key, named as in `map_integer_leaves`.
    pub key: String,
    pub value: i64,
    /// The other scalar members of the object that holds the leaf, rendered
    /// as text (NULL for null): what a `Tagged` leaf kind discriminates on.
    pub siblings: Vec<(String, String)>,
}

impl IntegerLeaf {
    /// The rendered value of a sibling member, `NULL` when it is absent or null.
    pub fn sibling(&self, key: &str) -> &str {
        self.siblings
            .iter()
            .find(|(name, _)| name == key)
            .map_or("NULL", |(_, value)| value.as_str())
    }

    /// The owning blob of this leaf in `column`, from its sibling members.
    /// `paths` maps the crate's source paths to blob ids.
    pub fn owner_in(
        &self,
        column: &JsonColumn,
        paths: &std::collections::HashMap<String, i64>,
    ) -> Result<Option<i64>, String> {
        match column.leaf_owner(&self.key) {
            BlobOwner::Independent => Ok(None),
            BlobOwner::Column(key) => Ok(self.sibling(key).parse().ok()),
            BlobOwner::SourcePath(key) => {
                let path = self.sibling(key);
                if path == "NULL" || path.is_empty() {
                    Ok(None)
                } else {
                    paths
                        .get(path)
                        .copied()
                        .map(Some)
                        .ok_or_else(|| path.to_owned())
                }
            }
        }
    }

    /// The kind of this leaf in `column`, its discriminator resolved.
    pub fn kind_in(&self, column: &JsonColumn) -> Option<IdKind> {
        let kind = column.leaf(&self.key)?;
        Some(match kind {
            IdKind::Tagged { discriminator, .. } => kind.resolve(self.sibling(discriminator)),
            other => other,
        })
    }
}

/// The integer leaves of a document, in no particular order.
pub fn integer_leaves(document: &serde_json::Value) -> Vec<IntegerLeaf> {
    let mut leaves = Vec::new();
    // The scalar members of the object that holds each member, by member path.
    let mut siblings: std::collections::HashMap<String, Vec<(String, String)>> =
        std::collections::HashMap::new();
    let mut stack = vec![(document, "$".to_owned(), "[]".to_owned())];
    while let Some((value, path, key)) = stack.pop() {
        match value {
            serde_json::Value::Object(map) => {
                let scalars: Vec<(String, String)> = map
                    .iter()
                    .filter_map(|(name, member)| {
                        let rendered = match member {
                            serde_json::Value::Null => "NULL".to_owned(),
                            serde_json::Value::Number(number) => number.to_string(),
                            serde_json::Value::String(text) => text.clone(),
                            serde_json::Value::Bool(flag) => flag.to_string(),
                            _ => return None,
                        };
                        Some((name.clone(), rendered))
                    })
                    .collect();
                for (name, member) in map {
                    // Quote every key: a path component is data, not syntax.
                    let quoted = serde_json::Value::String(name.clone()).to_string();
                    stack.push((member, format!("{path}.{quoted}"), name.clone()));
                    siblings.insert(format!("{path}.{quoted}"), scalars.clone());
                }
            }
            serde_json::Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    stack.push((item, format!("{path}[{index}]"), key.clone()));
                }
            }
            serde_json::Value::Number(number) => {
                if let Some(value) = number.as_i64() {
                    let siblings = siblings.remove(&path).unwrap_or_default();
                    leaves.push(IntegerLeaf {
                        path,
                        key,
                        value,
                        siblings,
                    });
                }
            }
            _ => {}
        }
    }
    leaves
}
