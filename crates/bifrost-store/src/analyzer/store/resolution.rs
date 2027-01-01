//! Atomic bounded persistence for immutable resolution bundles.
//!
//! A bundle is one content-owned interior: lexical paths, lookup recipes,
//! typed transfer facts, and declared root routes. Its rows use
//! descriptor-sorted storage-local keys and never contain mounted runtime
//! identities, selected package identities, workspace paths, or revision
//! context.

pub(crate) use crate::analyzer::resolution::vocabulary_codes::resolution_family_applies;
use brokk_bifrost_resolution::operation::publication::sparse_extension_family;
use std::cell::RefCell;

use std::cmp::Ordering;

use std::fmt::Display;

use std::panic::AssertUnwindSafe;
use std::panic::catch_unwind;
use std::panic::resume_unwind;

use std::sync::Arc;
use std::sync::Mutex;

use rusqlite::types::ToSqlOutput;
use rusqlite::types::ValueRef;

use rusqlite::Connection;
use rusqlite::OptionalExtension;
use rusqlite::Row;
use rusqlite::ToSql;
use rusqlite::Transaction;
use rusqlite::TransactionBehavior;
use rusqlite::params;
use rusqlite::params_from_iter;

use brokk_bifrost_core::analyzer::Language;

use crate::CancellationToken;

use crate::hash::HashMap;
use crate::hash::HashSet;

use crate::analyzer::resolution::SharedNameId;
use crate::analyzer::resolution::SharedNameInterner;

use super::resolution_manifest;

use super::resolution_prepare::resolution_rows;
use super::resolution_prepare::typed_rows;

use super::AnalyzerStore;
use super::Result;
use super::StoreError;
use super::usize_to_i64;

pub(crate) const NODE_CATALOG_PAYLOAD_BY_KEY_SQL: &str =
    "SELECT kind,semantic_local_key,semantic_shared_identity,target_local_key,target_boundary_key
     FROM resolution_node_catalog WHERE blob_id=?1 AND local_key=?2";

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(super) enum PreparedResolutionValue {
    Null,
    Integer(i64),
    Text(String),
    Digest([u8; 32]),
}

impl Ord for PreparedResolutionValue {
    fn cmp(&self, other: &Self) -> Ordering {
        let rank = |value: &Self| match value {
            Self::Null => 0,
            Self::Integer(_) => 1,
            Self::Text(_) => 2,
            Self::Digest(_) => 3,
        };
        rank(self)
            .cmp(&rank(other))
            .then_with(|| match (self, other) {
                (Self::Null, Self::Null) => Ordering::Equal,
                (Self::Integer(left), Self::Integer(right)) => left.cmp(right),
                (Self::Text(left), Self::Text(right)) => left.cmp(right),
                (Self::Digest(left), Self::Digest(right)) => left.cmp(right),
                _ => Ordering::Equal,
            })
    }
}

impl PartialOrd for PreparedResolutionValue {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl ToSql for PreparedResolutionValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self {
            Self::Null => ToSqlOutput::Borrowed(ValueRef::Null),
            Self::Integer(value) => ToSqlOutput::Borrowed(ValueRef::Integer(*value)),
            Self::Text(value) => ToSqlOutput::Borrowed(ValueRef::Text(value.as_bytes())),
            Self::Digest(value) => ToSqlOutput::Borrowed(ValueRef::Blob(value)),
        })
    }
}

impl PreparedResolutionValue {
    /// The tagged compact encoding: header rows mix value kinds per column.
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Null => out.push(0),
            Self::Integer(value) => {
                out.push(1);
                out.extend_from_slice(&value.to_be_bytes());
            }
            Self::Text(value) => {
                out.push(2);
                resolution_manifest::compact::put_bytes(out, value.as_bytes());
            }
            Self::Digest(value) => {
                out.push(3);
                out.extend_from_slice(value);
            }
        }
    }

    fn payload_bytes(&self) -> usize {
        match self {
            Self::Text(value) => value.len(),
            Self::Digest(_) => 32,
            Self::Null | Self::Integer(_) => 0,
        }
    }
}

impl From<i64> for PreparedResolutionValue {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

impl From<u32> for PreparedResolutionValue {
    fn from(value: u32) -> Self {
        Self::Integer(i64::from(value))
    }
}

impl From<bool> for PreparedResolutionValue {
    fn from(value: bool) -> Self {
        Self::Integer(i64::from(value))
    }
}

impl From<String> for PreparedResolutionValue {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for PreparedResolutionValue {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<[u8; 32]> for PreparedResolutionValue {
    fn from(value: [u8; 32]) -> Self {
        Self::Digest(value)
    }
}

impl<T: Into<PreparedResolutionValue>> From<Option<T>> for PreparedResolutionValue {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct PreparedResolutionRow {
    values: Box<[PreparedResolutionValue]>,
}

impl PreparedResolutionRow {
    pub(super) fn new(values: impl Into<Box<[PreparedResolutionValue]>>) -> Self {
        Self {
            values: values.into(),
        }
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        resolution_manifest::compact::put_len(out, self.values.len());
        for value in &self.values {
            value.encode(out);
        }
    }

    fn payload_bytes(&self, cancellation: &CancellationToken) -> Option<usize> {
        let mut total = 0usize;
        for value in &self.values {
            if cancellation.is_cancelled() {
                return None;
            }
            total = total.saturating_add(value.payload_bytes());
        }
        Some(total)
    }
}

#[derive(Clone, Copy)]
struct ResolutionFamilySpec {
    name: &'static str,
    table: &'static str,
    columns: &'static str,
    arity: usize,
    key_arity: usize,
}

/// Which typed relation one membership row records, and which one a typed read
/// asks for.
///
/// Every typed read that resolves its mounts from an interned identity asks a
/// question of the shape "which blobs hold a fact of this relation under this
/// identity". The relation is that question, not a mode: a type transfer
/// indexed by its source slot and the same transfer indexed by its target slot
/// are two questions, and a blob answers one without answering the other. The
/// three qualified-route reads that consult one interior index share one
/// relation because they ask one question.
///
/// The discriminant is persisted in `resolution_typed_fact_lookups.relation`,
/// so renumbering a variant changes every interior digest and rotates the
/// bundle epochs with the rest of the family.
macro_rules! typed_fact_relations {
    ($($(#[$meta:meta])* $variant:ident = $code:literal,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(i64)]
        #[doc(hidden)]
        pub enum TypedFactRelation {
            $($(#[$meta])* $variant = $code,)*
        }

        impl TypedFactRelation {
            /// Every relation, in discriminant order. The pins walk it, so a
            /// variant added here is measured without being listed twice.
            #[doc(hidden)]
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// How many there are, as an array length.
            pub(super) const COUNT: usize = Self::ALL.len();

            #[doc(hidden)]
            pub const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => stringify!($variant),)*
                }
            }
        }
    };
}

typed_fact_relations! {
    RustReferenceContext = 0,
    RustDeclarationAuthority = 1,
    TypedFrontierSlot = 2,
    TypeIdentityObservationReference = 3,
    TypeFrontierCompletionFrontier = 4,
    TypeTransferSourceSlot = 5,
    TypeTransferTargetSlot = 6,
    IntrinsicSeedSlot = 7,
    IntrinsicSeedTypeIdentity = 8,
    BindingProjectionReference = 9,
    BindingProjectionOutputSlot = 10,
    QualifiedRouteReference = 11,
    QualifiedRouteQualifierSlot = 12,
    QualifiedRouteLookup = 13,
    QualifiedRouteGapReason = 14,
    DeclarationTypeDefinition = 15,
    DeclarationTypeSlot = 16,
    DeclarationVisibilityDefinition = 17,
    MemberScopeDefinition = 18,
    MemberOwnerDefinition = 19,
    MemberOwnerOwnerDefinition = 20,
    DeferredMemberOwnerDefinition = 21,
    DeferredMemberOwnerLookup = 22,
    ConstructionRequirementDefinition = 23,
    SupertypeDefinition = 24,
    SupertypeReference = 25,
    SupertypeFrontier = 26,
    DefinitionPropertyGapDefinition = 27,
    CallApplicabilityCalleeReference = 28,
    CallApplicabilityGapReason = 29,
    CallableSignatureDefinition = 30,
    GapReasonProvenanceReason = 31,
    DefinitionPropertyGapReason = 32,
    TypeComponentContainer = 33,
    UnderlyingTypeDefinition = 34,
    TypeArgumentApplication = 35,
    GenericTypeAliasDefinition = 36,
    DeclaredTypeArgumentOwner = 37,
    GenericFormalOwner = 38,
    GenericFormalDefaultOwner = 39,
    TypeProductionOutput = 40,

    /// Enumerates candidate blobs embedding this terminal type name. Every
    /// embedded name has a row when parsing is complete; consumers confirm
    /// ownership from the candidate blob's own rows.
    EmbeddedTypeLookup = 41,
    /// Enumerates candidate blobs declaring this interface method name. Every
    /// declared interface method name has a row when parsing is complete;
    /// consumers confirm ownership from the candidate blob's own rows.
    InterfaceMethodLookup = 42,
    /// Enumerates candidate blobs naming this supertype. Every written supertype
    /// name has a row when parsing is complete; consumers confirm ownership from
    /// the candidate blob's own rows. Implicit roots have no row.
    SupertypeNameLookup = 43,
    /// Candidate blobs declaring an alias with this spelled target terminal.
    AliasTargetLookup = 44,
    BinaryOperationOutput = 45,
    /// Candidate blobs with a named defined-type underlying type.
    UnderlyingTypeNameLookup = 46,
}

impl TypedFactRelation {
    /// The integer the family stores and every statement predicates on.
    #[doc(hidden)]
    pub const fn code(self) -> i64 {
        self as i64
    }
}

// Keep the storage family, manifest count column, and count-array order in one
// declaration. Consumers use the generated names instead of positional
// constants so adding a family cannot silently shift a reader's meaning.
use brokk_bifrost_resolution::resolution_bundle_families;
macro_rules! define_bundle_rows {
    ($($field:ident => ($name:literal, $table:literal, $count_column:literal, $columns:literal, $arity:literal, $key_arity:literal),)*) => {
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub(crate) struct PreparedResolutionBundleRows {
            $(pub(super) $field: Vec<PreparedResolutionRow>,)*
        }

        impl PreparedResolutionBundleRows {
            fn family_specs() -> [ResolutionFamilySpec; ResolutionManifestFamilyIndex::FamilyCount as usize] {
                [$(ResolutionFamilySpec {
                    name: $name,
                    table: $table,
                    columns: $columns,
                    arity: $arity,
                    key_arity: $key_arity,
                },)*]
            }

            fn families(&self) -> [&[PreparedResolutionRow]; ResolutionManifestFamilyIndex::FamilyCount as usize] {
                [$(&self.$field,)*]
            }

            fn families_mut(
                &mut self,
            ) -> [&mut Vec<PreparedResolutionRow>; ResolutionManifestFamilyIndex::FamilyCount as usize] {
                [$(&mut self.$field,)*]
            }
        }
    };
}

resolution_bundle_families!(define_bundle_rows);

pub use brokk_bifrost_resolution::operation::publication::{
    RESOLUTION_MANIFEST_COUNT_COLUMNS, ResolutionManifestCounts, ResolutionManifestFamilyIndex,
    family_count_position, hash_manifest_count, resolution_count_applies,
    resolution_count_is_encoded, sparse_extension_count,
};
impl PreparedResolutionBundleRows {
    fn canonicalize(&mut self, cancellation: &CancellationToken) -> bool {
        for (spec, rows) in Self::family_specs().into_iter().zip(self.families_mut()) {
            if cancellation.is_cancelled() {
                return false;
            }
            for row in rows.iter() {
                if cancellation.is_cancelled() {
                    return false;
                }
                assert_eq!(row.values.len(), spec.arity, "{} row arity", spec.name);
            }
            let Some(canonical) = cancellable_sort_by(
                std::mem::take(rows),
                |left, right| prepared_row_order(left, right, spec.key_arity),
                cancellation,
            ) else {
                return false;
            };
            *rows = canonical;
            for pair in rows.windows(2) {
                if cancellation.is_cancelled() {
                    return false;
                }
                assert_ne!(
                    pair[0].values[..spec.key_arity],
                    pair[1].values[..spec.key_arity],
                    "{} rows repeat a SQL primary key",
                    spec.name
                );
            }
        }
        true
    }

    fn assert_family_references(
        &self,
        site_rows: &[resolution_rows::PreparedSiteRow],
        cancellation: &CancellationToken,
    ) -> bool {
        use std::collections::hash_map::Entry;
        use std::collections::{HashMap, HashSet};
        let mut sites = HashSet::with_capacity(site_rows.len());
        for row in site_rows {
            if cancellation.is_cancelled() {
                return false;
            }
            sites.insert(row.site);
        }
        let specs = Self::family_specs();
        let families = self.families();
        let mut parent_sets = HashMap::new();
        for edge in super::resolution_intra_blob_check::EDGES {
            if cancellation.is_cancelled() {
                return false;
            }
            let Some(child_index) = specs.iter().position(|spec| spec.table == edge.child) else {
                continue;
            };
            if families[child_index].is_empty() {
                continue;
            }
            if edge.parent == "resolution_sites" {
                let name = edge
                    .child_columns
                    .iter()
                    .find(|&&name| name != "blob_id")
                    .expect("site edge has a key");
                let position = specs[child_index]
                    .columns
                    .split(',')
                    .map(str::trim)
                    .position(|column| column == *name)
                    .expect("site key is in its prepared family");
                for row in families[child_index] {
                    if cancellation.is_cancelled() {
                        return false;
                    }
                    match &row.values[position] {
                        PreparedResolutionValue::Null => {}
                        PreparedResolutionValue::Integer(site) => assert!(
                            sites.contains(site),
                            "{} -> resolution_sites: missing site {}",
                            edge.child,
                            site
                        ),
                        other => panic!("{} site key is not an integer: {other:?}", edge.child),
                    }
                }
                continue;
            }
            let Some(parent_index) = specs.iter().position(|spec| spec.table == edge.parent) else {
                continue;
            };
            let positions = |index: usize, columns: &[&str]| -> Vec<usize> {
                let names: Vec<_> = specs[index].columns.split(',').map(str::trim).collect();
                columns
                    .iter()
                    .filter(|&&name| name != "blob_id")
                    .map(|name| {
                        names
                            .iter()
                            .position(|column| column == name)
                            .expect("edge column is in its prepared family")
                    })
                    .collect()
            };
            let child_positions = positions(child_index, edge.child_columns);
            let parent_positions = positions(parent_index, edge.parent_columns);
            let parents = match parent_sets.entry((parent_index, parent_positions.clone())) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => {
                    let mut parents = HashSet::with_capacity(families[parent_index].len());
                    for row in families[parent_index] {
                        if cancellation.is_cancelled() {
                            return false;
                        }
                        parents.insert(
                            parent_positions
                                .iter()
                                .map(|&index| &row.values[index])
                                .collect::<Vec<_>>(),
                        );
                    }
                    entry.insert(parents)
                }
            };
            for row in families[child_index] {
                if cancellation.is_cancelled() {
                    return false;
                }
                let key: Vec<_> = child_positions
                    .iter()
                    .map(|&index| &row.values[index])
                    .collect();
                if key.contains(&&PreparedResolutionValue::Null) {
                    continue;
                }
                assert!(
                    parents.contains(&key),
                    "{} -> {}: missing parent for {:?}",
                    edge.child,
                    edge.parent,
                    key
                );
            }
        }
        true
    }

    fn counts(&self) -> [usize; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()] {
        let mut counts = [0; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()];
        for (index, rows) in self.families().into_iter().enumerate() {
            let position = family_count_position(index);
            counts[position] = rows.len();
        }
        counts
    }

    fn canonical_digest(
        &self,
        semantic_language: Language,
        producer_epoch: &str,
        family_counts: &[usize; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()],
        cancellation: &CancellationToken,
    ) -> Option<[u8; 32]> {
        use resolution_manifest::compact::{StreamHasher, put_bytes, put_len};
        let mut hasher = StreamHasher::new(b"bifrost-resolution-persisted-bundle:v2");
        put_bytes(hasher.buffer(), semantic_language.config_label().as_bytes());
        put_bytes(hasher.buffer(), producer_epoch.as_bytes());
        for (index, (spec, rows)) in Self::family_specs()
            .into_iter()
            .zip(self.families())
            .enumerate()
        {
            if sparse_extension_family(spec.name) && rows.is_empty() {
                continue;
            }
            if !resolution_family_applies(semantic_language, spec.name) {
                assert!(rows.is_empty(), "inapplicable resolution family has rows");
                continue;
            }
            if cancellation.is_cancelled() {
                return None;
            }
            let row_count = family_counts[family_count_position(index)];
            debug_assert_eq!(row_count, rows.len());
            put_bytes(hasher.buffer(), spec.name.as_bytes());
            put_len(hasher.buffer(), row_count);
            for row in rows {
                if cancellation.is_cancelled() {
                    return None;
                }
                row.encode(hasher.buffer());
            }
        }
        Some(hasher.finish())
    }

    fn payload_bytes(
        &self,
        semantic_language: Language,
        producer_epoch: &str,
        cancellation: &CancellationToken,
    ) -> Option<usize> {
        let mut total = semantic_language
            .config_label()
            .len()
            .saturating_add(producer_epoch.len())
            .saturating_add(32);
        for rows in self.families() {
            if cancellation.is_cancelled() {
                return None;
            }
            for row in rows {
                total = total.saturating_add(row.payload_bytes(cancellation)?);
            }
        }
        Some(total)
    }
}

pub(super) fn cancellable_sort_by<T>(
    rows: Vec<T>,
    compare: impl Fn(&T, &T) -> Ordering,
    cancellation: &CancellationToken,
) -> Option<Vec<T>> {
    let len = rows.len();
    if cancellation.is_cancelled() {
        return None;
    }
    let mut source = Vec::with_capacity(len);
    let mut destination = Vec::with_capacity(len);
    for row in rows {
        if cancellation.is_cancelled() {
            return None;
        }
        source.push(Some(row));
        destination.push(None);
    }
    let mut width = 1usize;
    while width < len {
        let mut start = 0usize;
        while start < len {
            let middle = start.saturating_add(width).min(len);
            let end = middle.saturating_add(width).min(len);
            let (mut left, mut right, mut output) = (start, middle, start);
            while left < middle || right < end {
                if cancellation.is_cancelled() {
                    return None;
                }
                let take_left = right >= end
                    || (left < middle
                        && compare(
                            source[left].as_ref().expect("unmerged left row"),
                            source[right].as_ref().expect("unmerged right row"),
                        )
                        .is_le());
                let selected = if take_left {
                    let selected = left;
                    left += 1;
                    selected
                } else {
                    let selected = right;
                    right += 1;
                    selected
                };
                destination[output] = source[selected].take();
                output += 1;
            }
            start = end;
        }
        std::mem::swap(&mut source, &mut destination);
        width = width.saturating_mul(2);
    }
    let mut sorted = Vec::with_capacity(len);
    for row in source {
        if cancellation.is_cancelled() {
            return None;
        }
        sorted.push(row.expect("final merge populated every row"));
    }
    Some(sorted)
}

fn prepared_row_order(
    left: &PreparedResolutionRow,
    right: &PreparedResolutionRow,
    key_arity: usize,
) -> Ordering {
    left.values[..key_arity]
        .cmp(&right.values[..key_arity])
        .then_with(|| left.cmp(right))
}

/// Every resolution table a store may hold, in schema-name order.
///
/// Tier 2 is computed on demand and never written, so this list is both the
/// schema inventory and the read surface: a production statement that opens a
/// resolution table outside it is reading something the writer stopped
/// producing. Two pins hold it, one over the live schema and one over the
/// statement registry.
#[doc(hidden)]
pub const PERSISTED_RESOLUTION_TABLES: &[&str] = &[
    "resolution_additional_definition_namespaces",
    // Dormant source inputs published atomically with a prepared native blob.
    "resolution_binding_directives",
    "resolution_binding_events",
    "resolution_binding_observations",
    "resolution_binding_scopes",
    "resolution_binding_slots",
    // Milestone 6 port block 4 (lane TF): the typed facts, one table per fact
    // type, written by the tier-1 writer at index time and read by the typed
    // reader. Milestone 7 moves the write to first demand and this list moves
    // with it.
    "resolution_binding_projections",
    "resolution_call_argument_lists",
    "resolution_call_arguments",
    "resolution_call_obligations",
    "resolution_callable_parameter_lists",
    "resolution_callable_parameter_owners",
    "resolution_callable_parameter_semantics",
    "resolution_callable_signatures",
    "resolution_capsule_declarations",
    "resolution_capsule_inputs",
    "resolution_capsule_reference_contexts",
    "resolution_construction_requirements",
    "resolution_contract_references",
    "resolution_declaration_types",
    "resolution_deferred_member_owners",
    "resolution_definition_property_gaps",
    "resolution_definition_unit_crosswalks",
    "resolution_extension_receivers",
    // Publication authority, the workspace-wide shared identity table and the
    // per-language producer epoch.
    "resolution_fragment_interiors",
    // Milestone 6, port block 3 (lane GR): one row per lowering coverage gap
    // and one per distinct reason, written at index time as the candidate gap
    // headers they replace were.
    "resolution_gap_reasons",
    "resolution_gaps",
    "resolution_generic_type_alias_parameters",
    "resolution_generic_formals",
    "resolution_generic_formal_defaults",
    "resolution_go_package_imports",
    "resolution_identities",
    // The one-row counter that advances on every resolution_identities insert
    // and recipe fill.
    "resolution_identity_recipe_generation",
    "resolution_import_selectors",
    "resolution_intrinsic_seed_identities",
    "resolution_intrinsic_seeds",
    "resolution_invocation_roles",
    "resolution_jvm_aliases",
    "resolution_jvm_alias_owner_segments",
    "resolution_member_owner_properties",
    "resolution_member_scope_properties",
    "resolution_named_argument_labels",
    "resolution_node_catalog",
    "resolution_package_members",
    "resolution_package_object_exports",
    "resolution_package_references",
    "resolution_package_route_segments",
    "resolution_package_routes",
    "resolution_path_endpoint_headers",
    "resolution_path_terminal_headers",
    // Milestone 6's checkpoint (lane PK) writes a blob's partial paths at index
    // time so that the point benchmark's store is built cold by the binary
    // under test. It is written by the tier-1 writer and read by a tier-1
    // reader, so it belongs in this list; milestone 7 moves the write to first
    // demand and the list moves with it.
    "resolution_paths",
    "resolution_producer_epochs",
    "resolution_qualified_routes",
    "resolution_reference_execution_contexts",
    "resolution_reference_lookup_identities",
    "resolution_reference_package_contexts",
    "resolution_root_route_segments",
    "resolution_root_imports",
    "resolution_extern_aliases",
    "resolution_csharp_friend_attributes",
    "resolution_implicit_root_candidates",
    "resolution_declaration_modifiers",
    "resolution_compilation_imports",
    "resolution_root_import_segments",
    "resolution_root_import_demands",
    "resolution_rust_reverse_gap_candidates",
    "resolution_rust_declaration_authorities",
    "resolution_rust_impl_declarations",
    "resolution_rust_reference_contexts",
    "resolution_semantic_catalog",
    "resolution_semantic_sites",
    // Port block 2 (lane CM), written beside the path rows at index time for
    // the same reason: the reader is a tier-1 reader and the benchmark's store
    // is built cold by the binary under test.
    "resolution_sites",
    "resolution_singleton_relations",
    "resolution_supertypes",
    "resolution_trait_implementations",
    "resolution_rust_structural_trait_impls",
    "resolution_inherent_implementations",
    "resolution_type_arguments",
    "resolution_type_components",
    "resolution_type_productions",
    "resolution_binary_operations",
    "resolution_macro_type_candidates",
    "resolution_macro_type_elements",
    "resolution_macro_type_segments",
    "resolution_function_shapes",
    "resolution_function_shape_parameters",
    "resolution_closure_literals",
    "resolution_closure_members",
    "resolution_type_frontiers",
    "resolution_type_transfers",
    "resolution_declared_type_arguments",
    "resolution_typed_fact_lookups",
    "resolution_underlying_types",
    // The per-unit summary (derivation contract, kind 2): written by the
    // language reconcile after the bundles, read by keyed lookups.
    "resolution_unit_summaries",
    "resolution_unit_summary_consumed_units",
    "resolution_unit_summary_containers",
    "resolution_unit_summary_dependencies",
    "resolution_unit_summary_dependency_names",
    "resolution_unit_summary_exports",
    "resolution_unit_summary_gaps",
    "resolution_unit_summary_imports",
    "resolution_unit_summary_input_files",
    "resolution_unit_summary_members",
    "resolution_unit_summary_placements",
    "resolution_unit_summary_reads",
    "resolution_unit_summary_versions",
];

/// Append-only records tying JVM bundle identity to its classified grammar and golden.
#[derive(Debug, Clone, Copy)]
pub struct MemberTypeCoverageHistoryEntry {
    pub language: Language,
    pub bundle_epoch: &'static str,
    pub census_digest: &'static str,
    pub golden_digest: &'static str,
}

/// Append-only records tying JVM bundle identity to its closed-world
/// node-kind census. A census classification change must rotate the
/// language's bundle epoch and append an entry here, exactly as
/// member-type coverage changes append to MEMBER_TYPE_COVERAGE_HISTORY.
#[derive(Debug, Clone, Copy)]
pub struct NodeKindCensusHistoryEntry {
    pub language: Language,
    pub bundle_epoch: &'static str,
    pub census_digest: &'static str,
}

pub const NODE_KIND_CENSUS_HISTORY: &[NodeKindCensusHistoryEntry] = &[
    NodeKindCensusHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "4c4ae3842864685c72a79b7b3f0274e1a35ab710e674d1d42bb6860d188a682e",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "17aab74e2a1864cd8fd74528915fa30c081e4b288bb0330df3b7be0a816b06de",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "9081b19e83693b13c56aa4903c705762b97af31f49756e2e738045d1cc0252d3",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "17aab74e2a1864cd8fd74528915fa30c081e4b288bb0330df3b7be0a816b06de",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v81-kotlin-destructuring-for-20451-resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "9081b19e83693b13c56aa4903c705762b97af31f49756e2e738045d1cc0252d3",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v82-header-recovery-21283-resolution-bundle-kotlin-v81-kotlin-destructuring-for-20451-resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "9081b19e83693b13c56aa4903c705762b97af31f49756e2e738045d1cc0252d3",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v83-kotlin-comment-extras-23545-resolution-bundle-kotlin-v82-header-recovery-21283-resolution-bundle-kotlin-v81-kotlin-destructuring-for-20451-resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "9081b19e83693b13c56aa4903c705762b97af31f49756e2e738045d1cc0252d3",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "17aab74e2a1864cd8fd74528915fa30c081e4b288bb0330df3b7be0a816b06de",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "17aab74e2a1864cd8fd74528915fa30c081e4b288bb0330df3b7be0a816b06de",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v118-21789-scala-package-boundary-recovery-resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "17aab74e2a1864cd8fd74528915fa30c081e4b288bb0330df3b7be0a816b06de",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v120-22205-scala-stable-identifier-patterns-resolution-bundle-scala-v118-21789-scala-package-boundary-recovery-resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "17aab74e2a1864cd8fd74528915fa30c081e4b288bb0330df3b7be0a816b06de",
    },
    NodeKindCensusHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v121-scala-comment-extras-23546-resolution-bundle-scala-v120-22205-scala-stable-identifier-patterns-resolution-bundle-scala-v118-21789-scala-package-boundary-recovery-resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "17aab74e2a1864cd8fd74528915fa30c081e4b288bb0330df3b7be0a816b06de",
    },
    // #20451: Java closed-world producer -- node-kind census, identifier
    // accounting and annotation element-key gaps; member-type coverage is
    // unchanged.
    NodeKindCensusHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "2c4cbe5e851ddbcfdebf4b856c8ec7a202b6dcae8fc5a8a12c8cff63787fed2e",
    },
    // #20642: implicit close convention sites do not change this census.
    // #20964: binary authority changes resolution, not the census.
    // The merged v101 literal keeps both tokens; neither change alters the
    // census.
    NodeKindCensusHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "2c4cbe5e851ddbcfdebf4b856c8ec7a202b6dcae8fc5a8a12c8cff63787fed2e",
    },
    // #20613 changes record-header gaps, not this census.
    NodeKindCensusHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "2c4cbe5e851ddbcfdebf4b856c8ec7a202b6dcae8fc5a8a12c8cff63787fed2e",
    },
    // #21770 changes visibility and package admission, not this census.
    NodeKindCensusHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v104-21770-recovered-scope-visibility-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "2c4cbe5e851ddbcfdebf4b856c8ec7a202b6dcae8fc5a8a12c8cff63787fed2e",
    },
    // #23582 changes guard pattern binder regions, not this census.
    NodeKindCensusHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v105-23582-java-guard-pattern-scope-v104-21770-recovered-scope-visibility-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "2c4cbe5e851ddbcfdebf4b856c8ec7a202b6dcae8fc5a8a12c8cff63787fed2e",
    },
    // #23784 changes qualified type routes, not this census.
    NodeKindCensusHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v106-23784-java-qualified-var-prefix-v105-23582-java-guard-pattern-scope-v104-21770-recovered-scope-visibility-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "2c4cbe5e851ddbcfdebf4b856c8ec7a202b6dcae8fc5a8a12c8cff63787fed2e",
    },
];

pub const MEMBER_TYPE_COVERAGE_HISTORY: &[MemberTypeCoverageHistoryEntry] = &[
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v65-member-type-coverage-9546-reference-execution-context-8870-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v71-member-type-coverage-9546-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v102-member-type-coverage-9546-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v66-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v72-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v103-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #9628 changed digest encodings only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v67-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #9628 changed digest encodings only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    // #9628 changed digest encodings only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v104-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #10445 changes parameter activation only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #13460 moves Scala calls on Java source interfaces; member-type
    // coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v106-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #12120 changes annotated-type lowering only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v68-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #7860 publishes generic creation prefix absences only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v69-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #7746 adds pattern binder intervals and #12948 adds type-parameter
    // declaration bridges. This merged v73 keeps both changes; member-type
    // coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #7892 retires provisional qualified-type gaps for closed package absences
    // and #13044 publishes the qualified-this receiver identity; member-type
    // coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #13044 publishes a qualified-super qualifier projection; member-type
    // coverage is unchanged. See .agents/docs/cache-identity-levers.md.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #11379 changes inherited external call proofs; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v78-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #13460 suppresses implicit Object interface members when the interface
    // explicitly declares the same signature. This merged v79 also keeps
    // #11379's inherited external call proofs; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v79-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #13468 drops a static-on-demand Type demand shadowed by a single-type
    // import. This merged v80 also keeps #13460's interface redeclaration and
    // #11379's inherited external call proofs; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v80-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #13587 adds protected external member candidates at v81, merged with
    // #13468, #13460 and #11379; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v81-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #13587 changes protected external member resolution only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    // #17165 changes expression lowering; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v75-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    // #13587 changes protected external member resolution only; this merged
    // v107 also keeps #13460's Java-interface redeclaration; coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #6763 changes infix operator calls only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v108-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #10572 closes dispatch for final external receivers at v82, merged with
    // #13587, #13468, #13460 and #11379; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v82-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #13632 keeps an ambiguous name open while a static import of an
    // unenumerated owner may supply an obscuring field; member-type coverage
    // is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #4375 resolves Java array receivers to Object's public members (JLS 10.7);
    // member-type coverage is unchanged.
    // #8440 (v85): native call actuals typed through a class-file generic
    // owner substitute its type arguments; member-type coverage is unchanged.
    // v86 combines #4375 and #8440 with master's #13632 static-import gap;
    // member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #14133: query-time member-type absence proofs over a partial JDK pack;
    // the member-type coverage the producer publishes is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #17040 corrects creation receiver lowering; the classified grammar and
    // member-type coverage golden are unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v88-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #17096 changes comment-extra handling only; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v89-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #15587: fold the claim onto member scope properties.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #15587: fold the claim onto member scope properties.
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    // #15587: fold the claim onto member scope properties.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #8380: canonical completion reasons change stored body identity.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v91-8380-canonical-completion-reasons-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #8380: canonical completion reasons change stored body identity.
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    // Malformed enumeration changes resolution facts, not member-type coverage.
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    // #8380: canonical completion reasons change stored body identity.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #17416 changes Java call evidence, not member-type grammar coverage.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v91-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #8380 + #17416: canonical completion reasons and the JDK release
    // identity both change the Java bundle; the v92 literal keeps both tokens.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v92-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #12640 publishes Java lambda closure binders; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #9853 adds enum body definition-unit identities; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #6291: a union catch parameter carries a typed gap instead of no type
    // slot; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #19158: parenthesized expression targets skip comment extras; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #15754: infix argument publication changes; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #9281: a literal, parenthesised or explicit-type-argument receiver keeps
    // its typed receiver; member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #20558: a recovery node inside a callable's formal parameters scopes
    // its MalformedSyntax gap to the callable's own Executable scope; an
    // intact sibling lookup stays complete. Member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #20451: Scala closed-world producer -- node-kind census, identifier
    // accounting and annotation element rows; member-type coverage is
    // unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v81-kotlin-destructuring-for-20451-resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v82-header-recovery-21283-resolution-bundle-kotlin-v81-kotlin-destructuring-for-20451-resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Kotlin,
        bundle_epoch: "resolution-bundle-kotlin-v83-kotlin-comment-extras-23545-resolution-bundle-kotlin-v82-header-recovery-21283-resolution-bundle-kotlin-v81-kotlin-destructuring-for-20451-resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10",
        census_digest: "5ab89965b3b3ca528f0f9a568bceb8d863386ff9cbda3eb1ed8450391e7709e0",
        golden_digest: "75b9d0721528c4fcaf343e7ec48411a8c40d2d007fa61446f0aaa8924f09e66e",
    },
    // #20569: a brace-delimited scope body whose own delimiter token is
    // MISSING gaps the innermost enclosing intact scope, so a declaration
    // across the moved boundary reads incomplete instead of absent.
    // Member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #20451: Scala convention member rows; member-type coverage is
    // unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #20451 S4b PR2: for-comprehension steps and boundary gaps;
    // member-type coverage is unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v118-21789-scala-package-boundary-recovery-resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v120-22205-scala-stable-identifier-patterns-resolution-bundle-scala-v118-21789-scala-package-boundary-recovery-resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    MemberTypeCoverageHistoryEntry {
        language: Language::Scala,
        bundle_epoch: "resolution-bundle-scala-v121-scala-comment-extras-23546-resolution-bundle-scala-v120-22205-scala-stable-identifier-patterns-resolution-bundle-scala-v118-21789-scala-package-boundary-recovery-resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10",
        census_digest: "0e40f56ce6d48fbd37976fdf944f0f054bb85fb9016e6608bee10f81de6cd76c",
        golden_digest: "506545827e2ddccb2e81261a36646c6e4adf72e2c27e47eea31267e11b29388b",
    },
    // #20451: Java closed-world producer -- node-kind census, identifier
    // accounting and annotation element-key gaps; member-type coverage is
    // unchanged.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #20642: implicit close convention sites do not change this census.
    // #20964: binary authority changes resolution, not the census.
    // The merged v101 literal keeps both tokens; neither change alters
    // member-type coverage.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #20613 changes record-header gaps, not this census.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #21770 changes visibility and package admission, not this census.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v104-21770-recovered-scope-visibility-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #23582 changes guard pattern binder regions, not this census.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v105-23582-java-guard-pattern-scope-v104-21770-recovered-scope-visibility-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
    // #23784 changes qualified type routes, not this census.
    MemberTypeCoverageHistoryEntry {
        language: Language::Java,
        bundle_epoch: "resolution-bundle-java-v106-23784-java-qualified-var-prefix-v105-23582-java-guard-pattern-scope-v104-21770-recovered-scope-visibility-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10",
        census_digest: "7a60699d0fda92431adc4ab34d454fb70efffd6fc7a941126e356a85a2dcbb08",
        golden_digest: "d82c9620cb3de5ee8981574a8418f8ce14a481b4d3888409857439443e793617",
    },
];

/// Whether the resolution producer publishes complete positioned reference
/// execution contexts for this language.
#[doc(hidden)]
pub const fn reference_execution_context_capability(language: Language) -> bool {
    matches!(language, Language::Java)
}

/// One sole producer-identity bump point for the complete persisted bundle.
/// Changes to shared lowering invalidate every language, including producers
/// whose source facts are unchanged.
///
/// The C# bundle epoch is a lever file like the other converted languages
/// (`levers/resolution-bundle-csharp.tokens`); its trial form appends `-trial`
/// to the same identity (#7314).
fn csharp_bundle_epoch() -> &'static str {
    brokk_bifrost_core::lever_label!(
        "resolution-bundle-csharp",
        "resolution-bundle-csharp.tokens"
    )
}

#[doc(hidden)]
pub fn csharp_trial_bundle_epoch() -> &'static str {
    static TRIAL: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| format!("{}-trial", csharp_bundle_epoch()));
    &TRIAL
}

#[cfg(any(test, feature = "test-support"))]
static RUST_BUNDLE_EPOCH_OVERRIDE: std::sync::Mutex<Option<&'static str>> =
    std::sync::Mutex::new(None);

/// Resets the isolated test's Rust producer epoch even when it unwinds.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct RustBundleEpochOverride;

#[cfg(any(test, feature = "test-support"))]
impl Drop for RustBundleEpochOverride {
    fn drop(&mut self) {
        *RUST_BUNDLE_EPOCH_OVERRIDE
            .lock()
            .expect("bundle epoch override lock") = None;
    }
}

/// Override the shared Rust producer owner in a subprocess-isolated test.
/// Drop stores before changing this override: their connection-local views retain their creation epoch.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn override_rust_bundle_epoch(epoch: &'static str) -> RustBundleEpochOverride {
    let mut value = RUST_BUNDLE_EPOCH_OVERRIDE
        .lock()
        .expect("bundle epoch override lock");
    assert!(
        value.is_none(),
        "Rust bundle epoch override already installed"
    );
    *value = Some(epoch);
    RustBundleEpochOverride
}

#[doc(hidden)]
pub use brokk_bifrost_resolution::backend::resolution_producer_epoch;

#[doc(hidden)]
pub fn resolution_bundle_epoch(language: Language) -> &'static str {
    #[cfg(any(test, feature = "test-support"))]
    if language == Language::Rust
        && let Some(epoch) = *RUST_BUNDLE_EPOCH_OVERRIDE
            .lock()
            .expect("bundle epoch override lock")
    {
        return epoch;
    }
    use brokk_bifrost_core::lever_label;
    match language {
        // #9628: every language moved one version together. Bundle and
        // fragment-local identity digests use a compact encoding, so stored
        // interiors and catalog digests from older producers must relower.
        // Reconciled above both parents: shared observed-value properties and
        // local write joins compose with the current producer and gap facts.
        // Super receivers and anonymous construction add Java producer facts
        // on top of the non-invoking member-reference and positioned
        // expression-gap bundle. A suppressed enclosing expression still
        // publishes each anonymous allocation's synthetic body identity, so
        // warm bundles from v46 lack those facts for casts and qualified
        // assignments.
        // v55 reverts #8261's v54 record and annotation parents (#8361); the
        // epoch moves forward so no v54 bundle replays without those rows.
        // #8387: regenerate bundles containing ranked synthetic identities.
        // v58 re-lands implicit Java record and annotation roots on #8427,
        // above master v57 and the earlier v55 revert.
        // v60 (#7804): Java emits root rows for every level of a pure field-access
        // chain, so bundles from v58 lack those rows (v59 is reserved for #8675).
        // #9002: publish ordered JVM lexical choice records in path bodies.
        // #9002: continuation prefixes are now published on site rows.
        // v64 (#8870): regenerate Java bundles for positioned reference execution frames.
        // #9546 M2a v65: Java bundles publish member-type coverage claims for
        // source type owners; older same-OID interiors carry no claim rows.
        // Member-type coverage changes append to MEMBER_TYPE_COVERAGE_HISTORY.
        // v65: #9002's v63 and #8870's v64 merged; the literal keeps both tokens.
        // v66: master's #9546 v65 and #9002's v65 merged; the literal keeps both tokens.
        // v68 (#12120): annotated types lower to their named element, so older
        // same-OID interiors retain gap slots and must be relowered.
        // v69 (#7860): a creation whose type is a generic_type publishes the
        // prefix absence of its base type, so older interiors lack that row.
        // v71 (#12948, above Ready #12919's v70): a type parameter's native
        // declaration bridge names the parameter's named declaration, so
        // older interiors point at a second, nameless declaration.
        // v72 (#7746): Java pattern binders publish disjoint activation regions.
        // v73: master's #12948 v71 and the batch's v72 merged; keep both tokens.
        // v76: #7892 retires provisional qualified-type gaps for closed package
        // absences and #13044 publishes the qualified-this receiver identity.
        // v77 (#13044): qualified super publishes a selected qualifier projection.
        // v78 (#11379): source receivers publish selected inherited external call proofs.
        // v82 combines #10572's final external dispatch with v81's protected
        // external members (#13587), single-type-import shadow (#13468),
        // interface redeclaration (#13460), and inherited proofs (#11379).
        // v83 (#13632): a static import of an unenumerated owner publishes a
        // never-discharged gap on the Value demand, so an ambiguous name stays
        // open while an imported field could obscure its type.
        // v85 (#4375): array receivers resolve to Object's public members
        // (JLS 10.7), combined with master's v83 change.
        // v85 (#8440): class-file owners bind receiver type arguments into
        // generic returns. v86 combines both with master's v83 change.
        // v87 (#14133): a partial JDK pack proves member-type absence for a
        // type no extraction gap names, so names inside classes whose closure
        // reaches the JDK resolve instead of stopping as inherited_unresolved.
        // v88 (#17040): creation comments no longer become enclosing receivers.
        // v89 (#17096): resolution walks skip Java comment extras.
        // v95 (#6291): a union catch parameter carries an UnsupportedTypeSyntax
        // gap type instead of no type slot; member-type coverage is unchanged.
        // v96 (#20558): a recovery node inside a callable's formal parameters
        // scopes its MalformedSyntax gap to that callable's own Executable
        // scope; member-type coverage is unchanged.
        // v97 (#20569): a scope body whose own brace delimiter token is
        // MISSING emits its MalformedSyntax gap in the innermost enclosing
        // intact scope; member-type coverage is unchanged.
        // v98 (#20451): Java closed-world producer -- node-kind census,
        // identifier accounting and annotation element-key gaps; older
        // bundles lack the rows and gaps.
        // Node-kind census changes append to NODE_KIND_CENSUS_HISTORY.
        // v99 (#20642): implicit close convention sites change Java bundles;
        // member-type coverage and the node-kind census are unchanged.
        // v100 (#20964): a binary JAR is authoritative for exact binary/source
        // pairs; member-type coverage and the node-kind census are unchanged.
        // The merged v101 literal keeps both tokens.
        // v106 (#23784): a qualified var prefix is a type reference
        // guarding the package route, not an inferred local type gap.
        // v105 (#23582): an instanceof binding in a switch guard that is
        // proven when true is published for the rest of its switch arm;
        // member-type coverage and the node-kind census are unchanged.
        Language::Java => {
            "resolution-bundle-java-v106-23784-java-qualified-var-prefix-v105-23582-java-guard-pattern-scope-v104-21770-recovered-scope-visibility-v103-20613-record-header-inventory-v101-20964-java-binary-authoritative-pairs-20642-implicit-close-v98-20451-s1a-java-closed-world-v97-20569-java-missing-scope-delimiter-v96-20558-java-param-error-gap-scope-v95-union-catch-parameter-gap-type-6291-v94-enum-constant-synthetic-identity-9853-v93-12640-java-closure-binders-8380-canonical-completion-reasons-17416-jdk-release-identity-v90-fold-member-type-coverage-15587-17096-java-resolution-comment-extras-17040-java-creation-enclosing-skip-extra-v87-jdk-member-type-absence-14133-v86-array-receiver-object-members-4375-generic-return-substitution-8440-v83-static-import-field-obscures-ambiguous-name-13632-java-final-external-dispatch-10572-protected-external-members-13587-single-type-import-shadows-static-on-demand-13468-interface-redeclared-object-member-13460-inherited-external-call-proof-11379-v77-qualified-super-13044-v76-proven-empty-qualified-type-7892-qualified-receiver-identity-13044-v73-instanceof-pattern-binders-7746-type-parameter-names-12948-generic-creation-prefix-absences-7860-annotated-types-12120-compact-identity-digests-9628-member-type-coverage-9546-reference-execution-context-8870-v63-root-prefix-sites-9002-v61-lexical-head-blockers-9002-v60-fqn-expression-roots-7804-v58-implicit-roots-reland-7027-8387-ranked-synthetic-names-revert-8261-producer-rules-port-6291-2026-10-23-ranked-import-destination-gaps-5969-complete-provider-inventory-absence-above-v49-classified-route-gaps-5658-root-import-publication-suppressed-anonymous-allocation-identity-5701-2026-10"
        }
        Language::Go => lever_label!("resolution-bundle-go", "resolution-bundle-go.tokens"),
        Language::Cpp => lever_label!("resolution-bundle-cpp", "resolution-bundle-cpp.tokens"),
        Language::JavaScript => lever_label!(
            "resolution-bundle-javascript",
            "resolution-bundle-javascript.tokens"
        ),
        Language::TypeScript => lever_label!(
            "resolution-bundle-typescript",
            "resolution-bundle-typescript.tokens"
        ),
        Language::Python => lever_label!(
            "resolution-bundle-python",
            "resolution-bundle-python.tokens"
        ),
        Language::Rust => lever_label!("resolution-bundle-rust", "resolution-bundle-rust.tokens"),
        Language::Php => lever_label!("resolution-bundle-php", "resolution-bundle-php.tokens"),
        // Self-type edges and aliases extend Scala's explicit-instantiation
        // bundle; case-class and enum companions publish binders and singleton
        // relations, and enum cases are companion members. Constructors use
        // the shared construction sites and Scala 3 extensions are scoped.
        // Projected owner paths and anonymous template owners resolve.
        // Imports select inherited members and import heads bind lexically.
        // Companion module ownership and projected apply/unapply members join
        // the inherited-member bundle.
        // An up-call's `super` receiver is the enclosing template's parent
        // identity, and an abstract or opaque type alias projects itself
        // instead of publishing an unproduced identity slot (#5685).
        // A qualified parent's type-constructor path is looked up in the scope enclosing
        // its template, not the template's own member scope (#5104).
        // v84 publishes asInstanceOf target types into expression values (#7577).
        // v85: the v84 asInstanceOf bump (#7577) and the v84 incomplete
        // function-type bump (#8200) landed together.
        // v87 reverts #8261's v86 implicit AnyRef parents (#8361); the epoch
        // moves forward so no v86 bundle replays the unbound AnyRef slots.
        // #8387: regenerate bundles containing ranked synthetic identities.
        // v91: Scala imports bind at the enclosing body's choice (#8279),
        // changing precedence steps in resolution_paths.body.
        // v92 re-lands implicit Scala AnyRef roots above master v91.
        // #6792 v97: bare Scala terms publish evaluated method values, exclude
        // write targets, rank only structurally certified no-expected-type
        // references (including infix associativity), and replay Callable
        // ancestry. One bundle key covers all these changed binding answers.
        // v93 adds Package demands to renamed Scala imports, so older bundles
        // cannot prove the selected package alias route.
        // #9195 v99 publishes exact AST package prefixes at reference sites;
        // prior same-OID interiors have no affirmative context outside source
        // declaration and import ranges and must be regenerated.
        // #9546 M2a v102: Scala bundles publish member-type coverage claims for
        // source type owners; older same-OID interiors carry no claim rows.
        // Member-type coverage changes append to MEMBER_TYPE_COVERAGE_HISTORY.
        // #9002 v101: path bodies carry ordered JVM lexical-choice records, and
        // each reference's own root prefix is published on its site row, so
        // older interiors (including pre-column #9002 ones) must be relowered.
        // v103: master's #9546 v102 and #9002's v101 merged; the literal keeps both tokens.
        // #10445 v105: a Scala value parameter activates after its own clause,
        // so binder activation rows and resolution answers change for unchanged
        // source; older bundles must be relowered.
        // v107 combines #13587's protected external member candidates with
        // v106's Java-interface redeclaration (#13460); Scala keeps target and
        // gap likewise.
        // #6763 v108: an infix operator is a call whose receiver is its
        // receiver operand, so operator references and call facts change for
        // unchanged source; older bundles must be relowered.
        // v113 (#9281): a literal, parenthesised or explicit-type-argument receiver keeps its typed receiver.
        // v112 (#15754): Scala infix argument lists and adaptation evidence change.
        // v111 (#19158): parenthesized expression targets skip comment extras.
        // v114 (#20451): Scala closed-world producer -- node-kind census,
        // identifier accounting and annotation element rows; older bundles
        // lack the rows and gaps.
        // Node-kind census changes append to NODE_KIND_CENSUS_HISTORY.
        // v115 (#20451): Scala convention boundary gaps and direct unary
        // convention references; older bundles lack these facts.
        // v116 (#20451 S4b PR2): for-comprehension, interpolator and
        // derives boundary gaps and no lexical interpolator-prefix reference.
        // v120 (#22205): uppercase bare pattern identifiers are stable value
        // references, not binders.
        // v121 (#23546): comments no longer hide or shift Scala type
        // arguments, call arguments and arities; older bundles lack those rows.
        Language::Scala => {
            "resolution-bundle-scala-v121-scala-comment-extras-23546-resolution-bundle-scala-v120-22205-scala-stable-identifier-patterns-resolution-bundle-scala-v118-21789-scala-package-boundary-recovery-resolution-bundle-scala-v117-20905-scala-path-lowering-panics-resolution-bundle-scala-v116-s4b-pr2-scala-for-comprehension-20451-resolution-bundle-scala-v115-scala-conventions-20451-resolution-bundle-scala-v114-scala-closed-world-producer-20451-resolution-bundle-scala-v113-9281-receiver-prefix-absence-resolution-bundle-scala-v112-15754-infix-tuple-args-v111-19158-paren-unwrap-skip-comment-extras-v110-8380-canonical-completion-reasons-v109-fold-member-type-coverage-15587-infix-operator-calls-6763-v107-protected-external-members-13587-java-interface-redeclared-object-member-13460-v105-parameter-clause-activation-10445-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-lexical-head-blockers-9002-v99-reference-package-contexts-9195-bare-term-bindings-6792-package-alias-demand-9195-v92-implicit-roots-reland-7027-imports-bind-enclosing-scope-8279-8387-ranked-synthetic-names-revert-8261-incomplete-function-type-8200-parent-paths-enclosing-scope-5104-producer-rules-port-6291-2026-10-23-complete-provider-inventory-and-lexical-companion-jvm-aliases-5177-classified-route-gaps-5658-scala-as-instance-of-types-7577-2026-10"
        }
        Language::CSharp => csharp_bundle_epoch(),
        Language::Ruby => lever_label!("resolution-bundle-ruby", "resolution-bundle-ruby.tokens"),
        // #8387: regenerate bundles containing ranked synthetic identities.
        // #9546 M2a v71: Kotlin bundles publish member-type coverage claims for
        // source type owners; older same-OID interiors carry no claim rows.
        // Member-type coverage changes append to MEMBER_TYPE_COVERAGE_HISTORY.
        // #9002: publish ordered JVM lexical choice records in path bodies.
        // #9002: continuation prefixes are now published on site rows.
        // v72: master's #9546 v71 and #9002's v70 merged; the literal keeps both tokens.
        // v74 (#13587): protected external members are hierarchy candidates;
        // Kotlin keeps target and gap until a declaring origin is recorded.
        // v79 (#20451): Kotlin closed-world producer -- node-kind census,
        // identifier accounting, annotation element rows and string-template
        // interpolation references; older bundles lack the rows and gaps.
        // v80 (#20451 S3b): Kotlin convention member rows -- operators,
        // compound assignment, indexing, in/contains and value invoke;
        // older bundles lack the rows.
        // v83 (#23545): comments no longer hide or drop Kotlin type
        // arguments; older bundles lack those argument rows.
        // Node-kind census changes append to NODE_KIND_CENSUS_HISTORY.
        Language::Kotlin => {
            "resolution-bundle-kotlin-v83-kotlin-comment-extras-23545-resolution-bundle-kotlin-v82-header-recovery-21283-resolution-bundle-kotlin-v81-kotlin-destructuring-for-20451-resolution-bundle-kotlin-v80-kotlin-conventions-20451-resolution-bundle-kotlin-v79-kotlin-closed-world-producer-20451-v78-kotlin-malformed-enumeration-gap-20357-v77-8380-canonical-completion-reasons-v76-fold-member-type-coverage-15587-ordered-plus-17165-v74-protected-external-members-13587-v73-compact-identity-digests-9628-member-type-coverage-9546-root-prefix-sites-9002-v68-lexical-head-blockers-9002-v67-8792-explicit-lambda-parameter-binders-8387-ranked-synthetic-names-incomplete-function-type-8200-producer-rules-port-6291-2026-10-23-narrow-nullable-function-invoke-property-shadowing-above-v59-local-constructor-initialization-above-v58-absolute-class-literal-reflection-above-v57-anonymous-dispatch-this-above-v56-dispatch-this-argument-value-above-v55-intrinsic-root-hierarchy-above-v54-above-v53-native-point-default-implicit-receiver-frames-complete-provider-inventory-absence-above-v52-class-literal-smart-cast-conversion-union-initialization-scope-header-aliases-above-v50-classified-route-gaps-2026-10"
        }
        Language::None => panic!("a resolution bundle needs an analyzable language"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct PreparedResolutionBundle {
    semantic_language: Language,
    producer_epoch: &'static str,
    #[doc(hidden)]
    pub interior_digest: [u8; 32],
    #[doc(hidden)]
    pub family_counts: [usize; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()],
    #[doc(hidden)]
    pub logical_rows: usize,
    #[doc(hidden)]
    pub payload_bytes: usize,
    rows: PreparedResolutionBundleRows,
    // Complete producer families retain shared-name slots until the transaction
    // interns them. Their canonical digest hashes producer digests, never slots.
    path_rows: resolution_rows::PreparedPathRows,
    site_rows: Vec<resolution_rows::PreparedSiteRow>,
    typed_fact_rows: typed_rows::PreparedTypedRows,
    recipe_rows: Vec<resolution_rows::PreparedLookupRecipeRow>,
    gap_rows: resolution_rows::PreparedGapRows,
    shared_name_digests: Vec<[u8; 32]>,
    capsule_payload_bytes: usize,
}

impl PreparedResolutionBundle {
    pub(super) fn set_capsule_manifest(
        &mut self,
        digest: [u8; 32],
        declarations: usize,
        references: usize,
        presentation_payload_bytes: usize,
    ) {
        self.capsule_payload_bytes = presentation_payload_bytes;
        // The capsule counts close the body columns; the Java-only reference
        // execution context count follows them and stays untouched.
        let body_end = family_count_position(
            ResolutionManifestFamilyIndex::reference_execution_contexts as usize,
        );
        debug_assert_eq!(
            RESOLUTION_MANIFEST_COUNT_COLUMNS[body_end - 3..body_end],
            [
                "expected_capsule_input_count",
                "expected_capsule_declaration_count",
                "expected_capsule_reference_context_count",
            ]
        );
        self.family_counts[body_end - 3..body_end].copy_from_slice(&[1, declarations, references]);
        self.logical_rows = self.family_counts.iter().copied().sum::<usize>() + 1;
        self.interior_digest = digest;
        self.payload_bytes = self
            .payload_bytes
            .saturating_add(presentation_payload_bytes);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        semantic_language: Language,
        rows: PreparedResolutionBundleRows,
        path_rows: resolution_rows::PreparedPathRows,
        site_rows: Vec<resolution_rows::PreparedSiteRow>,
        typed_fact_rows: typed_rows::PreparedTypedRows,
        recipe_rows: Vec<resolution_rows::PreparedLookupRecipeRow>,
        gap_rows: resolution_rows::PreparedGapRows,
        shared_name_digests: Vec<[u8; 32]>,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        Self::new_with_epoch(
            semantic_language,
            resolution_bundle_epoch(semantic_language),
            rows,
            path_rows,
            site_rows,
            typed_fact_rows,
            recipe_rows,
            gap_rows,
            shared_name_digests,
            cancellation,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_with_epoch(
        semantic_language: Language,
        producer_epoch: &'static str,
        mut rows: PreparedResolutionBundleRows,
        path_rows: resolution_rows::PreparedPathRows,
        site_rows: Vec<resolution_rows::PreparedSiteRow>,
        typed_fact_rows: typed_rows::PreparedTypedRows,
        recipe_rows: Vec<resolution_rows::PreparedLookupRecipeRow>,
        gap_rows: resolution_rows::PreparedGapRows,
        shared_name_digests: Vec<[u8; 32]>,
        cancellation: &CancellationToken,
    ) -> Option<Self> {
        assert_ne!(semantic_language, Language::None);
        {
            let _canonicalize_timing = crate::profiling::scope_with(|| {
                format!("store.resolution_bundle.canonicalize[{semantic_language:?}]")
            });
            if !rows.canonicalize(cancellation)
                || !rows.assert_family_references(&site_rows, cancellation)
            {
                return None;
            }
        }
        assert!(
            matches!(semantic_language, Language::Rust | Language::Kotlin)
                || typed_fact_rows.binary_operations.is_empty(),
            "{semantic_language:?} must rotate its resolution-bundle token before emitting binary operations: {:?}",
            typed_fact_rows.binary_operations
        );
        assert!(semantic_language == Language::Scala || rows.reference_package_contexts.is_empty());
        // #9546: only the JVM producers claim member-type coverage, so every
        // other language's scope rows carry a NULL claim column.
        assert!(
            matches!(
                semantic_language,
                Language::Java | Language::Kotlin | Language::Scala
            ) || rows
                .member_scope_properties
                .iter()
                .all(|row| row.values[3] == PreparedResolutionValue::Null)
        );
        assert!(
            semantic_language == Language::Java || rows.reference_execution_contexts.is_empty()
        );
        let mut family_counts = rows.counts();
        let headers_digest = {
            let _headers_timing = crate::profiling::scope_with(|| {
                format!("store.resolution_bundle.headers_digest[{semantic_language:?}]")
            });
            rows.canonical_digest(
                semantic_language,
                producer_epoch,
                &family_counts,
                cancellation,
            )?
        };
        let _body_timing = crate::profiling::scope_with(|| {
            format!("store.resolution_bundle.body_digest[{semantic_language:?}]")
        });
        let interior_digest = resolution_manifest::complete_body_digest_with_context(
            semantic_language,
            &rows.reference_execution_contexts,
            headers_digest,
            &path_rows,
            &site_rows,
            &typed_fact_rows,
            &gap_rows,
            &recipe_rows,
            &shared_name_digests,
            cancellation,
        )?;
        drop(_body_timing);
        let body_start = ResolutionManifestFamilyIndex::reference_execution_contexts as usize;
        let body_end = family_count_position(body_start);
        family_counts[body_start..body_end].copy_from_slice(&resolution_manifest::body_counts(
            &path_rows,
            &site_rows,
            &typed_fact_rows,
            &gap_rows,
        ));
        let logical_rows = family_counts
            .into_iter()
            .fold(1usize, usize::saturating_add);
        let payload_bytes = rows
            .payload_bytes(semantic_language, producer_epoch, cancellation)?
            .saturating_add(resolution_manifest::estimated_body_payload_bytes(
                &path_rows,
                &typed_fact_rows,
                cancellation,
            )?);
        Some(Self {
            semantic_language,
            producer_epoch,
            interior_digest,
            family_counts,
            logical_rows,
            payload_bytes,
            rows,
            path_rows,
            site_rows,
            typed_fact_rows,
            recipe_rows,
            gap_rows,
            shared_name_digests,
            capsule_payload_bytes: 0,
        })
    }

    #[doc(hidden)]
    pub const fn semantic_language(&self) -> Language {
        self.semantic_language
    }

    #[doc(hidden)]
    pub const fn producer_epoch(&self) -> &'static str {
        self.producer_epoch
    }

    #[doc(hidden)]
    pub const fn interior_digest(&self) -> [u8; 32] {
        self.interior_digest
    }

    #[doc(hidden)]
    pub const fn logical_rows(&self) -> usize {
        self.logical_rows
    }

    /// Upper bound on the Go/Rust surface spaces owned by resolution rows.
    pub(super) fn surface_owner_rows(&self) -> usize {
        // Semantic IDs and nodes/scopes each have a catalog row. Rust sites
        // also include gap-only sites (RUST_SITE_OWNERS); duplicate sites only
        // overcount. Paths, IR and member relations cannot own additional IDs.
        super::saturating_sum([
            self.rows.semantic_catalog.len(),
            self.rows.node_catalog.len(),
            self.site_rows.len(),
            if self.semantic_language == Language::Rust {
                self.gap_rows.reasons.len()
            } else {
                0
            },
        ])
    }

    /// Pre-write batching estimate; committed witnesses carry measured SQLite
    /// payload bytes after interning and JSONB encoding.
    #[doc(hidden)]
    pub const fn payload_bytes(&self) -> usize {
        self.payload_bytes
    }

    /// The generic membership family's rows, as (relation, identity digest).
    ///
    /// The pin that proves a relation names exactly the blobs whose interior
    /// answers it compares this against the interior's own reads.
    #[cfg(test)]
    pub(super) fn typed_fact_lookups(&self) -> Vec<(i64, [u8; 32])> {
        self.rows
            .typed_fact_lookups
            .iter()
            .map(|row| {
                let PreparedResolutionValue::Integer(relation) = row.values[0] else {
                    panic!("a typed fact lookup names an integer relation");
                };
                let PreparedResolutionValue::Digest(digest) = row.values[1] else {
                    panic!("a typed fact lookup names an identity digest");
                };
                (relation, digest)
            })
            .collect()
    }

    #[doc(hidden)]
    pub fn declaration_visibility_storage_cost(
        &self,
        cancellation: &CancellationToken,
    ) -> Option<(usize, usize)> {
        let rows = &self.rows.declaration_visibility_properties;
        let bytes = rows.iter().try_fold(0usize, |total, row| {
            Some(total.saturating_add(row.payload_bytes(cancellation)?))
        })?;
        Some((rows.len(), bytes))
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn family_counts(&self) -> [usize; RESOLUTION_MANIFEST_COUNT_COLUMNS.len()] {
        self.family_counts
    }
}

impl AnalyzerStore {
    /// Install the code-owned complete-bundle epoch for one storage language.
    /// Dialect storage keys (for example `typescript:tsx` and `cpp:c`) retain
    /// their own active row while sharing the semantic producer implementation.
    #[doc(hidden)]
    pub fn ensure_resolution_producer_epoch(
        &self,
        storage_language: &str,
        semantic_language: Language,
    ) -> Result<bool> {
        self.ensure_resolution_producer_epoch_value(
            storage_language,
            semantic_language,
            resolution_bundle_epoch(semantic_language),
        )
    }

    #[doc(hidden)]
    pub fn ensure_resolution_producer_epoch_value(
        &self,
        storage_language: &str,
        semantic_language: Language,
        producer_epoch: &'static str,
    ) -> Result<bool> {
        assert!(
            producer_epoch == resolution_bundle_epoch(semantic_language)
                || (semantic_language == Language::CSharp
                    && producer_epoch == csharp_trial_bundle_epoch()),
            "resolution producer epoch is code-owned"
        );
        assert!(!storage_language.is_empty());
        let is_rust = storage_language == "rust";
        let rust_epoch = self.conn.rust_resolution_epoch();
        let storage_language = storage_language.to_owned();
        let reconciled = self.conn.reconciled_resolution_epochs();
        self.execute_selection_publication(move |conn| {
            let read_epoch = |conn: &rusqlite::Connection| {
                conn.prepare_cached(
                    "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang = ?1",
                )?
                .query_row([&storage_language], |row| row.get::<_, String>(0))
                .optional()
            };
            if super::candidate_isolation::writer_has_active_candidate(conn) {
                return if read_epoch(conn)?.as_deref() == Some(producer_epoch) {
                    Ok(false)
                } else {
                    Err(StoreError::incompatible_epoch())
                };
            }
            let is_current = read_epoch(conn)?.as_deref() == Some(producer_epoch);
            if is_current {
                if reconciled.is_resolution_epoch_reconciled(&storage_language, producer_epoch) {
                    return Ok(false);
                }
                if !has_obsolete_epoch_accounting(conn, &storage_language, producer_epoch)? {
                    reconciled.mark_resolution_epoch_reconciled(storage_language, producer_epoch);
                    return Ok(false);
                }
            }
            let _rust_write = is_rust.then(|| rust_epoch.enter());
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let stored_epoch = read_epoch(&tx)?;
            if stored_epoch.as_deref() == Some(producer_epoch) {
                if has_obsolete_epoch_accounting(&tx, &storage_language, producer_epoch)? {
                    retire_obsolete_epoch_accounting(&tx, &storage_language, producer_epoch)?;
                }
                tx.commit()?;
                reconciled.mark_resolution_epoch_reconciled(storage_language, producer_epoch);
                return Ok(false);
            }
            let has_prior_rows = stored_epoch.is_some()
                || tx.prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM workspace_revisions WHERE lang = ?1)
                         OR EXISTS(SELECT 1 FROM blobs WHERE lang = ?1)
                         OR EXISTS(SELECT 1 FROM workspace_heads WHERE lang = ?1)",
                )?.query_row([&storage_language], |row| row.get::<_, bool>(0))?;
            // Retire the language's surface sets first: the epoch triggers
            // recompute admission for every admitted set, and none of these
            // can survive the change.
            if has_prior_rows {
                tx.execute(
                    "DELETE FROM surface_sets WHERE blob_id IN (SELECT id FROM blobs WHERE lang=?1)",
                    [&storage_language],
                )?;
            }
            // Install the new epoch before retiring its other obsolete products.
            let publish_epoch = || tx.execute(
                "INSERT INTO resolution_producer_epochs(lang, producer_epoch)
                 VALUES(?1, ?2)
                 ON CONFLICT(lang) DO UPDATE SET producer_epoch = excluded.producer_epoch",
                params![storage_language, producer_epoch],
            );
            #[cfg(any(test, feature = "test-support"))]
            super::test_support::with_source_admission_prepare_audit_scope(publish_epoch)?;
            #[cfg(not(any(test, feature = "test-support")))]
            publish_epoch()?;
            // Every summary of this language was derived from bundles of the old
            // epoch; withdraw them so no reader finds one before the next
            // reconcile derives the units again.
            let _cascade = super::sealed_families::CascadeDelete::new(&tx);
            if has_prior_rows {
                tx.execute(
                    super::unit_summaries::DELETE_LANGUAGE_VERSIONS_SQL,
                    [&storage_language],
                )?;
            }
            if has_prior_rows && storage_language == "csharp" {
                super::csharp_compilation::extent::retire_obsolete_epoch(&tx, producer_epoch)?;
            } else if has_prior_rows && storage_language == "rust" {
                tx.execute(
                    "DELETE FROM rust_placement_root_route_publications WHERE lang='rust'",
                    [],
                )?;
                tx.execute("DELETE FROM rust_placement_root_route_seals", [])?;
            }
            #[cfg(any(test, debug_assertions, feature = "test-support"))]
            drop(_cascade);
            tx.commit()?;
            reconciled.mark_resolution_epoch_reconciled(storage_language, producer_epoch);
            Ok(true)
        })
    }
}

const OBSOLETE_RUST_SUMMARIES_SQL: &str = "SELECT s.summary_id FROM (SELECT DISTINCT summary_id FROM rust_placement_root_route_seals) s WHERE NOT EXISTS(SELECT 1 FROM resolution_unit_summary_versions v WHERE v.summary_id=s.summary_id) OR EXISTS(SELECT 1 FROM resolution_unit_summary_members m WHERE m.summary_id=s.summary_id AND m.blob_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM resolution_fragment_interiors i WHERE i.blob_id=m.blob_id AND i.lang='rust' AND i.publication_state='complete' AND i.producer_epoch=?1))";

pub(super) fn obsolete_rust_authorities_probe_sql() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(|| format!("SELECT EXISTS(SELECT 1 FROM rust_placement_root_route_seals s WHERE NOT EXISTS(SELECT 1 FROM resolution_fragment_interiors i WHERE i.blob_id=s.blob_id AND i.lang='rust' AND i.publication_state='complete' AND i.producer_epoch=?1)) OR EXISTS({OBSOLETE_RUST_SUMMARIES_SQL})"))
}

pub(super) fn retire_obsolete_rust_authorities_sql() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(|| format!("WITH obsolete_summaries AS MATERIALIZED ({OBSOLETE_RUST_SUMMARIES_SQL}) DELETE FROM rust_placement_root_route_seals WHERE summary_id IN (SELECT summary_id FROM obsolete_summaries) OR NOT EXISTS(SELECT 1 FROM resolution_fragment_interiors i WHERE i.blob_id=rust_placement_root_route_seals.blob_id AND i.lang='rust' AND i.publication_state='complete' AND i.producer_epoch=?1)"))
}

fn has_obsolete_rust_authorities(conn: &Connection, epoch: &str) -> Result<bool> {
    Ok(conn.query_row(obsolete_rust_authorities_probe_sql(), [epoch], |r| r.get(0))?)
}

fn has_obsolete_epoch_accounting(conn: &Connection, language: &str, epoch: &str) -> Result<bool> {
    match language {
        "csharp" => super::csharp_compilation::extent::has_obsolete_epoch_accounting(conn, epoch),
        "rust" => has_obsolete_rust_authorities(conn, epoch),
        _ => Ok(false),
    }
}

fn retire_obsolete_epoch_accounting(
    tx: &Transaction<'_>,
    language: &str,
    epoch: &str,
) -> Result<()> {
    match language {
        "csharp" => super::csharp_compilation::extent::retire_obsolete_epoch(tx, epoch)?,
        "rust" => {
            let _cascade = super::sealed_families::CascadeDelete::new(tx);
            tx.execute(retire_obsolete_rust_authorities_sql(), [epoch])?;
        }
        _ => (),
    }
    Ok(())
}

const RESOLUTION_SQLITE_PROGRESS_QUANTUM: i32 = 1_000;

#[derive(Default)]
struct ResolutionReadCancellationDispatcher {
    next_registration: u64,
    registrations: Vec<ResolutionReadCancellationRegistration>,
}

struct ResolutionReadCancellationRegistration {
    identity: u64,
    cancellation: CancellationToken,
}

impl ResolutionReadCancellationDispatcher {
    fn register(&mut self, cancellation: &CancellationToken) -> u64 {
        if self
            .registrations
            .iter()
            .any(|registration| registration.cancellation.is_cancelled())
        {
            cancellation.cancel();
        }
        let identity = self.next_registration;
        self.next_registration = self
            .next_registration
            .checked_add(1)
            .expect("resolution read cancellation registration identity overflowed");
        self.registrations
            .push(ResolutionReadCancellationRegistration {
                identity,
                cancellation: cancellation.clone(),
            });
        identity
    }

    fn unregister(&mut self, identity: u64) -> bool {
        let registration = self
            .registrations
            .pop()
            .expect("each resolution read cancellation registration is removed once");
        assert_eq!(
            registration.identity, identity,
            "resolution read cancellation registrations must leave in lexical order"
        );
        self.registrations.is_empty()
    }

    fn propagate_cancellation(&mut self) -> bool {
        let mut inherited_cancellation = false;
        for registration in &self.registrations {
            if inherited_cancellation {
                registration.cancellation.cancel();
            } else if registration.cancellation.is_cancelled() {
                inherited_cancellation = true;
            }
        }
        inherited_cancellation
    }
}

thread_local! {
    static RESOLUTION_READ_CANCELLATION_DISPATCHERS:
        RefCell<HashMap<usize, Arc<Mutex<ResolutionReadCancellationDispatcher>>>> =
        RefCell::new(HashMap::default());
}

struct ResolutionReadCancellationGuard<'connection> {
    connection: &'connection Connection,
    connection_identity: usize,
    dispatcher: Arc<Mutex<ResolutionReadCancellationDispatcher>>,
    registration: u64,
}

impl<'connection> ResolutionReadCancellationGuard<'connection> {
    fn install(
        connection: &'connection Connection,
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        let connection_identity = std::ptr::from_ref(connection).addr();
        let (dispatcher, install_handler) =
            RESOLUTION_READ_CANCELLATION_DISPATCHERS.with(|dispatchers| {
                let mut dispatchers = dispatchers.borrow_mut();
                if let Some(dispatcher) = dispatchers.get(&connection_identity) {
                    (Arc::clone(dispatcher), false)
                } else {
                    let dispatcher =
                        Arc::new(Mutex::new(ResolutionReadCancellationDispatcher::default()));
                    assert!(
                        dispatchers
                            .insert(connection_identity, Arc::clone(&dispatcher))
                            .is_none()
                    );
                    (dispatcher, true)
                }
            });
        let registration = dispatcher
            .lock()
            .expect("resolution read cancellation dispatcher lock is not poisoned")
            .register(cancellation);
        if install_handler {
            let callback_dispatcher = Arc::clone(&dispatcher);
            if let Err(error) = connection.progress_handler(
                RESOLUTION_SQLITE_PROGRESS_QUANTUM,
                Some(move || {
                    callback_dispatcher
                        .lock()
                        .expect("resolution read cancellation dispatcher lock is not poisoned")
                        .propagate_cancellation()
                }),
            ) {
                assert!(
                    dispatcher
                        .lock()
                        .expect("resolution read cancellation dispatcher lock is not poisoned")
                        .unregister(registration)
                );
                RESOLUTION_READ_CANCELLATION_DISPATCHERS.with(|dispatchers| {
                    let removed = dispatchers
                        .borrow_mut()
                        .remove(&connection_identity)
                        .expect("failed read handler installation owns its dispatcher");
                    assert!(Arc::ptr_eq(&removed, &dispatcher));
                });
                return Err(error.into());
            }
        }
        Ok(Self {
            connection,
            connection_identity,
            dispatcher,
            registration,
        })
    }

    fn clear(self) -> Result<()> {
        let remove_dispatcher = self
            .dispatcher
            .lock()
            .expect("resolution read cancellation dispatcher lock is not poisoned")
            .unregister(self.registration);
        if !remove_dispatcher {
            return Ok(());
        }
        let cleanup = self.connection.progress_handler(0, None::<fn() -> bool>);
        RESOLUTION_READ_CANCELLATION_DISPATCHERS.with(|dispatchers| {
            let removed = dispatchers
                .borrow_mut()
                .remove(&self.connection_identity)
                .expect("outer resolution read handler owns its dispatcher");
            assert!(Arc::ptr_eq(&removed, &self.dispatcher));
        });
        cleanup.map_err(Into::into)
    }
}

/// Interrupt every statement of `conn` once `cancellation` fires, checked every
/// `RESOLUTION_SQLITE_PROGRESS_QUANTUM` VM steps (SQLITE_INTERRUPT). The handler
/// stays until `clear_cancellation_progress_handler` or the connection closes.
pub(super) fn install_cancellation_progress_handler(
    conn: &Connection,
    cancellation: &CancellationToken,
) -> Result<()> {
    let callback_cancellation = cancellation.clone();
    conn.progress_handler(
        RESOLUTION_SQLITE_PROGRESS_QUANTUM,
        Some(move || callback_cancellation.is_cancelled()),
    )?;
    Ok(())
}

pub(super) fn with_resolution_progress_handler<T>(
    conn: &mut Connection,
    cancellation: &CancellationToken,
    job: impl FnOnce(&mut Connection) -> Result<T>,
) -> Result<T> {
    install_cancellation_progress_handler(conn, cancellation)?;
    let result = catch_unwind(AssertUnwindSafe(|| job(conn)));
    let cleanup = conn.progress_handler(0, None::<fn() -> bool>);
    match result {
        Ok(result) => {
            cleanup?;
            result
        }
        Err(payload) => {
            cleanup.expect("resolution SQLite progress handler must clear during unwinding");
            resume_unwind(payload)
        }
    }
}

/// Run one read-only resolution statement group with connection-local SQLite
/// cancellation installed for exactly the duration of `job`.
///
/// Nested reads on the same retained connection share one SQLite callback and
/// register their tokens in lexical order. Cancellation propagates from an
/// active parent to its descendants, never in the opposite direction.
/// Selected readers still release the handler before invoking a visitor so a
/// callback cannot retain statement-local borrows across another selected read.
#[doc(hidden)]
pub fn with_resolution_read_progress_handler<T>(
    conn: &Connection,
    cancellation: &CancellationToken,
    job: impl FnOnce(&Connection) -> Result<T>,
) -> Result<T> {
    let guard = ResolutionReadCancellationGuard::install(conn, cancellation)?;
    let result = catch_unwind(AssertUnwindSafe(|| job(conn)));
    let cleanup = guard.clear();
    match result {
        Ok(result) => {
            cleanup?;
            result
        }
        Err(payload) => {
            cleanup.expect("resolution SQLite progress handler must clear during unwinding");
            resume_unwind(payload)
        }
    }
}

pub(super) fn read_resolution_statement<T>(
    conn: &Connection,
    cancellation: &CancellationToken,
    job: impl FnOnce(&Connection) -> Result<Option<T>>,
) -> Result<Option<T>> {
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    match with_resolution_read_progress_handler(conn, cancellation, job) {
        Err(error) if error.is_sqlite_interrupted() && cancellation.is_cancelled() => Ok(None),
        Err(error) => Err(error),
        Ok(_) if cancellation.is_cancelled() => Ok(None),
        Ok(result) => Ok(result),
    }
}

pub(super) fn json_array<T: Display>(values: impl IntoIterator<Item = T>) -> String {
    let mut out = String::from("[");
    for (position, value) in values.into_iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&value.to_string());
    }
    out.push(']');
    out
}

/// One batch of integer pairs as a JSON array of two-element arrays.
/// The caller owns the keys and drops this buffer after its queries finish.
pub(super) fn json_pair_array(pairs: impl Iterator<Item = (i64, i64)>) -> String {
    let mut out = String::from("[");
    for (position, (first, second)) in pairs.enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push('[');
        out.push_str(&first.to_string());
        out.push(',');
        out.push_str(&second.to_string());
        out.push(']');
    }
    out.push(']');
    out
}

pub(super) fn nonnegative_i64(row: &Row<'_>, column: usize, label: &str) -> Result<i64> {
    let value = row.get::<_, i64>(column)?;
    nonnegative_i64_value(value, label)
}

pub(super) fn nonnegative_i64_value(value: i64, label: &str) -> Result<i64> {
    if value < 0 {
        return Err(StoreError::new(format!(
            "{label} cannot be negative: {value}"
        )));
    }
    Ok(value)
}

pub(super) fn mount_ordinal(
    row: &Row<'_>,
    column: usize,
    label: &str,
) -> Result<crate::analyzer::resolution::SelectedResolutionMountOrdinal> {
    let value = nonnegative_i64(row, column, label)?;
    let value = u32::try_from(value)
        .map_err(|_| StoreError::new(format!("{label} does not fit u32: {value}")))?;
    Ok(crate::analyzer::resolution::SelectedResolutionMountOrdinal::new(value))
}

pub(super) fn require_selected_mount_record(
    record: Option<Arc<super::resolution_selection::SelectedResolutionMountRecord>>,
    ordinal: crate::analyzer::resolution::SelectedResolutionMountOrdinal,
    reader: &str,
) -> Result<Arc<super::resolution_selection::SelectedResolutionMountRecord>> {
    record.ok_or_else(|| {
        StoreError::new(format!(
            "selected {reader} row names unknown mount ordinal {}",
            ordinal.get()
        ))
    })
}

pub(super) enum EndpointLookupShape<'a, T> {
    Every,
    Unkeyed,
    Fixed(&'a T),
}

pub(super) fn endpoint_lookup_shape<T>(
    first_fixed: Option<&T>,
    has_open_tail: bool,
) -> EndpointLookupShape<'_, T> {
    match first_fixed {
        Some(symbol) => EndpointLookupShape::Fixed(symbol),
        None if has_open_tail => EndpointLookupShape::Every,
        None => EndpointLookupShape::Unkeyed,
    }
}

pub(super) fn require_active_resolution_epoch(
    conn: &Connection,
    storage_language: &str,
    expected_epoch: &str,
) -> Result<()> {
    let active_epoch = conn
        .query_row(
            "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang = ?1",
            [storage_language],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if active_epoch.as_deref() != Some(expected_epoch) {
        return Err(StoreError::stale_resolution(format!(
            "stale resolution producer epoch for {storage_language}: prepared {expected_epoch:?}, active {active_epoch:?}"
        )));
    }
    Ok(())
}

fn validate_reference_execution_contexts(conn: &Connection, blob_id: i64) -> Result<()> {
    // Anonymous containment is deferred until a consumer needs it.
    let invalid: bool = conn.query_row(
            "SELECT EXISTS(
               SELECT 1 FROM resolution_sites AS site
               LEFT JOIN resolution_reference_execution_contexts AS context
                 ON context.blob_id = site.blob_id AND context.site = site.site
               WHERE site.blob_id = ?1 AND site.role = 0 AND site.start_byte IS NOT NULL
                 AND context.site IS NULL
             ) OR EXISTS(
               SELECT 1 FROM resolution_reference_execution_contexts AS context
               LEFT JOIN resolution_sites AS site
                 ON site.blob_id = context.blob_id AND site.site = context.site
               WHERE context.blob_id = ?1 AND
                 (site.role IS NOT 0 OR site.start_byte IS NULL
                  OR (context.procedure_kind IN ('method', 'constructor') AND
                      (context.callable_site IS NULL OR context.callable_site IS NOT site.owner))
                  OR (context.procedure_kind IN ('lambda', 'initializer') AND
                      context.callable_site IS NOT NULL)
                  OR (context.disposition = 'non_executable' AND
                      site.site_kind IN (?2, ?3)))
             )",
            params![
                blob_id,
                resolution_rows::site_kind_code(brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::Call),
                resolution_rows::site_kind_code(brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ConstructorReference),
            ],
            |row| row.get(0),
        )?;
    if invalid {
        return Err(StoreError::corrupt(format!(
            "Java reference execution contexts fail coverage, frame, or invocation seal for blob {blob_id}"
        )));
    }
    Ok(())
}

pub(super) fn insert_prepared_bundle_tx(
    tx: &Transaction<'_>,
    blob_id: i64,
    storage_language: &str,
    bundle: &PreparedResolutionBundle,
    interner: &mut IdentityInterner,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let _owner = super::sealed_families::Scope::new(tx, super::sealed_families::Owner::Resolution);
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    super::sealed_families::prepare_cached(tx, "DELETE FROM surface_sets WHERE blob_id=?1")?
        .execute([blob_id])?;
    let count_columns = RESOLUTION_MANIFEST_COUNT_COLUMNS.join(", ");
    let value_count = 5 + RESOLUTION_MANIFEST_COUNT_COLUMNS.len() + 2;
    let placeholders = (1..=value_count)
        .map(|position| format!("?{position}"))
        .collect::<Vec<_>>()
        .join(", ");
    let manifest_sql = format!(
        "INSERT INTO resolution_fragment_interiors(
           blob_id, lang, semantic_language, producer_epoch, interior_digest,
           {count_columns}, logical_rows, payload_bytes, publication_state
         ) VALUES({placeholders}, 'building')"
    );
    let mut manifest_values = Vec::with_capacity(value_count);
    manifest_values.push(PreparedResolutionValue::Integer(blob_id));
    manifest_values.push(storage_language.into());
    manifest_values.push(bundle.semantic_language.config_label().into());
    manifest_values.push(bundle.producer_epoch.into());
    manifest_values.push(bundle.interior_digest.into());
    for count in bundle.family_counts {
        manifest_values.push(PreparedResolutionValue::Integer(usize_to_i64(count)?));
    }
    manifest_values.push(PreparedResolutionValue::Integer(usize_to_i64(
        bundle.logical_rows,
    )?));
    manifest_values.push(PreparedResolutionValue::Integer(usize_to_i64(
        bundle.payload_bytes,
    )?));
    assert_eq!(manifest_values.len(), value_count);
    super::sealed_families::prepare_cached(tx, &manifest_sql)?
        .execute(params_from_iter(&manifest_values))?;

    if !interner.intern_bundle_identities(tx, bundle, cancellation)? {
        return Ok(false);
    }
    for (spec, rows) in PreparedResolutionBundleRows::family_specs()
        .into_iter()
        .zip(bundle.rows.families())
    {
        // Boundary validation needs the canonical template's type-body row,
        // which is published with the typed families below (including locals
        // that have no definition/unit crosswalk).
        if spec.name == "declaration_access_boundaries" {
            continue;
        }
        if let Some(digest_column) = interned_identity_column(spec.name) {
            if !insert_interned_header_family(
                tx,
                blob_id,
                spec,
                digest_column,
                rows,
                interner,
                cancellation,
            )? {
                return Ok(false);
            }
            continue;
        }
        if !insert_resolution_family(tx, blob_id, spec, rows, cancellation)? {
            return Ok(false);
        }
    }
    if cancellation.is_cancelled() {
        return Ok(false);
    }
    let mut path_key_bytes = 0usize;
    if !insert_row_families(
        tx,
        blob_id,
        bundle,
        interner,
        &mut path_key_bytes,
        cancellation,
    )? {
        return Ok(false);
    }
    if !insert_gap_rows(tx, blob_id, bundle, interner, cancellation)? {
        return Ok(false);
    }
    if !insert_typed_fact_rows(tx, blob_id, bundle, interner, cancellation)? {
        return Ok(false);
    }
    let boundary_spec = PreparedResolutionBundleRows::family_specs()
        [ResolutionManifestFamilyIndex::declaration_access_boundaries as usize];
    if !insert_resolution_family(
        tx,
        blob_id,
        boundary_spec,
        &bundle.rows.declaration_access_boundaries,
        cancellation,
    )? {
        return Ok(false);
    }
    if reference_execution_context_capability(bundle.semantic_language) {
        validate_reference_execution_contexts(tx, blob_id)?;
    }
    let Some(payload_bytes) = complete_publication_payload_bytes(
        tx,
        blob_id,
        storage_language,
        bundle,
        path_key_bytes,
        cancellation,
    )?
    else {
        return Ok(false);
    };
    #[cfg(debug_assertions)]
    {
        let expected: i64 = tx
            .prepare_cached(resolution_manifest::COMPLETE_PUBLICATION_PAYLOAD_BYTES_SQL)?
            .query_row([blob_id], |row| row.get(0))?;
        assert_eq!(
            payload_bytes, expected,
            "resolution payload bytes for blob {blob_id}"
        );
    }
    super::sealed_families::prepare_cached(
        tx,
        "UPDATE resolution_fragment_interiors SET payload_bytes = ?2 WHERE blob_id = ?1",
    )?
    .execute(params![blob_id, payload_bytes])?;
    crate::cache_db::seal_validation::validate_resolution_fragment_seal(tx, blob_id)?;
    if crate::cache_db::seal_validates(blob_id) {
        let actual = tx
            .prepare_cached(resolution_manifest::COMPLETE_PUBLICATION_COUNTS_SQL)?
            .query_row([blob_id], |row| {
                (0..bundle.family_counts.len())
                    .map(|index| row.get::<_, usize>(index))
                    .collect::<rusqlite::Result<Vec<_>>>()
            })?;
        for (index, (actual, expected)) in
            actual.iter().zip(bundle.family_counts.iter()).enumerate()
        {
            if actual != expected {
                return Err(StoreError::corrupt(format!(
                    "complete resolution family {} count mismatch: expected {expected}, actual {actual}",
                    RESOLUTION_MANIFEST_COUNT_COLUMNS[index]
                )));
            }
        }
    }
    super::publication::seal(tx, "resolution_fragment_interiors", "blob_id", blob_id, &[])?;
    Ok(true)
}

/// Plain byte columns in COMPLETE_PUBLICATION_PAYLOAD_BYTES_SQL, indexed in
/// the prepared family (without blob_id). JSONB columns are measured after
/// encoding; digests replaced by interned integers are deliberately absent.
fn plain_payload_columns(family: &str) -> &'static [usize] {
    match family {
        "root_imports" => &[2, 4, 5],
        "root_import_segments" => &[2],
        "root_import_demands" => &[2, 3, 5],
        "semantic_catalog" => &[1, 6],
        "node_catalog" => &[1],
        "package_references" => &[6],
        "package_members" => &[5],
        "go_package_imports" => &[6],
        "path_endpoint_headers" => &[0],
        "path_terminal_headers" => &[0],
        "root_route_segments" => &[2, 3],
        "rust_reverse_gap_candidates" => &[1, 2],
        "semantic_sites" => &[1, 2],
        "additional_definition_namespaces" => &[1, 2],
        "definition_unit_crosswalks" => &[2],
        "declaration_visibility_properties" => &[1],
        "declaration_access_boundaries" => &[2],
        "member_scope_properties" => &[2, 3, 4],
        "member_owner_properties" => &[3, 4, 5, 6],
        "structural_trait_impls" => &[1],
        "trait_implementations" => &[1, 3, 4],
        "inherent_implementations" => &[2, 3],
        "call_arguments" => &[4],
        "named_argument_labels" => &[2],
        "callable_parameter_semantics" => &[4],
        "import_selectors" => &[1, 2, 3],
        "invocation_roles" => &[1],
        "jvm_aliases" => &[2, 3, 6],
        "jvm_alias_owner_segments" => &[2],
        "package_route_segments" => &[2],
        "singleton_relations" => &[2],
        "reference_execution_contexts" => &[1, 2],
        _ => &[],
    }
}

fn complete_publication_payload_bytes(
    tx: &Transaction<'_>,
    blob_id: i64,
    storage_language: &str,
    bundle: &PreparedResolutionBundle,
    path_key_bytes: usize,
    cancellation: &CancellationToken,
) -> Result<Option<i64>> {
    let mut bytes = storage_language.len()
        + bundle.semantic_language.config_label().len()
        + bundle.producer_epoch.len()
        + bundle.interior_digest.len()
        + bundle.capsule_payload_bytes
        + path_key_bytes;
    for (spec, rows) in PreparedResolutionBundleRows::family_specs()
        .into_iter()
        .zip(bundle.rows.families())
    {
        let columns = plain_payload_columns(spec.name);
        for row in rows {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            for &column in columns {
                bytes += row.values[column].payload_bytes();
            }
        }
    }
    for row in &bundle.typed_fact_rows.type_productions {
        bytes += row.length_token.as_ref().map_or(0, String::len);
    }
    for row in &bundle.typed_fact_rows.intrinsic_seeds {
        bytes += row.spelling.len();
    }
    let present = |rows: &[PreparedResolutionRow], cols: &[usize]| {
        rows.iter().any(|row| {
            cols.iter()
                .any(|&col| !matches!(row.values[col], PreparedResolutionValue::Null))
        })
    };
    let typed = &bundle.typed_fact_rows;
    // Every query measures only JSONB, never unrelated scalar columns. Empty
    // or all-NULL JSONB families issue no statement.
    let jsonb = [
        (
            present(&bundle.rows.rust_reference_contexts, &[5]),
            "SELECT COALESCE(SUM(COALESCE(length(cfg_condition),0)),0) FROM resolution_rust_reference_contexts WHERE blob_id=?1",
        ),
        (
            present(&bundle.rows.rust_declaration_authorities, &[3, 6]),
            "SELECT COALESCE(SUM(COALESCE(length(visibility),0)+COALESCE(length(cfg_condition),0)),0) FROM resolution_rust_declaration_authorities WHERE blob_id=?1",
        ),
        (
            present(&bundle.rows.reference_package_contexts, &[1]),
            "SELECT COALESCE(SUM(length(prefixes)),0) FROM resolution_reference_package_contexts WHERE blob_id=?1",
        ),
        (
            !bundle.path_rows.rows.is_empty(),
            "SELECT COALESCE(SUM(length(body)),0) FROM resolution_paths WHERE blob_id=?1",
        ),
        (
            typed.type_transfers.iter().any(|r| r.completion.is_some()),
            "SELECT COALESCE(SUM(COALESCE(length(completion),0)),0) FROM resolution_type_transfers WHERE blob_id=?1",
        ),
        (
            !typed.intrinsic_seeds.is_empty(),
            "SELECT COALESCE(SUM(COALESCE(length(possible_values),0)+COALESCE(length(completion),0)),0) FROM resolution_intrinsic_seeds WHERE blob_id=?1",
        ),
        (
            !typed.deferred_member_owners.is_empty(),
            "SELECT COALESCE(SUM(length(body)),0) FROM resolution_deferred_member_owners WHERE blob_id=?1",
        ),
        (
            !typed.call_obligations.is_empty(),
            "SELECT COALESCE(SUM(COALESCE(length(argument_slots),0)+COALESCE(length(type_argument_slots),0)+COALESCE(length(eligible_rules),0)+COALESCE(length(completion),0)),0) FROM resolution_call_obligations WHERE blob_id=?1",
        ),
        (
            !typed.callable_signatures.is_empty(),
            "SELECT COALESCE(SUM(length(body)),0) FROM resolution_callable_signatures WHERE blob_id=?1",
        ),
    ];
    let mut total = usize_to_i64(bytes)?;
    for (has_values, sql) in jsonb {
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        if has_values {
            total += tx
                .prepare_cached(sql)?
                .query_row([blob_id], |row| row.get::<_, i64>(0))?;
        }
    }
    Ok(Some(total))
}

/// Write the blob's `resolution_paths` and `resolution_sites` using the
/// shared lookup identities already interned by the transaction (milestone
/// 6's checkpoint, lane PK; the sites are port block 2, lane CM).
///
/// Interning is what makes this a write-time job rather than a preparation
/// job: a shared name's id is a store fact, so the prepared body carries slots
/// and this renders them once the ids exist. Every recipe is interned before
/// any path is written, because a path body may name a recipe the identity
/// table has not seen and the foreign key on the lead columns is immediate.
///
/// Index time is the checkpoint's placement, not the design's: milestone 7
/// moves it to first demand.
fn insert_row_families(
    tx: &Transaction<'_>,
    blob_id: i64,
    bundle: &PreparedResolutionBundle,
    interner: &mut IdentityInterner,
    path_key_bytes: &mut usize,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let mut shared_ids = Vec::with_capacity(bundle.path_rows.shared.len());
    for digest in &bundle.path_rows.shared {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        shared_ids.push(interner.intern(tx, digest)?);
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT INTO resolution_sites(
           blob_id, site, role, namespace, site_kind, start_byte, end_byte,
           unqualified, owner, receiver_origin, go_spelling_namespace, go_definition_namespaces, go_package_qualifier, prefix
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        bundle.site_rows.iter().map(|row| (
            blob_id,
            row.site,
            row.role,
            row.namespace,
            row.site_kind,
            row.start_byte,
            row.end_byte,
            row.unqualified,
            row.owner,
            row.receiver_origin,
            row.go_spelling_namespace,
            row.go_definition_namespaces,
            row.go_package_qualifier,
            row.prefix,
        )),
        cancellation,
    )? {
        return Ok(false);
    }
    let shared_id = |slot: Option<u32>| {
        slot.map(|slot| shared_ids[usize::try_from(slot).expect("a slot fits usize")])
    };
    if !super::row_batch::insert_typed_rows_iter_bounded(
        tx,
        "INSERT INTO resolution_paths(
           blob_id, path, start_node, start_lead_local, start_lead_identity,
           start_lead_scoped, end_node, end_lead_local, end_lead_identity,
           end_lead_scoped, root_terminal, body, end_fixed_key, end_open_tail,
           activation_ordinal
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, jsonb(?), ?, ?, ?)",
        super::WRITER_JSON_ARRAY_BATCH_TARGET_BYTES,
        |row| row.11.len() + row.12.as_ref().map_or(0, String::len),
        bundle.path_rows.rows.iter().map(|row| {
            let root = row.root_endpoint.as_ref().map(|endpoint| {
                let mut key = resolution_rows::RootKeyBuilder::default();
                for (symbol, scoped) in &endpoint.symbols {
                    match symbol {
                        resolution_rows::PathBodyToken::Int(local) => {
                            key.push(Some(*local), None, *scoped)
                        }
                        resolution_rows::PathBodyToken::Shared(slot) => {
                            key.push(None, shared_id(Some(*slot)), *scoped)
                        }
                        other => unreachable!("a root symbol is an identity, not {other:?}"),
                    }
                }
                (key.finish().0, i64::from(endpoint.open_tail))
            });
            debug_assert_eq!(root.is_some(), row.end_node == -1);
            let (root_key, root_tail) = root.unzip();
            *path_key_bytes += root_key.as_ref().map_or(0, String::len);
            (
                blob_id,
                row.path,
                row.start_node,
                row.start_lead_local,
                shared_id(row.start_lead_shared),
                i64::from(row.start_lead_scoped),
                row.end_node,
                row.end_lead_local,
                shared_id(row.end_lead_shared),
                i64::from(row.end_lead_scoped),
                shared_id(row.root_terminal),
                resolution_rows::render_path_body(&row.body, &shared_ids),
                root_key,
                root_tail,
                row.root_import_activation.map(i64::from),
            )
        }),
        cancellation,
    )? {
        return Ok(false);
    }
    Ok(true)
}

/// Write the blob's `resolution_gaps` and `resolution_gap_reasons` rows
/// (milestone 6, port block 3, lane GR).
///
/// One row per lowering coverage gap and one per distinct reason. The lookup
/// a candidate branch is keyed on is a shared name, so it is interned here for
/// the same reason a path body's symbols are: the id is a store fact the
/// per-blob producer cannot know. `0` is the stored "every lookup".
///
/// Index time is the placement the candidate gap headers already had, so the
/// unconditional read still answers without opening a blob; milestone 7 moves
/// the rest of a blob's gaps to first demand.
fn insert_gap_rows(
    tx: &Transaction<'_>,
    blob_id: i64,
    bundle: &PreparedResolutionBundle,
    interner: &mut IdentityInterner,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let mut lookup_ids = Vec::with_capacity(bundle.gap_rows.shared.len());
    for digest in &bundle.gap_rows.shared {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        lookup_ids.push(interner.intern(tx, digest)?);
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT INTO resolution_gap_reasons(blob_id, reason, site, origin) VALUES",
        "(?, ?, ?, ?)",
        bundle
            .gap_rows
            .reasons
            .iter()
            .map(|row| (blob_id, row.reason, row.site, row.origin)),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT INTO resolution_gaps(blob_id, covers, subject, lookup, gap, reason) VALUES",
        "(?, ?, ?, ?, ?, ?)",
        bundle.gap_rows.rows.iter().map(|row| {
            (
                blob_id,
                row.covers,
                row.subject,
                row.lookup.map_or(0, |slot| {
                    lookup_ids[usize::try_from(slot).expect("a slot fits usize")]
                }),
                row.gap,
                row.reason,
            )
        }),
        cancellation,
    )? {
        return Ok(false);
    }
    Ok(true)
}

/// Write the blob's typed-fact rows (milestone 6 port block 4, lane TF).
///
/// Every shared name a typed row names is interned first, for the same reason
/// the path rows intern theirs: the foreign key on a lookup column is
/// immediate, and a name's id is a store fact the per-blob producer cannot
/// know. `insert_path_rows` has already interned the blob's whole catalog, so
/// these lookups find their ids without inserting anything; the call is kept
/// because the two row sets are independent of each other's placement.
///
/// Index time is the checkpoint's placement, not the design's: milestone 7
/// moves it to first demand with everything else.
fn insert_typed_fact_rows(
    tx: &Transaction<'_>,
    blob_id: i64,
    bundle: &PreparedResolutionBundle,
    interner: &mut IdentityInterner,
    cancellation: &CancellationToken,
) -> Result<bool> {
    let rows = &bundle.typed_fact_rows;
    let mut shared_ids = Vec::with_capacity(rows.shared.len());
    for digest in &rows.shared {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        shared_ids.push(interner.intern(tx, digest)?);
    }
    let shared_id = |slot: u32| shared_ids[usize::try_from(slot).expect("a slot fits usize")];
    let body = |tokens: &[resolution_rows::PathBodyToken]| {
        resolution_rows::render_path_body(tokens, &shared_ids)
    };
    let optional_body = |tokens: &Option<Vec<resolution_rows::PathBodyToken>>| {
        tokens.as_ref().map(|tokens| body(tokens))
    };

    if !super::row_batch::insert_typed_rows_iter(
        tx,
        "INSERT INTO resolution_type_frontiers(blob_id, slot, role, identity_reference) VALUES",
        "(?, ?, ?, ?)",
        rows.type_frontiers
            .iter()
            .map(|row| (blob_id, row.slot, row.role, row.identity_reference)),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_type_transfers(blob_id, source_slot, rule, target_slot, kind, indirection_delta, reference_indirection_delta, mutable_references, value_transform, completion) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, jsonb(?))",
        &rows
            .type_transfers
            .iter()
            .map(|row| {
                let (depth, references, mutable) = typed_rows::encode_change(row.change);
                (
                    blob_id,
                    row.source_slot,
                    row.rule,
                    row.target_slot,
                    row.kind,
                    depth,
                    references,
                    mutable,
                    row.value_transform,
                    optional_body(&row.completion),
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_binary_operations(blob_id, output_slot, left_slot, right_slot, operator) VALUES",
        "(?, ?, ?, ?, ?)",
        &rows
            .binary_operations
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.output_slot,
                    row.left_slot,
                    row.right_slot,
                    row.operator,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_type_productions(blob_id, output_slot, constructor, length_token, element_slot) VALUES",
        "(?, ?, ?, ?, ?)",
        &rows
            .type_productions
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.output_slot,
                    row.constructor,
                    &row.length_token,
                    row.element_slot,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_type_components(
           blob_id, container_slot, constructor, kind, component_slot
         ) VALUES",
        "(?, ?, ?, ?, ?)",
        &rows
            .type_components
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.container_slot,
                    row.constructor,
                    row.kind,
                    row.component_slot,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_type_arguments(
           blob_id, application_slot, ordinal, argument_slot, indirection_delta,
           reference_indirection_delta, mutable_references
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?)",
        &rows
            .type_arguments
            .iter()
            .map(|row| {
                let (depth, references, mutable) = typed_rows::encode_layers(row.layers);
                (
                    blob_id,
                    row.application_slot,
                    row.ordinal,
                    row.argument_slot,
                    depth,
                    references,
                    mutable,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_declared_type_arguments(
           blob_id, owner_slot, ordinal, argument_slot
         ) VALUES",
        "(?, ?, ?, ?)",
        &rows
            .declared_type_arguments
            .iter()
            .map(|row| (blob_id, row.owner_slot, row.ordinal, row.argument_slot))
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_underlying_types(blob_id, definition, slot) VALUES",
        "(?, ?, ?)",
        &rows
            .underlying_types
            .iter()
            .map(|row| (blob_id, row.definition, row.slot))
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_generic_type_alias_parameters(
           blob_id, alias_definition, ordinal, parameter_definition, target_slot,
           indirection_delta, reference_indirection_delta, mutable_references
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?)",
        &rows
            .generic_type_alias_parameters
            .iter()
            .map(|row| {
                let (depth, references, mutable) = typed_rows::encode_layers(row.layers);
                (
                    blob_id,
                    row.alias_definition,
                    row.ordinal,
                    row.parameter_definition,
                    row.target_slot,
                    depth,
                    references,
                    mutable,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_generic_formal_defaults(
           blob_id, owner_definition, ordinal, default_slot
         ) VALUES",
        "(?, ?, ?, ?)",
        &rows
            .generic_formal_defaults
            .iter()
            .map(|row| (blob_id, row.owner_definition, row.ordinal, row.default_slot))
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }

    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_generic_formals(
           blob_id, owner_definition, ordinal, parameter_definition
         ) VALUES",
        "(?, ?, ?, ?)",
        &rows
            .generic_formals
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.owner_definition,
                    row.ordinal,
                    row.parameter_definition,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_intrinsic_seeds(
           blob_id, slot, kind, spelling, possible_values, completion
         ) VALUES",
        "(?, ?, ?, ?, jsonb(?), jsonb(?))",
        &rows
            .intrinsic_seeds
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.slot,
                    row.kind,
                    &row.spelling,
                    body(&row.possible_values),
                    optional_body(&row.completion),
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_intrinsic_seed_identities(blob_id, identity_id, slot) VALUES",
        "(?, ?, ?)",
        &rows
            .intrinsic_seed_identities
            .iter()
            .map(|row| (blob_id, shared_id(row.identity), row.slot))
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_binding_projections(blob_id, reference, output_slot, kind) VALUES",
        "(?, ?, ?, ?)",
        &rows
            .binding_projections
            .iter()
            .map(|row| (blob_id, row.reference, row.output_slot, row.kind))
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_qualified_routes(blob_id, reference, precedence_ordinal, qualifier_slot, lookup, source_lookup, namespace, projection_output_slot, projection_kind, coarse_gap_reason, open_member_surface) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &rows
            .qualified_routes
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.reference,
                    row.precedence_ordinal,
                    row.qualifier_slot,
                    shared_id(row.lookup),
                    shared_id(row.source_lookup),
                    row.namespace,
                    row.projection_output_slot,
                    row.projection_kind,
                    row.coarse_gap_reason,
                    row.open_member_surface,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_declaration_types(blob_id, definition, role, slot) VALUES",
        "(?, ?, ?, ?)",
        &rows
            .declaration_types
            .iter()
            .map(|row| (blob_id, row.definition, row.role, row.slot))
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_deferred_member_owners(blob_id, definition, seq, lookup, body) VALUES",
        "(?, ?, ?, ?, jsonb(?))",
        &rows
            .deferred_member_owners
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.definition,
                    row.seq,
                    shared_id(row.lookup),
                    body(&row.body),
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_construction_requirements(
           blob_id, definition, required_owner_definition, kind
         ) VALUES",
        "(?, ?, ?, ?)",
        &rows
            .construction_requirements
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.definition,
                    row.required_owner_definition,
                    row.kind,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_supertypes(blob_id, definition, reference, frontier, kind, parent_ordinal) VALUES",
        "(?, ?, ?, ?, ?, ?)",
        &rows
            .supertypes
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.definition,
                    row.reference,
                    row.frontier,
                    row.kind,
                    row.parent_ordinal,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_definition_property_gaps(
           blob_id, definition, seq, kind, frontier, reason, site
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?)",
        &rows
            .definition_property_gaps
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.definition,
                    row.seq,
                    row.kind,
                    row.frontier,
                    row.reason,
                    row.site,
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_call_obligations(
           blob_id, callee_reference, call, receiver_slot, result_slot,
           explicit_type_argument_count, applicability_reason, argument_slots,
           type_argument_slots, eligible_rules, completion
         ) VALUES",
        "(?, ?, ?, ?, ?, ?, ?, jsonb(?), jsonb(?), jsonb(?), jsonb(?))",
        &rows
            .call_obligations
            .iter()
            .map(|row| {
                (
                    blob_id,
                    row.callee_reference,
                    row.call,
                    row.receiver_slot,
                    row.result_slot,
                    row.explicit_type_argument_count,
                    row.applicability_reason,
                    body(&row.argument_slots),
                    body(&row.type_argument_slots),
                    body(&row.eligible_rules),
                    optional_body(&row.completion),
                )
            })
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_callable_parameter_owners(blob_id, parameter_definition, signature_definition) VALUES",
        "(?, ?, ?)",
        &rows
            .callable_parameter_owners
            .iter()
            .map(|row| (blob_id, row.parameter_definition, row.signature_definition))
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    if !super::row_batch::insert_typed_rows(
        tx,
        "INSERT INTO resolution_callable_signatures(blob_id, definition, body) VALUES",
        "(?, ?, jsonb(?))",
        &rows
            .callable_signatures
            .iter()
            .map(|row| (blob_id, row.definition, body(&row.body)))
            .collect::<Vec<_>>(),
        cancellation,
    )? {
        return Ok(false);
    }
    Ok(!cancellation.is_cancelled())
}

/// The tier-1 discovery families reference a shared identity by integer. The
/// prepared row carries the 32-byte digest, because interning is a store fact
/// that the per-blob producer cannot know; this names the column the writer
/// replaces with the interned id.
const fn interned_identity_column(family: &str) -> Option<usize> {
    match family.as_bytes() {
        b"path_endpoint_headers"
        | b"path_terminal_headers"
        | b"reference_lookup_identities"
        | b"typed_fact_lookups" => Some(1),
        b"semantic_catalog" => Some(2),
        b"node_catalog" => Some(5),
        _ => None,
    }
}

/// The shared identities one publication transaction names, each read from the store
/// once. The identity table is workspace-wide and immutable: a digest keeps
/// its id for the life of the cache, so the first read is the authority for
/// every later cell, path body, gap or typed row of the bundle that names the
/// same digest. The map is dropped with the transaction, including rollback.
#[derive(Default)]
pub(super) struct IdentityInterner {
    ids: HashMap<[u8; 32], i64>,
    /// Names whose lookup recipe is filled: in the store when the name was
    /// read, or by a recipe row of this bundle.
    recipes_filled: HashSet<[u8; 32]>,
}

impl IdentityInterner {
    /// Resolve the bundle's names once per transaction, filling new recipes in
    /// their first INSERT rather than writing an empty row and updating it.
    fn intern_bundle_identities(
        &mut self,
        tx: &Transaction<'_>,
        bundle: &PreparedResolutionBundle,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let mut recipes = HashMap::default();
        for recipe in &bundle.recipe_rows {
            recipes.entry(&recipe.identity_digest).or_insert(recipe);
        }
        let mut seen = HashSet::default();
        let mut unseen = Vec::new();
        for digest in bundle
            .shared_name_digests
            .iter()
            .chain(bundle.recipe_rows.iter().map(|r| &r.identity_digest))
        {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            if !self.ids.contains_key(digest) && seen.insert(*digest) {
                unseen.push(*digest);
            }
        }
        let mut rest = unseen.as_slice();
        for width in super::row_batch::ROWS_PER_STATEMENT {
            if rest.len() < width {
                continue;
            }
            let sql = format!(
                "SELECT identity_digest,id,semantic_language IS NOT NULL FROM resolution_identities WHERE identity_digest IN ({})",
                vec!["?"; width].join(",")
            );
            let mut statement = tx.prepare_cached(&sql)?;
            while rest.len() >= width {
                if cancellation.is_cancelled() {
                    return Ok(false);
                }
                let (chunk, tail) = rest.split_at(width);
                rest = tail;
                let found = statement.query_map(params_from_iter(chunk.iter()), |row| {
                    Ok((
                        row.get::<_, [u8; 32]>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, bool>(2)?,
                    ))
                })?;
                for row in found {
                    let (digest, id, filled) = row?;
                    self.ids.insert(digest, id);
                    if filled {
                        self.recipes_filled.insert(digest);
                    }
                }
            }
        }
        unseen.retain(|digest| !self.ids.contains_key(digest));
        let mut rest = unseen.as_slice();
        for width in super::row_batch::ROWS_PER_STATEMENT {
            if rest.len() < width {
                continue;
            }
            let sql = format!(
                "INSERT INTO resolution_identities(identity_digest,semantic_language,namespace,spelling) VALUES {} RETURNING identity_digest,id",
                vec!["(?,?,?,?)"; width].join(",")
            );
            let mut statement = tx.prepare_cached(&sql)?;
            while rest.len() >= width {
                if cancellation.is_cancelled() {
                    return Ok(false);
                }
                let (chunk, tail) = rest.split_at(width);
                rest = tail;
                let rows = chunk
                    .iter()
                    .map(|digest| {
                        let recipe = recipes.get(digest);
                        (
                            digest,
                            recipe.map(|r| r.semantic_language),
                            recipe.map(|r| r.namespace),
                            recipe.map(|r| r.spelling.as_str()),
                        )
                    })
                    .collect::<Vec<_>>();
                let mut values = Vec::with_capacity(width * 4);
                for row in &rows {
                    super::row_batch::RowBindings::append_values(row, &mut values);
                }
                let inserted = statement.query_map(params_from_iter(values), |row| {
                    Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, i64>(1)?))
                })?;
                for row in inserted {
                    let (digest, id) = row?;
                    self.ids.insert(digest, id);
                    if recipes.contains_key(&digest) {
                        self.recipes_filled.insert(digest);
                    }
                }
            }
        }
        let mut update = None;
        for recipe in &bundle.recipe_rows {
            if cancellation.is_cancelled() {
                return Ok(false);
            }
            if self.recipes_filled.insert(recipe.identity_digest) {
                let stmt = match update.as_mut() {
                    Some(stmt) => stmt,
                    None => update.insert(tx.prepare_cached(
                        "UPDATE resolution_identities
                         SET semantic_language = ?2, namespace = ?3, spelling = ?4
                         WHERE id = ?1 AND semantic_language IS NULL",
                    )?),
                };
                stmt.execute(params![
                    self.ids[&recipe.identity_digest],
                    recipe.semantic_language,
                    recipe.namespace,
                    recipe.spelling
                ])?;
            }
        }
        Ok(true)
    }

    fn intern(&mut self, tx: &Transaction<'_>, digest: &[u8; 32]) -> Result<i64> {
        if let Some(id) = self.ids.get(digest) {
            return Ok(*id);
        }
        let stored = tx
            .prepare_cached(
                "SELECT id, semantic_language IS NOT NULL
                 FROM resolution_identities WHERE identity_digest = ?1",
            )?
            .query_row([digest.as_slice()], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
            })
            .optional()?;
        let id = match stored {
            Some((id, recipe_filled)) => {
                if recipe_filled {
                    self.recipes_filled.insert(*digest);
                }
                id
            }
            None => tx
                .prepare_cached(
                    "INSERT INTO resolution_identities(identity_digest) VALUES(?1) RETURNING id",
                )?
                .query_row([digest.as_slice()], |row| row.get::<_, i64>(0))?,
        };
        self.ids.insert(*digest, id);
        Ok(id)
    }
}

/// Intern one shared identity digest and return its id, for tests that
/// publish names without a bundle.
#[cfg(test)]
fn intern_resolution_identity(tx: &Transaction<'_>, digest: &[u8; 32]) -> Result<i64> {
    IdentityInterner::default().intern(tx, digest)
}

fn insert_interned_header_family(
    tx: &Transaction<'_>,
    blob_id: i64,
    spec: ResolutionFamilySpec,
    digest_column: usize,
    rows: &[PreparedResolutionRow],
    interner: &mut IdentityInterner,
    cancellation: &CancellationToken,
) -> Result<bool> {
    if rows.is_empty() {
        return Ok(!cancellation.is_cancelled());
    }
    let mut identities = Vec::with_capacity(rows.len());
    for row in rows {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        identities.push(match &row.values[digest_column] {
            PreparedResolutionValue::Digest(digest) => Some(interner.intern(tx, digest)?),
            PreparedResolutionValue::Null => None,
            other => panic!("{} identity column holds {other:?}", spec.name),
        });
    }
    let row_sql = format!("({})", vec!["?"; spec.arity + 1].join(", "));
    let mut values = Vec::<&dyn ToSql>::with_capacity(rows.len() * (spec.arity + 1));
    for (row, identity) in rows.iter().zip(&identities) {
        values.push(&blob_id);
        for (position, value) in row.values.iter().enumerate() {
            if position == digest_column {
                values.push(identity);
            } else {
                values.push(value);
            }
        }
    }
    Ok(super::row_batch::insert_rows(
        tx,
        &format!(
            "INSERT INTO {}(blob_id, {}) VALUES",
            spec.table, spec.columns
        ),
        &row_sql,
        spec.arity + 1,
        &values,
        cancellation,
    )?)
}

fn insert_resolution_family(
    tx: &Transaction<'_>,
    blob_id: i64,
    spec: ResolutionFamilySpec,
    rows: &[PreparedResolutionRow],
    cancellation: &CancellationToken,
) -> Result<bool> {
    if rows.is_empty() {
        return Ok(!cancellation.is_cancelled());
    }
    let row_sql = format!(
        "({})",
        (1..=spec.arity + 1)
            .map(|position| {
                if matches!(
                    (spec.name, position),
                    ("rust_reference_contexts", 7)
                        | ("rust_declaration_authorities", 5 | 8)
                        | ("reference_package_contexts", 3)
                ) {
                    "jsonb(?)"
                } else {
                    "?"
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut values = Vec::<&dyn ToSql>::with_capacity(rows.len() * (spec.arity + 1));
    for row in rows {
        values.push(&blob_id);
        values.extend(row.values.iter().map(|value| value as &dyn ToSql));
    }
    Ok(super::row_batch::insert_rows(
        tx,
        &format!(
            "INSERT INTO {}(blob_id, {}) VALUES",
            spec.table, spec.columns
        ),
        &row_sql,
        spec.arity + 1,
        &values,
        cancellation,
    )?)
}

#[cfg(test)]
mod tests {
    #[test]
    fn repeated_current_epochs_do_not_reserve_or_scan_authorities() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&recorded);
        let subscription = store.conn.execute(move |conn| {
            brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
                conn,
                Arc::new(move |sql| sink.lock().unwrap().push(sql.to_owned())),
            )
        });
        for language in [Language::CSharp, Language::Rust] {
            let label = language.config_label();
            store
                .ensure_resolution_producer_epoch(label, language)
                .unwrap();
        }
        recorded.lock().unwrap().clear();
        for language in [Language::CSharp, Language::Rust] {
            assert!(
                !store
                    .ensure_resolution_producer_epoch(language.config_label(), language)
                    .unwrap()
            );
        }
        let statements = recorded.lock().unwrap();
        assert!(
            statements
                .iter()
                .any(|sql| sql.contains("resolution_producer_epochs")),
            "the repeated checks must execute: {statements:?}"
        );
        for sql in statements.iter() {
            assert!(
                !sql.to_ascii_uppercase().contains("BEGIN IMMEDIATE")
                    && !sql.contains("csharp_using_publications")
                    && !sql.contains("csharp_global_using_extent")
                    && !sql.contains("rust_placement_root_route_seals"),
                "unexpected repeated-check SQL: {statements:?}"
            );
        }
        drop(statements);
        drop(subscription);
    }

    #[test]
    fn persistent_handles_share_and_fixture_clears_epoch_reconciliation() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("cache.db");
        let first = AnalyzerStore::open_persistent(&db).unwrap();
        let second = AnalyzerStore::open_persistent(&db).unwrap();
        let a = first.conn.reconciled_resolution_epochs();
        let b = second.conn.reconciled_resolution_epochs();
        assert!(Arc::ptr_eq(&a, &b));
        let epoch = resolution_bundle_epoch(Language::CSharp);
        first
            .ensure_resolution_producer_epoch("csharp", Language::CSharp)
            .unwrap();
        assert!(b.is_resolution_epoch_reconciled("csharp", epoch));
        second.conn.execute_fixture(|_| ());
        assert!(!a.is_resolution_epoch_reconciled("csharp", epoch));
        assert!(
            !second
                .ensure_resolution_producer_epoch("csharp", Language::CSharp)
                .unwrap()
        );
        assert!(a.is_resolution_epoch_reconciled("csharp", epoch));
    }

    #[test]
    fn obsolete_rust_authority_plans_visit_members_per_distinct_summary() {
        use super::super::planner_statistics::pinned_plans::{explain_pin, pinned};
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        for state in PlannerStatisticsState::BOTH {
            state.install(&conn);
            for name in [
                "rust_obsolete_authorities_probe",
                "rust_obsolete_authorities_retire",
            ] {
                let plan = explain_pin(&conn, &pinned(name));
                assert_eq!(
                    plan.iter()
                        .filter(|line| line.contains("SEARCH m USING PRIMARY KEY (summary_id=?)"))
                        .count(),
                    1,
                    "{state} {name}: {plan:?}"
                );
                assert!(
                    plan.iter().any(|line| line.contains("CO-ROUTINE s")),
                    "{state} {name}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|line| line.contains("TEMP B-TREE")),
                    "{state} {name}: {plan:?}"
                );
                if name.ends_with("retire") {
                    assert!(
                        plan.iter()
                            .any(|line| line.contains("MATERIALIZE obsolete_summaries")),
                        "{state} {name}: {plan:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn unchanged_rust_epoch_retires_only_obsolete_placement_authorities() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_path_buf();
        let repo = git2::Repository::init(&root).unwrap();
        let db = root.join("cache.db");
        let store = AnalyzerStore::open_persistent(&db).unwrap();
        let epoch = resolution_bundle_epoch(Language::Rust);
        store
            .ensure_resolution_producer_epoch("rust", Language::Rust)
            .unwrap();
        store.conn.execute_fixture(move |conn| {
            conn.execute_batch("INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,printf('%040x',1),'rust',0),(2,printf('%040x',2),'rust',0);
              INSERT INTO workspace_revisions(workspace_id,lang,generation,revision) VALUES(printf('%064x',1),'rust',0,1),(printf('%064x',2),'rust',0,1);
              INSERT INTO workspace_heads(workspace_id,lang,generation,revision) VALUES(printf('%064x',1),'rust',0,1),(printf('%064x',2),'rust',0,1);
              INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,input_kind,projection_digest,valid_from) VALUES(printf('%064x',1),'rust',0,'old.rs',printf('%040x',1),'source',printf('%064x',1),1),(printf('%064x',2),'rust',0,'valid.rs',printf('%040x',2),'source',printf('%064x',2),1);
              INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(1,'rust','rust_crate',zeroblob(32),zeroblob(32),'old',zeroblob(32),1,zeroblob(32),'complete'),(2,'rust','rust_crate',CAST(printf('%032d',2) AS BLOB),CAST(printf('%032d',2) AS BLOB),'current',zeroblob(32),1,zeroblob(32),'complete');
              INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(1,0,1,'old.rs','source'),(2,0,2,'valid.rs','source');
              INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(printf('%064x',2),'rust',0,CAST(printf('%032d',2) AS BLOB),1,2);
              INSERT INTO rust_placement_root_route_publications SELECT workspace_id,lang,generation,revision,incarnation,zeroblob(32),zeroblob(32),1 FROM workspace_revision_incarnations WHERE workspace_id IN (printf('%064x',1),printf('%064x',2));
              INSERT INTO rust_placement_root_route_seals VALUES(1,'old.rs',1,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0),(2,'valid.rs',2,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0);
              INSERT INTO rust_placement_root_route_selections(workspace_id,lang,generation,unit_key,rel_path,valid_from,summary_id,blob_id,product_digest) VALUES(printf('%064x',1),'rust',0,zeroblob(32),'old.rs',1,1,1,zeroblob(32)),(printf('%064x',2),'rust',0,zeroblob(32),'valid.rs',1,2,2,zeroblob(32));")?;
            conn.execute_batch("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES(3,'rust','rust_crate',CAST(printf('%032d',3) AS BLOB),CAST(printf('%032d',3) AS BLOB),'current',zeroblob(32),1,zeroblob(32),'complete');
              INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,blob_id,rel_path,source_role) VALUES(3,0,1,'old.rs','source'),(3,1,2,'valid.rs','source');
              INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id) VALUES(printf('%064x',1),'rust',0,CAST(printf('%032d',3) AS BLOB),1,3);
              INSERT INTO rust_placement_root_route_seals VALUES(3,'a.rs',2,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0),(3,'b.rs',2,zeroblob(32),zeroblob(32),zeroblob(32),zeroblob(32),1,0,0,0);
              INSERT INTO rust_placement_root_route_selections(workspace_id,lang,generation,unit_key,rel_path,valid_from,summary_id,blob_id,product_digest) VALUES(printf('%064x',1),'rust',0,zeroblob(32),'a.rs',1,3,2,zeroblob(32)),(printf('%064x',1),'rust',0,zeroblob(32),'b.rs',1,3,2,zeroblob(32));")?;
            conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(1,'rust','rust','old',zeroblob(32),0,1,0,'complete'),(2,'rust','rust',?1,zeroblob(32),0,1,0,'complete')", [epoch])?;
            Ok::<_, rusqlite::Error>(())
        }).unwrap();
        assert!(
            !store
                .ensure_resolution_producer_epoch("rust", Language::Rust)
                .unwrap()
        );
        store.conn.execute(move |conn| {
            assert!(!has_obsolete_rust_authorities(conn, epoch).unwrap());
            for table in [
                "rust_placement_root_route_publications",
                "rust_placement_root_route_selections",
                "rust_placement_root_route_seals",
            ] {
                let count: i64 = conn
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                    .unwrap();
                assert_eq!(count, 1, "{table}");
            }
            assert_eq!(
                conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
                0
            );
        });
        // The version still roots its stale member until independently retired.
        store
            .conn
            .execute_fixture(|conn| {
                conn.execute(
                    "DELETE FROM resolution_unit_summary_versions WHERE summary_id=3",
                    [],
                )?;
                Ok::<_, rusqlite::Error>(())
            })
            .unwrap();
        brokk_bifrost_core::cache_gc::force_gc(&db, &repo, &root).unwrap();
        let conn = Connection::open(&db).unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors WHERE blob_id=1",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM resolution_fragment_interiors WHERE blob_id=2",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: merged payload accounting omitted folded member coverage and reason bytes"
    )]
    fn payload_accounting_matches_sql_for_every_oracle_table() {
        use resolution_rows::PathBodyToken;
        let mut conn = Connection::open_in_memory().unwrap();
        let tx = conn.transaction().unwrap();
        let mut prepared = bundle(Language::Rust, Default::default());
        let json_columns = |name: &str| -> &[usize] {
            match name {
                "rust_reference_contexts" => &[5],
                "rust_declaration_authorities" => &[3, 6],
                "reference_package_contexts" => &[1],
                _ => &[],
            }
        };
        // The SQL oracle runs against an unconstrained accounting fixture:
        // every generic column exists, but only the explicitly summed columns
        // contribute. This exercises NULL, UTF-8, raw digests and interned IDs
        // independently of language lowering and constructor invariants.
        for (spec, rows) in PreparedResolutionBundleRows::family_specs()
            .into_iter()
            .zip(prepared.rows.families_mut())
        {
            tx.execute_batch(&format!(
                "CREATE TABLE {}(blob_id INTEGER, {})",
                spec.table, spec.columns
            ))
            .unwrap();
            let mut values = vec![PreparedResolutionValue::Text("excluded".into()); spec.arity];
            for &column in plain_payload_columns(spec.name) {
                values[column] = if spec.columns.split(", ").nth(column) == Some("identity_digest")
                {
                    PreparedResolutionValue::Digest([7; 32])
                } else {
                    PreparedResolutionValue::Text("\u{e9}\u{3bb}".into())
                };
            }
            for &column in json_columns(spec.name) {
                values[column] = PreparedResolutionValue::Text("[null,\"\u{e9}\",42]".into());
            }
            if let Some(column) = interned_identity_column(spec.name) {
                values[column] = PreparedResolutionValue::Digest([9; 32]);
            }
            let stored = values
                .iter()
                .enumerate()
                .map(|(i, value)| {
                    if interned_identity_column(spec.name) == Some(i) {
                        PreparedResolutionValue::Integer(123)
                    } else {
                        value.clone()
                    }
                })
                .collect::<Vec<_>>();
            let row_sql = (0..spec.arity)
                .map(|i| {
                    if json_columns(spec.name).contains(&i) {
                        "jsonb(?)"
                    } else {
                        "?"
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            tx.execute(
                &format!("INSERT INTO {} VALUES (1,{row_sql})", spec.table),
                params_from_iter(&stored),
            )
            .unwrap();
            rows.push(PreparedResolutionRow::new(values));
            tx.execute(
                &format!(
                    "INSERT INTO {} VALUES (1,{})",
                    spec.table,
                    vec!["NULL"; spec.arity].join(",")
                ),
                [],
            )
            .unwrap();
            rows.push(PreparedResolutionRow::new(
                vec![PreparedResolutionValue::Null; spec.arity],
            ));
        }
        let body = vec![
            PathBodyToken::Open,
            PathBodyToken::Text("\u{e9}".into()),
            PathBodyToken::Null,
            PathBodyToken::Close,
        ];
        let encoded = resolution_rows::render_path_body(&body, &[]);
        prepared
            .path_rows
            .rows
            .push(resolution_rows::PreparedPathRow {
                path: 0,
                start_node: 0,
                start_lead_local: None,
                start_lead_shared: None,
                start_lead_scoped: false,
                end_node: -1,
                end_lead_local: None,
                end_lead_shared: None,
                end_lead_scoped: false,
                root_terminal: None,
                root_endpoint: None,
                body: body.clone(),
                root_import_activation: None,
            });
        let fixed_key = "[[42,null,0],[null,123,0]]";
        tx.execute_batch("CREATE TABLE resolution_paths(blob_id INTEGER,body BLOB,end_fixed_key TEXT);
            CREATE TABLE resolution_type_productions(blob_id INTEGER,length_token TEXT);
            CREATE TABLE resolution_type_transfers(blob_id INTEGER,completion BLOB);
            CREATE TABLE resolution_intrinsic_seeds(blob_id INTEGER,spelling TEXT,possible_values BLOB,completion BLOB);
            CREATE TABLE resolution_deferred_member_owners(blob_id INTEGER,body BLOB);
            CREATE TABLE resolution_call_obligations(blob_id INTEGER,argument_slots BLOB,type_argument_slots BLOB,eligible_rules BLOB,completion BLOB);
            CREATE TABLE resolution_callable_signatures(blob_id INTEGER,body BLOB);
            CREATE TABLE resolution_capsule_inputs(blob_id INTEGER,host_content_oid TEXT,definition_content_oid TEXT,producer_epoch TEXT,derivation_digest BLOB,checkpoint_digest BLOB);
            CREATE TABLE resolution_capsule_declarations(blob_id INTEGER,identifier TEXT,kind TEXT);
            CREATE TABLE resolution_fragment_interiors(blob_id INTEGER,lang TEXT,semantic_language TEXT,producer_epoch TEXT,interior_digest BLOB);").unwrap();
        tx.execute(
            "INSERT INTO resolution_paths VALUES(1,jsonb(?1),?2)",
            params![encoded, fixed_key],
        )
        .unwrap();
        prepared
            .typed_fact_rows
            .type_productions
            .push(typed_rows::PreparedTypeProductionRow {
                output_slot: 0,
                constructor: 0,
                length_token: Some("\u{e9}".into()),
                element_slot: 0,
            });
        tx.execute(
            "INSERT INTO resolution_type_productions VALUES(1,?1)",
            ["\u{e9}"],
        )
        .unwrap();
        prepared
            .typed_fact_rows
            .type_transfers
            .push(typed_rows::PreparedTypeTransferRow {
                source_slot: 0,
                rule: 0,
                target_slot: 0,
                kind: 0,
                change: brokk_bifrost_core::analyzer::type_layers::LayerChange::NONE,
                value_transform: 0,
                completion: Some(body.clone()),
            });
        tx.execute(
            "INSERT INTO resolution_type_transfers VALUES(1,jsonb(?1))",
            [&encoded],
        )
        .unwrap();
        prepared
            .typed_fact_rows
            .intrinsic_seeds
            .push(typed_rows::PreparedIntrinsicSeedRow {
                slot: 0,
                kind: 0,
                spelling: "\u{3bb}".into(),
                possible_values: body.clone(),
                completion: None,
            });
        tx.execute(
            "INSERT INTO resolution_intrinsic_seeds VALUES(1,?1,jsonb(?2),NULL)",
            params!["\u{3bb}", encoded],
        )
        .unwrap();
        prepared.typed_fact_rows.deferred_member_owners.push(
            typed_rows::PreparedDeferredMemberOwnerRow {
                definition: 0,
                seq: 0,
                lookup: 0,
                body: body.clone(),
            },
        );
        tx.execute(
            "INSERT INTO resolution_deferred_member_owners VALUES(1,jsonb(?1))",
            [&encoded],
        )
        .unwrap();
        prepared
            .typed_fact_rows
            .call_obligations
            .push(typed_rows::PreparedCallObligationRow {
                callee_reference: 0,
                call: 0,
                receiver_slot: None,
                result_slot: 0,
                explicit_type_argument_count: 0,
                applicability_reason: 0,
                argument_slots: body.clone(),
                type_argument_slots: body.clone(),
                eligible_rules: body.clone(),
                completion: Some(body.clone()),
            });
        tx.execute("INSERT INTO resolution_call_obligations VALUES(1,jsonb(?1),jsonb(?1),jsonb(?1),jsonb(?1))",[&encoded]).unwrap();
        prepared.typed_fact_rows.callable_signatures.push(
            typed_rows::PreparedCallableSignatureRow {
                definition: 0,
                body,
            },
        );
        tx.execute(
            "INSERT INTO resolution_callable_signatures VALUES(1,jsonb(?1))",
            [&encoded],
        )
        .unwrap();
        prepared.capsule_payload_bytes =
            80 + 64 + "epoch".len() + "\u{e9}".len() + "function".len();
        tx.execute(
            "INSERT INTO resolution_capsule_inputs VALUES(1,?1,?1,'epoch',?2,?2)",
            params!["a".repeat(40), [8u8; 32]],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO resolution_capsule_declarations VALUES(1,?1,'function')",
            ["\u{e9}"],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO resolution_fragment_interiors VALUES(1,'rust',?1,?2,?3)",
            params![
                prepared.semantic_language.config_label(),
                prepared.producer_epoch,
                prepared.interior_digest
            ],
        )
        .unwrap();
        let expected: i64 = tx
            .query_row(
                resolution_manifest::COMPLETE_PUBLICATION_PAYLOAD_BYTES_SQL,
                [1],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            complete_publication_payload_bytes(
                &tx,
                1,
                "rust",
                &prepared,
                fixed_key.len(),
                &CancellationToken::new()
            )
            .unwrap(),
            Some(expected)
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            complete_publication_payload_bytes(
                &tx,
                1,
                "rust",
                &prepared,
                fixed_key.len(),
                &cancelled
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn batched_interner_fills_only_missing_recipes_and_reuses_across_blobs() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_identities(id INTEGER PRIMARY KEY, identity_digest BLOB UNIQUE, semantic_language INTEGER, namespace INTEGER, spelling TEXT);
            CREATE TABLE updates(id INTEGER);
            CREATE TRIGGER count_updates AFTER UPDATE ON resolution_identities BEGIN INSERT INTO updates VALUES(NEW.id); END;").unwrap();
        conn.execute(
            "INSERT INTO resolution_identities(identity_digest) VALUES(?1)",
            [[2u8; 32]],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_identities(identity_digest,semantic_language,namespace,spelling) VALUES(?1,7,8,'existing')",[[3u8;32]]).unwrap();
        let mut prepared = bundle(Language::Rust, Default::default());
        prepared.shared_name_digests = vec![[1; 32], [2; 32], [3; 32]];
        prepared.recipe_rows = (1u8..=137)
            .map(|n| resolution_rows::PreparedLookupRecipeRow {
                identity_digest: [n; 32],
                semantic_language: 1,
                namespace: 2,
                spelling: format!("name{n}"),
            })
            .collect();
        let tx = conn.transaction().unwrap();
        let mut interner = IdentityInterner::default();
        assert!(
            interner
                .intern_bundle_identities(&tx, &prepared, &CancellationToken::new())
                .unwrap()
        );
        assert_eq!(interner.ids.len(), 137);
        let ids = interner.ids.clone();
        assert!(
            interner
                .intern_bundle_identities(&tx, &prepared, &CancellationToken::new())
                .unwrap()
        );
        assert_eq!(interner.ids, ids, "second blob reuses transaction names");
        assert_eq!(
            tx.query_row("SELECT count(*) FROM updates", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        let rows=tx.prepare("SELECT hex(identity_digest),spelling FROM resolution_identities ORDER BY identity_digest").unwrap().query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        assert_eq!(
            rows.iter()
                .take(4)
                .map(|r| r.1.as_str())
                .collect::<Vec<_>>(),
            ["name1", "name2", "existing", "name4"]
        );
        tx.commit().unwrap();
    }

    #[test]
    fn aborted_transaction_drops_interned_ids_and_recipe_state() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_identities(id INTEGER PRIMARY KEY,identity_digest BLOB UNIQUE,semantic_language INTEGER,namespace INTEGER,spelling TEXT)").unwrap();
        let mut prepared = bundle(Language::Rust, Default::default());
        prepared.shared_name_digests = vec![[9; 32]];
        prepared.recipe_rows = vec![resolution_rows::PreparedLookupRecipeRow {
            identity_digest: [9; 32],
            semantic_language: 1,
            namespace: 2,
            spelling: "rollback".into(),
        }];
        {
            let tx = conn.transaction().unwrap();
            let mut interner = IdentityInterner::default();
            assert!(
                interner
                    .intern_bundle_identities(&tx, &prepared, &CancellationToken::new())
                    .unwrap()
            );
            tx.rollback().unwrap();
        }
        assert_eq!(
            conn.query_row("SELECT count(*) FROM resolution_identities", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        let tx = conn.transaction().unwrap();
        let mut interner = IdentityInterner::default();
        assert!(
            interner
                .intern_bundle_identities(&tx, &prepared, &CancellationToken::new())
                .unwrap()
        );
        assert_eq!(
            tx.query_row("SELECT spelling FROM resolution_identities", [], |r| r
                .get::<_, String>(
                0
            ))
            .unwrap(),
            "rollback"
        );
        tx.commit().unwrap();
    }

    #[test]
    fn recipe_generation_reader_refuses_missing_or_corrupt_rows() {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(
                "CREATE TABLE resolution_identity_recipe_generation(id INTEGER, generation);",
            )
            .unwrap();
        assert!(super::resolution_identity_recipe_generation(&connection).is_err());
        connection
            .execute(
                "INSERT INTO resolution_identity_recipe_generation VALUES(1, 3)",
                [],
            )
            .unwrap();
        assert_eq!(
            super::resolution_identity_recipe_generation(&connection).unwrap(),
            3
        );
        connection
            .execute(
                "INSERT INTO resolution_identity_recipe_generation VALUES(2, 4)",
                [],
            )
            .unwrap();
        assert!(super::resolution_identity_recipe_generation(&connection).is_err());
        connection
            .execute(
                "DELETE FROM resolution_identity_recipe_generation WHERE id=2",
                [],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE resolution_identity_recipe_generation SET generation='bad'",
                [],
            )
            .unwrap();
        assert!(super::resolution_identity_recipe_generation(&connection).is_err());
    }
    use super::super::resolution_prepare::ResolutionInteriorPreparation;

    use crate::analyzer::resolution::BindingFragmentId;
    use crate::analyzer::resolution::rich_java_resolution_facts_for_test;

    use brokk_bifrost_test_macros::hardwon;

    use super::*;
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

    #[test]
    fn member_type_coverage_epoch_history_is_current_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for entry in MEMBER_TYPE_COVERAGE_HISTORY {
            assert!(
                seen.insert((entry.language, entry.bundle_epoch)),
                "duplicate member-type coverage history entry for {:?} {}",
                entry.language,
                entry.bundle_epoch
            );
        }
        for language in [Language::Java, Language::Kotlin, Language::Scala] {
            let latest = MEMBER_TYPE_COVERAGE_HISTORY
                .iter()
                .rfind(|entry| entry.language == language)
                .expect("every JVM language has member-type coverage history");
            let census =
                brokk_bifrost_jvm::member_type_coverage::member_type_census_digest(language);
            let digest = census
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(
                (latest.bundle_epoch, latest.census_digest),
                (resolution_bundle_epoch(language), digest.as_str()),
                "rotate {language:?}'s resolution bundle epoch and append a member-type coverage history entry"
            );
        }
    }

    #[test]
    fn node_kind_coverage_epoch_history_is_current_and_unique() {
        let mut seen = std::collections::HashSet::new();
        for entry in NODE_KIND_CENSUS_HISTORY {
            assert!(
                seen.insert((entry.language, entry.bundle_epoch)),
                "duplicate node-kind coverage history entry for {:?} {}",
                entry.language,
                entry.bundle_epoch
            );
        }
        let languages: std::collections::HashSet<Language> = NODE_KIND_CENSUS_HISTORY
            .iter()
            .map(|entry| entry.language)
            .collect();
        for language in languages {
            let latest = NODE_KIND_CENSUS_HISTORY
                .iter()
                .rfind(|entry| entry.language == language)
                .expect("every history language has a latest entry");
            let census = brokk_bifrost_jvm::member_type_coverage::node_kind_census_digest(language);
            let digest = census
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(
                (latest.bundle_epoch, latest.census_digest),
                (resolution_bundle_epoch(language), digest.as_str()),
                "rotate {language:?}'s resolution bundle epoch and append a node-kind coverage history entry"
            );
        }
    }

    #[test]
    fn java_context_seal_rejects_coverage_shape_and_invocation_defects() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE resolution_sites(blob_id INTEGER, site INTEGER, role INTEGER, start_byte INTEGER, owner INTEGER, site_kind INTEGER);
            CREATE TABLE resolution_reference_execution_contexts(blob_id INTEGER, site INTEGER, disposition TEXT, procedure_kind TEXT, callable_site INTEGER, PRIMARY KEY(blob_id, site));").unwrap();
        let call = resolution_rows::site_kind_code(ResolutionSiteKind::Call);
        conn.execute(
            "INSERT INTO resolution_sites VALUES(1, 1, 0, 10, 3, ?1)",
            [call],
        )
        .unwrap();
        assert!(
            validate_reference_execution_contexts(&conn, 1).is_err(),
            "missing row"
        );
        conn.execute("INSERT INTO resolution_reference_execution_contexts VALUES(1, 1, 'callable', 'method', 2)", []).unwrap();
        assert!(
            validate_reference_execution_contexts(&conn, 1).is_err(),
            "wrong callable owner"
        );
        conn.execute(
            "UPDATE resolution_reference_execution_contexts SET callable_site=3",
            [],
        )
        .unwrap();
        validate_reference_execution_contexts(&conn, 1).unwrap();
        conn.execute("UPDATE resolution_reference_execution_contexts SET disposition='non_executable', procedure_kind=NULL, callable_site=NULL", []).unwrap();
        assert!(
            validate_reference_execution_contexts(&conn, 1).is_err(),
            "non-executable invocation"
        );
        conn.execute("DELETE FROM resolution_reference_execution_contexts", [])
            .unwrap();
        conn.execute("INSERT INTO resolution_reference_execution_contexts VALUES(1, 4, 'unknown', NULL, NULL)", []).unwrap();
        assert!(
            validate_reference_execution_contexts(&conn, 1).is_err(),
            "extra definition row"
        );
    }

    #[test]
    fn store_tests_validate_every_seal() {
        assert!(
            crate::cache_db::seal_validates(1),
            "store tests must enable brokk-bifrost-core/test-support, or production sampling skips 63 of 64 seal checks"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13454: oversized resolution JSON batches amplify SQLite allocations"
    )]
    fn json_publication_chunks_preserve_sqlite_values_and_rowids() {
        use super::super::{
            WRITER_JSON_ARRAY_BATCH_TARGET_BYTES as TARGET, observe_json_publication_batches,
        };
        use brokk_bifrost_core::analyzer::store_error::StoreErrorKind;
        use std::sync::{Arc, Mutex};

        const INSERT: &str = "INSERT INTO batched(ordinal,body,optional,flag) SELECT value->>0,jsonb(value->>1),value->>2,value->>3 FROM json_each(?1)";
        let mut connection = Connection::open_in_memory().unwrap();
        connection.execute_batch("CREATE TABLE batched(id INTEGER PRIMARY KEY, ordinal INTEGER, body BLOB, optional TEXT, flag INTEGER);
                                  CREATE TABLE single(id INTEGER PRIMARY KEY, ordinal INTEGER, body BLOB, optional TEXT, flag INTEGER);").unwrap();
        let tx = connection.transaction().unwrap();
        let detail =
            serde_json::to_string(&"quotes\" and slashes\\ and unicode \u{00e9}".repeat(38_000))
                .unwrap();
        let large = serde_json::to_string(&"x".repeat(TARGET)).unwrap();
        let rows = (0..8)
            .map(|ordinal| (ordinal, &detail, None::<String>, ordinal % 2 == 0))
            .chain([
                (8, &large, Some("large".into()), true),
                (9, &detail, None, false),
            ])
            .collect::<Vec<_>>();
        let expected_sizes: Vec<_> = [
            &rows[..2],
            &rows[2..4],
            &rows[4..6],
            &rows[6..8],
            &rows[8..9],
            &rows[9..],
        ]
        .into_iter()
        .map(|chunk| serde_json::to_string(chunk).unwrap().len())
        .collect();
        assert!(expected_sizes[..4].iter().all(|&bytes| bytes <= TARGET));
        assert!(serde_json::to_string(&rows[..3]).unwrap().len() > TARGET);
        assert!(expected_sizes[4] > TARGET);
        tx.execute(
            &INSERT.replace("INTO batched", "INTO single"),
            [serde_json::to_string(&rows).unwrap()],
        )
        .unwrap();

        let sizes = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&sizes);
        let trace = observe_json_publication_batches(&tx, "INSERT INTO batched", move |bytes| {
            captured.lock().unwrap().push(bytes);
        });
        let publish = |rows: &[(i32, &String, Option<String>, bool)],
                       cancellation: &CancellationToken| {
            let mut statement = tx.prepare_cached(INSERT)?;
            super::super::for_each_json_array_batch_with_target(
                &tx,
                "batched",
                "insert_batched",
                TARGET,
                rows.iter(),
                |batch| {
                    if cancellation.is_cancelled() {
                        return Ok(false);
                    }
                    statement.execute([batch])?;
                    Ok(true)
                },
            )
        };
        assert!(publish(&[], &CancellationToken::new()).unwrap());
        assert!(sizes.lock().unwrap().is_empty());
        assert!(publish(&rows, &CancellationToken::new()).unwrap());
        assert_eq!(*sizes.lock().unwrap(), expected_sizes);
        assert_eq!(
            tx.query_row("SELECT count(*) FROM batched", [], |r| r.get::<_, usize>(0))
                .unwrap(),
            rows.len()
        );
        assert_eq!(
            tx.query_row(
                "SELECT count(*) FROM (SELECT * FROM single EXCEPT SELECT * FROM batched)",
                [],
                |r| r.get::<_, usize>(0),
            )
            .unwrap(),
            0,
            "raw JSONB, nulls, flags and rowids must agree"
        );
        drop(trace);

        tx.set_limit(rusqlite::limits::Limit::SQLITE_LIMIT_LENGTH, TARGET as i32)
            .unwrap();
        let error = publish(&rows[8..9], &CancellationToken::new()).unwrap_err();
        assert_eq!(error.kind(), StoreErrorKind::ValueTooLarge);
        let message = error.to_string();
        assert!(
            message.contains("table: batched, statement: insert_batched"),
            "{message}"
        );
        assert!(
            message.contains(&format!("bound bytes: {}", expected_sizes[4])),
            "{message}"
        );

        tx.execute("DELETE FROM batched", []).unwrap();
        let cancellation = CancellationToken::new();
        let signal = cancellation.clone();
        let _trace =
            observe_json_publication_batches(&tx, "INSERT INTO batched", move |_| signal.cancel());
        assert!(!publish(&rows[..8], &cancellation).unwrap());
        assert_eq!(
            tx.query_row("SELECT count(*) FROM batched", [], |r| r.get::<_, usize>(0))
                .unwrap(),
            2
        );
    }

    fn shared_name_connection() -> Connection {
        let mut connection =
            rusqlite::Connection::open_in_memory().expect("shared-name store connection");
        crate::cache_db::configure_connection(&mut connection).expect("configure store");
        crate::cache_db::migrate(&mut connection).expect("migrate store");
        connection
    }

    fn commit_shared_names(
        connection: &mut Connection,
        digests: &[[u8; 32]],
    ) -> Vec<([u8; 32], SharedNameId)> {
        let tx = connection
            .transaction()
            .expect("identity publication transaction");
        let receipt = digests
            .iter()
            .map(|digest| {
                let stored =
                    intern_resolution_identity(&tx, digest).expect("intern committed name");
                (*digest, SharedNameId::interned(stored))
            })
            .collect();
        tx.commit().expect("commit identities before admission");
        receipt
    }

    #[test]
    fn shared_name_admission_preserves_first_ids_in_either_receipt_order() {
        for reversed in [false, true] {
            let mut connection = shared_name_connection();
            let cache = SharedNameCache::new(
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            );
            let table = SharedNameTable::new(cache.clone());
            let synthetic = table.interner(&connection).intern([99; 32]);
            let first = table.interner(&connection).intern([1; 32]);
            let second = table.interner(&connection).intern([2; 32]);
            assert_ne!(first, second);
            assert!(!first.is_interned());
            assert_eq!(table.interner(&connection).to_persisted(first), None);
            assert!(
                cache.shared_name([1; 32]).is_none(),
                "misses are request-owned"
            );

            // The third catalog member is absent from any endpoint header and
            // has never been interned by this request. Complete membership
            // includes it anyway, without retaining it in the request table.
            let receipt = commit_shared_names(&mut connection, &[[2; 32], [3; 32], [1; 32]]);
            let stored_first = receipt[2].1;
            let stored_second = receipt[0].1;
            let stored_unused = receipt[1].1;
            let mut admission = receipt.clone();
            if reversed {
                admission.reverse();
            }
            for _ in 0..2 {
                assert!(table.admit_persisted_names(&admission, &CancellationToken::new()));
                let names = table.interner(&connection);
                assert_eq!(names.intern([1; 32]), first);
                assert_eq!(names.intern([2; 32]), second);
                assert_eq!(names.from_persisted(stored_first), first);
                assert_eq!(names.from_persisted(stored_second), second);
                assert_eq!(names.to_persisted(first), Some(stored_first));
                assert_eq!(names.to_persisted(second), Some(stored_second));
                assert_eq!(names.to_persisted(synthetic), None);
                assert_eq!(names.from_persisted(stored_unused), stored_unused);
                assert!(!table.ids.borrow().contains_key(&[3; 32]));
            }
            assert_eq!(table.aliases.borrow().from_persisted.len(), 2);
            assert_eq!(table.aliases.borrow().to_persisted.len(), 2);
            assert_eq!(table.interner(&connection).intern([3; 32]), stored_unused);
            assert_eq!(table.aliases.borrow().from_persisted.len(), 2);

            // A new request sees stored IDs, even though the older request
            // continues using its original identities across crate stages.
            let next = SharedNameTable::new(cache.clone());
            assert_eq!(next.interner(&connection).intern([1; 32]), stored_first);
            assert_eq!(next.interner(&connection).intern([2; 32]), stored_second);
            assert_eq!(cache.shared_name([1; 32]), Some(stored_first));
            assert_eq!(cache.shared_name([2; 32]), Some(stored_second));
            assert_eq!(table.interner(&connection).intern([1; 32]), first);
            assert!(next.admit_persisted_names(&receipt, &CancellationToken::new()));
            assert!(next.aliases.borrow().from_persisted.is_empty());
            assert!(next.aliases.borrow().to_persisted.is_empty());

            // A fresh admission reader gets identical immutable membership.
            let cached = commit_shared_names(&mut connection, &[[2; 32], [3; 32], [1; 32]]);
            assert_eq!(cached, receipt);
            assert!(table.admit_persisted_names(&cached, &CancellationToken::new()));
            // Conversion is receipt-driven even when the attached connection
            // cannot possibly query the identity table.
            let no_schema = Connection::open_in_memory().expect("connection without store tables");
            let conversions = table.interner(&no_schema);
            assert_eq!(conversions.from_persisted(stored_first), first);
            assert_eq!(conversions.to_persisted(second), Some(stored_second));
            assert_eq!(conversions.to_persisted(synthetic), None);
            assert!(table.admit_persisted_names(&cached, &CancellationToken::new()));
            let count: i64 = connection
                .query_row("SELECT COUNT(*) FROM resolution_identities", [], |row| {
                    row.get(0)
                })
                .expect("identity count");
            assert_eq!(
                count, 3,
                "synthetic names and request misses are never published"
            );
        }
    }

    #[test]
    fn shared_name_admission_cancellation_keeps_both_directions_atomic() {
        let mut connection = shared_name_connection();
        for checks in 1..=4 {
            let table = SharedNameTable::new(SharedNameCache::new(
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            ));
            let digests = [
                [checks as u8; 32],
                [checks as u8 + 10; 32],
                [checks as u8 + 20; 32],
            ];
            let requests = digests.map(|digest| table.interner(&connection).intern(digest));
            let receipt = commit_shared_names(&mut connection, &digests);
            // Preserve an earlier stage's successful admission on every abort.
            assert!(table.admit_persisted_names(&receipt[..1], &CancellationToken::new()));
            let before_decode = table.aliases.borrow().from_persisted.clone();
            let before_bind = table.aliases.borrow().to_persisted.clone();
            let cancellation = CancellationToken::cancel_after_checks_for_test(checks);
            assert!(!table.admit_persisted_names(&receipt, &cancellation));
            assert_eq!(table.aliases.borrow().from_persisted, before_decode);
            assert_eq!(table.aliases.borrow().to_persisted, before_bind);
            assert!(table.admit_persisted_names(&receipt, &CancellationToken::new()));
            for (request, (_, stored)) in requests.into_iter().zip(receipt) {
                assert_eq!(table.interner(&connection).from_persisted(stored), request);
                assert_eq!(
                    table.interner(&connection).to_persisted(request),
                    Some(stored)
                );
            }
        }
        let table = SharedNameTable::new(SharedNameCache::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        ));
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(!table.admit_persisted_names(&[], &cancelled));
        assert!(table.admit_persisted_names(&[], &CancellationToken::new()));
    }

    #[test]
    fn shared_name_admission_rejects_conflicts_before_installing_aliases() {
        let mut connection = shared_name_connection();
        let table = SharedNameTable::new(SharedNameCache::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
        ));
        for digest in [[1; 32], [2; 32], [3; 32]] {
            table.interner(&connection).intern(digest);
        }
        let receipt = commit_shared_names(&mut connection, &[[1; 32], [2; 32], [3; 32]]);
        assert!(table.admit_persisted_names(&receipt[..1], &CancellationToken::new()));
        let before_decode = table.aliases.borrow().from_persisted.clone();
        let before_bind = table.aliases.borrow().to_persisted.clone();
        for invalid in [
            vec![receipt[1], ([2; 32], receipt[2].1)],
            vec![receipt[1], ([3; 32], receipt[1].1)],
            vec![receipt[1], ([1; 32], receipt[2].1)],
            vec![receipt[1], ([3; 32], receipt[0].1)],
            vec![receipt[1], ([3; 32], SharedNameId::per_request(8))],
        ] {
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    table.admit_persisted_names(&invalid, &CancellationToken::new())
                }))
                .is_err()
            );
            assert_eq!(table.aliases.borrow().from_persisted, before_decode);
            assert_eq!(table.aliases.borrow().to_persisted, before_bind);
        }
        assert!(table.admit_persisted_names(&receipt, &CancellationToken::new()));
    }

    fn namespace_row(key: i64, hoisting: &str) -> PreparedResolutionRow {
        PreparedResolutionRow::new(vec![key.into(), "value".into(), hoisting.into()])
    }

    fn sample_rows(extra_semantic: bool) -> PreparedResolutionBundleRows {
        let mut rows = PreparedResolutionBundleRows::default();
        rows.additional_definition_namespaces
            .push(namespace_row(0, "name1"));
        if extra_semantic {
            rows.additional_definition_namespaces
                .push(namespace_row(1, "name2"));
        }
        rows
    }

    fn test_site(site: i64) -> resolution_rows::PreparedSiteRow {
        resolution_rows::PreparedSiteRow {
            site,
            role: 0,
            namespace: 0,
            site_kind: None,
            start_byte: None,
            end_byte: None,
            unqualified: None,
            owner: None,
            prefix: None,
            receiver_origin: None,
            go_spelling_namespace: None,
            go_definition_namespaces: None,
            go_package_qualifier: false,
        }
    }

    // Digest tests isolate one arbitrary family. Supply its referenced parent
    // keys so those fixtures obey the same publication invariant as producers.
    fn bundle(
        language: Language,
        mut rows: PreparedResolutionBundleRows,
    ) -> PreparedResolutionBundle {
        let specs = PreparedResolutionBundleRows::family_specs();
        let mut sites = HashSet::default();
        loop {
            let mut changed = false;
            for edge in super::super::resolution_intra_blob_check::EDGES {
                let Some(child) = specs.iter().position(|spec| spec.table == edge.child) else {
                    continue;
                };
                let positions = |index: usize, columns: &[&str]| -> Vec<usize> {
                    let names: Vec<_> = specs[index].columns.split(',').map(str::trim).collect();
                    columns
                        .iter()
                        .filter(|&&name| name != "blob_id")
                        .map(|name| names.iter().position(|column| column == name).unwrap())
                        .collect()
                };
                let child_positions = positions(child, edge.child_columns);
                let keys: Vec<Vec<PreparedResolutionValue>> = rows.families()[child]
                    .iter()
                    .map(|row| {
                        child_positions
                            .iter()
                            .map(|&index| row.values[index].clone())
                            .collect()
                    })
                    .filter(|key: &Vec<_>| !key.contains(&PreparedResolutionValue::Null))
                    .collect();
                if edge.parent == "resolution_sites" {
                    for key in keys {
                        let PreparedResolutionValue::Integer(site) = key[0] else {
                            panic!("site key")
                        };
                        changed |= sites.insert(site);
                    }
                    continue;
                }
                let Some(parent) = specs.iter().position(|spec| spec.table == edge.parent) else {
                    continue;
                };
                let parent_positions = positions(parent, edge.parent_columns);
                for key in keys {
                    if rows.families()[parent].iter().any(|row| {
                        parent_positions
                            .iter()
                            .zip(&key)
                            .all(|(&index, value)| row.values[index] == *value)
                    }) {
                        continue;
                    }
                    let mut values = vec![PreparedResolutionValue::Integer(0); specs[parent].arity];
                    for (&index, value) in parent_positions.iter().zip(key) {
                        values[index] = value;
                    }
                    rows.families_mut()[parent].push(PreparedResolutionRow::new(values));
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let mut sites: Vec<_> = sites.into_iter().map(test_site).collect();
        sites.sort_by_key(|row| row.site);
        PreparedResolutionBundle::new(
            language,
            rows,
            resolution_rows::PreparedPathRows::default(),
            sites,
            typed_rows::PreparedTypedRows::default(),
            Vec::new(),
            resolution_rows::PreparedGapRows::default(),
            Vec::new(),
            &CancellationToken::default(),
        )
        .expect("uncancelled bundle construction")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15587: resolution writer must reject injected corruption without panic"
    )]
    fn resolution_seal_writer_fault_rolls_back() {
        for (fault, expected_error) in [
            (
                "CREATE TRIGGER inject_bad_catalog AFTER INSERT ON resolution_fragment_interiors BEGIN UPDATE resolution_fragment_interiors SET expected_node_catalog_count=1 WHERE blob_id=NEW.blob_id; END;",
                "resolution catalog authority is incomplete",
            ),
            (
                "CREATE TRIGGER inject_complete_manifest AFTER INSERT ON resolution_fragment_interiors BEGIN UPDATE resolution_fragment_interiors SET publication_state='complete' WHERE blob_id=NEW.blob_id; END;",
                "resolution_fragment_interiors missing or invalid building manifest",
            ),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let store =
                super::super::AnalyzerStore::open_persistent(&directory.path().join("fault.db"))
                    .unwrap();
            let bundle = bundle(Language::Rust, PreparedResolutionBundleRows::default());
            store.conn.execute(move |conn| {
            conn.execute_batch(fault).unwrap();
            let tx = conn.transaction().unwrap();
            tx.execute("INSERT INTO blobs(blob_oid,lang) VALUES('1111111111111111111111111111111111111111','rust')", []).unwrap();
            let blob_id=tx.last_insert_rowid();
            tx.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete) VALUES(?1,'rust',0,'',0,0,0,0,0,0,0,0,1)", [blob_id]).unwrap();
            let error = insert_prepared_bundle_tx(&tx, blob_id, "rust", &bundle, &mut Default::default(), &CancellationToken::new()).unwrap_err();
            assert_eq!(error.kind, brokk_bifrost_core::analyzer::store_error::StoreErrorKind::Corrupt);
            assert!(error.to_string().contains(expected_error), "{error}");
            tx.rollback().unwrap();
            let count: i64 = conn.query_row("SELECT count(*) FROM resolution_fragment_interiors", [], |r|r.get(0)).unwrap();
            assert_eq!(count, 0);
        });
        }
    }

    #[test]
    fn sparse_generic_families_have_tagged_count_identities() {
        use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
        let empty = bundle(Language::Rust, PreparedResolutionBundleRows::default());
        let mut roots = PreparedResolutionBundleRows::default();
        roots
            .implicit_root_candidates
            .push(PreparedResolutionRow::new(vec![
                0_u32.into(),
                1_u32.into(),
                2_u32.into(),
            ]));
        let roots = bundle(Language::Rust, roots);
        let mut modifiers = PreparedResolutionBundleRows::default();
        modifiers
            .declaration_modifiers
            .push(PreparedResolutionRow::new(vec![0_u32.into(), 0_i64.into()]));
        let modifiers = bundle(Language::Rust, modifiers);
        assert_ne!(roots.interior_digest(), modifiers.interior_digest());
        assert_ne!(roots.interior_digest(), empty.interior_digest());
        for label in ["count", "manifest_count"] {
            let encode = |bundle: &PreparedResolutionBundle| {
                let mut hash = CanonicalHasher::new(b"sparse-family-codec-boundary");
                for (index, count) in bundle.family_counts().iter().enumerate() {
                    hash_manifest_count(&mut hash, label, Language::Rust, index, *count as u64);
                }
                hash.finish()
            };
            assert_ne!(
                encode(&roots),
                encode(&modifiers),
                "equal counts in distinct families must differ"
            );
            let mut old = CanonicalHasher::new(b"sparse-family-codec-boundary");
            for (index, count) in empty.family_counts().iter().enumerate() {
                if !sparse_extension_count(index) && resolution_count_applies(Language::Rust, index)
                {
                    old.field(label, &(*count as u64).to_be_bytes());
                }
            }
            assert_eq!(
                encode(&empty),
                old.finish(),
                "empty extension preserves prior bytes"
            );
        }
    }

    #[test]
    fn bundle_and_mount_count_encodings_omit_inapplicable_families() {
        // A family that does not apply to a language leaves that language's
        // bundle digest and count codecs byte-identical (#9195, #8870, #9546).
        for language in [
            Language::Go,
            Language::Rust,
            Language::Python,
            Language::Kotlin,
        ] {
            assert_bundle_and_mount_count_encodings_omit_inapplicable_families(language);
        }
    }

    #[test]
    fn java_execution_context_rows_change_bundle_identity_and_append_count() {
        let empty = bundle(Language::Java, PreparedResolutionBundleRows::default());
        let mut rows = PreparedResolutionBundleRows::default();
        rows.reference_execution_contexts
            .push(PreparedResolutionRow::new(vec![
                1_u32.into(),
                "callable".into(),
                "method".into(),
                PreparedResolutionValue::Null,
                2_u32.into(),
            ]));
        let with_context = bundle(Language::Java, rows);
        assert_ne!(empty.interior_digest(), with_context.interior_digest());
        let legacy_tail = family_count_position(
            ResolutionManifestFamilyIndex::reference_execution_contexts as usize,
        );
        assert_eq!(with_context.family_counts()[legacy_tail], 1);
        assert_eq!(empty.family_counts()[legacy_tail], 0);
        assert_eq!(
            RESOLUTION_MANIFEST_COUNT_COLUMNS[legacy_tail],
            "expected_reference_execution_context_count"
        );
        assert_eq!(
            &RESOLUTION_MANIFEST_COUNT_COLUMNS[legacy_tail + 1..],
            [
                "expected_implicit_root_candidate_count",
                "expected_declaration_modifier_count"
            ]
        );
    }

    #[test]
    #[hardwon(
        "#9745: set_capsule_manifest wrote capsule counts one slot late after the Java-only count was appended"
    )]
    fn capsule_manifest_counts_land_on_their_named_columns() {
        let mut capsule = bundle(Language::Rust, PreparedResolutionBundleRows::default());
        capsule.set_capsule_manifest([7; 32], 2, 3, 0);
        let counts = capsule.family_counts();
        let count_of = |column: &str| {
            counts[RESOLUTION_MANIFEST_COUNT_COLUMNS
                .iter()
                .position(|name| *name == column)
                .expect("manifest column")]
        };
        assert_eq!(count_of("expected_capsule_input_count"), 1);
        assert_eq!(count_of("expected_capsule_declaration_count"), 2);
        assert_eq!(count_of("expected_capsule_reference_context_count"), 3);
        assert_eq!(count_of("expected_reference_execution_context_count"), 0);
    }

    fn assert_bundle_and_mount_count_encodings_omit_inapplicable_families(language: Language) {
        let prepared = bundle(language, sample_rows(true));
        let counts = prepared.family_counts();
        let old_counts = counts
            .iter()
            .enumerate()
            .filter_map(|(index, count)| {
                (index != ResolutionManifestFamilyIndex::csharp_friend_attributes as usize
                    && !sparse_extension_count(index)
                    && resolution_count_applies(language, index))
                .then_some(*count)
            })
            .collect::<Vec<_>>();
        let inapplicable = RESOLUTION_MANIFEST_COUNT_COLUMNS
            .iter()
            .enumerate()
            .filter(|(index, _)| {
                !resolution_count_applies(language, *index) || sparse_extension_count(*index)
            })
            .count();
        assert_eq!(old_counts.len() + inapplicable, counts.len());

        use resolution_manifest::compact::{StreamHasher, put_bytes, put_len};
        let mut old_header = StreamHasher::new(b"bifrost-resolution-persisted-bundle:v2");
        put_bytes(old_header.buffer(), language.config_label().as_bytes());
        put_bytes(old_header.buffer(), prepared.producer_epoch().as_bytes());
        for (spec, rows) in PreparedResolutionBundleRows::family_specs()
            .into_iter()
            .zip(prepared.rows.families())
        {
            // Reconstruct the pre-IVT framing independently of applicability.
            if spec.name == "csharp_friend_attributes"
                || sparse_extension_family(spec.name)
                || !resolution_family_applies(language, spec.name)
            {
                continue;
            }
            put_bytes(old_header.buffer(), spec.name.as_bytes());
            put_len(old_header.buffer(), rows.len());
            for row in rows {
                row.encode(old_header.buffer());
            }
        }
        let previous_digest = resolution_manifest::complete_body_digest(
            old_header.finish(),
            &prepared.path_rows,
            &prepared.site_rows,
            &prepared.typed_fact_rows,
            &prepared.gap_rows,
            &prepared.recipe_rows,
            &prepared.shared_name_digests,
            &CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(prepared.interior_digest(), previous_digest);

        // The two selected identity codecs keep their old scalar sequence.
        // Each appends these fields after unrelated mount/publication fields.
        for label in ["count", "manifest_count"] {
            let mut old = CanonicalHasher::new(b"9195-old-selected-counts");
            for count in &old_counts {
                old.field(label, &(*count as u64).to_be_bytes());
            }
            let mut current = CanonicalHasher::new(b"9195-old-selected-counts");
            for (index, count) in counts.iter().enumerate() {
                if resolution_count_is_encoded(language, index, *count as u64) {
                    current.field(label, &(*count as u64).to_be_bytes());
                }
            }
            assert_eq!(old.finish(), current.finish(), "{label} codec changed");
        }
    }

    #[test]
    fn node_payload_changes_complete_digest_and_shared_prewrite_cost() {
        let rows = |semantic_local: Option<i64>, semantic_shared: Option<[u8; 32]>| {
            let mut rows = PreparedResolutionBundleRows::default();
            rows.node_catalog.push(PreparedResolutionRow::new(vec![
                3_i64.into(),
                [1; 32].into(),
                PreparedResolutionValue::Null,
                2_i64.into(),
                semantic_local.into(),
                semantic_shared.into(),
                PreparedResolutionValue::Null,
                PreparedResolutionValue::Null,
            ]));
            rows
        };
        let first = bundle(Language::Java, rows(Some(1), None));
        let second = bundle(Language::Java, rows(Some(2), None));
        let shared = bundle(Language::Java, rows(None, Some([7; 32])));
        let changed_shared = bundle(Language::Java, rows(None, Some([8; 32])));
        assert_ne!(first.interior_digest(), second.interior_digest());
        assert_ne!(shared.interior_digest(), changed_shared.interior_digest());
        assert_eq!(first.logical_rows(), shared.logical_rows());
        assert_eq!(
            shared.payload_bytes(),
            first.payload_bytes() + 32,
            "prewrite carries the producer digest until the writer assigns the scalar shared ID"
        );
        let mut reordered = rows(Some(1), None);
        let mut second_node = reordered.node_catalog[0].clone();
        second_node.values[0] = 4_i64.into();
        reordered.node_catalog.push(second_node);
        let before = bundle(Language::Java, reordered.clone());
        reordered.node_catalog.reverse();
        assert_eq!(before, bundle(Language::Java, reordered));
        let mut jump = rows(None, None);
        jump.node_catalog[0].values[3] = 7_i64.into();
        jump.node_catalog[0].values[6] = 1_i64.into();
        let local_target = bundle(Language::Java, jump.clone());
        jump.node_catalog[0].values[6] = PreparedResolutionValue::Null;
        jump.node_catalog[0].values[7] = 0_i64.into();
        assert_ne!(
            local_target.interior_digest(),
            bundle(Language::Java, jump).interior_digest()
        );
    }

    #[test]
    #[hardwon(
        "3da13ca2218b: resolution publication identity omitted named header families or depended on row order"
    )]
    fn bundle_digest_is_order_independent_and_covers_every_named_header_family() {
        let first = bundle(Language::Java, sample_rows(true));
        let mut reordered_rows = sample_rows(true);
        reordered_rows.additional_definition_namespaces.reverse();
        let reordered = bundle(Language::Java, reordered_rows);
        let changed = bundle(Language::Java, sample_rows(false));
        let changed_language = bundle(Language::Cpp, sample_rows(true));

        assert_eq!(first.interior_digest, reordered.interior_digest);
        assert_ne!(first.interior_digest, changed.interior_digest);
        assert_ne!(first.interior_digest, changed_language.interior_digest);

        let empty = bundle(Language::Java, PreparedResolutionBundleRows::default());
        let mut family_digests = HashSet::default();
        for (family_index, spec) in PreparedResolutionBundleRows::family_specs()
            .into_iter()
            .enumerate()
        {
            let mut rows = PreparedResolutionBundleRows::default();
            rows.families_mut()[family_index].push(PreparedResolutionRow::new(
                (0..spec.arity)
                    .map(|_| PreparedResolutionValue::Integer(0))
                    .collect::<Vec<_>>(),
            ));
            let language = match spec.name {
                "reference_package_contexts" => Language::Scala,
                "csharp_friend_attributes" => Language::CSharp,
                "structural_trait_impls" | "rust_impl_declarations" => Language::Rust,
                _ => Language::Java,
            };
            let changed_family = bundle(language, rows);
            let empty_family = if language != Language::Java {
                bundle(language, PreparedResolutionBundleRows::default())
            } else {
                empty.clone()
            };
            assert_ne!(
                changed_family.interior_digest, empty_family.interior_digest,
                "{} must participate in the bundle digest",
                spec.name
            );
            assert!(
                family_digests.insert(changed_family.interior_digest),
                "named family framing must distinguish {}",
                spec.name
            );
        }
        assert_eq!(
            family_digests.len(),
            ResolutionManifestFamilyIndex::FamilyCount as usize
        );
    }

    #[test]
    fn bundle_construction_polls_cancellation_during_canonicalization() {
        let mut rows = PreparedResolutionBundleRows::default();
        for key in 0..1_000 {
            rows.additional_definition_namespaces
                .push(namespace_row(key, "name1"));
        }
        let cancellation = CancellationToken::cancel_after_checks_for_test(20);
        assert!(
            PreparedResolutionBundle::new(
                Language::Java,
                rows,
                resolution_rows::PreparedPathRows::default(),
                Vec::new(),
                typed_rows::PreparedTypedRows::default(),
                Vec::new(),
                resolution_rows::PreparedGapRows::default(),
                Vec::new(),
                &cancellation,
            )
            .is_none()
        );
        assert!(cancellation.is_cancelled());
    }

    #[test]
    fn prepared_reference_validation_polls_cancellation() {
        let rows = PreparedResolutionBundleRows::default();
        let sites: Vec<_> = (0..1_000).map(test_site).collect();
        let cancellation = CancellationToken::cancel_after_checks_for_test(20);
        assert!(!rows.assert_family_references(&sites, &cancellation));
        assert!(cancellation.is_cancelled());
    }

    #[test]
    fn read_statement_interrupts_during_sql_step() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE entries(value INTEGER PRIMARY KEY);
             WITH RECURSIVE numbers(value) AS (
                 VALUES(0) UNION ALL SELECT value + 1 FROM numbers WHERE value < 10000
             ) INSERT INTO entries SELECT value FROM numbers;",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let cancellation = CancellationToken::cancel_after_checks_for_test(3);
        let mut entered = false;
        let mut completed = false;
        let result = read_resolution_statement(&tx, &cancellation, |conn| {
            entered = true;
            let mut statement =
                conn.prepare_cached("SELECT SUM(value) FROM entries WHERE value >= 0")?;
            let value: i64 = statement.query_row([], |row| row.get(0))?;
            completed = true;
            Ok(Some(value))
        })
        .unwrap();
        assert!(entered);
        assert!(!completed);
        assert_eq!(result, None);
        assert!(cancellation.is_cancelled());
        tx.commit().unwrap();
    }

    #[test]
    fn progress_handler_is_cleared_on_success_error_and_panic() {
        fn assert_connection_usable(conn: &Connection) {
            let total = conn
                .query_row(
                    "WITH RECURSIVE numbers(value) AS (
                       VALUES(0) UNION ALL SELECT value + 1 FROM numbers WHERE value < 2000
                     ) SELECT SUM(value) FROM numbers",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .expect("connection remains usable");
            assert_eq!(total, 2_001_000);
        }

        let mut conn = Connection::open_in_memory().expect("progress test connection");
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        with_resolution_progress_handler(&mut conn, &cancelled, |_| Ok(()))
            .expect("success clears progress handler");
        assert_connection_usable(&conn);

        assert!(
            with_resolution_progress_handler(&mut conn, &cancelled, |_| {
                Err::<(), _>(StoreError::new("expected"))
            })
            .is_err()
        );
        assert_connection_usable(&conn);

        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _: Result<()> = with_resolution_progress_handler(&mut conn, &cancelled, |_| {
                panic!("expected panic")
            });
        }));
        assert!(panic.is_err());
        assert_connection_usable(&conn);

        with_resolution_read_progress_handler(&conn, &cancelled, |_| Ok(()))
            .expect("read success clears progress handler");
        assert_connection_usable(&conn);
        assert!(
            with_resolution_read_progress_handler(&conn, &cancelled, |_| {
                Err::<(), _>(StoreError::new("expected"))
            })
            .is_err()
        );
        assert_connection_usable(&conn);

        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _: Result<()> = with_resolution_read_progress_handler(&conn, &cancelled, |_| {
                panic!("expected panic")
            });
        }));
        assert!(panic.is_err());
        assert_connection_usable(&conn);
    }

    #[test]
    #[hardwon(
        "#7314: root candidate frontier persisted a source slot ordinal instead of its semantic key"
    )]
    fn rich_lowered_java_bundle_prepares_populated_typed_and_common_families() {
        let _neutral_rules =
            crate::analyzer::store::language_support::neutral_fixture::neutral_rules_fixture(&[
                crate::analyzer::Language::Java,
            ]);
        let mut source_facts = rich_java_resolution_facts_for_test();
        let root = source_facts.supertypes.iter().find(|edge|
            edge.kind == brokk_bifrost_core::analyzer::resolution_facts::ResolutionSupertypeKind::ImplicitSuperclass).copied().unwrap();
        source_facts.implicit_root_candidates.push(
            brokk_bifrost_core::analyzer::resolution_facts::ResolutionImplicitRootCandidateFact {
                definition: root.subtype,
                reference: root.supertype_reference,
                frontier: root.supertype_slot,
            },
        );
        let lowered = crate::analyzer::resolution::lower_resolution_facts_for_selection(
            BindingFragmentId::for_test(b"digest-7"),
            crate::analyzer::resolution::test_shared_names(),
            Language::Java,
            &source_facts,
        );
        let ResolutionInteriorPreparation::Prepared(bundle) =
            super::super::resolution_prepare::prepare_resolution_bundle_with_unit_keys(
                &lowered,
                None,
                &CancellationToken::default(),
            )
        else {
            panic!("uncancelled rich Java preparation must finish")
        };
        assert_eq!(bundle.semantic_language(), Language::Java);
        let row = &bundle.rows.implicit_root_candidates[0];
        let projection = bundle
            .typed_fact_rows
            .binding_projections
            .iter()
            .find(|projection| projection.reference == i64::from(root.supertype_reference.get()))
            .unwrap();
        assert_eq!(
            row.values[2],
            PreparedResolutionValue::Integer(projection.output_slot)
        );
        assert_ne!(
            projection.output_slot,
            i64::from(root.supertype_slot.get()),
            "fixture must distinguish source slot ordinal from persisted semantic key"
        );
        for family in [
            "expected_semantic_site_count",
            "expected_member_scope_property_count",
            "expected_member_owner_property_count",
        ] {
            let index = RESOLUTION_MANIFEST_COUNT_COLUMNS
                .iter()
                .position(|column| *column == family)
                .expect("manifest family");
            assert!(bundle.family_counts()[index] > 0, "{family}");
        }
    }
}

/// A shared handle to the store's one weighted cache budget.
#[doc(hidden)]
pub type SharedNameCache = super::cache_budget::StoreCacheBudget;

/// One request's answers to "what is this shared name's id".
///
/// A shared name (a lookup recipe, an intrinsic type) belongs to no file, so
/// the language-neutral lowering cannot mint its identity: it asks the store,
/// which interned the name once for the whole cache. The answers are memoized
/// here because one request lowers many blobs and the names repeat across all
/// of them, and a prepared seek is about 5 us against a hash probe's tens of
/// nanoseconds (lane LD).
///
/// It lives on the per-request `ReadySelectedResolution` and is dropped with
/// the request. It is bounded by the distinct names one request meets, not by
/// the workspace: a point request meets the names of its own closure. A
/// whole-workspace request meets more, which is the same shape the macro-walk
/// memo beside it has and the same reason it is allowed.
///
/// Behind it sits the store's own [`SharedNameCache`], which is what keeps a
/// name the previous request already looked up from costing a second seek.
/// The two are not one table: the per-request half also holds the ids this
/// request minted for names the store has not interned, and those must not
/// outlive it.
#[derive(Debug)]
#[doc(hidden)]
pub struct SharedNameTable {
    ids: RefCell<HashMap<[u8; 32], SharedNameId>>,
    digests_by_id: RefCell<HashMap<SharedNameId, [u8; 32]>>,
    /// Only names first encountered before their committed publication differ.
    aliases: RefCell<SharedNameAliases>,
    /// How many names this request has met that the store has not interned.
    minted: std::cell::Cell<u32>,
    /// The store's cross-request answers for names it has interned.
    cache: SharedNameCache,
}

#[derive(Debug, Default)]
struct SharedNameAliases {
    from_persisted: HashMap<SharedNameId, SharedNameId>,
    to_persisted: HashMap<SharedNameId, SharedNameId>,
}

/// One completed build's minted shared names, as rows: (per-request ordinal,
/// digest) for each minted name, (persisted id, request id) for each alias,
/// and the minted counter. Seeding an unminted request with these reproduces
/// the build's numbering exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MintedSharedNames {
    names: Vec<(u32, [u8; 32])>,
    aliases: Vec<(SharedNameId, SharedNameId)>,
    minted: u32,
}

impl MintedSharedNames {
    pub(crate) fn first_digest(&self) -> Option<[u8; 32]> {
        self.names.first().map(|(_, digest)| *digest)
    }
    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        self.names.capacity() * std::mem::size_of::<(u32, [u8; 32])>()
            + self.aliases.capacity() * std::mem::size_of::<(SharedNameId, SharedNameId)>()
    }
}

/// Read the recipe publication witness on the same held snapshot as selection.
pub(crate) fn resolution_identity_recipe_generation(connection: &Connection) -> Result<i64> {
    let mut statement = connection.prepare_cached(
        "SELECT id, generation, typeof(generation) FROM resolution_identity_recipe_generation",
    )?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else {
        return Err(StoreError::corrupt("missing resolution recipe generation"));
    };
    let id: i64 = row.get(0)?;
    let generation: i64 = row.get(1)?;
    let value_type: String = row.get(2)?;
    if id != 1 || generation < 0 || value_type != "integer" || rows.next()?.is_some() {
        return Err(StoreError::corrupt("invalid resolution recipe generation"));
    }
    Ok(generation)
}

/// The highest `resolution_identities.id`. Interned ids are never reused, so
/// an unchanged maximum proves the store interned no new name in between.
pub(crate) fn max_interned_shared_name_id(connection: &Connection) -> Result<i64> {
    Ok(connection
        .prepare_cached("SELECT coalesce(max(id), 0) FROM resolution_identities")?
        .query_row([], |row| row.get(0))?)
}

impl SharedNameTable {
    #[doc(hidden)]
    pub fn new(cache: SharedNameCache) -> Self {
        Self {
            ids: RefCell::default(),
            digests_by_id: RefCell::default(),
            aliases: RefCell::default(),
            minted: std::cell::Cell::new(0),
            cache,
        }
    }

    /// An interner that answers from this store and this request's table.
    #[doc(hidden)]
    pub fn interner<'a>(&'a self, connection: &'a Connection) -> StoreSharedNames<'a> {
        StoreSharedNames {
            table: self,
            connection,
        }
    }

    /// Whether this request has minted no shared name and admitted no alias,
    /// so a build's minted numbering can be reproduced here exactly.
    pub(crate) fn is_unminted(&self) -> bool {
        self.minted.get() == 0 && self.aliases.borrow().from_persisted.is_empty()
    }

    /// The names this request minted and the aliases it admitted, as rows.
    /// Interned ids are store facts and need no capture: another request that
    /// meets the same digest receives the same id.
    pub(crate) fn minted_names(&self) -> MintedSharedNames {
        let mut names = self
            .digests_by_id
            .borrow()
            .iter()
            .filter(|(id, _)| !id.is_interned())
            .map(|(id, digest)| (id.get() - SharedNameId::PER_REQUEST_BASE, *digest))
            .collect::<Vec<_>>();
        names.sort_unstable();
        let mut aliases = self
            .aliases
            .borrow()
            .from_persisted
            .iter()
            .map(|(&stored, &request)| (stored, request))
            .collect::<Vec<_>>();
        aliases.sort_unstable();
        MintedSharedNames {
            names,
            aliases,
            minted: self.minted.get(),
        }
    }

    /// Reproduce a build's minted numbering in this unminted request, so every
    /// shared-name id a snapshot carries denotes the same name here. Returns
    /// false, changing nothing, when this request already holds one of the
    /// digests: the numbering could then not be reproduced.
    pub(crate) fn seed_minted_names(&self, minted: &MintedSharedNames) -> bool {
        assert!(
            self.is_unminted(),
            "minted names seed only a request that has minted none"
        );
        if minted
            .names
            .iter()
            .any(|(_, digest)| self.ids.borrow().contains_key(digest))
        {
            return false;
        }
        for &(ordinal, digest) in &minted.names {
            self.remember_identity(digest, SharedNameId::per_request(ordinal));
        }
        let mut aliases = self.aliases.borrow_mut();
        for &(stored, request) in &minted.aliases {
            assert!(aliases.from_persisted.insert(stored, request).is_none());
            assert!(aliases.to_persisted.insert(request, stored).is_none());
        }
        self.minted.set(minted.minted);
        true
    }

    pub(crate) fn remember_identity(&self, digest: [u8; 32], id: SharedNameId) {
        if let Some(previous) = self.ids.borrow_mut().insert(digest, id) {
            assert_eq!(previous, id, "one digest keeps one request identity");
        }
        if let Some(previous) = self.digests_by_id.borrow_mut().insert(id, digest) {
            assert_eq!(previous, digest, "one request identity keeps one digest");
        }
    }

    /// Remember an observed catalog identity without making the next request
    /// repeat its seek. Only the committed ID enters the bounded store cache;
    /// the request may already have a different, publication-local alias.
    pub(crate) fn remember_stored_identity(
        &self,
        digest: [u8; 32],
        stored: SharedNameId,
        request: SharedNameId,
    ) {
        assert!(
            stored.is_interned(),
            "the store cache holds only committed IDs"
        );
        self.remember_identity(digest, request);
        self.cache.insert_shared_name(digest, stored);
    }

    /// Admit one blob's complete committed shared-name membership.
    ///
    /// Preserve IDs already used by this request and retain only differing
    /// aliases. Unencountered members remain in SQLite; the next `intern`
    /// resolves them there. Receipt-local maps die with this call, and aliases
    /// die with the existing request table, across any intervening crate stages.
    ///
    /// The publisher guarantees immutable digest/ID correspondence for unused
    /// names across receipts. Here we validate this receipt and all retained
    /// request/alias correspondences without retaining another catalog. Neither
    /// admission nor conversion issues SQL or caches request IDs in the store.
    /// Cancellation before installation leaves both alias directions unchanged.
    // B2 projection will call admission before exposing stored rows. Remove
    // this allowance when that separately owned integration lands.
    #[allow(dead_code)]
    #[doc(hidden)]
    pub fn admit_persisted_names(
        &self,
        membership: &[([u8; 32], SharedNameId)],
        cancellation: &CancellationToken,
    ) -> bool {
        let ids = self.ids.borrow();
        let mut aliases = self.aliases.borrow_mut();
        let mut by_digest = HashMap::default();
        let mut by_stored = HashMap::default();
        let mut differing = Vec::new();
        for &(digest, stored) in membership {
            if cancellation.is_cancelled() {
                return false;
            }
            assert!(
                stored.is_interned(),
                "a persisted shared name must be interned"
            );
            if let Some(previous) = by_digest.insert(digest, stored) {
                assert_eq!(
                    previous, stored,
                    "conflicting receipt digest correspondence"
                );
            }
            if let Some(previous) = by_stored.insert(stored, digest) {
                assert_eq!(
                    previous, digest,
                    "conflicting receipt stored correspondence"
                );
            }
            let request = ids.get(&digest).copied();
            if let Some(&previous) = aliases.from_persisted.get(&stored) {
                assert_eq!(
                    Some(previous),
                    request,
                    "conflicting stored alias correspondence"
                );
            }
            let Some(request) = request else {
                continue;
            };
            if request.is_interned() {
                assert_eq!(
                    request, stored,
                    "conflicting interned digest correspondence"
                );
            }
            if let Some(&previous) = aliases.to_persisted.get(&request) {
                assert_eq!(previous, stored, "conflicting request alias correspondence");
            }
            if request != stored {
                differing.push((request, stored));
            }
        }
        if cancellation.is_cancelled() {
            return false;
        }
        // One exclusive borrow covers both directions. No cancellation point
        // may split this installation after the receipt has been validated.
        for (request, stored) in differing {
            aliases.from_persisted.insert(stored, request);
            aliases.to_persisted.insert(request, stored);
        }
        true
    }
}

/// The interner one request uses: `resolution_identities` first, this
/// request's own range for a name the store has not interned.
#[derive(Debug)]
#[doc(hidden)]
pub struct StoreSharedNames<'a> {
    table: &'a SharedNameTable,
    connection: &'a Connection,
}

impl SharedNameInterner for StoreSharedNames<'_> {
    fn digest_for_id(&self, id: SharedNameId) -> Option<[u8; 32]> {
        self.table.digests_by_id.borrow().get(&id).copied()
    }

    fn from_persisted(&self, stored: SharedNameId) -> SharedNameId {
        assert!(
            stored.is_interned(),
            "a persisted shared name must be interned"
        );
        self.table
            .aliases
            .borrow()
            .from_persisted
            .get(&stored)
            .copied()
            .unwrap_or(stored)
    }

    fn to_persisted(&self, request: SharedNameId) -> Option<SharedNameId> {
        if request.is_interned() {
            Some(request)
        } else {
            self.table
                .aliases
                .borrow()
                .to_persisted
                .get(&request)
                .copied()
        }
    }

    fn intern(&self, digest: [u8; 32]) -> SharedNameId {
        if let Some(&id) = self.table.ids.borrow().get(&digest) {
            return id;
        }
        if let Some(id) = self.table.cache.shared_name(digest) {
            debug_assert!(id.is_interned(), "the store's cache holds only store facts");
            self.table.remember_identity(digest, id);
            return id;
        }
        let interned = self
            .connection
            .prepare_cached("SELECT id FROM resolution_identities WHERE identity_digest = ?1")
            .and_then(|mut statement| {
                statement
                    .query_row([digest.as_slice()], |row| row.get::<_, i64>(0))
                    .optional()
            })
            .unwrap_or_else(|error| panic!("reading the shared name table: {error}"));
        let id = match interned {
            Some(id) => {
                let id = SharedNameId::interned(id);
                // An interned id is a fact of the store and is never reused,
                // so the store keeps the answer for the next request.
                self.table.cache.insert_shared_name(digest, id);
                id
            }
            None => {
                let ordinal = self.table.minted.get();
                self.table.minted.set(
                    ordinal
                        .checked_add(1)
                        .expect("a request mints fewer shared names than u32 holds"),
                );
                SharedNameId::per_request(ordinal)
            }
        };
        self.table.remember_identity(digest, id);
        id
    }
}

#[cfg(any(test, feature = "test-support"))]
#[path = "resolution_dump.rs"]
mod resolution_dump;
