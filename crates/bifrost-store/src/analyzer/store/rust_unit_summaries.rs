//! Rust crate definition for the shared per-unit resolution summary.
//!
//! Rust-specific contexts and source facts are attached to shared summary IDs.
pub use brokk_bifrost_store_api::rust_unit_summaries::{
    RustBindingRead, RustCargoFileOwnerRow, RustCargoFileOwners, RustSummaryBindingCompletenessRow,
    RustSummaryBindingSurfaceRow, RustSummaryCargoRouteRow, RustSummaryModuleCandidateRow,
    RustSummaryPackageRow,
};

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static BINDING_PREFIX_READS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_binding_prefix_reads_for_test() -> (usize, usize) {
    BINDING_PREFIX_READS.with(|count| count.replace((0, 0)))
}
use std::collections::HashSet;
use std::collections::VecDeque;

pub(super) mod availability;
pub(super) mod currentness;
pub use currentness::RustSummaryCurrentness;
#[cfg(any(test, feature = "test-support"))]
pub use currentness::{
    DeclaredReceiptForTest, capture_declared_receipts_for_test, with_point_currentness_for_test,
};
pub(super) mod declared_inputs;
pub(crate) mod export_walk;
mod output_supplement;
pub(super) mod placement_impl;
pub(super) mod route_questions;
pub(in crate::analyzer::store) mod staged;
#[cfg(any(test, feature = "test-support"))]
pub use staged::poison::ForeignGapPoisonGuard;
pub(crate) mod structural_output;
pub(super) mod walk_receipt;
#[cfg(any(test, feature = "test-support"))]
pub(super) use availability::DIRECT_FILE_UNIT_KEYS;
pub use availability::{
    RustFileUnitAvailabilityEntry, RustUnavailableUnitCause, RustUnitAvailability,
    rust_file_unit_availability, rust_file_unit_availability_all, rust_name_unit_availability,
    rust_unit_availability,
};
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the walk receipt writer and B4 land in later slices"
    )
)]
pub(super) mod walk_census;
#[cfg(any(test, feature = "test-support"))]
pub(super) use route_questions::RUST_CONSULTED_UNIT_READS_PATHS_SQL;
pub use route_questions::{
    RUST_ADDED_EDGE_TARGET_SQL, RustSelectedUnitsPublication, published_unit_inputs_digest,
    rust_added_edge_targets_path, rust_broad_file_units, rust_broad_placement_rows,
    rust_crate_name_units, rust_detached_file_units, rust_file_units,
    rust_local_glob_closure_reads_paths, rust_package_units, rust_selected_file_unit_keys,
    rust_selected_units_known, rust_selected_units_known_for_path, rust_selection_has_overlay,
    rust_selection_overlay_paths, rust_unit_dependents, rust_unit_file_activity, rust_unit_inputs,
    rust_unit_package_rows, rust_unit_placement_activity, rust_units_read_paths,
};
#[cfg(any(test, feature = "test-support"))]
pub use route_questions::{
    explain_rust_route_questions, rust_broad_file_units_sql, rust_broad_placement_rows_sql,
    rust_crate_name_units_sql, take_rust_unit_inputs_trace,
};
pub(super) use structural_output::register_functions as register_digest_functions;

#[cfg(any(test, feature = "test-support"))]
use std::fmt::Debug;

use rusqlite::Connection;
use rusqlite::OptionalExtension;
use rusqlite::params;

use currentness::{
    SQL_ORDERED_CARRIED_CANDIDATE, read_rows, ready_carried_dependencies, selected_attachment,
    workspace_inventory_matches,
};

use super::unit_summaries::UnitDependency;
use super::unit_summaries::UnitImport;
use super::unit_summaries::UnitInputs;
use super::unit_summaries::UnitMember;
use super::unit_summaries::UnitOutputs;
use super::unit_summaries::UnitRead;
use super::unit_summaries::{
    ConsumedDependency, ForeignReader, InputFileValue, MemberInput, ReadKind, UnitCoordinate,
    UnitExport, UnitExportTarget, UnitInputFile, UnitSummaryInputRole, member_input_for_derivation,
};
use super::unit_summaries::{UnitSummaryDiscovery, UnitSummaryLanguage};

use super::AnalyzerStore;
use super::Result;
use super::StoreError;
use super::WorkspaceSnapshotId;
use super::WorkspaceSnapshots;

use crate::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};

use crate::analyzer::store::resolution_prepare::resolution_rows::language_code;
use crate::analyzer::store::resolution_prepare::resolution_rows::namespace_code;

use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;

use brokk_bifrost_core::analyzer::rust_facts::decode_rust_visibility;

use brokk_bifrost_rust::imports::resolve_rust_module_path_with_crate;
use brokk_bifrost_rust::imports::resolve_rust_module_segments_with_crate;

use brokk_bifrost_rust::usage::Domain as RustBindingDomain;
use brokk_bifrost_rust::usage::ModuleKey as RustModuleKey;
use brokk_bifrost_rust::usage::RustPathIdentity;
use brokk_bifrost_rust::usage::direct_import_scope_for_module_with_identity;

const GENERATED_NAME_OCCURRENCES_SQL: &str =
    "UPDATE rust_resolution_unit_summary_generated_names AS generated
         SET name_occurrences=(SELECT count(*) FROM (
           SELECT DISTINCT members.blob_id,names.declaration_id
           FROM rust_resolution_unit_summary_generated_names names
           JOIN resolution_unit_summary_members members USING(summary_id,member_ordinal)
           WHERE names.summary_id=generated.summary_id AND names.module_path=generated.module_path
           AND names.namespace=generated.namespace AND names.name=generated.name
           AND names.visibility=generated.visibility
           AND names.restricted_module_path IS generated.restricted_module_path
         )) WHERE generated.summary_id=?1";

/// Legacy-topology form of the Rust unit summary gap publication statement
/// (matched by [`staged::walk::gaps_sql`] via the staged walk oracle), exposed
/// for test-support tampered-row multi-hop propagation tests (#15082).
/// The statement that publishes the endpoints a unit's gap evidence names (#11187).
/// `?1` is the summary id; the summary's gap rows and members must already be written.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const GAP_REFERENCES_SQL: &str = include_str!("rust_unit_summary_gap_references.sql");
#[cfg(not(any(test, feature = "test-support")))]
const GAP_REFERENCES_SQL: &str = include_str!("rust_unit_summary_gap_references.sql");

/// Bump when normalized rows change without a changed input digest. New keyed
/// reads already rotate summaries through their input digest.
// Version 18 keeps scoped ambiguity out of member name-inventory obligations.
// Version 19 adds the published binding-authority rows to the surface digest.
// Version 20 separates module inventories from binding gaps at colliding paths.
// Version 23 preserves resolved subjects of otherwise unresolved trait impls.
#[doc(hidden)]
// Version 25 fills inactive inputs, placements, broad completeness and public-surface gaps.
// Version 26 writes shared summary rows on surface coordinates (#11183 M2).
// Version 27 fills the binding-authority owners, names, alternatives and blockers.
// Version 28 fills the inherent and unresolved inherent impls.
// Version 29 records every foreign unit read, settled-checked, in the consumed set (#11173 walk).
// (27 and 28 belong to the binding-authority and inherent-impl mirrors of #11173 M2b.)
// Version 30 resolves a foreign re-export through the consumed units' summary rows (#11173 walk).
// Version 31 stores no coordinate of another unit's rows and hashes the name-level child rows into the output (#11173 walk).
// Version 32 reads a trait impl's declaring unit by the name the topology gives it (#11173 walk).
// Version 38 classifies unresolved impl halves and lists members through resolved subjects (#11904).
// Version 39 carries foreign macro invocation name forms in unit summaries (#11173 gap phase B).
// Version 42 preserves explicit type/value binding precedence behind open inventories (#12014).
// Version 43 publishes each crate at its topology wave barrier and cuts off on the summary output (#11173 M4).
// Version 44 hashes the dependency crate name and public glob routes into the output (#11173 M5).
// Version 45 hashes binding authority, blocker evidence and all generated names (#11173 M5).
// Version 46 hashes gap presence and name-level evidence and target leaves (#11173 M5).
// Version 47 excludes demanded-only module binding names from output digests (#11905).
// Version 48 publishes symbolic declaration kinds and generated FQN certainty (#11173 M5).
// #11173: exact topology consumed frontier and validated transient read witnesses.
// Version 50 publishes gap evidence references and the locality-checked export and trait endpoint rows (#11187).
// Classifies unresolved impl halves and lists members through resolved subjects (#11904).
// Carries foreign macro invocation name forms (#11173 gap phase B).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn rust_unit_summary_derivation_identity_before_last_token() -> [u8; 32] {
    summary_derivation_identity(
        brokk_bifrost_core::lever_tokens::lever_identity_before_last_token(
            "rust-unit-summary-derivation",
            brokk_bifrost_core::lever_file!("rust-unit-summary-derivation.tokens"),
        ),
    )
}

pub fn rust_unit_summary_derivation_identity() -> [u8; 32] {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(identity) = super::rust_crates::derivation_identity_override() {
        return identity;
    }
    identity_with_crate_input(super::rust_crates::crate_input_identity())
}

pub(super) fn identity_with_crate_input(crate_input: [u8; 32]) -> [u8; 32] {
    static SUMMARY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        brokk_bifrost_core::lever_tokens::lever_identity(
            "rust-unit-summary-derivation",
            brokk_bifrost_core::lever_file!("rust-unit-summary-derivation.tokens"),
        )
    });
    compose_summary_derivation_identity(*SUMMARY, crate_input)
}

// Both lever histories and the bundle epoch declare the one producer,
// independently of topology. The crate history is frozen after #11173 M6-0.
#[cfg(any(test, feature = "test-support"))]
fn summary_derivation_identity(summary: [u8; 32]) -> [u8; 32] {
    compose_summary_derivation_identity(summary, super::rust_crates::crate_input_identity())
}

fn compose_summary_derivation_identity(summary: [u8; 32], crate_input: [u8; 32]) -> [u8; 32] {
    let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
        b"bifrost-rust-summary-derivation:v2",
    );
    hash.field("summary", &summary);
    hash.field("crate", &crate_input);
    hash.finish()
}
// Preserves explicit type/value binding precedence behind open inventories (#12014).
// Selects all workspace features plus global test (#12164).
// Publishes each crate at its topology wave barrier and cuts off on the summary output (#11173 M4).
// Hashes the dependency crate name and public glob routes into the output (#11173 M5).
// Hashes binding authority, blocker evidence and all generated names (#11173 M5).
// Hashes gap presence and name-level evidence and target leaves (#11173 M5).
// Excludes demanded-only module binding names from output digests (#11905).

pub(crate) const IMPORTING_FILES_FOR_MEMBER_SQL: &str = r#"
WITH target_declarations AS (
  SELECT target_unit.unit_key, target_export.module_path, target_export.namespace,
         target_export.name
  FROM main.blobs AS target_blob INDEXED BY sqlite_autoindex_blobs_1
  CROSS JOIN main.resolution_unit_summary_members AS target_member
    INDEXED BY resolution_unit_summary_members_path
    ON target_member.rel_path = ?2
  CROSS JOIN temp.selected_unit_member_blobs AS target_attachment
    ON target_attachment.summary_id = target_member.summary_id
   AND target_attachment.member_ordinal = target_member.member_ordinal
   AND target_attachment.blob_id = target_blob.id
  CROSS JOIN selected_rust_unit_summary_route_owners AS target_unit
    ON target_unit.summary_id = target_member.summary_id
  CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS target_export
    INDEXED BY rust_resolution_unit_summary_exports_surface_declaration
    ON target_export.summary_id = target_member.summary_id
   AND target_export.declaration_member_ordinal = target_member.member_ordinal
   AND target_export.origin = 'declaration'
  WHERE target_blob.blob_oid = ?1 AND target_blob.lang = 'rust' AND target_blob.parse_variant = x''
)
SELECT DISTINCT importer_member.rel_path
  FROM target_declarations AS target
  CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route
    INDEXED BY rust_resolution_unit_summary_import_routes_target_identity
    ON route.target_unit_key = target.unit_key
   AND route.target_module_path = target.module_path
   AND route.target_name = target.name
   AND route.namespace = target.namespace
  CROSS JOIN selected_rust_unit_summary_route_owners AS importer_unit
    ON importer_unit.summary_id = route.summary_id
  CROSS JOIN main.resolution_unit_summary_members AS importer_member
    ON importer_member.summary_id = route.summary_id
   AND importer_member.member_ordinal = route.member_ordinal
"#;

// Direct named imports also exist without a Cargo module placement. Match
// their AST-owned segments against the selected path naming, just as the
// forward imported-code-unit reader does. Summary route rows alone cannot
// represent a `crate::` import between independently detached files.
pub(super) const DIRECT_IMPORTERS_FOR_MEMBER_SQL: &str = r#"
WITH target_names AS (
  SELECT DISTINCT json_extract(name.value, '$[0]') AS short_name,
                  json_extract(name.value, '$[1]') AS exact_fqn
  FROM json_each(?3) AS name
  WHERE EXISTS (
    SELECT 1 FROM selected_workspace_file_versions AS files
    WHERE files.lang = 'rust' AND files.blob_oid = ?1 AND files.rel_path = ?2
  )
)
SELECT DISTINCT importer.rel_path, json(naming.package_components),
       json(naming.root_components), target.owner_module,
       json((SELECT json_group_array(segment.segment ORDER BY segment.ordinal)
         FROM main.source_import_segments AS segment
         WHERE segment.blob_id = source.blob_id AND segment.import_id = source.import_id)), names.exact_fqn
FROM target_names AS names
CROSS JOIN main.source_imports AS source INDEXED BY idx_source_imports_identifier
  ON source.identifier = names.short_name AND source.is_wildcard = 0
CROSS JOIN main.source_rust_import_targets AS target
  ON target.blob_id = source.blob_id AND target.source_import_id = source.import_id
CROSS JOIN main.blobs AS blob
  ON blob.id = source.blob_id AND blob.lang = 'rust' AND blob.parse_variant = x''
CROSS JOIN main.workspace_file_versions AS files INDEXED BY idx_workspace_file_versions_blob_root
  ON files.blob_oid = blob.blob_oid AND files.lang = blob.lang
 AND files.generation = blob.generation AND files.input_kind = 'source'
CROSS JOIN temp.selected_workspace_revisions AS revision
  ON revision.workspace_id = files.workspace_id AND revision.lang = files.lang
 AND revision.generation = files.generation AND files.valid_from <= revision.revision
 AND (files.valid_until IS NULL OR revision.revision < files.valid_until)
CROSS JOIN selected_rust_import_graph_members AS importer
  ON importer.blob_id = source.blob_id AND importer.rel_path = files.rel_path
 AND importer.workspace_id = revision.workspace_id AND importer.lang = revision.lang
 AND importer.generation = revision.generation AND importer.revision = revision.revision
CROSS JOIN main.rust_resolution_unit_summary_file_naming AS naming
  ON naming.summary_id = importer.summary_id
 AND naming.member_ordinal = importer.member_ordinal
WHERE target.is_extern_crate = 0
"#;

pub(crate) const PACKAGE_ROWS_SQL: &str = r#"
WITH selected_units AS (
  SELECT versions.workspace_id, versions.generation, versions.summary_id,
         versions.unit_key
  FROM temp.selected_workspace_revisions AS selected
  CROSS JOIN main.resolution_unit_summary_versions AS versions
    ON versions.workspace_id = selected.workspace_id
   AND versions.lang = selected.lang
   AND versions.generation = selected.generation
  CROSS JOIN main.resolution_unit_summaries AS summaries
    ON summaries.summary_id = versions.summary_id
  CROSS JOIN main.resolution_producer_epochs AS epochs
    ON epochs.lang = versions.lang
   AND epochs.producer_epoch = summaries.producer_epoch
  CROSS JOIN main.rust_resolution_unit_summary_versions AS rust_versions
    ON rust_versions.workspace_id = versions.workspace_id
   AND rust_versions.lang = versions.lang
   AND rust_versions.generation = versions.generation
   AND rust_versions.unit_key = versions.unit_key
   AND rust_versions.valid_from = versions.valid_from
   AND rust_versions.summary_id = versions.summary_id
  WHERE selected.lang = 'rust'
    /* UNIT_KEY_FILTER */
    AND versions.valid_from <= selected.revision
    AND (versions.valid_until IS NULL OR selected.revision < versions.valid_until)
    AND summaries.lang = 'rust'
    AND summaries.unit_kind = 'rust_crate'
    AND summaries.publication_state = 'complete'
    AND summaries.derivation_identity = ?1
)
SELECT members.rel_path, json(naming.package_components), contexts.crate_name,
       contexts.target_kind, blobs.blob_oid,
       EXISTS (
         SELECT 1 FROM temp.rust_unit_summary_placements AS root
         WHERE root.summary_id = members.summary_id
           AND root.member_ordinal = members.member_ordinal
           AND root.module_path = 'crate'
       ),
       EXISTS (
         SELECT 1 FROM temp.selected_rust_unplaced_placements AS lost
         WHERE lost.summary_id = members.summary_id
           AND lost.member_ordinal = members.member_ordinal
       ) AND NOT EXISTS (
         SELECT 1 FROM temp.rust_unit_summary_placements AS kept
         WHERE kept.summary_id = members.summary_id
           AND kept.member_ordinal = members.member_ordinal
       )
FROM selected_units AS units
CROSS JOIN main.resolution_unit_summary_members AS members
  ON members.summary_id = units.summary_id
CROSS JOIN temp.selected_workspace_file_versions AS files
  ON files.workspace_id = units.workspace_id
 AND files.lang = 'rust'
 AND files.generation = units.generation
 AND files.rel_path = members.rel_path
CROSS JOIN temp.selected_unit_member_blobs AS attachment
  ON attachment.summary_id = members.summary_id
 AND attachment.member_ordinal = members.member_ordinal
JOIN main.blobs AS blobs
  ON blobs.id = attachment.blob_id
 AND blobs.blob_oid = files.blob_oid
 AND blobs.lang = files.lang
 AND blobs.generation = files.generation
LEFT JOIN main.rust_resolution_unit_summary_contexts AS contexts
  ON contexts.summary_id = members.summary_id
LEFT JOIN main.rust_resolution_unit_summary_file_naming AS naming
  ON naming.summary_id = members.summary_id
 AND naming.member_ordinal = members.member_ordinal
"#;

/// Which Cargo manifest's targets compile each selected Rust source file
/// (#9055). A detached unit, for a file no Cargo target reaches, has no
/// manifest, so its row carries NULL. A Cargo target the inventory cannot
/// enumerate has no unit, so its files appear only in detached units. One row
/// per (member, unit); the reader groups them by file.
pub(crate) const CARGO_FILE_OWNER_ROWS_SQL: &str = r#"
SELECT members.rel_path, manifest.rel_path
FROM selected_rust_unit_members AS members
CROSS JOIN temp.selected_rust_unit_summaries AS units
  ON units.summary_id = members.summary_id
LEFT JOIN main.workspace_file_versions AS manifest
  ON manifest.file_version_id = units.manifest_file_version_id
"#;

pub(crate) const CARGO_ROUTE_ROWS_SQL: &str = r#"
WITH selected_units AS (
  SELECT versions.workspace_id, versions.generation, selected.revision,
         versions.summary_id, versions.unit_key,
         rust_versions.manifest_file_version_id
  FROM temp.selected_workspace_revisions AS selected
  CROSS JOIN main.resolution_unit_summary_versions AS versions
    ON versions.workspace_id = selected.workspace_id
   AND versions.lang = selected.lang
   AND versions.generation = selected.generation
  CROSS JOIN main.resolution_unit_summaries AS summaries
    ON summaries.summary_id = versions.summary_id
  CROSS JOIN main.resolution_producer_epochs AS epochs
    ON epochs.lang = versions.lang
   AND epochs.producer_epoch = summaries.producer_epoch
  CROSS JOIN main.rust_resolution_unit_summary_versions AS rust_versions
    ON rust_versions.workspace_id = versions.workspace_id
   AND rust_versions.lang = versions.lang
   AND rust_versions.generation = versions.generation
   AND rust_versions.unit_key = versions.unit_key
   AND rust_versions.valid_from = versions.valid_from
   AND rust_versions.summary_id = versions.summary_id
  WHERE selected.lang = 'rust'
    /* UNIT_KEY_FILTER */
    AND versions.valid_from <= selected.revision
    AND (versions.valid_until IS NULL OR selected.revision < versions.valid_until)
    AND summaries.lang = 'rust'
    AND summaries.unit_kind = 'rust_crate'
    AND summaries.derivation_identity = ?1
    AND summaries.publication_state = 'complete'
)
SELECT parent.unit_key, parent_manifest.rel_path,
       parent_context.target_kind, parent_context.crate_name, parent_context.edition,
       parent_context.development_capable,
       CASE WHEN parent_file.file_version_id IS NOT NULL THEN parent_member.rel_path END,
       json(parent_naming.root_components),
       dependency_names.extern_name, dependency_names.dependency_kind,
       dependencies.boundary, dependencies.dependency_unit_key,
       child_context.target_kind,
       CASE WHEN child_file.file_version_id IS NOT NULL THEN child_member.rel_path END,
       json(child_naming.root_components),
       child_manifest.rel_path
FROM selected_units AS parent
JOIN main.rust_resolution_unit_summary_contexts AS parent_context
  ON parent_context.summary_id = parent.summary_id
LEFT JOIN main.workspace_file_versions AS parent_manifest
  ON parent_manifest.file_version_id = parent.manifest_file_version_id
LEFT JOIN main.resolution_unit_summary_placements AS parent_placement
  ON parent_placement.summary_id = parent.summary_id
 AND parent_placement.container_path = ''
LEFT JOIN main.resolution_unit_summary_members AS parent_member
  ON parent_member.summary_id = parent_placement.summary_id
 AND parent_member.member_ordinal = parent_placement.member_ordinal
LEFT JOIN main.workspace_file_versions AS parent_file
  ON parent_file.workspace_id = parent.workspace_id
 AND parent_file.lang = 'rust'
 AND parent_file.generation = parent.generation
 AND parent_file.input_kind = 'source'
 AND parent_file.valid_from <= parent.revision
 AND (parent_file.valid_until IS NULL OR parent.revision < parent_file.valid_until)
 AND parent_file.rel_path = parent_member.rel_path
LEFT JOIN main.rust_resolution_unit_summary_file_naming AS parent_naming
  ON parent_naming.summary_id = parent_member.summary_id
 AND parent_naming.member_ordinal = parent_member.member_ordinal
LEFT JOIN main.resolution_unit_summary_dependencies AS dependencies
  ON dependencies.summary_id = parent.summary_id
LEFT JOIN main.rust_unit_summary_dependency_names AS dependency_names
  ON dependency_names.summary_id = dependencies.summary_id
 AND dependency_names.dependency_ordinal = dependencies.dependency_ordinal
LEFT JOIN main.resolution_unit_summary_versions AS child_versions
  ON dependencies.boundary = 'workspace'
 AND child_versions.workspace_id = parent.workspace_id
 AND child_versions.lang = 'rust'
 AND child_versions.generation = parent.generation
 AND child_versions.unit_key = dependencies.dependency_unit_key
 AND child_versions.valid_from <= parent.revision
 AND (child_versions.valid_until IS NULL OR parent.revision < child_versions.valid_until)
LEFT JOIN main.resolution_unit_summaries AS child_summaries
  ON child_summaries.summary_id = child_versions.summary_id
 AND child_summaries.lang = 'rust'
 AND child_summaries.unit_kind = 'rust_crate'
 AND child_summaries.derivation_identity = ?1
 AND child_summaries.publication_state = 'complete'
LEFT JOIN main.resolution_producer_epochs AS child_epochs
  ON child_epochs.lang = child_versions.lang
 AND child_epochs.producer_epoch = child_summaries.producer_epoch
LEFT JOIN main.rust_resolution_unit_summary_versions AS child_rust_versions
  ON child_rust_versions.workspace_id = child_versions.workspace_id
 AND child_rust_versions.lang = child_versions.lang
 AND child_rust_versions.generation = child_versions.generation
 AND child_rust_versions.unit_key = child_versions.unit_key
 AND child_rust_versions.valid_from = child_versions.valid_from
 AND child_rust_versions.summary_id = child_versions.summary_id
 AND child_epochs.lang IS NOT NULL
LEFT JOIN main.rust_resolution_unit_summary_contexts AS child_context
  ON child_context.summary_id = child_rust_versions.summary_id
LEFT JOIN main.workspace_file_versions AS child_manifest
  ON child_manifest.file_version_id = child_rust_versions.manifest_file_version_id
LEFT JOIN main.resolution_unit_summary_placements AS child_placement
  ON child_placement.summary_id = child_rust_versions.summary_id
 AND child_placement.container_path = ''
LEFT JOIN main.resolution_unit_summary_members AS child_member
  ON child_member.summary_id = child_placement.summary_id
 AND child_member.member_ordinal = child_placement.member_ordinal
LEFT JOIN main.workspace_file_versions AS child_file
  ON child_file.workspace_id = parent.workspace_id
 AND child_file.lang = 'rust'
 AND child_file.generation = parent.generation
 AND child_file.input_kind = 'source'
 AND child_file.valid_from <= parent.revision
 AND (child_file.valid_until IS NULL OR parent.revision < child_file.valid_until)
 AND child_file.rel_path = child_member.rel_path
LEFT JOIN main.rust_resolution_unit_summary_file_naming AS child_naming
  ON child_naming.summary_id = child_member.summary_id
 AND child_naming.member_ordinal = child_member.member_ordinal
"#;

// A file can cease to be detached when a module declaration places it in a
// Cargo target. The scoped topology pass may still carry its detached unit;
// import graph readers use the explicit placement whenever one is selected.
pub(crate) const RUST_IMPORT_GRAPH_MEMBER_SELECTION_SQL: &str = r#"
CREATE TEMP VIEW IF NOT EXISTS selected_rust_import_graph_members AS
SELECT member.* FROM selected_rust_unit_members AS member
CROSS JOIN main.rust_resolution_unit_summary_contexts AS context
  ON context.summary_id = member.summary_id
WHERE context.target_kind <> 'detached' OR NOT EXISTS (
  SELECT 1 FROM selected_rust_unit_members AS attached
  CROSS JOIN main.rust_resolution_unit_summary_contexts AS attached_context
    ON attached_context.summary_id = attached.summary_id
  WHERE attached.workspace_id = member.workspace_id
    AND attached.generation = member.generation
    AND attached.blob_id = member.blob_id AND attached.rel_path = member.rel_path
    AND attached_context.target_kind <> 'detached'
);
"#;

/// Immediate publication inputs of one already resolved binding, read strictly
/// from unit-summary tables (never legacy `rust_crate_*` tables). Provider
/// blob/scope coordinates are significant for block-local globs; zero means
/// a module owner.
pub(crate) const BINDING_PUBLICATION_INPUTS_SQL: &str =
    "SELECT provider.summary_id, prov.target_binding_module_path,
            0, 0, prov.target_binding_name,
            CASE prov.namespace WHEN 'module' THEN 'type' ELSE prov.namespace END
     FROM main.rust_resolution_unit_summary_effective_bindings AS eb
       INDEXED BY rust_resolution_unit_summary_effective_bindings_module_name
     CROSS JOIN main.rust_resolution_unit_summary_import_route_provenance AS prov
       INDEXED BY rust_resolution_unit_summary_import_route_provenance_binding
       ON prov.summary_id = eb.summary_id
      AND prov.route_provenance_ordinal = eb.route_provenance_ordinal
      AND prov.hop_ordinal = 0
     LEFT JOIN selected_rust_unit_summaries AS provider
       ON provider.unit_key = prov.target_unit_key
     WHERE ?4 = 0 AND eb.summary_id = ?1 AND eb.module_path = ?2
       AND eb.name = ?5 AND eb.namespace = ?6 AND eb.binder_scope = 0
       AND (?3 = 0 OR EXISTS(
             SELECT 1 FROM main.resolution_unit_summary_members AS member
             WHERE member.summary_id = eb.summary_id
               AND member.member_ordinal = eb.member_ordinal
               AND member.blob_id = ?3))
     UNION
     SELECT provider.summary_id, prov.target_binding_module_path,
            0, 0, prov.target_binding_name,
            CASE prov.namespace WHEN 'module' THEN 'type' ELSE prov.namespace END
     FROM main.rust_resolution_unit_summary_effective_bindings AS eb
       INDEXED BY rust_resolution_unit_summary_effective_bindings_module_name
     CROSS JOIN main.rust_resolution_unit_summary_import_route_provenance AS prov
       INDEXED BY rust_resolution_unit_summary_import_route_provenance_binding
       ON prov.summary_id = eb.summary_id
      AND prov.route_provenance_ordinal = eb.route_provenance_ordinal
      AND prov.hop_ordinal = 0
     LEFT JOIN selected_rust_unit_summaries AS provider
       ON provider.unit_key = prov.target_unit_key
     WHERE ?4 = 0 AND ?6 = 'type' AND eb.summary_id = ?1 AND eb.module_path = ?2
       AND eb.name = ?5 AND eb.namespace = 'module' AND eb.binder_scope = 0
       AND (?3 = 0 OR EXISTS(
             SELECT 1 FROM main.resolution_unit_summary_members AS member
             WHERE member.summary_id = eb.summary_id
               AND member.member_ordinal = eb.member_ordinal
               AND member.blob_id = ?3))
     UNION
     SELECT provider.summary_id, alt.provider_module_path,
            COALESCE(pm.blob_id, 0), COALESCE(alt.provider_native_scope, 0),
            alt.name, alt.namespace
     FROM main.rust_resolution_unit_summary_binding_owners AS owner
     CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS alt
       INDEXED BY rust_summary_alternatives_owner
       ON alt.summary_id = owner.summary_id
      AND alt.owner_handle = owner.owner_handle
      AND alt.namespace = ?6 AND alt.name = ?5
      AND alt.origin = 'glob' AND alt.provider_form <> 'none'
     LEFT JOIN main.resolution_unit_summary_members AS pm
       ON pm.summary_id = alt.summary_id
      AND pm.member_ordinal = alt.provider_member_ordinal
     LEFT JOIN selected_rust_unit_summaries AS provider
       ON provider.unit_key = alt.provider_unit_key
     WHERE ?4 = 0 AND owner.summary_id = ?1 AND owner.kind = 'module'
       AND owner.module_path = ?2
     UNION
     SELECT provider.summary_id, alt.provider_module_path,
            COALESCE(pm.blob_id, 0), COALESCE(alt.provider_native_scope, 0),
            alt.name, alt.namespace
     FROM main.resolution_unit_summary_members AS member
     CROSS JOIN main.rust_resolution_unit_summary_binding_owners AS owner
       ON owner.summary_id = member.summary_id
      AND owner.kind = 'local'
      AND owner.module_path = ?2
      AND owner.member_ordinal = member.member_ordinal
      AND owner.native_scope = ?4
     CROSS JOIN main.rust_resolution_unit_summary_binding_alternatives AS alt
       INDEXED BY rust_summary_alternatives_owner
       ON alt.summary_id = owner.summary_id
      AND alt.owner_handle = owner.owner_handle
      AND alt.namespace = ?6 AND alt.name = ?5
      AND alt.origin = 'glob' AND alt.provider_form <> 'none'
     LEFT JOIN main.resolution_unit_summary_members AS pm
       ON pm.summary_id = alt.summary_id
      AND pm.member_ordinal = alt.provider_member_ordinal
     LEFT JOIN selected_rust_unit_summaries AS provider
       ON provider.unit_key = alt.provider_unit_key
     WHERE ?4 > 0 AND member.summary_id = ?1 AND (?3 = 0 OR member.blob_id = ?3)
     UNION
     SELECT target.summary_id, route.target_module_path,
            0, 0, route.target_name, route.namespace
     FROM main.resolution_unit_summary_members AS member
     CROSS JOIN main.rust_resolution_unit_summary_import_routes AS route
       INDEXED BY rust_resolution_unit_summary_import_routes_module_scope
       ON route.summary_id = member.summary_id
      AND route.module_path = ?2
      AND route.member_ordinal = member.member_ordinal
      AND route.binder_scope = ?4
      AND route.namespace = ?6
      AND route.bound_name = ?5
     LEFT JOIN selected_rust_unit_summaries AS target
       ON target.unit_key = route.target_unit_key
     WHERE member.summary_id = ?1 AND (?3 = 0 OR member.blob_id = ?3)
     ORDER BY 1,2,3,4,5,6";

// Read each staged route once; the caller indexes members and placements in memory.
const STAGED_BINDING_PROVENANCE_READ_SQL: &str =
    "SELECT routes.blob_id,targets.source_import_id,routes.import_ordinal,routes.binder_scope,
          routes.module_path,routes.namespace,routes.name,routes.provider_crate_key,routes.provider_module_path,
          routes.provider_name,targets.visibility,targets.local_start,targets.is_extern_crate,
          routes.target_crate_key,routes.target_module_path,routes.target_name
         FROM $stage.binding_provenance routes JOIN source_rust_import_targets targets
          ON targets.blob_id=routes.blob_id AND targets.ordinal=routes.import_ordinal
         WHERE routes.unit_key=?1";

pub(crate) fn staged_binding_provenance_read_sql() -> String {
    staged::sql(STAGED_BINDING_PROVENANCE_READ_SQL)
}

pub(crate) const RUST_SUMMARY_BINDING_SURFACES_SQL: &str = r#"WITH RECURSIVE
requested_members AS (
  SELECT members.summary_id, members.member_ordinal, members.rel_path,
         json(naming.root_components) AS root_components
  FROM selected_rust_import_graph_members AS members
  CROSS JOIN main.rust_resolution_unit_summary_file_naming AS naming
    ON naming.summary_id = members.summary_id
   AND naming.member_ordinal = members.member_ordinal
  WHERE members.rel_path IN (SELECT value FROM json_each(?1))
),
binding_roots AS (
  SELECT members.summary_id, members.member_ordinal, members.rel_path,
         members.root_components, bindings.route_provenance_ordinal,
         bindings.module_path, bindings.name, bindings.namespace,
         bindings.visibility_kind, bindings.visibility_crate_root,
         bindings.visibility_module_path, bindings.target_unit_key,
         bindings.target_identity_id,
         route_source.import_id AS source_import_id,
         route_source.import_ordinal AS source_import_ordinal,
         route_source.target_unit_key AS edge_target_unit_key,
         bindings.target_module_path, bindings.target_name,
         route_source.target_unit_key AS first_target_unit_key,
         route_source.target_binding_module_path AS first_target_module_path,
         route_source.target_binding_name AS first_target_name
  FROM requested_members AS members
  CROSS JOIN main.rust_resolution_unit_summary_effective_bindings AS bindings
    INDEXED BY rust_resolution_unit_summary_effective_bindings_member_name
    ON bindings.summary_id = members.summary_id
   AND bindings.member_ordinal = members.member_ordinal
  LEFT JOIN main.rust_resolution_unit_summary_import_route_provenance AS route_source
    INDEXED BY rust_resolution_unit_summary_import_route_provenance_binding
    ON route_source.summary_id = bindings.summary_id
   AND route_source.member_ordinal = bindings.member_ordinal
   AND route_source.route_provenance_ordinal = bindings.route_provenance_ordinal
   AND route_source.hop_ordinal = 0
),
-- A consumed unit can publish the same names while moving a re-export's
-- origin. Early cutoff then reuses its consumers. Follow the symbolic target
-- in the selected summaries rather than the consumer's old origin/ordinal.
origin_targets(root_summary_id, root_member_ordinal, root_route_ordinal,
               unit_key, module_path, name, namespace) AS (
  SELECT roots.summary_id, roots.member_ordinal, roots.route_provenance_ordinal,
         COALESCE(roots.first_target_unit_key, roots.target_unit_key),
         COALESCE(roots.first_target_module_path, roots.target_module_path),
         COALESCE(roots.first_target_name, roots.target_name), roots.namespace
  FROM binding_roots AS roots WHERE roots.target_identity_id IS NOT NULL
  UNION
  SELECT targets.root_summary_id, targets.root_member_ordinal,
         targets.root_route_ordinal, exports.target_unit_key,
         exports.target_module_path, exports.target_name, targets.namespace
  FROM origin_targets AS targets
  CROSS JOIN selected_rust_unit_summary_route_owners AS owner
    ON owner.unit_key = targets.unit_key
  CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS exports
    ON exports.summary_id = owner.summary_id
   AND exports.module_path = targets.module_path AND exports.name = targets.name
   AND exports.namespace = targets.namespace
  WHERE exports.origin <> 'declaration'
),
roots AS (
  SELECT roots.summary_id, roots.member_ordinal, members.rel_path,
         json(naming.root_components) AS root_components,
         roots.route_provenance_ordinal, roots.module_path, roots.name, roots.namespace,
         roots.visibility_kind, roots.visibility_crate_root,
         roots.visibility_module_path, targets.unit_key AS target_unit_key,
         exports.identity_id AS target_identity_id,
         route_source.import_id AS source_import_id,
         route_source.import_ordinal AS source_import_ordinal,
         route_source.target_unit_key AS edge_target_unit_key,
         targets.module_path AS target_module_path, targets.name AS target_name
  FROM origin_targets AS targets
  CROSS JOIN main.rust_resolution_unit_summary_effective_bindings AS roots
    INDEXED BY rust_resolution_unit_summary_effective_bindings_route
    ON roots.summary_id = targets.root_summary_id
   AND roots.member_ordinal = targets.root_member_ordinal
   AND roots.route_provenance_ordinal = targets.root_route_ordinal
  CROSS JOIN selected_rust_import_graph_members AS members
    ON members.summary_id = roots.summary_id
   AND members.member_ordinal = roots.member_ordinal
  CROSS JOIN main.rust_resolution_unit_summary_file_naming AS naming
    ON naming.summary_id = members.summary_id
   AND naming.member_ordinal = members.member_ordinal
  LEFT JOIN main.rust_resolution_unit_summary_import_route_provenance AS route_source
    INDEXED BY rust_resolution_unit_summary_import_route_provenance_binding
    ON route_source.summary_id = roots.summary_id
   AND route_source.member_ordinal = roots.member_ordinal
   AND route_source.route_provenance_ordinal = roots.route_provenance_ordinal
   AND route_source.hop_ordinal = 0
  CROSS JOIN selected_rust_unit_summary_route_owners AS owner
    ON owner.unit_key = targets.unit_key
  CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS exports
    ON exports.summary_id = owner.summary_id
   AND exports.module_path = targets.module_path AND exports.name = targets.name
   AND exports.namespace = targets.namespace AND exports.origin = 'declaration'
  UNION ALL
  SELECT summary_id, member_ordinal, rel_path, root_components,
         route_provenance_ordinal, module_path, name, namespace,
         visibility_kind, visibility_crate_root, visibility_module_path,
         target_unit_key, target_identity_id,
         source_import_id, source_import_ordinal, edge_target_unit_key,
         target_module_path, target_name
  FROM binding_roots WHERE target_identity_id IS NULL
),
-- Drive both origin arms from requested roots. Reordering from historical
-- exports/placements would scan those tables and automatically index roots.
route_graph(root_summary_id, root_member_ordinal, root_route_ordinal,
            root_rel_path, root_module_path, root_name, root_namespace,
            root_visibility_kind, root_visibility_crate_root,
            root_visibility_module_path, root_target_module_path, root_target_name,
            root_components, origin_file, origin_root_components,
            summary_id, route_ordinal, route_name, route_file,
            root_source_import_id, root_source_import_ordinal,
            route_source_import_id, route_source_import_ordinal,
            edge_target_unit_key) AS (
  SELECT roots.summary_id, roots.member_ordinal, roots.route_provenance_ordinal,
         roots.rel_path, roots.module_path, roots.name, roots.namespace,
         roots.visibility_kind, roots.visibility_crate_root,
         roots.visibility_module_path, roots.target_module_path, roots.target_name,
         roots.root_components, origin_member.rel_path,
         json(origin_naming.root_components), roots.summary_id,
         roots.route_provenance_ordinal, roots.name, roots.rel_path,
         roots.source_import_id, roots.source_import_ordinal,
         roots.source_import_id, roots.source_import_ordinal,
         roots.edge_target_unit_key
  FROM roots
  CROSS JOIN selected_rust_unit_summary_route_owners AS origin_owner
    ON origin_owner.unit_key = roots.target_unit_key
  CROSS JOIN main.rust_resolution_unit_summary_exports_surface AS origin_export
    ON origin_export.summary_id = origin_owner.summary_id
   AND origin_export.module_path = roots.target_module_path
   AND origin_export.namespace = roots.namespace
   AND origin_export.name = roots.target_name
   AND origin_export.identity_id = roots.target_identity_id
   AND origin_export.origin = 'declaration'
  CROSS JOIN main.resolution_unit_summary_members AS origin_member
    ON origin_member.summary_id = origin_export.summary_id
   AND origin_member.member_ordinal = origin_export.declaration_member_ordinal
  CROSS JOIN temp.selected_unit_member_blobs AS origin_attachment
    ON origin_attachment.summary_id = origin_member.summary_id
   AND origin_attachment.member_ordinal = origin_member.member_ordinal
  CROSS JOIN main.rust_resolution_unit_summary_file_naming AS origin_naming
    ON origin_naming.summary_id = origin_member.summary_id
   AND origin_naming.member_ordinal = origin_member.member_ordinal
  WHERE roots.target_identity_id IS NOT NULL
  UNION ALL
  SELECT roots.summary_id, roots.member_ordinal, roots.route_provenance_ordinal,
         roots.rel_path, roots.module_path, roots.name, roots.namespace,
         roots.visibility_kind, roots.visibility_crate_root,
         roots.visibility_module_path, roots.target_module_path, roots.target_name,
         roots.root_components, origin_member.rel_path,
         json(origin_naming.root_components), roots.summary_id,
         roots.route_provenance_ordinal, roots.name, roots.rel_path,
         roots.source_import_id, roots.source_import_ordinal,
         roots.source_import_id, roots.source_import_ordinal,
         roots.edge_target_unit_key
  FROM roots
  CROSS JOIN selected_rust_unit_summary_route_owners AS origin_owner
    ON origin_owner.unit_key = roots.target_unit_key
  CROSS JOIN temp.rust_unit_summary_placements AS origin_placement
    ON origin_placement.summary_id = origin_owner.summary_id
   AND origin_placement.module_path = roots.target_module_path
  CROSS JOIN main.resolution_unit_summary_members AS origin_member
    ON origin_member.summary_id = origin_placement.summary_id
   AND origin_member.member_ordinal = origin_placement.member_ordinal
  CROSS JOIN temp.selected_unit_member_blobs AS origin_attachment
    ON origin_attachment.summary_id = origin_member.summary_id
   AND origin_attachment.member_ordinal = origin_member.member_ordinal
  CROSS JOIN main.source_rust_module_declarations AS declaration
    /* Rust-only derived-from blob until #11183 M3 converts Rust child rows */
    ON declaration.blob_id = origin_member.blob_id
   AND declaration.module_name = roots.target_name
  CROSS JOIN main.rust_resolution_unit_summary_file_naming AS origin_naming
    ON origin_naming.summary_id = origin_member.summary_id
   AND origin_naming.member_ordinal = origin_member.member_ordinal
  WHERE roots.target_identity_id IS NULL
  UNION
  SELECT graph.root_summary_id, graph.root_member_ordinal,
         graph.root_route_ordinal, graph.root_rel_path,
         graph.root_module_path, graph.root_name, graph.root_namespace,
         graph.root_visibility_kind, graph.root_visibility_crate_root,
         graph.root_visibility_module_path, graph.root_target_module_path,
         graph.root_target_name, graph.root_components, graph.origin_file,
         graph.origin_root_components, target_owner.summary_id,
         target.route_provenance_ordinal, target.name, target_member.rel_path,
         graph.root_source_import_id, graph.root_source_import_ordinal,
         target.source_import_id, target.source_import_ordinal,
         graph.edge_target_unit_key
  FROM route_graph AS graph
  CROSS JOIN main.rust_resolution_unit_summary_import_route_provenance AS route
    INDEXED BY rust_resolution_unit_summary_import_route_provenance_binding
    ON route.summary_id = graph.summary_id
   AND route.route_provenance_ordinal = graph.route_ordinal
  CROSS JOIN selected_rust_unit_summary_route_owners AS target_owner
    ON target_owner.unit_key = route.target_unit_key
  CROSS JOIN main.rust_resolution_unit_summary_effective_bindings AS target
    INDEXED BY rust_resolution_unit_summary_effective_bindings_module_name
    ON target.summary_id = target_owner.summary_id
   AND target.module_path = route.target_binding_module_path
   AND target.name = route.target_binding_name AND target.namespace = route.namespace
  CROSS JOIN main.resolution_unit_summary_members AS target_member
    ON target_member.summary_id = target.summary_id
   AND target_member.member_ordinal = target.member_ordinal
)
SELECT graph.root_member_ordinal, graph.root_route_ordinal,
       graph.root_rel_path, graph.root_module_path, graph.root_name,
       graph.root_namespace, graph.root_visibility_kind,
       graph.root_visibility_crate_root, graph.root_visibility_module_path,
       graph.root_target_module_path, graph.root_target_name,
       graph.root_components, graph.origin_file, graph.origin_root_components,
       graph.route_name, graph.route_file, graph.root_source_import_id,
       graph.root_source_import_ordinal, graph.route_source_import_id,
       graph.route_source_import_ordinal,
       root_context.crate_name, root_context.target_kind,
       edge_context.crate_name, edge_context.target_kind
FROM route_graph AS graph
LEFT JOIN main.rust_resolution_unit_summary_contexts AS root_context
  ON root_context.summary_id = graph.root_summary_id
LEFT JOIN selected_rust_unit_summary_route_owners AS edge_owner
  ON edge_owner.unit_key = graph.edge_target_unit_key
LEFT JOIN main.rust_resolution_unit_summary_contexts AS edge_context
  ON edge_context.summary_id = edge_owner.summary_id"#;

// A member is complete when it has no member-local gap and its unit has no
// blocking gap. Unit gaps are stored once per unit and read here, not copied to
// every member: the copies were most of the rows a cold build wrote (#6357).
// Named unresolved imports do not block: their bound names are known. A
// missing module has no names to inject into another member. A known name can
// have ambiguous targets without opening the member's name inventory, so an
// open inventory whose evidence is all scoped ambiguity does not block either;
// mixed or malformed inventories still prevent import-graph publication.
pub(crate) const RUST_SUMMARY_BINDING_COMPLETENESS_SQL: &str = r#"
SELECT members.summary_id, members.rel_path, json(naming.package_components),
       json(naming.root_components),
       EXISTS (
         SELECT 1 FROM main.rust_resolution_unit_summary_binding_completeness AS completeness
           INDEXED BY rust_resolution_unit_summary_binding_completeness_member
         WHERE completeness.summary_id = members.summary_id
           AND completeness.member_ordinal = members.member_ordinal
           AND completeness.complete = 1
       ) AND NOT EXISTS (
         SELECT 1 FROM main.rust_resolution_unit_summary_gaps AS gaps
         WHERE gaps.summary_id = members.summary_id
           AND gaps.gap_kind NOT IN ('unresolved_import', 'unplaced_module', 'dev_dependency_cycle_edge_dropped')
           AND NOT (gaps.gap_kind = 'open_export_inventory'
                 AND json_type(gaps.detail, '$.evidence') IS 'array'
                 AND json_array_length(gaps.detail, '$.evidence') > 0
                 AND NOT EXISTS (
                   SELECT 1 FROM json_each(gaps.detail, '$.evidence') AS evidence
                   WHERE CASE WHEN evidence.type = 'object' THEN
                     json_extract(evidence.value, '$.reason') IS 'InconsistentPrecedence'
                     AND json_type(evidence.value, '$.namespace') IS 'text'
                     AND json_extract(evidence.value, '$.namespace') IN ('type', 'value', 'macro')
                     AND json_type(evidence.value, '$.member_blob') IS 'integer'
                     AND json_extract(evidence.value, '$.member_blob') >= 0
                     AND json_type(evidence.value, '$.binder_scope') IS 'integer'
                     AND json_extract(evidence.value, '$.binder_scope') >= 0
                   ELSE 0 END IS NOT 1
                 ))
       ) AS complete
FROM selected_rust_import_graph_members AS members
JOIN main.rust_resolution_unit_summary_file_naming AS naming
  ON naming.summary_id = members.summary_id
 AND naming.member_ordinal = members.member_ordinal
WHERE members.rel_path IN (SELECT value FROM json_each(?1))
"#;

pub(crate) const RUST_SUMMARY_MODULE_CANDIDATES_SQL: &str = r#"
WITH candidates AS (
  SELECT CAST(json_extract(value, '$[0]') AS INTEGER) AS candidate_ordinal,
         CAST(json_extract(value, '$[1]') AS INTEGER) AS summary_id,
         json_extract(value, '$[2]') AS module_path
  FROM json_each(?1)
)
SELECT candidates.candidate_ordinal,
       containers.container_path IS NOT NULL,
       members.rel_path
FROM candidates
LEFT JOIN main.resolution_unit_summary_containers AS containers
  ON containers.summary_id = candidates.summary_id
 AND containers.container_path = CASE candidates.module_path WHEN 'crate' THEN '' ELSE candidates.module_path END
LEFT JOIN main.resolution_unit_summary_placements AS placements
  ON placements.summary_id = containers.summary_id
 AND placements.container_path = containers.container_path
LEFT JOIN main.resolution_unit_summary_members AS members
  ON members.summary_id = placements.summary_id
 AND members.member_ordinal = placements.member_ordinal
"#;

pub(in crate::analyzer::store) const STAGE_UNITS_SCHEMA_SQL: &str =
    "CREATE TEMP TABLE IF NOT EXISTS rust_unit_feature_selection(
    input_digest BLOB PRIMARY KEY
  ) WITHOUT ROWID;
  CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_units(
    unit_id INTEGER PRIMARY KEY,
    selected_unit_id INTEGER UNIQUE CHECK(selected_unit_id IS NULL OR selected_unit_id=unit_id),
    crate_key BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL,
    selected_digest BLOB,
    content_witness BLOB,
    inventory_complete INTEGER NOT NULL DEFAULT 1 CHECK(inventory_complete IN (0,1)),
    attempted INTEGER NOT NULL DEFAULT 0 CHECK(attempted IN (0,1)),
    pending INTEGER NOT NULL DEFAULT 0 CHECK(pending IN (0,1))
  ) STRICT;
  CREATE INDEX IF NOT EXISTS temp.rust_unit_summary_pending
    ON rust_unit_summary_units(unit_id) WHERE pending = 1;
  CREATE INDEX IF NOT EXISTS temp.rust_unit_summary_unattempted
    ON rust_unit_summary_units(unit_id) WHERE attempted = 0;";

pub(in crate::analyzer::store) const STAGE_SCHEMA_SQL: &str = "CREATE TEMP TABLE IF NOT EXISTS rust_unit_feature_selection(
    input_digest BLOB PRIMARY KEY
  ) WITHOUT ROWID;
  CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_units(
    unit_id INTEGER PRIMARY KEY,
    selected_unit_id INTEGER UNIQUE CHECK(selected_unit_id IS NULL OR selected_unit_id=unit_id),
    crate_key BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL,
    selected_digest BLOB,
    content_witness BLOB,
    inventory_complete INTEGER NOT NULL DEFAULT 1 CHECK(inventory_complete IN (0,1)),
    attempted INTEGER NOT NULL DEFAULT 0 CHECK(attempted IN (0,1)),
    pending INTEGER NOT NULL DEFAULT 0 CHECK(pending IN (0,1))
  ) STRICT;
  CREATE INDEX IF NOT EXISTS temp.rust_unit_summary_pending
    ON rust_unit_summary_units(unit_id) WHERE pending = 1;
  CREATE INDEX IF NOT EXISTS temp.rust_unit_summary_unattempted
    ON rust_unit_summary_units(unit_id) WHERE attempted = 0;
  DELETE FROM temp.rust_unit_summary_units;
  CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_inventory_edges(
    unit_key BLOB NOT NULL,
    dependency_key BLOB NOT NULL,
    PRIMARY KEY(unit_key,dependency_key)
  ) WITHOUT ROWID, STRICT;
  CREATE INDEX IF NOT EXISTS temp.rust_unit_summary_inventory_edges_dependency
    ON rust_unit_summary_inventory_edges(dependency_key);
  DELETE FROM temp.rust_unit_summary_inventory_edges;
  CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_owner_handles(
    owner_id INTEGER PRIMARY KEY,
    owner_handle INTEGER NOT NULL,
    member_ordinal INTEGER,
    module_path TEXT,
    rel_path TEXT,
    scope_identity BLOB,
    native_scope INTEGER,
    UNIQUE(module_path, rel_path, scope_identity)
  ) STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_carried(
        unit_id INTEGER PRIMARY KEY, summary_id INTEGER, topology_digest BLOB NOT NULL,
        selected_unit_id INTEGER NOT NULL CHECK(selected_unit_id=unit_id)
      ) STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_scheduler_slots(
        crate_key BLOB PRIMARY KEY, unit_id INTEGER NOT NULL, summary_id INTEGER
      ) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_dirty(unit_key BLOB PRIMARY KEY) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_pass_reads(
        kind TEXT NOT NULL,key_digest BLOB PRIMARY KEY,digest BLOB NOT NULL,unit_key BLOB) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS temp.rust_unit_summary_pass_reads_unit
        ON rust_unit_summary_pass_reads(unit_key);
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_proven_owners(
        unit_key BLOB PRIMARY KEY) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_proof_owners(
        unit_key BLOB PRIMARY KEY) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_family_certificates(
        provider_unit BLOB NOT NULL,old_digest BLOB NOT NULL,summary_id INTEGER NOT NULL,
        PRIMARY KEY(provider_unit,old_digest,summary_id)) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_barrier_frontiers(
        frontier_id INTEGER PRIMARY KEY,consumer_unit BLOB NOT NULL) STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_family_change_buckets(
        family TEXT NOT NULL,module TEXT NOT NULL,name TEXT NOT NULL,
        PRIMARY KEY(family,module,name)) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_proven_reads(
        owner BLOB NOT NULL,read_unit BLOB NOT NULL,unit_id INTEGER NOT NULL,
        PRIMARY KEY(owner,read_unit)) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_proven_reuse(
        unit_id INTEGER PRIMARY KEY,unit_key BLOB NOT NULL) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_reuse_blocked(
        unit_id INTEGER PRIMARY KEY) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_reuse_candidates(
        unit_id INTEGER PRIMARY KEY) WITHOUT ROWID;";

/// Takes the (iterations, VM steps) of the store's carried-reuse batch statement since the
/// last call. The counts belong to the store, so tests running in one process each read
/// only their own work.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_carried_reuse_batch_stats_for_test(store: &super::AnalyzerStore) -> (u64, u64) {
    use std::sync::atomic::Ordering;
    let stats = &store.cache_budget.rust_carried_reuse_stats;
    (
        stats[0].swap(0, Ordering::Relaxed),
        stats[1].swap(0, Ordering::Relaxed),
    )
}

pub(super) const STAGE_UNITS_SQL: &str = concat!("INSERT INTO temp.rust_unit_summary_units(unit_id, selected_unit_id, crate_key, label, selected_digest, content_witness)
 SELECT feature.pass_unit_id, CASE WHEN publication.digest IS NOT NULL THEN feature.pass_unit_id END, feature.unit_key,
   COALESCE(context.crate_name || ' [' || context.target_kind || ']', feature.manifest_path || ' [unpublished]'),
   publication.digest, publication.digest
 FROM (SELECT feature.*,row_number() OVER (ORDER BY feature.unit_key) AS pass_unit_id
       FROM temp.rust_discovery_features feature) feature
 LEFT JOIN main.resolution_unit_summary_versions version
   ON version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
  AND version.unit_key=feature.unit_key AND version.valid_from<=?3
  AND (version.valid_until IS NULL OR ?3<version.valid_until)
 LEFT JOIN main.resolution_unit_summaries summary ON summary.summary_id=version.summary_id
   AND summary.unit_key=version.unit_key
   AND summary.lang='rust' AND summary.unit_kind='rust_crate'
   AND summary.publication_state='complete' AND summary.derivation_identity=?4
   AND summary.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
   AND EXISTS(SELECT 1 FROM main.rust_unit_manifest_bindings binding
     WHERE binding.workspace_id=?1 AND binding.lang='rust' AND binding.generation=?2
       AND binding.unit_key=feature.unit_key AND binding.eligible=1 AND binding.valid_from<=?3
       AND (binding.valid_until IS NULL OR ?3<binding.valid_until)
       AND (binding.manifest_file_version_id IS NULL OR EXISTS(
         SELECT 1 FROM main.workspace_file_versions manifest
         WHERE manifest.file_version_id=binding.manifest_file_version_id
           AND manifest.workspace_id=?1 AND manifest.lang='rust' AND manifest.generation=?2
           AND manifest.input_kind='configuration' AND manifest.file_present=1
           AND manifest.valid_from<=?3 AND (manifest.valid_until IS NULL OR ?3<manifest.valid_until))))
 LEFT JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=summary.summary_id
 LEFT JOIN main.rust_resolution_unit_summary_versions rust_version
   ON rust_version.workspace_id=version.workspace_id AND rust_version.lang=version.lang
  AND rust_version.generation=version.generation AND rust_version.unit_key=version.unit_key
  AND rust_version.profile_digest=version.profile_digest AND rust_version.valid_from=version.valid_from
  AND rust_version.summary_id=summary.summary_id
  AND ", super::rust_crates::derivation::non_conflicted_active_attachment_sql!("rust_version.summary_id", "feature.unit_key", "?1", "?2", "?3"), "
 LEFT JOIN main.resolution_unit_summary_reads publication
   ON publication.summary_id=rust_version.summary_id AND publication.kind='context_publication'
  AND (SELECT count(*) FROM main.resolution_unit_summary_reads read
       WHERE read.summary_id=rust_version.summary_id AND read.kind='context_publication')=1
 ORDER BY feature.unit_key");

#[test]
fn discovery_stage_assigns_pass_handles_to_unpublished_units() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = super::sealed_families::Fixture::new(&conn);
    prepare_feature_stage(&conn, None).unwrap();
    conn.execute_batch(
        "INSERT INTO temp.rust_discovery_features VALUES(zeroblob(32),zeroblob(32),1,NULL,'a/Cargo.toml','');
         INSERT INTO temp.rust_discovery_features VALUES(CAST(zeroblob(31)||X'01' AS BLOB),zeroblob(32),1,NULL,'b/Cargo.toml','');",
    )
    .unwrap();
    conn.prepare_cached(STAGE_UNITS_SQL)
        .unwrap()
        .execute(params!["w", 0, 1, [0u8; 32]])
        .unwrap();
    let units = conn
        .prepare_cached(
            "SELECT unit_id,selected_unit_id FROM temp.rust_unit_summary_units ORDER BY unit_id",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(units, [(1, None), (2, None)]);

    // A persisted summary's row ID belongs to a different identity space.
    conn.execute_batch(
        "PRAGMA foreign_keys=OFF;
         DELETE FROM temp.rust_unit_summary_units;
         INSERT INTO resolution_producer_epochs VALUES('rust','fixture') ON CONFLICT(lang) DO UPDATE SET producer_epoch='fixture';
         INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state)
           VALUES(900000,'rust','rust_crate',zeroblob(32),zeroblob(32),'fixture',zeroblob(32),1,zeroblob(32),'complete');
         INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
           VALUES(printf('%064d',0),'rust',0,zeroblob(32),1,900000);
         INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
           VALUES(printf('%064d',0),'rust',0,zeroblob(32),zeroblob(32),1,900000);
         INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable)
           VALUES(900000,'lib','a','2021','std',jsonb('[]'),1,0);
         INSERT INTO rust_unit_manifest_bindings(workspace_id,lang,generation,unit_key,valid_from,eligible)
           VALUES(printf('%064d',0),'rust',0,zeroblob(32),1,1);
         INSERT INTO resolution_unit_summary_reads VALUES(900000,0,'context_publication',zeroblob(32),zeroblob(32));",
    )
    .unwrap();
    conn.prepare_cached(STAGE_UNITS_SQL)
        .unwrap()
        .execute(params!["0".repeat(64), 0, 1, [0u8; 32]])
        .unwrap();
    let handles: (i64, i64) = conn
        .query_row(
            "SELECT unit_id,selected_unit_id FROM temp.rust_unit_summary_units WHERE crate_key=zeroblob(32)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(handles, (1, 1));

    // Attachment identity is the persisted summary, never the pass handle.
    let attachment_sql = concat!(
        "SELECT ",
        currentness::selected_attachment!("?1"),
        " FROM resolution_unit_summary_versions versions WHERE versions.summary_id=900000"
    );
    let admitted = |handle: Option<i64>| {
        conn.query_row(attachment_sql, [handle], |row| row.get::<_, bool>(0))
            .unwrap()
    };
    assert!(admitted(Some(1)));
    assert!(!admitted(None));
    conn.execute(
        "UPDATE rust_resolution_unit_summary_versions SET summary_id=900001",
        [],
    )
    .unwrap();
    assert!(!admitted(Some(1)));
}

// A library consumes dev-dependencies without ordering on them. Preserve each
// named edge's role instead of inferring ordering from the consumed set.
pub(super) const STAGE_DEPENDENCY_EDGES_SQL: &str = "INSERT INTO temp.unit_summary_edges(unit_id, dependency_unit_id, orders)
 SELECT owner.unit_id, child.unit_id, MAX(names.role <> 'dev')
 FROM temp.rust_unit_summary_units owner
 JOIN main.resolution_unit_summary_versions version ON version.workspace_id=?1 AND version.lang='rust'
   AND version.generation=?2 AND version.unit_key=owner.crate_key AND version.valid_from<=?3
   AND (version.valid_until IS NULL OR ?3<version.valid_until)
 JOIN main.resolution_unit_summaries summary ON summary.summary_id=version.summary_id
   AND summary.publication_state='complete' AND summary.derivation_identity=?4
   AND summary.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
 JOIN main.resolution_unit_summary_dependencies dependency ON dependency.summary_id=summary.summary_id
   AND dependency.boundary='workspace'
 JOIN main.resolution_unit_summary_dependency_names names USING(summary_id,dependency_ordinal)
 JOIN temp.rust_unit_summary_units child ON child.crate_key=dependency.dependency_unit_key
 GROUP BY owner.unit_id,child.unit_id";

/// Selected Cargo inventory, staged before any topology worker publishes.
pub(super) struct SummaryInventoryUnit {
    pub key: [u8; 32],
    pub label: String,
    pub pass_unit_id: Option<super::rust_crates::PassUnitId>,
    pub selected_digest: Option<[u8; 32]>,
    pub inventory_complete: bool,
    pub pending: bool,
    pub dependencies: Vec<[u8; 32]>,
}

/// Initialize the pass-owned feature input beside the summary staging tables.
/// Staged projections are facts for this attempt, not a discovery certificate.
pub(super) fn prepare_feature_stage(conn: &Connection, digest: Option<&[u8; 32]>) -> Result<()> {
    retry_failed_cleanup(conn)?;
    conn.execute_batch(STAGE_UNITS_SCHEMA_SQL)?;
    conn.execute_batch(STAGE_SCHEMA_SQL)?;
    // A previous failed cleanup must never donate attempt rows to a new pass.
    // A replacement file is opened lazily by the first actual worker product.
    staged::clear(conn)?;
    super::rust_feature_projections::prepare(conn)?;
    declared_inputs::prepare(conn)?;
    conn.execute_batch(
        "DELETE FROM temp.rust_unit_feature_selection;
        DELETE FROM temp.rust_discovery_features;
        DELETE FROM temp.rust_discovery_feature_packages;",
    )?;
    if let Some(digest) = digest {
        conn.prepare_cached("INSERT INTO temp.rust_unit_feature_selection VALUES(?1)")?
            .execute([digest.as_slice()])?;
    }
    Ok(())
}

/// Failed cleanup is a recovery path. Ordinary passes do not repeat these
/// DELETEs or add a currentness query to the hot path.
pub(super) fn retry_failed_cleanup(conn: &Connection) -> Result<()> {
    if staged::cleanup_state(conn).needs_retry() {
        conn.execute_batch(STAGE_SCHEMA_SQL)?;
        super::rust_feature_projections::prepare(conn)?;
        conn.prepare_cached("DELETE FROM temp.rust_unit_summary_owner_handles")?
            .execute([])?;
        super::unit_summaries::reset_after_failed_rust_cleanup(conn)?;
    }
    Ok(())
}

pub(super) fn stage_inventory(
    conn: &Connection,
    units: &[SummaryInventoryUnit],
    order: &[i64],
) -> Result<()> {
    conn.execute_batch(STAGE_UNITS_SCHEMA_SQL)?;
    conn.execute_batch(STAGE_SCHEMA_SQL)?;
    let rows = units
        .iter()
        .enumerate()
        .map(|(id, unit)| {
            debug_assert!(
                unit.pass_unit_id.is_none_or(|handle| handle.0 == id as i64),
                "a pass handle must identify its staged unit"
            );
            serde_json::json!([
                id,
                lower_hex_string(&unit.key),
                unit.label,
                unit.pass_unit_id.map(|id| id.0),
                unit.pending,
                unit.selected_digest.as_ref().map(lower_hex_string),
                unit.inventory_complete
            ])
        })
        .collect::<Vec<_>>();
    conn.prepare_cached(
        "INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,label,selected_unit_id,pending,selected_digest,content_witness,inventory_complete)
        SELECT value->>0,unhex(value->>1),value->>2,value->>3,value->>4,unhex(value->>5),unhex(value->>5),value->>6 FROM json_each(?1)",
    )?
    .execute([serde_json::to_string(&rows).expect("inventory rows serialize")])?;
    conn.prepare_cached(
        "INSERT INTO temp.unit_summary_work SELECT unit_id FROM temp.rust_unit_summary_units WHERE selected_unit_id IS NOT NULL OR pending = 1")?.execute([],
    )?;
    let edges = units
        .iter()
        .flat_map(|unit| {
            unit.dependencies
                .iter()
                .map(|key| serde_json::json!([lower_hex_string(&unit.key), lower_hex_string(key)]))
        })
        .collect::<Vec<_>>();
    conn.prepare_cached(
        "INSERT INTO temp.rust_unit_summary_inventory_edges(unit_key,dependency_key)
        SELECT DISTINCT unhex(value->>0),unhex(value->>1) FROM json_each(?1)",
    )?
    .execute([serde_json::to_string(&edges).expect("edges serialize")])?;
    conn.prepare_cached(
        "INSERT INTO temp.unit_summary_edges(unit_id,dependency_unit_id)
        SELECT owner.unit_id, child.unit_id
        FROM temp.rust_unit_summary_inventory_edges AS edges
        JOIN temp.rust_unit_summary_units AS owner ON owner.crate_key = edges.unit_key
        JOIN temp.rust_unit_summary_units AS child ON child.crate_key = edges.dependency_key
        JOIN temp.unit_summary_work AS active_owner ON active_owner.unit_id = owner.unit_id
        JOIN temp.unit_summary_work AS active_child ON active_child.unit_id = child.unit_id",
    )?
    .execute([])?;
    conn.prepare_cached(
        "INSERT INTO temp.unit_summary_order(unit_id) SELECT input.value FROM json_each(?1) AS input
        JOIN temp.unit_summary_work AS active ON active.unit_id = input.value ORDER BY input.key")?.execute([serde_json::to_string(order).expect("unit order serializes")],
    )?;
    Ok(())
}

/// Remove detached units whose files are now placed in a Cargo unit. Their
/// settled keys must leave the generic order so finish_pass retires any version
/// already reused or published during an earlier wave of this attempt.
#[allow(dead_code)]
pub(super) fn retire_absorbed_units(conn: &Connection, keys: &str) -> Result<Vec<[u8; 32]>> {
    for table in [
        "unit_summary_candidates",
        "unit_summary_work",
        "unit_summary_order",
        "unit_summary_reads",
        "unit_summary_fixpoint",
        "rust_unit_summary_carried",
        "rust_unit_summary_proven_reuse",
    ] {
        conn.prepare_cached(&format!(
            "DELETE FROM temp.{table} WHERE unit_id IN (
                SELECT unit_id FROM temp.rust_unit_summary_units
                WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1)))"
        ))?
        .execute([keys])?;
    }
    conn.prepare_cached(
        "DELETE FROM temp.unit_summary_edges
        WHERE unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_units
            WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1)))
           OR dependency_unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_units
            WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1)))",
    )?
    .execute([keys])?;
    conn.prepare_cached(
        "DELETE FROM temp.rust_unit_summary_scheduler_slots
         WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1))",
    )?
    .execute([keys])?;
    conn.prepare_cached(
        "DELETE FROM temp.rust_unit_summary_inventory_edges
        WHERE unit_key IN (SELECT unhex(value) FROM json_each(?1))
           OR dependency_key IN (SELECT unhex(value) FROM json_each(?1))",
    )?
    .execute([keys])?;
    let retired = conn
        .prepare_cached(
            "DELETE FROM temp.rust_unit_summary_units
        WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1)) RETURNING crate_key",
        )?
        .query_map([keys], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(retired)
}

/// Mark newly reached topology work before choosing carried first publications.
pub(super) fn note_pending(conn: &Connection, keys: &[[u8; 32]]) -> Result<()> {
    let keys = keys.iter().map(lower_hex_string).collect::<Vec<_>>();
    let encoded = serde_json::to_string(&keys).expect("pending keys serialize");
    conn.prepare_cached(
        "UPDATE temp.rust_unit_summary_carried SET summary_id=NULL
        WHERE unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_units
                          WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1)))",
    )?
    .execute([&encoded])?;
    conn.prepare_cached(
        "UPDATE temp.rust_unit_summary_scheduler_slots SET summary_id=NULL
        WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1))",
    )?
    .execute([&encoded])?;
    let units = conn.prepare_cached("UPDATE temp.rust_unit_summary_units SET pending = 1
        WHERE pending = 0 AND crate_key IN (SELECT unhex(value) FROM json_each(?1)) RETURNING unit_id")?
        .query_map([encoded], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    register_units(conn, &units)
}

/// Copy the scheduler's exact live slots to the writer's pass-local staging.
pub(super) fn stage_scheduler_slots(conn: &Connection, schedule: &Connection) -> Result<()> {
    let slots = schedule
        .prepare_cached("SELECT crate_key,unit_id,summary_id FROM temp.rust_schedule_live")?
        .query_map([], |row| {
            Ok((
                row.get::<_, [u8; 32]>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })?
        .map(|row| {
            let (key, topology, summary) = row?;
            Ok(serde_json::json!([
                lower_hex_string(&key),
                topology,
                summary
            ]))
        })
        .collect::<rusqlite::Result<Vec<_>>>()?;
    conn.execute_batch("DELETE FROM temp.rust_unit_summary_scheduler_slots")?;
    conn.prepare_cached(
        "INSERT INTO temp.rust_unit_summary_scheduler_slots
        SELECT unhex(value->>0),value->>1,value->>2 FROM json_each(?1)",
    )?
    .execute([serde_json::to_string(&slots).expect("scheduler slots serialize")])?;
    Ok(())
}

/// An unscheduled missing topology is unavailable, not pending. Activate its
/// stable handle and inventory edges only if a later wave actually reaches it.
fn register_units(conn: &Connection, ids: &[i64]) -> Result<()> {
    let ids_json = serde_json::to_string(ids).expect("unit ids serialize");
    conn.prepare_cached(
        "INSERT INTO temp.unit_summary_work SELECT value FROM json_each(?1) WHERE true
            ON CONFLICT DO NOTHING",
    )?
    .execute([&ids_json])?;
    conn.prepare_cached(
        "INSERT INTO temp.unit_summary_order(unit_id) SELECT value FROM json_each(?1)
        WHERE true ORDER BY value ON CONFLICT DO NOTHING",
    )?
    .execute([&ids_json])?;
    conn.prepare_cached("WITH changed(unit_key) AS (
        SELECT crate_key FROM temp.rust_unit_summary_units WHERE unit_id IN (SELECT value FROM json_each(?1))
      ), affected AS (
        SELECT * FROM temp.rust_unit_summary_inventory_edges WHERE unit_key IN (SELECT unit_key FROM changed)
        UNION
        SELECT * FROM temp.rust_unit_summary_inventory_edges WHERE dependency_key IN (SELECT unit_key FROM changed)
      )
      INSERT INTO temp.unit_summary_edges(unit_id,dependency_unit_id)
      SELECT owner.unit_id,child.unit_id FROM affected AS edges
      JOIN temp.rust_unit_summary_units AS owner ON owner.crate_key = edges.unit_key
      JOIN temp.rust_unit_summary_units AS child ON child.crate_key = edges.dependency_key
      JOIN temp.unit_summary_work AS active_owner ON active_owner.unit_id = owner.unit_id
      JOIN temp.unit_summary_work AS active_child ON active_child.unit_id = child.unit_id
      WHERE true ON CONFLICT DO NOTHING")?.execute([&ids_json])?;
    Ok(())
}

/// The selected key and handle travel together from discovery or derivation.
pub(super) struct SummarySelection {
    pub key: [u8; 32],
    pub pass_unit_id: super::rust_crates::PassUnitId,
    pub detached_label: Option<String>,
    pub selected_digest: Option<[u8; 32]>,
    /// The worker's produced content witness, carried in memory so the
    /// summary-native staged check never reads the legacy topology row.
    pub content_witness: Option<[u8; 32]>,
}

pub(super) fn attach_selections(
    conn: &Connection,
    selections: &[SummarySelection],
) -> Result<Vec<(i64, [u8; 32])>> {
    let mut keys = std::collections::BTreeSet::new();
    for selection in selections {
        assert!(
            keys.insert(&selection.key),
            "duplicate summary selection: {:?}",
            selection.key
        );
    }
    let mut units = Vec::with_capacity(selections.len());
    let mut remaining = selections;
    // Use a fixed set of statement shapes, with typed SQLite parameters and
    // at most one batch of bindings live while reading RETURNING.
    for width in [64, 8, 1] {
        if remaining.len() < width {
            continue;
        }
        let values = vec!["(?,?,?,?,?)"; width].join(",");
        let sql = format!(
            "WITH input(crate_key,unit_id,label,selected_digest,content_witness) AS (VALUES {values})
             INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,selected_unit_id,label,selected_digest,content_witness)
             SELECT input.unit_id,input.crate_key,input.unit_id,COALESCE(input.label,units.label),input.selected_digest,input.content_witness
             FROM input LEFT JOIN temp.rust_unit_summary_units AS units USING(crate_key)
             WHERE true ON CONFLICT(crate_key) DO UPDATE SET selected_unit_id=excluded.selected_unit_id,
                 selected_digest=excluded.selected_digest,content_witness=excluded.content_witness,pending=0
             WHERE rust_unit_summary_units.unit_id=excluded.unit_id
             RETURNING unit_id,crate_key"
        );
        let mut statement = conn.prepare_cached(&sql)?;
        let mut batches = remaining.chunks_exact(width);
        for batch in batches.by_ref() {
            let params = batch.iter().flat_map(|selection| {
                [
                    &selection.key as &dyn rusqlite::ToSql,
                    &selection.pass_unit_id.0,
                    &selection.detached_label,
                    &selection.selected_digest,
                    &selection.content_witness,
                ]
            });
            for row in statement.query_map(rusqlite::params_from_iter(params), |row| {
                Ok((row.get(0)?, row.get(1)?))
            })? {
                units.push(row?);
            }
        }
        remaining = batches.remainder();
    }
    assert_eq!(
        units.len(),
        selections.len(),
        "each summary selection must match its pass-local unit handle"
    );
    units.sort_unstable_by_key(|&(id, _)| id);
    let ids = units.iter().map(|&(id, _)| id).collect::<Vec<_>>();
    register_units(conn, &ids)?;
    Ok(units)
}

#[test]
fn attached_units_keep_the_scheduler_pass_handle() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    super::unit_summaries::initialize_staging(&conn).unwrap();
    prepare_feature_stage(&conn, None).unwrap();
    let inventory = [1u8, 2].map(|id| SummaryInventoryUnit {
        key: [id; 32],
        label: format!("cargo{id}"),
        pass_unit_id: None,
        selected_digest: None,
        inventory_complete: true,
        pending: true,
        dependencies: Vec::new(),
    });
    stage_inventory(&conn, &inventory, &[0, 1]).unwrap();
    let selections = [
        SummarySelection {
            key: [1; 32],
            pass_unit_id: super::rust_crates::PassUnitId(0),
            detached_label: None,
            selected_digest: None,
            content_witness: None,
        },
        SummarySelection {
            key: [3; 32],
            pass_unit_id: super::rust_crates::PassUnitId(2),
            detached_label: Some("detached".into()),
            selected_digest: None,
            content_witness: None,
        },
    ];
    assert_eq!(
        attach_selections(&conn, &selections).unwrap(),
        [(0, [1; 32]), (2, [3; 32])]
    );
}

pub(super) fn note_attempted(conn: &Connection, units: &[i64]) -> Result<()> {
    conn.prepare_cached(
        "UPDATE temp.rust_unit_summary_units SET attempted = 1
        WHERE unit_id IN (SELECT value FROM json_each(?1))",
    )?
    .execute([serde_json::to_string(units).expect("unit ids serialize")])?;
    Ok(())
}

// The selected headers are staged once, before any carried publication. Missing
// or damaged headers seed the dirty closure just like changed topology units.
// Every consumed edge participates, including unordered and absent-unit reads.
fn stage_carried_candidates(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
) -> Result<()> {
    let _timing = crate::profiling::scope("rust_unit_summaries.reuse_unaffected_carried");
    conn.execute_batch("DELETE FROM temp.rust_unit_summary_carried; DELETE FROM temp.rust_unit_summary_dirty; DELETE FROM temp.rust_unit_summary_pass_reads;")?;
    let epoch: String = conn
        .prepare_cached("SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust'")?
        .query_row([], |row| row.get(0))?;
    let reads = read_rows(&epoch)
        .into_iter()
        .map(|read| {
            serde_json::json!([
                read.kind,
                lower_hex_string(&read.key_digest),
                lower_hex_string(&read.digest)
            ])
        })
        .collect::<Vec<_>>();
    conn.prepare_cached("INSERT INTO temp.rust_unit_summary_pass_reads(kind,key_digest,digest) SELECT value->>0,unhex(value->>1),unhex(value->>2)
        FROM json_each(?1)")?.execute([serde_json::to_string(&reads).expect("pass reads serialize")])?;
    let feature_reads = conn
        .prepare_cached("SELECT unit_key,projection_digest FROM temp.rust_discovery_features")?
        .query_map([], |row| {
            Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, [u8; 32]>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let feature_reads = feature_reads
        .into_iter()
        .map(|(key, digest)| {
            serde_json::json!([
                lower_hex_string(&key),
                lower_hex_string(&read_key(
                    "rust-feature-projection",
                    Some(&lower_hex_string(&key))
                )),
                lower_hex_string(&digest)
            ])
        })
        .collect::<Vec<_>>();
    conn.prepare_cached("INSERT INTO temp.rust_unit_summary_pass_reads SELECT 'configuration',unhex(value->>1),unhex(value->>2),unhex(value->>0) FROM json_each(?1)")?.execute([serde_json::to_string(&feature_reads).expect("feature read tuples serialize")])?;
    // Hydration has already verified these configuration reads in this writer
    // job. Final publication still rechecks them against its own inputs.
    conn.prepare_cached(
        "INSERT INTO temp.rust_unit_summary_pass_reads(kind,key_digest,digest,unit_key)
         SELECT 'configuration',expected.key_digest,expected.digest,expected.unit_key
         FROM temp.rust_summary_expected_reads expected
         JOIN temp.rust_unit_summary_units units ON units.crate_key=expected.unit_key
         WHERE units.pending=0 AND units.selected_unit_id IS NOT NULL",
    )?
    .execute([])?;
    // Keys identify this pass's selected providers while the shared bulk
    // predicate checks their old outputs. Only certified headers remain below.
    conn.prepare_cached(
        "INSERT INTO temp.unit_summary_candidates(unit_id,unit_key)
        SELECT unit_id,crate_key FROM temp.rust_unit_summary_units WHERE true
        ON CONFLICT(unit_id) DO UPDATE SET unit_key=excluded.unit_key,summary_id=NULL",
    )?
    .execute([])?;
    // A partial inventory can still prove the same inputs. Check the
    // staged workspace edge set and the recorded local and discovery reads
    // before admitting either complete or partial inventories.
    // Rust's non-workspace provider digests depend only on the selected
    // topology's dependency name/kind and producer epoch, both checked here.
    let dependencies = currentness::BULK_DEPENDENCIES_CURRENT_SQL;
    let carried_sql = currentness::stage_carried_candidates_sql();
    let mut carried = conn.prepare_cached(&carried_sql)?;
    #[cfg(any(test, feature = "test-support"))]
    carried.reset_status(rusqlite::StatementStatus::VmStep);
    carried.execute(params![
        snapshot.workspace_id.as_str(),
        "rust",
        snapshot.generation.0,
        rusqlite::types::Null,
        snapshot.revision,
        &epoch,
        language.derivation_identity().as_slice(),
        language.profile_digest().as_slice(),
        super::surface_relations::list_digest(super::surface_relations::RUST_RELATIONS).as_slice(),
        read_key("rust-crate-topology", None).as_slice()
    ])?;
    #[cfg(any(test, feature = "test-support"))]
    super::rust_crates::note_warm_path_stat(
        snapshot.workspace_id.as_str(),
        super::rust_crates::WARM_CARRIED_STEPS,
        carried.get_status(rusqlite::StatementStatus::VmStep) as u64,
    );
    drop(carried);
    // A staged candidate is usable only for the exact scheduler slot. A NULL
    // slot is an explicit refusal, even if an older generic version is open.
    conn.execute_batch("UPDATE temp.rust_unit_summary_carried AS carried SET summary_id=NULL
       WHERE EXISTS(SELECT 1 FROM temp.rust_unit_summary_units units
         JOIN temp.rust_unit_summary_scheduler_slots slot ON slot.crate_key=units.crate_key
         WHERE units.unit_id=carried.unit_id AND (slot.unit_id<>carried.selected_unit_id
           OR slot.summary_id IS NULL OR slot.summary_id<>carried.summary_id));
     INSERT OR IGNORE INTO temp.rust_unit_summary_carried(unit_id,summary_id,topology_digest,selected_unit_id)
       SELECT units.unit_id,NULL,COALESCE(units.content_witness,zeroblob(32)),slot.unit_id
       FROM temp.rust_unit_summary_scheduler_slots slot
       JOIN temp.rust_unit_summary_units units ON units.crate_key=slot.crate_key
       WHERE units.selected_unit_id=slot.unit_id;")?;
    // Keep locally intact headers as candidates for the later settled-output
    // check. Current-output refusal seeds only this initial dirty closure: a
    // temporarily unavailable provider can later settle unchanged.
    // All selected headers contribute edges, even a damaged header excluded
    // above, so a missing proof never hides its readers from the dirty set.
    conn.prepare_cached(&format!("WITH RECURSIVE edges(owner,dependency) AS (
        SELECT unit_key,dependency_key FROM temp.rust_unit_summary_inventory_edges
        UNION SELECT versions.unit_key,reads.consumed_unit_key
          FROM resolution_unit_summary_versions versions
          JOIN resolution_unit_summary_consumed_units reads USING(summary_id)
          WHERE versions.workspace_id=?1 AND versions.lang='rust' AND versions.generation=?3
            AND versions.valid_from<=?5 AND (versions.valid_until IS NULL OR ?5<versions.valid_until)
        UNION SELECT versions.unit_key,reads.dependency_unit_key
          FROM resolution_unit_summary_versions versions
          JOIN resolution_unit_summary_dependencies reads USING(summary_id)
          WHERE versions.workspace_id=?1 AND versions.lang='rust' AND versions.generation=?3
            AND versions.valid_from<=?5 AND (versions.valid_until IS NULL OR ?5<versions.valid_until)
      ), dirty(unit_key) AS (
        SELECT units.crate_key FROM temp.rust_unit_summary_units units
        LEFT JOIN temp.rust_unit_summary_carried carried USING(unit_id)
        JOIN temp.unit_summary_order ordered USING(unit_id)
        WHERE ordered.unit_key IS NULL AND (units.pending=1 OR carried.unit_id IS NULL OR NOT EXISTS(
          SELECT 1 FROM resolution_unit_summaries candidate
          WHERE candidate.summary_id=carried.summary_id AND {dependencies}))
        UNION SELECT edges.owner FROM edges JOIN dirty ON dirty.unit_key=edges.dependency
      ) INSERT INTO temp.rust_unit_summary_dirty SELECT unit_key FROM dirty"))?.execute(params![
        snapshot.workspace_id.as_str(),"rust",snapshot.generation.0,rusqlite::types::Null,
        snapshot.revision,&epoch,language.derivation_identity().as_slice(),language.profile_digest().as_slice()])?;
    // After Rust preflight, already settled units still belong to the
    // provider roster above but are not candidates for another ordered visit.
    conn.execute_batch("UPDATE temp.unit_summary_candidates SET summary_id=(SELECT carried.summary_id
        FROM temp.rust_unit_summary_carried carried WHERE carried.unit_id=unit_summary_candidates.unit_id)
      WHERE unit_id NOT IN (SELECT units.unit_id FROM temp.rust_unit_summary_units units
        JOIN temp.rust_unit_summary_dirty dirty ON dirty.unit_key=units.crate_key);
      DELETE FROM temp.unit_summary_candidates WHERE summary_id IS NULL;")?;
    Ok(())
}

/// Settle the entire closed set before any per-unit verification. This permits
/// mutual or unordered reads only when all their recorded producers are also
/// certified. Dirty and unknown owners retain their full publication path.
fn settle_carried_candidates(
    conn: &Connection,
    _snapshot: &WorkspaceSnapshotId,
    _language: &dyn UnitSummaryLanguage,
) -> Result<usize> {
    conn.prepare_cached("UPDATE temp.unit_summary_order SET unit_key=(SELECT candidate.unit_key
        FROM temp.unit_summary_candidates candidate WHERE candidate.unit_id=unit_summary_order.unit_id), publication_available=1,
        publication_epoch=publication_epoch+(published_summary_id IS NOT (SELECT summary_id FROM temp.unit_summary_candidates candidate WHERE candidate.unit_id=unit_summary_order.unit_id)),
        published_summary_id=(SELECT summary_id FROM temp.unit_summary_candidates candidate WHERE candidate.unit_id=unit_summary_order.unit_id)
        WHERE unit_id IN (SELECT unit_id FROM temp.unit_summary_candidates)")?.execute([])?;
    let reused = conn
        .prepare_cached(
            "UPDATE temp.rust_unit_summary_units SET attempted=1
        WHERE unit_id IN (SELECT unit_id FROM temp.unit_summary_candidates)",
        )?
        .execute([])?;
    Ok(reused)
}

pub(super) fn reuse_unaffected_carried(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    state: &mut super::unit_summaries::UnitSummaryPassState,
    language: &dyn UnitSummaryLanguage,
) -> Result<()> {
    if state.report.units == 0 {
        return Ok(());
    }
    stage_carried_candidates(conn, snapshot, language)?;
    conn.prepare_cached(
        "INSERT INTO temp.unit_summary_reads(unit_id,read_unit_key,unavailable)
      SELECT units.unit_id,reads.consumed_unit_key,reads.consumed_interface_digest=zeroblob(32)
      FROM temp.rust_unit_summary_units units
      JOIN resolution_unit_summary_versions versions ON versions.unit_key=units.crate_key
      JOIN resolution_unit_summaries summary USING(summary_id)
      JOIN resolution_unit_summary_consumed_units reads USING(summary_id)
      WHERE versions.workspace_id=?1 AND versions.lang='rust' AND versions.generation=?2
        AND versions.profile_digest=zeroblob(32) AND versions.valid_from<=?3
        AND (versions.valid_until IS NULL OR ?3<versions.valid_until)
        AND summary.publication_state='complete' ON CONFLICT DO NOTHING",
    )?
    .execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        snapshot.revision
    ])?;
    conn.execute_batch(
        "INSERT INTO temp.unit_summary_edges(unit_id,dependency_unit_id,orders)
      SELECT reads.unit_id,child.unit_id,0 FROM temp.unit_summary_reads reads
      JOIN temp.rust_unit_summary_units child ON child.crate_key=reads.read_unit_key
      WHERE true ON CONFLICT DO NOTHING;",
    )?;
    state.report.unchanged += settle_carried_candidates(conn, snapshot, language)?;
    Ok(())
}

// Most recorded readers are already registered before wave publication. If
// an older selected owner has no staged read, nominate it through the shared
// writer queue. Non-direct reads never enter the Cargo exporter queue here.
pub(super) const SQL_NOMINATE_CONSUMED_READERS: &str = "INSERT OR IGNORE INTO temp.unit_summary_fixpoint(round,unit_id)
    SELECT 1, units.unit_id
    FROM json_each(?4) moved
    CROSS JOIN resolution_unit_summary_consumed_units reads INDEXED BY resolution_unit_summary_consumed_units_reverse
      ON reads.consumed_unit_key=unhex(moved.value)
    CROSS JOIN resolution_unit_summary_versions versions INDEXED BY resolution_unit_summary_versions_summary
      ON versions.summary_id=reads.summary_id
    CROSS JOIN resolution_unit_summaries summary ON summary.summary_id=versions.summary_id
    CROSS JOIN temp.rust_unit_summary_units units ON units.crate_key=versions.unit_key
    CROSS JOIN temp.unit_summary_order ordered ON ordered.unit_id=units.unit_id
    WHERE versions.workspace_id=?1 AND versions.lang='rust' AND versions.generation=?2
      AND versions.profile_digest=zeroblob(32) AND versions.valid_from<=?3
      AND (versions.valid_until IS NULL OR ?3<versions.valid_until)
      AND summary.publication_state='complete'
      AND NOT EXISTS (SELECT 1 FROM temp.unit_summary_reads staged
        WHERE staged.unit_id=units.unit_id AND staged.read_unit_key=reads.consumed_unit_key)";

pub(super) fn nominate_missing_consumed_readers(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    moved: &[[u8; 32]],
) -> Result<()> {
    if !moved.is_empty() {
        let moved = moved.iter().map(lower_hex_string).collect::<Vec<_>>();
        conn.prepare_cached(SQL_NOMINATE_CONSUMED_READERS)?
            .execute(params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                serde_json::to_string(&moved).expect("moved keys serialize")
            ])?;
    }
    Ok(())
}

macro_rules! proof_publication_current {
    () => {
        concat!(
            "EXISTS (",
            super::unit_summaries::live_summary_select!("?8", "actual.crate_key"),
            " AND ",
            selected_attachment!("actual.selected_unit_id"),
            " AND EXISTS (SELECT 1 FROM temp.rust_unit_summary_carried carried
               WHERE carried.unit_id=actual.unit_id
                 AND carried.selected_unit_id=actual.selected_unit_id
                 AND carried.summary_id=versions.summary_id)",
            ")",
            " AND EXISTS (",
            "SELECT 1 FROM temp.unit_summary_order WHERE unit_key=actual.crate_key",
            ")"
        )
    };
}

#[test]
fn carried_proof_requires_exact_summary_in_both_statistics_states() {
    use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = super::sealed_families::Fixture::new(&conn);
    super::unit_summaries::initialize_staging(&conn).unwrap();
    conn.execute_batch(STAGE_SCHEMA_SQL).unwrap();
    conn.execute_batch("PRAGMA foreign_keys=OFF;
        INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state,interface_digest)
          VALUES(900000,'rust','rust_crate',zeroblob(32),zeroblob(32),'fixture',zeroblob(32),1,zeroblob(32),'complete',zeroblob(32));
        INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
          VALUES(printf('%064d',0),'rust',0,zeroblob(32),1,900000);
        INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
          VALUES(printf('%064d',0),'rust',0,zeroblob(32),zeroblob(32),1,900000);
        INSERT INTO rust_resolution_unit_summary_walk_state VALUES(900000,0,0,0);
        INSERT INTO temp.rust_unit_summary_units(unit_id,selected_unit_id,crate_key,label) VALUES(1,1,zeroblob(32),'fixture');
        INSERT INTO temp.unit_summary_order(unit_id,unit_key) VALUES(1,zeroblob(32));").unwrap();
    assert!(
        conn.execute(
            "UPDATE temp.rust_unit_summary_units SET selected_unit_id=900000",
            []
        )
        .is_err(),
        "a persisted summary id cannot replace the pass handle"
    );
    let sql = concat!(
        "SELECT ",
        proof_publication_current!(),
        " FROM temp.rust_unit_summary_units actual WHERE actual.crate_key=?4 AND actual.pending=0"
    );
    let workspace = "0".repeat(64);
    let digest = [0u8; 32];
    let check = || {
        conn.query_row(
            sql,
            params![
                workspace,
                "rust",
                0,
                digest.as_slice(),
                1,
                "fixture",
                digest.as_slice(),
                digest.as_slice()
            ],
            |row| row.get::<_, bool>(0),
        )
        .optional()
        .unwrap()
        .unwrap_or(false)
    };
    for state in PlannerStatisticsState::BOTH {
        state.install(&conn);
        conn.execute("DELETE FROM temp.rust_unit_summary_carried", [])
            .unwrap();
        assert!(!check(), "{state:?}: absent slot");
        conn.execute(
            "INSERT INTO temp.rust_unit_summary_carried VALUES(1,NULL,zeroblob(32),1)",
            [],
        )
        .unwrap();
        assert!(!check(), "{state:?}: null slot");
        conn.execute(
            "UPDATE temp.rust_unit_summary_carried SET summary_id=900001",
            [],
        )
        .unwrap();
        assert!(!check(), "{state:?}: wrong summary");
        conn.execute(
            "UPDATE temp.rust_unit_summary_carried SET summary_id=900000",
            [],
        )
        .unwrap();
        assert!(check(), "{state:?}: exact summary");
        let plan = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(
                params![
                    workspace,
                    "rust",
                    0,
                    digest.as_slice(),
                    1,
                    "fixture",
                    digest.as_slice(),
                    digest.as_slice()
                ],
                |row| row.get::<_, String>(3),
            )
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert!(
            plan.iter()
                .any(|step| step.starts_with("SEARCH attachment ")),
            "{state:?}: {plan:?}"
        );
        assert!(
            plan.iter().all(|step| !step.contains("AUTOMATIC")),
            "{state:?}: {plan:?}"
        );
    }
}

fn proven_carried_reuse_sql() -> String {
    let dependencies_current = currentness::CARRIED_SUMMARY_DEPENDENCIES_CURRENT_SQL;
    // Every recorded dependency output must already be settled IN THIS PASS.
    // Supplied proofs also check the barrier's actual staged selections and
    // require their reads to be covered by the recorded consumed set. Until
    // this batch settles, it changes no selected topology or output; a later
    // output change uses the already-staged consumed edges to unsettle readers.
    let owner_current = currentness::CARRIED_ATTACHMENT_CURRENT_SQL;
    let proof_current = proof_publication_current!();
    format!("INSERT INTO temp.rust_unit_summary_proven_reuse
        SELECT units.unit_id,units.crate_key
        FROM temp.rust_unit_summary_reuse_candidates candidates
        CROSS JOIN temp.rust_unit_summary_units units ON units.unit_id=candidates.unit_id
        CROSS JOIN temp.rust_unit_summary_carried carried ON carried.unit_id=units.unit_id
        CROSS JOIN temp.rust_unit_summary_proven_owners proof ON proof.unit_key=units.crate_key
        WHERE units.attempted=0 AND units.pending=0
          AND ({owner_current})
          AND NOT EXISTS(SELECT 1 FROM temp.rust_unit_summary_reuse_blocked blocked WHERE blocked.unit_id=units.unit_id)
          AND ({dependencies_current})
          AND NOT EXISTS(SELECT 1 FROM temp.rust_unit_summary_proven_reads read
              WHERE read.owner=units.crate_key AND NOT EXISTS (
                SELECT 1 FROM temp.rust_unit_summary_units actual
                WHERE actual.crate_key=read.read_unit AND actual.pending=0
                  AND actual.selected_unit_id=read.unit_id AND ({proof_current})))
          AND NOT EXISTS(SELECT 1 FROM temp.rust_unit_summary_proven_reads read
              WHERE read.owner=units.crate_key AND NOT EXISTS(
                SELECT 1 FROM resolution_unit_summary_dependencies dependency
                  WHERE dependency.summary_id=carried.summary_id AND dependency.boundary='workspace'
                    AND dependency.dependency_unit_key=read.read_unit)
                AND NOT EXISTS(SELECT 1 FROM resolution_unit_summary_consumed_units consumed
                  WHERE consumed.summary_id=carried.summary_id AND consumed.consumed_unit_key=read.read_unit
                    AND consumed.read_closure_bindings=1))")
}

/// The phase of settling carried summaries layer by layer, which can take
/// long on a deep dependency chain and stops between layers on cancellation.
pub const RUST_CARRIED_SETTLEMENT_PHASE: &str =
    "settling carried Rust summaries whose dependencies stayed unchanged";
/// Reuse intact, locally unchanged owners after their recorded dependency
/// outputs settle unchanged. This is identity reuse, not summary publication.
/// Supplied current-pass foreign proofs additionally validate their selections
/// and consumed coverage; ordinary reuse does not acquire optional proofs.
/// On cancellation it sets `report.cancelled` between layers, so every
/// settled layer is complete; callers stop the pass.
pub(super) fn reuse_current_carried_batch(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    state: &mut super::unit_summaries::UnitSummaryPassState,
    language: &dyn UnitSummaryLanguage,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    use super::rust_crates::derivation::TopologyAvailability;
    state.invalidate_carried_certificates();
    // The owner relation describes THIS invocation, including an empty result.
    conn.prepare_cached("DELETE FROM temp.rust_unit_summary_proven_owners")?
        .execute([])?;
    let mut owners = Vec::new();
    let mut proof_owners = Vec::new();
    let mut reads = Vec::new();
    for (owner, proof) in &state.topology_reads {
        proof_owners.push(*owner);
        let proof = proof.reads();
        // Absence and non-closure kinds keep the existing ForeignReader path.
        // They are never dropped or accepted under a weaker certificate.
        if proof.iter().any(|read| {
            read.availability != TopologyAvailability::Present
                || read.selected.is_none()
                || read.kind != ReadKind::ClosureBindings
        }) {
            continue;
        }
        let owner = lower_hex_string(owner);
        owners.push(owner.clone());
        for read in proof {
            reads.push(serde_json::json!([
                owner,
                lower_hex_string(&read.unit_key),
                read.selected
            ]));
        }
    }
    if owners.is_empty()
        && !conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM temp.rust_unit_summary_carried carried
             JOIN temp.rust_unit_summary_units units USING(unit_id)
             WHERE units.attempted=0 AND units.pending=0)",
            )?
            .query_row([], |row| row.get::<_, bool>(0))?
    {
        return Ok(());
    }
    conn.execute_batch("DELETE FROM temp.rust_unit_summary_proven_reads; DELETE FROM temp.rust_unit_summary_proven_reuse;
        DELETE FROM temp.rust_unit_summary_reuse_blocked; DELETE FROM temp.rust_unit_summary_reuse_candidates;")?;
    // The carried relation already proves local inputs, producer reads, header
    // integrity (including the sealed consumed count) and the selected
    // topology context. A dirty ancestor merely
    // delays reuse until its output settles; it does not require another
    // foreign-content proof when the recorded outputs remain current.
    // Proofs with unsupported read kinds retain the ForeignReader path below.
    // Stage the owners with a foreign proof once, keyed, so the anti-join
    // below seeks each carried unit instead of walking the whole list.
    // The binary keys go in typed 64-row batches, never one JSON bind.
    conn.execute_batch("DELETE FROM temp.rust_unit_summary_proof_owners")?;
    for chunk in proof_owners.chunks(64) {
        let rows: Vec<_> = chunk.iter().map(|owner| (owner.as_slice(),)).collect();
        if !super::row_batch::insert_typed_rows(
            conn,
            "INSERT OR IGNORE INTO temp.rust_unit_summary_proof_owners(unit_key) VALUES",
            "(?)",
            &rows,
            cancellation,
        )? {
            conn.execute_batch("DELETE FROM temp.rust_unit_summary_proof_owners")?;
            state.report.cancelled = true;
            return Ok(());
        }
    }
    let mut proven = conn.prepare_cached(
        "INSERT INTO temp.rust_unit_summary_proven_owners
        SELECT units.crate_key FROM temp.rust_unit_summary_carried carried
        JOIN temp.rust_unit_summary_units units USING(unit_id)
        WHERE units.attempted=0 AND units.pending=0
          AND NOT EXISTS(SELECT 1 FROM temp.rust_unit_summary_proof_owners proof
            WHERE proof.unit_key=units.crate_key)
        UNION SELECT units.crate_key FROM json_each(?1) proof
          JOIN temp.rust_unit_summary_units units ON units.crate_key=unhex(proof.value)
          WHERE units.attempted=0",
    )?;
    #[cfg(any(test, feature = "test-support"))]
    proven.reset_status(rusqlite::StatementStatus::VmStep);
    proven.execute([serde_json::to_string(&owners).expect("eligible owners serialize")])?;
    #[cfg(any(test, feature = "test-support"))]
    super::rust_crates::note_warm_path_stat(
        snapshot.workspace_id.as_str(),
        super::rust_crates::WARM_PROVEN_STEPS,
        proven.get_status(rusqlite::StatementStatus::VmStep) as u64,
    );
    drop(proven);
    conn.execute_batch("DELETE FROM temp.rust_unit_summary_proof_owners")?;
    conn.prepare_cached("INSERT INTO temp.rust_unit_summary_proven_reads SELECT unhex(value->>0),unhex(value->>1),value->>2 FROM json_each(?1)")?.execute([serde_json::to_string(&reads).expect("proven reads serialize")])?;
    let epoch: String = conn
        .prepare_cached("SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust'")?
        .query_row([], |row| row.get(0))?;
    let sql = proven_carried_reuse_sql();
    // ?4 is deliberately unused: the shared liveness predicate keeps the same
    // selection parameter slots when correlated over all staged owner headers.
    // Settling one unchanged output can make the next dependency layer
    // current. Reapply this same authority until it settles no further owner.
    // A cancelled request stops before the next layer instead of holding the
    // writer and the summary-pass lease until the chain settles.
    let _settling = cancellation.enter_phase(RUST_CARRIED_SETTLEMENT_PHASE);
    // Pending units never change inside this batch, so what they block is fixed: compute
    // it once. The first iteration considers every unattempted carried unit; each later
    // one only the consumers of the units the previous iteration settled, the only units
    // whose dependency state changed.
    let blocked = conn
        .prepare_cached(
            "WITH RECURSIVE blocked(unit_id) AS (
        SELECT unit_id FROM temp.rust_unit_summary_units WHERE pending=1
        UNION SELECT edges.unit_id FROM temp.unit_summary_edges edges JOIN blocked ON blocked.unit_id=edges.dependency_unit_id
        ) INSERT INTO temp.rust_unit_summary_reuse_blocked SELECT unit_id FROM blocked",
        )?
        .execute([])?;
    conn.prepare_cached(
        "INSERT INTO temp.rust_unit_summary_reuse_candidates
        SELECT unit_id FROM temp.rust_unit_summary_units WHERE attempted=0 AND pending=0",
    )?
    .execute([])?;
    // The two work tables live in the writer's in-memory TEMP store, so charge
    // them to the pass's owner while this batch holds them. The blocked rows are
    // fixed for the batch; the candidates are refilled per layer but never hold
    // more rows than the pass has units.
    let units: i64 = conn
        .prepare_cached("SELECT count(*) FROM temp.rust_unit_summary_units")?
        .query_row([], |row| row.get(0))?;
    let work_charge = state.witness_budget.as_ref().map(|budget| {
        brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
            &budget.owner,
            (blocked + usize::try_from(units).expect("unit count is non-negative"))
                * CARRIED_WORK_ROW_BYTES,
        )
    });
    loop {
        if cancellation.is_cancelled() {
            state.report.cancelled = true;
            break;
        }
        conn.prepare_cached("DELETE FROM temp.rust_unit_summary_proven_reuse")?
            .execute([])?;
        let mut statement = conn.prepare_cached(&sql)?;
        #[cfg(any(test, feature = "test-support"))]
        statement.reset_status(rusqlite::StatementStatus::VmStep);
        let published = statement.execute(params![
            snapshot.workspace_id.as_str(),
            "rust",
            snapshot.generation.0,
            rusqlite::types::Null,
            snapshot.revision,
            epoch,
            language.derivation_identity().as_slice(),
            language.profile_digest().as_slice()
        ])?;
        #[cfg(any(test, feature = "test-support"))]
        if let Some(budget) = state.witness_budget.as_ref() {
            use std::sync::atomic::Ordering;
            let steps = statement
                .get_status(rusqlite::StatementStatus::VmStep)
                .max(0) as u64;
            let stats = &budget.rust_carried_reuse_stats;
            stats[0].fetch_add(1, Ordering::Relaxed);
            stats[1].fetch_add(steps, Ordering::Relaxed);
        }
        drop(statement);
        conn.prepare_cached("DELETE FROM temp.rust_unit_summary_reuse_candidates")?
            .execute([])?;
        if published == 0 {
            break;
        }
        let reused = conn
            .prepare_cached("SELECT unit_id,unit_key FROM temp.rust_unit_summary_proven_reuse")?
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, [u8; 32]>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // All reads were validated above. Existing consumed scheduling rows were
        // staged together with the carried headers in reuse_unaffected_carried.
        conn.execute_batch("UPDATE temp.unit_summary_order SET unit_key=(SELECT reuse.unit_key
            FROM temp.rust_unit_summary_proven_reuse reuse WHERE reuse.unit_id=unit_summary_order.unit_id), publication_available=1,
            publication_epoch=publication_epoch+(published_summary_id IS NOT (SELECT summary_id FROM temp.rust_unit_summary_carried carried WHERE carried.unit_id=unit_summary_order.unit_id)),
            published_summary_id=(SELECT summary_id FROM temp.rust_unit_summary_carried carried WHERE carried.unit_id=unit_summary_order.unit_id)
            WHERE unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_proven_reuse);
            UPDATE temp.rust_unit_summary_units SET attempted=1
            WHERE unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_proven_reuse);
            INSERT OR IGNORE INTO temp.rust_unit_summary_reuse_candidates
            SELECT edges.unit_id FROM temp.unit_summary_edges edges
            WHERE edges.dependency_unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_proven_reuse);")?;
        state.report.unchanged += reused.len();
        for (_, key) in reused {
            // Bulk settlement bypasses scheduler_updates, but the retained
            // batch view must still observe these newly settled providers.
            if state.rust_batch_view.is_some() {
                state.rust_batch_dirty.push(key);
            }
            state.topology_reads.remove(&key);
        }
    }
    // The work tables belong to this batch only; clear them before the
    // publication work that follows, then release their charge.
    conn.execute_batch(
        "DELETE FROM temp.rust_unit_summary_reuse_blocked;
         DELETE FROM temp.rust_unit_summary_reuse_candidates;",
    )?;
    #[cfg(test)]
    if let (Some(charge), Some(budget)) = (&work_charge, state.witness_budget.as_ref()) {
        LAST_CARRIED_WORK_CHARGE
            .with(|last| last.set((charge.bytes(), budget.owner.occupied_bytes())));
    }
    drop(work_charge);
    Ok(())
}

/// A conservative size of one row of the carried-reuse work tables: a
/// single-integer WITHOUT ROWID cell, its cell pointer and page slack.
const CARRIED_WORK_ROW_BYTES: usize = 32;

#[cfg(test)]
thread_local! {
    /// The work-table charge of the last carried batch on this thread and the
    /// owner's occupancy while it was held.
    static LAST_CARRIED_WORK_CHARGE: std::cell::Cell<(u64, u64)> = const { std::cell::Cell::new((0, 0)) };
}

enum ReadyCarried {
    Reused,
    DeriveSummary,
    RefreshTopology([u8; 32]),
}

struct ReadyCarriedUnit {
    id: i64,
    selected: super::rust_crates::derivation::SelectedFrontier,
    summary_id: Option<i64>,
}

/// A selected carried topology can keep its current summary or rebind an
/// earlier summary. Both turns use the same pass-local frontier witness.
fn reuse_ready_carried(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    state: &mut super::unit_summaries::UnitSummaryPassState,
    language: &dyn UnitSummaryLanguage,
    unit: ReadyCarriedUnit,
    cancellation: &crate::CancellationToken,
) -> Result<ReadyCarried> {
    use super::unit_summaries::RustTopologyWitness;
    let ReadyCarriedUnit {
        id: unit_id,
        selected,
        summary_id,
    } = unit;
    let key = selected.unit_key;
    let Some(budget) = state.witness_budget.as_ref() else {
        return Ok(ReadyCarried::DeriveSummary);
    };
    // Workers hand their products or S1 reuse witness directly to publication.
    // The carried barrier has no authority to consume that attempt.
    if matches!(
        state.topology_reads.get(&key),
        Some(RustTopologyWitness::S1Verified(_) | RustTopologyWitness::Produced(_))
    ) {
        return Ok(ReadyCarried::DeriveSummary);
    }
    let epoch: String = conn
        .prepare_cached("SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust'")?
        .query_row([], |row| row.get(0))?;
    let current = if let Some(summary_id) = summary_id {
        ready_carried_dependencies(conn, snapshot, language, &epoch, summary_id)?
            .map(|dependencies| (summary_id, dependencies))
    } else {
        None
    };
    // Pending topology work and its readers were excluded by the barrier.
    // A later changed selection invalidates the scheduled reads after replay.
    let witness = if let Some(witness) = state.topology_reads.remove(&key) {
        witness
    } else {
        let super::rust_crates::derivation::RetainedFrontier::Verified(verified) =
            super::rust_crates::derivation::verify_retained_frontier_at(
                conn,
                budget,
                snapshot,
                selected,
                None,
                cancellation,
                super::rust_crates::derivation::FrontierSelection {
                    identities: None,
                    changes: None,
                    publications_verified: true,
                    read: &mut |unit| barrier_topology_read(conn, snapshot, language, &epoch, unit),
                },
            )?
        else {
            return Ok(ReadyCarried::DeriveSummary);
        };
        if verified.content_key != selected.content_key {
            return Ok(ReadyCarried::DeriveSummary);
        }
        RustTopologyWitness::CarriedTopology(verified.reads)
    };
    let Some((summary_id, dependencies)) = current else {
        // The shared lookup checks the current producer key and settled inputs.
        // Transfer the proof once for that lookup and its ForeignReader replay.
        state.topology_reads.insert(key, witness);
        return Ok(ReadyCarried::DeriveSummary);
    };
    let mut exact_provider = conn.prepare_cached(concat!(
        "SELECT EXISTS (SELECT 1 FROM temp.rust_unit_summary_units actual
         WHERE actual.crate_key=?4 AND actual.pending=0 AND actual.selected_unit_id=?9 AND ",
        proof_publication_current!(),
        ")"
    ))?;
    for read in witness.reads() {
        if let Some(handle) = read.selected
            && !exact_provider.query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    "rust",
                    snapshot.generation.0,
                    read.unit_key.as_slice(),
                    snapshot.revision,
                    &epoch,
                    language.derivation_identity().as_slice(),
                    language.profile_digest().as_slice(),
                    handle
                ],
                |row| row.get::<_, bool>(0),
            )?
        {
            return Ok(ReadyCarried::RefreshTopology(key));
        }
    }
    let mut reader = ForeignReader::new(conn, snapshot, language, &epoch, unit_id, &dependencies);
    match replay_topology_reads(conn, &mut reader, witness.reads()) {
        Ok(()) => {}
        Err(error) if error.is_stale_resolution() => {
            return Ok(ReadyCarried::RefreshTopology(key));
        }
        Err(error) => return Err(error),
    }
    if !super::unit_summaries::consumed_reads_cover(conn, summary_id, &reader.consumed())? {
        state.topology_reads.insert(key, witness);
        return Ok(ReadyCarried::DeriveSummary);
    }
    reader.flush_scheduling()?;
    conn.prepare_cached(
        "UPDATE temp.unit_summary_order SET unit_key=?2,publication_available=1, publication_epoch=publication_epoch+(published_summary_id IS NOT ?3), published_summary_id=?3 WHERE unit_id=?1",
    )?
    .execute(params![unit_id, key.as_slice(), summary_id])?;
    state.report.unchanged += 1;
    Ok(ReadyCarried::Reused)
}

// A known edge change contradicts the selected topology even when Cargo's
// discovery is partial. Other refusals can still verify their retained
// topology in the ordinary summary publication path.
fn partial_inventory_changed(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_id: i64,
) -> Result<bool> {
    Ok(conn.prepare_cached(concat!(
        "SELECT EXISTS (
           SELECT 1 FROM temp.rust_unit_summary_units units
           JOIN resolution_unit_summary_versions versions ON versions.unit_key=units.crate_key
           JOIN resolution_unit_summaries candidate USING(summary_id)
           WHERE units.unit_id=?4 AND versions.workspace_id=?1 AND versions.lang='rust'
             AND versions.generation=?2 AND versions.profile_digest=zeroblob(32)
             AND versions.valid_from<=?3 AND (versions.valid_until IS NULL OR ?3<versions.valid_until)
             AND candidate.publication_state='complete'
             AND ", selected_attachment!("units.selected_unit_id"),
        " AND NOT (", workspace_inventory_matches!("temp.rust_unit_summary_inventory_edges"), "))"
    ))?.query_row(params![
        snapshot.workspace_id.as_str(), snapshot.generation.0, snapshot.revision, unit_id
    ], |row| row.get(0))?)
}

/// Both seed and wave admission require exactly one context read matching the
/// independently selected content witness.
macro_rules! selected_content_publication_sql {
    ($summary:literal, $witness:literal) => {
        concat!(
            "EXISTS (SELECT 1 FROM main.resolution_unit_summary_reads publication
               WHERE publication.summary_id=",
            $summary,
            " AND publication.kind='context_publication'
                 AND publication.digest=",
            $witness,
            ")
             AND (SELECT count(*) FROM main.resolution_unit_summary_reads publication
               WHERE publication.summary_id=",
            $summary,
            " AND publication.kind='context_publication')=1"
        )
    };
}
pub(super) use selected_content_publication_sql;

/// A summary admitted against a unit's selected content witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AdmittedSummarySlot {
    pub(super) pass_unit_id: super::rust_crates::PassUnitId,
    pub(super) summary_id: i64,
    pub(super) content_witness: [u8; 32],
    pub(super) frontier_id: Option<i64>,
}

/// The id-only live selection of one unit, for readers that never hold the
/// content witness. `Missing` has no live row (or is hidden from the frozen
/// selection), `Unavailable` has a live row with no admitted summary, and
/// `Admitted` carries the admitted summary id. Maps of this slot never store
/// `Missing`; absence from the map means `Missing`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LiveSummarySlot {
    Missing,
    Unavailable,
    Admitted(i64),
}

impl LiveSummarySlot {
    pub(super) fn summary_id(self) -> Option<i64> {
        match self {
            LiveSummarySlot::Admitted(summary_id) => Some(summary_id),
            LiveSummarySlot::Missing | LiveSummarySlot::Unavailable => None,
        }
    }
}

/// Current valid publication of the given units at their selected topology.
/// Same invariant as the scheduler's live slot.
pub(super) fn current_summaries_for(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    keys: &[[u8; 32]],
) -> Result<std::collections::BTreeMap<[u8; 32], Option<AdmittedSummarySlot>>> {
    if keys.is_empty() {
        return Ok(std::collections::BTreeMap::new());
    }
    let encoded = serde_json::to_string(
        &keys
            .iter()
            .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
            .collect::<Vec<_>>(),
    )
    .expect("summary keys serialize");
    let mut statement = conn.prepare_cached(concat!(
        "SELECT units.crate_key, units.selected_unit_id, units.content_witness, (
           SELECT rust_versions.summary_id
           FROM main.rust_resolution_unit_summary_versions AS rust_versions
           JOIN main.resolution_unit_summary_versions AS versions
             ON versions.workspace_id = rust_versions.workspace_id
            AND versions.lang = rust_versions.lang
            AND versions.generation = rust_versions.generation
            AND versions.unit_key = rust_versions.unit_key
            AND versions.profile_digest = rust_versions.profile_digest
            AND versions.valid_from = rust_versions.valid_from
            AND versions.summary_id = rust_versions.summary_id
           JOIN main.resolution_unit_summaries AS candidate ON candidate.summary_id = rust_versions.summary_id
           JOIN main.rust_resolution_unit_summary_contexts AS context ON context.summary_id = candidate.summary_id
           WHERE rust_versions.workspace_id = ?1 AND rust_versions.lang = 'rust'
             AND rust_versions.generation = ?2
             AND rust_versions.unit_key = units.crate_key
             AND rust_versions.profile_digest = ?6
             AND versions.valid_from <= ?3
             AND (versions.valid_until IS NULL OR ?3 < versions.valid_until)
             AND candidate.publication_state = 'complete'
             AND candidate.lang = 'rust' AND candidate.unit_kind = 'rust_crate'
             AND candidate.unit_key = units.crate_key
             AND candidate.derivation_identity = ?4
             AND candidate.producer_epoch = (
               SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')
             AND ", selected_content_publication_sql!("candidate.summary_id", "units.content_witness"), "
             AND ", super::rust_crates::derivation::non_conflicted_active_attachment_sql!("candidate.summary_id", "units.crate_key", "?1", "?2", "?3"), "
             AND ", super::unit_summaries::summary_intact!(), "
           ORDER BY versions.valid_from DESC LIMIT 1)
         FROM temp.rust_unit_summary_units AS units
         WHERE units.crate_key IN (SELECT unhex(value) FROM json_each(?5))"
    ))?;
    let rows = statement.query_map(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.0,
            snapshot.revision,
            language.derivation_identity().as_slice(),
            encoded,
            language.profile_digest().as_slice(),
        ],
        |row| {
            Ok((
                row.get::<_, [u8; 32]>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, Option<[u8; 32]>>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        },
    )?;
    let mut live = std::collections::BTreeMap::new();
    for row in rows {
        let (key, topology, witness, summary) = row?;
        live.insert(
            key,
            topology
                .zip(summary)
                .zip(witness)
                .map(
                    |((unit_id, summary_id), content_witness)| AdmittedSummarySlot {
                        pass_unit_id: super::rust_crates::PassUnitId(unit_id),
                        summary_id,
                        content_witness,
                        frontier_id: None,
                    },
                ),
        );
    }
    Ok(live)
}

/// Record only the publication attempts made since the last handoff. A refused
/// attempt clears its slot even if an older summary remains live in the store.
pub(super) fn record_carried_delta(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    state: &mut super::unit_summaries::UnitSummaryPassState,
) -> Result<()> {
    let updates = std::mem::take(&mut state.scheduler_updates);
    let keys = updates.keys().copied().collect::<Vec<_>>();
    if state.rust_batch_view.is_some() {
        state.rust_batch_dirty.extend(keys.iter().copied());
    }
    let current = current_summaries_for(conn, snapshot, language, &keys)?;
    for (key, success) in updates {
        let mut slot = if success && !state.needs_topology.contains(&key) {
            current.get(&key).copied().flatten()
        } else {
            None
        };
        let unit: Option<(i64, bool, bool)> = conn.prepare_cached(
            "SELECT unit_id,pending,attempted FROM temp.rust_unit_summary_units WHERE crate_key=?1 AND selected_unit_id IS NOT NULL",
        )?.query_row([key.as_slice()], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).optional()?;
        if let Some((unit_id, pending, attempted)) = unit {
            let staged = stage_exact_carried(
                conn,
                snapshot,
                unit_id,
                slot.map(|slot| slot.summary_id),
                None,
            )?;
            if !staged {
                slot = None;
            }
            if slot.is_none() {
                // A temporary topology or dependency wait is not an absent
                // publication; preserve its identity across the handoff.
                let deferred = state.needs_topology.contains(&key) || pending || !attempted;
                conn.prepare_cached(
                    "UPDATE temp.unit_summary_order SET publication_available=0,published_summary_id=CASE WHEN ?2 THEN published_summary_id ELSE NULL END WHERE unit_id=?1",
                )?
                .execute(params![unit_id, deferred])?;
            }
        }
        state.live_refreshes.insert(key, slot);
    }
    Ok(())
}

pub(super) fn publish_ready_carried(
    conn: &mut Connection,
    snapshot: &WorkspaceSnapshotId,
    state: &mut super::unit_summaries::UnitSummaryPassState,
    statements: &super::unit_summaries::StatementCounter,
    language: &dyn UnitSummaryLanguage,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    state.fence.require_current(conn, snapshot)?;
    state.scheduler_updates.clear();
    reuse_current_carried_batch(conn, snapshot, state, language, cancellation)?;
    if state.report.cancelled {
        record_carried_delta(conn, snapshot, language, state)?;
        return Ok(());
    }
    let units = conn
        .prepare_cached(
            "WITH RECURSIVE blocked(unit_id) AS (
        SELECT unit_id FROM temp.rust_unit_summary_units WHERE pending = 1
        UNION SELECT edges.unit_id FROM temp.unit_summary_edges edges
          JOIN blocked ON blocked.unit_id=edges.dependency_unit_id
      ) SELECT units.unit_id,units.crate_key,units.selected_digest,units.inventory_complete
      FROM temp.rust_unit_summary_units units INDEXED BY rust_unit_summary_unattempted
      JOIN temp.unit_summary_order ordered USING(unit_id)
      WHERE units.attempted=0 AND units.pending=0 AND units.selected_unit_id IS NOT NULL
        AND NOT EXISTS(SELECT 1 FROM blocked WHERE blocked.unit_id=units.unit_id)
      ORDER BY ordered.ordinal",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, [u8; 32]>(1)?,
                row.get::<_, Option<[u8; 32]>>(2)?,
                row.get::<_, bool>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if units.is_empty() {
        record_carried_delta(conn, snapshot, language, state)?;
        return Ok(());
    }
    let epoch: String = conn
        .prepare_cached("SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='rust'")?
        .query_row([], |row| row.get(0))?;
    for (id, key, selected_digest, inventory_complete) in units {
        if cancellation.is_cancelled() {
            state.report.cancelled = true;
            break;
        }
        // A preceding fallback producer can settle with the same output.
        // Leave later owners unattempted so the batch can claim them then.
        if conn
            .prepare_cached("SELECT attempted FROM temp.rust_unit_summary_units WHERE unit_id=?1")?
            .query_row([id], |row| row.get::<_, bool>(0))?
        {
            continue;
        }
        // An earlier carried turn can request products after the candidate
        // list was read. Leave its readers unattempted until that output settles.
        if !state.needs_topology.is_empty()
            && super::unit_summaries::has_pending_rust_dependency(conn, id)?
        {
            continue;
        }
        note_attempted(conn, &[id])?;
        let candidate = conn
            .prepare_cached(SQL_ORDERED_CARRIED_CANDIDATE)?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    "rust",
                    snapshot.generation.0,
                    id,
                    snapshot.revision,
                    &epoch,
                    language.derivation_identity().as_slice(),
                    language.profile_digest().as_slice()
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, [u8; 32]>(1)?,
                        row.get::<_, [u8; 32]>(2)?,
                    ))
                },
            )
            .optional()?;
        let decision = if !inventory_complete
            && candidate.is_none()
            && partial_inventory_changed(conn, snapshot, id)?
        {
            Ok(ReadyCarried::RefreshTopology(key))
        } else if let Some(content_key) = candidate.map(|(_, _, digest)| digest).or(selected_digest)
        {
            reuse_ready_carried(
                conn,
                snapshot,
                state,
                language,
                ReadyCarriedUnit {
                    id,
                    selected: super::rust_crates::derivation::SelectedFrontier {
                        unit_key: key,
                        content_key: super::rust_crates::derivation::TopologyDigest(content_key),
                    },
                    summary_id: candidate.map(|(summary_id, _, _)| summary_id),
                },
                cancellation,
            )
        } else {
            Ok(ReadyCarried::DeriveSummary)
        };
        match decision {
            Ok(ReadyCarried::Reused) => {}
            Ok(ReadyCarried::RefreshTopology(key)) => {
                state.scheduler_updates.insert(key, false);
                state.needs_topology.insert(key);
                note_pending(conn, &[key])?;
                // The ordered list predates the new pending owner. Rebuild
                // its blocked closure on the scheduler's next invocation.
                break;
            }
            Ok(ReadyCarried::DeriveSummary) => {
                let publication = state.publish_scheduled_unit(
                    conn,
                    snapshot,
                    language,
                    cancellation,
                    statements,
                    id,
                );
                // The shared publisher can exit before it takes the transferred
                // proof. That proof belongs to this turn; worker handoffs do not.
                if matches!(
                    state.topology_reads.get(&key),
                    Some(
                        super::unit_summaries::RustTopologyWitness::CarriedTopology(_)
                            | super::unit_summaries::RustTopologyWitness::CarriedSummary(_)
                    )
                ) {
                    state.topology_reads.remove(&key);
                }
                match publication {
                    Ok(_) => {}
                    Err(error) if error.is_cancelled() => state.report.cancelled = true,
                    Err(error) => return Err(error),
                }
            }
            Err(error) if error.is_cancelled() => state.report.cancelled = true,
            Err(error) => return Err(error),
        }
        if state.report.cancelled {
            break;
        }
        reuse_current_carried_batch(conn, snapshot, state, language, cancellation)?;
        if state.report.cancelled {
            break;
        }
    }
    record_carried_delta(conn, snapshot, language, state)?;
    Ok(())
}

const UNIT_SQL: &str = "SELECT units.crate_key,units.label,attempt.content_witness
 FROM temp.rust_unit_summary_units units JOIN $stage.attempts attempt ON attempt.unit_key=units.crate_key WHERE units.unit_id=?1";
const MEMBERS_SQL: &str =
    "SELECT DISTINCT sources.blob_id,blobs.blob_oid,sources.rel_path,sources.source_kind
 FROM sources_selected sources JOIN main.blobs blobs ON blobs.id=sources.blob_id
 ORDER BY sources.rel_path,sources.source_kind,sources.blob_id";

fn staged_members(conn: &Connection, unit_id: i64, unit_key: &[u8; 32]) -> Result<Vec<UnitMember>> {
    let mut statement = conn.prepare_cached(&staged::with_sources(MEMBERS_SQL))?;
    let mut rows = statement.query(params![unit_id, unit_key.as_slice()])?;
    let mut members = Vec::new();
    while let Some(row) = rows.next()? {
        members.push(UnitMember {
            blob_id: row.get(0)?,
            blob_oid: row.get(1)?,
            rel_path: row.get(2)?,
            source_role: row.get(3)?,
        });
    }
    Ok(members)
}

/// The staged row of an inactive source whose admitted facts have no surface set
/// for this binary's list. A worker's pinned snapshot is read-only, so the row
/// names the blob under a NULL value kind and the summary writer publishes the
/// set, as it does for an active member.
pub(super) fn unmaterialized_inactive_input(
    rel_path: &str,
    blob_id: i64,
) -> Vec<rusqlite::types::Value> {
    use rusqlite::types::Value;
    vec![
        Value::Text(UnitSummaryInputRole::InactiveSource.as_str().into()),
        Value::Text(rel_path.into()),
        Value::Null,
        Value::Integer(blob_id),
    ]
}

/// One unit's staged input files. `materialize` answers for each row that
/// [`unmaterialized_inactive_input`] staged.
fn staged_input_files(
    conn: &Connection,
    unit_key: &[u8; 32],
    materialize: impl Fn(i64) -> Result<[u8; 32]>,
) -> Result<Vec<UnitInputFile>> {
    let mut statement = conn.prepare_cached(&staged::sql("SELECT source_role,rel_path,input_value_kind,input_value FROM $stage.input_files WHERE unit_key=?1 ORDER BY source_role,rel_path"))?;
    let mut rows = statement.query([unit_key.as_slice()])?;
    let mut files = Vec::new();
    while let Some(row) = rows.next()? {
        let role: String = row.get(0)?;
        let role = match role.as_str() {
            "inactive_source" => UnitSummaryInputRole::InactiveSource,
            "own_manifest" => UnitSummaryInputRole::OwnManifest,
            "workspace_manifest" => UnitSummaryInputRole::WorkspaceManifest,
            "cargo_config" => UnitSummaryInputRole::CargoConfig,
            other => panic!("unknown staged input role {other:?}"),
        };
        let value = match row.get::<_, Option<String>>(2)? {
            None => {
                assert!(
                    matches!(role, UnitSummaryInputRole::InactiveSource),
                    "only an inactive source is staged without a value: {role:?}"
                );
                InputFileValue::Fingerprint(materialize(row.get(3)?)?)
            }
            kind => InputFileValue::from_stored(kind, row.get(3)?),
        };
        files.push(UnitInputFile {
            role,
            rel_path: row.get(1)?,
            value,
        });
    }
    Ok(files)
}

fn staged_placements(
    conn: &Connection,
    unit_id: i64,
    unit_key: &[u8; 32],
    members: &[UnitMember],
) -> Result<(
    Vec<super::unit_summaries::UnitContainer>,
    Vec<super::unit_summaries::UnitPlacement>,
)> {
    let member_ordinals = super::unit_summaries::member_ordinals(members);
    let mut placements = Vec::new();
    let mut containers = Vec::new();
    let mut statement = conn.prepare_cached(&staged::with_sources("SELECT container_path,parent_container_path,rel_path,source_kind,scope_ordinal,blob_id FROM sources_selected ORDER BY container_path,rel_path,source_kind"))?;
    let mut rows = statement.query(params![unit_id, unit_key.as_slice()])?;
    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let parent: Option<String> = row.get(1)?;
        let rel_path: String = row.get(2)?;
        let role: String = row.get(3)?;
        let path = if path == "crate" { String::new() } else { path };
        containers.push(super::unit_summaries::UnitContainer {
            path: path.clone(),
            parent_path: parent.map(|path| if path == "crate" { String::new() } else { path }),
        });
        placements.push(super::unit_summaries::UnitPlacement {
            container_path: path,
            member_ordinal: member_ordinals
                [&(row.get::<_, i64>(5)?, rel_path.as_str(), role.as_str())],
            scope_ordinal: row.get::<_, Option<i64>>(4)?.map(UnitCoordinate::Dense),
        });
    }
    Ok((containers, placements))
}

/// Pass-local metadata captured before a native worker begins its snapshot.
pub(super) struct RustFrozenUnit {
    pub(super) unit_id: i64,
    pub(super) label: String,
    pub(super) feature_digest: Option<[u8; 32]>,
    pub(super) topology: super::unit_summaries::FrozenRustTopologySelection,
}

const FROZEN_NATIVE_UNITS_SQL: &str =
    "SELECT units.crate_key,units.unit_id,units.label,features.projection_digest,
                units.pending,units.selected_unit_id,carried.summary_id
         FROM temp.rust_unit_summary_units units
         LEFT JOIN temp.rust_discovery_features features ON features.unit_key=units.crate_key
         LEFT JOIN temp.rust_unit_summary_carried carried ON carried.unit_id=units.unit_id
           AND carried.selected_unit_id=units.selected_unit_id";

fn decode_native_unit(row: &rusqlite::Row<'_>) -> Result<([u8; 32], RustFrozenUnit)> {
    let digest: Option<Vec<u8>> = row.get(3)?;
    Ok((
        row.get(0)?,
        RustFrozenUnit {
            unit_id: row.get(1)?,
            label: row.get(2)?,
            feature_digest: digest.map(digest_from_row).transpose()?,
            topology: super::unit_summaries::FrozenRustTopologySelection {
                pending: row.get(4)?,
                selected_unit_id: row.get(5)?,
                carried_summary_id: row.get(6)?,
            },
        },
    ))
}

pub(super) fn freeze_native_units(
    conn: &Connection,
) -> Result<(HashMap<[u8; 32], RustFrozenUnit>, usize)> {
    let mut statement = conn.prepare_cached(FROZEN_NATIVE_UNITS_SQL)?;
    let mut rows = statement.query([])?;
    let mut units = HashMap::new();
    let mut label_bytes = 0usize;
    while let Some(row) = rows.next()? {
        let (key, unit) = decode_native_unit(row)?;
        label_bytes = label_bytes.saturating_add(unit.label.capacity());
        assert!(
            units.insert(key, unit).is_none(),
            "duplicate crate_key in temp.rust_unit_summary_units"
        );
    }
    Ok((units, label_bytes))
}

pub(super) fn refresh_native_units(
    conn: &Connection,
    units: &mut HashMap<[u8; 32], RustFrozenUnit>,
    label_bytes: &mut usize,
    keys: &[[u8; 32]],
) -> Result<()> {
    let sql = format!("{FROZEN_NATIVE_UNITS_SQL} WHERE units.crate_key=?1");
    let mut statement = conn.prepare_cached(&sql)?;
    for key in keys {
        let mut rows = statement.query([key.as_slice()])?;
        if let Some(row) = rows.next()? {
            let (key, unit) = decode_native_unit(row)?;
            *label_bytes = label_bytes.saturating_add(unit.label.capacity());
            if let Some(old) = units.insert(key, unit) {
                *label_bytes = label_bytes
                    .checked_sub(old.label.capacity())
                    .expect("frozen unit label accounting");
            }
        } else {
            if let Some(old) = units.remove(key) {
                *label_bytes = label_bytes
                    .checked_sub(old.label.capacity())
                    .expect("frozen unit label accounting");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn refresh_native_units_tracks_insert_update_clear_and_delete() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TEMP TABLE rust_unit_summary_units(crate_key BLOB PRIMARY KEY,unit_id INTEGER,label TEXT,pending INTEGER,selected_unit_id INTEGER);
        CREATE TEMP TABLE rust_discovery_features(unit_key BLOB PRIMARY KEY,projection_digest BLOB);
        CREATE TEMP TABLE rust_unit_summary_carried(unit_id INTEGER PRIMARY KEY,selected_unit_id INTEGER,summary_id INTEGER);").unwrap();
    let key = [3_u8; 32];
    let (mut units, mut label_bytes) = freeze_native_units(&conn).unwrap();
    assert_eq!(
        label_bytes,
        units.values().map(|u| u.label.capacity()).sum::<usize>()
    );
    conn.execute(
        "INSERT INTO rust_unit_summary_units VALUES(?1,1,'first',1,9)",
        [key.as_slice()],
    )
    .unwrap();
    refresh_native_units(&conn, &mut units, &mut label_bytes, &[key]).unwrap();
    assert_eq!(
        label_bytes,
        units.values().map(|u| u.label.capacity()).sum::<usize>()
    );
    assert_eq!(units[&key].label, "first");
    assert!(units[&key].topology.pending);
    conn.execute_batch("UPDATE rust_unit_summary_units SET label='second',pending=0; INSERT INTO rust_unit_summary_carried VALUES(1,9,17)").unwrap();
    refresh_native_units(&conn, &mut units, &mut label_bytes, &[key]).unwrap();
    assert_eq!(
        label_bytes,
        units.values().map(|u| u.label.capacity()).sum::<usize>()
    );
    assert_eq!(units[&key].label, "second");
    assert_eq!(units[&key].topology.carried_summary_id, Some(17));
    conn.execute_batch("DELETE FROM rust_unit_summary_carried")
        .unwrap();
    refresh_native_units(&conn, &mut units, &mut label_bytes, &[key]).unwrap();
    assert_eq!(
        label_bytes,
        units.values().map(|u| u.label.capacity()).sum::<usize>()
    );
    assert_eq!(units[&key].topology.carried_summary_id, None);
    conn.execute_batch("DELETE FROM rust_unit_summary_units")
        .unwrap();
    refresh_native_units(&conn, &mut units, &mut label_bytes, &[key]).unwrap();
    assert_eq!(
        label_bytes,
        units.values().map(|u| u.label.capacity()).sum::<usize>()
    );
    assert!(units.is_empty());
}

pub(super) struct NativeSummaryInputs<'a> {
    pub(super) key: [u8; 32],
    pub(super) topology_digest: [u8; 32],
    pub(super) producer_epoch: &'a str,
    pub(super) directory: &'a str,
    pub(super) declaration: declared_inputs::DeclarationRef<'a>,
    pub(super) selected: &'a declared_inputs::SelectedDeclarations<'a>,
    pub(super) units: &'a HashMap<[u8; 32], RustFrozenUnit>,
}

/// Assemble a produced unit from its private stage and frozen writer inputs.
pub(super) fn native_summary_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    input: &NativeSummaryInputs<'_>,
) -> Result<UnitInputs> {
    let own = input
        .units
        .get(&input.key)
        .ok_or_else(|| StoreError::corrupt("Rust worker has no frozen unit selection"))?;
    let feature_digest = own
        .feature_digest
        .ok_or_else(|| StoreError::corrupt("Rust worker has no frozen feature projection"))?;
    let members = staged_members(conn, own.unit_id, &input.key)?;
    let mut input_files = staged_input_files(conn, &input.key, |_| {
        Err(declared_inputs::needs_writer_materialization())
    })?;
    let mut reads = read_rows(input.producer_epoch);
    reads.push(UnitRead {
        kind: "configuration",
        key_digest: read_key(
            "rust-feature-projection",
            Some(&brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&input.key)),
        ),
        digest: feature_digest,
    });
    reads.extend(declared_inputs::selected_derivation_reads(
        conn,
        snapshot,
        &input.key,
        input.declaration,
        input.selected,
        input.directory,
        &mut input_files,
    )?);
    input_files.sort_by(|left, right| {
        (left.role.as_str(), &left.rel_path).cmp(&(right.role.as_str(), &right.rel_path))
    });
    reads.push(UnitRead {
        kind: "context_publication",
        key_digest: read_key("rust-crate-topology", None),
        digest: input.topology_digest,
    });
    let mut dependencies = Vec::new();
    let mut dependency_names = Vec::new();
    let mut statement = conn.prepare_cached(&staged::sql(
        "SELECT extern_name,dependency_crate_key,dependency_kind FROM $stage.dependencies WHERE unit_key=?1 ORDER BY extern_name",
    ))?;
    let mut rows = statement.query([input.key.as_slice()])?;
    while let Some(row) = rows.next()? {
        let extern_name: String = row.get(0)?;
        let crate_key: Option<[u8; 32]> = row.get(1)?;
        let dependency_kind: String = row.get(2)?;
        let (key, unit_id, boundary, provenance, external_digest, label) = match crate_key {
            Some(key) => {
                let child = input.units.get(&key);
                let label = match child.and_then(|child| child.topology.carried_summary_id) {
                    Some(summary) => conn.prepare_cached(
                        "SELECT crate_name FROM main.rust_resolution_unit_summary_contexts WHERE summary_id=?1",
                    )?.query_row([summary], |row| row.get::<_, String>(0)).optional()?,
                    None => None,
                }.unwrap_or_else(|| extern_name.clone());
                (
                    key,
                    child.map(|child| child.unit_id),
                    "workspace",
                    None,
                    None,
                    label,
                )
            }
            None => {
                let key = external_unit_key(&extern_name);
                let provenance = format!("cargo-external:{extern_name}:{dependency_kind}");
                let digest = external_dependency_digest(
                    &extern_name,
                    &dependency_kind,
                    input.producer_epoch,
                );
                (
                    key,
                    None,
                    "external",
                    Some(provenance),
                    Some(digest),
                    extern_name.clone(),
                )
            }
        };
        dependency_names.push(super::unit_summaries::UnitDependencyName {
            role: dependency_kind,
            name: extern_name,
            unit_key: Some(key),
        });
        dependencies.push(UnitDependency {
            unit_key: key,
            unit_id,
            label: format!("Rust dependency {label}"),
            boundary,
            provenance,
            external_digest,
        });
    }
    let (containers, placements) = staged_placements(conn, own.unit_id, &input.key, &members)?;
    let mut unit = UnitInputs {
        unit_id: own.unit_id,
        unit_key: input.key,
        label: own.label.clone(),
        members,
        input_files,
        reads,
        dependencies,
        dependency_names,
        containers,
        placements,
    };
    super::unit_summaries::normalize_unit_inputs(&mut unit);
    Ok(unit)
}

const DEPENDENCIES_SQL: &str = "SELECT dependencies.extern_name,
 CASE WHEN dependencies.dependency_crate_key IS NULL THEN 'external' ELSE 'workspace' END,
 dependencies.dependency_crate_key,dependencies.dependency_kind,child.unit_id,
 COALESCE(target.crate_name,dependencies.extern_name)
 FROM $stage.dependencies dependencies LEFT JOIN temp.rust_unit_summary_units child
 ON child.crate_key=dependencies.dependency_crate_key
 LEFT JOIN temp.rust_unit_summary_carried target_carried ON target_carried.unit_id=child.unit_id
 LEFT JOIN main.rust_resolution_unit_summary_contexts target ON target.summary_id=target_carried.summary_id
 WHERE dependencies.unit_key=?1 ORDER BY dependencies.extern_name";
const IMPORTS_SQL: &str = "SELECT sources.blob_id,imports.import_id,imports.alias,imports.identifier,
 sources.rel_path,segment.ordinal,segment.segment
 FROM (SELECT blob_id,MIN(rel_path) rel_path FROM sources_selected GROUP BY blob_id) sources
 JOIN main.source_imports imports ON imports.blob_id=sources.blob_id
 LEFT JOIN main.source_import_segments segment ON segment.blob_id=imports.blob_id AND segment.import_id=imports.import_id
 ORDER BY sources.rel_path,sources.blob_id,imports.import_id,segment.ordinal";
const IMPORT_TARGET_KEYS_SQL: &str =
    "SELECT targets.blob_id,targets.source_import_id,imports.target_crate_key
 FROM $stage.imports imports CROSS JOIN main.source_rust_import_targets targets
 ON targets.blob_id=imports.blob_id AND targets.ordinal=imports.import_ordinal
 WHERE imports.unit_key=?1 AND targets.source_import_id IS NOT NULL
 UNION ALL SELECT targets.blob_id,targets.source_import_id,imports.target_crate_key
 FROM $stage.globs imports CROSS JOIN main.source_rust_import_targets targets
 ON targets.blob_id=imports.blob_id AND targets.ordinal=imports.import_ordinal
 WHERE imports.unit_key=?1 AND targets.source_import_id IS NOT NULL";
const EXPORTS_SQL: &str = "SELECT exports.module_path,exports.namespace,exports.name,exports.origin,
 CASE WHEN exports.target_crate_key=exports.unit_key THEN exports.declaration_blob_id END,
 CASE WHEN exports.target_crate_key=exports.unit_key THEN exports.declaration_site END,
 semantic.semantic_key,exports.target_crate_key,exports.target_module_path,exports.target_name,exports.target_kind,exports.target_occurrences,
 exports.visibility,exports.restricted_module_path,exports.declaration_kind
 FROM $stage.exports exports LEFT JOIN main.resolution_semantic_sites semantic
 ON exports.target_crate_key=exports.unit_key AND semantic.blob_id=exports.declaration_blob_id AND semantic.source_site=exports.declaration_site AND semantic.semantic_role='definition'
 WHERE exports.unit_key=?1 ORDER BY exports.module_path,exports.namespace,exports.name,exports.row_ordinal";

type RustSummaryIdentities = HashMap<String, HashMap<String, i64>>;

fn collect_summary_identities(
    identities: &mut RustSummaryIdentities,
    rows: &[Vec<rusqlite::types::Value>],
) {
    use rusqlite::types::Value;
    for row in rows {
        let [
            Value::Text(namespace),
            Value::Text(name),
            Value::Integer(identity),
        ] = row.as_slice()
        else {
            unreachable!("derived Rust identity row shape");
        };
        let previous = identities
            .entry(namespace.clone())
            .or_default()
            .insert(name.clone(), *identity);
        assert!(
            previous.is_none_or(|previous| previous == *identity),
            "one Rust name has one identity"
        );
    }
}

// A forwarded public-surface gap describes the topology's reachability graph,
// not this unit's own export or import inventory. A declared `pub mod` whose
// file is missing has a known binding and a known failed lookup, like the
// `unplaced_module` gaps the binding-completeness writer already excludes
// (#5661). Folding it into every member here marked the whole crate incomplete,
// so the import graph could not publish and a single file addition rebuilt the
// entire workspace. The surface facts stay in the summary gap rows and content witness
// for reachability and change sensitivity.
const GAPS_SQL: &str = "SELECT DISTINCT gap_kind FROM gaps
 WHERE subject NOT LIKE 'public-module-surface:%'
 ORDER BY gap_kind";

// The SQL registry reads the constants from source. Rebuild the CTEs that
// these three statements get at their production call sites.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn planner_sql(template: &str) -> String {
    match template {
        MEMBERS_SQL | IMPORTS_SQL => staged::with_sources(template),
        GAPS_SQL => staged::with_gaps(template),
        _ => staged::sql(template),
    }
}

#[doc(hidden)]
pub struct RustUnitSummaries;

struct RustSummaryDerivedRows {
    products: Option<staged::RustSummaryStagedProducts>,
    #[cfg(any(test, feature = "test-support"))]
    foreign_glob_provider_ids: Vec<i64>,
}

// Compare Rust-specific publication with the generic summary producer.
// #11173: use the Copy-absence anti-join's key, independently of source role.

#[cfg(test)]
mod source_member_invariant_tests {
    use super::*;

    #[test]
    fn summary_barrier_selection_uses_attached_summaries() {
        use super::super::rust_crates::{
            RUST_SCHEDULE_SCHEMA_SQL, SQL_RUST_SUMMARY_DIRECT_DEPENDENTS, schedule_moved_dependents,
        };

        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 2,
        };
        let provider = [1; 32];
        let direct = [2; 32];
        let detached = [3; 32];
        let missing = [4; 32];
        let derivation = rust_unit_summary_derivation_identity();
        store.conn.execute(move |conn| -> Result<()> {
            let _fixture = super::super::sealed_families::Fixture::new(conn);
            let workspace = snapshot.workspace_id.as_str();
            let epoch = "barrier-selector-fixture";
            let interface = [42_u8; 32];
            conn.execute("INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('rust',?1)
                ON CONFLICT(lang) DO UPDATE SET producer_epoch=excluded.producer_epoch", [epoch])?;
            super::super::unit_summaries::initialize_staging(conn)?;
            prepare_feature_stage(conn, None)?;
            let mut inventory = Vec::new();
            for (id, key, name, kind) in [
                (1, provider, "provider", "lib"), (2, direct, "direct", "lib"),
                (3, detached, "detached.rs", "detached"), (4, missing, "missing", "lib"),
            ] {
                let digest = [id as u8 + 10; 32];
                let cargo_edge = key == direct || key == missing;
                if key != detached {
                    inventory.push(SummaryInventoryUnit {
                        key, label: format!("{name} [lib]"), pass_unit_id: Some(crate::analyzer::store::rust_crates::PassUnitId(inventory.len() as i64)),
                        selected_digest: Some(digest), inventory_complete: key != direct, pending: false,
                        dependencies: cargo_edge.then_some(provider).into_iter().collect(),
                    });
                }
                if key == missing {
                    continue;
                }
                conn.execute("INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
                    producer_epoch,derivation_identity,complete,output_digest,publication_state,lookup_digest,interface_digest,consumed_count)
                    VALUES(?1,'rust','rust_crate',?2,?3,?4,?5,1,?6,'complete',?3,?6,?7)",
                    params![id,key,digest,epoch,derivation,interface,i64::from(key == detached)])?;
                conn.execute("INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
                    VALUES(?1,'rust',0,?2,1,?3)", params![workspace,key,id])?;
                conn.execute("INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,
                    summary_id) VALUES(?1,'rust',0,?2,1,?3)", params![workspace,key,id])?;
                conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,
                    cfg_atoms,inventory_complete,development_capable) VALUES(?1,?2,?3,'2021','std',jsonb('[]'),?4,0)",
                    params![id,kind,name,key == provider])?;
                conn.execute(
                    "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                    [id],
                )?;
                let mut reads = read_rows(epoch);
                reads.push(UnitRead {
                    kind: "context_publication", key_digest: read_key("rust-crate-topology", None), digest,
                });
                for (ordinal, read) in reads.into_iter().enumerate() {
                    conn.execute("INSERT INTO resolution_unit_summary_reads VALUES(?1,?2,?3,?4,?5)",
                        params![id,ordinal,read.kind,read.key_digest,read.digest])?;
                }
            }
            conn.execute("INSERT INTO resolution_unit_summary_dependencies
                (summary_id,dependency_ordinal,dependency_unit_key,consumed_interface_digest,boundary)
                VALUES(2,0,?1,?2,'workspace')", params![provider,interface])?;
            conn.execute("INSERT INTO resolution_unit_summary_consumed_units VALUES(3,?1,?2,NULL,0,0,0,0,1,0)",
                params![provider,interface])?;
            let schedule = Connection::open_in_memory()?;
            schedule.execute_batch(RUST_SCHEDULE_SCHEMA_SQL)?;
            for key in [direct, missing] {
                schedule.execute("INSERT INTO temp.rust_schedule_dependencies VALUES(?1,0,'provider','build',?2)",
                    params![key,provider])?;
            }
            stage_inventory(conn, &inventory, &[0, 1, 2])?;
            let selected = [
                SummarySelection { key: provider, pass_unit_id: crate::analyzer::store::rust_crates::PassUnitId(0), detached_label: None, selected_digest: Some([11; 32]), content_witness: Some([11; 32]) },
                SummarySelection { key: detached, pass_unit_id: crate::analyzer::store::rust_crates::PassUnitId(3), detached_label: Some("detached.rs [detached]".into()), content_witness: None,
                    selected_digest: Some([13; 32]) },
            ];
            let batch = |conn: &Connection| -> Result<Vec<[u8; 32]>> {
                conn.execute("DELETE FROM temp.rust_unit_summary_proven_reuse", [])?;
                conn.execute("DELETE FROM temp.rust_unit_summary_reuse_candidates", [])?;
                conn.execute(
                    "INSERT INTO temp.rust_unit_summary_reuse_candidates SELECT unit_id FROM temp.rust_unit_summary_carried",
                    [],
                )?;
                conn.prepare(&proven_carried_reuse_sql())?.execute(params![
                    workspace,"rust",0,rusqlite::types::Null,snapshot.revision,epoch,derivation,[0_u8;32]
                ])?;
                Ok(conn.prepare("SELECT unit_key FROM temp.rust_unit_summary_proven_reuse ORDER BY unit_key")?
                    .query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?)
            };

            let attached = attach_selections(conn, &selected)?;
            let staged = attached.iter().map(|(id, _)| {
                conn.prepare_cached("SELECT selected_unit_id,crate_key,label FROM temp.rust_unit_summary_units WHERE unit_id=?1")?
                    .query_row([id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
            }).collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(staged, [(0, provider, "provider [lib]".to_owned()), (3, detached, "detached.rs [detached]".to_owned())]);
            let sealed_direct = conn.prepare(SQL_RUST_SUMMARY_DIRECT_DEPENDENTS)?
                .query_map(params![workspace,0,provider,snapshot.revision], |r| r.get::<_, [u8;32]>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(sealed_direct, [direct]);
            schedule_moved_dependents(conn, &schedule, &snapshot, &provider, "scc_peer")?;
            let actual_direct = schedule.prepare("SELECT crate_key FROM temp.rust_schedule_next")?
                .query_map([], |r| r.get::<_, [u8;32]>(0))?
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
            assert_eq!(actual_direct, std::collections::BTreeSet::from([direct, missing]));
            nominate_missing_consumed_readers(conn, &snapshot, &[provider])?;
            let nominations = conn.prepare("SELECT units.crate_key FROM temp.unit_summary_fixpoint
                JOIN temp.rust_unit_summary_units units USING(unit_id)")?
                .query_map([], |r| r.get::<_, [u8;32]>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(nominations, [detached]);

            stage_carried_candidates(conn, &snapshot, &RustUnitSummaries)?;
            conn.execute("UPDATE temp.unit_summary_order SET unit_key=?1 WHERE unit_id=0", [provider])?;
            conn.execute("UPDATE temp.rust_unit_summary_units SET attempted=1 WHERE unit_id=0", [])?;
            conn.execute("INSERT INTO temp.rust_unit_summary_proven_owners VALUES(?1),(?2),(?3)",
                params![direct,detached,missing])?;
            conn.execute("INSERT INTO temp.rust_unit_summary_proven_reads VALUES(?1,?2,0)", params![direct,provider])?;
            // Both readers record gaps but seal their actual inputs.
            assert_eq!(batch(conn)?, [direct, detached]);
            let ordered = |conn: &Connection, id: i64| -> Result<Option<i64>> {
                Ok(conn.prepare(SQL_ORDERED_CARRIED_CANDIDATE)?.query_row(params![
                    workspace, "rust", 0, id, snapshot.revision, epoch, derivation, [0_u8;32]
                ], |row| row.get(0)).optional()?)
            };
            assert_eq!(ordered(conn, 1)?, Some(2));
            assert_eq!(ordered(conn, 2)?, None);
            assert_eq!(ordered(conn, 3)?, Some(3));

            // An owner without direct dependencies still needs a complete current read set.
            let read = &read_rows(epoch)[0];
            conn.execute("UPDATE resolution_unit_summary_reads SET digest=zeroblob(32)
                WHERE summary_id=3 AND key_digest=?1", [read.key_digest])?;
            stage_carried_candidates(conn, &snapshot, &RustUnitSummaries)?;
            assert_eq!(ordered(conn, 3)?, None);
            conn.execute("UPDATE resolution_unit_summary_reads SET digest=?2
                WHERE summary_id=3 AND key_digest=?1", params![read.key_digest, read.digest])?;
            stage_carried_candidates(conn, &snapshot, &RustUnitSummaries)?;
            assert_eq!(ordered(conn, 3)?, Some(3));

            // A partial discovery can carry the same recorded edge set, but
            // must refuse when discovery selects a different dependency.
            conn.execute("UPDATE temp.rust_unit_summary_inventory_edges SET dependency_key=?1 WHERE unit_key=?2",
                params![missing,direct])?;
            stage_carried_candidates(conn, &snapshot, &RustUnitSummaries)?;
            assert_eq!(ordered(conn, 1)?, None);
            assert!(partial_inventory_changed(conn, &snapshot, 1)?);
            conn.execute("UPDATE temp.rust_unit_summary_inventory_edges SET dependency_key=?1 WHERE unit_key=?2",
                params![provider,direct])?;
            stage_carried_candidates(conn, &snapshot, &RustUnitSummaries)?;

            assert!(!partial_inventory_changed(conn, &snapshot, 1)?);

            // Withdrawing the selected provider attachment invalidates readers
            // even when its generic summary header is otherwise unchanged.
            conn.execute("DELETE FROM rust_resolution_unit_summary_versions WHERE unit_key=?1", [provider])?;
            assert_eq!(batch(conn)?, [detached]);
            assert_eq!(ordered(conn, 0)?, None);
            conn.execute("DELETE FROM resolution_unit_summary_consumed_units WHERE summary_id=3", [])?;
            stage_carried_candidates(conn, &snapshot, &RustUnitSummaries)?;
            assert!(batch(conn)?.is_empty());
            Ok(())
        }).unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: pass and verification TEMP rows survived request completion"
    )]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn rust_pass_and_verification_rows_end_with_their_lease() {
        use super::super::unit_summaries::{
            ConsumedDependency, ForeignReader, UnitInputs, UnitOutputs,
        };
        struct StageRows {
            failure: Option<&'static str>,
            cancellation: Option<crate::CancellationToken>,
        }
        impl UnitSummaryLanguage for StageRows {
            fn lang(&self) -> &'static str {
                "rust"
            }
            fn unit_kind(&self) -> &'static str {
                "rust_temp_lifecycle"
            }
            fn derivation_identity(&self) -> [u8; 32] {
                rust_unit_summary_derivation_identity()
            }
            fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
                let _ = snapshot;
                // An already-cancelled request has no worker products to stage.
                // A live token below is cancelled AFTER rows exist, separately
                // exercising cleanup of an interrupted product-bearing pass.
                if self
                    .cancellation
                    .as_ref()
                    .is_some_and(crate::CancellationToken::is_cancelled)
                {
                    return Ok(());
                }
                prepare_feature_stage(conn, Some(&[0; 32]))?;
                // This fixture produces actual rows, unlike an empty pass.
                staged::prepare(conn)?;
                conn.execute_batch(&staged::sql("INSERT INTO temp.rust_unit_summary_inventory_edges VALUES(zeroblob(32),zeroblob(32));
                    INSERT INTO temp.rust_unit_summary_carried VALUES(1,1,zeroblob(32),1);
                    INSERT INTO temp.rust_unit_summary_dirty VALUES(zeroblob(32));
                    INSERT INTO temp.rust_unit_summary_pass_reads(kind,key_digest,digest) VALUES('closure',zeroblob(32),zeroblob(32));
                    INSERT INTO temp.rust_unit_summary_proven_owners VALUES(zeroblob(32));
                    INSERT INTO temp.rust_unit_summary_barrier_frontiers VALUES(1,zeroblob(32));
                    INSERT INTO temp.rust_unit_summary_proven_reads VALUES(zeroblob(32),zeroblob(32),1);
                    INSERT INTO temp.rust_unit_summary_proven_reuse VALUES(1,zeroblob(32));
                    INSERT INTO $stage.attempts VALUES(zeroblob(32),'workspace',0,1,zeroblob(32),zeroblob(32),zeroblob(32));
                    INSERT INTO $stage.path_probes VALUES(zeroblob(32),0,'probe');"))?;
                if let Some(cancellation) = &self.cancellation {
                    cancellation.cancel();
                }
                match self.failure {
                    Some(message) => Err(StoreError::new(message)),
                    None => Ok(()),
                }
            }
            fn clear_stage(&self, conn: &Connection) -> Result<()> {
                let _timing = crate::profiling::scope("rust_unit_summaries.clear_stage");
                RustUnitSummaries.clear_stage(conn)
            }
            fn inputs(
                &self,
                _: &Connection,
                _: &WorkspaceSnapshotId,
                _: i64,
            ) -> Result<UnitInputs> {
                unreachable!()
            }
            fn derive(
                &self,
                _: &Connection,
                _: &WorkspaceSnapshotId,
                _: &UnitInputs,
                _: &[ConsumedDependency],
                _: &str,
                _: &mut ForeignReader<'_>,
            ) -> Result<UnitOutputs> {
                unreachable!()
            }
        }
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        super::super::workspace_inputs::projection_incarnation_tests::ensure_fixture_revision(
            &store, &snapshot,
        );
        let assert_empty = |conn: &Connection| {
            for table in [
                "$stage.attempts",
                "$stage.path_probes",
                "rust_unit_summary_inventory_edges",
                "rust_unit_summary_carried",
                "rust_unit_summary_dirty",
                "rust_unit_summary_pass_reads",
                "rust_unit_summary_proven_owners",
                "rust_unit_summary_proof_owners",
                "rust_unit_summary_family_certificates",
                "rust_unit_summary_barrier_frontiers",
                "rust_unit_summary_proven_reads",
                "rust_unit_summary_proven_reuse",
            ] {
                if table.starts_with("$stage.") {
                    staged::assert_pass_files_empty_for_test(conn);
                    continue;
                }
                let count: i64 = conn
                    .query_row(
                        &staged::sql(&format!(
                            "SELECT count(*) FROM {}",
                            if table.starts_with("$stage.") {
                                table.to_owned()
                            } else {
                                format!("temp.{table}")
                            }
                        )),
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert_eq!(count, 0, "retained {table}");
            }
        };
        let cancel = crate::CancellationToken::default();
        assert!(
            store
                .reconcile_unit_summaries(
                    &snapshot,
                    StageRows {
                        failure: Some("injected failure"),
                        cancellation: None
                    },
                    &cancel
                )
                .is_err()
        );
        store
            .conn
            .execute(move |conn| {
                assert_empty(conn);
                Ok::<_, StoreError>(())
            })
            .unwrap();
        store
            .reconcile_unit_summaries(
                &snapshot,
                StageRows {
                    failure: None,
                    cancellation: None,
                },
                &cancel,
            )
            .unwrap();
        store
            .conn
            .execute(move |conn| {
                assert_empty(conn);
                Ok::<_, StoreError>(())
            })
            .unwrap();
        let interrupted = crate::CancellationToken::default();
        store
            .reconcile_unit_summaries(
                &snapshot,
                StageRows {
                    failure: None,
                    cancellation: Some(interrupted.clone()),
                },
                &interrupted,
            )
            .unwrap();
        assert!(
            interrupted.is_cancelled(),
            "fixture must cancel after producing stage rows"
        );
        store.conn.execute(move |conn| assert_empty(conn));
        cancel.cancel();
        store
            .reconcile_unit_summaries(
                &snapshot,
                StageRows {
                    failure: None,
                    cancellation: Some(cancel.clone()),
                },
                &cancel,
            )
            .unwrap();
        store
            .conn
            .execute(move |conn| {
                assert_empty(conn);
                Ok::<_, StoreError>(())
            })
            .unwrap();
        let conn = store.read_conn().unwrap();
        let budget = super::super::cache_budget::StoreCacheBudget::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024),
        );
        assert!(
            super::super::rust_crates::derivation::verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                super::super::rust_crates::derivation::SelectedFrontier {
                    unit_key: [0; 32],
                    content_key: super::super::rust_crates::derivation::TopologyDigest([0; 32]),
                },
                None,
                &crate::CancellationToken::default(),
                |_| unreachable!(),
            )
            .unwrap()
            .is_none()
        );
        let staged: Vec<(String, String)> = conn.prepare(
            "SELECT type,name FROM temp.sqlite_schema WHERE name GLOB 'cr_*' ORDER BY type,name"
        ).unwrap().query_map([], |row| Ok((row.get(0)?, row.get(1)?))).unwrap()
            .collect::<rusqlite::Result<_>>().unwrap();
        assert!(
            staged.is_empty(),
            "verification created staging objects: {staged:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: the carried-reuse work tables (a pending unit's reverse closure and the candidate set) sat uncharged in the writer's in-memory TEMP store and outlived their batch"
    )]
    fn carried_reuse_work_tables_are_charged_and_cleared_with_their_batch() {
        use super::super::unit_summaries::begin_prepared_pass;
        use super::super::{GenerationId, WorkspaceId};

        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("c".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1 << 30);
        let budget = super::super::cache_budget::StoreCacheBudget::new(&owner);
        let guard = std::sync::Arc::new(
            store
                .summary_pass_gate
                .acquire(&crate::CancellationToken::new())
                .unwrap()
                .unwrap(),
        );
        store
            .execute_selection_publication(move |conn| -> Result<()> {
                prepare_feature_stage(conn, None)?;
                conn.execute_batch(
                    "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'test-epoch')
                     ON CONFLICT(lang) DO UPDATE SET producer_epoch = excluded.producer_epoch;
                     CREATE TEMP TABLE IF NOT EXISTS unit_summary_edges(
                        unit_id INTEGER NOT NULL,
                        dependency_unit_id INTEGER NOT NULL,
                        PRIMARY KEY(unit_id, dependency_unit_id)
                     ) WITHOUT ROWID;
                     CREATE TEMP TABLE IF NOT EXISTS unit_summary_order(
                        ordinal INTEGER PRIMARY KEY,
                        unit_id INTEGER NOT NULL UNIQUE,
                        unit_key BLOB,
                        publication_available INTEGER NOT NULL DEFAULT 1 CHECK(publication_available IN (0, 1)),
                        published_summary_id INTEGER,
                        publication_epoch INTEGER NOT NULL DEFAULT 0
                     );
                     -- Unit 1 is pending; units 2..=101 are carried, each reading the one
                     -- before, so all 101 are blocked and 100 are reuse candidates.
                     WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<101)
                     INSERT INTO temp.rust_unit_summary_units(unit_id, crate_key, label, selected_unit_id, pending, attempted)
                     SELECT i, unhex(printf('%064x', i)), 'u' || i, NULL, i = 1, 0 FROM n;
                     INSERT INTO temp.rust_unit_summary_carried(unit_id, summary_id, topology_digest, selected_unit_id)
                     SELECT unit_id, unit_id, zeroblob(32), unit_id FROM temp.rust_unit_summary_units WHERE unit_id > 1;
                     INSERT INTO temp.unit_summary_edges(unit_id, dependency_unit_id)
                     SELECT unit_id, unit_id - 1 FROM temp.rust_unit_summary_units WHERE unit_id > 1;",
                )?;
                let mut state = begin_prepared_pass(conn, &snapshot, &RustUnitSummaries, guard)?;
                state.witness_budget = Some(budget);
                owner.run_pending_tasks();
                let baseline = owner.occupied_bytes();
                reuse_current_carried_batch(
                    conn,
                    &snapshot,
                    &mut state,
                    &RustUnitSummaries,
                    &crate::CancellationToken::new(),
                )?;
                let (charged, during) = LAST_CARRIED_WORK_CHARGE.with(std::cell::Cell::get);
                let rows = (101 + 101) * CARRIED_WORK_ROW_BYTES as u64;
                assert!(charged >= rows, "the work tables are charged: {charged} < {rows}");
                assert!(
                    during >= baseline + charged,
                    "the owner's occupancy included the charge while it was held: {during} < {baseline} + {charged}"
                );
                for table in ["rust_unit_summary_reuse_blocked", "rust_unit_summary_reuse_candidates"] {
                    let left: i64 = conn.query_row(
                        &format!("SELECT count(*) FROM temp.{table}"),
                        [],
                        |row| row.get(0),
                    )?;
                    assert_eq!(left, 0, "{table} is cleared with its batch");
                }
                owner.run_pending_tasks();
                assert_eq!(owner.occupied_bytes(), baseline, "the charge is released with the tables");
                Ok(())
            })
            .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: barrier_topology_read classified unpublished staged topologies as Present and aborted replay_topology_reads"
    )]
    fn barrier_topology_read_requires_live_complete_summary_in_one_statement() {
        use super::super::rust_crates::derivation::{TopologyAvailability, TopologyRead};
        use super::super::unit_summaries::{
            ConsumedDependency, ForeignReader, ReadKind, UnitSummaryLanguage as _,
        };
        use super::super::{GenerationId, WorkspaceId};
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};

        let conn = Connection::open_in_memory().unwrap();
        super::super::unit_summaries::initialize_staging(&conn).unwrap();
        conn.execute_batch(STAGE_SCHEMA_SQL).unwrap();
        conn.execute_batch(
            "CREATE TABLE rust_resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,valid_until INTEGER,summary_id INTEGER);
             CREATE INDEX resolution_unit_summary_versions_summary ON resolution_unit_summary_versions(summary_id);
             CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY,publication_state TEXT,derivation_identity BLOB,producer_epoch TEXT,interface_digest BLOB,lang TEXT NOT NULL DEFAULT 'rust',unit_kind TEXT NOT NULL DEFAULT 'rust_crate',unit_key BLOB);
             CREATE TABLE resolution_producer_epochs(lang TEXT,producer_epoch TEXT);
             CREATE TABLE rust_resolution_unit_summary_contexts(summary_id INTEGER PRIMARY KEY,crate_name TEXT);
             CREATE TABLE rust_resolution_unit_summary_walk_state(summary_id INTEGER PRIMARY KEY,forced INTEGER,walk_unbounded INTEGER,depth_capped INTEGER);
             INSERT INTO resolution_producer_epochs VALUES('rust','epoch-1');
             INSERT INTO rust_resolution_unit_summary_contexts VALUES(201,'f'),(202,'t');
             INSERT INTO rust_resolution_unit_summary_walk_state VALUES(201,0,0,0);",
        )
        .unwrap();

        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 10,
        };
        let language = RustUnitSummaries;
        let identity = language.derivation_identity();
        let facade = [1u8; 32];
        let transitive = [2u8; 32];
        let consumer = [3u8; 32];
        let unknown = [9u8; 32];

        conn.execute(
            "INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,label,selected_unit_id,pending)
             VALUES (1,?1,'f [lib]',1,0), (2,?2,'t [lib]',2,0), (3,?3,'c [lib]',3,0)",
            params![
                facade.as_slice(),
                transitive.as_slice(),
                consumer.as_slice()
            ],
        )
        .unwrap();
        // Facade F has a matching live complete summary and is settled;
        // transitive T has staged unit 2 with pending=0 but NO summary.
        conn.execute(
            "INSERT INTO temp.unit_summary_order(unit_id, unit_key) VALUES (1, ?1), (2, NULL), (3, NULL)",
            [facade.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,publication_state,derivation_identity,producer_epoch,interface_digest) VALUES(201,'complete',?1,'epoch-1',?2)",
            params![identity.as_slice(), [7u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,NULL,201)",
            params![snapshot.workspace_id.as_str(), facade.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,201)",
            params![snapshot.workspace_id.as_str(), facade.as_slice()],
        )
        .unwrap();

        conn.execute(
            "UPDATE resolution_unit_summaries SET unit_key=?1 WHERE summary_id=201",
            [facade.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.rust_unit_summary_carried VALUES(1,201,zeroblob(32),1)",
            [],
        )
        .unwrap();

        // Count SQL statements per barrier_topology_read call (must be 1).
        let statements = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let _listener = attach_listener(&conn, {
            let statements = statements.clone();
            std::sync::Arc::new(move |event| {
                if matches!(event, ListenerEvent::Statement { .. }) {
                    statements.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            })
        });

        let check = |unit_key| {
            statements.store(0, std::sync::atomic::Ordering::SeqCst);
            let read =
                barrier_topology_read(&conn, &snapshot, &language, "epoch-1", unit_key).unwrap();
            assert_eq!(
                statements.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "barrier_topology_read must execute one statement per call"
            );
            read
        };

        let facade_read = check(facade);
        assert_eq!(facade_read.selected, Some(1));
        assert_eq!(facade_read.availability, TopologyAvailability::Present);
        conn.execute(
            "UPDATE resolution_unit_summaries SET unit_key=?1 WHERE summary_id=201",
            [unknown.as_slice()],
        )
        .unwrap();
        assert_eq!(
            check(facade).availability,
            TopologyAvailability::Unavailable
        );
        conn.execute(
            "UPDATE resolution_unit_summaries SET unit_key=?1 WHERE summary_id=201",
            [facade.as_slice()],
        )
        .unwrap();

        let transitive_read = check(transitive);
        assert_eq!(transitive_read.selected, None);
        assert_eq!(
            transitive_read.availability,
            TopologyAvailability::Unavailable
        );

        let unknown_read = check(unknown);
        assert_eq!(unknown_read.selected, None);
        assert_eq!(unknown_read.availability, TopologyAvailability::Absent);

        // The worker must retain the same nonlocal witness for a staged but
        // unavailable unit and a unit that is absent from the topology.
        {
            use super::super::unit_summaries::{
                FrozenRustTopologySelection, PreWaveKeyState, PreWaveView, SnapshotForeignReader,
            };
            let reads = vec![transitive_read.clone(), unknown_read.clone()];
            let selections = vec![
                Some(FrozenRustTopologySelection {
                    pending: false,
                    selected_unit_id: Some(2),
                    carried_summary_id: None,
                }),
                None,
            ];
            let mut view = PreWaveView::default();
            view.set(transitive, PreWaveKeyState::LiveUnsettled);
            view.set(unknown, PreWaveKeyState::Absent);
            let mut serial = ForeignReader::new(&conn, &snapshot, &language, "epoch-1", 3, &[]);
            replay_topology_reads(&conn, &mut serial, &reads).unwrap();
            let mut worker =
                SnapshotForeignReader::new(&conn, &snapshot, &language, "epoch-1", &view, 3, &[])
                    .with_topology_reads(reads)
                    .with_topology_selections(selections);
            replay_worker_topology_reads(&mut worker).unwrap();
            assert_eq!(worker.recorded().consumed, serial.consumed());
            assert_eq!(worker.recorded().scheduling.len(), 2);
        }

        // Non-complete, mismatched carried summary, mismatched epoch, mismatched
        // derivation_identity, or a summary without its Rust context row (which
        // request-time selection requires) must also classify as Unavailable.
        for (summary_id, state, deriv, epoch, matches, context) in [
            (202, "building", identity, "epoch-1", true, true),
            (203, "complete", identity, "epoch-1", false, true),
            (204, "complete", [0xee; 32], "epoch-1", true, true),
            (205, "complete", identity, "epoch-old", true, true),
            (206, "complete", identity, "epoch-1", true, false),
        ] {
            conn.execute_batch("SAVEPOINT check_variant").unwrap();
            if context && summary_id != 202 {
                conn.execute(
                    "INSERT INTO rust_resolution_unit_summary_contexts VALUES(?1,'t')",
                    [summary_id],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,publication_state,derivation_identity,producer_epoch,interface_digest) VALUES(?1,?2,?3,?4,?5)",
                params![
                    summary_id,
                    state,
                    deriv.as_slice(),
                    epoch,
                    [8u8; 32].as_slice()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,NULL,?3)",
                params![snapshot.workspace_id.as_str(), transitive.as_slice(), summary_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,?3)",
                params![
                    snapshot.workspace_id.as_str(),
                    transitive.as_slice(),
                    summary_id
                ],
            )
            .unwrap();
            conn.execute(
                "UPDATE resolution_unit_summaries SET unit_key=?1 WHERE summary_id=?2",
                params![transitive.as_slice(), summary_id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO temp.rust_unit_summary_carried VALUES(2,?1,zeroblob(32),2)",
                [if matches {
                    summary_id
                } else {
                    summary_id + 100
                }],
            )
            .unwrap();
            let read = check(transitive);
            assert_eq!(
                (read.selected, read.availability),
                (None, TopologyAvailability::Unavailable),
                "variant ({state}, {epoch}, matches={matches}, context={context}) must stay Unavailable"
            );
            conn.execute_batch("ROLLBACK TO check_variant; RELEASE check_variant")
                .unwrap();
        }

        // Replaying consumer C's reads (F Present, T Unavailable) must succeed
        // and record T as unavailable in scheduling instead of StoreError::corrupt.
        let direct = [ConsumedDependency {
            ordinal: 0,
            unit_key: facade,
            label: "f".to_owned(),
            consumed_interface_digest: [7u8; 32],
            boundary: "workspace",
            available: true,
        }];
        let mut reader = ForeignReader::new(&conn, &snapshot, &language, "epoch-1", 3, &direct);
        let handoff = [
            TopologyRead {
                unit_key: facade,
                selected: Some(1),
                summary: Some(201),
                availability: TopologyAvailability::Present,
                kind: ReadKind::ClosureBindings,
            },
            TopologyRead {
                unit_key: transitive,
                selected: None,
                summary: None,
                availability: TopologyAvailability::Unavailable,
                kind: ReadKind::ClosureBindings,
            },
        ];
        replay_topology_reads(&conn, &mut reader, &handoff).unwrap();
        reader.flush_scheduling().unwrap();
        let unavailable: bool = conn
            .query_row(
                "SELECT unavailable FROM temp.unit_summary_reads WHERE unit_id = 3 AND read_unit_key = ?1",
                [transitive.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            unavailable,
            "unpublished transitive unit T must be recorded unavailable for fixpoint retry"
        );

        // Once T publishes its matching complete summary and settles,
        // barrier_topology_read reports Present(Some(2)) and replaying a
        // fresh handoff with T Present succeeds and consumes T's summary.
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,publication_state,derivation_identity,producer_epoch,interface_digest) VALUES(202,'complete',?1,'epoch-1',?2)",
            params![identity.as_slice(), [8u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(202,0,0,0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,NULL,202)",
            params![snapshot.workspace_id.as_str(), transitive.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,202)",
            params![snapshot.workspace_id.as_str(), transitive.as_slice()],
        )
        .unwrap();
        conn.execute(
            "UPDATE resolution_unit_summaries SET unit_key=?1 WHERE summary_id=202",
            [transitive.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO temp.rust_unit_summary_carried VALUES(2,202,zeroblob(32),2)",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE temp.unit_summary_order SET unit_key = ?1 WHERE unit_id = 2",
            [transitive.as_slice()],
        )
        .unwrap();
        let published_t = check(transitive);
        assert_eq!(
            (published_t.selected, published_t.summary),
            (Some(2), Some(202))
        );
        assert_eq!(published_t.availability, TopologyAvailability::Present);
        let mut retry_reader =
            ForeignReader::new(&conn, &snapshot, &language, "epoch-1", 3, &direct);
        let settled_handoff = [
            TopologyRead {
                unit_key: facade,
                selected: Some(1),
                summary: Some(201),
                availability: TopologyAvailability::Present,
                kind: ReadKind::ClosureBindings,
            },
            TopologyRead {
                unit_key: transitive,
                selected: Some(2),
                summary: Some(202),
                availability: TopologyAvailability::Present,
                kind: ReadKind::ClosureBindings,
            },
        ];
        replay_topology_reads(&conn, &mut retry_reader, &settled_handoff).unwrap();
        let consumed = retry_reader.consumed();
        assert_eq!(consumed.len(), 1);
        assert_eq!(consumed[0].unit_key, transitive);
        assert_eq!(consumed[0].summary_id, Some(202));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: cancelling carried proof reload inside publish_ready_carried leaked Err(Cancelled) instead of reporting report.cancelled"
    )]
    fn publish_ready_carried_reports_cancelled_when_frontier_reload_cancels() {
        use super::super::unit_summaries::{
            ConsumedDependency, ForeignReader, UnitInputs, UnitOutputs, UnitRead,
            begin_prepared_pass, clear_pass, initialize_staging,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;

        let dep_key = [1u8; 32];
        let app_key = [2u8; 32];
        let topology_digest = [3u8; 32];
        let dep_interface = [4u8; 32];
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("b".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };

        let (dep_summary_id, app_summary_id, app_pass_unit_id) = store
            .conn
            .execute(move |conn| -> Result<(i64, i64, i64)> {
                let _fixture = super::super::sealed_families::Fixture::new(conn);
                conn.execute(
                    "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'test-epoch')
                     ON CONFLICT(lang) DO UPDATE SET producer_epoch = excluded.producer_epoch",
                    [],
                )?;
                let app_pass_unit_id = 2;
                let insert_summary = |key: &[u8; 32],
                                      summary_digest: &[u8; 32],
                                      interface: &[u8; 32]|
                 -> Result<i64> {
                    conn.execute(
                        "INSERT INTO resolution_unit_summaries(
                            lang, unit_kind, unit_key, summary_digest, producer_epoch,
                            derivation_identity, complete, output_digest, publication_state,
                            lookup_digest, interface_digest, consumed_count)
                         VALUES('rust', 'rust_crate', ?1, ?2, 'test-epoch', ?3, 1, ?4, 'complete', ?2, ?4, 0)",
                        params![
                            key.as_slice(),
                            summary_digest.as_slice(),
                            rust_unit_summary_derivation_identity().as_slice(),
                            interface.as_slice(),
                        ],
                    )?;
                    Ok(conn.last_insert_rowid())
                };
                // Omit dep's resolution_unit_summary_versions row so reuse_current_carried_batch's
                // SQL direct-dependency check skips app while the test language's live_summary
                // accepts dep, driving publish_ready_carried into reuse_ready_carried's
                // verify_retained_frontier call.
                let dep_summary_id = insert_summary(&dep_key, &[11u8; 32], &dep_interface)?;
                let app_summary_id = insert_summary(&app_key, &[12u8; 32], &[5u8; 32])?;
                conn.execute(
                    "INSERT INTO resolution_unit_summary_dependencies(
                        summary_id, dependency_ordinal, dependency_unit_key,
                        consumed_interface_digest, boundary)
                     VALUES(?1, 0, ?2, ?3, 'workspace')",
                    params![app_summary_id, dep_key.as_slice(), dep_interface.as_slice()],
                )?;
                conn.execute(
                    "INSERT INTO resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
                     VALUES(?1,'rust',0,?2,1,?3)",
                    params!["b".repeat(64), app_key.as_slice(), app_summary_id],
                )?;
                conn.execute(
                    "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id)
                     VALUES(?1,'rust',0,?2,1,?3)",
                    params!["b".repeat(64), app_key.as_slice(), app_summary_id],
                )?;
                Ok((dep_summary_id, app_summary_id, app_pass_unit_id))
            })
            .unwrap();

        struct FrontierCancelLanguage {
            dep_key: [u8; 32],
            dep_summary_id: i64,
            dep_interface: [u8; 32],
            app_key: [u8; 32],
            topology_digest: [u8; 32],
        }
        impl UnitSummaryLanguage for FrontierCancelLanguage {
            fn lang(&self) -> &'static str {
                "rust"
            }
            fn unit_kind(&self) -> &'static str {
                "rust_crate"
            }
            fn derivation_identity(&self) -> [u8; 32] {
                rust_unit_summary_derivation_identity()
            }
            fn stage(&self, _: &Connection, _: &WorkspaceSnapshotId) -> Result<()> {
                unreachable!()
            }
            fn clear_stage(&self, conn: &Connection) -> Result<()> {
                RustUnitSummaries.clear_stage(conn)
            }
            fn live_summary(
                &self,
                _: &Connection,
                _: &WorkspaceSnapshotId,
                _: &str,
                unit_key: &[u8; 32],
            ) -> Result<Option<(i64, Vec<u8>)>> {
                if *unit_key == self.dep_key {
                    Ok(Some((self.dep_summary_id, self.dep_interface.to_vec())))
                } else {
                    Ok(None)
                }
            }
            fn inputs(
                &self,
                _: &Connection,
                _: &WorkspaceSnapshotId,
                unit_id: i64,
            ) -> Result<UnitInputs> {
                assert_eq!(unit_id, 2);
                Ok(UnitInputs {
                    unit_id,
                    unit_key: self.app_key,
                    label: "app".into(),
                    members: Vec::new(),
                    input_files: Vec::new(),
                    reads: vec![UnitRead {
                        kind: "context_publication",
                        key_digest: self.app_key,
                        digest: self.topology_digest,
                    }],
                    dependencies: Vec::new(),
                    dependency_names: Vec::new(),
                    containers: Vec::new(),
                    placements: Vec::new(),
                })
            }
            fn derive(
                &self,
                _: &Connection,
                _: &WorkspaceSnapshotId,
                _: &UnitInputs,
                _: &[ConsumedDependency],
                _: &str,
                _: &mut ForeignReader<'_>,
            ) -> Result<UnitOutputs> {
                unreachable!("cancellation must stop before deriving the unit")
            }
        }

        let language = FrontierCancelLanguage {
            dep_key,
            dep_summary_id,
            dep_interface,
            app_key,
            topology_digest,
        };
        let statements = store.statement_counter();
        let budget = super::super::cache_budget::StoreCacheBudget::new(
            &RetentionBudget::for_test_capacity(64 * 1024),
        );
        let guard = std::sync::Arc::new(
            store
                .summary_pass_gate
                .acquire(&crate::CancellationToken::new())
                .unwrap()
                .unwrap(),
        );

        store
            .execute_selection_publication(move |conn| -> Result<()> {
                initialize_staging(conn)?;
                prepare_feature_stage(conn, None)?;
                // 1) Cancellation inside reuse_ready_carried -> verify_retained_frontier:
                // check 1 is the carried batch's first settlement layer, check 2 passes
                // the loop guard in publish_ready_carried, and check 3 cancels inside
                // verify_retained_frontier.
                conn.execute(
                    "INSERT INTO temp.unit_summary_order(ordinal, unit_id, unit_key)
                     VALUES(1, 1, ?1), (2, 2, NULL)",
                    params![dep_key.as_slice()],
                )?;
                conn.execute(
                    "INSERT INTO temp.rust_unit_summary_units(unit_id, crate_key, label, selected_unit_id, selected_digest, pending, attempted)
                     VALUES(1, ?1, 'dep', NULL, NULL, 0, 1), (2, ?2, 'app', ?3, ?4, 0, 0)",
                    params![
                        dep_key.as_slice(),
                        app_key.as_slice(),
                        app_pass_unit_id,
                        topology_digest.as_slice()
                    ],
                )?;
                conn.execute(
                    "INSERT INTO temp.rust_unit_summary_carried(unit_id, summary_id, topology_digest, selected_unit_id)
                     VALUES(2, ?1, ?2, ?3)",
                    params![app_summary_id, topology_digest.as_slice(), app_pass_unit_id],
                )?;

                let mut state = begin_prepared_pass(conn, &snapshot, &language, guard.clone())?;
                state.witness_budget = Some(budget.clone());
                let token = crate::CancellationToken::cancel_after_checks_for_test(3);
                publish_ready_carried(conn, &snapshot, &mut state, &statements, &language, &token)?;
                assert!(token.cancel_after_checks_tripped_for_test());
                assert!(
                    state.report.cancelled,
                    "reuse_ready_carried cancellation must set report.cancelled: {:?}",
                    state.report
                );
                assert_eq!(state.report.unchanged, 0);

                // 2) Cancellation inside fallback publish_scheduled_unit -> publish_unit ->
                // verify_retained_frontier when no carried candidate exists.
                conn.execute("DELETE FROM temp.rust_unit_summary_carried", [])?;
                // The writer needs a selected staged attempt to reach inputs.
                // This test language supplies the inputs, so only its attempt
                // header is needed before the cancellation check.
                staged::prepare(conn)?;
                conn.execute(
                    &staged::sql("INSERT INTO $stage.attempts VALUES(?1,?2,?3,?4,?5,?6,?7)"),
                    params![
                        app_key.as_slice(),
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        snapshot.revision,
                        rust_unit_summary_derivation_identity().as_slice(),
                        [0u8; 32].as_slice(),
                        topology_digest.as_slice(),
                    ],
                )?;
                conn.execute(
                    "UPDATE temp.rust_unit_summary_units SET attempted = 0 WHERE unit_id = 2",
                    [],
                )?;
                let mut state = begin_prepared_pass(conn, &snapshot, &language, guard.clone())?;
                state.witness_budget = Some(budget.clone());
                let token = crate::CancellationToken::cancel_after_checks_for_test(2);
                publish_ready_carried(conn, &snapshot, &mut state, &statements, &language, &token)?;
                assert!(token.cancel_after_checks_tripped_for_test());
                assert!(
                    state.report.cancelled,
                    "publish_unit frontier cancellation must set report.cancelled: {:?}",
                    state.report
                );
                assert_eq!(state.report.derived, 0);
                clear_pass(conn, &language)
            })
            .unwrap();
    }
}

/// Check each live Rust attachment against its shared summary and child census.
/// Missing publications remain unavailable; this checks only rows that exist.
#[cfg(any(test, feature = "test-support"))]
pub(super) fn assert_summary_integrity(conn: &Connection, snapshot: &WorkspaceSnapshotId) {
    let invalid = conn.prepare_cached(concat!(
        "SELECT attachment.unit_key,attachment.summary_id
         FROM rust_resolution_unit_summary_versions attachment
         LEFT JOIN resolution_unit_summary_versions version
           ON version.workspace_id=attachment.workspace_id AND version.lang=attachment.lang
          AND version.generation=attachment.generation AND version.unit_key=attachment.unit_key
          AND version.profile_digest=attachment.profile_digest AND version.valid_from=attachment.valid_from
         LEFT JOIN resolution_unit_summaries candidate ON candidate.summary_id=attachment.summary_id
         WHERE attachment.workspace_id=?1 AND attachment.lang='rust' AND attachment.generation=?2
           AND (version.valid_from IS NULL OR (version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)))
           AND (version.summary_id IS NOT attachment.summary_id OR candidate.summary_id IS NULL
             OR candidate.lang<>'rust' OR candidate.unit_kind<>'rust_crate'
             OR candidate.unit_key<>attachment.unit_key OR NOT (", super::unit_summaries::summary_intact!(), "))"
    )).expect("prepare Rust summary integrity check")
      .query_map(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),snapshot.revision],
        |row| Ok((row.get::<_, Vec<u8>>(0)?,row.get::<_, i64>(1)?)))
      .expect("read Rust summary integrity")
      .collect::<rusqlite::Result<Vec<_>>>().expect("collect Rust summary integrity");
    assert!(
        invalid.is_empty(),
        "invalid Rust summary attachments: {invalid:?}"
    );
}

pub(crate) const BARRIER_TOPOLOGY_READ_SQL: &str = concat!(
    "SELECT CASE WHEN units.pending = 0 THEN (SELECT units.selected_unit_id ",
    super::rust_crates::derivation::selected_summary_publication_joins!(
        prefix: "FROM", unit: "units.crate_key", summary: "carried.summary_id",
        workspace: "?2", generation: "?3", revision: "?4", derivation_identity: "?5",
        profile_digest: "?6", producer_epoch: "?7"
    ),
    ") ELSE NULL END,
     CASE WHEN units.pending = 0 THEN (SELECT rust_versions.summary_id ",
    super::rust_crates::derivation::selected_summary_publication_joins!(
        prefix: "FROM", unit: "units.crate_key", summary: "carried.summary_id",
        workspace: "?2", generation: "?3", revision: "?4", derivation_identity: "?5",
        profile_digest: "?6", producer_epoch: "?7"
    ),
    ") ELSE NULL END
     FROM temp.rust_unit_summary_units AS units
     LEFT JOIN temp.rust_unit_summary_carried carried
       ON carried.unit_id=units.unit_id AND carried.selected_unit_id=units.selected_unit_id
     WHERE units.crate_key = ?1"
);

pub(super) fn barrier_topology_read(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    unit_key: [u8; 32],
) -> Result<super::rust_crates::derivation::TopologyRead> {
    let row: Option<(Option<i64>, Option<i64>)> = conn
        .prepare_cached(BARRIER_TOPOLOGY_READ_SQL)?
        .query_row(
            params![
                unit_key.as_slice(),
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                language.derivation_identity().as_slice(),
                language.profile_digest().as_slice(),
                producer_epoch
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    use super::rust_crates::derivation::{TopologyAvailability, TopologyRead};
    let (selected, summary, availability) = match row {
        Some((Some(topology), Some(summary))) => {
            (Some(topology), Some(summary), TopologyAvailability::Present)
        }
        Some(_) => (None, None, TopologyAvailability::Unavailable),
        None => (None, None, TopologyAvailability::Absent),
    };
    Ok(TopologyRead {
        unit_key,
        selected,
        summary,
        availability,
        kind: super::unit_summaries::ReadKind::ClosureBindings,
    })
}

/// Validate each transient selection before recording its foreign read. Reuse
/// also replays the witness; an immutable summary must cover every such read.
pub(super) fn replay_topology_reads(
    conn: &Connection,
    reader: &mut ForeignReader<'_>,
    topology_reads: &[super::rust_crates::derivation::TopologyRead],
) -> Result<()> {
    let snapshot = reader.snapshot();
    let language = reader.language();
    let producer_epoch = reader.producer_epoch();
    for read in topology_reads {
        let actual =
            barrier_topology_read(conn, snapshot, language, producer_epoch, read.unit_key)?;
        let selected = actual.selected;
        let availability = actual.availability;
        if selected != read.selected
            || actual.summary != read.summary
            || availability != read.availability
        {
            return Err(StoreError::stale_resolution(format!(
                "Rust topology read changed before summary publication: {read:?}, barrier topology {selected:?} summary {:?}",
                actual.summary
            )));
        }
        let summary = reader.fetch(read.unit_key)?;
        if summary != read.summary {
            return Err(StoreError::stale_resolution(format!(
                "Rust topology read availability changed before summary publication: {read:?}, barrier summary {summary:?}"
            )));
        }
        reader.note(read.unit_key, read.kind);
    }
    Ok(())
}

pub(super) const RETAINED_UNIT_SQL_LOCAL: &str = concat!(
    "SELECT carried.summary_id, units.crate_key, units.label, publication.digest
     FROM temp.rust_unit_summary_units units
     JOIN temp.rust_unit_summary_carried carried ON carried.unit_id=units.unit_id
       AND carried.selected_unit_id=units.selected_unit_id
JOIN main.rust_resolution_unit_summary_versions attachment
       ON attachment.workspace_id=?2
      AND attachment.lang='rust' AND attachment.generation=?3
      AND attachment.unit_key=units.crate_key AND attachment.profile_digest=zeroblob(32)
      AND attachment.summary_id=carried.summary_id
     JOIN main.resolution_unit_summary_versions version
       ON version.workspace_id=attachment.workspace_id AND version.lang=attachment.lang
      AND version.generation=attachment.generation AND version.unit_key=attachment.unit_key
      AND version.profile_digest=attachment.profile_digest AND version.valid_from=attachment.valid_from
      AND version.summary_id=attachment.summary_id
      AND version.valid_from<=?4
      AND (version.valid_until IS NULL OR ?4<version.valid_until)
     JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=carried.summary_id
     JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=candidate.summary_id
     JOIN main.resolution_unit_summary_reads publication ON publication.summary_id=candidate.summary_id
      AND publication.kind='context_publication' AND publication.digest=carried.topology_digest
      AND publication.digest=units.content_witness
     WHERE units.unit_id=?1 AND ?6 IS NULL AND ?7 IS NOT NULL
       AND candidate.lang='rust' AND candidate.unit_kind='rust_crate'
       AND candidate.unit_key=units.crate_key AND candidate.publication_state='complete'
       AND EXISTS(SELECT 1 FROM main.rust_unit_manifest_bindings binding
         WHERE binding.workspace_id=?2 AND binding.lang='rust' AND binding.generation=?3
           AND binding.unit_key=units.crate_key AND binding.eligible=1 AND binding.valid_from<=?4
           AND (binding.valid_until IS NULL OR ?4<binding.valid_until))
       AND candidate.derivation_identity=?5
       AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
       AND (SELECT count(*) FROM main.resolution_unit_summary_reads read
            WHERE read.summary_id=candidate.summary_id AND read.kind='context_publication')=1
       AND NOT EXISTS(SELECT 1 FROM main.resolution_unit_summary_dependencies dependency
            WHERE dependency.summary_id=candidate.summary_id AND NOT EXISTS(
              SELECT 1 FROM main.resolution_unit_summary_dependency_names name
              WHERE name.summary_id=dependency.summary_id AND name.dependency_ordinal=dependency.dependency_ordinal))
       AND NOT EXISTS(SELECT 1 FROM main.resolution_unit_summary_dependency_names name
            WHERE name.summary_id=candidate.summary_id AND name.dependency_ordinal IS NULL)
       AND ", super::rust_crates::derivation::non_conflicted_active_attachment_sql!(
        "attachment.summary_id", "units.crate_key", "attachment.workspace_id", "?3",
        "(?4)"),
    " AND ", super::unit_summaries::summary_intact!()
);

// Global summaries have no profile column; Rust uses only the default zero profile.
pub(super) const RETAINED_UNIT_SQL_GLOBAL: &str = concat!(
    "SELECT carried.summary_id, units.crate_key, units.label, publication.digest
     FROM temp.rust_unit_summary_units units
     JOIN temp.rust_unit_summary_carried carried ON carried.unit_id=units.unit_id
       AND carried.selected_unit_id=units.selected_unit_id
     JOIN main.rust_content_frontiers source ON source.frontier_id=?6
       AND source.consumer_unit=units.crate_key
       AND source.summary_id=carried.summary_id AND source.generation=?3 AND source.derivation_identity=?7
     JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=carried.summary_id
     JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=candidate.summary_id
     JOIN main.resolution_unit_summary_reads publication ON publication.summary_id=candidate.summary_id
      AND publication.kind='context_publication' AND publication.digest=carried.topology_digest
      AND publication.digest=units.content_witness
     WHERE units.unit_id=?1 AND (source.attested=1 AND source.publication_context IS NOT NULL AND source.content_key=publication.digest)
       AND candidate.lang='rust' AND candidate.unit_kind='rust_crate'
       AND candidate.unit_key=units.crate_key AND candidate.publication_state='complete'
       AND EXISTS(SELECT 1 FROM main.rust_unit_manifest_bindings binding
         WHERE binding.workspace_id=?2 AND binding.lang='rust' AND binding.generation=?3
           AND binding.unit_key=units.crate_key AND binding.eligible=1 AND binding.valid_from<=?4
           AND (binding.valid_until IS NULL OR ?4<binding.valid_until))
       AND candidate.derivation_identity=?5
       AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
       AND (SELECT count(*) FROM main.resolution_unit_summary_reads read
            WHERE read.summary_id=candidate.summary_id AND read.kind='context_publication')=1
       AND NOT EXISTS(SELECT 1 FROM main.resolution_unit_summary_dependencies dependency
            WHERE dependency.summary_id=candidate.summary_id AND NOT EXISTS(
              SELECT 1 FROM main.resolution_unit_summary_dependency_names name
              WHERE name.summary_id=dependency.summary_id AND name.dependency_ordinal=dependency.dependency_ordinal))
       AND NOT EXISTS(SELECT 1 FROM main.resolution_unit_summary_dependency_names name
            WHERE name.summary_id=candidate.summary_id AND name.dependency_ordinal IS NULL)
       AND ", super::rust_crates::derivation::non_conflicted_active_attachment_sql!(
        "candidate.summary_id", "units.crate_key", "?2", "?3", "?4"),
    " AND ", super::unit_summaries::summary_intact!()
);

// Stage only the exact attested or newly admitted summary. A failed recheck
// leaves no carried row, so readers treat the publication as unavailable.
pub(super) const STAGE_EXACT_CARRIED_SQL_LOCAL: &str = concat!(
        "INSERT OR REPLACE INTO temp.rust_unit_summary_carried(unit_id,summary_id,topology_digest,selected_unit_id)
         SELECT units.unit_id,candidate.summary_id,publication.digest,units.selected_unit_id
         FROM temp.rust_unit_summary_units units
JOIN main.rust_resolution_unit_summary_versions attachment
           ON attachment.workspace_id=?2
          AND attachment.lang='rust' AND attachment.generation=?3
          AND attachment.unit_key=units.crate_key AND attachment.profile_digest=zeroblob(32)
          AND attachment.summary_id=?5
         JOIN main.resolution_unit_summary_versions version
           ON version.workspace_id=attachment.workspace_id AND version.lang=attachment.lang
          AND version.generation=attachment.generation AND version.unit_key=attachment.unit_key
          AND version.profile_digest=attachment.profile_digest AND version.valid_from=attachment.valid_from
          AND version.summary_id=attachment.summary_id
         JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=attachment.summary_id
         JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=candidate.summary_id
         JOIN main.resolution_unit_summary_reads publication ON publication.summary_id=candidate.summary_id
          AND publication.kind='context_publication'
         WHERE units.unit_id=?1
           AND ?7 IS NULL AND ?8 IS NOT NULL
           AND version.valid_from<=?4
           AND (version.valid_until IS NULL OR ?4<version.valid_until)
           AND candidate.unit_key=units.crate_key AND candidate.lang='rust'
           AND candidate.unit_kind='rust_crate' AND candidate.publication_state='complete'
           AND candidate.derivation_identity=?6
           AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
           AND ", selected_content_publication_sql!("candidate.summary_id", "units.content_witness"), "
           AND EXISTS(SELECT 1 FROM main.rust_unit_manifest_bindings binding
             WHERE binding.workspace_id=?2 AND binding.lang='rust' AND binding.generation=?3
               AND binding.unit_key=units.crate_key AND binding.eligible=1 AND binding.valid_from<=?4
               AND (binding.valid_until IS NULL OR ?4<binding.valid_until)
               AND (binding.manifest_file_version_id IS NULL OR EXISTS(
                 SELECT 1 FROM main.workspace_file_versions manifest
                 WHERE manifest.file_version_id=binding.manifest_file_version_id
                   AND manifest.workspace_id=?2 AND manifest.lang='rust' AND manifest.generation=?3
                   AND manifest.input_kind='configuration' AND manifest.file_present=1
                   AND manifest.valid_from<=?4 AND (manifest.valid_until IS NULL OR ?4<manifest.valid_until))))
           AND (SELECT count(*) FROM main.resolution_unit_summary_reads read
                WHERE read.summary_id=candidate.summary_id AND read.kind='context_publication')=1
           AND ",
        super::rust_crates::derivation::non_conflicted_active_attachment_sql!("attachment.summary_id", "units.crate_key", "attachment.workspace_id", "?3", "(?4)"),
        " AND ", super::unit_summaries::summary_intact!()
    );

// Global summaries have no profile column; Rust uses only the default zero profile.
pub(super) const STAGE_EXACT_CARRIED_SQL_GLOBAL: &str = concat!(
        "INSERT OR REPLACE INTO temp.rust_unit_summary_carried(unit_id,summary_id,topology_digest,selected_unit_id)
         SELECT units.unit_id,candidate.summary_id,publication.digest,units.selected_unit_id
         FROM temp.rust_unit_summary_units units
         JOIN main.rust_content_frontiers source ON source.frontier_id=?7
           AND source.consumer_unit=units.crate_key
           AND source.summary_id=?5 AND source.generation=?3 AND source.derivation_identity=?8
         JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=?5
         JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=candidate.summary_id
         JOIN main.resolution_unit_summary_reads publication ON publication.summary_id=candidate.summary_id
          AND publication.kind='context_publication'
         WHERE units.unit_id=?1
           AND source.attested=1 AND source.publication_context IS NOT NULL AND source.content_key=publication.digest
           AND candidate.unit_key=units.crate_key AND candidate.lang='rust'
           AND candidate.unit_kind='rust_crate' AND candidate.publication_state='complete'
           AND candidate.derivation_identity=?6
           AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
           AND ", selected_content_publication_sql!("candidate.summary_id", "units.content_witness"), "
           AND EXISTS(SELECT 1 FROM main.rust_unit_manifest_bindings binding
             WHERE binding.workspace_id=?2 AND binding.lang='rust' AND binding.generation=?3
               AND binding.unit_key=units.crate_key AND binding.eligible=1 AND binding.valid_from<=?4
               AND (binding.valid_until IS NULL OR ?4<binding.valid_until)
               AND (binding.manifest_file_version_id IS NULL OR EXISTS(
                 SELECT 1 FROM main.workspace_file_versions manifest
                 WHERE manifest.file_version_id=binding.manifest_file_version_id
                   AND manifest.workspace_id=?2 AND manifest.lang='rust' AND manifest.generation=?3
                   AND manifest.input_kind='configuration' AND manifest.file_present=1
                   AND manifest.valid_from<=?4 AND (manifest.valid_until IS NULL OR ?4<manifest.valid_until))))
           AND (SELECT count(*) FROM main.resolution_unit_summary_reads read
                WHERE read.summary_id=candidate.summary_id AND read.kind='context_publication')=1
           AND ",
        super::rust_crates::derivation::non_conflicted_active_attachment_sql!("candidate.summary_id", "units.crate_key", "?2", "?3", "?4"),
        " AND ", super::unit_summaries::summary_intact!()
    );

pub(super) fn stage_exact_carried(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_id: i64,
    summary_id: Option<i64>,
    source_frontier: Option<i64>,
) -> Result<bool> {
    conn.prepare_cached("INSERT OR REPLACE INTO temp.rust_unit_summary_carried(unit_id,summary_id,topology_digest,selected_unit_id)
        SELECT unit_id,NULL,COALESCE(content_witness,zeroblob(32)),selected_unit_id
        FROM temp.rust_unit_summary_units WHERE unit_id=?1 AND selected_unit_id IS NOT NULL")?
        .execute([unit_id])?;
    let Some(summary_id) = summary_id else {
        return Ok(false);
    };
    let written = conn
        .prepare_cached(if source_frontier.is_some() {
            STAGE_EXACT_CARRIED_SQL_GLOBAL
        } else {
            STAGE_EXACT_CARRIED_SQL_LOCAL
        })?
        .execute(params![
            unit_id,
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            summary_id,
            rust_unit_summary_derivation_identity().as_slice(),
            source_frontier,
            super::rust_frontier_evidence::producer_identity().as_slice()
        ])?;
    crate::profiling::note_with(|| {
        format!(
            "rust_summary.exact_carried unit={unit_id} summary={summary_id} source={source_frontier:?} staged={written}"
        )
    });

    Ok(written == 1)
}

const RETAINED_MEMBERS_SQL: &str =
    "SELECT members.blob_id, blobs.blob_oid, members.rel_path, members.source_role,
       EXISTS(SELECT 1 FROM main.workspace_file_versions AS selected
          WHERE selected.workspace_id = ?2 AND selected.lang = 'rust' AND selected.generation = ?3
            AND selected.rel_path = members.rel_path AND selected.blob_oid = blobs.blob_oid
            AND COALESCE(selected.file_present, 1) = 1 AND selected.valid_from <= ?4
            AND (selected.valid_until IS NULL OR ?4 < selected.valid_until)), members.member_ordinal
    FROM main.resolution_unit_summary_members members
    LEFT JOIN main.blobs blobs ON blobs.id=members.blob_id
    WHERE members.summary_id=?1 ORDER BY members.member_ordinal";

const RETAINED_INACTIVE_INPUT_FILES_SQL: &str =
    "SELECT files.rel_path, blobs.id, selected.blob_oid, files.input_value_kind, files.input_value
    FROM main.resolution_unit_summary_input_files files
    LEFT JOIN main.workspace_file_versions selected
      ON selected.workspace_id=?2 AND selected.lang='rust' AND selected.generation=?3
     AND selected.rel_path=files.rel_path AND COALESCE(selected.file_present,1)=1
     AND selected.valid_from<=?4 AND (selected.valid_until IS NULL OR ?4<selected.valid_until)
    LEFT JOIN main.blobs blobs ON blobs.blob_oid=selected.blob_oid AND blobs.lang='rust'
      AND blobs.parse_variant=x''
    WHERE files.summary_id=?1 AND files.source_role='inactive_source'
    ORDER BY files.rel_path";

/// Reconstruct retained inputs only from the exact carried publication.
pub(super) fn retained_reuse_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_id: i64,
    source_frontier: Option<i64>,
) -> Result<UnitInputs> {
    type RetainedUnitRow = (i64, Vec<u8>, String, Vec<u8>);
    let retained: Option<RetainedUnitRow> = conn
        .prepare_cached(if source_frontier.is_some() {
            RETAINED_UNIT_SQL_GLOBAL
        } else {
            RETAINED_UNIT_SQL_LOCAL
        })?
        .query_row(
            params![
                unit_id,
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                rust_unit_summary_derivation_identity().as_slice(),
                source_frontier,
                super::rust_frontier_evidence::producer_identity().as_slice()
            ],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((summary_id, unit_key, label, topology_digest)) = retained else {
        return Err(StoreError::stale_resolution(
            "carried Rust summary unavailable for input reuse",
        ));
    };
    let unit_key = digest_from_row(unit_key)?;
    let mut members = Vec::new();
    {
        let mut statement = conn.prepare_cached(RETAINED_MEMBERS_SQL)?;
        let mut rows = statement.query(params![
            summary_id,
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision
        ])?;
        while let Some(row) = rows.next()? {
            let rel_path: String = row.get(2)?;
            if row.get::<_, i64>(5)? != members.len() as i64 {
                return Err(StoreError::stale_resolution(format!(
                    "{label}: retained member ordinals are incomplete"
                )));
            }
            let blob_id: Option<i64> = row.get(0)?;
            let blob_oid: Option<String> = row.get(1)?;
            let (Some(blob_id), Some(blob_oid), true) = (blob_id, blob_oid, row.get::<_, bool>(4)?)
            else {
                return Err(StoreError::stale_resolution(format!(
                    "{label}: retained Rust member {rel_path} changed before summary reuse"
                )));
            };
            members.push(UnitMember {
                blob_id,
                blob_oid,
                rel_path,
                source_role: row.get(3)?,
            });
        }
    }
    let mut input_files: Vec<UnitInputFile> = Vec::new();
    {
        let mut statement = conn.prepare_cached(RETAINED_INACTIVE_INPUT_FILES_SQL)?;
        let mut rows = statement.query(params![
            summary_id,
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision
        ])?;
        while let Some(row) = rows.next()? {
            let rel_path: String = row.get(0)?;
            let blob_id: Option<i64> = row.get(1)?;
            let Some(oid) = row.get::<_, Option<String>>(2)? else {
                return Err(StoreError::stale_resolution(format!(
                    "{label}: inactive input {rel_path} unavailable"
                )));
            };
            let value = match blob_id {
                Some(blob_id) => match member_input_for_derivation(conn, "rust", blob_id, &oid)? {
                    MemberInput::Surface(fingerprint) => InputFileValue::Fingerprint(fingerprint),
                    MemberInput::NoFactsOid(oid) => InputFileValue::NoFactsOid(oid),
                },
                None => InputFileValue::NoFactsOid(oid),
            };
            let recorded_kind: Option<String> = row.get(3)?;
            let recorded_value: rusqlite::types::Value = row.get(4)?;
            if recorded_kind.as_deref() != Some(value.kind()) || recorded_value != value.stored() {
                return Err(StoreError::stale_resolution(format!(
                    "{label}: inactive input {rel_path} changed before reuse"
                )));
            }
            input_files.push(UnitInputFile {
                role: UnitSummaryInputRole::InactiveSource,
                rel_path,
                value,
            });
        }
    }

    let producer_epoch: String = conn
        .prepare_cached(
            "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang = 'rust'",
        )?
        .query_row([], |row| row.get(0))?;
    let mut reads = read_rows(&producer_epoch);
    let (feature_digest, manifest, directory): (Vec<u8>, String, String) = conn
        .prepare_cached(
            "SELECT projection_digest,manifest_path,configuration_directory
                FROM temp.rust_discovery_features WHERE unit_key=?1",
        )?
        .query_row([unit_key.as_slice()], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    reads.push(UnitRead {
        kind: "configuration",
        key_digest: read_key(
            "rust-feature-projection",
            Some(&brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit_key)),
        ),
        digest: digest_from_row(feature_digest)?,
    });
    declare_configuration_inputs(conn, snapshot, &manifest, &directory, &mut input_files)?;
    reads.extend(declared_inputs::reads(
        conn,
        snapshot,
        &unit_key,
        &mut input_files,
    )?);
    input_files.sort_by(|left, right| {
        (left.role.as_str(), &left.rel_path).cmp(&(right.role.as_str(), &right.rel_path))
    });
    // The summary consumes the crate topology, so its digest is a read.
    // It covers the crate derivation version, which changes derived
    // exports and gaps without changing any source or placement, and the
    // implicit host target's cfg atoms, which have no configuration-file
    // OID.
    reads.push(UnitRead {
        kind: "context_publication",
        key_digest: read_key("rust-crate-topology", None),
        digest: digest_from_row(topology_digest.to_vec())?,
    });

    let mut dependencies = Vec::new();
    let mut dependency_names = Vec::new();
    {
        let mut statement = conn.prepare_cached(
            "SELECT dependency.dependency_unit_key,dependency.boundary,dependency.provenance,
                    names.role,names.name,child.unit_id,context.crate_name
             FROM main.resolution_unit_summary_dependencies dependency
             JOIN main.resolution_unit_summary_dependency_names names
               USING(summary_id,dependency_ordinal)
             LEFT JOIN temp.rust_unit_summary_units child ON child.crate_key=dependency.dependency_unit_key
             LEFT JOIN temp.rust_unit_summary_carried child_carried ON child_carried.unit_id=child.unit_id
             LEFT JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=child_carried.summary_id
             WHERE dependency.summary_id=?1 ORDER BY names.name,names.role")?;
        let mut rows = statement.query([summary_id])?;
        while let Some(row) = rows.next()? {
            let key = digest_from_row(row.get(0)?)?;
            let boundary: String = row.get(1)?;
            let provenance: Option<String> = row.get(2)?;
            let role: String = row.get(3)?;
            let name: String = row.get(4)?;
            let child_id: Option<i64> = row.get(5)?;
            let child_name: Option<String> = row.get(6)?;
            let (boundary, external_digest) = match boundary.as_str() {
                "workspace" => ("workspace", None),
                "external" => (
                    "external",
                    Some(external_dependency_digest(&name, &role, &producer_epoch)),
                ),
                "standard" => (
                    "standard",
                    Some(standard_dependency_digest(&name, &producer_epoch)),
                ),
                _ => {
                    return Err(StoreError::stale_resolution(format!(
                        "{label}: invalid retained dependency boundary"
                    )));
                }
            };
            dependency_names.push(super::unit_summaries::UnitDependencyName {
                role,
                name: name.clone(),
                unit_key: Some(key),
            });
            dependencies.push(UnitDependency {
                unit_key: key,
                unit_id: child_id,
                label: format!("Rust dependency {}", child_name.as_deref().unwrap_or(&name)),
                boundary,
                provenance,
                external_digest,
            });
        }
    }
    let mut containers = Vec::new();
    let mut statement = conn.prepare_cached("SELECT container_path,parent_container_path FROM main.resolution_unit_summary_containers WHERE summary_id=?1 ORDER BY container_path")?;
    let mut rows = statement.query([summary_id])?;
    while let Some(row) = rows.next()? {
        containers.push(super::unit_summaries::UnitContainer {
            path: row.get(0)?,
            parent_path: row.get(1)?,
        });
    }
    let mut placements = Vec::new();
    let mut statement = conn.prepare_cached(
        "SELECT placement.container_path,placement.member_ordinal,placement.scope_surface_ordinal, ids.dense_id
         FROM main.resolution_unit_summary_placements placement
         JOIN main.resolution_unit_summary_members member USING(summary_id,member_ordinal)
         LEFT JOIN main.surface_sets sets ON sets.blob_id=member.blob_id AND sets.list_digest=?2
         LEFT JOIN main.surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=7
           AND ids.surface_ordinal=placement.scope_surface_ordinal
         WHERE placement.summary_id=?1 ORDER BY placement.container_path,placement.member_ordinal")?;
    let mut rows = statement.query(params![
        summary_id,
        super::surface_relations::surface_list_digest("rust")
    ])?;
    while let Some(row) = rows.next()? {
        let surface: Option<i64> = row.get(2)?;
        let dense: Option<i64> = row.get(3)?;
        if surface.is_some() && dense.is_none() {
            return Err(StoreError::stale_resolution(format!(
                "{label}: retained placement coordinate unavailable"
            )));
        }
        placements.push(super::unit_summaries::UnitPlacement {
            container_path: row.get(0)?,
            member_ordinal: usize::try_from(row.get::<_, i64>(1)?)
                .map_err(|_| StoreError::stale_resolution("invalid retained member ordinal"))?,
            scope_ordinal: dense.map(UnitCoordinate::Dense),
        });
    }
    Ok(UnitInputs {
        unit_id,
        unit_key,
        label,
        members,
        input_files,
        reads,
        dependencies,
        dependency_names,
        containers,
        placements,
    })
}

pub(super) const RUST_LIVE_SUMMARY_SQL: &str = concat!("SELECT versions.summary_id, summaries.interface_digest
 FROM temp.rust_unit_summary_units AS selected
 JOIN temp.rust_unit_summary_carried AS carried ON carried.unit_id=selected.unit_id
   AND carried.selected_unit_id=selected.selected_unit_id AND carried.summary_id IS NOT NULL
 JOIN main.rust_resolution_unit_summary_versions AS rv
   ON rv.workspace_id=?1 AND rv.lang='rust' AND rv.generation=?2
  AND rv.unit_key=selected.crate_key
 JOIN main.resolution_unit_summary_versions AS versions
   ON versions.workspace_id=rv.workspace_id AND versions.lang=rv.lang
  AND versions.generation=rv.generation AND versions.unit_key=rv.unit_key
  AND versions.profile_digest=rv.profile_digest AND versions.valid_from=rv.valid_from
  AND versions.summary_id=rv.summary_id
 JOIN main.resolution_unit_summaries AS summaries ON summaries.summary_id=versions.summary_id
 WHERE selected.crate_key=?3 AND selected.pending=0
   AND versions.summary_id=carried.summary_id
   AND versions.profile_digest=zeroblob(32)
   AND versions.valid_from<=?4 AND (versions.valid_until IS NULL OR ?4<versions.valid_until)
   AND summaries.publication_state='complete'
   AND (summaries.lang<>'rust' OR EXISTS(SELECT 1 FROM rust_resolution_unit_summary_walk_state WHERE summary_id=summaries.summary_id))
   AND summaries.producer_epoch=?5 AND summaries.derivation_identity=?6
   AND ", super::rust_crates::derivation::non_conflicted_active_attachment_sql!(
        "rv.summary_id", "selected.crate_key", "?1", "?2", "?4"), "
 ORDER BY versions.valid_from DESC LIMIT 1");

#[derive(Clone)]
struct RustDeriveHeader {
    pass_unit_id: i64,
    inventory_complete: bool,
    public_surface_digest: [u8; 32],
    broad_complete: bool,
    stage_witness: RustStageWitness,
}

#[derive(Clone)]
struct RustStageWitness {
    selected_present: bool,
    expected_content_witness: Option<Vec<u8>>,
}

pub(super) struct NativeSummaryHeader {
    pub(super) pass_unit_id: i64,
    pub(super) inventory_complete: bool,
    pub(super) public_surface_digest: [u8; 32],
    pub(super) broad_complete: bool,
    pub(super) content_witness: [u8; 32],
}

pub(super) fn derive_native_worker_summary(
    unit: &UnitInputs,
    reader: &mut super::unit_summaries::SnapshotForeignReader<'_>,
    header: NativeSummaryHeader,
) -> Result<UnitOutputs> {
    let header = RustDeriveHeader {
        pass_unit_id: header.pass_unit_id,
        inventory_complete: header.inventory_complete,
        public_surface_digest: header.public_surface_digest,
        broad_complete: header.broad_complete,
        stage_witness: RustStageWitness {
            selected_present: true,
            expected_content_witness: Some(header.content_witness.to_vec()),
        },
    };
    derive_worker_summary(unit, reader, header)
}

fn derive_worker_summary(
    unit: &UnitInputs,
    reader: &mut super::unit_summaries::SnapshotForeignReader<'_>,
    header: RustDeriveHeader,
) -> Result<UnitOutputs> {
    replay_worker_topology_reads(reader)?;
    let dependencies = reader.dependencies(unit);
    RustUnitSummaries.derive_shared(reader.conn(), unit, &dependencies, reader, header)
}

fn rust_derive_header(conn: &Connection, unit_id: i64) -> Result<RustDeriveHeader> {
    let (pass_unit_id, inventory_complete, digest, broad_complete, content_witness): (i64, bool, Vec<u8>, bool, Option<Vec<u8>>) = conn.prepare_cached(&staged::sql("SELECT units.selected_unit_id,context.inventory_complete,context.public_surface_digest,context.broad_complete,units.content_witness FROM temp.rust_unit_summary_units units JOIN $stage.context context ON context.unit_key=units.crate_key WHERE units.unit_id=?1"))?
        .query_row([unit_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)))?;
    Ok(RustDeriveHeader {
        pass_unit_id,
        inventory_complete,
        public_surface_digest: digest_from_row(digest)?,
        broad_complete,
        stage_witness: RustStageWitness {
            selected_present: true,
            expected_content_witness: content_witness,
        },
    })
}

trait RustDeriveReader: export_walk::WalkUnits {
    fn consume(&mut self, key: [u8; 32], kind: ReadKind) -> Result<Option<i64>>;
    fn product_context(
        &self,
    ) -> Option<&(
        super::cache_budget::StoreCacheBudget,
        crate::CancellationToken,
    )>;
}

impl RustDeriveReader for ForeignReader<'_> {
    fn consume(&mut self, key: [u8; 32], kind: ReadKind) -> Result<Option<i64>> {
        ForeignReader::consume(self, key, kind)
    }
    fn product_context(
        &self,
    ) -> Option<&(
        super::cache_budget::StoreCacheBudget,
        crate::CancellationToken,
    )> {
        ForeignReader::product_context(self)
    }
}

impl RustDeriveReader for super::unit_summaries::SnapshotForeignReader<'_> {
    fn consume(&mut self, key: [u8; 32], kind: ReadKind) -> Result<Option<i64>> {
        super::unit_summaries::SnapshotForeignReader::consume(self, key, kind)
    }
    fn product_context(
        &self,
    ) -> Option<&(
        super::cache_budget::StoreCacheBudget,
        crate::CancellationToken,
    )> {
        super::unit_summaries::SnapshotForeignReader::product_context(self)
    }
}

impl RustUnitSummaries {
    fn derive_shared<R: RustDeriveReader>(
        &self,
        conn: &Connection,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        reader: &mut R,
        header: RustDeriveHeader,
    ) -> Result<UnitOutputs> {
        let RustDeriveHeader {
            pass_unit_id,
            inventory_complete,
            public_surface_digest,
            broad_complete,
            stage_witness,
        } = header;
        let mut completeness = UnitCompleteness::default();
        if !inventory_complete {
            completeness
                .0
                .insert(UnitIncompletenessReason::InventoryIncomplete);
        }
        {
            let mut statement = conn.prepare_cached(&staged::with_gaps(GAPS_SQL))?;
            let mut rows = statement.query(params![unit.unit_id, unit.unit_key.as_slice()])?;
            while let Some(row) = rows.next()? {
                let kind: String = row.get(0)?;
                let kind = rust_gap_kind(&kind)?;
                if let Some(reason) = incomplete_gap_reason(kind) {
                    completeness.0.insert(UnitIncompletenessReason::Gap(reason));
                }
            }
        }
        let unavailable = dependencies.iter().any(|dependency| !dependency.available);
        if unavailable {
            completeness
                .0
                .insert(UnitIncompletenessReason::DependencyUnavailable(
                    DependencyUnavailability::Unsettled,
                ));
        }

        let dependency_ordinals = super::unit_summaries::dependency_ordinals(dependencies);
        let mut walk = export_walk::ExportWalk::default();
        let dependency_keys_by_extern = super::unit_summaries::dependency_keys_by_name(unit);
        let (budget, cancellation) = reader.product_context().cloned().ok_or_else(|| {
            StoreError::corrupt("Rust summary derivation has no product spool owner")
        })?;
        let mut spool = staged::SummarySpool::new(conn, &budget, &cancellation, &unit.label);

        let mut exports = Vec::new();
        let mut resolved_identities: HashMap<String, HashMap<String, (i64, [u8; 32])>> =
            HashMap::new();
        let mut declaration_names = HashSet::new();
        // Identity, namespace, declaration blob and declaration site.
        type ExportKey = (i64, String, UnitExportTarget);
        // Identity digest, origin, alias dependency ordinal, alias digest and
        // declaration key.
        type ExportSignature = ([u8; 32], &'static str, Option<usize>, Option<[u8; 32]>);
        let mut export_keys: HashMap<ExportKey, (ExportSignature, usize)> = HashMap::new();
        {
            use rusqlite::types::Value;
            let mut statement = conn.prepare_cached(&staged::sql(EXPORTS_SQL))?;
            let mut rows = statement.query([unit.unit_key.as_slice()])?;
            // The iterator emits only resolved re-export child rows. It also
            // builds the public shared exports while visiting the same staged
            // rows, so each re-export's foreign walk runs exactly once.
            spool.append("summary_reexports", std::iter::from_fn(|| loop {
                let row = match rows.next() {
                    Ok(Some(row)) => row,
                    Ok(None) => return None,
                    Err(error) => return Some(Err(error.into())),
                };
                let result = (|| -> Result<Option<Vec<Value>>> {
                    let module_path: String = row.get(0)?;
                    let namespace: String = row.get(1)?;
                    let name: String = row.get(2)?;
                    let rust_origin: String = row.get(3)?;
                    let visibility: String = row.get(12)?;
                    let target_unit_key = digest_from_row(row.get(7)?)?;
                    // The existing child writer validates name identities for
                    // every exported row, including non-public ones.
                    let (identity_id, identity_digest) = if let Some(identity) = resolved_identities
                        .get(&namespace).and_then(|names| names.get(&name)).copied() {
                        identity
                    } else {
                        let identity = identity_for_name(conn, &namespace, &name)?
                            .ok_or_else(|| StoreError::corrupt(format!(
                                "{}: Rust summary export {module_path}::{namespace}:{name} has no identity", unit.label
                            )))?;
                        resolved_identities.entry(namespace.clone()).or_default().insert(name.clone(), identity);
                        identity
                    };
                    let target = if rust_origin == "declaration" {
                        declaration_names.insert((namespace.clone(), name.clone()));
                        None
                    } else {
                        let target = walk.export_target(
                            conn, reader, unit.unit_key, &namespace,
                            (target_unit_key, row.get(8)?, row.get(9)?), &dependency_ordinals,
                        )?;
                        if target.is_none() {
                            if visibility == "public" {
                                completeness.0.insert(UnitIncompletenessReason::ExportWalkFailed);
                            }
                            return Ok(None);
                        }
                        target
                    };
                    let spooled = if let Some(target) = target.as_ref() {
                        Some(vec![
                            Value::Text(module_path.clone()), Value::Text(namespace.clone()),
                            Value::Text(name.clone()), Value::Integer(identity_id),
                            Value::Text(visibility.clone()), Value::Text(rust_origin.clone()),
                            row.get::<_, Option<String>>(13)?
                                .map(Value::Text).unwrap_or(Value::Null),
                            target.dependency_ordinal.map(|n| Value::Integer(n as i64)).unwrap_or(Value::Null),
                            Value::Blob(target.target_unit_key.to_vec()),
                            Value::Integer(target.identity.identity_id),
                            Value::Text(target.target_module_path.clone()),
                            Value::Text(target.target_name.clone()),
                            Value::Text(row.get::<_, String>(14)?),
                            Value::Integer(row.get::<_, i64>(11)?),
                        ])
                    } else {
                        None
                    };
                    if visibility != "public" {
                        return Ok(spooled);
                    }
                    let export_target = if target_unit_key == unit.unit_key {
                        let blob: i64 = row.get(4)?;
                        let site: i64 = row.get(5)?;
                        let semantic_key: i64 = row.get::<_, Option<i64>>(6)?.ok_or_else(|| {
                            StoreError::corrupt(format!("{}: own public export {module_path}::{name} lacks a definition semantic site at blob {blob} site {site}", unit.label))
                        })?;
                        UnitExportTarget::Own {
                            blob,
                            site: UnitCoordinate::Dense(site),
                            semantic_key: UnitCoordinate::Dense(semantic_key),
                        }
                    } else {
                        UnitExportTarget::Foreign {
                            unit_key: target_unit_key,
                            module_path: row.get(8)?,
                            kind: row.get(10)?,
                            namespace: namespace.clone(),
                            name: row.get(9)?,
                            origin: "declaration".to_owned(),
                            occurrences: row.get(11)?,
                        }
                    };
                    let (origin, alias_dependency_ordinal, alias_identity_id, alias_identity_digest) =
                        if let Some(target) = target {
                            ("reexport", target.dependency_ordinal, Some(target.identity.identity_id), Some(target.identity.identity_digest))
                        } else {
                            ("declaration", None, None, None)
                        };
                    let (origin, alias_dependency_ordinal, alias_identity_id, alias_identity_digest) =
                        if origin == "reexport" && alias_dependency_ordinal.is_none()
                            && alias_identity_id == Some(identity_id)
                        {
                            ("declaration", None, None, None)
                        } else {
                            (origin, alias_dependency_ordinal, alias_identity_id, alias_identity_digest)
                        };
                    let export_key = (identity_id, namespace.clone(), export_target.clone());
                    let export_signature = (identity_digest, origin, alias_dependency_ordinal, alias_identity_digest);
                    let export = UnitExport {
                        target: export_target,
                        identity_id,
                        identity_digest,
                        namespace: namespace.clone(),
                        visibility: "exported",
                        origin,
                        alias_dependency_ordinal,
                        alias_identity_id,
                        alias_identity_digest,
                    };
                    if let Some((previous, index)) = export_keys.get(&export_key).copied() {
                        if previous == export_signature {
                            return Ok(spooled);
                        }
                        if previous.1 == "reexport" && origin == "reexport"
                            && previous.0 == export_signature.0 && previous.3 == export_signature.3
                        {
                            if alias_dependency_ordinal < previous.2 {
                                exports[index] = export;
                                export_keys.insert(export_key, (export_signature, index));
                            }
                        } else if previous.1 == "declaration" && origin == "reexport" {
                            exports[index] = export;
                            export_keys.insert(export_key, (export_signature, index));
                        } else if previous.1 == "reexport" && origin == "declaration" {
                            return Ok(spooled);
                        } else {
                            return Err(StoreError::corrupt(format!(
                                "{}: Rust export {module_path}::{namespace}:{name} collides at target {export_key:?} with different identity or re-export target: previous={previous:?}, current={export_signature:?}", unit.label
                            )));
                        }
                    } else {
                        let index = exports.len();
                        exports.push(export);
                        export_keys.insert(export_key, (export_signature, index));
                    }
                    Ok(spooled)
                })();
                match result {
                    Ok(Some(row)) => return Some(Ok(row)),
                    Ok(None) => continue,
                    Err(error) => return Some(Err(error)),
                }
            }))?;
        }

        spool.append(
            "summary_identities",
            declaration_names.into_iter().map(|(namespace, name)| {
                let identity = resolved_identities[&namespace][&name].0;
                Ok(vec![
                    rusqlite::types::Value::Text(namespace.clone()),
                    rusqlite::types::Value::Text(name),
                    rusqlite::types::Value::Integer(identity),
                ])
            }),
        )?;
        drop(resolved_identities);
        let mut identities = RustSummaryIdentities::new();
        spool.visit_pending("summary_identities", 0, |rows, _| {
            collect_summary_identities(&mut identities, rows);
            Ok(())
        })?;

        let imports = self.imports(
            conn,
            pass_unit_id,
            unit,
            &dependency_ordinals,
            &dependency_keys_by_extern,
        )?;
        let unresolved_import = imports.iter().any(|import| import.state == "unresolved");
        if unresolved_import {
            completeness
                .0
                .insert(UnitIncompletenessReason::UnresolvedImport);
        }
        let complete = completeness.is_complete();
        let mut evidence = UnitAttemptEvidence::default();
        if !broad_complete {
            evidence.operational = true;
            evidence.causes.push("broad_incomplete");
        }
        if unavailable {
            evidence.operational = true;
            evidence.causes.push("dependency_unavailable");
        }
        let mut outputs = UnitOutputs {
            exports,
            imports,
            gaps: Vec::new(),
            complete,
            rust_attestation: Some((completeness, evidence)),
            // Reuse the topology's producer digest so summary cutoff follows the same surface algorithm.
            public_surface_digest: Some(public_surface_digest),
            derived_rows: None,
        };
        let closure_inputs = rust_closure_staged_inputs(conn, unit, &identities)?;
        let (unresolved_globs, foreign_globs) = derive_rust_globs(
            conn,
            unit,
            dependencies,
            reader,
            &closure_inputs.module_kinds,
            &stage_witness,
            &mut spool,
        )?;
        staged::walk::derive_gaps(conn, unit, &foreign_globs, &mut spool)?;
        derive_rust_trait_endpoints(conn, unit, dependencies, reader, &identities, &mut spool)?;

        derive_rust_effective_bindings(
            conn,
            unit,
            reader,
            closure_inputs,
            unresolved_globs,
            &mut spool,
        )?;
        let products = spool.finish()?;
        outputs.derived_rows = Some(super::unit_summaries::UnitDerivedRows::new(
            std::sync::Mutex::new(RustSummaryDerivedRows {
                products,
                #[cfg(any(test, feature = "test-support"))]
                foreign_glob_provider_ids: foreign_globs.iter().filter_map(|(_, id)| *id).collect(),
                // The writer replays the derived products.
            }),
        ));
        Ok(outputs)
    }
}

#[doc(hidden)]
pub struct RustWorkerInput {
    stage: std::sync::Arc<staged::UnitStageSnapshot>,
    header: RustDeriveHeader,
}

#[cfg(any(test, feature = "test-support"))]
type RustWorkerConnectionHook =
    std::sync::Arc<dyn Fn(&Connection, bool) -> Result<()> + Send + Sync>;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn stage_reservations_for_test(path: &std::path::Path) -> usize {
    staged::stage_reservations_for_test(path)
}

#[cfg(any(test, feature = "test-support"))]
fn rust_worker_connection_hook() -> &'static std::sync::Mutex<Option<RustWorkerConnectionHook>> {
    static HOOK: std::sync::OnceLock<std::sync::Mutex<Option<RustWorkerConnectionHook>>> =
        std::sync::OnceLock::new();
    HOOK.get_or_init(|| std::sync::Mutex::new(None))
}

pub(super) fn install_rust_worker_connection_hook(
    conn: &Connection,
    stage_attached: bool,
) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    {
        let hook = rust_worker_connection_hook().lock().unwrap().clone();
        if let Some(hook) = hook {
            hook(conn, stage_attached)?;
        }
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = (conn, stage_attached);
    Ok(())
}

pub(super) fn install_rust_summary_phase_guard(conn: &Connection) -> Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    {
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
        super::connection_authorizer::compose_guard(conn, |ctx: AuthContext<'_>| {
            match ctx.action {
                AuthAction::Attach { .. }
                | AuthAction::Detach { .. }
                | AuthAction::Insert { .. }
                | AuthAction::Update { .. }
                | AuthAction::Delete { .. } => Authorization::Deny,
                AuthAction::Read { .. } if ctx.database_name == Some("temp") => Authorization::Deny,
                // SnapshotForeignReader::resolve legitimately queries
                // rust_resolution_unit_summary_walk_state via LIVE_SUMMARY_SQL
                // (live_summary_select!) for unstaged or LiveUnsettled peers,
                // so that one read stays allowed; the other two stay denied.
                AuthAction::Read {
                    table_name:
                        "rust_resolution_unit_summary_generated_names"
                        | "resolution_unit_summary_imports",
                    ..
                } if ctx.database_name == Some("main") => Authorization::Deny,
                _ => Authorization::Allow,
            }
        })?;
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = conn;
    Ok(())
}

/// Install a test-only worker authorizer after the staging database is attached.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_rust_worker_connection_hook_for_test(hook: Option<RustWorkerConnectionHook>) {
    *rust_worker_connection_hook().lock().unwrap() = hook;
}

/// Install a worker guard that composes with native input recording.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn install_rust_worker_authorizer_for_test(
    conn: &Connection,
    guard: impl for<'a> Fn(rusqlite::hooks::AuthContext<'a>) -> rusqlite::hooks::Authorization
    + Send
    + Sync
    + 'static,
) -> Result<()> {
    super::connection_authorizer::compose_guard(conn, guard)?;
    Ok(())
}

pub(super) const WORKER_TOPOLOGY_PUBLICATION_SQL: &str = concat!(
    "SELECT rust_versions.summary_id ",
    super::rust_crates::derivation::selected_summary_publication_joins!(
        prefix: "FROM", unit: "?1", summary: "?8",
        workspace: "?2", generation: "?3", revision: "?4", derivation_identity: "?5",
        profile_digest: "?6", producer_epoch: "?7"
    )
);

fn replay_worker_topology_reads(
    reader: &mut super::unit_summaries::SnapshotForeignReader<'_>,
) -> Result<()> {
    use super::rust_crates::derivation::TopologyAvailability;
    let reads = reader
        .take_topology_reads()
        .ok_or_else(|| StoreError::corrupt("Rust worker has no topology reads"))?;
    let selections = reader
        .take_topology_selections()
        .ok_or_else(|| StoreError::corrupt("Rust worker has no topology selections"))?;
    if reads.len() != selections.len() {
        return Err(StoreError::corrupt(
            "Rust worker topology witness length mismatch",
        ));
    }
    for (read, selection) in reads.iter().zip(selections) {
        if reader
            .product_context()
            .is_some_and(|(_, cancellation)| cancellation.is_cancelled())
        {
            return Err(StoreError::cancelled(
                "Rust worker topology replay cancelled",
            ));
        }
        let (selected, summary, availability) = match selection {
            None => (None, None, TopologyAvailability::Absent),
            Some(selection) if selection.pending => (None, None, TopologyAvailability::Unavailable),
            Some(selection) => {
                let admitted: Option<i64> = reader
                    .conn()
                    .prepare_cached(WORKER_TOPOLOGY_PUBLICATION_SQL)?
                    .query_row(
                        params![
                            read.unit_key.as_slice(),
                            reader.snapshot().workspace_id.as_str(),
                            reader.snapshot().generation.get(),
                            reader.snapshot().revision,
                            reader.language().derivation_identity().as_slice(),
                            reader.language().profile_digest().as_slice(),
                            reader.producer_epoch(),
                            selection.carried_summary_id
                        ],
                        |row| row.get(0),
                    )
                    .optional()?;
                match (selection.selected_unit_id, admitted) {
                    (Some(selected), Some(summary)) => {
                        (Some(selected), Some(summary), TopologyAvailability::Present)
                    }
                    _ => (None, None, TopologyAvailability::Unavailable),
                }
            }
        };
        if selected != read.selected || summary != read.summary || availability != read.availability
        {
            return Err(StoreError::stale_resolution(format!(
                "Rust worker topology changed: {read:?}, selected={selected:?}, summary={summary:?}, availability={availability:?}"
            )));
        }
        if reader.fetch(read.unit_key)? != read.summary {
            return Err(StoreError::stale_resolution(format!(
                "Rust worker topology summary changed: {read:?}"
            )));
        }
        reader.note(read.unit_key, read.kind);
    }
    Ok(())
}

fn extract_rust_worker_input(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    producer_epoch: &str,
    view: &super::unit_summaries::PreWaveView,
    allow_reuse: bool,
    unit_id: i64,
) -> Result<super::unit_summaries::PreparedWorkerInput<Option<RustWorkerInput>>> {
    let mut unit = RustUnitSummaries.inputs(conn, snapshot, unit_id)?;
    super::unit_summaries::normalize_unit_inputs(&mut unit);
    let members = super::unit_summaries::member_inputs(
        conn,
        &RustUnitSummaries,
        &unit,
        &staged::cancellation(),
    )?;
    if allow_reuse
        && let Some(lookup) = super::unit_summaries::batch_reusable_summary(
            conn,
            snapshot,
            &RustUnitSummaries,
            producer_epoch,
            &unit,
            &members,
            view,
        )?
    {
        return Ok(super::unit_summaries::PreparedWorkerInput {
            unit,
            member_inputs: members,
            reusable: Some(lookup),
            charge: None,
            topology_reads: None,
            topology_selections: None,
            input: None,
        });
    }
    let header = rust_derive_header(conn, unit_id)?;
    let stage = std::sync::Arc::new(staged::UnitStageSnapshot::copy_unit_from_staging(
        conn,
        &unit.unit_key,
    )?);
    Ok(super::unit_summaries::PreparedWorkerInput {
        unit,
        member_inputs: members,
        reusable: None,
        charge: None,
        topology_reads: None,
        topology_selections: None,
        input: Some(RustWorkerInput { stage, header }),
    })
}

impl super::unit_summaries::BatchSummaryLanguage for RustUnitSummaries {
    type WorkerInput = Option<RustWorkerInput>;
    type WorkerEnv<'env> = ();
    type PassContext = ();
    type TurnPayload = ();
    type CommitTail = ();
    type AttestedToken = ();

    fn extract_worker_input(
        &self,
        _context: &Self::PassContext,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        view: &super::unit_summaries::PreWaveView,
        allow_reuse: bool,
        unit_id: i64,
    ) -> Result<super::unit_summaries::PreparedWorkerInput<Self::WorkerInput>> {
        extract_rust_worker_input(conn, snapshot, producer_epoch, view, allow_reuse, unit_id)
    }

    fn worker_input_bytes(
        &self,
        input: &super::unit_summaries::PreparedWorkerInput<Self::WorkerInput>,
    ) -> usize {
        super::unit_summaries::prepared_bytes(input).saturating_add(input.input.as_ref().map_or(
            0,
            |input| {
                input.stage.unaccounted_bytes().saturating_add(
                    input
                        .header
                        .stage_witness
                        .expected_content_witness
                        .as_ref()
                        .map_or(0, Vec::capacity),
                )
            },
        ))
    }

    fn prepare_worker_connection(
        &self,
        conn: &Connection,
        input: &super::unit_summaries::PreparedWorkerInput<Self::WorkerInput>,
    ) -> Result<()> {
        super::resolution_lexical::register_resolution_identity_functions(conn)?;
        super::rust_crates::register_point_export_functions(conn)?;
        register_digest_functions(conn)?;
        input
            .input
            .as_ref()
            .ok_or_else(|| StoreError::corrupt("Rust worker missing stage snapshot"))?
            .stage
            .attach_readonly(conn)?;
        install_rust_worker_connection_hook(conn, true)?;
        install_rust_summary_phase_guard(conn)
    }

    fn cleanup_worker_connection(&self, conn: &Connection) -> Result<()> {
        #[cfg(any(test, feature = "test-support"))]
        super::connection_authorizer::clear_test_authorizer(conn)?;
        let attached: bool = conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM pragma_database_list WHERE name=?1)")?
            .query_row([staged::SCHEMA], |row| row.get(0))?;
        if attached {
            staged::detach_readonly_stage(conn)?;
        }
        Ok(())
    }

    fn derive_batch(
        &self,
        input: &super::unit_summaries::PreparedWorkerInput<Self::WorkerInput>,
        reader: &mut super::unit_summaries::SnapshotForeignReader<'_>,
    ) -> Result<(UnitOutputs, Self::TurnPayload)> {
        let header = input
            .input
            .as_ref()
            .ok_or_else(|| StoreError::corrupt("Rust worker missing input"))?
            .header
            .clone();
        Ok((derive_worker_summary(&input.unit, reader, header)?, ()))
    }
}

pub(super) struct RustBatchUnitSummaries;

impl UnitSummaryLanguage for RustBatchUnitSummaries {
    fn lang(&self) -> &'static str {
        RustUnitSummaries.lang()
    }
    fn unit_kind(&self) -> &'static str {
        RustUnitSummaries.unit_kind()
    }
    fn derivation_identity(&self) -> [u8; 32] {
        RustUnitSummaries.derivation_identity()
    }
    fn rust_batch_worker(&self) -> Option<RustUnitSummaries> {
        RustUnitSummaries.rust_batch_worker()
    }
    fn discovery_status(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
    ) -> Result<UnitSummaryDiscovery> {
        RustUnitSummaries.discovery_status(_conn, _snapshot)
    }
    fn uses_rust_feature_roster(&self) -> bool {
        RustUnitSummaries.uses_rust_feature_roster()
    }
    fn profile_digest(&self) -> [u8; 32] {
        RustUnitSummaries.profile_digest()
    }
    fn fixpoint_rounds(&self) -> i64 {
        RustUnitSummaries.fixpoint_rounds()
    }
    fn retire_unsettled_on_cancel(&self) -> bool {
        RustUnitSummaries.retire_unsettled_on_cancel()
    }
    fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
        RustUnitSummaries.stage(conn, snapshot)
    }
    fn stage_schedule_keys(&self, _conn: &Connection) -> Result<()> {
        RustUnitSummaries.stage_schedule_keys(_conn)
    }
    fn stage_unchanged(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _producer_epoch: &str,
    ) -> Result<usize> {
        RustUnitSummaries.stage_unchanged(_conn, _snapshot, _producer_epoch)
    }
    fn clear_stage(&self, _conn: &Connection) -> Result<()> {
        RustUnitSummaries.clear_stage(_conn)
    }
    fn inputs(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_id: i64,
    ) -> Result<UnitInputs> {
        RustUnitSummaries.inputs(conn, snapshot, unit_id)
    }
    fn live_summary(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        unit_key: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        RustUnitSummaries.live_summary(conn, snapshot, producer_epoch, unit_key)
    }
    fn dependency_live_summary(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        unit_key: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        RustUnitSummaries.dependency_live_summary(conn, snapshot, producer_epoch, unit_key)
    }
    fn derive(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        producer_epoch: &str,
        reader: &mut ForeignReader<'_>,
    ) -> Result<UnitOutputs> {
        RustUnitSummaries.derive(conn, snapshot, unit, dependencies, producer_epoch, reader)
    }
    fn write_language_rows(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _unit: &UnitInputs,
        _dependencies: &[ConsumedDependency],
        _summary_id: i64,
        _outputs: &UnitOutputs,
        _reader: &mut ForeignReader<'_>,
    ) -> Result<usize> {
        RustUnitSummaries.write_language_rows(
            _conn,
            _snapshot,
            _unit,
            _dependencies,
            _summary_id,
            _outputs,
            _reader,
        )
    }
    fn output_supplement(&self, _conn: &Connection, _summary_id: i64) -> Result<Option<[u8; 32]>> {
        RustUnitSummaries.output_supplement(_conn, _summary_id)
    }
    fn publication_digests(
        &self,
        conn: &Connection,
        summary_id: i64,
        hash: CanonicalHasher,
        _budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
    ) -> Result<super::unit_summaries::PublicationDigests> {
        RustUnitSummaries.publication_digests(conn, summary_id, hash, _budget)
    }
    fn write_language_version(
        &self,
        _conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _unit: &UnitInputs,
        _summary_id: i64,
    ) -> Result<usize> {
        RustUnitSummaries.write_language_version(_conn, _snapshot, _unit, _summary_id)
    }
}

impl UnitSummaryLanguage for RustUnitSummaries {
    fn rust_batch_worker(&self) -> Option<RustUnitSummaries> {
        Some(RustUnitSummaries)
    }

    fn lang(&self) -> &'static str {
        "rust"
    }

    fn unit_kind(&self) -> &'static str {
        "rust_crate"
    }

    fn derivation_identity(&self) -> [u8; 32] {
        rust_unit_summary_derivation_identity()
    }

    /// A Rust provider is available only through the exact summary carried by
    /// this pass. A missing or NULL slot never falls back to an older version.
    fn dependency_live_summary(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        producer_epoch: &str,
        unit_key: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        Ok(conn
            .prepare_cached(RUST_LIVE_SUMMARY_SQL)?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    unit_key.as_slice(),
                    snapshot.revision,
                    producer_epoch,
                    self.derivation_identity()
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    fn retire_unsettled_on_cancel(&self) -> bool {
        false
    }

    fn uses_rust_feature_roster(&self) -> bool {
        true
    }

    fn discovery_status(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<UnitSummaryDiscovery> {
        use super::rust_feature_projections::RustFeatureCertificate;
        Ok(
            match super::rust_feature_projections::certificate(conn, snapshot)? {
                RustFeatureCertificate::Current(_) | RustFeatureCertificate::NoSelectedUnits => {
                    UnitSummaryDiscovery::Ready
                }
                RustFeatureCertificate::NotCurrent | RustFeatureCertificate::Invalid => {
                    UnitSummaryDiscovery::Required
                }
            },
        )
    }

    fn stage_schedule_keys(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached(
            "INSERT INTO temp.unit_schedule_keys(unit_id, unit_key)
             SELECT units.unit_id, units.crate_key FROM temp.rust_unit_summary_units AS units
             JOIN temp.unit_schedule_units AS scheduled ON scheduled.unit_id = units.unit_id",
        )?
        .execute([])?;
        Ok(())
    }

    fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
        use super::rust_feature_projections::RustFeatureCertificate;
        let feature_input_digest =
            match super::rust_feature_projections::certificate(conn, snapshot)? {
                RustFeatureCertificate::Current(d) => Some(d),
                RustFeatureCertificate::NoSelectedUnits => None,
                RustFeatureCertificate::NotCurrent | RustFeatureCertificate::Invalid => {
                    return Err(StoreError::new(
                        "Rust feature discovery is not current for the selected inputs",
                    ));
                }
            };
        prepare_feature_stage(conn, feature_input_digest.as_ref())?;
        if let Some(feature_input_digest) = feature_input_digest {
            conn.prepare_cached("INSERT INTO temp.rust_discovery_features SELECT unit_key,projection_digest,complete,reason,manifest_path,configuration_directory
            FROM rust_feature_projections WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),feature_input_digest.as_slice()])?;
            conn.prepare_cached("INSERT INTO temp.rust_discovery_feature_packages SELECT unit_key,manifest_path,json(features),complete
            FROM rust_feature_projection_packages WHERE workspace_id=?1 AND generation=?2 AND input_digest=?3")?.execute(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),feature_input_digest.as_slice()])?;
        }
        conn.prepare_cached(STAGE_UNITS_SQL)?.execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            rust_unit_summary_derivation_identity().as_slice()
        ])?;
        conn.prepare_cached(
            "INSERT INTO temp.unit_summary_work(unit_id)
             SELECT unit_id FROM temp.rust_unit_summary_units",
        )?
        .execute([])?;
        conn.prepare_cached(STAGE_DEPENDENCY_EDGES_SQL)?
            .execute(params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                rust_unit_summary_derivation_identity().as_slice()
            ])?;
        conn.prepare_cached(
            "INSERT OR IGNORE INTO temp.rust_unit_summary_inventory_edges(unit_key, dependency_key)
             SELECT owner.crate_key, dependency.dependency_unit_key
             FROM temp.rust_unit_summary_units owner
             JOIN main.resolution_unit_summary_versions version ON version.workspace_id=?1 AND version.lang='rust'
               AND version.generation=?2 AND version.unit_key=owner.crate_key AND version.valid_from<=?3
               AND (version.valid_until IS NULL OR ?3<version.valid_until)
             JOIN main.resolution_unit_summaries summary ON summary.summary_id=version.summary_id
               AND summary.publication_state='complete' AND summary.derivation_identity=?4
               AND summary.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
             JOIN main.resolution_unit_summary_dependencies dependency ON dependency.summary_id=summary.summary_id
               AND dependency.boundary='workspace'",
        )?
        .execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            rust_unit_summary_derivation_identity().as_slice()
        ])?;
        for key in declared_inputs::hydrate(conn, snapshot)? {
            conn.prepare_cached(
                "UPDATE temp.rust_unit_summary_units SET pending=1 WHERE crate_key=?1",
            )?
            .execute([key.as_slice()])?;
        }
        Ok(())
    }

    fn stage_unchanged(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        _: &str,
    ) -> Result<usize> {
        stage_carried_candidates(conn, snapshot, self)?;
        settle_carried_candidates(conn, snapshot, self)
    }

    fn clear_stage(&self, conn: &Connection) -> Result<()> {
        let mut errors = Vec::new();
        if let Err(error) = staged::clear(conn) {
            errors.push(error);
        }
        if let Err(error) = declared_inputs::clear(conn) {
            errors.push(error);
        }
        for table in [
            "rust_unit_feature_selection",
            "rust_discovery_feature_packages",
            "rust_discovery_features",
            "rust_unit_summary_units",
            "rust_unit_summary_inventory_edges",
            "rust_unit_summary_carried",
            "rust_unit_summary_scheduler_slots",
            "rust_unit_summary_dirty",
            "rust_unit_summary_pass_reads",
            "rust_unit_summary_proven_owners",
            "rust_unit_summary_proof_owners",
            "rust_unit_summary_family_certificates",
            "rust_unit_summary_barrier_frontiers",
            "rust_unit_summary_proven_reads",
            "rust_unit_summary_proven_reuse",
            "rust_unit_summary_reuse_blocked",
            "rust_unit_summary_reuse_candidates",
        ] {
            if let Err(error) = conn.execute(&format!("DELETE FROM temp.{table}"), []) {
                errors.push(StoreError::new(format!("clear temp.{table}: {error}")));
            }
        }
        if !errors.is_empty() {
            staged::cleanup_state(conn).set_retry(true);
            return Err(StoreError::new(format!(
                "Rust pass cleanup failed: {errors:?}"
            )));
        }
        Ok(())
    }

    fn inputs(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_id: i64,
    ) -> Result<UnitInputs> {
        let (unit_key, label, topology_digest): (Vec<u8>, String, Vec<u8>) = conn
            .prepare_cached(&staged::sql(UNIT_SQL))?
            .query_row([unit_id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        let unit_key = digest_from_row(unit_key)?;
        #[cfg(any(test, feature = "test-support"))]
        staged::note_input_assembly(&label);

        let members = staged_members(conn, unit_id, &unit_key)?;
        let mut input_files = staged_input_files(conn, &unit_key, |blob| {
            declared_inputs::materialized_fingerprint(conn, blob)
        })?;

        let producer_epoch: String = conn
            .prepare_cached(
                "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang = 'rust'",
            )?
            .query_row([], |row| row.get(0))?;
        let mut reads = read_rows(&producer_epoch);
        let (feature_digest, _manifest, _directory): (Vec<u8>, String, String) = conn
            .prepare_cached(
                "SELECT projection_digest,manifest_path,configuration_directory
                FROM temp.rust_discovery_features WHERE unit_key=?1",
            )?
            .query_row([unit_key.as_slice()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        reads.push(UnitRead {
            kind: "configuration",
            key_digest: read_key(
                "rust-feature-projection",
                Some(&brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit_key)),
            ),
            digest: digest_from_row(feature_digest)?,
        });
        reads.extend(declared_inputs::reads(
            conn,
            snapshot,
            &unit_key,
            &mut input_files,
        )?);
        input_files.sort_by(|left, right| {
            (left.role.as_str(), &left.rel_path).cmp(&(right.role.as_str(), &right.rel_path))
        });
        // The summary consumes the crate topology, so its digest is a read.
        // It covers the crate derivation version, which changes derived
        // exports and gaps without changing any source or placement, and the
        // implicit host target's cfg atoms, which have no configuration-file
        // OID.
        reads.push(UnitRead {
            kind: "context_publication",
            key_digest: read_key("rust-crate-topology", None),
            digest: digest_from_row(topology_digest)?,
        });

        let mut dependencies = Vec::new();
        let mut dependency_names = Vec::new();
        {
            let mut statement = conn.prepare_cached(&staged::sql(DEPENDENCIES_SQL))?;
            let mut rows = statement.query([unit_key.as_slice()])?;
            while let Some(row) = rows.next()? {
                let extern_name: String = row.get(0)?;
                let boundary: String = row.get(1)?;
                let crate_key: Option<Vec<u8>> = row.get(2)?;
                let dependency_kind: String = row.get(3)?;
                let dependency_unit_id: Option<i64> = row.get(4)?;
                let dependency_label: String = row.get(5)?;
                let (key, unit_id, boundary, provenance, external_digest) = match (
                    boundary.as_str(),
                    crate_key,
                ) {
                    ("workspace", Some(key)) => (
                        digest_from_row(key)?,
                        dependency_unit_id,
                        "workspace",
                        None,
                        None,
                    ),
                    ("external", None) => {
                        let key = external_unit_key(&extern_name);
                        let provenance = format!("cargo-external:{extern_name}:{dependency_kind}");
                        let digest = external_dependency_digest(
                            &extern_name,
                            &dependency_kind,
                            &producer_epoch,
                        );
                        (key, None, "external", Some(provenance), Some(digest))
                    }
                    ("std", None) => {
                        let key = standard_unit_key(&extern_name);
                        let provenance = format!("rust-standard:{extern_name}:{dependency_kind}");
                        let digest = standard_dependency_digest(&extern_name, &producer_epoch);
                        (key, None, "standard", Some(provenance), Some(digest))
                    }
                    other => {
                        return Err(StoreError::corrupt(format!(
                            "{label}: invalid Rust dependency row {other:?} for {extern_name:?}/{dependency_kind:?}"
                        )));
                    }
                };
                dependency_names.push(super::unit_summaries::UnitDependencyName {
                    role: dependency_kind,
                    name: extern_name,
                    unit_key: Some(key),
                });
                dependencies.push(UnitDependency {
                    unit_key: key,
                    unit_id,
                    label: format!("Rust dependency {dependency_label}"),
                    boundary,
                    provenance,
                    external_digest,
                });
            }
        }
        let (containers, placements) = staged_placements(conn, unit_id, &unit_key, &members)?;
        let inputs = UnitInputs {
            unit_id,
            unit_key,
            label,
            members,
            input_files,
            reads,
            dependencies,
            dependency_names,
            containers,
            placements,
        };
        Ok(inputs)
    }

    fn derive(
        &self,
        conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        _producer_epoch: &str,
        reader: &mut ForeignReader<'_>,
    ) -> Result<UnitOutputs> {
        let header = rust_derive_header(conn, unit.unit_id)?;
        let pass_unit_id = header.pass_unit_id;
        let topology_reads = reader.take_topology_reads().ok_or_else(|| StoreError::corrupt(format!(
            "Rust topology {pass_unit_id} has no transient foreign-read witness; re-derive topology before publishing its summary"
        )))?;
        replay_topology_reads(conn, reader, &topology_reads)?;

        self.derive_shared(conn, unit, dependencies, reader, header)
    }

    fn write_language_rows(
        &self,
        conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        summary_id: i64,
        outputs: &UnitOutputs,
        reader: &mut ForeignReader<'_>,
    ) -> Result<usize> {
        let cancellation = reader
            .product_context()
            .ok_or_else(|| {
                StoreError::corrupt("Rust summary publication has no product spool owner")
            })?
            .1
            .clone();
        let products = outputs
            .derived_rows
            .as_ref()
            .expect("Rust summary derivation owns its output rows")
            .get::<std::sync::Mutex<RustSummaryDerivedRows>>()
            .expect("Rust summary derivation owns a Rust product spool")
            .lock()
            .expect("Rust summary output spool lock");
        #[cfg(any(test, feature = "test-support"))]
        type PoisonGapCapture = (Vec<Vec<String>>, [u8; 32], [u8; 32]);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(counter) = staged::poison::poison_test_counter(conn) {
            for &provider in &products.foreign_glob_provider_ids {
                let applicable: bool = conn
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1 AND gap_kind='conditional_binding') AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_container_attributes WHERE summary_id=?1)",
                    )?
                    .query_row([provider], |row| row.get(0))?;
                if !applicable {
                    continue;
                }
                let budget = reader
                    .product_context()
                    .expect("Rust spool budget")
                    .0
                    .owner
                    .clone();
                let capture = |conn: &Connection| -> Result<PoisonGapCapture> {
                    let mut all = Vec::new();
                    for table in [
                        "rust_resolution_unit_summary_gaps",
                        "rust_resolution_unit_summary_gap_references",
                        "rust_summary_inventory_decisions",
                    ] {
                        let mut stmt =
                            conn.prepare(&format!("SELECT * FROM {table} WHERE summary_id=?1"))?;
                        let width = stmt.column_count();
                        let mut rows = stmt.query([summary_id])?;
                        let mut values = Vec::new();
                        while let Some(row) = rows.next()? {
                            let cells = (0..width)
                                .map(|i| {
                                    row.get::<_, rusqlite::types::Value>(i)
                                        .map(|v| format!("{v:?}"))
                                })
                                .collect::<rusqlite::Result<Vec<_>>>()?;
                            values.push(format!("{cells:?}"));
                        }
                        values.sort();
                        all.push(values);
                    }
                    let digest = structural_output::digests(conn, summary_id, &budget)?;
                    Ok((all, digest.output_supplement, digest.interface))
                };
                conn.execute_batch("SAVEPOINT rust_gap_poison_test")?;
                write_rust_summary_rows(
                    conn,
                    unit,
                    dependencies,
                    summary_id,
                    reader,
                    &cancellation,
                    products.products.as_ref().map(|p| p.spool()),
                )?;
                let expected = capture(conn)?;
                conn.execute_batch("ROLLBACK TO rust_gap_poison_test; RELEASE rust_gap_poison_test; SAVEPOINT rust_gap_poison_test")?;
                conn.prepare_cached(
                    "DELETE FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1",
                )?
                .execute([provider])?;
                conn.prepare_cached(
                    "DELETE FROM rust_resolution_unit_summary_container_attributes WHERE summary_id=?1",
                )?
                .execute([provider])?;
                write_rust_summary_rows(
                    conn,
                    unit,
                    dependencies,
                    summary_id,
                    reader,
                    &cancellation,
                    products.products.as_ref().map(|p| p.spool()),
                )?;
                let actual = capture(conn)?;
                assert_eq!(
                    actual, expected,
                    "provider gap and container poisoning must not affect writer output"
                );
                conn.execute_batch(
                    "ROLLBACK TO rust_gap_poison_test; RELEASE rust_gap_poison_test",
                )?;
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                break;
            }
        }
        let written = write_rust_summary_rows(
            conn,
            unit,
            dependencies,
            summary_id,
            reader,
            &cancellation,
            products.products.as_ref().map(|products| products.spool()),
        )?;
        Ok(written)
    }

    fn publication_digests(
        &self,
        conn: &Connection,
        summary_id: i64,
        hash: CanonicalHasher,
        budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
    ) -> Result<super::unit_summaries::PublicationDigests> {
        let digests = structural_output::digests(
            conn,
            summary_id,
            budget.expect(
                "a Rust publication charges its digest buffers to the pass's witness owner",
            ),
        )?;
        Ok(super::unit_summaries::PublicationDigests {
            output: super::unit_summaries::finish_output_digest(
                hash,
                Some(digests.output_supplement),
            ),
            interface: digests.interface,
        })
    }

    fn write_language_version(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        summary_id: i64,
    ) -> Result<usize> {
        write_selected_version(conn, snapshot, &unit.unit_key, &unit.label, summary_id)
    }
}

// An unchanged detached publication may still be missing its Rust attachment.
pub(super) fn detached_language_version_needs_repair(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8; 32],
    opened: i64,
    summary: i64,
) -> Result<bool> {
    Ok(conn.prepare_cached(
        "SELECT EXISTS (
           SELECT 1 FROM rust_resolution_unit_summary_contexts context
           WHERE context.summary_id=?5 AND context.target_kind='detached'
             AND NOT EXISTS (
               SELECT 1 FROM temp.rust_unit_summary_units selected
               JOIN rust_resolution_unit_summary_versions attachment
                 ON attachment.workspace_id=?1 AND attachment.lang='rust' AND attachment.generation=?2
                AND attachment.unit_key=?3 AND attachment.profile_digest=zeroblob(32)
                AND attachment.valid_from=?4 AND attachment.summary_id=?5
                AND attachment.manifest_file_version_id IS NULL
               WHERE selected.crate_key=?3 AND selected.selected_unit_id IS NOT NULL
             )
         )"
    )?.query_row(params![snapshot.workspace_id.as_str(), snapshot.generation.0, key,
        opened, summary], |row| row.get(0))?)
}

/// The canonical producer-owned metadata recipe, shared by normal publication
/// and repair after validated unchanged-summary reuse.
pub(super) fn write_selected_version(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_key: &[u8; 32],
    label: &str,
    summary_id: i64,
) -> Result<usize> {
    let mut valid_from: i64 = conn.prepare_cached("SELECT valid_from FROM resolution_unit_summary_versions
         WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
           AND profile_digest = zeroblob(32) AND unit_key = ?3 AND summary_id = ?4 AND valid_until IS NULL")?.query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                unit_key.as_slice(),
                summary_id
            ],
            |row| row.get(0),
        )
        .map_err(|error| {
            StoreError::new(error.to_string()).context(format!(
                "{}: reading shared summary version for key {:?}, summary {summary_id}",
                label, unit_key
            ))
        })?;
    // The worker or attested carried summary supplied the content witness.
    // Require that exact witness at the attachment boundary.
    let selected: Option<String> = conn.prepare_cached(
        "SELECT context.target_kind
         FROM temp.rust_unit_summary_units units
         JOIN main.resolution_unit_summaries summary ON summary.summary_id=?2
           AND summary.unit_key=units.crate_key AND summary.publication_state='complete'
         JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=summary.summary_id
         JOIN main.resolution_unit_summary_reads publication ON publication.summary_id=summary.summary_id
           AND publication.kind='context_publication' AND publication.digest=units.content_witness
         WHERE units.crate_key=?1 AND units.selected_unit_id IS NOT NULL
           AND (SELECT count(*) FROM main.resolution_unit_summary_reads read
                WHERE read.summary_id=summary.summary_id AND read.kind='context_publication')=1"
    )?.query_row(params![unit_key.as_slice(),summary_id], |row| row.get(0)).optional()?;
    let Some(kind) = selected else {
        return Err(StoreError::stale_resolution(format!(
            "{label}: selected content witness does not match the summary context"
        )));
    };
    use super::rust_crates::RustUnitManifestBinding;
    use brokk_bifrost_rust::selected_context::RustCallerTargetKind;
    let kind = if kind == "detached" {
        RustCallerTargetKind::Detached
    } else {
        RustCallerTargetKind::Library
    };
    let manifest_file_version_id = match super::rust_crates::rust_unit_manifest_binding(
        conn,
        &snapshot.workspace_id,
        snapshot.generation,
        unit_key,
        snapshot.revision,
        kind,
    )? {
        RustUnitManifestBinding::Detached => None,
        RustUnitManifestBinding::Bound {
            manifest_file_version_id,
            eligible: true,
        } => Some(manifest_file_version_id),
        _ => {
            return Err(StoreError::stale_resolution(format!(
                "{label}: no eligible Rust roster binding"
            )));
        }
    };
    // The generic version also anchors the Rust manifest attachment. If the
    // summary is reused across a manifest revision, keep the old attachment
    // available to readers pinned before this revision.
    let prior_manifest: Option<Option<i64>> = conn
        .prepare_cached(
            "SELECT manifest_file_version_id FROM rust_resolution_unit_summary_versions
         WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND unit_key=?3
           AND profile_digest=zeroblob(32) AND valid_from=?4 AND summary_id=?5",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                unit_key.as_slice(),
                valid_from,
                summary_id
            ],
            |row| row.get(0),
        )
        .optional()?;
    let mut rotated = 0;
    if prior_manifest.is_some_and(|old| old != manifest_file_version_id)
        && valid_from < snapshot.revision
    {
        super::rust_crates::relink_summary_manifest(
            conn,
            snapshot,
            unit_key,
            valid_from,
            summary_id,
            manifest_file_version_id,
        )?;
        valid_from = snapshot.revision;
        rotated = 3;
    }
    // A real per-unit profile digest arrives when configured selections can coexist.
    conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_versions(
             workspace_id, lang, generation, unit_key, valid_from, summary_id,
             manifest_file_version_id, profile_digest)
         VALUES(?1, 'rust', ?2, ?3, ?4, ?5, ?6, zeroblob(32))
         ON CONFLICT(workspace_id, lang, generation, unit_key, valid_from)
         DO UPDATE SET summary_id = excluded.summary_id,
                       manifest_file_version_id = excluded.manifest_file_version_id",
    )?
    .execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        unit_key.as_slice(),
        valid_from,
        summary_id,
        manifest_file_version_id
    ])?;
    let (written, staged_evidence) = declared_inputs::write_state(conn, unit_key, summary_id)?;
    if staged_evidence {
        walk_receipt::write_receipt(conn, unit_key, summary_id)?;
    }
    Ok(1 + written + rotated)
}

pub(super) const REPAIR_VERSION_CANDIDATES_SQL: &str = "SELECT units.crate_key,units.label,version.summary_id
 FROM json_each(?5) output
 CROSS JOIN temp.rust_unit_summary_units units ON units.selected_unit_id=output.value
 CROSS JOIN temp.unit_summary_order settled ON settled.unit_id=units.unit_id AND settled.unit_key=units.crate_key
 CROSS JOIN main.resolution_unit_summary_versions version
 CROSS JOIN main.resolution_unit_summaries summary ON summary.summary_id=version.summary_id
 CROSS JOIN main.rust_unit_manifest_bindings source
 LEFT JOIN main.rust_resolution_unit_summary_versions current
   ON current.workspace_id=version.workspace_id AND current.lang=version.lang
  AND current.generation=version.generation AND current.unit_key=version.unit_key
  AND current.profile_digest=version.profile_digest AND current.valid_from=version.valid_from
 WHERE version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
   AND version.unit_key=units.crate_key AND version.profile_digest=zeroblob(32)
   AND version.valid_from<=?3 AND version.valid_until IS NULL
   AND summary.lang='rust' AND summary.unit_kind='rust_crate' AND summary.unit_key=units.crate_key
   AND summary.publication_state='complete' AND summary.derivation_identity=?4
   AND summary.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
   AND EXISTS(SELECT 1 FROM main.resolution_unit_summary_reads publication
     WHERE publication.summary_id=summary.summary_id AND publication.kind='context_publication'
       AND publication.digest=units.content_witness)
   AND source.workspace_id=?1 AND source.lang='rust' AND source.generation=?2
   AND source.unit_key=units.crate_key AND source.eligible=1
   AND source.valid_from<=?3 AND (source.valid_until IS NULL OR ?3<source.valid_until)
   AND (current.summary_id IS NOT version.summary_id
     OR current.manifest_file_version_id IS NOT source.manifest_file_version_id
     OR NOT EXISTS(SELECT 1 FROM temp.rust_summary_walk_inputs expected
       JOIN main.rust_resolution_unit_summary_walk_state recorded ON recorded.summary_id=version.summary_id
       WHERE expected.unit_key=units.crate_key
         AND recorded.forced=expected.forced AND recorded.walk_unbounded=expected.walk_unbounded
         AND recorded.depth_capped=expected.depth_capped))";

/// Actual wave outputs have already passed generic publication and settlement.
/// A reusable summary can skip the generic language-version callback; repair
/// its selected metadata and verified walk recipe using the canonical writer.
pub(super) fn repair_settled_versions(
    conn: &mut Connection,
    snapshot: &WorkspaceSnapshotId,
    outputs: &[i64],
    report: &mut super::unit_summaries::UnitSummaryReconciliation,
    fence: super::unit_summaries::SummaryWriteFence,
) -> Result<()> {
    if outputs.is_empty() {
        return Ok(());
    }
    let outputs = serde_json::to_string(outputs).expect("topology ids serialize");
    let identity = rust_unit_summary_derivation_identity();
    let args = params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision,
        identity.as_slice(),
        &outputs
    ];
    // A no-change pass has no outputs and never reaches even this read. Normal
    // wave outputs whose canonical metadata already matches start no writer TX.
    if !conn
        .prepare_cached(REPAIR_VERSION_CANDIDATES_SQL)?
        .exists(args)?
    {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    fence.require_current(&tx, snapshot)?;
    let repairs = tx
        .prepare_cached(REPAIR_VERSION_CANDIDATES_SQL)?
        .query_map(args, |row| {
            Ok((
                row.get::<_, [u8; 32]>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // Re-read under the write fence: another process may have advanced the
    // selected version since the optimistic comparison above.
    #[cfg(any(test, debug_assertions, feature = "test-support"))]
    let owner = super::sealed_families::Scope::new(&tx, super::sealed_families::Owner::UnitSummary);
    let mut costs = Vec::with_capacity(repairs.len());
    for (key, label, summary) in repairs {
        costs.push(write_selected_version(
            &tx, snapshot, &key, &label, summary,
        )?);
    }
    #[cfg(any(test, debug_assertions, feature = "test-support"))]
    drop(owner);
    tx.commit()?;
    for rows in costs {
        report.rows_written += rows;
        report.max_unit_rows = report.max_unit_rows.max(rows);
    }
    Ok(())
}

// Begin at the named staged export. Looking up the site first can make SQLite
// scan every staged export of this unit to find the one naming that site.
pub(super) const STAGED_DECLARATION_IDENTITY_SQL: &str =
    "SELECT catalog.shared_identity, catalog.identity_digest
    FROM $stage.exports AS exports INDEXED BY rust_summary_stage_exports_endpoint
    CROSS JOIN resolution_semantic_sites AS site
    ON site.blob_id = exports.declaration_blob_id
    AND site.source_site = exports.declaration_site
    AND site.semantic_role = 'definition'
    CROSS JOIN resolution_semantic_catalog AS catalog
    ON catalog.blob_id = site.blob_id
    AND catalog.local_key = site.semantic_key
    WHERE exports.unit_key = ?1 AND exports.module_path = ?2
    AND exports.namespace = ?3 AND exports.name = ?4
    AND exports.origin = 'declaration'
    AND exports.declaration_blob_id=?5 AND exports.declaration_site=?6";

#[cfg_attr(not(any(test, feature = "test-support")), allow(dead_code))]
#[derive(Clone, Copy, Debug)]
struct MainReadRule {
    table: &'static str,
    columns: Option<&'static [&'static str]>,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug)]
enum MainReadScope {
    DeleteSummary(&'static str),
    Allow(&'static [MainReadRule]),
    Insert(&'static str, &'static [MainReadRule]),
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static WRITER_MAIN_READS: std::cell::Cell<Option<MainReadScope>> = const { std::cell::Cell::new(None) };
}

fn with_writer_main_reads<T>(
    rules: &'static [MainReadRule],
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    #[cfg(any(test, feature = "test-support"))]
    let _scope = enter_writer_main_reads(MainReadScope::Allow(rules));
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = rules;
    f()
}

fn with_writer_insert<T>(
    table: &'static str,
    rules: &'static [MainReadRule],
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    #[cfg(any(test, feature = "test-support"))]
    let _scope = enter_writer_main_reads(MainReadScope::Insert(table, rules));
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = (table, rules);
    f()
}

#[cfg(any(test, feature = "test-support"))]
struct MainReadGuard;
#[cfg(any(test, feature = "test-support"))]
impl Drop for MainReadGuard {
    fn drop(&mut self) {
        WRITER_MAIN_READS.with(|slot| slot.set(None));
    }
}
#[cfg(any(test, feature = "test-support"))]
fn enter_writer_main_reads(scope: MainReadScope) -> MainReadGuard {
    WRITER_MAIN_READS.with(|slot| assert!(slot.replace(Some(scope)).is_none()));
    MainReadGuard
}

fn delete_summary_rows(conn: &Connection, table: &'static str, summary_id: i64) -> Result<usize> {
    #[cfg(any(test, feature = "test-support"))]
    let _scope = enter_writer_main_reads(MainReadScope::DeleteSummary(table));
    Ok(conn.execute(
        &format!("DELETE FROM {table} WHERE summary_id=?1"),
        [summary_id],
    )?)
}

#[cfg(any(test, feature = "test-support"))]
fn rust_summary_writer_authorizer(
    context: rusqlite::hooks::AuthContext<'_>,
) -> rusqlite::hooks::Authorization {
    use rusqlite::hooks::{AuthAction, Authorization};
    if let AuthAction::Read {
        table_name,
        column_name,
    } = context.action
    {
        if context.database_name.is_some_and(|db| {
            db.eq_ignore_ascii_case("temp") || db.eq_ignore_ascii_case(staged::SCHEMA)
        }) || matches!(
            table_name,
            "json_each" | "json_tree" | "jsonb_each" | "jsonb_tree"
        ) {
            return Authorization::Allow;
        }
        let allowed = WRITER_MAIN_READS.with(|slot| match slot.get() {
            Some(MainReadScope::Allow(rules) | MainReadScope::Insert(_, rules)) => {
                rules.iter().any(|rule| {
                    rule.table == table_name
                        && rule
                            .columns
                            .is_none_or(|columns| columns.contains(&column_name))
                })
            }
            Some(MainReadScope::DeleteSummary(_)) | None => false,
        });
        return if allowed {
            Authorization::Allow
        } else {
            Authorization::Deny
        };
    }
    Authorization::Allow
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
struct WriterForeignKeys {
    keys: std::collections::HashMap<String, std::collections::HashSet<(String, String)>>,
    delete_cascades: std::collections::HashMap<String, std::collections::HashSet<String>>,
}

#[cfg(any(test, feature = "test-support"))]
impl WriterForeignKeys {
    fn allows_insert_read(&self, target: &str, table: &str, column: &str) -> bool {
        self.keys
            .get(target)
            .is_some_and(|keys| keys.contains(&(table.to_owned(), column.to_owned())))
    }

    fn visit_delete_closure(&self, root: &str, mut visit: impl FnMut(&str) -> bool) -> bool {
        let mut seen = std::collections::HashSet::from([root]);
        let mut stack = vec![root];
        while let Some(table) = stack.pop() {
            if visit(table) {
                return true;
            }
            if let Some(children) = self.delete_cascades.get(table) {
                for child in children {
                    if seen.insert(child.as_str()) {
                        stack.push(child.as_str());
                    }
                }
            }
        }
        false
    }

    fn allows_delete_table(&self, target: &str, table: &str) -> bool {
        self.visit_delete_closure(target, |current| current == table)
    }

    fn allows_delete_read(&self, target: &str, table: &str, column: &str) -> bool {
        (table == target && column == "summary_id")
            || self.visit_delete_closure(target, |current| {
                self.allows_insert_read(current, table, column)
            })
    }
}

#[cfg(any(test, feature = "test-support"))]
type WriterForeignKeyCache = std::collections::HashMap<
    brokk_bifrost_core::attribution::ConnectionTag,
    (i64, std::sync::Arc<WriterForeignKeys>),
>;

#[cfg(any(test, feature = "test-support"))]
fn with_writer_foreign_key_cache<T>(f: impl FnOnce(&mut WriterForeignKeyCache) -> T) -> T {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<WriterForeignKeyCache>> =
        std::sync::OnceLock::new();
    static REGISTER: std::sync::Once = std::sync::Once::new();
    REGISTER.call_once(|| {
        brokk_bifrost_core::cache_db::sql_profile::on_connection_close(|tag| {
            if let Some(cache) = CACHE.get() {
                cache
                    .lock()
                    .expect("writer foreign-key cache poisoned")
                    .remove(&tag);
            }
        });
    });
    let mut guard = CACHE
        .get_or_init(|| std::sync::Mutex::new(WriterForeignKeyCache::new()))
        .lock()
        .expect("writer foreign-key cache poisoned");
    f(&mut guard)
}

#[cfg(any(test, feature = "test-support"))]
fn rust_summary_writer_foreign_keys(
    conn: &Connection,
) -> Result<std::sync::Arc<WriterForeignKeys>> {
    let _debug = brokk_bifrost_core::cache_db::sql_profile::DebugOnlySqlScope::enter();
    let tag = brokk_bifrost_core::cache_db::sql_profile::connection_tag(conn);
    let schema_version: Option<i64> = if let Some(tag) = tag {
        let version: i64 = conn
            .prepare_cached("/* debug-only */ PRAGMA main.schema_version")?
            .query_row([], |row| row.get(0))?;
        if let Some(cached) = with_writer_foreign_key_cache(|cache| {
            cache
                .get(&tag)
                .filter(|(cached_version, _)| *cached_version == version)
                .map(|(_, keys)| std::sync::Arc::clone(keys))
        }) {
            return Ok(cached);
        }
        Some(version)
    } else {
        None
    };
    let mut tables = conn.prepare_cached(
        "/* debug-only */ SELECT name FROM main.sqlite_schema WHERE type='table'",
    )?;
    let tables = tables
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut keys = WriterForeignKeys::default();
    for table in tables {
        let mut fks = conn.prepare_cached(
            r#"/* debug-only */ SELECT "table", "from", "to", seq, on_delete FROM pragma_foreign_key_list(?1, 'main')"#,
        )?;
        let rows = fks.query_map([&table], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        for row in rows {
            let (parent, from, to, seq, on_delete) = row?;
            let to = match to {
                Some(to) => to,
                None => conn
                    .prepare_cached(
                        "/* debug-only */ SELECT name FROM pragma_table_info(?1, 'main') WHERE pk=?2",
                    )?
                    .query_row(params![parent, seq + 1], |row| row.get(0))?,
            };
            if on_delete.eq_ignore_ascii_case("CASCADE") {
                keys.delete_cascades
                    .entry(parent.clone())
                    .or_default()
                    .insert(table.clone());
            }
            keys.keys
                .entry(table.clone())
                .or_default()
                .insert((parent.clone(), to));
            keys.keys
                .entry(parent)
                .or_default()
                .insert((table.clone(), from));
        }
    }
    let keys = std::sync::Arc::new(keys);
    if let (Some(tag), Some(version)) = (tag, schema_version) {
        with_writer_foreign_key_cache(|cache| {
            cache.insert(tag, (version, std::sync::Arc::clone(&keys)));
        });
    }
    Ok(keys)
}

#[cfg(any(test, feature = "test-support"))]
fn rust_summary_writer_authorizer_with_triggers(
    triggers: Vec<String>,
    foreign_keys: std::sync::Arc<WriterForeignKeys>,
) -> impl for<'a> Fn(rusqlite::hooks::AuthContext<'a>) -> rusqlite::hooks::Authorization
+ Send
+ Sync
+ 'static {
    move |context| {
        if context.accessor.is_some_and(|name| {
            triggers
                .iter()
                .any(|trigger| trigger.eq_ignore_ascii_case(name))
        }) {
            rusqlite::hooks::Authorization::Allow
        } else {
            use rusqlite::hooks::{AuthAction, Authorization};
            match WRITER_MAIN_READS.with(|slot| slot.get()) {
                Some(MainReadScope::Insert(target, _)) => match context.action {
                    AuthAction::Insert { table_name }
                        if context.database_name == Some("main") && table_name != target =>
                    {
                        return Authorization::Deny;
                    }
                    AuthAction::Read {
                        table_name,
                        column_name,
                    } if context.database_name == Some("main")
                        && foreign_keys.allows_insert_read(target, table_name, column_name) =>
                    {
                        return Authorization::Allow;
                    }
                    _ => {}
                },
                Some(MainReadScope::DeleteSummary(target)) => match context.action {
                    AuthAction::Delete { table_name }
                        if context.database_name == Some("main")
                            && !foreign_keys.allows_delete_table(target, table_name) =>
                    {
                        return Authorization::Deny;
                    }
                    AuthAction::Read {
                        table_name,
                        column_name,
                    } if context.database_name == Some("main")
                        && foreign_keys.allows_delete_read(target, table_name, column_name) =>
                    {
                        return Authorization::Allow;
                    }
                    _ => {}
                },
                Some(MainReadScope::Allow(_)) | None => {}
            }
            rust_summary_writer_authorizer(context)
        }
    }
}

// SQLite reports a trigger or view name in the same accessor field, and even
// permits a TEMP trigger and view with identical names. Exclude every colliding
// trigger rather than accidentally exempting a view's reads.
#[cfg(any(test, feature = "test-support"))]
fn rust_summary_writer_test_triggers(conn: &Connection) -> Result<Vec<String>> {
    let _debug = brokk_bifrost_core::cache_db::sql_profile::DebugOnlySqlScope::enter();
    let mut statement = conn.prepare_cached(
        "/* debug-only */ SELECT name FROM sqlite_temp_master WHERE type='trigger'",
    )?;
    let mut triggers = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut main = conn.prepare_cached("/* debug-only */ SELECT name FROM main.sqlite_schema WHERE type='trigger' AND name IN ('workspace_selection_epochs_rust_resolution_unit_summary_contexts_insert','workspace_selection_epochs_rust_resolution_unit_summary_contexts_update','workspace_selection_epochs_rust_resolution_unit_summary_contexts_delete','workspace_selection_epochs_rust_resolution_unit_summary_versions_insert','workspace_selection_epochs_rust_resolution_unit_summary_versions_update','workspace_selection_epochs_rust_resolution_unit_summary_versions_delete','workspace_selection_epochs_resolution_unit_summary_members_insert','workspace_selection_epochs_resolution_unit_summary_members_update','workspace_selection_epochs_resolution_unit_summary_members_delete','workspace_selection_epochs_rust_summary_coordinate_families_insert','workspace_selection_epochs_rust_summary_coordinate_families_update','workspace_selection_epochs_rust_summary_coordinate_families_delete')")?;
    triggers.extend(
        main.query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    );
    if triggers.is_empty() {
        return Ok(triggers);
    }
    let mut databases = conn.prepare_cached("/* debug-only */ PRAGMA database_list")?;
    let databases = databases
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for database in databases {
        let database = database.replace('"', "\"\"");
        let mut views = conn.prepare(&format!(
            "/* debug-only */ SELECT name FROM \"{database}\".sqlite_schema WHERE type='view'"
        ))?;
        for view in views.query_map([], |row| row.get::<_, String>(0))? {
            let view = view?;
            triggers.retain(|trigger| !trigger.eq_ignore_ascii_case(&view));
        }
    }
    Ok(triggers)
}

#[cfg(test)]
#[test]
fn rust_summary_writer_trigger_scope_rejects_colliding_view() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE source(x); CREATE TABLE source2(x); CREATE TABLE rust_resolution_unit_summary_gaps(detail BLOB); CREATE TEMP TRIGGER same AFTER INSERT ON source BEGIN SELECT detail FROM rust_resolution_unit_summary_gaps; END; CREATE TEMP VIEW same AS SELECT detail FROM rust_resolution_unit_summary_gaps; CREATE TEMP TRIGGER allowed AFTER INSERT ON source2 BEGIN SELECT detail FROM rust_resolution_unit_summary_gaps; END;").unwrap();
    let triggers = rust_summary_writer_test_triggers(&conn).unwrap();
    assert_eq!(triggers, ["allowed"]);
    let _restore = super::connection_authorizer::restore_guard_on_drop(&conn);
    super::connection_authorizer::compose_guard(
        &conn,
        rust_summary_writer_authorizer_with_triggers(
            triggers,
            std::sync::Arc::new(WriterForeignKeys::default()),
        ),
    )
    .unwrap();
    assert!(conn.prepare("SELECT detail FROM temp.same").is_err());
    conn.execute("INSERT INTO source2 VALUES(1)", []).unwrap();
}

#[cfg(test)]
#[test]
fn rust_summary_writer_authorizer_rejects_cached_foreign_read() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE rust_resolution_unit_summary_container_attributes(summary_id INTEGER, module_path TEXT, kind TEXT); CREATE TABLE rust_resolution_unit_summary_gaps(summary_id INTEGER, detail BLOB)").unwrap();
    let extra = [
        "placement_attributes",
        "placement_attributes_surface",
        "binding_owners",
        "generated_names",
    ];
    for table in extra {
        conn.execute_batch(&format!(
            "CREATE TABLE rust_resolution_unit_summary_{table}(summary_id INTEGER)"
        ))
        .unwrap();
        drop(
            conn.prepare_cached(&format!(
                "SELECT summary_id FROM rust_resolution_unit_summary_{table}"
            ))
            .unwrap(),
        );
    }
    let sql = "SELECT kind FROM rust_resolution_unit_summary_container_attributes";
    let gaps_sql = "SELECT detail FROM rust_resolution_unit_summary_gaps";
    let existence_sql = "SELECT 1 FROM rust_resolution_unit_summary_container_attributes WHERE summary_id=?1 AND module_path=?2";
    drop(conn.prepare_cached(existence_sql).unwrap());
    drop(conn.prepare_cached(sql).unwrap());
    drop(conn.prepare_cached(gaps_sql).unwrap());
    {
        let _restore = super::connection_authorizer::restore_guard_on_drop(&conn);
        super::connection_authorizer::compose_guard(&conn, rust_summary_writer_authorizer).unwrap();
        assert!(
            conn.prepare_cached(sql)
                .unwrap()
                .query([])
                .and_then(|mut rows| rows.next().map(|_| ()))
                .is_err(),
            "cached foreign read must be rejected"
        );
        let error = conn
            .prepare_cached(existence_sql)
            .unwrap()
            .query(rusqlite::params![1, "crate"])
            .and_then(|mut rows| rows.next().map(|_| ()))
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::AuthorizationForStatementDenied)
        );
        for table in extra {
            let query = format!("SELECT summary_id FROM rust_resolution_unit_summary_{table}");
            let error = conn
                .prepare_cached(&query)
                .unwrap()
                .query([])
                .and_then(|mut rows| rows.next().map(|_| ()))
                .unwrap_err();
            assert_eq!(
                error.sqlite_error_code(),
                Some(rusqlite::ErrorCode::AuthorizationForStatementDenied),
                "{table}"
            );
        }
        assert!(
            conn.prepare_cached(gaps_sql)
                .unwrap()
                .query([])
                .and_then(|mut rows| rows.next().map(|_| ()))
                .is_err(),
            "cached unscoped gap read must be rejected"
        );
    }
    assert!(conn.prepare_cached(sql).is_ok());
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "9138484ea0d9: shared and future summary tables bypassed the Rust writer read guard"
)]
fn rust_summary_writer_authorizer_denies_unscoped_shared_and_future_tables() {
    let conn = Connection::open_in_memory().unwrap();
    let tables = [
        "resolution_unit_summaries",
        "resolution_unit_summary_exports",
        "resolution_unit_summary_members",
        "resolution_unit_summary_dependencies",
        "rust_summary_future_segment_table",
    ];
    for table in tables {
        conn.execute_batch(&format!("CREATE TABLE {table}(summary_id INTEGER)"))
            .unwrap();
        drop(
            conn.prepare_cached(&format!("SELECT summary_id FROM {table}"))
                .unwrap(),
        );
    }
    conn.execute_batch("CREATE TEMP TABLE allowed_temp(value INTEGER); ATTACH DATABASE ':memory:' AS rust_summary_staging; CREATE TABLE rust_summary_staging.allowed_stage(value INTEGER); CREATE TEMP VIEW denied_view AS SELECT summary_id FROM main.resolution_unit_summaries").unwrap();
    let _restore = super::connection_authorizer::restore_guard_on_drop(&conn);
    super::connection_authorizer::compose_guard(&conn, rust_summary_writer_authorizer).unwrap();
    for table in tables {
        let sql = format!("SELECT summary_id FROM {table}");
        let err = conn
            .prepare_cached(&sql)
            .unwrap()
            .query([])
            .and_then(|mut rows| rows.next().map(|_| ()))
            .unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(rusqlite::ErrorCode::AuthorizationForStatementDenied),
            "{table}"
        );
    }
    assert!(
        conn.prepare("SELECT summary_id FROM temp.denied_view")
            .is_err()
    );
    conn.prepare("SELECT value FROM temp.allowed_temp").unwrap();
    conn.prepare("SELECT value FROM rust_summary_staging.allowed_stage")
        .unwrap();
    conn.prepare("SELECT value FROM json_each('[1]')").unwrap();
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "9138484ea0d9: a writer insert scope could otherwise borrow another target's foreign keys"
)]
fn rust_summary_writer_insert_scope_requires_its_declared_target() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys=ON; CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE child(parent_id INTEGER REFERENCES parent(id)); CREATE TABLE other(value INTEGER)").unwrap();
    let keys = rust_summary_writer_foreign_keys(&conn).unwrap();
    let _restore = super::connection_authorizer::restore_guard_on_drop(&conn);
    super::connection_authorizer::compose_guard(
        &conn,
        rust_summary_writer_authorizer_with_triggers(Vec::new(), keys),
    )
    .unwrap();
    with_writer_insert("child", &[], || {
        Ok(conn.execute("INSERT INTO child VALUES(NULL)", [])?)
    })
    .unwrap();
    let error = with_writer_insert("child", &[], || {
        Ok(conn.execute("INSERT INTO other VALUES(1)", [])?)
    })
    .unwrap_err();
    assert!(error.to_string().contains("not authorized"));
}

#[cfg(test)]
#[test]
fn rust_summary_writer_foreign_keys_cached_per_schema_version() {
    let store = super::AnalyzerStore::open_ephemeral().unwrap();
    let tag = {
        let conn = store.conn.lock().unwrap();
        let tag = brokk_bifrost_core::cache_db::sql_profile::connection_tag(&conn)
            .expect("store writer connection carries a tag");
        let first = rust_summary_writer_foreign_keys(&conn).unwrap();
        let second = rust_summary_writer_foreign_keys(&conn).unwrap();
        assert!(std::sync::Arc::ptr_eq(&first, &second));
        conn.execute_batch(
            "CREATE TABLE fk_cache_parent(id INTEGER PRIMARY KEY);
             CREATE TABLE fk_cache_child(parent_id INTEGER REFERENCES fk_cache_parent(id));",
        )
        .unwrap();
        let third = rust_summary_writer_foreign_keys(&conn).unwrap();
        assert!(!std::sync::Arc::ptr_eq(&second, &third));
        assert!(third.allows_insert_read("fk_cache_child", "fk_cache_parent", "id"));
        tag
    };
    drop(store);
    assert!(with_writer_foreign_key_cache(
        |cache| !cache.contains_key(&tag)
    ));
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "7fba4bc3fdfb: a writer delete scope could otherwise allow arbitrary main reads during cleanup"
)]
fn rust_summary_writer_delete_scope_rejects_foreign_reads() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE root(summary_id INTEGER PRIMARY KEY);
         CREATE TABLE parent(
             summary_id INTEGER NOT NULL REFERENCES root(summary_id),
             id INTEGER PRIMARY KEY,
             payload TEXT
         );
         CREATE TABLE child(
             id INTEGER PRIMARY KEY,
             parent_id INTEGER NOT NULL REFERENCES parent(id) ON DELETE CASCADE
         );
         CREATE TABLE grandchild(
             child_id INTEGER NOT NULL REFERENCES child(id) ON DELETE CASCADE
         );
         CREATE TABLE foreign_gaps(summary_id INTEGER, detail TEXT);
         INSERT INTO root VALUES(1);
         INSERT INTO parent VALUES(1, 10, 'p');
         INSERT INTO child VALUES(20, 10);
         INSERT INTO grandchild VALUES(20);",
    )
    .unwrap();
    let keys = rust_summary_writer_foreign_keys(&conn).unwrap();
    let _restore = super::connection_authorizer::restore_guard_on_drop(&conn);
    super::connection_authorizer::compose_guard(
        &conn,
        rust_summary_writer_authorizer_with_triggers(Vec::new(), keys),
    )
    .unwrap();
    delete_summary_rows(&conn, "parent", 1).unwrap();
    let assert_denied = |sql: &str| {
        let _scope = enter_writer_main_reads(MainReadScope::DeleteSummary("parent"));
        let err = conn.execute(sql, [1]).unwrap_err();
        assert_eq!(
            err.sqlite_error_code(),
            Some(rusqlite::ErrorCode::AuthorizationForStatementDenied),
            "{sql}"
        );
    };
    assert_denied("DELETE FROM foreign_gaps WHERE summary_id=?1");
    assert_denied(
        "DELETE FROM parent WHERE summary_id=?1 AND EXISTS(SELECT 1 FROM foreign_gaps WHERE detail='x')",
    );
    assert_denied("DELETE FROM parent WHERE summary_id=?1 AND payload='p'");
    drop(_restore);
    conn.execute_batch(
        "CREATE TRIGGER main_cascade_read AFTER DELETE ON child BEGIN
             SELECT detail FROM foreign_gaps;
         END;",
    )
    .unwrap();
    let keys = rust_summary_writer_foreign_keys(&conn).unwrap();
    let _restore = super::connection_authorizer::restore_guard_on_drop(&conn);
    super::connection_authorizer::compose_guard(
        &conn,
        rust_summary_writer_authorizer_with_triggers(Vec::new(), keys),
    )
    .unwrap();
    let err = delete_summary_rows(&conn, "parent", 1).unwrap_err();
    assert!(err.to_string().contains("prohibited"), "{err}");
}

fn write_rust_summary_rows(
    conn: &Connection,
    unit: &UnitInputs,
    dependencies: &[ConsumedDependency],
    summary_id: i64,
    _reader: &mut ForeignReader<'_>,
    cancellation: &crate::CancellationToken,
    spool: Option<&staged::owned::OwnedRows>,
) -> Result<usize> {
    // Test fixtures can install TEMP triggers to perturb this unit's writes.
    // Only actual trigger accessors are exempt; views remain subject to the guard.
    #[cfg(any(test, feature = "test-support"))]
    let temp_triggers = rust_summary_writer_test_triggers(conn)?;
    #[cfg(any(test, feature = "test-support"))]
    let foreign_keys = rust_summary_writer_foreign_keys(conn)?;
    #[cfg(any(test, feature = "test-support"))]
    let _authorizer_restore = super::connection_authorizer::restore_guard_on_drop(conn);
    #[cfg(any(test, feature = "test-support"))]
    super::connection_authorizer::compose_guard(
        conn,
        rust_summary_writer_authorizer_with_triggers(temp_triggers, foreign_keys),
    )?;
    // Installing the authorizer expires prepared statements, including cached statements.
    // Commit-time publish_pending_rust_frontier revalidation runs outside this writer.
    #[cfg(any(test, feature = "test-support"))]
    let foreign_calls = _reader.call_count();
    let mut identities = RustSummaryIdentities::new();
    if let Some(spool) = spool {
        spool.visit("summary_identities", 0, |rows, _| {
            collect_summary_identities(&mut identities, rows);
            Ok(())
        })?;
    }
    let pass_unit_id: i64 = conn
        .prepare_cached(
            "SELECT selected_unit_id FROM temp.rust_unit_summary_units WHERE unit_id = ?1",
        )?
        .query_row([unit.unit_id], |row| row.get(0))?;
    for table in [
        "rust_resolution_unit_summary_inactive_placements",
        "rust_resolution_unit_summary_public_surface_gaps",
        "rust_summary_inventory_seals",
        "rust_summary_inventory_blocker_links",
        "rust_summary_inventory_decisions",
        "rust_summary_inventory_name_coverage",
        "rust_resolution_unit_summary_binding_blockers",
        "rust_resolution_unit_summary_binding_alternatives",
        "rust_resolution_unit_summary_binding_names",
        "rust_resolution_unit_summary_binding_owners",
        "rust_resolution_unit_summary_inherent_impls_surface",
        "rust_resolution_unit_summary_unresolved_inherent_impls_surface",
        "resolution_unit_summary_input_files",
        "rust_resolution_unit_summary_gaps",
        "rust_resolution_unit_summary_path_probes",
        "rust_resolution_unit_summary_contexts",
        "rust_resolution_unit_summary_container_attributes",
        "rust_resolution_unit_summary_trait_endpoints_surface",
    ] {
        delete_summary_rows(conn, table, summary_id)?;
    }
    // The declared list is the one the key hashed; its position is the ordinal.
    let mut extra_rows = 0;
    for (ordinal, file) in unit.input_files.iter().enumerate() {
        extra_rows += with_writer_insert("resolution_unit_summary_input_files", &[], || {
            Ok(conn
            .prepare_cached(
                "INSERT INTO resolution_unit_summary_input_files(summary_id,input_ordinal,rel_path,source_role,input_value_kind,input_value) VALUES(?1,?2,?3,?4,?5,?6)",
            )?
            .execute(params![
                summary_id,
                ordinal as i64,
                file.rel_path,
                file.role.as_str(),
                file.value.kind(),
                file.value.stored()
            ])?)
        })?;
    }
    // The stored values are the ones lookup_digest hashed, since both read
    // `unit.input_files`; reading them back catches a codec that drifts.
    #[cfg(debug_assertions)]
    {
        let stored = with_writer_main_reads(
            &[MainReadRule {
                table: "resolution_unit_summary_input_files",
                columns: Some(&[
                    "summary_id",
                    "input_ordinal",
                    "input_value_kind",
                    "input_value",
                ]),
            }],
            || {
                Ok(conn
            .prepare_cached("/* debug-only */ SELECT input_value_kind,input_value FROM resolution_unit_summary_input_files WHERE summary_id=?1 ORDER BY input_ordinal")?
            .query_map([summary_id], |row| {
                Ok(InputFileValue::from_stored(row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
            },
        )?;
        debug_assert!(
            stored.len() == unit.input_files.len()
                && stored
                    .iter()
                    .zip(&unit.input_files)
                    .all(|(stored, file)| *stored == file.value),
            "stored input values differ from the hashed input files"
        );
    }
    placement_impl::stage_owners(conn, summary_id)?;
    let mut rows_written =
        extra_rows + staged::walk::write(conn, unit, summary_id, cancellation, spool)?;
    let member_ordinals = super::unit_summaries::member_ordinals(&unit.members);

    let dependency_ordinals = super::unit_summaries::dependency_ordinals(dependencies);
    // The shared dependency rows list the unit's direct consumed dependencies.
    // A route can reach a unit they do not list: a unit reached through a
    // facade's re-export, or a sibling detached root. The route keeps the
    // target's unit key, and readers join the target's live summary by that
    // key, so such a target has no dependency ordinal.
    let dependency_ordinal_for = |target_unit_key: [u8; 32]| -> Option<usize> {
        if target_unit_key == unit.unit_key {
            None
        } else {
            dependency_ordinals.get(&target_unit_key).copied()
        }
    };
    // Both import readers below need only the canonical source import id.
    // Joining the base targets avoids materializing the full source view.
    const IMPORT_READS: &[MainReadRule] = &[MainReadRule {
        table: "rust_import_targets",
        columns: Some(&["blob_id", "ordinal", "source_import_id"]),
    }];
    let mut import_statement = with_writer_main_reads(IMPORT_READS, || {
        Ok(conn.prepare_cached(&staged::with_sources(
            "SELECT imports.module_path, imports.blob_id, imports.import_ordinal,
                imports.binder_scope, imports.namespace, imports.bound_name,
                imports.target_crate_key, imports.target_module_path, imports.target_name,
                targets.source_import_id, sources.rel_path, sources.source_kind
         FROM $stage.imports AS imports
         JOIN sources_selected AS sources
           ON sources.unit_key = imports.unit_key
          AND sources.container_path = imports.module_path AND sources.blob_id = imports.blob_id
         LEFT JOIN rust_import_targets AS targets
           ON targets.blob_id = imports.blob_id AND targets.ordinal = imports.import_ordinal
         WHERE imports.unit_key = ?2
         ORDER BY imports.module_path, imports.blob_id, imports.binder_scope,
                  imports.namespace, imports.bound_name, imports.import_ordinal, sources.rel_path",
        ))?)
    })?;
    let mut import_rows = with_writer_main_reads(IMPORT_READS, || {
        Ok(import_statement.query(params![summary_id, unit.unit_key.as_slice()])?)
    })?;
    let mut insert_import =
        with_writer_insert("rust_resolution_unit_summary_import_routes", &[], || {
            Ok(conn.prepare_cached(
                "INSERT INTO rust_resolution_unit_summary_import_routes(
             summary_id, member_ordinal, import_id, route_ordinal, module_path,
             binder_scope, namespace, bound_name, target_unit_key, dependency_ordinal,
             target_module_path, target_name)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?)
        })?;
    while let Some(row) = with_writer_main_reads(IMPORT_READS, || Ok(import_rows.next()?))? {
        let module_path: String = row.get(0)?;
        let blob_id: i64 = row.get(1)?;
        let route_ordinal: i64 = row.get(2)?;
        let binder_scope: i64 = row.get(3)?;
        let namespace: String = row.get(4)?;
        let bound_name: String = row.get(5)?;
        let target_unit_key = digest_from_row(row.get(6)?)?;
        let target_module_path: String = row.get(7)?;
        let target_name: String = row.get(8)?;
        let dependency_ordinal = dependency_ordinal_for(target_unit_key);
        let import_id: Option<i64> = row.get(9)?;
        let rel_path: String = row.get(10)?;
        let source_kind: String = row.get(11)?;
        let import_id = import_id.ok_or_else(|| {
            StoreError::corrupt(format!(
                "{}: resolved Rust import route has no source_imports.import_id: module={module_path:?}, blob={blob_id}, ordinal={route_ordinal}, name={bound_name:?}",
                unit.label
            ))
        })?;
        let member_ordinal = member_ordinals
            .get(&(blob_id, rel_path.as_str(), source_kind.as_str()))
            .copied()
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "{}: Rust import route has no shared member row: module={module_path:?}, blob={blob_id}, path={rel_path:?}, role={source_kind:?}",
                    unit.label
                ))
            })?;
        with_writer_insert("rust_resolution_unit_summary_import_routes", &[], || {
            Ok(insert_import.execute(params![
                summary_id,
                member_ordinal,
                import_id,
                route_ordinal,
                module_path,
                binder_scope,
                namespace,
                bound_name,
                target_unit_key.as_slice(),
                dependency_ordinal,
                target_module_path,
                target_name
            ])?)
        })?;
        rows_written += 1;
    }

    let mut insert_glob =
        with_writer_insert("rust_resolution_unit_summary_glob_imports", &[], || {
            Ok(conn.prepare_cached(
                "INSERT INTO rust_resolution_unit_summary_glob_imports(
             summary_id, member_ordinal, source_import_id, route_ordinal, module_path,
             binder_scope, target_unit_key, dependency_ordinal, target_module_path)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            )?)
        })?;
    if let Some(spool) = spool {
        spool.visit("summary_glob_imports", 8, |rows, _| {
            for row in rows {
                with_writer_insert("rust_resolution_unit_summary_glob_imports", &[], || {
                    Ok(insert_glob.execute(params![
                        summary_id, &row[0], &row[1], &row[2], &row[3], &row[4], &row[5], &row[6],
                        &row[7]
                    ])?)
                })?;
                rows_written += 1;
            }
            Ok(())
        })?;
    }

    let mut reexport_statement = conn.prepare_cached(&staged::sql(
        "SELECT module_path, bound_name, target_crate_key, target_module_path,
                target_name, visibility, restricted_module_path
         FROM $stage.reexports WHERE unit_key = ?1
         ORDER BY module_path, bound_name, target_crate_key, target_module_path, target_name",
    ))?;
    let mut reexport_rows = reexport_statement.query([unit.unit_key.as_slice()])?;
    let mut insert_reexport =
        with_writer_insert("rust_resolution_unit_summary_reexport_routes", &[], || {
            Ok(conn.prepare_cached(
                "INSERT INTO rust_resolution_unit_summary_reexport_routes(
             summary_id, module_path, bound_name, target_unit_key, dependency_ordinal,
             target_module_path, target_name, visibility, restricted_module_path)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?)
        })?;
    while let Some(row) = reexport_rows.next()? {
        let module_path: String = row.get(0)?;
        let bound_name: String = row.get(1)?;
        let target_unit_key = digest_from_row(row.get(2)?)?;
        let target_module_path: String = row.get(3)?;
        let target_name: String = row.get(4)?;
        let visibility: String = row.get(5)?;
        let restricted_module_path: Option<String> = row.get(6)?;
        let dependency_ordinal = dependency_ordinal_for(target_unit_key);
        with_writer_insert("rust_resolution_unit_summary_reexport_routes", &[], || {
            Ok(insert_reexport.execute(params![
                summary_id,
                module_path,
                bound_name,
                target_unit_key.as_slice(),
                dependency_ordinal,
                target_module_path,
                target_name,
                visibility,
                restricted_module_path
            ])?)
        })?;
        rows_written += 1;
    }

    let mut glob_reexport_statement = conn.prepare_cached(&staged::sql(
        "SELECT module_path, target_crate_key, target_module_path, visibility,
                restricted_module_path
         FROM (SELECT *,row_number() OVER(PARTITION BY module_path,target_crate_key,target_module_path ORDER BY row_ordinal) selected
               FROM $stage.glob_reexports WHERE unit_key=?1)
         WHERE selected=1 ORDER BY module_path, target_crate_key, target_module_path",
    ))?;
    let mut glob_reexport_rows = glob_reexport_statement.query([unit.unit_key.as_slice()])?;
    let mut insert_glob_reexport = with_writer_insert(
        "rust_resolution_unit_summary_glob_reexport_routes",
        &[],
        || {
            Ok(conn.prepare_cached(
                "INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(
             summary_id, module_path, target_unit_key, dependency_ordinal,
             target_module_path, visibility, restricted_module_path)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?)
        },
    )?;
    while let Some(row) = glob_reexport_rows.next()? {
        let module_path: String = row.get(0)?;
        let target_unit_key = digest_from_row(row.get(1)?)?;
        let target_module_path: String = row.get(2)?;
        let visibility: String = row.get(3)?;
        let restricted_module_path: Option<String> = row.get(4)?;
        let dependency_ordinal = dependency_ordinal_for(target_unit_key);
        with_writer_insert(
            "rust_resolution_unit_summary_glob_reexport_routes",
            &[],
            || {
                Ok(insert_glob_reexport.execute(params![
                    summary_id,
                    module_path,
                    target_unit_key.as_slice(),
                    dependency_ordinal,
                    target_module_path,
                    visibility,
                    restricted_module_path
                ])?)
            },
        )?;
        rows_written += 1;
    }

    let mut export_statement = conn.prepare_cached(&staged::sql(
        "SELECT module_path, namespace, name, origin, visibility,
                restricted_module_path, declaration_blob_id,declaration_site,
                target_crate_key,target_module_path,target_name,
                declaration_kind,target_occurrences
         FROM $stage.exports WHERE unit_key = ?1 AND origin = 'declaration'
         ORDER BY module_path, namespace, name",
    ))?;
    let mut export_rows = export_statement.query([unit.unit_key.as_slice()])?;
    let mut insert_export = with_writer_insert(
        "rust_resolution_unit_summary_exports_surface",
        &[MainReadRule {
            table: "surface_ids",
            columns: Some(&["set_id", "id_space", "dense_id", "surface_ordinal"]),
        }],
        || {
            Ok(conn.prepare_cached(&format!(
        "INSERT INTO rust_resolution_unit_summary_exports_surface(
             summary_id, module_path, namespace, name, identity_id, visibility,
             restricted_module_path, origin, declaration_member_ordinal, declaration_site_surface_ordinal,
             alias_dependency_ordinal, target_unit_key, alias_identity_id,
             target_module_path, target_name, declaration_kind, occurrences)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, {site}, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
        site = placement_impl::ordinal("?9", 0, "?10"),
        ))?)
        },
    )?;
    while let Some(row) = export_rows.next()? {
        let module_path: String = row.get(0)?;
        let namespace: String = row.get(1)?;
        let name: String = row.get(2)?;
        let origin: String = row.get(3)?;
        let visibility: String = row.get(4)?;
        let restricted_module_path: Option<String> = row.get(5)?;
        let declaration_blob_id: Option<i64> = row.get(6)?;
        let identity_id = identities
            .get(&namespace)
            .and_then(|names| names.get(&name))
            .copied()
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "{}: Rust summary export {module_path}::{namespace}:{name} has no identity",
                    unit.label
                ))
            })?;
        let identities = with_writer_main_reads(
            &[
                MainReadRule {
                    table: "resolution_semantic_sites",
                    columns: Some(&["blob_id", "source_site", "semantic_role", "semantic_key"]),
                },
                MainReadRule {
                    table: "resolution_semantic_catalog",
                    columns: Some(&["blob_id", "local_key", "shared_identity", "identity_digest"]),
                },
            ],
            || {
                Ok(conn
                    .prepare_cached(&staged::sql(STAGED_DECLARATION_IDENTITY_SQL))?
                    .query_map(
                        params![
                            unit.unit_key.as_slice(),
                            module_path,
                            namespace,
                            name,
                            declaration_blob_id,
                            row.get::<_, i64>(7)?
                        ],
                        |row| {
                            Ok((
                                row.get::<_, Option<i64>>(0)?,
                                row.get::<_, Option<Vec<u8>>>(1)?,
                            ))
                        },
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?)
            },
        )?;
        assert_eq!(
            identities.len(),
            1,
            "{}: expected one topology identity for {module_path}::{namespace}:{name}; identities={identities:?}",
            unit.label
        );
        let (shared_identity, local_identity_digest) =
            identities.into_iter().next().expect("one identity checked");
        assert_ne!(
            shared_identity.is_some(),
            local_identity_digest.is_some(),
            "{}: Rust declaration identity must be exactly shared or fragment-local: module={module_path:?}, namespace={namespace:?}, name={name:?}, shared={shared_identity:?}, local={local_identity_digest:?}",
            unit.label
        );
        let declaring_blob = declaration_blob_id.ok_or_else(|| {
                StoreError::corrupt(format!(
                    "{}: Rust declaration export {module_path}::{namespace}:{name} has no declaring blob",
                    unit.label
                ))
            })?;
        let member_ordinal: Option<i64> = with_writer_main_reads(
            &[
                MainReadRule {
                    table: "rust_resolution_unit_summary_placement_attributes_surface",
                    columns: None,
                },
                MainReadRule {
                    table: "resolution_unit_summary_members",
                    columns: Some(&[
                        "summary_id",
                        "blob_id",
                        "member_ordinal",
                        "rel_path",
                        "source_role",
                    ]),
                },
            ],
            || {
                Ok(conn
                    .prepare_cached(placement_impl::EXPORT_MEMBER_SQL)?
                    .query_row(params![summary_id, declaring_blob, module_path], |row| {
                        row.get(0)
                    })
                    .optional()?)
            },
        )?;
        if member_ordinal.is_none() {
            return Err(StoreError::corrupt(format!(
                "no placed member for Rust export {module_path}::{name} in blob {declaring_blob}"
            )));
        }
        let source_site = row.get::<_, i64>(7)?;
        // Carry metadata from the exact source row whose local member/site or
        // symbolic target was mapped above. Both export tables enforce target
        // uniqueness, so another same-name target cannot supply this metadata.
        with_writer_insert(
            "rust_resolution_unit_summary_exports_surface",
            &[MainReadRule {
                table: "surface_ids",
                columns: Some(&["set_id", "id_space", "dense_id", "surface_ordinal"]),
            }],
            || {
                Ok(insert_export.execute(params![
                    summary_id,
                    module_path,
                    namespace,
                    name,
                    identity_id,
                    visibility,
                    restricted_module_path,
                    origin,
                    member_ordinal,
                    source_site,
                    Option::<i64>::None,
                    Option::<Vec<u8>>::None,
                    Option::<i64>::None,
                    Option::<String>::None,
                    Option::<String>::None,
                    row.get::<_, String>(11)?,
                    row.get::<_, i64>(12)?
                ])?)
            },
        )?;
        rows_written += 1;
    }

    let mut insert_reexport =
        with_writer_insert("rust_resolution_unit_summary_exports_surface", &[], || {
            Ok(conn.prepare_cached(
                "INSERT INTO rust_resolution_unit_summary_exports_surface(
             summary_id, module_path, namespace, name, identity_id, visibility,
             origin, restricted_module_path, declaration_member_ordinal,
             declaration_site_surface_ordinal, alias_dependency_ordinal,
             target_unit_key, alias_identity_id, target_module_path, target_name,
             declaration_kind, occurrences)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL,?9,?10,?11,?12,?13,?14,?15)",
            )?)
        })?;
    if let Some(spool) = spool {
        spool.visit("summary_reexports", 15, |rows, _| {
            for row in rows {
                with_writer_insert("rust_resolution_unit_summary_exports_surface", &[], || {
                    Ok(insert_reexport.execute(params![
                        summary_id, &row[0], &row[1], &row[2], &row[3], &row[4], &row[5], &row[6],
                        &row[7], &row[8], &row[9], &row[10], &row[11], &row[12], &row[13]
                    ])?)
                })?;
                rows_written += 1;
            }
            Ok(())
        })?;
    }

    // Readers rely on the current derivation-version filter. NULL exact_fqn
    // with fqn_ambiguous=0 means unknown, never absent.
    rows_written += with_writer_insert(
        "rust_resolution_unit_summary_generated_names",
        &[
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&[
                    "summary_id",
                    "blob_id",
                    "member_ordinal",
                    "rel_path",
                    "source_role",
                ]),
            },
            MainReadRule {
                table: "source_declaration_units",
                columns: Some(&["blob_id", "declaration_id", "unit_key"]),
            },
            MainReadRule {
                table: "code_units",
                columns: Some(&["blob_id", "unit_key", "exact_fqn"]),
            },
        ],
        || {
            Ok(conn.prepare_cached(&staged::with_sources(&format!(
        ", candidates AS (         SELECT DISTINCT ?1 AS summary_id, items.module_path, members.member_ordinal,
                items.invocation_occurrence_id, items.declaration_id, items.namespace,
                items.name, items.visibility, items.restricted_module_path,
                items.module_item, generated_unit.exact_fqn
         FROM $stage.macro_items AS items
         JOIN sources_selected AS sources
           ON sources.unit_key = items.unit_key
          AND sources.container_path = items.module_path AND sources.blob_id = items.blob_id
         JOIN resolution_unit_summary_members AS members
           ON members.summary_id = ?1 AND members.blob_id = sources.blob_id
          AND members.rel_path = sources.rel_path
          AND members.source_role = sources.source_kind
         LEFT JOIN source_declaration_units mapping ON mapping.blob_id=items.blob_id AND mapping.declaration_id=items.declaration_id
         LEFT JOIN code_units generated_unit ON generated_unit.blob_id=mapping.blob_id AND generated_unit.unit_key=mapping.unit_key
         WHERE items.unit_key = ?2) {}", GENERATED_NAMES_CERTAINTY_INSERT_SQL,
    )))?.execute(params![summary_id, unit.unit_key.as_slice()])?)
        },
    )?;
    rows_written += with_writer_insert(
        "rust_resolution_unit_summary_macro_decisions",
        &[MainReadRule {
            table: "resolution_unit_summary_members",
            columns: Some(&[
                "summary_id",
                "blob_id",
                "member_ordinal",
                "rel_path",
                "source_role",
            ]),
        }],
        || {
            Ok(conn
                .prepare_cached(&staged::with_sources(
                    "INSERT INTO rust_resolution_unit_summary_macro_decisions(
             summary_id, member_ordinal, invocation_occurrence_id, decoration_cfg)
         SELECT DISTINCT ?1, members.member_ordinal, decisions.invocation_occurrence_id,
                decisions.decoration_cfg
         FROM $stage.decided_item_macros AS decisions
         JOIN sources_selected AS sources
           ON sources.unit_key = decisions.unit_key AND sources.blob_id = decisions.blob_id
         JOIN resolution_unit_summary_members AS members
           ON members.summary_id = ?1 AND members.blob_id = sources.blob_id
          AND members.rel_path = sources.rel_path
          AND members.source_role = sources.source_kind
         WHERE decisions.unit_key = ?2",
                ))?
                .execute(params![summary_id, unit.unit_key.as_slice()])?)
        },
    )?;
    rows_written += with_writer_main_reads(
        &[
            MainReadRule {
                table: "rust_resolution_unit_summary_generated_names",
                columns: None,
            },
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&["summary_id", "member_ordinal", "blob_id"]),
            },
        ],
        || {
            Ok(conn
                .prepare_cached(GENERATED_NAME_OCCURRENCES_SQL)?
                .execute([summary_id])?)
        },
    )?;
    rows_written += write_rust_binding_authority(conn, unit, pass_unit_id, summary_id)?;
    rows_written += write_rust_inherent_impls(conn, unit, pass_unit_id, summary_id)?;
    rows_written += write_rust_trait_endpoints(conn, summary_id, spool)?;
    rows_written += write_rust_effective_bindings(conn, summary_id, spool)?;
    rows_written += placement_impl::seal(conn, summary_id)?;

    #[cfg(any(test, feature = "test-support"))]
    assert_eq!(
        _reader.call_count() - foreign_calls,
        0,
        "Rust summary writer must not read foreign summaries"
    );

    Ok(rows_written)
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum RustClosureDomain {
    Public,
    Crate(String),
    Module {
        crate_root: String,
        module_path: String,
    },
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct RustClosureBindingKey {
    member_ordinal: i64,
    module_path: String,
    name: String,
    namespace: String,
    origin_unit_key: [u8; 32],
    /// `None` exactly for a `module` binding, which names a module item and has no identity.
    origin_identity_id: Option<i64>,
    origin_module_path: String,
    origin_name: String,
    domain: RustClosureDomain,
}

/// A binding of this unit, or one read from another unit's rows. A binding read from another
/// unit carries no coordinate of that unit: `member_ordinal`, `binder_scope` and `route_ordinal`
/// are -1 and `first_import` is `None`, because the consumer assigns its own.
#[derive(Debug, Clone)]
struct RustClosureBinding {
    owner_unit_key: [u8; 32],
    key: RustClosureBindingKey,
    binder_scope: i64,
    route_ordinal: i64,
    first_import: Option<(i64, i64)>,
    first_import_index: Option<usize>,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
struct RustClosureBindingRef {
    unit_key: [u8; 32],
    module_path: String,
    name: String,
    namespace: String,
    identity_id: Option<i64>,
}

#[derive(Debug, Clone, Eq, PartialEq, Hash)]
struct RustClosureProvenance {
    member_ordinal: i64,
    import_id: i64,
    import_ordinal: i64,
    route_ordinal: i64,
    target: RustClosureBindingRef,
}

#[derive(Debug, Clone)]
struct RustClosureImport {
    canonical_target: ([u8; 32], String, String),
    provider: ([u8; 32], String, String),
    member_ordinal: i64,
    import_id: i64,
    import_ordinal: i64,
    binder_scope: i64,
    module_path: String,
    bound_name: Option<String>,
    namespace: Option<String>,
    target_unit_key: [u8; 32],
    target_module_path: String,
    target_name: Option<String>,
    domain: RustClosureDomain,
    importer_module: RustModuleKey,
    // Many imports can consume the same foreign name. Share its immutable
    // candidates instead of copying them into every route.
    external_targets: std::sync::Arc<[RustClosureBinding]>,
}

// The staged inputs of the closure use the same member and placement keys as
// the rows the writer will publish. No database-assigned summary id is needed.
struct RustClosureStagedDeclaration {
    member: i64,
    module: String,
    namespace: String,
    name: String,
    identity: i64,
    visibility: String,
    restriction: Option<String>,
}

struct RustClosureStagedModule {
    member: i64,
    child: String,
    parent: String,
    name: String,
    visibility: String,
    declaration: i64,
}

struct RustClosureStagedRoute {
    member: i64,
    import_id: i64,
    import_ordinal: i64,
    binder_scope: i64,
    module: String,
    namespace: String,
    name: String,
    provider: ([u8; 32], String, String),
    visibility: String,
    local_start: Option<i64>,
    is_extern_crate: bool,
    target: ([u8; 32], String, String),
}

struct RustClosureStagedInputs {
    member_identity: HashMap<i64, RustPathIdentity>,
    root_member: Option<i64>,
    module_kinds: HashSet<String>,
    declarations: Vec<RustClosureStagedDeclaration>,
    modules: Vec<RustClosureStagedModule>,
    routes: Vec<RustClosureStagedRoute>,
}

pub(crate) fn staged_glob_inputs_sql() -> String {
    staged::with_sources(
        ", source_blobs AS (SELECT DISTINCT blob_id FROM sources_selected)
         SELECT 0,NULL,NULL,NULL,NULL,NULL,NULL,NULL,
           EXISTS(SELECT 1 FROM $stage.attempts staged
             WHERE ?4 AND staged.content_witness=?5
               AND staged.unit_key=?2 AND staged.producer=?3)
           FROM $stage.context WHERE unit_key=?2
         UNION ALL
         SELECT 1,targets.blob_id,targets.ordinal,targets.source_import_id,targets.module_path,
                targets.is_glob,NULL,NULL,NULL
           FROM source_blobs CROSS JOIN source_rust_import_targets targets USING(blob_id)
          WHERE targets.is_glob=1
         UNION ALL
         SELECT 2,globs.blob_id,globs.import_ordinal,route_target.source_import_id,globs.module_path,globs.binder_scope,
                globs.target_crate_key,globs.target_module_path,NULL
           FROM $stage.globs globs
           LEFT JOIN main.rust_import_targets route_target
             ON route_target.blob_id=globs.blob_id AND route_target.ordinal=globs.import_ordinal
          WHERE globs.unit_key=?2
         UNION ALL
         SELECT 3,source.blob_id,NULL,NULL,source.container_path,scope.resolution_scope,NULL,NULL,NULL
           FROM sources_selected source
           CROSS JOIN source_rust_module_scopes scope
             ON scope.blob_id=source.blob_id AND scope.ordinal=source.scope_ordinal"
    )
}

// Read staged glob routes, source targets and the selected witness together.
// The resulting rows are the only input to both closure completeness and the
// summary writer; foreign targets are recorded before publication.
type RustGlobDerivation = (HashSet<(i64, String, String)>, Vec<([u8; 32], Option<i64>)>);

fn derive_rust_globs(
    conn: &Connection,
    unit: &UnitInputs,
    dependencies: &[ConsumedDependency],
    reader: &mut impl RustDeriveReader,
    module_kinds: &HashSet<String>,
    stage_witness: &RustStageWitness,
    spool: &mut staged::SummarySpool<'_>,
) -> Result<RustGlobDerivation> {
    use rusqlite::types::Value;
    let cancellation = reader
        .product_context()
        .ok_or_else(|| StoreError::corrupt("Rust summary derivation has no product spool owner"))?
        .1
        .clone();
    let mut by_blob: HashMap<i64, Vec<usize>> = HashMap::new();
    for (ordinal, member) in unit.members.iter().enumerate() {
        by_blob.entry(member.blob_id).or_default().push(ordinal);
    }
    let mut by_placement: HashMap<(i64, &str), Vec<usize>> = HashMap::new();
    let mut seen_placements = HashSet::new();
    for placement in &unit.placements {
        let path = placement.container_path.as_str();
        if seen_placements.insert((placement.member_ordinal, path)) {
            let key = (unit.members[placement.member_ordinal].blob_id, path);
            by_placement
                .entry(key)
                .or_default()
                .push(placement.member_ordinal);
        }
    }
    let sql = staged_glob_inputs_sql();
    let mut statement = conn.prepare_cached(&sql)?;
    let mut rows = statement.query(params![
        unit.unit_id,
        unit.unit_key.as_slice(),
        rust_unit_summary_derivation_identity().as_slice(),
        stage_witness.selected_present,
        stage_witness.expected_content_witness.as_deref()
    ])?;
    let mut selected = None;
    let mut targets = Vec::new();
    let mut scoped_modules: HashMap<(i64, i64), HashSet<String>> = HashMap::new();
    let mut routes = Vec::new();
    while let Some(row) = rows.next()? {
        match row.get::<_, i64>(0)? {
            0 => selected = Some(row.get::<_, bool>(8)?),
            1 => {
                targets.push((
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(3)?,
                    row.get::<_, String>(4)?,
                ));
            }
            2 => routes.push((
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, String>(4)?,
                row.get::<_, i64>(5)?,
                digest_from_row(row.get(6)?)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<i64>>(3)?,
            )),
            3 => {
                if let Some(scope) = row.get::<_, Option<i64>>(5)? {
                    scoped_modules
                        .entry((row.get(1)?, scope))
                        .or_default()
                        .insert(row.get(4)?);
                }
            }
            _ => unreachable!("staged glob row kind"),
        }
    }
    let selected = selected.ok_or_else(|| {
        StoreError::corrupt(format!(
            "{}: Rust summary has no staged context",
            unit.label
        ))
    })?;
    assert!(
        selected,
        "summary publication requires owned staged products: {}",
        unit.label
    );
    let ordinals = super::unit_summaries::dependency_ordinals(dependencies);
    let mut resolved = HashSet::new();
    let foreign: BTreeSet<_> = routes
        .iter()
        .filter_map(|route| {
            (route.4 != unit.unit_key
                && module_kinds.contains(&route.2)
                && scoped_modules
                    .get(&(route.0, route.3))
                    .is_some_and(|modules| modules.contains(&route.2)))
            .then_some(route.4)
        })
        .collect();
    let mut route_index = 0;
    let mut member_index = 0;
    spool.append("summary_glob_imports", std::iter::from_fn(|| loop {
        let (blob, ordinal, module, scope, target_key, target_module, source_id) = routes.get(route_index)?;
        let path = if module == "crate" { "" } else { module.as_str() };
        let members = by_placement.get(&(*blob, path)).map(Vec::as_slice).unwrap_or_default();
        let Some(&member) = members.get(member_index) else {
            route_index += 1;
            member_index = 0;
            continue;
        };
        member_index += 1;
        let Some(source_id) = *source_id else {
            return Some(Err(StoreError::corrupt(format!(
                "{}: resolved Rust glob route has no source_imports.import_id: module={module:?}, blob={blob}, ordinal={ordinal}", unit.label))));
        };
        let dependency = if *target_key == unit.unit_key { None } else { ordinals.get(target_key).map(|ordinal| *ordinal as i64) };
        resolved.insert((member,source_id));
        return Some(Ok(vec![Value::Integer(member as i64),Value::Integer(source_id),Value::Integer(*ordinal),
            Value::Text(module.clone()),Value::Integer(*scope),Value::Blob(target_key.to_vec()),
            dependency.map(Value::Integer).unwrap_or(Value::Null),Value::Text(target_module.clone())]));
    }))?;
    let foreign_globs = foreign
        .into_iter()
        .map(|key| {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "Rust foreign glob selection cancelled",
                ));
            }
            Ok((key, reader.consume(key, ReadKind::ClosureBindings)?))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut unresolved = HashSet::new();
    for (blob, source_id, module) in targets {
        for &member in by_blob.get(&blob).into_iter().flatten() {
            if source_id.is_none_or(|source_id| !resolved.contains(&(member, source_id))) {
                unresolved.insert((
                    member as i64,
                    "unresolved_import".to_owned(),
                    module.clone(),
                ));
            }
        }
    }
    Ok((unresolved, foreign_globs))
}

pub(crate) fn staged_closure_modules_sql() -> String {
    staged::with_sources(
        ", module_candidates AS (
          SELECT module_path AS path,'module' AS kind,0 AS priority,row_ordinal
            FROM $stage.sources WHERE unit_key=?2 AND placement<>'include'
          UNION ALL SELECT container_path,kind,1,row_ordinal FROM $stage.containers WHERE unit_key=?2
         ), module_kinds AS (
          SELECT path,kind,row_number() OVER(PARTITION BY path ORDER BY priority,row_ordinal) choice
          FROM module_candidates
         ), source_blobs AS (SELECT DISTINCT blob_id FROM sources_selected)
         SELECT 0,path,NULL,NULL,NULL FROM module_kinds WHERE choice=1 AND kind='module'
         UNION ALL
         SELECT 1,source.blob_id,declaration.module_name,property.visibility,declaration.declaration_id
         FROM source_blobs source
         CROSS JOIN source_rust_module_declarations declaration ON declaration.blob_id=source.blob_id
         CROSS JOIN source_rust_declaration_properties property ON property.blob_id=declaration.blob_id
          AND property.declaration_id=declaration.declaration_id"
    )
}

fn rust_closure_staged_inputs(
    conn: &Connection,
    unit: &UnitInputs,
    identities: &RustSummaryIdentities,
) -> Result<RustClosureStagedInputs> {
    let mut by_blob: HashMap<i64, Vec<usize>> = HashMap::new();
    let mut by_path: HashMap<&str, Vec<usize>> = HashMap::new();
    for (ordinal, member) in unit.members.iter().enumerate() {
        by_blob.entry(member.blob_id).or_default().push(ordinal);
        by_path.entry(&member.rel_path).or_default().push(ordinal);
    }
    let placements: HashSet<(usize, &str)> = unit
        .placements
        .iter()
        .map(|p| (p.member_ordinal, p.container_path.as_str()))
        .collect();
    let member_key = |ordinal: usize| {
        let member = &unit.members[ordinal];
        (
            member.rel_path.as_str(),
            member.source_role.as_str(),
            ordinal,
        )
    };
    let mut first_member_by_blob = HashMap::new();
    for (ordinal, member) in unit.members.iter().enumerate() {
        first_member_by_blob
            .entry(member.blob_id)
            .and_modify(|first: &mut usize| {
                if member_key(ordinal) < member_key(*first) {
                    *first = ordinal;
                }
            })
            .or_insert(ordinal);
    }
    let mut first_member_by_placement = HashMap::new();
    let mut members_by_placement: HashMap<(i64, &str), Vec<usize>> = HashMap::new();
    for &(ordinal, path) in &placements {
        first_member_by_placement
            .entry((unit.members[ordinal].blob_id, path))
            .and_modify(|first: &mut usize| {
                if member_key(ordinal) < member_key(*first) {
                    *first = ordinal;
                }
            })
            .or_insert(ordinal);
        members_by_placement
            .entry((unit.members[ordinal].blob_id, path))
            .or_default()
            .push(ordinal);
    }
    let root_member = unit
        .placements
        .iter()
        .filter(|p| p.container_path.is_empty())
        .map(|p| p.member_ordinal as i64)
        .min();
    let mut member_identity = HashMap::new();
    let mut naming = conn.prepare_cached(&staged::sql(
        "SELECT rel_path,json(package_components),json(root_components) FROM $stage.naming WHERE unit_key=?1"
    ))?;
    let mut rows = naming.query([unit.unit_key.as_slice()])?;
    while let Some(row) = rows.next()? {
        let path: String = row.get(0)?;
        let package_json: String = row.get(1)?;
        let root_json: String = row.get(2)?;
        let package: Vec<String> = serde_json::from_str(&package_json).map_err(|error| {
            StoreError::corrupt(format!(
                "invalid Rust member package components {package_json:?}: {error}"
            ))
        })?;
        let root: Vec<String> = serde_json::from_str(&root_json).map_err(|error| {
            StoreError::corrupt(format!(
                "invalid Rust member root components {root_json:?}: {error}"
            ))
        })?;
        for &ordinal in by_path.get(path.as_str()).into_iter().flatten() {
            member_identity.insert(
                ordinal as i64,
                RustPathIdentity {
                    package: package.join("."),
                    crate_root_package: root.join("."),
                },
            );
        }
    }
    let mut declarations = Vec::new();
    let mut statement = conn.prepare_cached(&staged::sql(
        "SELECT exports.module_path,exports.namespace,exports.name,exports.visibility,exports.restricted_module_path,
                exports.declaration_blob_id,exports.declaration_site,
                EXISTS(SELECT 1 FROM source_native_declaration_bridges bridge
                  JOIN source_rust_module_declarations module ON module.blob_id=bridge.blob_id
                   AND module.declaration_id=bridge.declaration_id
                  WHERE bridge.blob_id=exports.declaration_blob_id AND bridge.source_site=exports.declaration_site
                    AND module.module_name=exports.name)
         FROM $stage.exports exports WHERE exports.unit_key=?1 AND exports.origin='declaration'"
    ))?;
    let mut rows = statement.query([unit.unit_key.as_slice()])?;
    while let Some(row) = rows.next()? {
        let module: String = row.get(0)?;
        let namespace: String = row.get(1)?;
        let name: String = row.get(2)?;
        let blob: i64 = row.get(5)?;
        let path = if module == "crate" {
            ""
        } else {
            module.as_str()
        };
        let member = first_member_by_placement
            .get(&(blob, path))
            .or_else(|| first_member_by_blob.get(&blob))
            .copied()
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "no placed member for Rust export {module}::{name} in blob {blob}"
                ))
            })?;
        if namespace == "type" && placements.contains(&(member, path)) && row.get::<_, bool>(7)? {
            continue;
        }
        let identity = identities
            .get(&namespace)
            .and_then(|names| names.get(&name))
            .copied()
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "{}: Rust summary export {module}::{namespace}:{name} has no identity",
                    unit.label
                ))
            })?;
        declarations.push(RustClosureStagedDeclaration {
            member: member as i64,
            module,
            namespace,
            name,
            identity,
            visibility: row.get(3)?,
            restriction: row.get(4)?,
        });
    }
    declarations.sort_unstable_by(|a, b| {
        (&a.member, &a.module, &a.namespace, &a.name).cmp(&(
            &b.member,
            &b.module,
            &b.namespace,
            &b.name,
        ))
    });
    // Load one unit's module kinds and blob-keyed declarations once, then
    // join through the unit's in-memory placement index.
    let mut module_kinds = HashSet::new();
    type ModuleNames = HashMap<String, Vec<(String, i64)>>;
    let mut declarations_by_blob: HashMap<i64, ModuleNames> = HashMap::new();
    let mut statement = conn.prepare_cached(&staged_closure_modules_sql())?;
    let mut rows = statement.query(params![unit.unit_id, unit.unit_key.as_slice()])?;
    while let Some(row) = rows.next()? {
        match row.get::<_, i64>(0)? {
            0 => {
                module_kinds.insert(row.get::<_, String>(1)?);
            }
            1 => declarations_by_blob
                .entry(row.get(1)?)
                .or_default()
                .entry(row.get(2)?)
                .or_default()
                .push((row.get(3)?, row.get(4)?)),
            _ => unreachable!("staged Rust module row kind"),
        }
    }
    let mut placed: HashMap<&str, HashSet<usize>> = HashMap::new();
    for &(member, path) in &placements {
        placed.entry(path).or_default().insert(member);
    }
    let mut modules = Vec::new();
    for container in &unit.containers {
        let Some(parent) = &container.parent_path else {
            continue;
        };
        let child = if container.path.is_empty() {
            "crate"
        } else {
            &container.path
        };
        if child == "crate" || !module_kinds.contains(child) {
            continue;
        }
        let parent_path = if parent.is_empty() {
            "crate"
        } else {
            parent.as_str()
        };
        let Some(name) = child
            .strip_prefix(parent_path)
            .and_then(|suffix| suffix.strip_prefix("::"))
        else {
            continue;
        };
        for &member in placed.get(parent.as_str()).into_iter().flatten() {
            let blob = unit.members[member].blob_id;
            let names = declarations_by_blob
                .get(&blob)
                .and_then(|names| names.get(name));
            for (visibility, declaration) in names.into_iter().flatten() {
                modules.push(RustClosureStagedModule {
                    member: member as i64,
                    child: child.to_owned(),
                    parent: parent_path.to_owned(),
                    name: name.to_owned(),
                    visibility: visibility.clone(),
                    declaration: *declaration,
                });
            }
        }
    }
    modules.sort_unstable_by(|a, b| {
        (&a.member, &a.parent, &a.name, &a.declaration).cmp(&(
            &b.member,
            &b.parent,
            &b.name,
            &b.declaration,
        ))
    });

    let mut routes = Vec::new();
    let mut statement = conn.prepare_cached(&staged_binding_provenance_read_sql())?;
    let mut rows = statement.query([unit.unit_key.as_slice()])?;
    while let Some(row) = rows.next()? {
        let blob: i64 = row.get(0)?;
        let module: String = row.get(4)?;
        let path = if module == "crate" {
            ""
        } else {
            module.as_str()
        };
        for &member in members_by_placement
            .get(&(blob, path))
            .into_iter()
            .flatten()
        {
            routes.push(RustClosureStagedRoute {
                member: member as i64,
                import_id: row.get(1)?,
                import_ordinal: row.get(2)?,
                binder_scope: row.get(3)?,
                module: module.clone(),
                namespace: row.get(5)?,
                name: row.get(6)?,
                provider: (digest_from_row(row.get(7)?)?, row.get(8)?, row.get(9)?),
                visibility: row.get(10)?,
                local_start: row.get(11)?,
                is_extern_crate: row.get(12)?,
                target: (digest_from_row(row.get(13)?)?, row.get(14)?, row.get(15)?),
            });
        }
    }
    routes.sort_unstable_by(|a, b| {
        (
            &a.member,
            &a.import_ordinal,
            &a.namespace,
            &a.name,
            &a.provider,
            &a.target,
            &a.module,
            &a.binder_scope,
        )
            .cmp(&(
                &b.member,
                &b.import_ordinal,
                &b.namespace,
                &b.name,
                &b.provider,
                &b.target,
                &b.module,
                &b.binder_scope,
            ))
    });

    Ok(RustClosureStagedInputs {
        member_identity,
        root_member,
        module_kinds,
        declarations,
        modules,
        routes,
    })
}

fn rust_closure_domain_from_columns(
    kind: &str,
    crate_root: Option<String>,
    module_path: Option<String>,
) -> Result<RustBindingDomain> {
    match (kind, crate_root, module_path) {
        ("public", None, None) => Ok(RustBindingDomain::Public),
        ("crate", Some(crate_root), None) => Ok(RustBindingDomain::Crate(crate_root)),
        ("module", Some(crate_root), Some(module_path)) => {
            let module = resolve_rust_module_path_with_crate(
                &crate_root,
                &crate_root,
                &module_path,
            )
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "invalid Rust summary visibility module {module_path:?} in crate {crate_root:?}"
                ))
            })?;
            Ok(RustBindingDomain::Module(RustModuleKey::with_crate_root(
                &crate_root,
                &module,
            )))
        }
        invalid => Err(StoreError::corrupt(format!(
            "invalid Rust summary binding domain {invalid:?}"
        ))),
    }
}

fn rust_closure_domain_columns(
    domain: &RustBindingDomain,
) -> (&'static str, Option<String>, Option<String>) {
    match domain {
        RustBindingDomain::Public => ("public", None, None),
        RustBindingDomain::Crate(crate_root) => ("crate", Some(crate_root.clone()), None),
        RustBindingDomain::Module(module) => (
            "module",
            Some(module.crate_root.clone()),
            Some(
                std::iter::once("crate")
                    .chain(module.components.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join("::"),
            ),
        ),
    }
}

fn rust_closure_module_key(module_path: &str, crate_root: &str) -> Result<RustModuleKey> {
    let package = resolve_rust_module_path_with_crate(crate_root, crate_root, module_path)
        .ok_or_else(|| {
            StoreError::corrupt(format!(
                "invalid Rust summary module path {module_path:?} in crate {crate_root:?}"
            ))
        })?;
    Ok(RustModuleKey::with_crate_root(crate_root, &package))
}

fn rust_closure_namespace_matches(import: Option<&str>, binding: &str) -> bool {
    import.is_none_or(|namespace| {
        namespace == binding || (namespace == "type" && binding == "module")
    })
}

fn rust_closure_binding_reference(binding: &RustClosureBinding) -> RustClosureBindingRef {
    RustClosureBindingRef {
        unit_key: binding.owner_unit_key,
        module_path: binding.key.module_path.clone(),
        name: binding.key.name.clone(),
        namespace: binding.key.namespace.clone(),
        identity_id: binding.key.origin_identity_id,
    }
}

fn rust_closure_intersection(
    target: &RustBindingDomain,
    edge: &RustBindingDomain,
) -> Option<RustBindingDomain> {
    target.intersect(edge)
}

/// Bindings are indexed both by their full key and by module and name.
#[derive(Default)]
struct RustClosureBindings {
    by_key: HashMap<RustClosureBindingKey, u32>,
    by_name: HashMap<String, HashMap<String, Vec<u32>>>,
    bindings: Vec<RustClosureBinding>,
}

impl RustClosureBindings {
    fn named<'a>(
        &'a self,
        module_path: &str,
        name: &str,
    ) -> impl Iterator<Item = &'a RustClosureBinding> + 'a {
        self.by_name
            .get(module_path)
            .and_then(|names| names.get(name))
            .into_iter()
            .flatten()
            .map(|&id| &self.bindings[id as usize])
    }
}

fn rust_closure_insert_binding(
    bindings: &mut RustClosureBindings,
    next_route_ordinal: &mut i64,
    key: RustClosureBindingKey,
    binder_scope: i64,
    owner_unit_key: [u8; 32],
    first_import: Option<(i64, i64)>,
    first_import_index: Option<usize>,
) -> (i64, bool) {
    let entry = match bindings.by_key.entry(key) {
        std::collections::hash_map::Entry::Occupied(entry) => {
            return (
                bindings.bindings[*entry.get() as usize].route_ordinal,
                false,
            );
        }
        std::collections::hash_map::Entry::Vacant(entry) => entry,
    };
    let key = entry.key();
    let route_ordinal = *next_route_ordinal;
    *next_route_ordinal += 1;
    let binding = RustClosureBinding {
        owner_unit_key,
        key: key.clone(),
        binder_scope,
        route_ordinal,
        first_import,
        first_import_index,
    };
    let id = u32::try_from(bindings.bindings.len()).expect("too many Rust closure bindings");
    bindings
        .by_name
        .entry(key.module_path.clone())
        .or_default()
        .entry(key.name.clone())
        .or_default()
        .push(id);
    bindings.bindings.push(binding);
    entry.insert(id);
    (route_ordinal, true)
}

/// The effective bindings of another unit at one module, which a closure consumer reads. Only
/// name-level columns are selected, and every one of them is in the unit's output supplement
/// (`output_supplement::HASHED_COLUMNS`): the dense columns of the row (member, binder scope,
/// import and route ordinals) are not read, so an edit that only moves them cannot change what a
/// consumer derives. The order is by name too: the consumer numbers its own bindings in this order.
#[cfg(any(test, feature = "test-support"))]
pub(crate) const CLOSURE_BINDINGS_IN_MODULE_SQL: &str =
    "SELECT DISTINCT module_path, name, namespace,
        visibility_kind, visibility_crate_root, visibility_module_path,
        target_unit_key, target_identity_id, target_module_path, target_name
 FROM rust_resolution_unit_summary_effective_bindings
 INDEXED BY rust_resolution_unit_summary_effective_bindings_module_name
 WHERE summary_id = ?1 AND module_path = ?2
 ORDER BY name, namespace, target_unit_key, target_module_path, target_name,
          visibility_kind, visibility_crate_root, visibility_module_path";

/// Closure bindings for one name in a foreign module.
pub(crate) const CLOSURE_BINDINGS_NAMED_SQL: &str = "SELECT DISTINCT module_path, name, namespace,
        visibility_kind, visibility_crate_root, visibility_module_path,
        target_unit_key, target_identity_id, target_module_path, target_name
 FROM rust_resolution_unit_summary_effective_bindings
 INDEXED BY rust_resolution_unit_summary_effective_bindings_module_name
 WHERE summary_id = ?1 AND module_path = ?2 AND name = ?3
 ORDER BY name, namespace, target_unit_key, target_module_path, target_name,
          visibility_kind, visibility_crate_root, visibility_module_path";

fn read_live_rust_closure_bindings(
    conn: &Connection,
    summary_id: i64,
    unit_key: [u8; 32],
    module_path: &str,
    name: &str,
) -> Result<Vec<RustClosureBinding>> {
    let mut statement = conn.prepare_cached(CLOSURE_BINDINGS_NAMED_SQL)?;
    let mut rows = statement.query(params![summary_id, module_path, name])?;
    let mut bindings = Vec::new();
    while let Some(row) = rows.next()? {
        let namespace: String = row.get(2)?;
        let domain =
            rust_closure_domain_from_columns(&row.get::<_, String>(3)?, row.get(4)?, row.get(5)?)?;
        let origin_unit_key = digest_from_row(row.get(6)?)?;
        let target_identity_id: Option<i64> = row.get(7)?;
        assert_eq!(
            namespace == "module",
            target_identity_id.is_none(),
            "a Rust closure binding has an identity exactly when it is not a module binding"
        );
        let key = RustClosureBindingKey {
            member_ordinal: -1,
            module_path: row.get(0)?,
            name: row.get(1)?,
            namespace,
            origin_unit_key,
            origin_identity_id: target_identity_id,
            origin_module_path: row.get(8)?,
            origin_name: row.get(9)?,
            domain: match domain {
                RustBindingDomain::Public => RustClosureDomain::Public,
                RustBindingDomain::Crate(crate_root) => RustClosureDomain::Crate(crate_root),
                RustBindingDomain::Module(module) => RustClosureDomain::Module {
                    crate_root: module.crate_root,
                    module_path: std::iter::once("crate")
                        .chain(module.components.iter().map(String::as_str))
                        .collect::<Vec<_>>()
                        .join("::"),
                },
            },
        };
        bindings.push(RustClosureBinding {
            owner_unit_key: unit_key,
            key,
            binder_scope: -1,
            route_ordinal: -1,
            first_import: None,
            first_import_index: None,
        });
    }
    Ok(bindings)
}

/// Reuse foreign named rows across both canonical-target and provider reads.
/// The selected summary is immutable for this publication attempt. The
/// `ForeignReader` still records every unit lookup, including absence, before
/// callers consult this row cache.
#[derive(Default)]
struct RustClosureForeignRows {
    names: HashMap<(i64, String, String), std::sync::Arc<[RustClosureBinding]>>,
}

impl RustClosureForeignRows {
    fn named(
        &mut self,
        conn: &Connection,
        summary_id: i64,
        unit_key: [u8; 32],
        module_path: &str,
        name: &str,
    ) -> Result<std::sync::Arc<[RustClosureBinding]>> {
        let name_key = (summary_id, module_path.to_owned(), name.to_owned());
        if let Some(rows) = self.names.get(&name_key) {
            return Ok(rows.clone());
        }
        let rows =
            read_live_rust_closure_bindings(conn, summary_id, unit_key, module_path, name)?.into();
        self.names.insert(name_key, std::sync::Arc::clone(&rows));
        Ok(rows)
    }
}

#[cfg(test)]
mod foreign_closure_cache_tests {
    use super::*;

    #[test]
    fn named_reads_cache_absence_without_loading_other_names() {
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
        let insert = |name: &str, ordinal: i64| {
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_effective_bindings
                 (summary_id,member_ordinal,module_path,binder_scope,name,namespace,visibility_kind,
                  target_unit_key,target_identity_id,target_module_path,target_name,route_provenance_ordinal)
                 VALUES(1,0,'crate',0,?1,'module','public',zeroblob(32),NULL,'crate',?1,?2)",
                params![name, ordinal],
            ).unwrap();
        };
        insert("First", 1);
        let mut cache = RustClosureForeignRows::default();
        let key = [0; 32];
        assert_eq!(
            cache.named(&conn, 1, key, "crate", "First").unwrap().len(),
            1
        );
        assert!(
            cache
                .named(&conn, 1, key, "crate", "Missing")
                .unwrap()
                .is_empty()
        );
        insert("Missing", 2);
        assert!(
            cache
                .named(&conn, 1, key, "crate", "Missing")
                .unwrap()
                .is_empty(),
            "absent name must be memoized"
        );
        insert("GlobOnly", 3);
        assert_eq!(
            cache
                .named(&conn, 1, key, "crate", "GlobOnly")
                .unwrap()
                .len(),
            1,
            "a named lookup must not preload other names"
        );
    }
}

fn rust_closure_apply_import(
    bindings: &mut RustClosureBindings,
    next_route_ordinal: &mut i64,
    unit: &UnitInputs,
    imports: &[RustClosureImport],
    import_index: usize,
    candidate: &RustClosureBinding,
) -> Result<Option<u32>> {
    let import = &imports[import_index];
    if candidate.key.origin_unit_key != import.canonical_target.0
        || candidate.key.origin_module_path != import.canonical_target.1
        || candidate.key.origin_name != import.canonical_target.2
    {
        return Ok(None);
    }
    if import.namespace.as_deref().is_some_and(|namespace| {
        !rust_closure_namespace_matches(Some(namespace), &candidate.key.namespace)
    }) {
        return Ok(None);
    }
    let target_domain = rust_closure_domain_from_columns(
        match &candidate.key.domain {
            RustClosureDomain::Public => "public",
            RustClosureDomain::Crate(_) => "crate",
            RustClosureDomain::Module { .. } => "module",
        },
        match &candidate.key.domain {
            RustClosureDomain::Crate(root)
            | RustClosureDomain::Module {
                crate_root: root, ..
            } => Some(root.clone()),
            RustClosureDomain::Public => None,
        },
        match &candidate.key.domain {
            RustClosureDomain::Module { module_path, .. } => Some(module_path.clone()),
            _ => None,
        },
    )?;
    let edge_domain = rust_closure_domain_from_columns(
        match &import.domain {
            RustClosureDomain::Public => "public",
            RustClosureDomain::Crate(_) => "crate",
            RustClosureDomain::Module { .. } => "module",
        },
        match &import.domain {
            RustClosureDomain::Crate(root)
            | RustClosureDomain::Module {
                crate_root: root, ..
            } => Some(root.clone()),
            RustClosureDomain::Public => None,
        },
        match &import.domain {
            RustClosureDomain::Module { module_path, .. } => Some(module_path.clone()),
            _ => None,
        },
    )?;
    let effective_domain = rust_closure_intersection(&target_domain, &edge_domain);
    let Some(effective_domain) = effective_domain else {
        return Ok(None);
    };
    if !effective_domain.contains_module(&import.importer_module) {
        return Ok(None);
    }
    let alias_name = import
        .bound_name
        .as_deref()
        .unwrap_or(candidate.key.name.as_str())
        .to_owned();
    let domain = match effective_domain {
        RustBindingDomain::Public => RustClosureDomain::Public,
        RustBindingDomain::Crate(crate_root) => RustClosureDomain::Crate(crate_root),
        RustBindingDomain::Module(module) => RustClosureDomain::Module {
            crate_root: module.crate_root,
            module_path: std::iter::once("crate")
                .chain(module.components.iter().map(String::as_str))
                .collect::<Vec<_>>()
                .join("::"),
        },
    };
    let key = RustClosureBindingKey {
        member_ordinal: import.member_ordinal,
        module_path: import.module_path.clone(),
        name: alias_name,
        namespace: candidate.key.namespace.clone(),
        origin_unit_key: candidate.key.origin_unit_key,
        origin_identity_id: candidate.key.origin_identity_id,
        origin_module_path: candidate.key.origin_module_path.clone(),
        origin_name: candidate.key.origin_name.clone(),
        domain,
    };
    if let Some(&id) = bindings.by_key.get(&key) {
        let binding = &mut bindings.bindings[id as usize];
        if let Some(previous) = binding.first_import_index {
            let previous = &imports[previous];
            let member = &unit.members[import.member_ordinal as usize];
            let previous_member = &unit.members[previous.member_ordinal as usize];
            let current_key = (
                &member.rel_path,
                &member.source_role,
                &import.module_path,
                &import.namespace,
                &import.bound_name,
                &import.canonical_target,
                &import.provider,
                import.import_ordinal,
                import.binder_scope,
            );
            let previous_key = (
                &previous_member.rel_path,
                &previous_member.source_role,
                &previous.module_path,
                &previous.namespace,
                &previous.bound_name,
                &previous.canonical_target,
                &previous.provider,
                previous.import_ordinal,
                previous.binder_scope,
            );
            if current_key < previous_key {
                binding.first_import = Some((import.import_id, import.import_ordinal));
                binding.first_import_index = Some(import_index);
                binding.binder_scope = import.binder_scope;
            }
        }
        return Ok(None);
    }
    let (_, inserted) = rust_closure_insert_binding(
        bindings,
        next_route_ordinal,
        key,
        import.binder_scope,
        unit.unit_key,
        Some((import.import_id, import.import_ordinal)),
        Some(import_index),
    );
    Ok(inserted.then(|| {
        u32::try_from(bindings.bindings.len() - 1).expect("too many Rust closure bindings")
    }))
}

fn derive_rust_effective_bindings(
    conn: &Connection,
    unit: &UnitInputs,
    reader: &mut impl RustDeriveReader,
    inputs: RustClosureStagedInputs,
    unresolved_globs: HashSet<(i64, String, String)>,
    spool: &mut staged::SummarySpool<'_>,
) -> Result<()> {
    let RustClosureStagedInputs {
        member_identity,
        root_member,
        module_kinds: _,
        declarations,
        modules,
        routes,
    } = inputs;
    let mut bindings = RustClosureBindings::default();
    let mut next_route_ordinal = 0_i64;
    let mut provenance = HashSet::new();
    for row in declarations {
        let RustClosureStagedDeclaration {
            member: member_ordinal,
            module: module_path,
            namespace,
            name,
            identity: identity_id,
            visibility,
            restriction: restricted_module_path,
        } = row;
        let identity = member_identity.get(&member_ordinal).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "Rust declaration export has no member identity: member={member_ordinal}, path={module_path:?}, name={name:?}"
                ))
            })?;
        let root = &identity.crate_root_package;
        let domain = match visibility.as_str() {
            "public" => RustBindingDomain::Public,
            "crate" => RustBindingDomain::Crate(root.clone()),
            "private" => RustBindingDomain::Module(rust_closure_module_key(&module_path, root)?),
            "restricted" => RustBindingDomain::Module(rust_closure_module_key(
                restricted_module_path
                    .as_deref()
                    .expect("restricted path checked"),
                root,
            )?),
            other => {
                return Err(StoreError::corrupt(format!(
                    "invalid Rust export visibility {other:?}"
                )));
            }
        };
        let key = RustClosureBindingKey {
            member_ordinal,
            module_path: module_path.clone(),
            name: name.clone(),
            namespace: namespace.clone(),
            origin_unit_key: unit.unit_key,
            origin_identity_id: Some(identity_id),
            origin_module_path: module_path,
            origin_name: name,
            domain: match domain {
                RustBindingDomain::Public => RustClosureDomain::Public,
                RustBindingDomain::Crate(crate_root) => RustClosureDomain::Crate(crate_root),
                RustBindingDomain::Module(module) => RustClosureDomain::Module {
                    crate_root: module.crate_root,
                    module_path: std::iter::once("crate")
                        .chain(module.components.iter().map(String::as_str))
                        .collect::<Vec<_>>()
                        .join("::"),
                },
            },
        };
        let _ = rust_closure_insert_binding(
            &mut bindings,
            &mut next_route_ordinal,
            key,
            -1,
            unit.unit_key,
            None,
            None,
        );
    }

    for row in modules {
        let RustClosureStagedModule {
            member: member_ordinal,
            child: child_module_path,
            parent: parent_module_path,
            name,
            visibility,
            declaration: _,
        } = row;
        let identity = member_identity.get(&member_ordinal).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "Rust module declaration has no member path identity: member={member_ordinal}, module={child_module_path:?}"
                ))
            })?;
        let owner_package = resolve_rust_module_path_with_crate(
            &identity.crate_root_package,
            &identity.crate_root_package,
            &parent_module_path,
        )
        .ok_or_else(|| {
            StoreError::corrupt(format!(
                "invalid Rust parent module path {parent_module_path:?}"
            ))
        })?;
        let Some(domain) = direct_import_scope_for_module_with_identity(
            &owner_package,
            decode_rust_visibility(&visibility).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "invalid Rust module visibility {visibility:?} for {child_module_path:?}"
                ))
            })?,
            root_member == Some(member_ordinal),
            identity,
        ) else {
            continue;
        };
        let domain = match domain {
            RustBindingDomain::Public => RustClosureDomain::Public,
            RustBindingDomain::Crate(crate_root) => RustClosureDomain::Crate(crate_root),
            RustBindingDomain::Module(module) => RustClosureDomain::Module {
                crate_root: module.crate_root,
                module_path: std::iter::once("crate")
                    .chain(module.components.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join("::"),
            },
        };
        let key = RustClosureBindingKey {
            member_ordinal,
            module_path: parent_module_path.clone(),
            name: name.clone(),
            namespace: "module".to_owned(),
            origin_unit_key: unit.unit_key,
            origin_identity_id: None,
            origin_module_path: parent_module_path,
            origin_name: name,
            domain,
        };
        let _ = rust_closure_insert_binding(
            &mut bindings,
            &mut next_route_ordinal,
            key,
            -1,
            unit.unit_key,
            None,
            None,
        );
    }

    // The closure reads another unit's effective bindings only through the
    // reader: that unit must have settled in this pass, and the read is recorded
    // whether it finds bindings or none.
    let mut summary_for_target =
        |key| -> Result<Option<i64>> { reader.consume(key, ReadKind::ClosureBindings) };
    let mut foreign_rows = RustClosureForeignRows::default();

    let mut imports = Vec::new();
    for row in routes {
        let RustClosureStagedRoute {
            member: member_ordinal,
            import_id,
            import_ordinal,
            binder_scope,
            module: module_path,
            namespace,
            name: bound_name,
            provider,
            visibility,
            local_start,
            is_extern_crate,
            target: canonical_target,
        } = row;
        // Bindings consume admitted canonical endpoints directly. Provider
        // edges are attached only after this set is complete, so positive
        // provenance cycles cannot prevent publication of an exact binding.
        let target_unit_key = canonical_target.0;
        let target_module_path = canonical_target.1.clone();
        let target_name = canonical_target.2.clone();
        if local_start.is_some() || is_extern_crate || target_name == "self" {
            continue;
        }
        let identity = member_identity.get(&member_ordinal).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "Rust import route has no member path identity: member={member_ordinal}, import_id={import_id}"
                ))
            })?;
        let owner_package = resolve_rust_module_path_with_crate(
            &identity.crate_root_package,
            &identity.crate_root_package,
            &module_path,
        )
        .ok_or_else(|| {
            StoreError::corrupt(format!(
                "invalid Rust import owner module path {module_path:?}"
            ))
        })?;
        let Some(domain) = direct_import_scope_for_module_with_identity(
            &owner_package,
            decode_rust_visibility(&visibility).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "invalid Rust import visibility {visibility:?} for import {import_id}"
                ))
            })?,
            root_member == Some(member_ordinal),
            identity,
        ) else {
            continue;
        };
        let target_domain = match domain {
            RustBindingDomain::Public => RustClosureDomain::Public,
            RustBindingDomain::Crate(crate_root) => RustClosureDomain::Crate(crate_root),
            RustBindingDomain::Module(module) => RustClosureDomain::Module {
                crate_root: module.crate_root,
                module_path: std::iter::once("crate")
                    .chain(module.components.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join("::"),
            },
        };
        let crate_root = &identity.crate_root_package;
        let importer_module = rust_closure_module_key(&module_path, crate_root)?;
        let mut route = RustClosureImport {
            member_ordinal,
            import_id,
            import_ordinal,
            binder_scope,
            module_path,
            bound_name: Some(bound_name),
            namespace: Some(namespace),
            canonical_target,
            provider,
            target_unit_key,
            target_module_path,
            target_name: Some(target_name),
            domain: target_domain,
            importer_module,
            external_targets: Default::default(),
        };
        if route.target_unit_key != unit.unit_key
            && let Some(child_summary_id) = summary_for_target(route.target_unit_key)?
        {
            route.external_targets = foreign_rows.named(
                conn,
                child_summary_id,
                route.target_unit_key,
                &route.target_module_path,
                route
                    .target_name
                    .as_deref()
                    .expect("provenance names its target"),
            )?;
        }
        imports.push(route);
    }
    // Each binding enters the queue once. Its module/name index names only
    // the imports that can consume it; candidate pairs are never retained.
    let mut local_imports: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (index, import) in imports.iter().enumerate() {
        if import.target_unit_key == unit.unit_key {
            let name = import
                .target_name
                .as_ref()
                .expect("provenance names its target");
            local_imports
                .entry((import.target_module_path.clone(), name.clone()))
                .or_default()
                .push(index);
        }
    }
    let mut work: VecDeque<u32> = (0..bindings.bindings.len())
        .map(|index| u32::try_from(index).expect("too many Rust closure bindings"))
        .collect();
    for (index, import) in imports.iter().enumerate() {
        if import.target_unit_key != unit.unit_key {
            for candidate in import.external_targets.iter() {
                if let Some(id) = rust_closure_apply_import(
                    &mut bindings,
                    &mut next_route_ordinal,
                    unit,
                    &imports,
                    index,
                    candidate,
                )? {
                    work.push_back(id);
                }
            }
        }
    }
    let mut unresolved_complete = unresolved_globs;
    while let Some(id) = work.pop_front() {
        let candidate = bindings.bindings[id as usize].clone();
        if let Some(indices) = local_imports.get(&(
            candidate.key.module_path.clone(),
            candidate.key.name.clone(),
        )) {
            for &index in indices {
                if let Some(id) = rust_closure_apply_import(
                    &mut bindings,
                    &mut next_route_ordinal,
                    unit,
                    &imports,
                    index,
                    &candidate,
                )? {
                    work.push_back(id);
                }
            }
        }
    }

    // Provider edges cannot gate publication of already admitted canonical
    // bindings. Attach them after the direct binding set has been materialized.
    // Index the whole binding target so unrelated candidates with the same
    // visible name never multiply one another during provenance attachment.
    type ProvenanceKey<'a> = (i64, &'a str, &'a str, &'a str, [u8; 32], &'a str, &'a str);
    let mut binding_targets: HashMap<ProvenanceKey<'_>, Vec<&RustClosureBinding>> = HashMap::new();
    for binding in &bindings.bindings {
        let key = &binding.key;
        binding_targets
            .entry((
                key.member_ordinal,
                &key.module_path,
                &key.name,
                &key.namespace,
                key.origin_unit_key,
                &key.origin_module_path,
                &key.origin_name,
            ))
            .or_default()
            .push(binding);
    }
    for import in &imports {
        let candidates = if import.provider.0 == unit.unit_key {
            bindings
                .named(&import.provider.1, &import.provider.2)
                .cloned()
                .collect::<Vec<_>>()
        } else if let Some(provider_summary) = summary_for_target(import.provider.0)? {
            foreign_rows
                .named(
                    conn,
                    provider_summary,
                    import.provider.0,
                    &import.provider.1,
                    &import.provider.2,
                )?
                .as_ref()
                .to_vec()
        } else {
            Vec::new()
        };
        for candidate in candidates.iter().filter(|candidate| {
            candidate.key.origin_unit_key == import.canonical_target.0
                && candidate.key.origin_module_path == import.canonical_target.1
                && candidate.key.origin_name == import.canonical_target.2
                && rust_closure_namespace_matches(
                    import.namespace.as_deref(),
                    &candidate.key.namespace,
                )
        }) {
            let key = (
                import.member_ordinal,
                import.module_path.as_str(),
                import
                    .bound_name
                    .as_deref()
                    .expect("provenance names its binding"),
                candidate.key.namespace.as_str(),
                import.canonical_target.0,
                import.canonical_target.1.as_str(),
                import.canonical_target.2.as_str(),
            );
            for binding in binding_targets.get(&key).into_iter().flatten() {
                provenance.insert(RustClosureProvenance {
                    member_ordinal: import.member_ordinal,
                    import_id: import.import_id,
                    import_ordinal: import.import_ordinal,
                    route_ordinal: binding.route_ordinal,
                    target: rust_closure_binding_reference(candidate),
                });
            }
        }
    }

    for import in &imports {
        let found = if import.target_unit_key == unit.unit_key {
            bindings
                .named(
                    &import.target_module_path,
                    import
                        .target_name
                        .as_deref()
                        .expect("provenance names its target"),
                )
                .any(|binding| {
                    import
                        .namespace
                        .as_deref()
                        .is_none_or(|namespace| binding.key.namespace == namespace)
                })
        } else {
            import.external_targets.iter().any(|binding| {
                rust_closure_namespace_matches(import.namespace.as_deref(), &binding.key.namespace)
            })
        };
        // A named import binds its name whether or not its target resolves, so
        // its surface is known; only a glob's unresolved target leaves the names
        // it would bind unknown.
        if !found && import.bound_name.is_none() {
            unresolved_complete.insert((
                import.member_ordinal,
                "unresolved_import".to_owned(),
                import.module_path.clone(),
            ));
        }
    }

    use rusqlite::types::Value;
    let optional_int = |value: Option<i64>| value.map(Value::Integer).unwrap_or(Value::Null);
    let optional_text = |value: Option<String>| value.map(Value::Text).unwrap_or(Value::Null);
    spool.append(
        "summary_effective_bindings",
        bindings.bindings.iter().map(|binding| {
            let (visibility_kind, visibility_crate_root, visibility_module_path) =
                rust_closure_domain_columns(&match &binding.key.domain {
                    RustClosureDomain::Public => RustBindingDomain::Public,
                    RustClosureDomain::Crate(root) => RustBindingDomain::Crate(root.clone()),
                    RustClosureDomain::Module {
                        crate_root,
                        module_path,
                    } => rust_closure_domain_from_columns(
                        "module",
                        Some(crate_root.clone()),
                        Some(module_path.clone()),
                    )?,
                });
            let source = binding.first_import;
            Ok(vec![
                Value::Integer(binding.key.member_ordinal),
                Value::Text(binding.key.module_path.clone()),
                Value::Integer(binding.binder_scope),
                Value::Text(binding.key.name.clone()),
                Value::Text(binding.key.namespace.clone()),
                Value::Text(visibility_kind.to_owned()),
                optional_text(visibility_crate_root),
                optional_text(visibility_module_path),
                Value::Blob(binding.key.origin_unit_key.to_vec()),
                optional_int(binding.key.origin_identity_id),
                Value::Text(binding.key.origin_module_path.clone()),
                Value::Text(binding.key.origin_name.clone()),
                Value::Integer(binding.route_ordinal),
                optional_int(source.map(|(id, _)| id)),
                optional_int(source.map(|(_, ordinal)| ordinal)),
            ])
        }),
    )?;
    spool.append(
        "summary_binding_provenance",
        provenance.into_iter().map(|route| {
            Ok(vec![
                Value::Integer(route.member_ordinal),
                Value::Integer(route.import_id),
                Value::Integer(route.import_ordinal),
                Value::Integer(route.route_ordinal),
                Value::Blob(route.target.unit_key.to_vec()),
                Value::Text(route.target.module_path),
                Value::Text(route.target.name),
                Value::Text(route.target.namespace),
                optional_int(route.target.identity_id),
            ])
        }),
    )?;
    let mut gaps_by_member: HashMap<i64, Vec<(String, String)>> = HashMap::new();
    for (member, kind, subject) in unresolved_complete {
        gaps_by_member
            .entry(member)
            .or_default()
            .push((kind, subject));
    }
    spool.append(
        "summary_binding_completeness",
        unit.members
            .iter()
            .enumerate()
            .filter(|(ordinal, _)| member_identity.contains_key(&(*ordinal as i64)))
            .flat_map(|(ordinal, _)| {
                let member = ordinal as i64;
                match gaps_by_member.get(&member) {
                    Some(gaps) => gaps
                        .iter()
                        .map(|(kind, subject)| {
                            Ok(vec![
                                Value::Integer(member),
                                Value::Integer(0),
                                Value::Text(kind.clone()),
                                Value::Text(subject.clone()),
                            ])
                        })
                        .collect::<Vec<_>>(),
                    None => vec![Ok(vec![
                        Value::Integer(member),
                        Value::Integer(1),
                        Value::Text("complete".to_owned()),
                        Value::Text(String::new()),
                    ])],
                }
            }),
    )?;
    Ok(())
}

fn write_rust_effective_bindings(
    conn: &Connection,
    summary_id: i64,
    spool: Option<&staged::owned::OwnedRows>,
) -> Result<usize> {
    let mut written = 0;
    for (family, table, columns, placeholders) in [
        (
            "summary_effective_bindings",
            "rust_resolution_unit_summary_effective_bindings",
            "member_ordinal,module_path,binder_scope,name,namespace,visibility_kind,visibility_crate_root,visibility_module_path,target_unit_key,target_identity_id,target_module_path,target_name,route_provenance_ordinal,source_import_id,source_import_ordinal",
            "?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16",
        ),
        (
            "summary_binding_provenance",
            "rust_resolution_unit_summary_import_route_provenance",
            "member_ordinal,import_id,import_ordinal,route_provenance_ordinal,hop_ordinal,target_unit_key,target_binding_module_path,target_binding_name,namespace,target_identity_id",
            "?2,?3,?4,?5,0,?6,?7,?8,?9,?10",
        ),
        (
            "summary_binding_completeness",
            "rust_resolution_unit_summary_binding_completeness",
            "member_ordinal,complete,gap_kind,gap_subject",
            "?2,?3,?4,?5",
        ),
    ] {
        written += delete_summary_rows(conn, table, summary_id)?;
        let mut insert = with_writer_insert(table, &[], || {
            Ok(conn.prepare_cached(&format!(
                "INSERT INTO {table}(summary_id,{columns}) VALUES(?1,{placeholders})"
            ))?)
        })?;
        if let Some(spool) = spool {
            let width = match family {
                "summary_effective_bindings" => 15,
                "summary_binding_provenance" => 9,
                "summary_binding_completeness" => 4,
                _ => unreachable!(),
            };
            spool.visit(family, width, |rows, _| {
                for row in rows {
                    let values = std::iter::once(&summary_id as &dyn rusqlite::ToSql)
                        .chain(row.iter().map(|value| value as &dyn rusqlite::ToSql));
                    with_writer_insert(table, &[], || {
                        Ok(insert.execute(rusqlite::params_from_iter(values))?)
                    })?;
                    written += 1;
                }
                Ok(())
            })?;
        }
    }
    Ok(written)
}

/// Publishes the selected unit's staged binding authority.
///
/// Own references are the member plus the blob's dense ids, found through the
/// placement source (module path, rel_path) and never through the path alone.
/// A reference into another unit is the name form without a rank: it names every
/// declaration of that name in that module, so a reader must treat a match of
/// more than one declaration (cfg alternatives, macro textual scope) as
/// ambiguous. Local versus foreign is decided by unit-key equality only. Handles
/// are summary-local integers assigned in canonical order of the mapped columns,
/// never copied from topology row ids.
fn write_rust_binding_authority(
    conn: &Connection,
    unit: &UnitInputs,
    _pass_unit_id: i64,
    summary_id: i64,
) -> Result<usize> {
    let written = publish_staged_binding_authority(conn, unit, summary_id)?;
    Ok(written)
}

fn publish_staged_binding_authority(
    conn: &Connection,
    unit: &UnitInputs,
    summary_id: i64,
) -> Result<usize> {
    // A row whose own reference has no member is a construction failure, never a
    // dropped row: report every offender.
    let reject = |what: &str, offenders: Vec<String>| -> Result<()> {
        if offenders.is_empty() {
            Ok(())
        } else {
            Err(StoreError::corrupt(format!(
                "{}: Rust binding authority {what}: {offenders:?}",
                unit.label
            )))
        }
    };
    let offenders = |sql: &str, parameters: &[&dyn rusqlite::ToSql]| -> Result<Vec<String>> {
        Ok(conn
            .prepare_cached(sql)?
            .query_map(parameters, |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    };

    // The temporary owner_id slot holds the staged ordinal. Logical keys join
    // parents, names, lexical providers and owner evidence to this handle map.
    let key = unit.unit_key.as_slice();
    conn.prepare_cached("DELETE FROM temp.rust_unit_summary_owner_handles")?
        .execute([])?;
    // The placement attributes already carry the staged container's exact
    // module/member/source-role mapping. Probe it by key for each local owner.
    let mut written = with_writer_main_reads(
        &[
            MainReadRule {
                table: "rust_resolution_unit_summary_placement_attributes_surface",
                columns: None,
            },
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&[
                    "summary_id",
                    "blob_id",
                    "member_ordinal",
                    "rel_path",
                    "source_role",
                ]),
            },
        ],
        || {
            Ok(conn
                .prepare_cached(&staged_binding_authority_owner_handles_sql())?
                .execute(params![summary_id, key])?)
        },
    )?;
    reject(
        "owner has no placed member",
        offenders(
            &staged::sql(
                "SELECT json_array(owners.module_path, owners.rel_path, owners.native_scope)
                 FROM $stage.binding_owners AS owners
                 JOIN temp.rust_unit_summary_owner_handles AS handles ON handles.owner_id = owners.row_ordinal
                 WHERE owners.unit_key = ?1 AND owners.kind = 'local'
                   AND handles.member_ordinal IS NULL",
            ),
            &[&key],
        )?,
    )?;
    // All handles exist before any parent key is resolved.
    written += with_writer_insert("rust_resolution_unit_summary_binding_owners", &[], || {
        Ok(conn
        .prepare_cached(&staged::sql(
            "INSERT INTO main.rust_resolution_unit_summary_binding_owners(
                 summary_id, owner_handle, module_path, kind, member_ordinal, native_scope,
                 parent_owner_handle, closed)
             SELECT ?1, handles.owner_handle, owners.module_path, owners.kind,
                    handles.member_ordinal, owners.native_scope, parents.owner_handle,
                    owners.closed
             FROM temp.rust_unit_summary_owner_handles AS handles
             CROSS JOIN $stage.binding_owners AS owners ON owners.unit_key = ?2 AND owners.row_ordinal = handles.owner_id
             LEFT JOIN temp.rust_unit_summary_owner_handles AS parents
               ON parents.module_path = owners.parent_module_path AND parents.rel_path = owners.parent_rel_path
              AND parents.scope_identity = owners.parent_scope_identity",
        ))?
        .execute(params![summary_id, key])?)
    })?;
    written += with_writer_insert("rust_resolution_unit_summary_binding_names", &[], || {
        Ok(conn
            .prepare_cached(&staged_binding_authority_names_sql())?
            .execute(params![summary_id, key])?)
    })?;

    // The member that declares an alternative's target is found through its module
    // placement and its blob, never through the blob alone: byte-identical files
    // share a blob yet are distinct members placed in distinct modules. A
    // declaration names its own module; a re-exported one is followed through the
    // staged export of its first hop, whose canonical target is the declaring
    // module. A re-homed `#[macro_export]` macro names a module that does not place
    // its declaring file, so that file is found by blob. Construction requires
    // exactly one declaring module. Byte-identical files included at two paths of
    // that one module declare once, and the lowest rel_path names them.
    //
    // A re-homed `#[macro_export]` macro is declared in the crate root whichever
    // file writes it, and its topology row records only the crate root, a blob
    // and a site. Byte-identical files carrying it are therefore twins in ONE
    // module (the crate root), even when the files are placed in different
    // modules: same bytes, same site, same declaration, so the lowest rel_path
    // names them and the choice changes only provenance. Rust rejects the
    // duplicate (E0428), but an invalid crate is still analyzed, not refused.
    // Each distinct local target is resolved to its member once; the output rows
    // (one per occurrence) then join the result by key.
    // The unit's target rows are empty: staging the attempt cleared them.
    with_writer_main_reads(
        &[
            MainReadRule {
                table: "rust_resolution_unit_summary_placement_attributes_surface",
                columns: None,
            },
            MainReadRule {
                table: "resolution_unit_summary_placements",
                columns: Some(&["summary_id", "member_ordinal", "container_path"]),
            },
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&[
                    "summary_id",
                    "blob_id",
                    "member_ordinal",
                    "rel_path",
                    "source_role",
                ]),
            },
        ],
        || {
            Ok(conn
                .prepare_cached(&staged_binding_authority_alternative_targets_sql())?
                .execute(params![summary_id, key])?)
        },
    )?;
    let alternatives_sql = staged_binding_authority_alternatives_sql();
    reject(
        "alternative has no placed own member or has a lexical provider in another unit",
        offenders(
            &staged_binding_authority_alternatives_validation_sql(&alternatives_sql),
            &[&summary_id, &key],
        )?,
    )?;
    written += with_writer_insert(
        "rust_resolution_unit_summary_binding_alternatives",
        &[],
        || {
            Ok(conn
                .prepare_cached(&staged_binding_authority_alternatives_insert_sql(
                    &alternatives_sql,
                ))?
                .execute(params![summary_id, key])?)
        },
    )?;
    // The alternatives insert was the last reader of the resolved targets.
    conn.prepare_cached(&staged::sql(
        "DELETE FROM $stage.alternative_targets WHERE unit_key=?1",
    ))?
    .execute([key])?;

    // Evidence is explanatory provenance. Only evidence in this unit carries
    // dense ids (or, for owner-wide evidence, the owner's handle); evidence from
    // another unit is its unit key, module path and kind.
    // Path/key and capture order retain the old blocker index's tie order
    // when different evidence rows map to the same ordered coordinates.
    let blockers_sql = staged_binding_authority_blockers_sql();
    with_writer_main_reads(
        &[
            MainReadRule {
                table: "rust_resolution_unit_summary_placement_attributes_surface",
                columns: None,
            },
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&[
                    "summary_id",
                    "blob_id",
                    "member_ordinal",
                    "rel_path",
                    "source_role",
                ]),
            },
        ],
        || {
            reject(
        "blocker evidence in this unit has no placed member or module owner",
        offenders(&format!(
            "SELECT json_array(owner_handle, namespace, name, reason, evidence_kind, evidence_module_path, evidence_rel_path, evidence_key)
             FROM ({blockers_sql})
             WHERE (evidence_form = 'local' AND evidence_member_ordinal IS NULL)
                OR (evidence_form = 'owner' AND evidence_owner_handle IS NULL)"
        ), &[&summary_id, &key])?,
    )
        },
    )?;
    written += staged::inventory::write(conn, summary_id, key, &blockers_sql)?;
    conn.prepare_cached("DELETE FROM temp.rust_unit_summary_owner_handles")?
        .execute([])?;
    Ok(written)
}

/// Copies the topology's inherent-impl rows into the unit summary. The impl is always in
/// this unit; its member is found through the placement sources by blob and path (the
/// topology coalesces the module placements of one physical impl, so a file that is a
/// member in two roles yields a row for each). The subject comes from the name form the
/// derivation recorded at the seam where it resolved the subject: a subject in this unit
/// is a member plus the dense definition site, with the member found through the module
/// path that declares it, and a subject in another unit is that name form. Nothing here
/// recomputes ownership.
///
/// A name-form subject names every declaration of that name in that module. When more
/// than one matches (cfg alternatives placed in one module path, macro textual scope,
/// producer duplicates) a consumer must treat it as ambiguous and unproven, never as its
/// first match.
fn write_rust_inherent_impls(
    conn: &Connection,
    unit: &UnitInputs,
    _pass_unit_id: i64,
    summary_id: i64,
) -> Result<usize> {
    const PLACED_MEMBERS_SQL: &str = "
        placed AS (
          SELECT DISTINCT sources.container_path AS container_path, sources.blob_id AS blob_id,
                 sources.rel_path AS rel_path, members.member_ordinal AS member_ordinal
            FROM sources_selected AS sources
            JOIN main.resolution_unit_summary_members AS members
              ON members.summary_id = ?1 AND members.blob_id = sources.blob_id
             AND members.rel_path = sources.rel_path AND members.source_role = sources.source_kind
           WHERE sources.unit_key = ?2),
        impl_members AS (
          SELECT DISTINCT blob_id, rel_path, member_ordinal FROM placed)";
    let key = unit.unit_key.as_slice();
    let reject = |what: &str, sql: String| -> Result<()> {
        let offenders = with_writer_main_reads(
            &[MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&[
                    "summary_id",
                    "blob_id",
                    "member_ordinal",
                    "rel_path",
                    "source_role",
                ]),
            }],
            || {
                Ok(conn
                    .prepare_cached(&sql)?
                    .query_map(params![summary_id, key], |row| row.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?)
            },
        )?;
        if offenders.is_empty() {
            Ok(())
        } else {
            Err(StoreError::corrupt(format!(
                "{}: Rust inherent impl {what}: {offenders:?}",
                unit.label
            )))
        }
    };

    let subjects_sql = staged::with_sources(&format!(
        ", {PLACED_MEMBERS_SQL},
        subjects AS (
          SELECT impl_members.member_ordinal AS impl_member_ordinal, impls.impl_site AS impl_site,
                 impls.impl_declaration_id AS impl_declaration_id,
                 impls.impl_rel_path AS impl_rel_path,
                 impls.subject_rel_path AS subject_rel_path,
                 CASE WHEN impls.declaring_unit_key = ?2 THEN 'local_site' ELSE 'foreign' END AS subject_form,
                 CASE WHEN impls.declaring_unit_key = ?2 THEN
                   (SELECT count(DISTINCT member_ordinal) FROM placed
                     WHERE container_path = impls.declaring_module_path
                       AND blob_id = impls.subject_declaration_blob_id
                       AND rel_path = impls.subject_rel_path) END AS subject_member_matches,
                 CASE WHEN impls.declaring_unit_key = ?2 THEN
                   (SELECT min(member_ordinal) FROM placed
                     WHERE container_path = impls.declaring_module_path
                       AND blob_id = impls.subject_declaration_blob_id
                       AND rel_path = impls.subject_rel_path) END AS subject_member_ordinal,
                 CASE WHEN impls.declaring_unit_key = ?2 THEN impls.subject_declaration_site END AS subject_site,
                 CASE WHEN impls.declaring_unit_key <> ?2 THEN impls.declaring_unit_key END AS subject_unit_key,
                 CASE WHEN impls.declaring_unit_key <> ?2 THEN impls.declaring_module_path END AS subject_module_path,
                 CASE WHEN impls.declaring_unit_key <> ?2 THEN impls.target_kind END AS subject_kind,
                 CASE WHEN impls.declaring_unit_key <> ?2 THEN impls.target_namespace END AS subject_namespace,
                 CASE WHEN impls.declaring_unit_key <> ?2 THEN impls.declaring_name END AS subject_name,
                 CASE WHEN impls.declaring_unit_key <> ?2 THEN impls.target_origin END AS subject_origin,
                 (impls.declaring_unit_key IS NULL OR impls.declaring_module_path IS NULL
                  OR impls.target_kind IS NULL OR impls.target_namespace IS NULL
                  OR impls.declaring_name IS NULL OR impls.target_origin IS NULL) AS unnamed
            FROM $stage.inherent_impls AS impls
            LEFT JOIN impl_members
              ON impl_members.blob_id = impls.impl_blob_id AND impl_members.rel_path = impls.impl_rel_path
           WHERE impls.unit_key = ?2)"
    ));
    // The worker records the declaring unit and name form. The publisher only maps
    // the recorded own subject to its placed member. Report all construction failures.
    // If two roles place the same blob and site, they locate the same declaration.
    // The lowest member ordinal is the canonical role for that path.
    reject(
        "has no placed impl member, no recorded subject name form or no placed subject member",
        format!(
            "{subjects_sql}
             SELECT json_array(impl_rel_path, impl_site, subject_rel_path, subject_form, subject_member_matches)
               FROM subjects
              WHERE impl_member_ordinal IS NULL OR unnamed
                 OR (subject_form = 'local_site' AND subject_member_matches = 0)"
        ),
    )?;
    let mut written = 0;
    written += with_writer_insert(
        "rust_resolution_unit_summary_inherent_impls_surface",
        &[
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&[
                    "summary_id",
                    "blob_id",
                    "member_ordinal",
                    "rel_path",
                    "source_role",
                ]),
            },
            MainReadRule {
                table: "surface_ids",
                columns: Some(&["set_id", "id_space", "dense_id", "surface_ordinal"]),
            },
        ],
        || {
            Ok(conn
        .prepare_cached(&format!(
            "{subjects_sql}
             INSERT INTO main.rust_resolution_unit_summary_inherent_impls_surface(
                 summary_id, impl_member_ordinal, impl_site_surface_ordinal, impl_declaration_surface_ordinal, subject_ordinal,
                 subject_form, subject_member_ordinal, subject_site_surface_ordinal, subject_unit_key,
                 subject_module_path, subject_kind, subject_namespace, subject_name,
                 subject_origin)
             SELECT ?1, impl_member_ordinal, {impl_site}, {impl_declaration},
                    row_number() OVER (PARTITION BY impl_member_ordinal, impl_site
                        ORDER BY subject_form, subject_member_ordinal, {subject_site},
                                 subject_unit_key, subject_module_path, subject_kind,
                                 subject_namespace, subject_name, subject_origin) - 1,
                    subject_form, subject_member_ordinal, {subject_site}, subject_unit_key,
                    subject_module_path, subject_kind, subject_namespace, subject_name,
                    subject_origin
               FROM subjects",
                impl_site = placement_impl::ordinal("impl_member_ordinal", 0, "impl_site"),
                impl_declaration = placement_impl::ordinal("impl_member_ordinal", 2, "impl_declaration_id"),
                subject_site = placement_impl::ordinal("subject_member_ordinal", 0, "subject_site"),
        ))?
        .execute(params![summary_id, key])?)
        },
    )?;

    let unresolved_sql = staged::with_sources(&format!(
        ", {PLACED_MEMBERS_SQL},
        unresolved AS (
          SELECT impl_members.member_ordinal AS impl_member_ordinal, impls.impl_rel_path AS impl_rel_path,
                 impls.impl_site AS impl_site, impls.subject_name AS spelling,
                 impls.impl_declaration_id AS impl_declaration_id, impls.reason AS reason,
                 impls.target_module_path AS target_module_path
            FROM $stage.unresolved_inherent_impls AS impls
            LEFT JOIN impl_members
              ON impl_members.blob_id = impls.impl_blob_id AND impl_members.rel_path = impls.impl_rel_path
           WHERE impls.unit_key = ?2)"
    ));
    reject(
        "unresolved subject has no placed impl member",
        format!(
            "{unresolved_sql}
             SELECT json_array(impl_rel_path, impl_site, reason) FROM unresolved
              WHERE impl_member_ordinal IS NULL"
        ),
    )?;
    written += with_writer_insert(
        "rust_resolution_unit_summary_unresolved_inherent_impls_surface",
        &[
            MainReadRule {
                table: "resolution_unit_summary_members",
                columns: Some(&[
                    "summary_id",
                    "blob_id",
                    "member_ordinal",
                    "rel_path",
                    "source_role",
                ]),
            },
            MainReadRule {
                table: "surface_ids",
                columns: Some(&["set_id", "id_space", "dense_id", "surface_ordinal"]),
            },
        ],
        || {
            Ok(conn
        .prepare_cached(&format!(
            "{unresolved_sql}
             INSERT INTO main.rust_resolution_unit_summary_unresolved_inherent_impls_surface(
                 summary_id, spelling, impl_member_ordinal, impl_site_surface_ordinal, impl_declaration_surface_ordinal,
                 reason, target_module_path)
             SELECT ?1, spelling, impl_member_ordinal, {impl_site}, {impl_declaration}, reason,
                    target_module_path
               FROM unresolved",
                impl_site = placement_impl::ordinal("impl_member_ordinal", 0, "impl_site"),
                impl_declaration = placement_impl::ordinal("impl_member_ordinal", 2, "impl_declaration_id"),
        ))?
        .execute(params![summary_id, key])?)
        },
    )?;
    Ok(written)
}

// The worker's unresolved-half rows are captured before the topology's
// ON CONFLICT DO NOTHING. Use the same first row per placement/key.
const UNRESOLVED_TRAIT_ROWS_SQL: &str = "unresolved_trait_rows AS (
    SELECT *, row_number() OVER (
        PARTITION BY owner_module_path, side, spelling, impl_blob_id, impl_site, impl_rel_path, reason
        ORDER BY row_ordinal
    ) AS choice
    FROM $stage.unresolved_trait_impls WHERE unit_key = ?2
)";

/// Scope-containment joins and predicates matching a trait impl (`relation`) to
/// its innermost owning `owners` row (`sources_selected` or
/// staged source rows), shared by resolved/unresolved endpoint
/// publication and the representation differential (#14990).
const IMPL_OWNER_SCOPE_JOIN_SQL: &str = "
          JOIN source_rust_module_scopes AS scopes
            ON scopes.blob_id = relation.blob_id AND scopes.ordinal = owners.scope_ordinal
          LEFT JOIN source_rust_module_declarations AS scope_declarations
            ON scope_declarations.blob_id = scopes.blob_id
           AND scope_declarations.declaration_id = scopes.declaration_id";

const IMPL_OWNER_SCOPE_PREDICATE_SQL: &str = "owners.scope_ordinal IS NOT NULL
           AND (scopes.declaration_id IS NULL OR
                (scope_declarations.body_start_byte IS NOT NULL
                 AND scope_declarations.body_start_byte <= relation.impl_start_byte
                 AND relation.impl_end_byte <= scope_declarations.body_end_byte))
           AND NOT EXISTS(
               SELECT 1 FROM source_rust_module_scopes AS child_scopes
               JOIN source_rust_module_declarations AS child_declarations
                 ON child_declarations.blob_id = child_scopes.blob_id
                AND child_declarations.declaration_id = child_scopes.declaration_id
               WHERE child_scopes.blob_id = scopes.blob_id
                 AND child_scopes.parent_ordinal = scopes.ordinal
                 AND child_declarations.body_start_byte <= relation.impl_start_byte
                 AND relation.impl_end_byte <= child_declarations.body_end_byte)";

/// Place each named endpoint from worker products and the source relation.
/// The declaring export lookup is a separate read at the worker's recorded name.
fn resolved_trait_endpoints_sql() -> String {
    staged::with_sources(&format!(
        ", {UNRESOLVED_TRAIT_ROWS_SQL}, impl_endpoints AS (
        SELECT unit_key, impl_blob_id, impl_site, impl_rel_path, impl_declaration_id,
               'subject' AS endpoint_role, subject_declaring_crate_key AS target_crate_key,
               subject_declaring_module_path AS target_module_path,
               subject_declaring_name AS target_name,
               owner_module_path AS impl_owner_module_path
          FROM $stage.trait_impls WHERE unit_key = ?2
        UNION ALL
        SELECT unit_key, impl_blob_id, impl_site, impl_rel_path, impl_declaration_id,
               'trait', trait_declaring_crate_key, trait_declaring_module_path,
               trait_declaring_name, owner_module_path
          FROM $stage.trait_impls WHERE unit_key = ?2
        UNION ALL
        -- A subject can be named independently of its trait. Keep incomplete
        -- trait rows unresolved so reverse trait enumeration retains its gap.
        SELECT unit_key, impl_blob_id, impl_site, impl_rel_path, impl_declaration_id,
               side, declaring_crate_key, declaring_module_path, declaring_name,
               owner_module_path
          FROM unresolved_trait_rows
         WHERE choice = 1 AND side = 'subject' AND reason = 'resolved'
      ), endpoints AS (
        SELECT impls.*, owners.container_path AS owner_module_path,
               owners.blob_id AS member_blob, owners.rel_path AS member_path,
               owners.source_kind AS member_role, relation.relation_key AS source_relation_key
          FROM impl_endpoints AS impls
          JOIN resolution_trait_implementations AS relation
            ON relation.blob_id = impls.impl_blob_id AND relation.impl_site = impls.impl_site
           AND relation.side = impls.endpoint_role AND relation.terminal_spelling IS NOT NULL
          JOIN sources_selected AS owners
            ON owners.unit_key = impls.unit_key
           AND owners.blob_id = impls.impl_blob_id AND owners.rel_path = impls.impl_rel_path
           AND owners.container_path = impls.impl_owner_module_path
          {IMPL_OWNER_SCOPE_JOIN_SQL}
         WHERE {IMPL_OWNER_SCOPE_PREDICATE_SQL}
      )
      SELECT owner_module_path, member_blob, member_path, member_role, source_relation_key, endpoint_role, impl_site,
             impl_declaration_id, target_crate_key, target_module_path, target_name
        FROM endpoints
       ORDER BY owner_module_path, member_blob, member_path, member_role, source_relation_key, endpoint_role"
    ))
}

/// What another unit's live summary names at the declaring item's module and name. It reads
/// name-level columns only; `output_supplement::COLUMNS` checks that.
pub(crate) const TRAIT_ENDPOINT_NAME_SQL: &str = "SELECT identity_id
    FROM main.rust_resolution_unit_summary_exports_surface
    INDEXED BY rust_summary_decl_export_surface_endpoint
    WHERE summary_id = ?1 AND module_path = ?2 AND namespace = 'type' AND name = ?3
      AND origin = 'declaration'
    ORDER BY +identity_id
    LIMIT 1";

const BOUND_IMPL_NAME_EVIDENCE_SQL: &str = "SELECT json_array(
    json_extract(evidence.value, '$.bound_name'),count(*) OVER ())
 FROM json_each(gap.detail, '$.evidence') AS evidence
 WHERE json_extract(evidence.value, '$.side')=unresolved.side
   AND json_extract(evidence.value, '$.impl_site')=unresolved.impl_site
   AND json_extract(evidence.value, '$.impl_rel_path')=unresolved.impl_rel_path";

// The bound-name query returns its match count with the name, so a broken
// evidence key cannot silently select the first of several declarations.
fn unresolved_endpoint_spelling(reason: &str, spelling: String) -> Result<String> {
    match reason {
        "ambiguous" | "unbound_external" | "unbound_incomplete" | "resolved" => {
            return Ok(spelling);
        }
        "bound_without_declaration" => {}
        _ => {
            return Err(StoreError::corrupt(format!(
                "unknown Rust trait endpoint reason: {reason:?}"
            )));
        }
    }
    let (name, matches): (String, usize) = serde_json::from_str(&spelling).map_err(|error| {
        StoreError::corrupt(format!("invalid bound-name evidence {spelling:?}: {error}"))
    })?;
    assert_eq!(matches, 1, "impl evidence key is not unique: {spelling}");
    Ok(name)
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#11904: invalid unresolved endpoint reasons were silently discarded"
)]
fn unresolved_endpoint_reason_rejects_unknown_values() {
    for reason in [
        "ambiguous",
        "unbound_external",
        "unbound_incomplete",
        "resolved",
    ] {
        assert_eq!(
            unresolved_endpoint_spelling(reason, "Name".into()).unwrap(),
            "Name"
        );
    }
    assert!(
        unresolved_endpoint_spelling("invalid", "Name".into())
            .unwrap_err()
            .is_corrupt()
    );
}

// Export writers use identity_for_name for every declaration of this name.
// Multiple declaration sites are legitimate, but different name identities
// would indicate a producer invariant violation, not an ambiguous trait.
#[cfg(debug_assertions)]
fn assert_trait_endpoint_name_identity(
    conn: &Connection,
    summary: i64,
    module_path: &str,
    name: &str,
) -> Result<()> {
    let identities = conn
        .prepare_cached(
            "/* debug-only */ SELECT DISTINCT identity_id FROM main.rust_resolution_unit_summary_exports_surface
         WHERE summary_id=?1 AND module_path=?2 AND namespace='type' AND name=?3
           AND origin='declaration'",
        )?
        .query_map(params![summary, module_path, name], |row| {
            row.get::<_, i64>(0)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    debug_assert!(
        identities.len() <= 1,
        "trait endpoint name has inconsistent identities: summary={summary}, module={module_path:?}, name={name:?}, identities={identities:?}"
    );
    Ok(())
}

/// The same lookup in the unit's own summary, which also places the endpoint at the
/// declaring member. Only the own unit's member ordinal is ever read.
/// The sort expressions let the planner seek the name rather than walk exports
/// in identity order. Equal identities use the same smallest member in either
/// planner statistics state.
#[cfg(test)]
pub(super) const OWN_TRAIT_ENDPOINT_NAME_SQL: &str =
    "SELECT identity_id, declaration_member_ordinal
    FROM main.rust_resolution_unit_summary_exports_surface
    INDEXED BY rust_summary_decl_export_surface_endpoint
    WHERE summary_id = ?1 AND module_path = ?2 AND namespace = 'type' AND name = ?3
      AND origin = 'declaration'
    ORDER BY +identity_id, declaration_member_ordinal
    LIMIT 1";

pub(crate) fn staged_own_trait_endpoint_name_sql() -> String {
    staged::sql(
        "SELECT declaration_blob_id FROM $stage.exports INDEXED BY rust_summary_stage_exports_endpoint
         WHERE unit_key=?1 AND module_path=?2 AND namespace='type' AND name=?3 AND origin='declaration'",
    )
}

/// Resolve an own declaration from the same staged exports and placements the
/// writer will publish. Select each declaration's preferred member first, then
/// take the minimum, matching the writer's member and endpoint ordering.
fn staged_own_trait_endpoint_name(
    conn: &Connection,
    unit: &UnitInputs,
    members_by_blob: &HashMap<i64, Vec<usize>>,
    placements: &HashSet<(usize, &str)>,
    identities: &RustSummaryIdentities,
    module_path: &str,
    name: &str,
) -> Result<Option<(i64, Option<usize>)>> {
    let mut statement = conn.prepare_cached(&staged_own_trait_endpoint_name_sql())?;
    let mut rows = statement.query(params![unit.unit_key.as_slice(), module_path, name])?;
    let mut selected: Option<Option<usize>> = None;
    let placement_path = if module_path == "crate" {
        ""
    } else {
        module_path
    };
    while let Some(row) = rows.next()? {
        let blob: Option<i64> = row.get(0)?;
        let chosen = blob
            .and_then(|blob| members_by_blob.get(&blob))
            .and_then(|candidates| {
                candidates.iter().copied().min_by_key(|&ordinal| {
                    let member = &unit.members[ordinal];
                    (
                        !placements.contains(&(ordinal, placement_path)),
                        member.rel_path.as_str(),
                        member.source_role.as_str(),
                        ordinal,
                    )
                })
            });
        selected = Some(selected.map_or(chosen, |previous| previous.min(chosen)));
    }
    let Some(member) = selected else {
        return Ok(None);
    };
    Ok(identities
        .get("type")
        .and_then(|names| names.get(name))
        .copied()
        .map(|identity| (identity, member)))
}

fn unresolved_trait_endpoints_sql() -> String {
    // unresolved_spelling is the SEEK spelling: the bound target name when a route
    // bound the endpoint, otherwise the source terminal spelling. IMPL_GAPS_SQL in
    // rust_crate_derivation.rs persists binding.target_name as detail.bound_name.
    // Keep the staged row's source spelling for the relation join below.
    staged::with_sources(&format!(
        ", {UNRESOLVED_TRAIT_ROWS_SQL}, impl_placements AS (
        SELECT owners.container_path AS owner_module_path, owners.blob_id AS member_blob,
               owners.rel_path AS member_path, owners.source_kind AS member_role,
               relation.relation_key, unresolved.side, unresolved.impl_site,
               unresolved.impl_declaration_id,
               CASE WHEN unresolved.reason='bound_without_declaration' THEN
                 -- Seek this subject's selected gap row by (unit, kind, subject)
                -- instead of ranking the unit's whole gap inventory. The chosen
                -- row is the first by (priority, row_ordinal): discovery before
                -- derived, then capture order, which is exactly GAPS' choice = 1.
                (SELECT ({BOUND_IMPL_NAME_EVIDENCE_SQL})
                  FROM (SELECT detail FROM (
                          SELECT detail, 0 AS priority, row_ordinal FROM $stage.discovery_gaps
                           WHERE unit_key = ?2 AND gap_kind = 'unresolved_trait_impl'
                             AND subject = unresolved.owner_module_path || '::' || unresolved.spelling
                          UNION ALL
                          SELECT detail, 1, row_ordinal FROM $stage.gaps
                           WHERE unit_key = ?2 AND gap_kind = 'unresolved_trait_impl'
                             AND subject = unresolved.owner_module_path || '::' || unresolved.spelling)
                        ORDER BY priority, row_ordinal LIMIT 1) AS gap)
               ELSE unresolved.spelling END AS spelling, unresolved.reason,
               unresolved.target_module_path
        FROM unresolved_trait_rows AS unresolved
        JOIN resolution_trait_implementations AS relation
          ON relation.blob_id = unresolved.impl_blob_id
         AND relation.impl_site = unresolved.impl_site AND relation.side = unresolved.side
         AND relation.terminal_spelling = unresolved.spelling
        JOIN sources_selected AS owners
          ON owners.unit_key = unresolved.unit_key
         AND owners.blob_id = unresolved.impl_blob_id
         AND owners.rel_path = unresolved.impl_rel_path
         AND owners.container_path = unresolved.owner_module_path
        {IMPL_OWNER_SCOPE_JOIN_SQL}
       WHERE unresolved.choice = 1
         AND (unresolved.side = 'trait' OR unresolved.reason != 'resolved')
         AND {IMPL_OWNER_SCOPE_PREDICATE_SQL}
      )
      SELECT owner_module_path, member_blob, member_path, member_role, relation_key, side, impl_site,
             impl_declaration_id, spelling, reason, target_module_path
        FROM impl_placements
       ORDER BY owner_module_path, member_blob, member_path, member_role, relation_key, side"
    ))
}

fn derive_rust_trait_endpoints(
    conn: &Connection,
    unit: &UnitInputs,
    dependencies: &[ConsumedDependency],
    reader: &mut impl RustDeriveReader,
    identities: &RustSummaryIdentities,
    spool: &mut staged::SummarySpool<'_>,
) -> Result<()> {
    use rusqlite::types::Value;
    let member_ordinals = super::unit_summaries::member_ordinals(&unit.members);
    let mut members_by_blob: HashMap<i64, Vec<usize>> = HashMap::new();
    for (ordinal, member) in unit.members.iter().enumerate() {
        members_by_blob
            .entry(member.blob_id)
            .or_default()
            .push(ordinal);
    }
    let placements: HashSet<(usize, &str)> = unit
        .placements
        .iter()
        .map(|placement| (placement.member_ordinal, placement.container_path.as_str()))
        .collect();
    let dependency_ordinals = super::unit_summaries::dependency_ordinals(dependencies);
    let mut local_names = HashMap::new();
    let mut statement = conn.prepare_cached(&resolved_trait_endpoints_sql())?;
    let mut rows = statement.query(params![unit.unit_id, unit.unit_key.as_slice()])?;
    spool.append("summary_trait_endpoints", std::iter::from_fn(|| loop {
        let row = match rows.next() {
            Ok(Some(row)) => row,
            Ok(None) => return None,
            Err(error) => return Some(Err(error.into())),
        };
        let result = (|| -> Result<Option<Vec<Value>>> {
            let owner: String = row.get(0)?;
            let blob: i64 = row.get(1)?;
            let path: String = row.get(2)?;
            let source_role: String = row.get(3)?;
            let Some(&member) = member_ordinals.get(&(blob, path.as_str(), source_role.as_str())) else { return Ok(None) };
            let member = member as i64;
            let relation: i64 = row.get(4)?;
            let role: String = row.get(5)?;
            let site: u32 = row.get(6)?;
            let declaration: Option<u32> = row.get(7)?;
            let target_key = row.get::<_, Option<Vec<u8>>>(8)?.map(digest_from_row).transpose()?;
            let target_module: Option<String> = row.get(9)?;
            let target_name: Option<String> = row.get(10)?;
            let found = match (target_key, &target_module, &target_name) {
                (Some(key), Some(module), Some(name)) if key == unit.unit_key => {
                    let key = (module.clone(), name.clone());
                    if let Some(found) = local_names.get(&key) {
                        *found
                    } else {
                        let found = staged_own_trait_endpoint_name(conn, unit, &members_by_blob, &placements, identities, module, name)?;
                        local_names.insert(key, found);
                        found
                    }
                }
                (Some(key), Some(module), Some(name)) => {
                    let found = match reader.fetch(key)? {
                        Some(summary) => {
                            #[cfg(debug_assertions)]
                            assert_trait_endpoint_name_identity(conn, summary, module, name)?;
                            conn.prepare_cached(TRAIT_ENDPOINT_NAME_SQL)?
                                .query_row(params![summary, module, name], |row| Ok((row.get(0)?, None)))
                                .optional()?
                        }
                        None => None,
                    };
                    reader.note(key, if found.is_some() { ReadKind::TraitEndpoint } else { ReadKind::Absence });
                    found
                }
                _ => None,
            };
            let optional_int = |value: Option<i64>| value.map(Value::Integer).unwrap_or(Value::Null);
            let optional_text = |value: Option<String>| value.map(Value::Text).unwrap_or(Value::Null);
            let mut values = vec![
                Value::Integer(member), Value::Text(owner), Value::Integer(relation), Value::Text(role.clone()),
                Value::Text(if found.is_some() { "resolved" } else { "unresolved" }.to_owned()),
                Value::Integer(i64::from(site)), optional_int(declaration.map(i64::from)),
            ];
            if let Some((identity, target_member)) = found {
                let key = target_key.expect("a named endpoint has a declaring unit");
                let module = target_module.expect("a named endpoint has a declaring module");
                let local_member = if key == unit.unit_key {
                    target_member.map(|member| member as i64)
                } else {
                    None
                };
                let dependency = if key == unit.unit_key { None } else { dependency_ordinals.get(&key).map(|n| *n as i64) };
                values.extend([
                    Value::Blob(key.to_vec()), Value::Text(module), Value::Integer(identity),
                    optional_int(local_member), optional_int(dependency), Value::Null, Value::Null, Value::Integer(0),
                ]);
            } else {
                let spelling = target_name.ok_or_else(|| StoreError::corrupt(format!(
                    "{}: Rust {role} endpoint has no spelling: relation={relation}, site={site}, target={target_key:?}::{target_module:?}", unit.label
                )))?;
                values.extend([
                    Value::Null, optional_text(target_module), Value::Null, Value::Null, Value::Null,
                    Value::Text(spelling), Value::Text("bound_without_declaration".to_owned()), Value::Integer(1),
                ]);
            }
            Ok(Some(values))
        })();
        match result {
            Ok(Some(row)) => return Some(Ok(row)),
            Ok(None) => continue,
            Err(error) => return Some(Err(error)),
        }
    }))?;
    drop(rows);
    drop(statement);
    let mut statement = conn.prepare_cached(&unresolved_trait_endpoints_sql())?;
    let mut rows = statement.query(params![unit.unit_id, unit.unit_key.as_slice()])?;
    spool.append(
        "summary_trait_endpoints",
        std::iter::from_fn(|| {
            loop {
                let row = match rows.next() {
                    Ok(Some(row)) => row,
                    Ok(None) => return None,
                    Err(error) => return Some(Err(error.into())),
                };
                let result = (|| -> Result<Option<Vec<Value>>> {
                    let blob: i64 = row.get(1)?;
                    let path: String = row.get(2)?;
                    let source_role: String = row.get(3)?;
                    let Some(&member) =
                        member_ordinals.get(&(blob, path.as_str(), source_role.as_str()))
                    else {
                        return Ok(None);
                    };
                    let reason: String = row.get(9)?;
                    let spelling = unresolved_endpoint_spelling(&reason, row.get(8)?)?;
                    Ok(Some(vec![
                        Value::Integer(member as i64),
                        Value::Text(row.get(0)?),
                        Value::Integer(row.get(4)?),
                        Value::Text(row.get(5)?),
                        Value::Text("unresolved".to_owned()),
                        Value::Integer(row.get(6)?),
                        row.get::<_, Option<i64>>(7)?
                            .map(Value::Integer)
                            .unwrap_or(Value::Null),
                        Value::Null,
                        row.get::<_, Option<String>>(10)?
                            .map(Value::Text)
                            .unwrap_or(Value::Null),
                        Value::Null,
                        Value::Null,
                        Value::Null,
                        Value::Text(spelling),
                        Value::Text(reason),
                        Value::Integer(0),
                    ]))
                })();
                match result {
                    Ok(Some(row)) => return Some(Ok(row)),
                    Ok(None) => continue,
                    Err(error) => return Some(Err(error)),
                }
            }
        }),
    )?;
    Ok(())
}

fn write_rust_trait_endpoints(
    conn: &Connection,
    summary_id: i64,
    spool: Option<&staged::owned::OwnedRows>,
) -> Result<usize> {
    let insert_sql = format!(
        "INSERT INTO rust_resolution_unit_summary_trait_endpoints_surface(
             summary_id, member_ordinal, owner_module_path, relation_surface_ordinal,
             endpoint_role, endpoint_state, impl_site_surface_ordinal, impl_declaration_surface_ordinal,
             target_unit_key, target_module_path, target_identity_id,
             local_target_member_ordinal, dependency_ordinal, unresolved_spelling, unresolved_reason)
         VALUES(?1,?2,?3,{relation},?5,?6,{site},{declaration},?9,?10,?11,?12,?13,?14,?15)",
        relation = placement_impl::ordinal("?2", 1, "?4"),
        site = placement_impl::ordinal("?2", 0, "?7"),
        declaration = placement_impl::ordinal("?2", 2, "?8"),
    );
    let mut insert = with_writer_insert(
        "rust_resolution_unit_summary_trait_endpoints_surface",
        &[
            MainReadRule {
                table: "rust_resolution_unit_summary_trait_endpoints_surface",
                columns: Some(&[
                    "summary_id",
                    "member_ordinal",
                    "owner_module_path",
                    "relation_surface_ordinal",
                    "endpoint_role",
                ]),
            },
            MainReadRule {
                table: "surface_ids",
                columns: Some(&["set_id", "id_space", "dense_id", "surface_ordinal"]),
            },
        ],
        || Ok(conn.prepare_cached(&insert_sql)?),
    )?;
    let mut insert_unnamed = with_writer_insert(
        "rust_resolution_unit_summary_trait_endpoints_surface",
        &[
            MainReadRule {
                table: "rust_resolution_unit_summary_trait_endpoints_surface",
                columns: Some(&[
                    "summary_id",
                    "member_ordinal",
                    "owner_module_path",
                    "relation_surface_ordinal",
                    "endpoint_role",
                ]),
            },
            MainReadRule {
                table: "surface_ids",
                columns: Some(&["set_id", "id_space", "dense_id", "surface_ordinal"]),
            },
        ],
        || {
            Ok(conn.prepare_cached(&format!(
        "{insert_sql} ON CONFLICT(summary_id,member_ordinal,owner_module_path,relation_surface_ordinal,endpoint_role) DO NOTHING"
    ))?)
        },
    )?;
    let mut written = 0;
    if let Some(spool) = spool {
        spool.visit("summary_trait_endpoints", 15, |rows, _| {
            for row in rows {
                let statement = match row[14] {
                    rusqlite::types::Value::Integer(0) => &mut insert,
                    rusqlite::types::Value::Integer(1) => &mut insert_unnamed,
                    _ => unreachable!("derived trait endpoint conflict policy"),
                };
                with_writer_insert(
                    "rust_resolution_unit_summary_trait_endpoints_surface",
                    &[
                        MainReadRule {
                            table: "rust_resolution_unit_summary_trait_endpoints_surface",
                            columns: Some(&[
                                "summary_id",
                                "member_ordinal",
                                "owner_module_path",
                                "relation_surface_ordinal",
                                "endpoint_role",
                            ]),
                        },
                        MainReadRule {
                            table: "surface_ids",
                            columns: Some(&["set_id", "id_space", "dense_id", "surface_ordinal"]),
                        },
                    ],
                    || {
                        Ok(statement.execute(params![
                            summary_id, &row[0], &row[1], &row[2], &row[3], &row[4], &row[5],
                            &row[6], &row[7], &row[8], &row[9], &row[10], &row[11], &row[12],
                            &row[13]
                        ])?)
                    },
                )?;
                written += 1;
            }
            Ok(())
        })?;
    }
    Ok(written)
}

#[derive(Debug, PartialEq, Eq)]
struct ExportTargetIdentity {
    identity_id: i64,
    identity_digest: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
struct ExportTargetCandidate {
    target_unit_key: [u8; 32],
    target_module_path: String,
    target_name: String,
    identity: ExportTargetIdentity,
    // The consumed first hop can differ from the canonical target's unit.
    dependency_ordinal: Option<usize>,
}

impl RustUnitSummaries {
    fn imports(
        &self,
        conn: &Connection,
        _pass_unit_id: i64,
        unit: &UnitInputs,
        dependency_ordinals: &HashMap<[u8; 32], usize>,
        dependency_keys_by_extern: &HashMap<String, [u8; 32]>,
    ) -> Result<Vec<UnitImport>> {
        struct Pending {
            blob_id: i64,
            import_id: i64,
            alias: Option<String>,
            identifier: Option<String>,
            rel_path: String,
            segments: Vec<String>,
        }
        let mut target_keys: HashMap<(i64, i64), HashSet<[u8; 32]>> = HashMap::new();
        let mut target_statement = conn.prepare_cached(&staged::sql(IMPORT_TARGET_KEYS_SQL))?;
        let mut target_rows = target_statement.query([unit.unit_key.as_slice()])?;
        while let Some(row) = target_rows.next()? {
            let binder = (row.get::<_, i64>(0)?, row.get::<_, i64>(1)?);
            let key = digest_from_row(row.get::<_, Vec<u8>>(2)?)?;
            target_keys.entry(binder).or_default().insert(key);
        }
        let mut imports = Vec::new();
        let mut statement = conn.prepare_cached(&staged::with_sources(IMPORTS_SQL))?;
        let mut rows = statement.query(params![unit.unit_id, unit.unit_key.as_slice()])?;
        let mut current: Option<Pending> = None;
        let mut finish = |pending: Option<Pending>| -> Result<()> {
            let Some(pending) = pending else {
                return Ok(());
            };
            let mut segments = pending.segments;
            if segments.is_empty()
                && let Some(identifier) = pending.identifier.as_deref()
            {
                segments.push(identifier.to_owned());
            }
            if segments.is_empty() {
                return Err(StoreError::corrupt(format!(
                    "{}: Rust import {} at {} has no structured source path",
                    unit.label, pending.import_id, pending.rel_path
                )));
            }
            let spelling = segments.join("::");
            let root = segments[0].as_str();
            let retained_keys = target_keys.get(&(pending.blob_id, pending.import_id));
            let is_local = matches!(root, "crate" | "self" | "super")
                || retained_keys.is_some_and(|keys| keys.contains(&unit.unit_key));
            if is_local {
                return Ok(());
            }
            let direct_key = dependency_keys_by_extern.get(root).copied();
            let target_key = retained_keys
                .filter(|keys| keys.len() == 1)
                .and_then(|keys| keys.iter().next().copied());
            let dependency_key = direct_key.or(target_key);
            let dependency_ordinal =
                dependency_key.and_then(|key| dependency_ordinals.get(&key).copied());
            let blank = pending.alias.as_deref() == Some("_");
            let state = if blank {
                "blank"
            } else if dependency_ordinal.is_some() {
                "resolved"
            } else {
                "unresolved"
            };
            imports.push(UnitImport {
                blob_id: pending.blob_id,
                import_id: UnitCoordinate::Dense(pending.import_id),
                // Rust has no Go-style package definition key. The source import
                // declaration id is its blob-local binding key.
                kind: if blank { "blank" } else { "named" },
                definition_key: Some(UnitCoordinate::Dense(pending.import_id)),
                spelling,
                dependency_ordinal,
                state,
            });
            Ok(())
        };
        while let Some(row) = rows.next()? {
            let key = (row.get::<_, i64>(0)?, row.get::<_, i64>(1)?);
            if current
                .as_ref()
                .is_none_or(|pending| (pending.blob_id, pending.import_id) != key)
            {
                finish(current.take())?;
                current = Some(Pending {
                    blob_id: key.0,
                    import_id: key.1,
                    alias: row.get(2)?,
                    identifier: row.get(3)?,
                    rel_path: row.get(4)?,
                    segments: Vec::new(),
                });
            }
            if let Some(segment) = row.get::<_, Option<String>>(6)? {
                current
                    .as_mut()
                    .expect("the current import owns its source path segment")
                    .segments
                    .push(segment);
            }
        }
        finish(current.take())?;
        Ok(imports)
    }
}

pub(super) fn declare_configuration_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    manifest: &str,
    directory: &str,
    inputs: &mut Vec<UnitInputFile>,
) -> Result<()> {
    use std::path::Path;
    let selected = |path: &Path| -> Result<InputFileValue> {
        let path = super::rust_crates::stable_path(path);
        let oid: Option<String> = conn
            .prepare_cached(
                "SELECT blob_oid FROM workspace_file_versions WHERE workspace_id=?1 AND lang='rust'
             AND generation=?2 AND rel_path=?3 AND COALESCE(file_present,1)=1 AND valid_from<=?4
             AND (valid_until IS NULL OR ?4<valid_until)",
            )?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    path,
                    snapshot.revision
                ],
                |row| row.get(0),
            )
            .optional()?;
        Ok(oid.map_or(InputFileValue::Absent, InputFileValue::NoFactsOid))
    };
    let mut paths = BTreeSet::new();
    let own = Path::new(manifest);
    if own.file_name().is_some_and(|name| name == "Cargo.toml") {
        inputs.push(UnitInputFile {
            role: UnitSummaryInputRole::OwnManifest,
            rel_path: manifest.to_owned(),
            value: selected(own)?,
        });
    }
    paths.extend(
        own.parent()
            .into_iter()
            .flat_map(Path::ancestors)
            .map(|parent| parent.join("Cargo.toml")),
    );
    paths.extend(
        Path::new(directory)
            .ancestors()
            .map(|parent| parent.join("Cargo.toml")),
    );
    paths.remove(own);
    for path in paths {
        inputs.push(UnitInputFile {
            role: UnitSummaryInputRole::WorkspaceManifest,
            rel_path: super::rust_crates::stable_path(&path),
            value: selected(&path)?,
        });
    }
    for (legacy, modern) in
        brokk_bifrost_rust::cargo_config::RustCargoConfiguration::candidate_paths(Path::new(
            directory,
        ))
    {
        let value = selected(&legacy)?;
        let absent = matches!(value, InputFileValue::Absent);
        inputs.push(UnitInputFile {
            role: UnitSummaryInputRole::CargoConfig,
            rel_path: super::rust_crates::stable_path(&legacy),
            value,
        });
        if absent {
            inputs.push(UnitInputFile {
                role: UnitSummaryInputRole::CargoConfig,
                rel_path: super::rust_crates::stable_path(&modern),
                value: selected(&modern)?,
            });
        }
    }
    Ok(())
}

fn identity_for_name(
    conn: &Connection,
    namespace: &str,
    name: &str,
) -> Result<Option<(i64, [u8; 32])>> {
    let namespace = rust_namespace_code(namespace)?;
    let row = conn
        .prepare_cached(
            "SELECT id, identity_digest FROM main.resolution_identities
             WHERE semantic_language = ?1 AND namespace = ?2 AND spelling = ?3",
        )?
        .query_row(
            params![
                language_code(crate::analyzer::Language::Rust),
                namespace,
                name
            ],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    row.map(|(id, digest)| Ok((id, digest_from_row(digest)?)))
        .transpose()
}

fn rust_namespace_code(namespace: &str) -> Result<i64> {
    let namespace = match namespace {
        "type" => ResolutionNamespace::Type,
        "value" => ResolutionNamespace::Value,
        "macro" => ResolutionNamespace::Macro,
        other => {
            return Err(StoreError::corrupt(format!(
                "Rust crate export has unsupported namespace {other:?}"
            )));
        }
    };
    Ok(namespace_code(namespace))
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#12913: kind-only gap reads must retain corruption checks and completeness"
)]
fn rust_gap_kinds_preserve_completeness_and_unknown_kind_errors() {
    for kind in [
        "unit_summary_unavailable",
        "unresolved_import",
        "unresolved_reexport",
        "open_export_inventory",
        "unresolved_visibility",
    ] {
        assert!(incomplete_gap_reason(kind).is_some(), "{kind}");
    }
    for kind in ["unknown_activation", "external_dependency"] {
        assert!(incomplete_gap_reason(rust_gap_kind(kind).unwrap()).is_none());
    }
    let error = rust_gap_kind("unknown_kind").unwrap_err().to_string();
    assert!(
        error.contains("Rust crate topology has unknown gap kind \"unknown_kind\""),
        "{error}"
    );
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum UnitGapReason {
    UnitSummaryUnavailable,
    UnresolvedImport,
    UnresolvedReexport,
    OpenExportInventory,
    UnresolvedVisibility,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum DependencyUnavailability {
    #[allow(
        dead_code,
        reason = "unavailable dependencies are conservatively unsettled"
    )]
    Absent,
    Unsettled,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum UnitIncompletenessReason {
    InventoryIncomplete,
    Gap(UnitGapReason),
    DependencyUnavailable(DependencyUnavailability),
    ExportWalkFailed,
    UnresolvedImport,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct UnitCompleteness(pub(super) BTreeSet<UnitIncompletenessReason>);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct UnitAttemptEvidence {
    pub(super) operational: bool,
    pub(super) causes: Vec<&'static str>,
}

impl UnitIncompletenessReason {
    pub(super) fn blocking_reason(&self) -> Option<&'static str> {
        match self {
            Self::InventoryIncomplete => Some("inventory_incomplete"),
            Self::DependencyUnavailable(_) => Some("dependency_unavailable"),
            Self::Gap(UnitGapReason::UnitSummaryUnavailable) => Some("unit_summary_unavailable"),
            Self::Gap(
                UnitGapReason::UnresolvedImport
                | UnitGapReason::UnresolvedReexport
                | UnitGapReason::OpenExportInventory
                | UnitGapReason::UnresolvedVisibility,
            )
            | Self::ExportWalkFailed
            | Self::UnresolvedImport => None,
        }
    }
}

impl UnitCompleteness {
    pub(super) fn is_complete(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn attestation_blocker(
        &self,
        evidence: &UnitAttemptEvidence,
    ) -> Option<&'static str> {
        self.0
            .iter()
            .find_map(UnitIncompletenessReason::blocking_reason)
            .or_else(|| {
                evidence
                    .operational
                    .then(|| evidence.causes.first().copied().unwrap_or("operational"))
            })
    }
}

fn incomplete_gap_reason(kind: &str) -> Option<UnitGapReason> {
    match kind {
        "unit_summary_unavailable" => Some(UnitGapReason::UnitSummaryUnavailable),
        "unresolved_import" => Some(UnitGapReason::UnresolvedImport),
        "unresolved_reexport" => Some(UnitGapReason::UnresolvedReexport),
        "open_export_inventory" => Some(UnitGapReason::OpenExportInventory),
        "unresolved_visibility" => Some(UnitGapReason::UnresolvedVisibility),
        _ => None,
    }
}

fn rust_gap_kind(kind: &str) -> Result<&'static str> {
    match kind {
        "external_dependency" => Ok("external_dependency"),
        "dev_dependency_cycle_edge_dropped" => Ok("dev_dependency_cycle_edge_dropped"),
        "unsupported_manifest" => Ok("unsupported_manifest"),
        "inactive_placement" => Ok("inactive_placement"),
        "unknown_activation" => Ok("unknown_activation"),
        "unplaced_module" => Ok("unplaced_module"),
        "duplicate_placement" => Ok("duplicate_placement"),
        "unresolved_import" => Ok("unresolved_import"),
        "unresolved_reexport" => Ok("unresolved_reexport"),
        "open_export_inventory" => Ok("open_export_inventory"),
        "unresolved_visibility" => Ok("unresolved_visibility"),
        "unresolved_trait_impl" => Ok("unresolved_trait_impl"),
        other => Err(StoreError::corrupt(format!(
            "Rust crate topology has unknown gap kind {other:?}"
        ))),
    }
}

#[cfg(any(test, feature = "test-support"))]
static PATH_PROBE_OVERRIDE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_path_probe_for_test(value: Option<String>) {
    *PATH_PROBE_OVERRIDE
        .lock()
        .expect("path probe override lock") = value;
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn declared_input_key_for_test(name: &str, unit: &[u8; 32]) -> [u8; 32] {
    read_key(name, Some(&lower_hex_string(unit)))
}

fn read_key(name: &str, key: Option<&str>) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-unit-summary-read-key:v1");
    hash.field("name", name.as_bytes());
    if let Some(key) = key {
        hash.field("key", key.as_bytes());
    }
    hash.finish()
}

fn value_digest(kind: &str, value: &[u8]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-rust-unit-summary-input:v1");
    hash.field("kind", kind.as_bytes());
    hash.field("value", value);
    hash.finish()
}

fn external_unit_key(extern_name: &str) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-rust-external-unit:v1");
    hash.field("extern-name", extern_name.as_bytes());
    hash.finish()
}

/// The synthetic unit key a Rust external dependency gets, exposed so a glob
/// route can be told apart from a workspace unit without a stored lookup.
pub(crate) fn rust_external_unit_key(extern_name: &str) -> [u8; 32] {
    external_unit_key(extern_name)
}

fn standard_unit_key(name: &str) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-rust-standard-unit:v1");
    hash.field("crate-name", name.as_bytes());
    hash.finish()
}

// This producer consumes external names and routes. Lockfile/artifact versions
// and external feature activation belong to dependency evidence/pack activation.
fn external_dependency_digest(
    extern_name: &str,
    dependency_kind: &str,
    producer_epoch: &str,
) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-rust-external-dependency:v1");
    hash.field("extern-name", extern_name.as_bytes());
    hash.field("dependency-kind", dependency_kind.as_bytes());
    hash.field("producer-epoch", producer_epoch.as_bytes());
    hash.finish()
}

// This boundary copies the source-selected prelude label without reading selected
// sysroot declarations. Semantic dependency activation records toolchain selection.
fn standard_dependency_digest(name: &str, producer_epoch: &str) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"bifrost-rust-standard-dependency:v1");
    hash.field("crate-name", name.as_bytes());
    hash.field("producer-epoch", producer_epoch.as_bytes());
    hash.finish()
}

fn digest_from_row(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|bytes: Vec<u8>| StoreError::corrupt(format!("digest is {} bytes", bytes.len())))
}

fn check_rust_summary_selection(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
    let selected: Option<i64> = conn
        .prepare_cached(
            "SELECT revision FROM temp.selected_workspace_revisions
         WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2",
        )?
        .query_row(
            params![snapshot.workspace_id.0, snapshot.generation.0],
            |row| row.get(0),
        )
        .optional()?;
    if selected != Some(snapshot.revision) {
        return Err(StoreError::stale_generation(format!(
            "Rust workspace selection differs from snapshot {snapshot:?}: selected {selected:?}"
        )));
    }
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustPublicationDigestComparison {
    pub actual_output_supplement: [u8; 32],
    pub oracle_output_supplement: [u8; 32],
    pub actual_interface: [u8; 32],
    pub oracle_interface: [u8; 32],
    pub persisted_output_digest: [u8; 32],
    pub persisted_interface_digest: [u8; 32],
}

impl AnalyzerStore {
    /// Computes both production (`PUBLICATION_DIGESTS_SQL`) and canonical
    /// independent-projection oracle digests for `summary_id`, alongside the
    /// digests persisted on `resolution_unit_summaries` (#14175).
    #[cfg(any(test, feature = "test-support"))]
    #[expect(
        clippy::disallowed_methods,
        reason = "#14175: test-only oracle verification of persisted Rust summary digests"
    )]
    pub fn rust_publication_digest_oracle_comparison(
        &self,
        summary_id: i64,
    ) -> Result<RustPublicationDigestComparison> {
        let conn = self.read_conn()?;
        let (persisted_output, persisted_interface): (Vec<u8>, Vec<u8>) = conn
            .prepare_cached(
                "SELECT output_digest, interface_digest
                 FROM resolution_unit_summaries
                 WHERE summary_id = ?1 AND lang = 'rust'",
            )?
            .query_row([summary_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let actual = structural_output::digests(&conn, summary_id, self.retention_budget())?;
        let oracle = structural_output::oracle::digests(&conn, summary_id)?;
        Ok(RustPublicationDigestComparison {
            actual_output_supplement: actual.output_supplement,
            oracle_output_supplement: oracle.output_supplement,
            actual_interface: actual.interface,
            oracle_interface: oracle.interface,
            persisted_output_digest: digest_from_row(persisted_output)?,
            persisted_interface_digest: digest_from_row(persisted_interface)?,
        })
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_summary_binding_completeness_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<Vec<RustSummaryBindingCompletenessRow>> {
        if rel_paths.is_empty() {
            return Ok(Vec::new());
        }
        let requested_paths = serde_json::to_string(rel_paths).map_err(|error| {
            StoreError::corrupt(format!(
                "Rust binding-completeness paths serialize: {error}"
            ))
        })?;
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        conn.execute_batch(RUST_IMPORT_GRAPH_MEMBER_SELECTION_SQL)?;
        let tx = conn.transaction()?;
        let Some(snapshot) = super::selected_rust_snapshot(&tx)? else {
            return Ok(Vec::new());
        };
        let roster = super::rust_roster_state(&tx, &snapshot)?;
        if roster == super::RustRosterState::Unpublished {
            return Ok(Vec::new());
        }
        let mut statement = tx.prepare_cached(RUST_SUMMARY_BINDING_COMPLETENESS_SQL)?;
        let mut rows = statement
            .query_map([requested_paths], |row| {
                Ok(RustSummaryBindingCompletenessRow {
                    summary_id: row.get(0)?,
                    rel_path: row.get(1)?,
                    package_components: row.get(2)?,
                    root_components: row.get(3)?,
                    complete: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        if roster == super::RustRosterState::PublishedIncomplete {
            let failure_scopes = super::rust_roster_failure_scopes(&tx, &snapshot)?;
            for row in &mut rows {
                if super::rust_roster_failure_scopes_affect_path(
                    &failure_scopes,
                    Some(&row.rel_path),
                ) {
                    row.complete = false;
                }
            }
        }
        // Inline/include placements can repeat the same file-level context.
        rows.sort_unstable();
        rows.dedup();
        tx.commit()?;
        Ok(rows)
    }

    /// Read the longest certified input prefix and its surfaces from one selection.
    #[doc(hidden)]
    pub fn rust_summary_binding_prefix_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<(usize, Vec<RustSummaryBindingSurfaceRow>)>> {
        if rel_paths.is_empty() {
            return Ok(RustBindingRead::Ready((0, Vec::new())));
        }
        self.with_rust_binding_selection(snapshots, |conn| {
            let RustBindingRead::Ready(prefix) =
                Self::binding_certified_prefix_on(conn, rel_paths)?
            else {
                return Ok(RustBindingRead::NotPrepared);
            };
            let surfaces = Self::binding_prefix_surfaces_on(conn, &rel_paths[..prefix])?;
            Ok(RustBindingRead::Ready((prefix, surfaces)))
        })
    }

    /// Read the individually certified paths and their surfaces in one snapshot.
    #[doc(hidden)]
    pub fn rust_summary_certified_binding_surfaces(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<(Vec<String>, Vec<RustSummaryBindingSurfaceRow>)>> {
        if rel_paths.is_empty() {
            return Ok(RustBindingRead::Ready((Vec::new(), Vec::new())));
        }
        self.with_rust_binding_selection(snapshots, |conn| {
            let RustBindingRead::Ready(certified) =
                Self::binding_certified_paths_on(conn, rel_paths)?
            else {
                return Ok(RustBindingRead::NotPrepared);
            };
            let mut seen = HashSet::new();
            let paths = rel_paths
                .iter()
                .filter(|path| certified.contains(*path) && seen.insert((*path).clone()))
                .cloned()
                .collect::<Vec<_>>();
            let surfaces = Self::binding_surface_rows_on(conn, &paths)?;
            Ok(RustBindingRead::Ready((paths, surfaces)))
        })
    }

    /// Read surfaces only if every requested path has a complete certificate.
    #[doc(hidden)]
    pub fn rust_summary_complete_binding_surfaces(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<Option<Vec<RustSummaryBindingSurfaceRow>>>> {
        if rel_paths.is_empty() {
            return Ok(RustBindingRead::Ready(Some(Vec::new())));
        }
        self.with_rust_binding_selection(snapshots, |conn| {
            let RustBindingRead::Ready(prefix) =
                Self::binding_certified_prefix_on(conn, rel_paths)?
            else {
                return Ok(RustBindingRead::NotPrepared);
            };
            if prefix != rel_paths.len() {
                return Ok(RustBindingRead::Ready(None));
            }
            Self::binding_prefix_surfaces_on(conn, rel_paths)
                .map(|rows| RustBindingRead::Ready(Some(rows)))
        })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: reviewed existing selected binding reads in one transaction"
    )]
    fn with_rust_binding_selection<T>(
        &self,
        snapshots: &WorkspaceSnapshots,
        read: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        conn.execute_batch(RUST_IMPORT_GRAPH_MEMBER_SELECTION_SQL)?;
        let tx = conn.transaction()?;
        let answer = read(&tx)?;
        tx.commit()?;
        Ok(answer)
    }

    fn binding_certified_prefix_on(
        conn: &Connection,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<usize>> {
        #[cfg(any(test, feature = "test-support"))]
        BINDING_PREFIX_READS.with(|count| {
            let (complete, surfaces) = count.get();
            count.set((complete + 1, surfaces));
        });
        let RustBindingRead::Ready(certified) = Self::binding_certified_paths_on(conn, rel_paths)?
        else {
            return Ok(RustBindingRead::NotPrepared);
        };
        Ok(RustBindingRead::Ready(
            rel_paths
                .iter()
                .take_while(|path| certified.contains(*path))
                .count(),
        ))
    }

    fn binding_certified_paths_on(
        conn: &Connection,
        rel_paths: &[String],
    ) -> Result<RustBindingRead<HashSet<String>>> {
        let Some(snapshot) = super::selected_rust_snapshot(conn)? else {
            return Ok(RustBindingRead::NotPrepared);
        };
        let roster = super::rust_roster_state(conn, &snapshot)?;
        if roster == super::RustRosterState::Unpublished {
            return Ok(RustBindingRead::NotPrepared);
        }
        let requested = serde_json::to_string(rel_paths).map_err(|error| {
            StoreError::corrupt(format!(
                "Rust binding-completeness paths serialize: {error}"
            ))
        })?;
        let mut statement = conn.prepare_cached(RUST_SUMMARY_BINDING_COMPLETENESS_SQL)?;
        let rows = statement
            .query_map([requested], |row| {
                Ok(RustSummaryBindingCompletenessRow {
                    summary_id: row.get(0)?,
                    rel_path: row.get(1)?,
                    package_components: row.get(2)?,
                    root_components: row.get(3)?,
                    complete: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut certificates: HashMap<String, Option<RustSummaryBindingCompletenessRow>> =
            HashMap::new();
        for row in rows {
            use std::collections::hash_map::Entry;
            match certificates.entry(row.rel_path.clone()) {
                Entry::Vacant(entry) => {
                    entry.insert(Some(row));
                }
                Entry::Occupied(mut entry) => {
                    if entry
                        .get()
                        .as_ref()
                        .is_some_and(|previous| previous != &row)
                    {
                        entry.insert(None);
                    }
                }
            }
        }
        let failure_scopes = if roster == super::RustRosterState::PublishedIncomplete {
            Some(super::rust_roster_failure_scopes(conn, &snapshot)?)
        } else {
            None
        };
        Ok(RustBindingRead::Ready(
            rel_paths
                .iter()
                .filter(|path| {
                    !failure_scopes.as_ref().is_some_and(|scopes| {
                        super::rust_roster_failure_scopes_affect_path(scopes, Some(path))
                    }) && certificates
                        .get(*path)
                        .and_then(Option::as_ref)
                        .is_some_and(|row| row.complete)
                })
                .cloned()
                .collect(),
        ))
    }

    fn binding_prefix_surfaces_on(
        conn: &Connection,
        rel_paths: &[String],
    ) -> Result<Vec<RustSummaryBindingSurfaceRow>> {
        if rel_paths.is_empty() {
            return Ok(Vec::new());
        }
        #[cfg(any(test, feature = "test-support"))]
        BINDING_PREFIX_READS.with(|count| {
            let (complete, surfaces) = count.get();
            count.set((complete, surfaces + 1));
        });
        Self::binding_surface_rows_on(conn, rel_paths)
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_summary_module_candidate_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        candidates: &[(i64, String)],
    ) -> Result<Vec<RustSummaryModuleCandidateRow>> {
        if candidates.is_empty() {
            return Ok(Vec::new());
        }
        let requested_candidates = candidates
            .iter()
            .enumerate()
            .map(|(ordinal, (summary_id, module_path))| (ordinal, summary_id, module_path))
            .collect::<Vec<_>>();
        let serialized_candidates =
            serde_json::to_string(&requested_candidates).map_err(|error| {
                StoreError::corrupt(format!("Rust module candidates serialize: {error}"))
            })?;
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        let tx = conn.transaction()?;
        let mut statement = tx.prepare_cached(RUST_SUMMARY_MODULE_CANDIDATES_SQL)?;
        let rows = statement
            .query_map([serialized_candidates], |row| {
                Ok(RustSummaryModuleCandidateRow {
                    candidate_ordinal: row.get(0)?,
                    present: row.get(1)?,
                    rel_path: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        tx.commit()?;
        Ok(rows)
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_summary_binding_surface_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
        rel_paths: &[String],
    ) -> Result<Vec<RustSummaryBindingSurfaceRow>> {
        if rel_paths.is_empty() {
            return Ok(Vec::new());
        }
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        conn.execute_batch(RUST_IMPORT_GRAPH_MEMBER_SELECTION_SQL)?;
        let tx = conn.transaction()?;
        let rows = Self::binding_surface_rows_on(&tx, rel_paths)?;
        tx.commit()?;
        Ok(rows)
    }

    fn binding_surface_rows_on(
        conn: &Connection,
        rel_paths: &[String],
    ) -> Result<Vec<RustSummaryBindingSurfaceRow>> {
        if rel_paths.is_empty() {
            return Ok(Vec::new());
        }
        let requested_paths = serde_json::to_string(rel_paths).map_err(|error| {
            StoreError::corrupt(format!("Rust binding-surface paths serialize: {error}"))
        })?;
        let mut statement = conn.prepare_cached(RUST_SUMMARY_BINDING_SURFACES_SQL)?;
        let raw_rows = statement
            .query_map([requested_paths], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Option<String>>(7)?,
                    row.get::<_, Option<String>>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, String>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, String>(12)?,
                    row.get::<_, String>(13)?,
                    row.get::<_, String>(14)?,
                    row.get::<_, String>(15)?,
                    row.get::<_, Option<i64>>(16)?,
                    row.get::<_, Option<i64>>(17)?,
                    row.get::<_, Option<i64>>(18)?,
                    row.get::<_, Option<i64>>(19)?,
                    row.get::<_, Option<String>>(20)?,
                    row.get::<_, Option<String>>(21)?,
                    row.get::<_, Option<String>>(22)?,
                    row.get::<_, Option<String>>(23)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let rows = raw_rows
            .into_iter()
            .map(
                |(
                    member_ordinal,
                    route_ordinal,
                    rel_path,
                    module_path,
                    name,
                    namespace,
                    visibility_kind,
                    visibility_crate_root,
                    visibility_module_path,
                    origin_module_path,
                    origin_name,
                    root_components,
                    origin_file,
                    origin_root_components,
                    route_name,
                    route_file,
                    source_import_id,
                    source_import_ordinal,
                    route_source_import_id,
                    route_source_import_ordinal,
                    root_crate_name,
                    root_target_kind,
                    edge_crate_name,
                    edge_target_kind,
                )| {
                    RustSummaryBindingSurfaceRow {
                        member_ordinal,
                        route_ordinal,
                        rel_path,
                        module_path,
                        name,
                        namespace,
                        visibility_kind,
                        visibility_crate_root,
                        visibility_module_path,
                        origin_file,
                        origin_root_components,
                        origin_module_path,
                        origin_name,
                        root_components,
                        route_name,
                        route_file,
                        source_import_id,
                        source_import_ordinal,
                        route_source_import_id,
                        route_source_import_ordinal,
                        root_crate_name,
                        root_target_kind,
                        edge_crate_name,
                        edge_target_kind,
                    }
                },
            )
            .collect();
        drop(statement);
        Ok(rows)
    }

    /// Find live Rust source files whose persisted summary import routes name
    /// a declaration in `rel_path`. This is the reverse-importer query used by
    /// Rust relevance and usage candidate selection; it stays demand-shaped
    /// and does not build a workspace-wide reverse index in the analyzer.
    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_summary_importing_file_paths(
        &self,
        snapshots: &WorkspaceSnapshots,
        blob_oid: &str,
        rel_path: &str,
        target_names: &[(String, String)],
    ) -> Result<Vec<String>> {
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        conn.execute_batch(RUST_IMPORT_GRAPH_MEMBER_SELECTION_SQL)?;
        let tx = conn.transaction()?;
        let Some(snapshot) = super::selected_rust_snapshot(&tx)? else {
            return Err(StoreError::stale_resolution("Rust roster is unpublished"));
        };
        if super::rust_roster_state(&tx, &snapshot)? == super::RustRosterState::Unpublished {
            return Err(StoreError::stale_resolution("Rust roster is unpublished"));
        }
        let mut statement = tx.prepare_cached(IMPORTING_FILES_FOR_MEMBER_SQL)?;
        let mut paths = statement
            .query_map(params![blob_oid, rel_path], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?;
        drop(statement);
        let mut statement = tx.prepare_cached(DIRECT_IMPORTERS_FOR_MEMBER_SQL)?;
        let target_names =
            serde_json::to_string(target_names).expect("Rust declaration-name tuples serialize");
        let candidates = statement.query_map(params![blob_oid, rel_path, target_names], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        for candidate in candidates {
            let (importer, package_json, root_json, owner_module, segments_json, target) =
                candidate?;
            let decode = |json: &str| -> Result<Vec<String>> {
                serde_json::from_str(json).map_err(|error| {
                    StoreError::corrupt(format!(
                        "invalid Rust direct import components {json:?}: {error}"
                    ))
                })
            };
            let package = decode(&package_json)?.join(".");
            let root = decode(&root_json)?.join(".");
            let owner = brokk_bifrost_rust::usage_queries::compose_module(&package, &owner_module);
            let segments = decode(&segments_json)?;
            if resolve_rust_module_segments_with_crate(&owner, &root, &segments).as_deref()
                == Some(&target)
            {
                paths.push(importer);
            }
        }
        drop(statement);
        paths.sort_unstable();
        paths.dedup();
        tx.commit()?;
        Ok(paths)
    }

    #[doc(hidden)]
    pub fn rust_summary_package_rows_for_unit(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
    ) -> Result<Vec<RustSummaryPackageRow>> {
        Self::rust_summary_package_rows_on_connection(conn, snapshot, Some(unit_key))
    }

    /// The unit's package rows with each member's content taken from the
    /// selected mount inventory of `conn`, so an overlay's content and masks
    /// reach the route derivations. Membership stays the persisted unit's: a
    /// path the persisted unit does not know does not join it. A member with
    /// no selected mount has no content (`blob_oid` is `None`) and is never
    /// given the revision's blob. Needs the selected mount table, so only a
    /// connection of an opened selected inventory can call it.
    #[doc(hidden)]
    pub fn rust_selected_package_rows_for_unit(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
    ) -> Result<Vec<RustSummaryPackageRow>> {
        static SELECTED_SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let sql = SELECTED_SQL.get_or_init(|| {
            let revision_oid = "contexts.target_kind, blobs.blob_oid,";
            assert!(
                PACKAGE_ROWS_SQL.contains(revision_oid),
                "PACKAGE_ROWS_SQL no longer selects the revision blob in the expected column"
            );
            format!(
                "{}\nLEFT JOIN temp.selected_resolution_mounts AS selected_mount\n  ON selected_mount.storage_language = 'rust'\n AND selected_mount.persisted_relative_path = members.rel_path\n",
                PACKAGE_ROWS_SQL
                    .replace(revision_oid, "contexts.target_kind, selected_mount.blob_oid,")
            )
        });
        Self::rust_package_rows_from_sql(conn, snapshot, sql, Some(unit_key))
    }

    fn rust_summary_package_rows_on_connection(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_key: Option<&[u8; 32]>,
    ) -> Result<Vec<RustSummaryPackageRow>> {
        Self::rust_package_rows_from_sql(conn, snapshot, PACKAGE_ROWS_SQL, unit_key)
    }

    fn rust_package_rows_from_sql(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        package_rows_sql: &str,
        unit_key: Option<&[u8; 32]>,
    ) -> Result<Vec<RustSummaryPackageRow>> {
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        super::require_current_generation(conn, "rust", snapshot.generation)?;
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        check_rust_summary_selection(conn, snapshot)?;
        let sql = package_rows_sql.replace(
            "/* UNIT_KEY_FILTER */",
            if unit_key.is_some() {
                "AND versions.unit_key = ?2"
            } else {
                ""
            },
        );
        let mut statement = conn.prepare_cached(&sql)?;
        let unit_key = unit_key.map(|key| key.as_slice());
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        let raw_rows = statement
            .query_map(
                rusqlite::params_from_iter(
                    std::iter::once(
                        &rust_unit_summary_derivation_identity() as &dyn rusqlite::ToSql
                    )
                    .chain(unit_key.as_ref().map(|key| key as &dyn rusqlite::ToSql)),
                ),
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, bool>(5)?,
                        row.get::<_, bool>(6)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut rows = Vec::with_capacity(raw_rows.len());
        for (
            rel_path,
            package_components,
            crate_name,
            target_kind,
            blob_oid,
            is_root_member,
            unplaced_by_selection,
        ) in raw_rows
        {
            let package_components = package_components.ok_or_else(|| {
                StoreError::corrupt(format!(
                    "live Rust summary member {rel_path:?} has no package naming row"
                ))
            })?;
            let crate_name = crate_name.ok_or_else(|| {
                StoreError::corrupt(format!(
                    "live Rust summary member {rel_path:?} has no crate context row"
                ))
            })?;
            let target_kind = target_kind.ok_or_else(|| {
                StoreError::corrupt(format!(
                    "live Rust summary member {rel_path:?} has no target kind"
                ))
            })?;
            rows.push(RustSummaryPackageRow {
                rel_path,
                package_components: serde_json::from_str(&package_components).map_err(|error| {
                    StoreError::corrupt(format!(
                        "invalid Rust package components {package_components:?}: {error}"
                    ))
                })?,
                crate_name,
                target_kind,
                blob_oid,
                is_root_member,
                unplaced_by_selection,
            });
        }
        drop(statement);
        Ok(rows)
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_cargo_file_owner_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<RustCargoFileOwners> {
        let Some(snapshot) = snapshots.get("rust") else {
            return Ok(RustCargoFileOwners::Complete(Vec::new()));
        };
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        let tx = conn.transaction()?;
        super::require_current_generation(&tx, "rust", snapshot.generation)?;
        let roster = super::rust_roster_state(&tx, snapshot)?;
        if roster == super::RustRosterState::Unpublished {
            return Ok(RustCargoFileOwners::Unpublished);
        }
        let mut rows = tx
            .prepare_cached(CARGO_FILE_OWNER_ROWS_SQL)?
            .query_map([], |row| {
                Ok(RustCargoFileOwnerRow {
                    rel_path: row.get(0)?,
                    manifest_rel_path: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let answer = if roster == super::RustRosterState::PublishedIncomplete {
            let failure_scopes = super::rust_roster_failure_scopes(&tx, snapshot)?;
            for row in &mut rows {
                if super::rust_roster_failure_scopes_affect_path(
                    &failure_scopes,
                    Some(&row.rel_path),
                ) {
                    row.manifest_rel_path = None;
                }
            }
            RustCargoFileOwners::Partial(rows)
        } else {
            RustCargoFileOwners::Complete(rows)
        };
        tx.commit()?;
        Ok(answer)
    }

    #[doc(hidden)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_summary_cargo_route_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<Vec<RustSummaryCargoRouteRow>> {
        let Some(snapshot) = snapshots.get("rust") else {
            return Ok(Vec::new());
        };
        // The generation check and the rows must come from one snapshot, or a
        // concurrent generation replacement could return a partial set.
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        let tx = conn.transaction()?;
        let rows = Self::rust_summary_cargo_route_rows_on_connection(&tx, snapshot, None)?;
        tx.commit()?;
        Ok(rows)
    }

    #[doc(hidden)]
    pub fn rust_summary_cargo_route_rows_for_unit(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_key: &[u8; 32],
    ) -> Result<Vec<RustSummaryCargoRouteRow>> {
        Self::rust_summary_cargo_route_rows_on_connection(conn, snapshot, Some(unit_key))
    }

    fn rust_summary_cargo_route_rows_on_connection(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit_key: Option<&[u8; 32]>,
    ) -> Result<Vec<RustSummaryCargoRouteRow>> {
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        super::require_current_generation(conn, "rust", snapshot.generation)?;
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        check_rust_summary_selection(conn, snapshot)?;
        let sql = CARGO_ROUTE_ROWS_SQL.replace(
            "/* UNIT_KEY_FILTER */",
            if unit_key.is_some() {
                "AND versions.unit_key = ?2"
            } else {
                ""
            },
        );
        let mut statement = conn.prepare_cached(&sql)?;
        let unit_key = unit_key.map(|key| key.as_slice());
        brokk_bifrost_core::analyzer::carried_context::charge_rust_producer_work(
            brokk_bifrost_core::analyzer::carried_context::RustProducerDimension::InventoryStatements,
            1,
        );
        let raw_rows = statement
            .query_map(
                rusqlite::params_from_iter(
                    std::iter::once(
                        &rust_unit_summary_derivation_identity() as &dyn rusqlite::ToSql
                    )
                    .chain(unit_key.as_ref().map(|key| key as &dyn rusqlite::ToSql)),
                ),
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, bool>(5)?,
                        row.get::<_, Option<String>>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<String>>(9)?,
                        row.get::<_, Option<String>>(10)?,
                        row.get::<_, Option<Vec<u8>>>(11)?,
                        row.get::<_, Option<String>>(12)?,
                        row.get::<_, Option<String>>(13)?,
                        row.get::<_, Option<String>>(14)?,
                        row.get::<_, Option<String>>(15)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut rows = Vec::with_capacity(raw_rows.len());
        for (
            unit_key,
            manifest_rel_path,
            target_kind,
            crate_name,
            edition,
            development_capable,
            root_rel_path,
            root_package_components,
            dependency_extern_name,
            dependency_kind,
            dependency_boundary,
            dependency_unit_key,
            dependency_target_kind,
            dependency_root_rel_path,
            dependency_root_package_components,
            dependency_manifest_rel_path,
        ) in raw_rows
        {
            let unit_key = digest_from_row(unit_key)?;
            let dependency_unit_key = dependency_unit_key.map(digest_from_row).transpose()?;
            let root_package_components = root_package_components
                .map(|value| {
                    serde_json::from_str(&value).map_err(|error| {
                        StoreError::corrupt(format!(
                            "invalid Rust root package components {value:?}: {error}"
                        ))
                    })
                })
                .transpose()?;
            let dependency_root_package_components = dependency_root_package_components
                .map(|value| {
                    serde_json::from_str(&value).map_err(|error| {
                        StoreError::corrupt(format!(
                            "invalid Rust dependency root package components {value:?}: {error}"
                        ))
                    })
                })
                .transpose()?;
            if dependency_boundary.is_some() {
                if dependency_extern_name.is_none() || dependency_kind.is_none() {
                    return Err(StoreError::corrupt(format!(
                        "Rust summary dependency has no name or kind: unit={unit_key:?}, name={dependency_extern_name:?}, kind={dependency_kind:?}, boundary={dependency_boundary:?}"
                    )));
                }
            } else {
                assert!(dependency_extern_name.is_none());
                assert!(dependency_kind.is_none());
                assert!(dependency_unit_key.is_none());
            }
            rows.push(RustSummaryCargoRouteRow {
                unit_key,
                manifest_rel_path,
                target_kind,
                crate_name,
                edition,
                development_capable,
                root_rel_path,
                root_package_components,
                dependency_extern_name,
                dependency_kind,
                dependency_boundary,
                dependency_unit_key,
                dependency_target_kind,
                dependency_root_rel_path,
                dependency_root_package_components,
                dependency_manifest_rel_path,
            });
        }
        drop(statement);
        Ok(rows)
    }
}

// Candidate rows may repeat one generated item across member placements.
// Certainty belongs to the symbolic name, independently of that multiplicity.
const GENERATED_NAMES_CERTAINTY_INSERT_SQL: &str = ", certainty AS (
 SELECT summary_id,module_path,namespace,name,
        count(DISTINCT exact_fqn) AS fqn_count,
        count(*)=count(exact_fqn) AS all_known, min(exact_fqn) AS exact_fqn
 FROM candidates GROUP BY summary_id,module_path,namespace,name
)
INSERT INTO rust_resolution_unit_summary_generated_names(
 summary_id,module_path,member_ordinal,invocation_occurrence_id,declaration_id,
 namespace,name,visibility,restricted_module_path,module_item,exact_fqn,fqn_ambiguous)
SELECT c.summary_id,c.module_path,c.member_ordinal,c.invocation_occurrence_id,c.declaration_id,
 c.namespace,c.name,c.visibility,c.restricted_module_path,c.module_item,
 CASE WHEN g.fqn_count=1 AND g.all_known THEN g.exact_fqn END, g.fqn_count>1
FROM candidates c JOIN certainty g USING(summary_id,module_path,namespace,name)";

pub(super) fn staged_binding_authority_owner_handles_sql() -> String {
    staged::sql(
        "INSERT INTO temp.rust_unit_summary_owner_handles(
                 owner_id, owner_handle, member_ordinal, module_path, rel_path, scope_identity, native_scope)
             SELECT owners.row_ordinal,
                    row_number() OVER (ORDER BY owners.module_path, owners.kind,
                                       members.member_ordinal, owners.native_scope) - 1,
                    members.member_ordinal, owners.module_path, owners.rel_path, owners.scope_identity,
                    owners.native_scope
             FROM $stage.binding_owners AS owners
             LEFT JOIN main.resolution_unit_summary_members AS members
               INDEXED BY resolution_unit_summary_members_path
               ON owners.kind = 'local' AND members.summary_id = ?1
              AND members.rel_path = owners.rel_path AND members.blob_id = owners.blob_id
              AND EXISTS (
                SELECT 1 FROM main.rust_resolution_unit_summary_placement_attributes_surface AS placement
                WHERE placement.summary_id = ?1 AND placement.module_path = owners.module_path
                  AND placement.member_ordinal = members.member_ordinal
                  AND placement.source_kind = members.source_role
              )
             WHERE owners.unit_key = ?2",
    )
}

pub(super) fn staged_binding_authority_names_sql() -> String {
    staged::sql(
        "INSERT INTO main.rust_resolution_unit_summary_binding_names(
                 summary_id, owner_handle, namespace, name, complete)
             SELECT ?1, handles.owner_handle, names.namespace, names.name, names.complete
             FROM $stage.binding_names AS names
             CROSS JOIN temp.rust_unit_summary_owner_handles AS handles
               ON handles.module_path = names.module_path AND handles.rel_path = names.rel_path
              AND handles.scope_identity = names.scope_identity
             WHERE names.unit_key = ?2",
    )
}

pub(super) fn staged_binding_authority_alternatives_validation_sql(
    alternatives_sql: &str,
) -> String {
    format!(
        "SELECT json_array(owner_handle, namespace, name, target_form, provider_form, target_member_matches)
             FROM ({alternatives_sql})
             WHERE (target_form IN ('local_site', 'local_generated') AND target_member_matches IS NOT 1)
                OR provider_form = 'foreign'
                OR (provider_form = 'local' AND (provider_member_ordinal IS NULL OR provider_native_scope IS NULL))"
    )
}

pub(super) fn staged_binding_authority_alternatives_insert_sql(alternatives_sql: &str) -> String {
    format!(
            "INSERT INTO main.rust_resolution_unit_summary_binding_alternatives(
                 summary_id, alternative_handle, owner_handle, namespace, name,
                 target_unit_key, target_module_path, target_name,
                 target_container_path, origin, target_form, target_member_ordinal,
                 target_site, target_declaration_id, target_kind, target_namespace, target_origin, visibility,
                 restricted_module_path, provider_form, provider_member_ordinal,
                 provider_native_scope, provider_unit_key, provider_module_path,
                 glob_visibility, glob_restricted_module_path)
             SELECT ?1,
                    row_number() OVER (ORDER BY owner_handle, namespace, name, origin,
                        target_unit_key, target_module_path, target_name,
                        target_container_path, target_form, target_member_ordinal, target_site,
                        target_declaration_id, target_kind, visibility, restricted_module_path,
                        provider_form, provider_unit_key, provider_module_path,
                        provider_member_ordinal, provider_native_scope, glob_visibility,
                        glob_restricted_module_path) - 1,
                    owner_handle, namespace, name, target_unit_key,
                    target_module_path, target_name, target_container_path, origin,
                    target_form, target_member_ordinal, target_site, target_declaration_id,
                    target_kind, target_namespace, target_origin, visibility, restricted_module_path, provider_form,
                    provider_member_ordinal, provider_native_scope,
                    CASE WHEN provider_form <> 'none' THEN provider_unit_key END,
                    CASE WHEN provider_form <> 'none' THEN provider_module_path END,
                    glob_visibility, glob_restricted_module_path
             FROM ({alternatives_sql})"
        )
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn staged_binding_authority_blockers_insert_sql(blockers_sql: &str) -> String {
    staged::inventory::blockers_insert_sql(blockers_sql)
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn staged_inventory_decision_statements() -> Vec<String> {
    staged::inventory::decision_statements()
}

pub(super) fn staged_binding_authority_blockers_sql() -> String {
    staged::sql(STAGED_BINDING_AUTHORITY_BLOCKERS_SQL)
}

// A local target is resolved by the declaring file's blob, its module and, for a
// re-exported declaration, the export that names it. When the target names its own
// declaration (`origin = 'declaration'`, or a generated declaration without a site)
// the declaring module is `target_module_path` alone, so namespace, target name and
// site cannot change the result: the key collapses them to ('', '', -1). The
// is_direct flag keeps a collapsed key from meeting a real one. Every key column is
// NOT NULL so a join is an equality seek.
const TARGET_IS_DIRECT_SQL: &str =
    "CASE WHEN alt.origin = 'declaration' OR alt.declaration_site IS NULL THEN 1 ELSE 0 END";

/// Resolves each distinct local target of the unit once into
/// `$stage.alternative_targets`. Binds ?1 summary and ?2 unit key.
/// `member_ordinal` is the first member by (rel_path, member_ordinal), NULL when the
/// target has no member; `member_matches` counts the distinct declaring modules,
/// 0 when there is none.
pub(super) fn staged_binding_authority_alternative_targets_sql() -> String {
    const DECLARING_MODULES_SQL: &str = "
        SELECT targets.target_module_path
         WHERE targets.is_direct = 1
        UNION
        SELECT CASE exports.origin WHEN 'declaration' THEN exports.module_path
                                   ELSE exports.target_module_path END
          FROM $stage.exports AS exports INDEXED BY $stage_index.exports_endpoint
         WHERE targets.is_direct = 0
           AND exports.unit_key = ?2 AND exports.target_crate_key = ?2 AND exports.module_path = targets.target_module_path
           AND exports.namespace = targets.namespace AND exports.name = targets.target_name
           AND exports.declaration_blob_id = targets.declaration_blob_id
           AND exports.declaration_site = targets.declaration_site";
    let target_members_sql = format!(
        "
        SELECT members.member_ordinal AS member_ordinal, members.rel_path AS rel_path,
               naming.module_path AS module_path
          FROM main.resolution_unit_summary_members AS members INDEXED BY resolution_unit_summary_members_blob
          CROSS JOIN main.resolution_unit_summary_placements AS placement
            ON placement.summary_id = members.summary_id
           AND placement.member_ordinal = members.member_ordinal
          CROSS JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS naming
            USING(summary_id, container_path, member_ordinal)
         WHERE members.summary_id = ?1 AND members.blob_id = targets.declaration_blob_id
           AND naming.module_path IN ({DECLARING_MODULES_SQL})
        UNION
        SELECT members.member_ordinal, members.rel_path, ''
          FROM main.resolution_unit_summary_members AS members INDEXED BY resolution_unit_summary_members_blob
         WHERE members.summary_id = ?1 AND members.blob_id = targets.declaration_blob_id
           AND NOT EXISTS(
               SELECT 1 FROM main.resolution_unit_summary_members AS placed INDEXED BY resolution_unit_summary_members_blob
                 CROSS JOIN main.resolution_unit_summary_placements AS placement
                   ON placement.summary_id = placed.summary_id
                  AND placement.member_ordinal = placed.member_ordinal
                 CROSS JOIN main.rust_resolution_unit_summary_placement_attributes_surface AS naming
                   USING(summary_id, container_path, member_ordinal)
                WHERE placed.summary_id = ?1 AND placed.blob_id = targets.declaration_blob_id
                  AND naming.module_path IN ({DECLARING_MODULES_SQL}))"
    );
    staged::sql(&format!(
        "INSERT INTO $stage.alternative_targets(
             unit_key, declaration_blob_id, target_module_path, is_direct, namespace, target_name,
             declaration_site, member_ordinal, member_matches)
         SELECT ?2, targets.declaration_blob_id, targets.target_module_path, targets.is_direct,
                targets.namespace, targets.target_name, targets.declaration_site,
                (SELECT member_ordinal FROM ({target_members_sql}) ORDER BY rel_path, member_ordinal LIMIT 1),
                (SELECT count(DISTINCT module_path) FROM ({target_members_sql}))
         FROM (SELECT DISTINCT alt.declaration_blob_id AS declaration_blob_id,
                      alt.target_module_path AS target_module_path,
                      {TARGET_IS_DIRECT_SQL} AS is_direct,
                      CASE WHEN {TARGET_IS_DIRECT_SQL} = 1 THEN '' ELSE alt.namespace END AS namespace,
                      CASE WHEN {TARGET_IS_DIRECT_SQL} = 1 THEN '' ELSE alt.target_name END AS target_name,
                      CASE WHEN {TARGET_IS_DIRECT_SQL} = 1 THEN -1 ELSE alt.declaration_site END AS declaration_site
                 FROM $stage.binding_alternatives AS alt
                WHERE alt.unit_key = ?2 AND alt.target_crate_key = ?2
                  AND alt.declaration_blob_id IS NOT NULL) AS targets"
    ))
}

// Blob-first placement probes preserve duplicate placement and macro rehoming rules.
// The target member of a local alternative comes from
// `$stage.alternative_targets`, which the caller fills first.
pub(super) fn staged_binding_authority_alternatives_sql() -> String {
    // An alternative's lexical provider belongs to an own owner and is found by
    // the same logical key the topology row carries. A lexical provider in
    // another unit has no name form, so it is refused rather than invented.
    let alternatives_sql = format!("
        SELECT handles.owner_handle AS owner_handle, alt.namespace AS namespace, alt.name AS name,
               alt.target_crate_key AS target_unit_key,
               alt.target_module_path AS target_module_path,
               alt.target_name AS target_name, alt.target_container_path AS target_container_path,
               alt.origin AS origin,
               CASE WHEN alt.target_crate_key <> ?2 THEN 'foreign'
                    WHEN alt.declaration_blob_id IS NULL THEN 'anchor'
                    WHEN alt.declaration_site IS NOT NULL THEN 'local_site'
                    ELSE 'local_generated' END AS target_form,
               target.member_ordinal AS target_member_ordinal,
               target.member_matches AS target_member_matches,
               CASE WHEN alt.target_crate_key = ?2 THEN alt.declaration_site END AS target_site,
               CASE WHEN alt.target_crate_key = ?2
                    THEN alt.declaration_id END AS target_declaration_id,
               CASE WHEN alt.target_crate_key <> ?2
                    THEN alt.target_kind END AS target_kind,
               CASE WHEN alt.target_crate_key <> ?2 THEN alt.namespace END AS target_namespace,
               CASE WHEN alt.target_crate_key <> ?2 THEN 'declaration' END AS target_origin,
               alt.visibility AS visibility, alt.restricted_module_path AS restricted_module_path,
               CASE WHEN alt.origin <> 'glob' THEN 'none'
                    WHEN alt.provider_rel_path = '' THEN 'module'
                    WHEN alt.provider_crate_key = ?2 THEN 'local'
                    ELSE 'foreign' END AS provider_form,
               provider_handles.member_ordinal AS provider_member_ordinal,
               provider_handles.native_scope AS provider_native_scope,
               alt.provider_crate_key AS provider_unit_key,
               alt.provider_module_path AS provider_module_path,
               alt.glob_visibility AS glob_visibility,
               alt.glob_restricted_module_path AS glob_restricted_module_path
        FROM $stage.binding_alternatives AS alt
        CROSS JOIN temp.rust_unit_summary_owner_handles AS handles
          ON handles.module_path = alt.module_path AND handles.rel_path = alt.rel_path
         AND handles.scope_identity = alt.scope_identity
        JOIN (WITH RECURSIVE counts(n) AS (
          SELECT 1 UNION ALL SELECT n+1 FROM counts
          WHERE n < (SELECT COALESCE(max(target_occurrences),1) FROM $stage.binding_alternatives WHERE unit_key=?2)
        ) SELECT n FROM counts) AS multiplicity ON multiplicity.n <= alt.target_occurrences
        LEFT JOIN $stage.alternative_targets AS target
          ON alt.target_crate_key = ?2 AND target.unit_key = ?2
         AND target.declaration_blob_id = alt.declaration_blob_id
         AND target.target_module_path = alt.target_module_path
         AND target.is_direct = {TARGET_IS_DIRECT_SQL}
         AND target.namespace = CASE WHEN {TARGET_IS_DIRECT_SQL} = 1 THEN '' ELSE alt.namespace END
         AND target.target_name = CASE WHEN {TARGET_IS_DIRECT_SQL} = 1 THEN '' ELSE alt.target_name END
         AND target.declaration_site = CASE WHEN {TARGET_IS_DIRECT_SQL} = 1 THEN -1 ELSE alt.declaration_site END
        LEFT JOIN temp.rust_unit_summary_owner_handles AS provider_handles
          ON alt.provider_rel_path <> '' AND alt.provider_crate_key = ?2
         AND provider_handles.module_path = alt.provider_module_path
         AND provider_handles.rel_path = alt.provider_rel_path
         AND provider_handles.scope_identity = alt.provider_scope_identity
        WHERE alt.unit_key = ?2");
    staged::sql(&alternatives_sql)
}

const STAGED_BINDING_AUTHORITY_BLOCKERS_SQL: &str = "
        SELECT handles.owner_handle AS owner_handle, blocker.namespace AS namespace,
               (handles.rel_path='' AND handles.scope_identity=X'') AS module_scope,
               blocker.name AS name, blocker.reason AS reason, blocker.boundary AS boundary,
               blocker.evidence_crate_key AS evidence_unit_key,
               blocker.evidence_module_path AS evidence_module_path,
               blocker.evidence_kind AS evidence_kind,
               blocker.evidence_reason AS evidence_reason, blocker.evidence_name AS evidence_name,
               blocker.evidence_namespace AS evidence_namespace, blocker.evidence_occurrences AS evidence_occurrences,
               CASE WHEN blocker.evidence_crate_key = ?2 AND blocker.evidence_kind <> 'owner'
                         AND blocker.evidence_rel_path <> '' THEN blocker.evidence_rel_path END AS evidence_rel_path,
               CASE WHEN blocker.evidence_crate_key = ?2 AND blocker.evidence_kind <> 'owner'
                         AND blocker.evidence_rel_path <> '' THEN blocker.evidence_key END AS evidence_key,
               blocker.row_ordinal,blocker.inventory_only,
               CASE WHEN blocker.evidence_crate_key <> ?2 THEN 'foreign'
                    WHEN blocker.evidence_kind = 'owner' THEN 'owner'
                    WHEN blocker.evidence_rel_path = '' THEN 'unplaced'
                    ELSE 'local' END AS evidence_form,
               evidence_member.member_ordinal AS evidence_member_ordinal,
               CASE WHEN evidence_member.member_ordinal IS NOT NULL
                         AND blocker.evidence_kind = 'declaration' THEN blocker.evidence_key END AS evidence_declaration_id,
               CASE WHEN evidence_member.member_ordinal IS NOT NULL
                         AND blocker.evidence_kind = 'macro' THEN blocker.evidence_key END AS evidence_invocation_occurrence_id,
               CASE WHEN evidence_member.member_ordinal IS NOT NULL
                         AND blocker.evidence_kind = 'import' THEN blocker.evidence_key END AS evidence_import_ordinal,
               CASE WHEN blocker.evidence_crate_key = ?2
                         AND blocker.evidence_kind = 'owner' THEN evidence_handles.owner_handle END AS evidence_owner_handle
        FROM $stage.binding_blockers AS blocker
        CROSS JOIN temp.rust_unit_summary_owner_handles AS handles
          ON handles.module_path = blocker.module_path AND handles.rel_path = blocker.rel_path
         AND handles.scope_identity = blocker.scope_identity
        LEFT JOIN main.resolution_unit_summary_members AS evidence_member
          INDEXED BY resolution_unit_summary_members_path
          ON blocker.evidence_crate_key = ?2 AND blocker.evidence_kind <> 'owner'
         AND blocker.evidence_rel_path <> '' AND evidence_member.summary_id = ?1
         AND evidence_member.rel_path = blocker.evidence_rel_path
         AND EXISTS (
           SELECT 1 FROM main.rust_resolution_unit_summary_placement_attributes_surface AS placement
           WHERE placement.summary_id = ?1 AND placement.module_path = blocker.evidence_module_path
             AND placement.member_ordinal = evidence_member.member_ordinal
             AND placement.source_kind = evidence_member.source_role
         )
        LEFT JOIN temp.rust_unit_summary_owner_handles AS evidence_handles
          ON blocker.evidence_crate_key = ?2 AND blocker.evidence_kind = 'owner'
         AND evidence_handles.module_path = blocker.evidence_module_path
         AND evidence_handles.rel_path = '' AND evidence_handles.scope_identity = x''
        WHERE blocker.unit_key = ?2";

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#15764: unresolved impl bound-name evidence matched another file's impl at the same site"
)]
fn impl_bound_name_evidence_is_file_local() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(
        r#"
        CREATE TABLE gaps(detail TEXT);
        INSERT INTO gaps VALUES('{"evidence":[
          {"side":"trait","impl_site":7,"impl_rel_path":"src/a.rs","bound_name":"First"},
          {"side":"trait","impl_site":7,"impl_rel_path":"src/b.rs","bound_name":"Second"}
        ]}');
        CREATE TABLE unresolved(side TEXT,impl_site INTEGER,impl_rel_path TEXT);
        INSERT INTO unresolved VALUES('trait',7,'src/a.rs'),('trait',7,'src/b.rs');
    "#,
    )
    .unwrap();
    let sql = format!(
        "SELECT unresolved.impl_rel_path,({BOUND_IMPL_NAME_EVIDENCE_SQL})
        FROM unresolved CROSS JOIN gaps gap ORDER BY unresolved.impl_rel_path"
    );
    for reverse in [false, true] {
        conn.pragma_update(None, "reverse_unordered_selects", reverse)
            .unwrap();
        let rows = conn
            .prepare(&sql)
            .unwrap()
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        let names = rows
            .into_iter()
            .map(|(path, value)| {
                (
                    path,
                    unresolved_endpoint_spelling("bound_without_declaration", value).unwrap(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                ("src/a.rs".into(), "First".into()),
                ("src/b.rs".into(), "Second".into())
            ]
        );
    }
}

#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#18682: incomplete summary attestation must classify every reason"
)]
fn incomplete_attestation_gate_classifies_all_reasons_and_operational_evidence() {
    use DependencyUnavailability::{Absent, Unsettled};
    use UnitGapReason::{
        OpenExportInventory, UnitSummaryUnavailable, UnresolvedReexport, UnresolvedVisibility,
    };
    use UnitIncompletenessReason::*;
    let quiet = UnitAttemptEvidence::default();
    let cases = [
        (InventoryIncomplete, Some("inventory_incomplete")),
        (
            Gap(UnitSummaryUnavailable),
            Some("unit_summary_unavailable"),
        ),
        (
            DependencyUnavailable(Absent),
            Some("dependency_unavailable"),
        ),
        (
            DependencyUnavailable(Unsettled),
            Some("dependency_unavailable"),
        ),
        (Gap(UnitGapReason::UnresolvedImport), None),
        (Gap(UnresolvedReexport), None),
        (Gap(OpenExportInventory), None),
        (Gap(UnresolvedVisibility), None),
        (ExportWalkFailed, None),
        (UnitIncompletenessReason::UnresolvedImport, None),
    ];
    for (reason, expected) in cases {
        let completeness = UnitCompleteness(BTreeSet::from([reason]));
        assert_eq!(completeness.attestation_blocker(&quiet), expected);
        assert_eq!(
            completeness.attestation_blocker(&UnitAttemptEvidence {
                operational: true,
                causes: vec!["broad_incomplete"]
            }),
            expected.or(Some("broad_incomplete"))
        );
    }
}

#[cfg(test)]
mod exact_carried_admission_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19394: a closed source must not bypass target-side carried summary proofs"
    )]
    fn global_candidate_refuses_changed_evidence_and_local_rejects_damaged_crosswalk() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TEMP TABLE rust_unit_summary_units(unit_id INTEGER PRIMARY KEY,selected_unit_id INTEGER,crate_key BLOB,label TEXT,content_witness BLOB);
            CREATE TEMP TABLE rust_unit_summary_carried(unit_id INTEGER PRIMARY KEY,summary_id INTEGER,topology_digest BLOB,selected_unit_id INTEGER);
            CREATE TABLE rust_content_frontiers(frontier_id INTEGER PRIMARY KEY,consumer_unit BLOB,summary_id INTEGER,generation INTEGER,derivation_identity BLOB,publication_context BLOB,content_key BLOB,attested INTEGER);
            CREATE TABLE rust_resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER,valid_until INTEGER);
            CREATE INDEX resolution_unit_summary_versions_summary ON resolution_unit_summary_versions(summary_id,workspace_id,lang,generation);
            CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY,unit_key BLOB,lang TEXT,unit_kind TEXT,publication_state TEXT,derivation_identity BLOB,producer_epoch TEXT,member_count INTEGER,export_count INTEGER,import_count INTEGER,consumed_count INTEGER);
            CREATE TABLE resolution_producer_epochs(lang TEXT,producer_epoch TEXT);
            CREATE TABLE rust_resolution_unit_summary_contexts(summary_id INTEGER);
            CREATE TABLE rust_resolution_unit_summary_walk_state(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_reads(summary_id INTEGER,kind TEXT,digest BLOB);
            CREATE TABLE rust_unit_manifest_bindings(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,eligible INTEGER,valid_from INTEGER,valid_until INTEGER,manifest_file_version_id INTEGER);
            CREATE TABLE workspace_file_versions(file_version_id INTEGER,workspace_id TEXT,lang TEXT,generation INTEGER,input_kind TEXT,file_present INTEGER,valid_from INTEGER,valid_until INTEGER);
            CREATE TABLE resolution_unit_summary_members(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_exports(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_imports(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_consumed_units(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_dependencies(summary_id INTEGER,dependency_ordinal INTEGER);
            CREATE TABLE resolution_unit_summary_dependency_names(summary_id INTEGER,dependency_ordinal INTEGER);").unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let key = [1_u8; 32];
        let content = [2_u8; 32];
        let derivation = rust_unit_summary_derivation_identity();
        let producer = super::super::rust_frontier_evidence::producer_identity();
        conn.execute(
            "INSERT INTO temp.rust_unit_summary_units VALUES(1,1,?1,'fixture',?2)",
            params![key, content],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_content_frontiers VALUES(1,?1,1,0,?2,?3,?3,1)",
            params![key, producer, content],
        )
        .unwrap();
        conn.execute("INSERT INTO resolution_unit_summaries VALUES(1,?1,'rust','rust_crate','complete',?2,'epoch',0,0,0,0)", params![key,derivation]).unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_reads VALUES(1,'context_publication',?1)",
            [content],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_unit_manifest_bindings VALUES(?1,'rust',0,?2,1,1,NULL,NULL)",
            params![snapshot.workspace_id.as_str(), key],
        )
        .unwrap();
        conn.execute_batch("INSERT INTO resolution_producer_epochs VALUES('rust','epoch'); INSERT INTO rust_resolution_unit_summary_contexts VALUES(1); INSERT INTO rust_resolution_unit_summary_walk_state VALUES(1);").unwrap();
        assert!(stage_exact_carried(&conn, &snapshot, 1, Some(1), Some(1)).unwrap());
        let retained = |conn: &Connection, frontier: Option<i64>| -> bool {
            conn.query_row(
                RETAINED_UNIT_SQL_GLOBAL,
                params![
                    1,
                    snapshot.workspace_id.as_str(),
                    0,
                    1,
                    derivation,
                    frontier,
                    producer
                ],
                |_| Ok(()),
            )
            .optional()
            .unwrap()
            .is_some()
        };
        assert!(retained(&conn, Some(1)));
        for mutation in [
            "UPDATE resolution_unit_summaries SET publication_state='building'",
            "UPDATE resolution_unit_summaries SET publication_state='reclaiming'",
            "DELETE FROM rust_resolution_unit_summary_walk_state",
            "UPDATE resolution_unit_summaries SET derivation_identity=zeroblob(32)",
            "UPDATE rust_content_frontiers SET generation=1",
            "UPDATE rust_content_frontiers SET attested=0",
            "UPDATE rust_content_frontiers SET content_key=zeroblob(32)",
            "INSERT INTO rust_resolution_unit_summary_versions VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,zeroblob(32),zeroblob(32),1,1); INSERT INTO resolution_unit_summary_versions VALUES('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','rust',0,zeroblob(32),zeroblob(32),1,1,NULL)",
        ] {
            let tx = conn.transaction().unwrap();
            tx.execute_batch(mutation).unwrap();
            assert!(
                !stage_exact_carried(&tx, &snapshot, 1, Some(1), Some(1)).unwrap(),
                "{mutation}"
            );
            tx.execute("UPDATE temp.rust_unit_summary_carried SET summary_id=1,topology_digest=?1,selected_unit_id=1 WHERE unit_id=1", [content]).unwrap();
            assert!(!retained(&tx, Some(1)), "{mutation}");
            tx.rollback().unwrap();
        }
        assert!(
            !stage_exact_carried(&conn, &snapshot, 1, Some(1), None).unwrap(),
            "no local crosswalk"
        );
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,?3,1,1)",
            params![snapshot.workspace_id.as_str(), key, [4_u8; 32]],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_versions VALUES(?1,'rust',0,?2,?3,1,1,NULL)",
            params![snapshot.workspace_id.as_str(), key, [4_u8; 32]],
        )
        .unwrap();
        assert!(
            !stage_exact_carried(&conn, &snapshot, 1, Some(1), None).unwrap(),
            "a nonzero-profile crosswalk must not be admitted"
        );
        conn.execute_batch("UPDATE rust_resolution_unit_summary_versions SET profile_digest=zeroblob(32); UPDATE resolution_unit_summary_versions SET profile_digest=zeroblob(32);").unwrap();
        assert!(
            stage_exact_carried(&conn, &snapshot, 1, Some(1), None).unwrap(),
            "a valid local crosswalk must be admitted"
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_versions SET summary_id=2",
            [],
        )
        .unwrap();
        assert!(
            !stage_exact_carried(&conn, &snapshot, 1, Some(1), None).unwrap(),
            "a damaged local crosswalk must not be admitted"
        );
    }
}
