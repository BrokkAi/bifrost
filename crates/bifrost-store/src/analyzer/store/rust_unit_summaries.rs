//! Rust crate definition for the shared per-unit resolution summary.
//!
//! The topology tables remain Rust-owned. Their crate key is also the shared
//! summary unit key, which makes rust_crate_versions the crosswalk from a
//! summary version to its topology row.
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;

mod availability;
pub(super) mod currentness;
pub use currentness::RustSummaryCurrentness;
pub(super) mod declared_inputs;
pub(crate) mod export_walk;
mod output_supplement;
pub(super) mod route_questions;
pub(in crate::analyzer::store) mod staged;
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
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const RUST_UNIT_SUMMARY_GAPS_SQL: &str = include_str!("rust_unit_summary_gaps.sql");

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
  CROSS JOIN main.rust_resolution_unit_summary_exports AS target_export
    INDEXED BY rust_resolution_unit_summary_exports_declaration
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
const DIRECT_IMPORTERS_FOR_MEMBER_SQL: &str = r#"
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
       json((SELECT json_group_array(segment.segment) FROM (
         SELECT segment FROM main.source_import_segments
         WHERE blob_id = source.blob_id AND import_id = source.import_id
         ORDER BY ordinal
       ) AS segment)), names.exact_fqn
FROM target_names AS names
CROSS JOIN main.source_imports AS source INDEXED BY idx_source_imports_identifier
  ON source.identifier = names.short_name AND source.is_wildcard = 0
CROSS JOIN main.source_rust_import_targets AS target
  ON target.blob_id = source.blob_id AND target.source_import_id = source.import_id
CROSS JOIN selected_rust_import_graph_members AS importer
  ON importer.blob_id = source.blob_id
CROSS JOIN main.rust_resolution_unit_summary_file_naming AS naming
  ON naming.summary_id = importer.summary_id
 AND naming.member_ordinal = importer.member_ordinal
WHERE target.is_extern_crate = 0
"#;

#[cfg(any(test, feature = "test-support"))]
pub(crate) const DEVELOPMENT_CAPABILITY_SQL: &str = r#"
SELECT topologies.target_kind, topologies.crate_name,
       versions.manifest_file_version_id, inputs.source_bytes
FROM rust_crate_topologies AS topologies
JOIN rust_crate_versions AS versions INDEXED BY rust_crate_versions_topology
  ON versions.topology_id = topologies.topology_id
 AND versions.workspace_id = ?1 AND versions.lang = 'rust'
 AND versions.generation = ?2 AND versions.valid_from <= ?3
 AND (versions.valid_until IS NULL OR ?3 < versions.valid_until)
LEFT JOIN workspace_file_versions AS manifest
  ON manifest.file_version_id = versions.manifest_file_version_id
LEFT JOIN workspace_input_sources AS inputs
  ON inputs.content_oid = manifest.blob_oid
WHERE topologies.topology_id = ?4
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

// Walk this unit's staged routes once. Blob-first member lookup retains
// separate identical-file placements; only the current module's member takes a route.
// Placement attributes are unique by summary, module and member. The final
// sort keys reproduce the old source index's order within a route tie.
const STAGED_BINDING_PROVENANCE_READ_SQL: &str =
    "SELECT members.member_ordinal, targets.source_import_id, routes.import_ordinal,
                    routes.binder_scope, routes.module_path, routes.namespace,
                    routes.name, routes.provider_crate_key,
                    routes.provider_module_path, routes.provider_name,
                    targets.visibility, targets.local_start, targets.is_extern_crate,
                    routes.target_crate_key,routes.target_module_path,routes.target_name
             FROM $stage.binding_provenance AS routes
             CROSS JOIN main.resolution_unit_summary_members AS members
               INDEXED BY resolution_unit_summary_members_blob
               ON members.summary_id=?1 AND members.blob_id=routes.blob_id
             CROSS JOIN main.source_rust_import_targets AS targets
               ON targets.blob_id=routes.blob_id AND targets.ordinal=routes.import_ordinal
             WHERE routes.unit_key=?2 AND EXISTS (
               SELECT 1 FROM temp.rust_unit_summary_placements AS placement
               WHERE placement.summary_id=members.summary_id
                 AND placement.member_ordinal=members.member_ordinal
                 AND placement.module_path=routes.module_path
             )
             ORDER BY members.member_ordinal, routes.import_ordinal,
                      routes.namespace, routes.name, routes.provider_crate_key,
                      routes.provider_module_path, routes.provider_name,
                      routes.target_crate_key, routes.target_module_path, routes.target_name,
                      routes.module_path, routes.binder_scope, routes.provider_blob_id,
                      routes.provider_binder_scope";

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
  CROSS JOIN main.rust_resolution_unit_summary_exports AS exports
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
  CROSS JOIN main.rust_resolution_unit_summary_exports AS exports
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
  CROSS JOIN main.rust_resolution_unit_summary_exports AS origin_export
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

#[derive(Debug)]
#[doc(hidden)]
pub struct RustSummaryPackageRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub package_components: Vec<String>,
    #[doc(hidden)]
    pub crate_name: String,
    #[doc(hidden)]
    pub target_kind: String,
    /// The content the member has in the reader's selection: the revision's
    /// blob for the disk readers, the selected mount's blob (overlay content
    /// included) for the selected readers. `None` when the selection mounts
    /// no content at the path, as for a masked or removed file.
    #[doc(hidden)]
    pub blob_oid: Option<String>,
    #[doc(hidden)]
    pub is_root_member: bool,
    /// Every persisted placement of the member is unplaced by the selection
    /// (a removed, retargeted or gated declaring edge), so the persisted
    /// unit no longer proves the member belongs to it.
    #[doc(hidden)]
    pub unplaced_by_selection: bool,
}

/// One selected Rust source file in one unit, and the manifest of that unit's
/// Cargo target; `None` for a detached unit.
#[derive(Debug)]
#[doc(hidden)]
pub struct RustCargoFileOwnerRow {
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub manifest_rel_path: Option<String>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RustSummaryBindingSurfaceRow {
    #[doc(hidden)]
    pub member_ordinal: i64,
    #[doc(hidden)]
    pub route_ordinal: i64,
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub module_path: String,
    #[doc(hidden)]
    pub name: String,
    #[doc(hidden)]
    pub namespace: String,
    #[doc(hidden)]
    pub visibility_kind: String,
    #[doc(hidden)]
    pub visibility_crate_root: Option<String>,
    #[doc(hidden)]
    pub visibility_module_path: Option<String>,
    #[doc(hidden)]
    pub origin_file: String,
    #[doc(hidden)]
    pub origin_root_components: String,
    #[doc(hidden)]
    pub origin_module_path: String,
    #[doc(hidden)]
    pub origin_name: String,
    #[doc(hidden)]
    pub root_components: String,
    #[doc(hidden)]
    pub route_name: String,
    #[doc(hidden)]
    pub route_file: String,
    #[doc(hidden)]
    pub source_import_id: Option<i64>,
    #[doc(hidden)]
    pub source_import_ordinal: Option<i64>,
    #[doc(hidden)]
    pub route_source_import_id: Option<i64>,
    #[doc(hidden)]
    pub route_source_import_ordinal: Option<i64>,
    #[doc(hidden)]
    pub root_crate_name: Option<String>,
    #[doc(hidden)]
    pub root_target_kind: Option<String>,
    #[doc(hidden)]
    pub edge_crate_name: Option<String>,
    #[doc(hidden)]
    pub edge_target_kind: Option<String>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct RustSummaryBindingCompletenessRow {
    #[doc(hidden)]
    pub summary_id: i64,
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub package_components: String,
    #[doc(hidden)]
    pub root_components: String,
    #[doc(hidden)]
    pub complete: bool,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RustSummaryModuleCandidateRow {
    #[doc(hidden)]
    pub candidate_ordinal: usize,
    #[doc(hidden)]
    pub present: bool,
    #[doc(hidden)]
    pub rel_path: Option<String>,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct RustSummaryCargoRouteRow {
    #[doc(hidden)]
    pub unit_key: [u8; 32],
    #[doc(hidden)]
    pub manifest_rel_path: Option<String>,
    #[doc(hidden)]
    pub target_kind: String,
    #[doc(hidden)]
    pub crate_name: String,
    #[doc(hidden)]
    pub edition: String,
    #[doc(hidden)]
    pub development_capable: bool,
    #[doc(hidden)]
    pub root_rel_path: Option<String>,
    #[doc(hidden)]
    pub root_package_components: Option<Vec<String>>,
    #[doc(hidden)]
    pub dependency_extern_name: Option<String>,
    #[doc(hidden)]
    pub dependency_kind: Option<String>,
    #[doc(hidden)]
    pub dependency_boundary: Option<String>,
    #[doc(hidden)]
    pub dependency_unit_key: Option<[u8; 32]>,
    #[doc(hidden)]
    pub dependency_target_kind: Option<String>,
    #[doc(hidden)]
    pub dependency_root_rel_path: Option<String>,
    #[doc(hidden)]
    pub dependency_root_package_components: Option<Vec<String>>,
    #[doc(hidden)]
    pub dependency_manifest_rel_path: Option<String>,
}

pub(in crate::analyzer::store) const STAGE_UNITS_SCHEMA_SQL: &str =
    "CREATE TEMP TABLE IF NOT EXISTS rust_unit_feature_selection(
    input_digest BLOB PRIMARY KEY
  ) WITHOUT ROWID;
  CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_units(
    unit_id INTEGER PRIMARY KEY,
    topology_id INTEGER UNIQUE,
    crate_key BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL,
    selected_digest BLOB,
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
    topology_id INTEGER UNIQUE,
    crate_key BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL,
    selected_digest BLOB,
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
        unit_id INTEGER PRIMARY KEY, summary_id INTEGER NOT NULL, topology_digest BLOB NOT NULL,
        topology_id INTEGER NOT NULL
      ) STRICT;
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
        provider_unit BLOB NOT NULL,old_digest BLOB NOT NULL,topology_id INTEGER NOT NULL,
        PRIMARY KEY(provider_unit,old_digest,topology_id)) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_barrier_frontiers(
        frontier_id INTEGER PRIMARY KEY,consumer_unit BLOB NOT NULL) STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_family_change_buckets(
        family TEXT NOT NULL,module TEXT NOT NULL,name TEXT NOT NULL,
        PRIMARY KEY(family,module,name)) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_unit_summary_proven_reads(
        owner BLOB NOT NULL,read_unit BLOB NOT NULL,topology_id INTEGER NOT NULL,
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

pub(super) const STAGE_UNITS_SQL: &str = "INSERT INTO temp.rust_unit_summary_units(topology_id, crate_key, label, selected_digest)
 SELECT topology.topology_id, feature.unit_key,
   COALESCE(context.crate_name || ' [' || context.target_kind || ']', feature.manifest_path || ' [unpublished]'),
   topology.topology_digest
 FROM temp.rust_discovery_features feature
 LEFT JOIN main.resolution_unit_summary_versions version
   ON version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
  AND version.unit_key=feature.unit_key AND version.valid_from<=?3
  AND (version.valid_until IS NULL OR ?3<version.valid_until)
 LEFT JOIN main.resolution_unit_summaries summary ON summary.summary_id=version.summary_id
   AND summary.unit_key=version.unit_key
   AND summary.lang='rust' AND summary.unit_kind='rust_crate'
   AND summary.publication_state='complete' AND summary.derivation_identity=?4
   AND summary.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
 LEFT JOIN main.rust_resolution_unit_summary_contexts context ON context.summary_id=summary.summary_id
 LEFT JOIN main.rust_resolution_unit_summary_versions rust_version
   ON rust_version.workspace_id=version.workspace_id AND rust_version.lang=version.lang
  AND rust_version.generation=version.generation AND rust_version.unit_key=version.unit_key
  AND rust_version.profile_digest=version.profile_digest AND rust_version.valid_from=version.valid_from
  AND rust_version.summary_id=summary.summary_id
 LEFT JOIN main.rust_crate_topologies topology
   ON topology.topology_id=rust_version.topology_id AND topology.crate_key=feature.unit_key
 ORDER BY feature.unit_key";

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
    pub topology_id: Option<i64>,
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
            serde_json::json!([
                id,
                lower_hex_string(&unit.key),
                unit.label,
                unit.topology_id,
                unit.pending,
                unit.selected_digest.as_ref().map(lower_hex_string),
                unit.inventory_complete
            ])
        })
        .collect::<Vec<_>>();
    conn.prepare_cached(
        "INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,label,topology_id,pending,selected_digest,inventory_complete)
        SELECT value->>0,unhex(value->>1),value->>2,value->>3,value->>4,unhex(value->>5),value->>6 FROM json_each(?1)",
    )?
    .execute([serde_json::to_string(&rows).expect("inventory rows serialize")])?;
    conn.prepare_cached(
        "INSERT INTO temp.unit_summary_work SELECT unit_id FROM temp.rust_unit_summary_units WHERE topology_id IS NOT NULL OR pending = 1")?.execute([],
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
    let units = conn.prepare_cached("UPDATE temp.rust_unit_summary_units SET pending = 1
        WHERE pending = 0 AND crate_key IN (SELECT unhex(value) FROM json_each(?1)) RETURNING unit_id")?
        .query_map([serde_json::to_string(&keys).expect("pending keys serialize")], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    register_units(conn, &units)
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
    pub topology_id: i64,
    pub detached_label: Option<String>,
    pub selected_digest: Option<[u8; 32]>,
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
        let values = vec!["(?,?,?,?)"; width].join(",");
        let sql = format!(
            "WITH input(crate_key,topology_id,label,selected_digest) AS (VALUES {values})
             INSERT INTO temp.rust_unit_summary_units(crate_key,topology_id,label,selected_digest)
             SELECT input.crate_key,input.topology_id,COALESCE(input.label,units.label),input.selected_digest
             FROM input LEFT JOIN temp.rust_unit_summary_units AS units USING(crate_key)
             WHERE true ON CONFLICT(crate_key) DO UPDATE SET topology_id=excluded.topology_id,
                 selected_digest=excluded.selected_digest,pending=0
             RETURNING unit_id,crate_key"
        );
        let mut statement = conn.prepare_cached(&sql)?;
        let mut batches = remaining.chunks_exact(width);
        for batch in batches.by_ref() {
            let params = batch.iter().flat_map(|selection| {
                [
                    &selection.key as &dyn rusqlite::ToSql,
                    &selection.topology_id,
                    &selection.detached_label,
                    &selection.selected_digest,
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
    units.sort_unstable_by_key(|&(id, _)| id);
    let ids = units.iter().map(|&(id, _)| id).collect::<Vec<_>>();
    register_units(conn, &ids)?;
    Ok(units)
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
         WHERE units.pending=0 AND units.topology_id IS NOT NULL",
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
    let mut carried = conn.prepare_cached(currentness::STAGE_CARRIED_CANDIDATES_SQL)?;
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
        FROM temp.unit_summary_candidates candidate WHERE candidate.unit_id=unit_summary_order.unit_id)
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
            selected_attachment!("actual.topology_id"),
            ")",
            " AND EXISTS (",
            "SELECT 1 FROM temp.unit_summary_order WHERE unit_key=actual.crate_key",
            ")"
        )
    };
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
                  AND actual.topology_id=read.topology_id AND ({proof_current})))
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
            FROM temp.rust_unit_summary_proven_reuse reuse WHERE reuse.unit_id=unit_summary_order.unit_id)
            WHERE unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_proven_reuse);
            UPDATE temp.rust_unit_summary_units SET attempted=1
            WHERE unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_proven_reuse);
            INSERT OR IGNORE INTO temp.rust_unit_summary_reuse_candidates
            SELECT edges.unit_id FROM temp.unit_summary_edges edges
            WHERE edges.dependency_unit_id IN (SELECT unit_id FROM temp.rust_unit_summary_proven_reuse);")?;
        state.report.unchanged += reused.len();
        for (_, key) in reused {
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
                    staging: None,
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
         WHERE actual.crate_key=?4 AND actual.pending=0 AND actual.topology_id=?9 AND ",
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
    conn.prepare_cached("UPDATE temp.unit_summary_order SET unit_key=?2 WHERE unit_id=?1")?
        .execute(params![unit_id, key.as_slice()])?;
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
             AND ", selected_attachment!("units.topology_id"),
        " AND NOT (", workspace_inventory_matches!("temp.rust_unit_summary_inventory_edges"), "))"
    ))?.query_row(params![
        snapshot.workspace_id.as_str(), snapshot.generation.0, snapshot.revision, unit_id
    ], |row| row.get(0))?)
}

/// First validation never republishes a unit already attempted in this pass.
/// Pending topology work blocks its transitive consumers, including unordered
/// edges. Once topology is available, genuine cycles retain the shared retries.
pub(super) fn publish_ready_carried(
    conn: &mut Connection,
    snapshot: &WorkspaceSnapshotId,
    state: &mut super::unit_summaries::UnitSummaryPassState,
    statements: &super::unit_summaries::StatementCounter,
    language: &dyn UnitSummaryLanguage,
    cancellation: &crate::CancellationToken,
) -> Result<()> {
    state.fence.require_current(conn, snapshot)?;
    reuse_current_carried_batch(conn, snapshot, state, language, cancellation)?;
    if state.report.cancelled {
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
      WHERE units.attempted=0 AND units.pending=0 AND units.topology_id IS NOT NULL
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
                    Ok(()) => {}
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
    Ok(())
}

const UNIT_SQL: &str = "SELECT units.topology_id,units.crate_key,units.label,attempt.content_witness
 FROM temp.rust_unit_summary_units units JOIN $stage.attempts attempt ON attempt.unit_key=units.crate_key WHERE units.unit_id=?1";
const MEMBERS_SQL: &str =
    "SELECT DISTINCT sources.blob_id,blobs.blob_oid,sources.rel_path,sources.source_kind
 FROM sources_selected sources JOIN main.blobs blobs ON blobs.id=sources.blob_id
 ORDER BY sources.rel_path,sources.source_kind,sources.blob_id";
const DEPENDENCIES_SQL: &str = "SELECT dependencies.extern_name,
 CASE WHEN dependencies.dependency_crate_key IS NULL THEN 'external' ELSE 'workspace' END,
 dependencies.dependency_crate_key,dependencies.dependency_kind,child.unit_id,
 COALESCE(target.crate_name,dependencies.extern_name)
 FROM $stage.dependencies dependencies LEFT JOIN temp.rust_unit_summary_units child
 ON child.crate_key=dependencies.dependency_crate_key
 LEFT JOIN main.rust_crate_topologies target ON target.topology_id=child.topology_id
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
 semantic.semantic_key,exports.target_crate_key,exports.target_module_path,exports.target_name,exports.target_kind,exports.target_occurrences
 FROM $stage.exports exports LEFT JOIN main.resolution_semantic_sites semantic
 ON exports.target_crate_key=exports.unit_key AND semantic.blob_id=exports.declaration_blob_id AND semantic.source_site=exports.declaration_site AND semantic.semantic_role='definition'
 WHERE exports.unit_key=?1 AND exports.visibility='public' ORDER BY exports.module_path,exports.namespace,exports.name";

// Resolve the source binder inside the retained topology/blob frame. Only
// target identity lookup below selects the current destination publication.
// Lead with the selected topology and module before probing the source key.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub const NAMED_REEXPORT_TARGETS_SQL: &str =
    "SELECT DISTINCT imports.target_crate_key, imports.target_module_path, imports.target_name
    FROM main.rust_crate_imports AS imports
    CROSS JOIN main.source_rust_import_targets AS source
      ON source.blob_id = imports.blob_id AND source.ordinal = imports.import_ordinal
    WHERE imports.topology_id = ?1 AND imports.module_path = ?2
      AND imports.namespace = ?3 AND imports.bound_name = ?4
      AND source.native_scope = imports.binder_scope
      AND source.bound_name = imports.bound_name AND source.is_glob = 0
      AND source.visibility <> 'private'
      AND EXISTS (
          SELECT 1 FROM main.rust_crate_container_sources AS member
          JOIN main.source_rust_module_scopes AS scope
            ON scope.blob_id = member.blob_id AND scope.ordinal = member.scope_ordinal
          WHERE member.topology_id = imports.topology_id
            AND member.container_path = imports.module_path AND member.blob_id = imports.blob_id
            AND scope.resolution_scope = imports.binder_scope
      )";

// A forwarded public-surface gap describes the topology's reachability graph,
// not this unit's own export or import inventory. A declared `pub mod` whose
// file is missing has a known binding and a known failed lookup, like the
// `unplaced_module` gaps the binding-completeness writer already excludes
// (#5661). Folding it into every member here marked the whole crate incomplete,
// so the import graph could not publish and a single file addition rebuilt the
// entire workspace. The surface facts stay in `rust_crate_gaps` and the
// topology digest for reachability and change sensitivity.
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

/// Compare Rust-specific publication with the generic summary producer.
// #11173: use the Copy-absence anti-join's key, independently of source role.
#[cfg(any(test, feature = "test-support"))]
fn assert_source_members(conn: &Connection, topology_id: i64, summary_id: i64) {
    let missing = conn
        .prepare_cached(
            "SELECT source.blob_id, source.rel_path, source.source_kind
             FROM main.rust_crate_container_sources AS source
             WHERE source.topology_id = ?1 AND NOT EXISTS (
                 SELECT 1 FROM main.resolution_unit_summary_members AS member
                 WHERE member.summary_id = ?2 AND member.blob_id = source.blob_id
                   AND member.rel_path = source.rel_path)
             ORDER BY source.rel_path, source.source_kind, source.blob_id",
        )
        .expect("prepare source-to-member invariant")
        .query_map(params![topology_id, summary_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .expect("read source-to-member invariant")
        .collect::<rusqlite::Result<Vec<_>>>()
        .expect("collect missing source members");
    assert!(
        missing.is_empty(),
        "topology {topology_id}, summary {summary_id}: sources missing members: {missing:?}"
    );
}

#[cfg(test)]
mod source_member_invariant_tests {
    use super::*;

    #[test]
    fn summary_barrier_decisions_match_legacy_with_mirror_reads_denied() {
        use super::super::connection_authorizer::{compose_guard, restore_guard_on_drop};
        use super::super::rust_crates::{
            RUST_SCHEDULE_SCHEMA_SQL, SQL_RUST_SUMMARY_DIRECT_DEPENDENTS, schedule_moved_dependents,
        };
        use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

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
                (5, provider, "provider", "lib"),
            ] {
                let digest = [id as u8 + 10; 32];
                conn.execute("INSERT INTO rust_crate_topologies(topology_id,topology_digest,crate_key,producer_epoch,
                    target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,publication_state,export_surface_digest)
                    VALUES(?1,?2,?3,?4,?5,?6,'2021','std',jsonb('[]'),?7,'complete',zeroblob(32))",
                    params![id,digest,key,epoch,kind,name,key == provider || key == missing])?;
                if id == 5 {
                    continue;
                }
                conn.execute("INSERT INTO rust_crate_versions(workspace_id,lang,generation,crate_key,valid_from,topology_id)
                    VALUES(?1,'rust',0,?2,1,?3)", params![workspace,key,id])?;
                let cargo_edge = key == direct || key == missing;
                if cargo_edge {
                    conn.execute("INSERT INTO rust_crate_dependencies VALUES(?1,'provider','workspace',?2,'build')",
                        params![id,provider])?;
                }
                if key != detached {
                    inventory.push(SummaryInventoryUnit {
                        key, label: format!("{name} [lib]"), topology_id: Some(id),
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
                    summary_id,topology_id) VALUES(?1,'rust',0,?2,1,?3,?3)", params![workspace,key,id])?;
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
            let old_direct = conn.prepare(
                "SELECT DISTINCT versions.crate_key
                 FROM rust_crate_dependencies AS dependencies
                 JOIN rust_crate_versions AS versions USING(topology_id)
                 WHERE dependencies.dependency_crate_key = ?3 AND versions.workspace_id = ?1
                   AND versions.lang = 'rust' AND versions.generation = ?2
                   AND versions.valid_until IS NULL",
            )?
                .query_map(params![workspace,0,provider], |r| r.get::<_, [u8;32]>(0))?
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
            let old_staged = conn.prepare("SELECT topology_id,crate_key,crate_name || ' [' || target_kind || ']'
                FROM rust_crate_topologies WHERE topology_id IN (1,3) ORDER BY topology_id")?
                .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, [u8;32]>(1)?, r.get::<_, String>(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            stage_inventory(conn, &inventory, &[0, 1, 2])?;
            let selected = [
                SummarySelection { key: provider, topology_id: 1, detached_label: None, selected_digest: Some([11; 32]) },
                SummarySelection { key: detached, topology_id: 3, detached_label: Some("detached.rs [detached]".into()),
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

            assert!(conn.is_autocommit());
            conn.flush_prepared_statement_cache();
            let restore = restore_guard_on_drop(conn);
            compose_guard(conn, |context: AuthContext<'_>| match context.action {
                AuthAction::Read { table_name: "rust_crate_topologies" | "rust_crate_versions" | "rust_crate_dependencies", .. } =>
                    Authorization::Deny,
                _ => Authorization::Allow,
            })?;
            assert!(conn.prepare("SELECT topology_id FROM rust_crate_topologies").is_err());
            let attached = attach_selections(conn, &selected)?;
            let staged = attached.iter().map(|(id, _)| {
                conn.prepare_cached("SELECT topology_id,crate_key,label FROM temp.rust_unit_summary_units WHERE unit_id=?1")?
                    .query_row([id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
            }).collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(staged, old_staged);
            let sealed_direct = conn.prepare(SQL_RUST_SUMMARY_DIRECT_DEPENDENTS)?
                .query_map(params![workspace,0,provider,snapshot.revision], |r| r.get::<_, [u8;32]>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(sealed_direct, [direct]);
            schedule_moved_dependents(conn, &schedule, &snapshot, &provider, "scc_peer")?;
            let actual_direct = schedule.prepare("SELECT crate_key FROM temp.rust_schedule_next")?
                .query_map([], |r| r.get::<_, [u8;32]>(0))?
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()?;
            assert_eq!(old_direct, actual_direct);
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
            conn.execute("INSERT INTO temp.rust_unit_summary_proven_reads VALUES(?1,?2,1)", params![direct,provider])?;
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

            // The selected summary and its interface are unchanged, but its
            // compatibility attachment has moved since the proof was taken.
            drop(restore);
            conn.execute("UPDATE rust_resolution_unit_summary_versions SET topology_id=5 WHERE unit_key=?1",
                [provider])?;
            assert_eq!(batch(conn)?, [detached]);
            assert_eq!(ordered(conn, 0)?, None);
            conn.execute("DELETE FROM resolution_unit_summary_consumed_units WHERE summary_id=3", [])?;
            stage_carried_candidates(conn, &snapshot, &RustUnitSummaries)?;
            assert!(batch(conn)?.is_empty());

            // Warm recovery selects its compatibility inputs before the carry
            // check. The intact direct reader still enters the bulk carry set.
            conn.execute("UPDATE rust_resolution_unit_summary_versions SET topology_id=1 WHERE unit_key=?1",
                [provider])?;
            super::super::unit_summaries::clear_pass(conn, &RustUnitSummaries)?;
            prepare_feature_stage(conn, None)?;
            conn.execute_batch(
                "INSERT INTO temp.rust_unit_summary_units(topology_id, crate_key, label, selected_digest)
                 SELECT versions.topology_id, versions.crate_key,
                        topologies.crate_name || ' [' || topologies.target_kind || ']',
                        topologies.topology_digest
                 FROM main.rust_crate_versions AS versions
                 JOIN main.rust_crate_topologies AS topologies ON topologies.topology_id = versions.topology_id
                 WHERE versions.valid_until IS NULL AND topologies.publication_state = 'complete'
                 ORDER BY versions.crate_key;
                 INSERT INTO temp.unit_summary_work(unit_id)
                 SELECT unit_id FROM temp.rust_unit_summary_units;
                 INSERT INTO temp.unit_summary_order(unit_id)
                 SELECT unit_id FROM temp.rust_unit_summary_units ORDER BY unit_id;
                 INSERT INTO temp.rust_unit_summary_inventory_edges(unit_key, dependency_key)
                 SELECT DISTINCT owner.crate_key, dependencies.dependency_crate_key
                 FROM temp.rust_unit_summary_units AS owner
                 JOIN main.rust_crate_dependencies AS dependencies ON dependencies.topology_id = owner.topology_id
                   AND dependencies.boundary = 'workspace';",
            )?;
            stage_carried_candidates(conn, &snapshot, &RustUnitSummaries)?;
            let warm_ids = conn.prepare("SELECT summary_id FROM temp.rust_unit_summary_carried ORDER BY summary_id")?
                .query_map([], |r| r.get::<_, i64>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            assert_eq!(warm_ids, [1, 2]);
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
        {
            let mut conn = store.read_conn().unwrap();
            conn.cleanup_before_checkin(
                super::super::rust_crates::derivation::CLEAR_VERIFICATION_SQL,
            );
            conn.execute_batch(super::super::rust_crates::derivation::CLEAR_VERIFICATION_SQL)
                .unwrap();
            conn.execute_batch("INSERT INTO cr_identity VALUES(zeroblob(32)); INSERT INTO cr_foreign VALUES(zeroblob(32),1,'dep');").unwrap();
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
                        content_key: super::super::rust_crates::derivation::TopologyDigest([0; 32])
                    },
                    None,
                    &crate::CancellationToken::default(),
                    |_| unreachable!()
                )
                .unwrap()
                .is_none()
            );
        }
        let conn = store.read_conn().unwrap();
        for table in ["cr_identity", "cr_foreign"] {
            let count: i64 = conn
                .query_row(&format!("SELECT count(*) FROM temp.{table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 0, "retained verification {table}");
        }
    }

    #[test]
    fn source_members_detects_omitted_members_of_each_kind() {
        // Minimal independent derivation tables keep this mutation local to the
        // assertion. Engine fixtures below exercise the real publishers/schema.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE rust_crate_container_sources (
                topology_id INTEGER, blob_id INTEGER, rel_path TEXT, source_kind TEXT);
             CREATE TABLE resolution_unit_summary_members (
                summary_id INTEGER, blob_id INTEGER, rel_path TEXT);
             INSERT INTO rust_crate_container_sources VALUES
                (1, 10, 'lib.rs', 'declared'), (1, 20, 'splice.rs', 'include');
             INSERT INTO resolution_unit_summary_members VALUES
                (2, 10, 'lib.rs'), (2, 20, 'splice.rs');",
        )
        .unwrap();
        assert_source_members(&conn, 1, 2);
        for kind in ["declared", "include"] {
            conn.execute_batch("SAVEPOINT mutation").unwrap();
            assert_eq!(
                conn.execute(
                    "DELETE FROM resolution_unit_summary_members WHERE blob_id IN (
                    SELECT blob_id FROM rust_crate_container_sources WHERE source_kind = ?1)",
                    [kind],
                )
                .unwrap(),
                1
            );
            let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_source_members(&conn, 1, 2);
            }));
            conn.execute_batch("ROLLBACK TO mutation; RELEASE mutation")
                .unwrap();
            assert!(failure.is_err(), "omitted {kind} member must be detected");
            assert_source_members(&conn, 1, 2);
        }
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
                        unit_key BLOB
                     );
                     -- Unit 1 is pending; units 2..=101 are carried, each reading the one
                     -- before, so all 101 are blocked and 100 are reuse candidates.
                     WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<101)
                     INSERT INTO temp.rust_unit_summary_units(unit_id, crate_key, label, topology_id, pending, attempted)
                     SELECT i, unhex(printf('%064x', i)), 'u' || i, NULL, i = 1, 0 FROM n;
                     INSERT INTO temp.rust_unit_summary_carried(unit_id, summary_id, topology_digest, topology_id)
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
            "CREATE TABLE rust_crate_versions(workspace_id TEXT,lang TEXT,generation INTEGER,crate_key BLOB,topology_id INTEGER,valid_from INTEGER,valid_until INTEGER);
             CREATE TABLE rust_resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER,topology_id INTEGER);
             CREATE TABLE resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,valid_until INTEGER,summary_id INTEGER);
             CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY,publication_state TEXT,derivation_identity BLOB,producer_epoch TEXT,interface_digest BLOB,lang TEXT NOT NULL DEFAULT 'rust');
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
            "INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,label,topology_id,pending)
             VALUES (1,?1,'f [lib]',101,0), (2,?2,'t [lib]',102,0), (3,?3,'c [lib]',103,0)",
            params![
                facade.as_slice(),
                transitive.as_slice(),
                consumer.as_slice()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_crate_versions VALUES
             (?1,'rust',0,?2,101,1,NULL),
             (?1,'rust',0,?3,102,1,NULL),
             (?1,'rust',0,?4,103,1,NULL)",
            params![
                snapshot.workspace_id.as_str(),
                facade.as_slice(),
                transitive.as_slice(),
                consumer.as_slice()
            ],
        )
        .unwrap();
        // Facade F has a matching live complete summary and is settled;
        // transitive T has staged topology 102 with pending=0 but NO summary.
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
            "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,201,101)",
            params![snapshot.workspace_id.as_str(), facade.as_slice()],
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
        assert_eq!(facade_read.selected, Some(101));
        assert_eq!(facade_read.availability, TopologyAvailability::Present);

        let transitive_read = check(transitive);
        assert_eq!(transitive_read.selected, None);
        assert_eq!(
            transitive_read.availability,
            TopologyAvailability::Unavailable
        );

        let unknown_read = check(unknown);
        assert_eq!(unknown_read.selected, None);
        assert_eq!(unknown_read.availability, TopologyAvailability::Absent);

        // Non-complete, mismatched topology_id, mismatched epoch, mismatched
        // derivation_identity, or a summary without its Rust context row (which
        // request-time selection requires) must also classify as Unavailable.
        for (summary_id, state, deriv, epoch, topo_id, context) in [
            (202, "building", identity, "epoch-1", 102, true),
            (203, "complete", identity, "epoch-1", 999, true),
            (204, "complete", [0xee; 32], "epoch-1", 102, true),
            (205, "complete", identity, "epoch-old", 102, true),
            (206, "complete", identity, "epoch-1", 102, false),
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
                "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,?3,?4)",
                params![
                    snapshot.workspace_id.as_str(),
                    transitive.as_slice(),
                    summary_id,
                    topo_id
                ],
            )
            .unwrap();
            let read = check(transitive);
            assert_eq!(
                (read.selected, read.availability),
                (None, TopologyAvailability::Unavailable),
                "variant ({state}, {epoch}, topo={topo_id}, context={context}) must stay Unavailable"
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
                selected: Some(101),
                availability: TopologyAvailability::Present,
                kind: ReadKind::ClosureBindings,
            },
            TopologyRead {
                unit_key: transitive,
                selected: None,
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
        // barrier_topology_read reports Present(Some(102)) and replaying a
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
            "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),1,202,102)",
            params![snapshot.workspace_id.as_str(), transitive.as_slice()],
        )
        .unwrap();
        conn.execute(
            "UPDATE temp.unit_summary_order SET unit_key = ?1 WHERE unit_id = 2",
            [transitive.as_slice()],
        )
        .unwrap();
        let published_t = check(transitive);
        assert_eq!(
            (published_t.selected, published_t.availability),
            (Some(102), TopologyAvailability::Present)
        );
        let mut retry_reader =
            ForeignReader::new(&conn, &snapshot, &language, "epoch-1", 3, &direct);
        let settled_handoff = [
            TopologyRead {
                unit_key: facade,
                selected: Some(101),
                availability: TopologyAvailability::Present,
                kind: ReadKind::ClosureBindings,
            },
            TopologyRead {
                unit_key: transitive,
                selected: Some(102),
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

        let (dep_summary_id, app_summary_id, app_topology_id) = store
            .conn
            .execute(move |conn| -> Result<(i64, i64, i64)> {
                let _fixture = super::super::sealed_families::Fixture::new(conn);
                conn.execute(
                    "INSERT INTO resolution_producer_epochs(lang, producer_epoch) VALUES('rust', 'test-epoch')
                     ON CONFLICT(lang) DO UPDATE SET producer_epoch = excluded.producer_epoch",
                    [],
                )?;
                conn.execute(
                    "INSERT INTO rust_crate_topologies(
                        topology_digest, crate_key, producer_epoch, target_kind, crate_name,
                        edition, prelude, cfg_atoms, inventory_complete, publication_state,
                        export_surface_digest, broad_complete)
                     VALUES(?1, ?2, 'test-epoch', 'lib', 'app', '2021', 'std', jsonb('[]'), 1, 'complete', zeroblob(32), 1)",
                    params![topology_digest.as_slice(), app_key.as_slice()],
                )?;
                let app_topology_id = conn.last_insert_rowid();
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
                    "INSERT INTO rust_resolution_unit_summary_versions(workspace_id,lang,generation,unit_key,valid_from,summary_id,topology_id)
                     VALUES(?1,'rust',0,?2,1,?3,?4)",
                    params!["b".repeat(64), app_key.as_slice(), app_summary_id, app_topology_id],
                )?;
                Ok((dep_summary_id, app_summary_id, app_topology_id))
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
                    "INSERT INTO temp.rust_unit_summary_units(unit_id, crate_key, label, topology_id, selected_digest, pending, attempted)
                     VALUES(1, ?1, 'dep', NULL, NULL, 0, 1), (2, ?2, 'app', ?3, ?4, 0, 0)",
                    params![
                        dep_key.as_slice(),
                        app_key.as_slice(),
                        app_topology_id,
                        topology_digest.as_slice()
                    ],
                )?;
                conn.execute(
                    "INSERT INTO temp.rust_unit_summary_carried(unit_id, summary_id, topology_digest, topology_id)
                     VALUES(2, ?1, ?2, ?3)",
                    params![app_summary_id, topology_digest.as_slice(), app_topology_id],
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

// Selective extern-crate macro_use produces crate-root legacy blockers even
// when the root has no binding name. Keep them in the topology differential.
#[cfg(any(test, feature = "test-support"))]
const SUMMARY_ONLY_BLOCKER_TEST_PREDICATE: &str = "b.name<>'' AND b.reason='unknown_activation'
 AND b.evidence_kind IN ('declaration','import','owner')
 AND b.evidence_unit_key=(SELECT unit_key FROM resolution_unit_summaries WHERE summary_id=b.summary_id)
 AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_binding_owners owner
   WHERE owner.summary_id=b.summary_id AND owner.owner_handle=b.owner_handle AND owner.kind='module'
   AND ((NOT EXISTS(
     SELECT 1 FROM rust_resolution_unit_summary_binding_names name
     WHERE name.summary_id=b.summary_id AND name.owner_handle=b.owner_handle AND name.name=b.name)
   AND NOT (owner.module_path='crate' AND b.namespace='macro' AND b.evidence_kind='import'
     AND EXISTS(SELECT 1 FROM rust_summary_inventory_blocker_links link
       JOIN rust_summary_inventory_decisions decision USING(summary_id,decision_id)
       WHERE link.summary_id=b.summary_id AND link.owner_handle=b.owner_handle
         AND link.namespace=b.namespace AND link.name=b.name AND link.blocker_ordinal=b.blocker_ordinal
         AND decision.subject_level='binding' AND decision.mirror_subject='crate::' || b.name
         AND decision.source_kind='import' AND decision.source_namespace='macro'
         AND decision.source_module_path='crate')))
   OR EXISTS(SELECT 1 FROM rust_summary_inventory_blocker_links link
     JOIN rust_summary_inventory_decisions decision USING(summary_id,decision_id)
     WHERE link.summary_id=b.summary_id AND link.owner_handle=b.owner_handle
       AND link.namespace=b.namespace AND link.name=b.name AND link.blocker_ordinal=b.blocker_ordinal
       AND decision.subject_level='binding'
       AND decision.mirror_subject<>owner.module_path || '::' || b.name)))";

#[cfg(any(test, feature = "test-support"))]
pub(super) fn assert_differential(conn: &Connection, snapshot: &WorkspaceSnapshotId) {
    let topology_count: usize = conn
        .prepare_cached(
            "SELECT count(*) FROM main.rust_crate_versions AS versions
             JOIN main.rust_crate_topologies AS topology USING(topology_id)
             WHERE versions.workspace_id = ?1 AND versions.lang = 'rust'
               AND versions.generation = ?2 AND versions.valid_from <= ?3
               AND (versions.valid_until IS NULL OR ?3 < versions.valid_until)
               AND topology.publication_state = 'complete'",
        )
        .expect("prepare Rust topology count")
        .query_row(
            rusqlite::params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision
            ],
            |row| row.get(0),
        )
        .expect("count selected Rust topology versions");
    let crosswalk = {
        let mut statement = conn
            .prepare_cached(
                "SELECT topology.topology_id, topology.crate_key, topology.crate_name,
                        summary.summary_id
                 FROM main.rust_crate_versions AS versions
                 JOIN main.rust_crate_topologies AS topology
                   ON topology.topology_id = versions.topology_id
                 JOIN main.resolution_unit_summary_versions AS summary
                   ON summary.workspace_id = versions.workspace_id
                  AND summary.lang = versions.lang AND summary.generation = versions.generation
                  AND summary.unit_key = versions.crate_key
                 JOIN main.resolution_unit_summaries AS headers
                   ON headers.summary_id = summary.summary_id
                 WHERE versions.workspace_id = ?1 AND versions.lang = 'rust'
                   AND versions.generation = ?2
                   AND versions.valid_from <= ?3
                   AND (versions.valid_until IS NULL OR ?3 < versions.valid_until)
                   AND summary.valid_from <= ?3
                   AND (summary.valid_until IS NULL OR ?3 < summary.valid_until)
                   AND headers.lang = 'rust' AND headers.unit_kind = 'rust_crate'
                   AND headers.publication_state = 'complete'
                 ORDER BY topology.crate_key",
            )
            .expect("prepare Rust summary crosswalk");
        statement
            .query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    snapshot.revision
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .expect("read Rust summary crosswalk")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect Rust summary crosswalk")
    };
    assert_eq!(
        topology_count,
        crosswalk.len(),
        "Rust topology-to-summary crosswalk missing rows at workspace {} generation {} revision {}",
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        snapshot.revision
    );

    for (topology_id, crate_key, crate_name, summary_id) in crosswalk {
        // Membership first: the column comparisons below read members, and a
        // missing member must be reported as such, not as a column mismatch.
        assert_source_members(conn, topology_id, summary_id);
        let read_residual = |sql: &str, ids: &[i64]| {
            conn.prepare_cached(sql)
                .expect("prepare residual differential")
                .query_map(rusqlite::params_from_iter(ids), |row| {
                    row.get::<_, String>(0)
                })
                .expect("read residual differential")
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
                .expect("collect residual differential")
        };
        // The topology retains the discovery row for an overlapping subject
        // and one cfg declaration per content key. Compare those same
        // elements here. The staged row oracle checks the expanded mirror.
        assert_set_equal(
            &format!("{crate_name} residual gaps"),
            &read_residual(
                "SELECT json_array(gap_kind,subject,json(detail)) FROM rust_crate_gaps
                 WHERE topology_id=?1 AND gap_kind IN ('unknown_activation','inactive_placement')",
                &[topology_id],
            ),
            &read_residual(
                "SELECT json_array(gap.gap_kind,gap.subject,json(CASE
                   WHEN discovery.detail IS NOT NULL THEN discovery.detail
                   WHEN gap.gap_kind='unknown_activation' AND json_type(gap.detail,'$.evidence')='array' THEN (
                     SELECT json_object('evidence',json_group_array(json(body) ORDER BY ordinal))
                     FROM (
                       SELECT item.key AS ordinal,item.value AS body,
                              row_number() OVER (PARTITION BY json(item.value) ORDER BY item.key) AS occurrence
                       FROM json_each(gap.detail,'$.evidence') AS item
                     )
                     WHERE occurrence=1 OR (json_type(body,'$.declaration_id') IS NULL
                       AND json_type(body,'$.import_ordinal') IS NULL))
                   ELSE gap.detail END))
                 FROM rust_resolution_unit_summary_gaps AS gap
                 LEFT JOIN rust_crate_gaps AS discovery ON discovery.topology_id=?2
                  AND discovery.gap_kind=gap.gap_kind AND discovery.subject=gap.subject
                  AND gap.gap_kind='unknown_activation' AND json_type(discovery.detail,'$.evidence') IS NULL
                  AND EXISTS(SELECT 1 FROM json_each(gap.detail,'$.evidence') AS item
                             WHERE json(item.value)=json(discovery.detail))
                 WHERE gap.summary_id=?1 AND gap.gap_kind IN ('unknown_activation','inactive_placement')",
                &[summary_id, topology_id],
            ),
        );
        // Compare the residual reader columns, not the unrelated import-id domain.
        for (family, expected_sql, actual_sql) in [
            (
                "broad active placement members",
                "SELECT DISTINCT json_array(CASE container_path WHEN '' THEN 'crate' ELSE container_path END, rel_path, source_kind) FROM rust_crate_container_sources WHERE topology_id=?1",
                "SELECT DISTINCT json_array(CASE placement.container_path WHEN '' THEN 'crate' ELSE placement.container_path END, member.rel_path, member.source_role) FROM resolution_unit_summary_placements AS placement JOIN resolution_unit_summary_members AS member USING(summary_id, member_ordinal) WHERE placement.summary_id=?1",
            ),
            (
                "residual import routes",
                "SELECT DISTINCT json_array(module_path, blob_id, import_ordinal, binder_scope, namespace, bound_name, hex(target_crate_key), target_module_path, target_name) FROM rust_crate_imports WHERE topology_id=?1",
                "SELECT DISTINCT json_array(route.module_path, member.blob_id, route.route_ordinal, route.binder_scope, route.namespace, route.bound_name, hex(route.target_unit_key), route.target_module_path, route.target_name) FROM rust_resolution_unit_summary_import_routes AS route JOIN resolution_unit_summary_members AS member USING(summary_id, member_ordinal) WHERE route.summary_id=?1",
            ),
            (
                "exports",
                "SELECT DISTINCT json_array(module_path, namespace, name, origin, visibility, restricted_module_path, hex(target_crate_key), target_module_path, target_name) FROM rust_crate_exports WHERE topology_id=?1",
                "SELECT DISTINCT json_array(module_path, namespace, name, origin, visibility, restricted_module_path, hex(CASE WHEN origin='declaration' THEN (SELECT unit_key FROM resolution_unit_summaries WHERE summary_id=?1) ELSE target_unit_key END), CASE WHEN origin='declaration' THEN module_path ELSE target_module_path END, CASE WHEN origin='declaration' THEN name ELSE target_name END) FROM rust_resolution_unit_summary_exports WHERE summary_id=?1 AND surface='test'",
            ),
            (
                // A summary declaration row names the member that holds the topology's declaring
                // blob and its declaring site. A topology re-export row names the re-exporting
                // file (site 0) and the summary row has no member, so only declarations are compared.
                "export declaration placements",
                "SELECT json_array(e.module_path, e.namespace, e.name, e.visibility, e.restricted_module_path, e.declaration_blob_id, e.declaration_site, json_array(b.blob_oid, b.lang, hex(b.parse_variant))) FROM rust_crate_exports e JOIN blobs b ON b.id=e.declaration_blob_id WHERE e.topology_id=?1 AND e.origin='declaration'",
                "SELECT json_array(e.module_path, e.namespace, e.name, e.visibility, e.restricted_module_path, m.blob_id, e.declaration_site, json_array(b.blob_oid, b.lang, hex(b.parse_variant))) FROM rust_resolution_unit_summary_exports e JOIN resolution_unit_summary_members m ON m.summary_id=e.summary_id AND m.member_ordinal=e.declaration_member_ordinal JOIN blobs b ON b.id=m.blob_id WHERE e.summary_id=?1 AND e.surface='test' AND e.origin='declaration'",
            ),
            (
                // The impl chase reads a module's sources as (blob, path) of the members placed at it.
                "impl chase sources",
                "SELECT json_array(container_path, blob_id, rel_path) FROM rust_crate_container_sources WHERE topology_id=?1",
                "SELECT json_array(CASE p.container_path WHEN '' THEN 'crate' ELSE p.container_path END, m.blob_id, m.rel_path) FROM resolution_unit_summary_placements p JOIN resolution_unit_summary_members m ON m.summary_id=p.summary_id AND m.member_ordinal=p.member_ordinal WHERE p.summary_id=?1",
            ),
            (
                // Multiplicity: one row per placed member, not per distinct blob.
                "impl chase source multiplicity",
                "SELECT json_array(container_path, count(*)) FROM rust_crate_container_sources WHERE topology_id=?1 GROUP BY container_path",
                "SELECT json_array(CASE p.container_path WHEN '' THEN 'crate' ELSE p.container_path END, count(*)) FROM resolution_unit_summary_placements p JOIN resolution_unit_summary_members m ON m.summary_id=p.summary_id AND m.member_ordinal=p.member_ordinal WHERE p.summary_id=?1 GROUP BY p.container_path",
            ),
            (
                // The route readers (named steps, aliases) read every route of the selected unit.
                "reexport routes",
                "SELECT json_array(module_path, bound_name, hex(target_crate_key), target_module_path, target_name, visibility, restricted_module_path) FROM rust_crate_reexport_routes WHERE topology_id=?1",
                "SELECT json_array(module_path, bound_name, hex(target_unit_key), target_module_path, target_name, visibility, restricted_module_path) FROM rust_resolution_unit_summary_reexport_routes WHERE summary_id=?1",
            ),
            (
                "glob reexport routes",
                "SELECT json_array(module_path, hex(target_crate_key), target_module_path, visibility, restricted_module_path) FROM rust_crate_glob_reexport_routes WHERE topology_id=?1",
                "SELECT json_array(module_path, hex(target_unit_key), target_module_path, visibility, restricted_module_path) FROM rust_resolution_unit_summary_glob_reexport_routes WHERE summary_id=?1",
            ),
            (
                "declarations without a member",
                "SELECT json_array(?1) WHERE 0",
                "SELECT json_array(e.module_path, e.namespace, e.name) FROM rust_resolution_unit_summary_exports e WHERE e.summary_id=?1 AND e.origin='declaration' AND e.declaration_member_ordinal IS NULL",
            ),
            (
                "export container declarations",
                "SELECT json_array(e.module_path, e.name, e.declaration_blob_id, e.declaration_site, p.declaration_kind) FROM rust_crate_exports e JOIN source_native_declaration_bridges bridge ON bridge.blob_id=e.declaration_blob_id AND bridge.source_site=e.declaration_site JOIN source_rust_declaration_properties p ON p.blob_id=bridge.blob_id AND p.declaration_id=bridge.declaration_id WHERE e.topology_id=?1 AND e.origin='declaration' AND e.namespace='type' AND p.declaration_kind IN (1,4,5)",
                "SELECT json_array(e.module_path, e.name, m.blob_id, e.declaration_site, p.declaration_kind) FROM rust_resolution_unit_summary_exports e JOIN resolution_unit_summary_members m ON m.summary_id=e.summary_id AND m.member_ordinal=e.declaration_member_ordinal JOIN source_native_declaration_bridges bridge ON bridge.blob_id=m.blob_id AND bridge.source_site=e.declaration_site JOIN source_rust_declaration_properties p ON p.blob_id=bridge.blob_id AND p.declaration_id=bridge.declaration_id WHERE e.summary_id=?1 AND e.surface='test' AND e.origin='declaration' AND e.namespace='type' AND p.declaration_kind IN (1,4,5)",
            ),
            (
                "open export inventory gaps",
                "SELECT json_array(gap_kind, subject) FROM rust_crate_gaps WHERE topology_id=?1 AND gap_kind='open_export_inventory' AND subject NOT LIKE 'public-module-surface:%'",
                "SELECT json_array(gap_kind, subject) FROM rust_resolution_unit_summary_gaps WHERE summary_id=?1 AND gap_kind='open_export_inventory'",
            ),
            (
                "containers",
                "SELECT DISTINCT json_array(container_path, kind) FROM rust_crate_containers WHERE topology_id=?1",
                "SELECT json_array(module_path, kind) FROM rust_resolution_unit_summary_container_attributes WHERE summary_id=?1",
            ),
            (
                "residual parent placements",
                "SELECT DISTINCT json_array(container_path, blob_id, rel_path, scope_ordinal, source_kind, enum_scope_node_key) FROM rust_crate_container_sources WHERE topology_id=?1",
                "SELECT DISTINCT json_array(placement.module_path, member.blob_id, member.rel_path, placement.scope_ordinal, placement.source_kind, placement.enum_scope_node_key) FROM temp.rust_unit_summary_placements AS placement JOIN resolution_unit_summary_members AS member USING(summary_id, member_ordinal) WHERE placement.summary_id=?1",
            ),
        ] {
            assert_set_equal(
                &format!("{crate_name} {family}"),
                &read_residual(expected_sql, &[topology_id]),
                &read_residual(actual_sql, &[summary_id]),
            );
        }

        let digest = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
            &super::surface_relations::list_digest(super::surface_relations::RUST_RELATIONS),
        );
        for (family, expected, actual) in [
            ("inactive inputs", "SELECT DISTINCT json_array('inactive_source',rel_path) FROM rust_crate_inactive_placements WHERE topology_id=?1".to_owned(),
             "SELECT json_array(source_role,rel_path) FROM resolution_unit_summary_input_files WHERE summary_id=?1 AND source_role='inactive_source'"),
            ("inactive placements", format!("SELECT DISTINCT json_array(p.module_path,i.input_ordinal,p.placement,ids.surface_ordinal,p.activation) FROM rust_crate_inactive_placements p JOIN resolution_unit_summary_input_files i ON i.summary_id={summary_id} AND i.source_role='inactive_source' AND i.rel_path=p.rel_path LEFT JOIN surface_sets sets ON sets.blob_id=p.blob_id AND sets.list_digest=x'{digest}' LEFT JOIN surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=7 AND ids.dense_id=p.scope_ordinal WHERE p.topology_id=?1"),
             "SELECT json_array(module_path,input_file_ordinal,placement,module_scope_surface_ordinal,activation) FROM rust_resolution_unit_summary_inactive_placements WHERE summary_id=?1"),
            ("broad completeness", "SELECT json_array(broad_complete) FROM rust_crate_topologies WHERE topology_id=?1".to_owned(),
             "SELECT json_array(broad_complete) FROM rust_resolution_unit_summary_contexts WHERE summary_id=?1"),
            ("public surface gaps", "SELECT json_array(gap_kind,subject) FROM rust_crate_gaps WHERE topology_id=?1 AND subject LIKE 'public-module-surface:%'".to_owned(),
             "SELECT json_array(gap_kind,subject) FROM rust_resolution_unit_summary_public_surface_gaps WHERE summary_id=?1"),
            // Conditional bindings are derived during summary publication.
            ("mirrored gaps", "SELECT json_array(gap_kind,subject) FROM rust_crate_gaps WHERE topology_id=?1".to_owned(),
             "SELECT json_array(gap_kind,subject) FROM rust_resolution_unit_summary_all_gaps WHERE summary_id=?1 AND gap_kind<>'conditional_binding'"),
            // Binding authority: the same rows with own references compared as the
            // member's blob and dense ids, and every multiplicity kept. A declaration
            // target also names the member's rel_path: the topology side derives it
            // from the placement sources, so a member picked by blob alone differs. Handles,
            // ordinals and row ids are summary-local and not compared.
            ("binding owners",
             "SELECT json_array(o.module_path,o.kind,o.rel_path,o.blob_id,o.native_scope,o.closed,(SELECT json_array(p.module_path,p.kind,p.rel_path,p.blob_id,p.native_scope) FROM rust_crate_binding_owners p WHERE p.owner_id=o.parent_owner_id)) FROM rust_crate_binding_owners o WHERE o.topology_id=?1".to_owned(),
             "SELECT json_array(o.module_path,o.kind,COALESCE(m.rel_path,''),m.blob_id,o.native_scope,o.closed,(SELECT json_array(p.module_path,p.kind,COALESCE(pm.rel_path,''),pm.blob_id,p.native_scope) FROM rust_resolution_unit_summary_binding_owners p LEFT JOIN resolution_unit_summary_members pm ON pm.summary_id=p.summary_id AND pm.member_ordinal=p.member_ordinal WHERE p.summary_id=o.summary_id AND p.owner_handle=o.parent_owner_handle)) FROM rust_resolution_unit_summary_binding_owners o LEFT JOIN resolution_unit_summary_members m ON m.summary_id=o.summary_id AND m.member_ordinal=o.member_ordinal WHERE o.summary_id=?1"),
            ("binding names",
             "SELECT json_array(o.module_path,o.kind,o.rel_path,o.blob_id,o.native_scope,n.namespace,n.name,n.complete) FROM rust_crate_binding_names n JOIN rust_crate_binding_owners o ON o.owner_id=n.owner_id WHERE o.topology_id=?1".to_owned(),
             "SELECT json_array(o.module_path,o.kind,COALESCE(m.rel_path,''),m.blob_id,o.native_scope,n.namespace,n.name,n.complete) FROM rust_resolution_unit_summary_binding_names n JOIN rust_resolution_unit_summary_binding_owners o ON o.summary_id=n.summary_id AND o.owner_handle=n.owner_handle LEFT JOIN resolution_unit_summary_members m ON m.summary_id=o.summary_id AND m.member_ordinal=o.member_ordinal WHERE n.summary_id=?1"),
            // The summary writes each alternative once per target occurrence, so
            // the topology side repeats each row target_occurrences times.
            ("binding alternatives",
             "WITH RECURSIVE multiplicity(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM multiplicity WHERE n<(SELECT COALESCE(max(target_occurrences),1) FROM rust_crate_binding_alternatives)) SELECT json_array(o.module_path,o.kind,o.rel_path,o.blob_id,o.native_scope,a.namespace,a.name,hex(a.target_crate_key),a.target_module_path,a.target_name,a.target_container_path,a.origin,a.visibility,a.restricted_module_path,a.glob_visibility,a.glob_restricted_module_path,json(CASE WHEN a.target_crate_key=t.crate_key THEN CASE WHEN a.declaration_blob_id IS NULL THEN json_array('anchor') ELSE json_array('local',a.declaration_blob_id,a.declaration_site,a.generated_declaration_id,(SELECT min(rel_path) FROM (SELECT DISTINCT s.rel_path AS rel_path FROM rust_crate_container_sources s WHERE s.topology_id=o.topology_id AND s.blob_id=a.declaration_blob_id AND (s.container_path IN (SELECT a.target_module_path WHERE a.origin='declaration' OR a.declaration_site IS NULL UNION SELECT CASE e.origin WHEN 'declaration' THEN e.module_path ELSE e.target_module_path END FROM rust_crate_exports e WHERE a.origin<>'declaration' AND a.declaration_site IS NOT NULL AND e.topology_id=o.topology_id AND e.module_path=a.target_module_path AND e.namespace=a.namespace AND e.name=a.target_name AND e.declaration_blob_id=a.declaration_blob_id AND e.declaration_site=a.declaration_site) OR NOT EXISTS(SELECT 1 FROM rust_crate_container_sources s2 WHERE s2.topology_id=o.topology_id AND s2.blob_id=a.declaration_blob_id AND s2.container_path IN (SELECT a.target_module_path WHERE a.origin='declaration' OR a.declaration_site IS NULL UNION SELECT CASE e.origin WHEN 'declaration' THEN e.module_path ELSE e.target_module_path END FROM rust_crate_exports e WHERE a.origin<>'declaration' AND a.declaration_site IS NOT NULL AND e.topology_id=o.topology_id AND e.module_path=a.target_module_path AND e.namespace=a.namespace AND e.name=a.target_name AND e.declaration_blob_id=a.declaration_blob_id AND e.declaration_site=a.declaration_site))) ))) END ELSE json_array('foreign',hex(a.target_crate_key),a.target_module_path,a.target_kind,a.namespace,'declaration') END),json(CASE WHEN a.origin='glob' THEN json_array(hex(a.provider_crate_key),a.provider_module_path,CASE WHEN a.provider_rel_path<>'' THEN json_array(po.rel_path,po.blob_id,po.native_scope) END) END)) FROM rust_crate_binding_alternatives a JOIN multiplicity ON multiplicity.n<=a.target_occurrences JOIN rust_crate_binding_owners o ON o.owner_id=a.owner_id JOIN rust_crate_topologies t ON t.topology_id=o.topology_id LEFT JOIN rust_crate_binding_owners po ON a.provider_rel_path<>'' AND po.topology_id=o.topology_id AND po.module_path=a.provider_module_path AND po.rel_path=a.provider_rel_path AND po.scope_identity=a.provider_scope_identity WHERE o.topology_id=?1".to_owned(),
             "SELECT json_array(o.module_path,o.kind,COALESCE(m.rel_path,''),m.blob_id,o.native_scope,a.namespace,a.name,hex(a.target_unit_key),a.target_module_path,a.target_name,a.target_container_path,a.origin,a.visibility,a.restricted_module_path,a.glob_visibility,a.glob_restricted_module_path,json(CASE a.target_form WHEN 'anchor' THEN json_array('anchor') WHEN 'foreign' THEN json_array('foreign',hex(a.target_unit_key),a.target_module_path,a.target_kind,a.target_namespace,a.target_origin) ELSE json_array('local',tm.blob_id,a.target_site,a.target_declaration_id,tm.rel_path) END),json(CASE a.provider_form WHEN 'none' THEN NULL ELSE json_array(hex(a.provider_unit_key),a.provider_module_path,CASE a.provider_form WHEN 'local' THEN json_array(pm.rel_path,pm.blob_id,a.provider_native_scope) END) END)) FROM rust_resolution_unit_summary_binding_alternatives a JOIN rust_resolution_unit_summary_binding_owners o ON o.summary_id=a.summary_id AND o.owner_handle=a.owner_handle LEFT JOIN resolution_unit_summary_members m ON m.summary_id=o.summary_id AND m.member_ordinal=o.member_ordinal LEFT JOIN resolution_unit_summary_members tm ON tm.summary_id=a.summary_id AND tm.member_ordinal=a.target_member_ordinal LEFT JOIN resolution_unit_summary_members pm ON pm.summary_id=a.summary_id AND pm.member_ordinal=a.provider_member_ordinal WHERE a.summary_id=?1"),
            ("binding blockers",
             "SELECT json_array(o.module_path,o.kind,o.rel_path,o.blob_id,o.native_scope,b.namespace,b.name,b.reason,b.boundary,hex(b.evidence_crate_key),b.evidence_module_path,b.evidence_kind,json(CASE WHEN b.evidence_crate_key<>t.crate_key THEN json_array('foreign',hex(b.evidence_crate_key),b.evidence_module_path) WHEN b.evidence_kind='owner' THEN json_array('owner',b.evidence_module_path) WHEN b.evidence_form='unplaced' THEN json_array('unplaced') ELSE json_array('local',es.rel_path,es.blob_id,b.evidence_key) END)) FROM rust_crate_binding_blockers b JOIN rust_crate_binding_owners o ON o.owner_id=b.owner_id JOIN rust_crate_topologies t ON t.topology_id=o.topology_id LEFT JOIN rust_crate_container_sources es ON b.evidence_crate_key=t.crate_key AND b.evidence_form='local' AND es.topology_id=o.topology_id AND es.container_path=b.evidence_module_path AND es.rel_path=b.evidence_rel_path WHERE o.topology_id=?1".to_owned(),
             "SELECT json_array(o.module_path,o.kind,COALESCE(m.rel_path,''),m.blob_id,o.native_scope,b.namespace,b.name,b.reason,b.boundary,hex(b.evidence_unit_key),b.evidence_module_path,b.evidence_kind,json(CASE b.evidence_form WHEN 'foreign' THEN json_array('foreign',hex(b.evidence_unit_key),b.evidence_module_path) WHEN 'owner' THEN json_array('owner',(SELECT eo.module_path FROM rust_resolution_unit_summary_binding_owners eo WHERE eo.summary_id=b.summary_id AND eo.owner_handle=b.evidence_owner_handle)) WHEN 'unplaced' THEN json_array('unplaced') ELSE json_array('local',em.rel_path,em.blob_id,COALESCE(b.evidence_declaration_id,b.evidence_invocation_occurrence_id,b.evidence_import_ordinal)) END)) FROM rust_resolution_unit_summary_binding_blockers b JOIN rust_resolution_unit_summary_binding_owners o ON o.summary_id=b.summary_id AND o.owner_handle=b.owner_handle LEFT JOIN resolution_unit_summary_members m ON m.summary_id=o.summary_id AND m.member_ordinal=o.member_ordinal LEFT JOIN resolution_unit_summary_members em ON em.summary_id=b.summary_id AND em.member_ordinal=b.evidence_member_ordinal WHERE b.summary_id=?1"),
            // Generated item names (#11173 M5 lane 2). The topology row is keyed by blob and
            // declaration; the summary row by member, so a file that is a member in two
            // roles repeats it. A reader sees the blob-keyed multiset, so the summary side is
            // compared as that multiset: DISTINCT over the blob-level columns, with every
            // other duplicate kept (a repeated name from two invocations stays two rows).
            ("generated names",
             "SELECT json_array(items.module_path,items.namespace,items.name,items.visibility,items.restricted_module_path,items.blob_id,items.invocation_occurrence_id,items.declaration_id,items.module_item) FROM rust_crate_macro_items items WHERE items.topology_id=?1".to_owned(),
             "SELECT DISTINCT json_array(names.module_path,names.namespace,names.name,names.visibility,names.restricted_module_path,members.blob_id,names.invocation_occurrence_id,names.declaration_id,names.module_item) FROM rust_resolution_unit_summary_generated_names names JOIN resolution_unit_summary_members members ON members.summary_id=names.summary_id AND members.member_ordinal=names.member_ordinal WHERE names.summary_id=?1"),
            // Inherent impls: one topology row per member role of the impl's file, because
            // the topology coalesces the module placements of one physical impl. A subject
            // in this unit is compared as the member's blob and path, the dense site and the
            // member's role; one in another unit as its name form. The subject member is
            // the one the declaring module path places.
            ("inherent impls",
             "SELECT json_array(i.impl_rel_path,i.impl_blob_id,src.source_kind,i.impl_site,i.impl_declaration_id,json(CASE WHEN i.subject_unit_key=t.crate_key THEN json_array('local',i.subject_rel_path,i.subject_declaration_blob_id,i.subject_declaration_site,(SELECT min(s.source_kind) FROM rust_crate_container_sources s WHERE s.topology_id=i.topology_id AND s.container_path=i.subject_module_path AND s.blob_id=i.subject_declaration_blob_id AND s.rel_path=i.subject_rel_path)) ELSE json_array('foreign',hex(i.subject_unit_key),i.subject_module_path,i.subject_kind,i.subject_namespace,i.subject_name,i.subject_origin) END)) FROM rust_crate_inherent_impls i JOIN rust_crate_topologies t ON t.topology_id=i.topology_id JOIN (SELECT DISTINCT blob_id,rel_path,source_kind FROM rust_crate_container_sources WHERE topology_id=?1) src ON src.blob_id=i.impl_blob_id AND src.rel_path=i.impl_rel_path WHERE i.topology_id=?1".to_owned(),
             "SELECT json_array(im.rel_path,im.blob_id,im.source_role,h.impl_site,h.impl_declaration_id,json(CASE h.subject_form WHEN 'local_site' THEN json_array('local',sm.rel_path,sm.blob_id,h.subject_site,sm.source_role) ELSE json_array('foreign',hex(h.subject_unit_key),h.subject_module_path,h.subject_kind,h.subject_namespace,h.subject_name,h.subject_origin) END)) FROM rust_resolution_unit_summary_inherent_impls h JOIN resolution_unit_summary_members im ON im.summary_id=h.summary_id AND im.member_ordinal=h.impl_member_ordinal LEFT JOIN resolution_unit_summary_members sm ON sm.summary_id=h.summary_id AND sm.member_ordinal=h.subject_member_ordinal WHERE h.summary_id=?1"),
            ("unresolved inherent impls",
             "SELECT json_array(u.spelling,u.impl_rel_path,u.impl_blob_id,src.source_kind,u.impl_site,u.impl_declaration_id,u.reason,u.target_module_path) FROM rust_crate_unresolved_inherent_impls u JOIN (SELECT DISTINCT blob_id,rel_path,source_kind FROM rust_crate_container_sources WHERE topology_id=?1) src ON src.blob_id=u.impl_blob_id AND src.rel_path=u.impl_rel_path WHERE u.topology_id=?1".to_owned(),
             "SELECT json_array(u.spelling,im.rel_path,im.blob_id,im.source_role,u.impl_site,u.impl_declaration_id,u.reason,u.target_module_path) FROM rust_resolution_unit_summary_unresolved_inherent_impls u JOIN resolution_unit_summary_members im ON im.summary_id=u.summary_id AND im.member_ordinal=u.impl_member_ordinal WHERE u.summary_id=?1"),
            // Impl children and Copy absence read these in place of the topology rows
            // (#11173 M3 family 3). Trait impls are compared as the impl member, its
            // role, site and declaration: the pair of resolved endpoints must exist
            // for exactly the impls the topology resolved on both ends. Match each
            // impl's owning module scope (#14990) so an included file with an inline
            // `mod` does not cross-join both roles; LEFT JOIN keeps any unmatched
            // topology impl visible as a NULL source_kind mismatch instead of hiding it.
            ("trait impl endpoints",
             format!(
                 "SELECT DISTINCT json_array(t.impl_rel_path,t.impl_blob_id,src.source_kind,t.impl_site,t.impl_declaration_id) \
                  FROM rust_crate_trait_impls t \
                  LEFT JOIN (\
                    SELECT DISTINCT relation.blob_id, relation.impl_site, owners.rel_path, owners.source_kind \
                    FROM resolution_trait_implementations AS relation \
                    JOIN rust_crate_container_sources AS owners \
                      ON owners.topology_id = ?1 AND owners.blob_id = relation.blob_id\
                    {IMPL_OWNER_SCOPE_JOIN_SQL} \
                    WHERE relation.side = 'subject' AND relation.terminal_spelling IS NOT NULL \
                      AND {IMPL_OWNER_SCOPE_PREDICATE_SQL}\
                  ) src ON src.blob_id=t.impl_blob_id AND src.rel_path=t.impl_rel_path AND src.impl_site=t.impl_site \
                  WHERE t.topology_id=?1"
             ),
             "SELECT DISTINCT json_array(m.rel_path,m.blob_id,m.source_role,s.impl_site,s.impl_declaration_id) FROM rust_resolution_unit_summary_trait_endpoints s JOIN rust_resolution_unit_summary_trait_endpoints r ON r.summary_id=s.summary_id AND r.member_ordinal=s.member_ordinal AND r.owner_module_path=s.owner_module_path AND r.source_relation_key=s.source_relation_key AND r.endpoint_role='trait' AND r.endpoint_state='resolved' JOIN resolution_unit_summary_members m ON m.summary_id=s.summary_id AND m.member_ordinal=s.member_ordinal WHERE s.summary_id=?1 AND s.endpoint_role='subject' AND s.endpoint_state='resolved'"),
            // Copy absence counts inherent impls per impl member, no longer per blob.
            ("inherent impl counts per member",
             "SELECT json_array(i.impl_rel_path,src.source_kind,i.impl_declaration_id,count(*)) FROM rust_crate_inherent_impls i JOIN (SELECT DISTINCT blob_id,rel_path,source_kind FROM rust_crate_container_sources WHERE topology_id=?1) src ON src.blob_id=i.impl_blob_id AND src.rel_path=i.impl_rel_path WHERE i.topology_id=?1 GROUP BY i.impl_rel_path,src.source_kind,i.impl_declaration_id".to_owned(),
             "SELECT json_array(m.rel_path,m.source_role,h.impl_declaration_id,count(*)) FROM rust_resolution_unit_summary_inherent_impls h JOIN resolution_unit_summary_members m ON m.summary_id=h.summary_id AND m.member_ordinal=h.impl_member_ordinal WHERE h.summary_id=?1 GROUP BY m.member_ordinal,h.impl_declaration_id"),
            // A foreign inherent subject is a name form; it must name exactly the
            // declaration the topology row names, through exactly one export.
            ("foreign inherent subjects",
             "SELECT json_array(hex(i.subject_unit_key),i.subject_module_path,i.subject_kind,i.subject_namespace,i.subject_name,i.subject_origin,i.impl_rel_path,i.impl_declaration_id) FROM rust_crate_inherent_impls i JOIN rust_crate_topologies t ON t.topology_id=i.topology_id WHERE i.topology_id=?1 AND i.subject_unit_key<>t.crate_key".to_owned(),
             "SELECT json_array(hex(h.subject_unit_key),h.subject_module_path,h.subject_kind,h.subject_namespace,h.subject_name,h.subject_origin,im.rel_path,h.impl_declaration_id) FROM rust_resolution_unit_summary_inherent_impls h JOIN resolution_unit_summary_members im ON im.summary_id=h.summary_id AND im.member_ordinal=h.impl_member_ordinal WHERE h.summary_id=?1 AND h.subject_form='foreign'"),
            // Copy absence and inventory readiness read the topology header's flags through
            // the summary's topology id; the summary copies must agree with them.
            ("publication flags",
             "SELECT json_array(inventory_complete,publication_state) FROM rust_crate_topologies WHERE topology_id=?1".to_owned(),
             "SELECT json_array(c.inventory_complete,s.publication_state) FROM rust_resolution_unit_summary_contexts c JOIN resolution_unit_summaries s ON s.summary_id=c.summary_id WHERE c.summary_id=?1"),
        ] {
            let read = |sql: &str, id| {
                let mut rows = conn.prepare_cached(sql).expect("prepare representation differential")
                    .query_map([id], |row| row.get::<_,String>(0)).expect("read representation differential")
                    .collect::<rusqlite::Result<Vec<_>>>().expect("collect representation differential");
                rows.sort();
                rows
            };
            let published = if family == "binding blockers" {
                read(&format!("{actual} AND NOT ({SUMMARY_ONLY_BLOCKER_TEST_PREDICATE})"), summary_id)
            } else {
                read(actual, summary_id)
            };
            assert_eq!(read(&expected,topology_id),published,"{crate_name} {family}");
        }

        // #11173: crate-name readers consume these copied context fields.
        let context_rows = |sql: &str, id: i64| {
            conn.prepare_cached(sql)
                .expect("prepare Rust crate-name context differential")
                .query_map([id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .expect("read Rust crate-name context differential")
                .collect::<rusqlite::Result<Vec<_>>>()
                .expect("collect Rust crate-name context differential")
        };
        let expected_context = context_rows(
            "SELECT target_kind, crate_name FROM main.rust_crate_topologies WHERE topology_id = ?1",
            topology_id,
        );
        let actual_context = context_rows(
            "SELECT target_kind, crate_name FROM main.rust_resolution_unit_summary_contexts WHERE summary_id = ?1",
            summary_id,
        );
        assert_eq!(
            expected_context, actual_context,
            "{crate_name} crate-name context for unit {crate_key:?}"
        );

        let expected_members = {
            let mut statement = conn
                .prepare_cached(
                    "SELECT DISTINCT blob_id, rel_path, source_kind
                     FROM main.rust_crate_container_sources
                     WHERE topology_id = ?1",
                )
                .expect("prepare Rust topology members");
            statement
                .query_map([topology_id], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .expect("read Rust topology members")
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
                .expect("collect Rust topology members")
        };
        let actual_members = {
            let mut statement = conn
                .prepare_cached(
                    "SELECT blob_id, rel_path, source_role
                     FROM main.resolution_unit_summary_members
                     WHERE summary_id = ?1",
                )
                .expect("prepare Rust summary members");
            statement
                .query_map([summary_id], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                })
                .expect("read Rust summary members")
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
                .expect("collect Rust summary members")
        };
        assert_set_equal(
            &format!("{crate_name} members"),
            &expected_members,
            &actual_members,
        );

        let expected_exports = {
            let mut statement = conn
                .prepare_cached(
                    "SELECT namespace, name FROM main.rust_crate_exports
                     WHERE topology_id = ?1 AND visibility = 'public'",
                )
                .expect("prepare Rust topology exports");
            let names = statement
                .query_map([topology_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .expect("read Rust topology exports")
                .collect::<rusqlite::Result<Vec<_>>>()
                .expect("collect Rust topology exports");
            names
                .into_iter()
                .map(|(namespace, name)| {
                    let (identity_id, _) = identity_for_name(conn, &namespace, &name)
                        .expect("lookup Rust export identity")
                        .unwrap_or_else(|| {
                            panic!(
                                "{crate_name} export {namespace}:{name} lacks its shared identity"
                            )
                        });
                    (identity_id, namespace)
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        let actual_exports = {
            let mut statement = conn
                .prepare_cached(
                    "SELECT identity_id, namespace
                     FROM main.resolution_unit_summary_exports
                     WHERE summary_id = ?1 AND visibility = 'exported'",
                )
                .expect("prepare Rust summary exports");
            statement
                .query_map([summary_id], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
                })
                .expect("read Rust summary exports")
                .collect::<rusqlite::Result<std::collections::BTreeSet<_>>>()
                .expect("collect Rust summary exports")
        };
        let missing_exports = expected_exports
            .difference(&actual_exports)
            .map(|(identity_id, namespace)| {
                let spelling: String = conn
                    .prepare_cached("SELECT spelling FROM main.resolution_identities WHERE id = ?1")
                    .expect("prepare Rust export spelling lookup")
                    .query_row([identity_id], |row| row.get(0))
                    .expect("lookup missing Rust export spelling");
                let topology_rows = {
                    let mut statement = conn
                        .prepare_cached(
                            "SELECT module_path, origin, declaration_blob_id, declaration_site
                             FROM main.rust_crate_exports
                             WHERE topology_id = ?1 AND namespace = ?2 AND name = ?3
                               AND visibility = 'public'
                             ORDER BY module_path, origin",
                        )
                        .expect("prepare missing Rust export detail");
                    statement
                        .query_map(params![topology_id, namespace, spelling], |row| {
                            Ok((
                                row.get::<_, String>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, i64>(2)?,
                                row.get::<_, i64>(3)?,
                            ))
                        })
                        .expect("read missing Rust export detail")
                        .collect::<rusqlite::Result<Vec<_>>>()
                        .expect("collect missing Rust export detail")
                };
                ((*identity_id, namespace.clone(), spelling), topology_rows)
            })
            .collect::<Vec<_>>();
        assert_set_equal(
            &format!("{crate_name} exports missing-details={missing_exports:?}"),
            &expected_exports,
            &actual_exports,
        );

        let expected_dependencies = {
            let mut statement = conn
                .prepare_cached(
                    "SELECT extern_name, boundary, dependency_crate_key, dependency_kind
                     FROM main.rust_crate_dependencies WHERE topology_id = ?1",
                )
                .expect("prepare Rust topology dependencies");
            statement
                .query_map([topology_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                })
                .expect("read Rust topology dependencies")
                .map(|row| {
                    let (extern_name, boundary, dependency_key, dependency_kind) =
                        row.expect("decode Rust topology dependency");
                    let key = match (boundary.as_str(), dependency_key) {
                        ("workspace", Some(key)) => {
                            digest_from_row(key).expect("Rust workspace dependency key is 32 bytes")
                        }
                        ("external", None) => external_unit_key(&extern_name),
                        ("std", None) => standard_unit_key(&extern_name),
                        other => {
                            panic!("{crate_name} has invalid dependency boundary/key {other:?}")
                        }
                    };
                    let boundary = if boundary == "std" {
                        "standard".to_owned()
                    } else {
                        boundary
                    };
                    (extern_name, dependency_kind, boundary, key)
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        let actual_dependencies = {
            let mut statement = conn
                .prepare_cached(
                    "SELECT names.extern_name, names.dependency_kind, dependency.boundary,
                            dependency.dependency_unit_key
                     FROM main.rust_unit_summary_dependency_names AS names
                     JOIN main.resolution_unit_summary_dependencies AS dependency
                       ON dependency.summary_id = names.summary_id
                      AND dependency.dependency_ordinal = names.dependency_ordinal
                     WHERE names.summary_id = ?1 AND dependency.boundary IN ('workspace', 'external', 'standard')",
                )
                .expect("prepare Rust summary dependencies");
            statement
                .query_map([summary_id], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                })
                .expect("read Rust summary dependencies")
                .map(|row| {
                    let (extern_name, dependency_kind, boundary, key) =
                        row.expect("decode Rust summary dependency");
                    (
                        extern_name,
                        dependency_kind,
                        boundary,
                        digest_from_row(key).expect("Rust summary dependency key is 32 bytes"),
                    )
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(crate_key.len(), 32, "{crate_name} crate key width");
        assert_set_equal(
            &format!("{crate_name} dependencies"),
            &expected_dependencies,
            &actual_dependencies,
        );

        let expected_prelude: String = conn
            .prepare_cached("SELECT prelude FROM main.rust_crate_topologies WHERE topology_id = ?1")
            .expect("prepare Rust topology prelude")
            .query_row([topology_id], |row| row.get(0))
            .expect("read Rust topology prelude");
        let actual_prelude: String = conn
            .prepare_cached(
                "SELECT prelude FROM main.rust_resolution_unit_summary_contexts WHERE summary_id = ?1",
            )
            .expect("prepare Rust summary prelude")
            .query_row([summary_id], |row| row.get(0))
            .expect("read Rust summary prelude");
        assert_eq!(expected_prelude, actual_prelude, "{crate_name} prelude");
    }
}

#[cfg(any(test, feature = "test-support"))]
fn assert_set_equal<T: Ord + Debug>(
    label: &str,
    expected: &std::collections::BTreeSet<T>,
    actual: &std::collections::BTreeSet<T>,
) {
    let expected_only = expected.difference(actual).collect::<Vec<_>>();
    let actual_only = actual.difference(expected).collect::<Vec<_>>();
    assert!(
        expected_only.is_empty() && actual_only.is_empty(),
        "Rust summary differential failed for {label}: topology-only={expected_only:?}, summary-only={actual_only:?}"
    );
}

pub(crate) const BARRIER_TOPOLOGY_READ_SQL: &str = concat!(
    "SELECT CASE
  WHEN units.pending = 0 AND units.topology_id IS NOT NULL AND EXISTS (
    SELECT 1 ",
    super::rust_crates::derivation::selected_rust_publication_joins!(
        prefix: "FROM",
        unit: "units.crate_key",
        topology: "units.topology_id",
        workspace: "?2",
        generation: "?3",
        revision: "?4",
        derivation_identity: "?5",
        profile_digest: "?6",
        producer_epoch: "?7"
    ),
    "
  )
  THEN units.topology_id
  ELSE NULL
END
FROM temp.rust_unit_summary_units AS units
WHERE units.crate_key = ?1"
);

pub(super) fn barrier_topology_read(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    language: &dyn UnitSummaryLanguage,
    producer_epoch: &str,
    unit_key: [u8; 32],
) -> Result<super::rust_crates::derivation::TopologyRead> {
    let row: Option<Option<i64>> = conn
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
            |row| row.get(0),
        )
        .optional()?;
    use super::rust_crates::derivation::{TopologyAvailability, TopologyRead};
    let (selected, availability) = match row {
        Some(Some(id)) => (Some(id), TopologyAvailability::Present),
        Some(None) => (None, TopologyAvailability::Unavailable),
        None => (None, TopologyAvailability::Absent),
    };
    Ok(TopologyRead {
        unit_key,
        selected,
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
        if selected != read.selected || availability != read.availability {
            return Err(StoreError::stale_resolution(format!(
                "Rust topology read changed before summary publication: {read:?}, barrier topology {selected:?}"
            )));
        }
        let summary = reader.fetch(read.unit_key)?;
        if summary.is_some() != read.selected.is_some() {
            return Err(StoreError::stale_resolution(format!(
                "Rust topology read availability changed before summary publication: {read:?}, barrier summary {summary:?}"
            )));
        }
        reader.note(read.unit_key, read.kind);
    }
    Ok(())
}

const RETAINED_UNIT_SQL: &str =
    "SELECT units.topology_id, topologies.crate_key, units.label, topologies.topology_digest
    FROM temp.rust_unit_summary_units AS units
    JOIN main.rust_crate_topologies AS topologies ON topologies.topology_id = units.topology_id
    WHERE units.unit_id = ?1";

const RETAINED_MEMBERS_SQL: &str =
    "SELECT sources.blob_id, blobs.blob_oid, sources.rel_path, sources.source_kind,
       EXISTS(SELECT 1 FROM main.workspace_file_versions AS selected
          WHERE selected.workspace_id = ?2 AND selected.lang = 'rust' AND selected.generation = ?3
            AND selected.rel_path = sources.rel_path AND selected.blob_oid = blobs.blob_oid
            AND COALESCE(selected.file_present, 1) = 1 AND selected.valid_from <= ?4
            AND (selected.valid_until IS NULL OR ?4 < selected.valid_until))
    FROM (SELECT DISTINCT blob_id, rel_path, source_kind
          FROM main.rust_crate_container_sources WHERE topology_id = ?1) AS sources
    JOIN main.blobs AS blobs ON blobs.id = sources.blob_id
    ORDER BY sources.rel_path, sources.source_kind, sources.blob_id";

const RETAINED_INACTIVE_INPUT_FILES_SQL: &str =
    "SELECT files.rel_path, files.blob_id, COALESCE(blobs.blob_oid, selected.blob_oid)
    FROM (SELECT DISTINCT rel_path, blob_id FROM main.rust_crate_inactive_placements
          WHERE topology_id = ?1) AS files
    LEFT JOIN main.blobs AS blobs ON blobs.id = files.blob_id
    LEFT JOIN main.workspace_file_versions AS selected
      ON selected.workspace_id = ?2 AND selected.lang = 'rust' AND selected.generation = ?3
     AND selected.rel_path = files.rel_path AND selected.valid_from <= ?4
     AND (selected.valid_until IS NULL OR ?4 < selected.valid_until)
    ORDER BY files.rel_path";

const RETAINED_DEPENDENCIES_SQL: &str = "SELECT dependencies.extern_name, dependencies.boundary,
       dependencies.dependency_crate_key, dependencies.dependency_kind,
       child.unit_id, COALESCE(target.crate_name, dependencies.extern_name)
    FROM main.rust_crate_dependencies AS dependencies
    LEFT JOIN temp.rust_unit_summary_units AS child
      ON child.crate_key = dependencies.dependency_crate_key
    LEFT JOIN main.rust_crate_topologies AS target ON target.topology_id = child.topology_id
    WHERE dependencies.topology_id = ?1
    ORDER BY dependencies.extern_name";

/// Read the attached topology inputs for a verified reuse turn.
pub(super) fn retained_reuse_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_id: i64,
) -> Result<UnitInputs> {
    let (topology_id, unit_key, label, topology_digest): (i64, Vec<u8>, String, Vec<u8>) = conn
        .prepare_cached(RETAINED_UNIT_SQL)?
        .query_row([unit_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
    legacy_inputs(
        conn,
        snapshot,
        unit_id,
        topology_id,
        digest_from_row(unit_key)?,
        label,
        &topology_digest,
    )
}

#[allow(clippy::too_many_arguments)]
fn legacy_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_id: i64,
    topology_id: i64,
    unit_key: [u8; 32],
    label: String,
    topology_digest: &[u8],
) -> Result<UnitInputs> {
    let mut members = Vec::new();
    {
        let mut statement = conn.prepare_cached(RETAINED_MEMBERS_SQL)?;
        let mut rows = statement.query(params![
            topology_id,
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
        ])?;
        while let Some(row) = rows.next()? {
            let rel_path = row.get::<_, String>(2)?;
            if !row.get::<_, bool>(4)? {
                return Err(StoreError::stale_resolution(format!(
                    "{label}: retained Rust member {rel_path} changed before summary reuse"
                )));
            }
            members.push(UnitMember {
                blob_id: row.get(0)?,
                blob_oid: row.get(1)?,
                rel_path,
                source_role: row.get(3)?,
            });
        }
    }

    let mut input_files: Vec<UnitInputFile> = Vec::new();
    {
        let mut statement = conn.prepare_cached(RETAINED_INACTIVE_INPUT_FILES_SQL)?;
        let mut rows = statement.query(params![
            topology_id,
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision
        ])?;
        while let Some(row) = rows.next()? {
            let rel_path: String = row.get(0)?;
            let blob_id: Option<i64> = row.get(1)?;
            let oid: String = row.get(2)?;
            assert!(
                input_files
                    .last()
                    .is_none_or(|last| last.rel_path != rel_path),
                "{label}: inactive file {rel_path} has more than one blob"
            );
            let value = match blob_id {
                Some(blob_id) => match member_input_for_derivation(conn, "rust", blob_id, &oid)? {
                    MemberInput::Surface(fingerprint) => InputFileValue::Fingerprint(fingerprint),
                    MemberInput::NoFactsOid(oid) => InputFileValue::NoFactsOid(oid),
                },
                None => InputFileValue::NoFactsOid(oid),
            };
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
        topology_id,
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
        let mut statement = conn.prepare_cached(RETAINED_DEPENDENCIES_SQL)?;
        let mut rows = statement.query([topology_id])?;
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
                    let digest =
                        external_dependency_digest(&extern_name, &dependency_kind, &producer_epoch);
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
    let member_ordinals = super::unit_summaries::member_ordinals(&members);
    let mut placements = Vec::new();
    let mut containers = Vec::new();
    let mut statement = conn.prepare_cached("SELECT container_path, parent_container_path, rel_path, source_kind, scope_ordinal, blob_id FROM rust_crate_container_sources WHERE topology_id=?1 ORDER BY container_path, rel_path, source_kind")?;
    let mut rows = statement.query([topology_id])?;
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

impl UnitSummaryLanguage for RustUnitSummaries {
    fn lang(&self) -> &'static str {
        "rust"
    }

    fn unit_kind(&self) -> &'static str {
        "rust_crate"
    }

    fn derivation_identity(&self) -> [u8; 32] {
        rust_unit_summary_derivation_identity()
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
        let (topology_id, unit_key, label, topology_digest): (i64, Vec<u8>, String, Vec<u8>) = conn
            .prepare_cached(&staged::sql(UNIT_SQL))?
            .query_row([unit_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?;
        let unit_key = digest_from_row(unit_key)?;
        #[cfg(any(test, feature = "test-support"))]
        staged::note_input_assembly(&label);

        let mut members = Vec::new();
        {
            let mut statement = conn.prepare_cached(&staged::with_sources(MEMBERS_SQL))?;
            let mut rows = statement.query(params![unit_id, unit_key.as_slice()])?;
            while let Some(row) = rows.next()? {
                members.push(UnitMember {
                    blob_id: row.get(0)?,
                    blob_oid: row.get(1)?,
                    rel_path: row.get(2)?,
                    source_role: row.get(3)?,
                });
            }
        }

        let mut input_files = conn.prepare_cached(&staged::sql("SELECT source_role,rel_path,input_value_kind,input_value FROM $stage.input_files WHERE unit_key=?1 ORDER BY source_role,rel_path"))?
            .query_map([unit_key.as_slice()],|row| {
                let role:String=row.get(0)?;
                Ok(UnitInputFile {
                    role:match role.as_str(){"inactive_source"=>UnitSummaryInputRole::InactiveSource,"own_manifest"=>UnitSummaryInputRole::OwnManifest,"workspace_manifest"=>UnitSummaryInputRole::WorkspaceManifest,"cargo_config"=>UnitSummaryInputRole::CargoConfig,other=>panic!("unknown staged input role {other:?}")},
                    rel_path:row.get(1)?,value:InputFileValue::from_stored(row.get(2)?,row.get(3)?),
                })
            })?.collect::<rusqlite::Result<Vec<_>>>()?;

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
            topology_id,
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
        let member_ordinals = super::unit_summaries::member_ordinals(&members);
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
        let (topology_id,inventory_complete,public_surface_digest):(i64,bool,Vec<u8>)=conn
            .prepare_cached(&staged::sql("SELECT units.topology_id,context.inventory_complete,context.public_surface_digest FROM temp.rust_unit_summary_units units JOIN $stage.context context ON context.unit_key=units.crate_key WHERE units.unit_id=?1"))?
            .query_row([unit.unit_id],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?)))?;
        let public_surface_digest = digest_from_row(public_surface_digest)?;
        let topology_reads = reader.take_topology_reads().ok_or_else(|| StoreError::corrupt(format!(
            "Rust topology {topology_id} has no transient foreign-read witness; re-derive topology before publishing its summary"
        )))?;
        replay_topology_reads(conn, reader, &topology_reads)?;

        let mut has_incomplete_gap = false;
        {
            let mut statement = conn.prepare_cached(&staged::with_gaps(GAPS_SQL))?;
            let mut rows = statement.query(params![unit.unit_id, unit.unit_key.as_slice()])?;
            while let Some(row) = rows.next()? {
                let kind: String = row.get(0)?;
                let kind = rust_gap_kind(&kind)?;
                has_incomplete_gap |= rust_gap_kind_is_incomplete(kind);
            }
        }
        has_incomplete_gap |= dependencies.iter().any(|dependency| !dependency.available);

        let dependency_ordinals = super::unit_summaries::dependency_ordinals(dependencies);
        let mut walk = export_walk::ExportWalk::default();
        let dependency_keys_by_extern = super::unit_summaries::dependency_keys_by_name(unit);

        let mut exports = Vec::new();
        // Identity, namespace, declaration blob and declaration site.
        type ExportKey = (i64, String, UnitExportTarget);
        // Identity digest, origin, alias dependency ordinal, alias digest and
        // declaration key.
        type ExportSignature = ([u8; 32], &'static str, Option<usize>, Option<[u8; 32]>);
        let mut export_keys: HashMap<ExportKey, (ExportSignature, usize)> = HashMap::new();
        {
            let mut statement = conn.prepare_cached(&staged::sql(EXPORTS_SQL))?;
            let mut rows = statement.query([unit.unit_key.as_slice()])?;
            while let Some(row) = rows.next()? {
                let module_path: String = row.get(0)?;
                let namespace: String = row.get(1)?;
                let name: String = row.get(2)?;
                let rust_origin: String = row.get(3)?;
                let target_unit_key = digest_from_row(row.get(7)?)?;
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
                let (identity_id, identity_digest) = identity_for_name(conn, &namespace, &name)?
                    .ok_or_else(|| {
                        StoreError::corrupt(format!(
                            "{}: public export {module_path}::{name} has no Rust name identity",
                            unit.label
                        ))
                    })?;
                let (origin, alias_dependency_ordinal, alias_identity_id, alias_identity_digest) =
                    if rust_origin == "declaration" {
                        ("declaration", None, None, None)
                    } else {
                        let target = walk.export_target(
                            conn,
                            reader,
                            unit.unit_key,
                            topology_id,
                            &namespace,
                            (digest_from_row(row.get(7)?)?, row.get(8)?, row.get(9)?),
                            &dependency_ordinals,
                        )?;
                        let Some(target) = target else {
                            has_incomplete_gap = true;
                            continue;
                        };
                        (
                            "reexport",
                            target.dependency_ordinal,
                            Some(target.identity.identity_id),
                            Some(target.identity.identity_digest),
                        )
                    };
                let (origin, alias_dependency_ordinal, alias_identity_id, alias_identity_digest) =
                    if origin == "reexport"
                        && alias_dependency_ordinal.is_none()
                        && alias_identity_id == Some(identity_id)
                    {
                        // `pub use` can expose a declaration under its existing
                        // identity inside this crate. The shared key is declaration
                        // based, so retain the direct declaration instead of a
                        // self-alias that carries no additional lookup information.
                        ("declaration", None, None, None)
                    } else {
                        (
                            origin,
                            alias_dependency_ordinal,
                            alias_identity_id,
                            alias_identity_digest,
                        )
                    };
                let export_key = (identity_id, namespace.clone(), export_target.clone());
                let export_signature = (
                    identity_digest,
                    origin,
                    alias_dependency_ordinal,
                    alias_identity_digest,
                );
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
                        continue;
                    }
                    if previous.1 == "reexport"
                        && origin == "reexport"
                        && previous.0 == export_signature.0
                        && previous.3 == export_signature.3
                    {
                        // One declaration can be reached through two dependency
                        // routes. Keep a deterministic representative, like the
                        // equivalent enum exports normalized in f19adadba7.
                        if alias_dependency_ordinal < previous.2 {
                            exports[index] = export;
                            export_keys.insert(export_key, (export_signature, index));
                        }
                    } else if previous.1 == "declaration" && origin == "reexport" {
                        exports[index] = export;
                        export_keys.insert(export_key, (export_signature, index));
                    } else if previous.1 == "reexport" && origin == "declaration" {
                        continue;
                    } else {
                        return Err(StoreError::corrupt(format!(
                            "{}: Rust export {module_path}::{namespace}:{name} collides at target {export_key:?} with different identity or re-export target: previous={previous:?}, current={export_signature:?}",
                            unit.label
                        )));
                    }
                } else {
                    let index = exports.len();
                    exports.push(export);
                    export_keys.insert(export_key, (export_signature, index));
                }
            }
        }

        let imports = self.imports(
            conn,
            topology_id,
            unit,
            &dependency_ordinals,
            &dependency_keys_by_extern,
        )?;
        has_incomplete_gap |= imports.iter().any(|import| import.state == "unresolved");
        let complete = inventory_complete && !has_incomplete_gap;
        let outputs = UnitOutputs {
            exports,
            imports,
            gaps: Vec::new(),
            complete,
            // Reuse the topology's producer digest so summary cutoff follows the same surface algorithm.
            public_surface_digest: Some(public_surface_digest),
        };
        Ok(outputs)
    }

    fn write_language_rows(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit: &UnitInputs,
        dependencies: &[ConsumedDependency],
        summary_id: i64,
        reader: &mut ForeignReader<'_>,
    ) -> Result<usize> {
        write_rust_summary_rows(conn, snapshot, unit, dependencies, summary_id, reader)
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
        let valid_from: i64 = conn.prepare_cached("SELECT valid_from FROM resolution_unit_summary_versions
             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
               AND profile_digest = zeroblob(32) AND unit_key = ?3 AND summary_id = ?4 AND valid_until IS NULL")?.query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    unit.unit_key.as_slice(),
                    summary_id
                ],
                |row| row.get(0),
            )
            .map_err(|error| {
                StoreError::new(error.to_string()).context(format!(
                    "{}: reading shared summary version for key {:?}, summary {summary_id}",
                    unit.label, unit.unit_key
                ))
            })?;
        let (topology_id, manifest_file_version_id): (i64, Option<i64>) = conn
            .prepare_cached(
                "SELECT topology_id, manifest_file_version_id FROM rust_crate_versions
             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
               AND crate_key = ?3 AND valid_from <= ?4
               AND (valid_until IS NULL OR ?4 < valid_until)",
            )?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    unit.unit_key.as_slice(),
                    snapshot.revision
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|error| {
                StoreError::new(error.to_string()).context(format!(
                    "{}: reading manifest version for Rust topology {} at revision {}",
                    unit.label, unit.unit_id, snapshot.revision
                ))
            })?;
        // A real per-unit profile digest arrives when configured selections can coexist.
        conn.prepare_cached(
            "INSERT INTO rust_resolution_unit_summary_versions(
                 workspace_id, lang, generation, unit_key, valid_from, summary_id,
                 manifest_file_version_id, topology_id, profile_digest)
             VALUES(?1, 'rust', ?2, ?3, ?4, ?5, ?6, ?7, zeroblob(32))
             ON CONFLICT(workspace_id, lang, generation, unit_key, valid_from)
             DO UPDATE SET summary_id = excluded.summary_id,
                           manifest_file_version_id = excluded.manifest_file_version_id,
                           topology_id = excluded.topology_id",
        )?
        .execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            unit.unit_key.as_slice(),
            valid_from,
            summary_id,
            manifest_file_version_id,
            topology_id
        ])?;
        let (written, staged_evidence) =
            declared_inputs::write_state(conn, &unit.unit_key, summary_id)?;
        if staged_evidence {
            walk_receipt::write_receipt(conn, &unit.unit_key, summary_id)?;
        }
        Ok(1 + written)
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
           CROSS JOIN rust_crate_versions selected
           WHERE context.summary_id=?6 AND context.target_kind='detached'
             AND selected.workspace_id=?1 AND selected.lang='rust' AND selected.generation=?2
             AND selected.crate_key=?3 AND selected.valid_from<=?4
             AND (selected.valid_until IS NULL OR ?4<selected.valid_until)
             AND NOT EXISTS (
               SELECT 1 FROM rust_resolution_unit_summary_versions attachment
               WHERE attachment.workspace_id=?1 AND attachment.lang='rust' AND attachment.generation=?2
                 AND attachment.unit_key=?3 AND attachment.profile_digest=zeroblob(32)
                 AND attachment.valid_from=?5 AND attachment.summary_id=?6
                 AND attachment.topology_id=selected.topology_id
                 AND attachment.manifest_file_version_id IS selected.manifest_file_version_id
             )
         )"
    )?.query_row(params![snapshot.workspace_id.as_str(), snapshot.generation.0, key,
        snapshot.revision, opened, summary], |row| row.get(0))?)
}

/// The canonical producer-owned metadata recipe, shared by normal publication
/// and repair after validated unchanged-summary reuse.
fn write_selected_version(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    unit_key: &[u8; 32],
    label: &str,
    summary_id: i64,
) -> Result<usize> {
    let valid_from: i64 = conn.prepare_cached("SELECT valid_from FROM resolution_unit_summary_versions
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
    let (topology_id, manifest_file_version_id): (i64, Option<i64>) = conn
        .prepare_cached(
            "SELECT topology_id, manifest_file_version_id FROM rust_crate_versions
         WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
           AND crate_key = ?3 AND valid_from <= ?4
           AND (valid_until IS NULL OR ?4 < valid_until)",
        )?
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                unit_key.as_slice(),
                snapshot.revision
            ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .map_err(|error| {
            StoreError::new(error.to_string()).context(format!(
                "{}: reading manifest version for Rust unit {:?} at revision {}",
                label, unit_key, snapshot.revision
            ))
        })?;
    // A real per-unit profile digest arrives when configured selections can coexist.
    conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_versions(
             workspace_id, lang, generation, unit_key, valid_from, summary_id,
             manifest_file_version_id, topology_id, profile_digest)
         VALUES(?1, 'rust', ?2, ?3, ?4, ?5, ?6, ?7, zeroblob(32))
         ON CONFLICT(workspace_id, lang, generation, unit_key, valid_from)
         DO UPDATE SET summary_id = excluded.summary_id,
                       manifest_file_version_id = excluded.manifest_file_version_id,
                       topology_id = excluded.topology_id",
    )?
    .execute(params![
        snapshot.workspace_id.as_str(),
        snapshot.generation.get(),
        unit_key.as_slice(),
        valid_from,
        summary_id,
        manifest_file_version_id,
        topology_id
    ])?;
    let (written, staged_evidence) = declared_inputs::write_state(conn, unit_key, summary_id)?;
    if staged_evidence {
        walk_receipt::write_receipt(conn, unit_key, summary_id)?;
    }
    Ok(1 + written)
}

pub(super) const REPAIR_VERSION_CANDIDATES_SQL: &str = "SELECT units.crate_key,units.label,version.summary_id
 FROM json_each(?5) output
 CROSS JOIN temp.rust_unit_summary_units units ON units.topology_id=output.value
 CROSS JOIN temp.unit_summary_order settled ON settled.unit_id=units.unit_id AND settled.unit_key=units.crate_key
 CROSS JOIN main.rust_crate_topologies topology ON topology.topology_id=units.topology_id AND topology.crate_key=units.crate_key
 CROSS JOIN main.resolution_unit_summary_versions version
 CROSS JOIN main.resolution_unit_summaries summary ON summary.summary_id=version.summary_id
 CROSS JOIN main.rust_crate_versions source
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
       AND publication.digest=topology.topology_digest)
   AND source.workspace_id=?1 AND source.lang='rust' AND source.generation=?2
   AND source.crate_key=units.crate_key AND source.topology_id=units.topology_id
   AND source.valid_from<=?3 AND (source.valid_until IS NULL OR ?3<source.valid_until)
   AND (current.summary_id IS NOT version.summary_id OR current.topology_id IS NOT units.topology_id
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

fn write_rust_summary_rows(
    conn: &Connection,
    _snapshot: &WorkspaceSnapshotId,
    unit: &UnitInputs,
    dependencies: &[ConsumedDependency],
    summary_id: i64,
    reader: &mut ForeignReader<'_>,
) -> Result<usize> {
    let topology_id: i64 = conn
        .prepare_cached("SELECT topology_id FROM temp.rust_unit_summary_units WHERE unit_id = ?1")?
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
        "rust_resolution_unit_summary_inherent_impls",
        "rust_resolution_unit_summary_unresolved_inherent_impls",
        "resolution_unit_summary_input_files",
        "rust_resolution_unit_summary_gaps",
        "rust_resolution_unit_summary_contexts",
        "rust_resolution_unit_summary_container_attributes",
        "rust_resolution_unit_summary_trait_endpoints",
    ] {
        conn.execute(
            &format!("DELETE FROM {table} WHERE summary_id = ?1"),
            [summary_id],
        )?;
    }
    // The declared list is the one the key hashed; its position is the ordinal.
    let mut extra_rows = 0;
    for (ordinal, file) in unit.input_files.iter().enumerate() {
        extra_rows += conn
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
            ])?;
    }
    // The stored values are the ones lookup_digest hashed, since both read
    // `unit.input_files`; reading them back catches a codec that drifts.
    #[cfg(debug_assertions)]
    {
        let stored = conn
            .prepare_cached("/* debug-only */ SELECT input_value_kind,input_value FROM resolution_unit_summary_input_files WHERE summary_id=?1 ORDER BY input_ordinal")?
            .query_map([summary_id], |row| {
                Ok(InputFileValue::from_stored(row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        debug_assert!(
            stored.len() == unit.input_files.len()
                && stored
                    .iter()
                    .zip(&unit.input_files)
                    .all(|(stored, file)| *stored == file.value),
            "stored input values differ from the hashed input files"
        );
    }
    let mut rows_written = extra_rows + staged::walk::write(conn, unit, summary_id, reader)?;
    let member_ordinals = super::unit_summaries::member_ordinals(&unit.members);

    let dependency_ordinals = super::unit_summaries::dependency_ordinals(dependencies);
    let mut walk = export_walk::ExportWalk::default();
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
    let mut import_statement = conn.prepare_cached(&staged::with_sources(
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
    ))?;
    let mut import_rows = import_statement.query(params![summary_id, unit.unit_key.as_slice()])?;
    let mut insert_import = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_import_routes(
             summary_id, member_ordinal, import_id, route_ordinal, module_path,
             binder_scope, namespace, bound_name, target_unit_key, dependency_ordinal,
             target_module_path, target_name)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
    )?;
    while let Some(row) = import_rows.next()? {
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
        insert_import.execute(params![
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
        ])?;
        rows_written += 1;
    }

    let mut glob_statement = conn.prepare_cached(&staged::with_sources(
        "SELECT globs.module_path, globs.blob_id, globs.import_ordinal,
                globs.binder_scope, globs.target_crate_key, globs.target_module_path,
                targets.source_import_id, sources.rel_path, sources.source_kind
         FROM $stage.globs AS globs
         JOIN sources_selected AS sources
           ON sources.unit_key = globs.unit_key
          AND sources.container_path = globs.module_path AND sources.blob_id = globs.blob_id
         LEFT JOIN rust_import_targets AS targets
           ON targets.blob_id = globs.blob_id AND targets.ordinal = globs.import_ordinal
         WHERE globs.unit_key = ?2
         ORDER BY globs.module_path, globs.blob_id, globs.import_ordinal, sources.rel_path",
    ))?;
    let mut glob_rows = glob_statement.query(params![summary_id, unit.unit_key.as_slice()])?;
    let mut insert_glob = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_glob_imports(
             summary_id, member_ordinal, source_import_id, route_ordinal, module_path,
             binder_scope, target_unit_key, dependency_ordinal, target_module_path)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;
    while let Some(row) = glob_rows.next()? {
        let module_path: String = row.get(0)?;
        let blob_id: i64 = row.get(1)?;
        let route_ordinal: i64 = row.get(2)?;
        let binder_scope: i64 = row.get(3)?;
        let target_unit_key = digest_from_row(row.get(4)?)?;
        let target_module_path: String = row.get(5)?;
        let dependency_ordinal = dependency_ordinal_for(target_unit_key);
        let source_import_id: Option<i64> = row.get(6)?;
        let rel_path: String = row.get(7)?;
        let source_kind: String = row.get(8)?;
        let source_import_id = source_import_id.ok_or_else(|| {
            StoreError::corrupt(format!(
                "{}: resolved Rust glob route has no source_imports.import_id: module={module_path:?}, blob={blob_id}, ordinal={route_ordinal}",
                unit.label
            ))
        })?;
        let member_ordinal = member_ordinals
            .get(&(blob_id, rel_path.as_str(), source_kind.as_str()))
            .copied()
            .ok_or_else(|| {
                StoreError::corrupt(format!(
                    "{}: Rust glob route has no shared member row: module={module_path:?}, blob={blob_id}, path={rel_path:?}, role={source_kind:?}",
                    unit.label
                ))
            })?;
        insert_glob.execute(params![
            summary_id,
            member_ordinal,
            source_import_id,
            route_ordinal,
            module_path,
            binder_scope,
            target_unit_key.as_slice(),
            dependency_ordinal,
            target_module_path
        ])?;
        rows_written += 1;
    }

    let mut reexport_statement = conn.prepare_cached(&staged::sql(
        "SELECT module_path, bound_name, target_crate_key, target_module_path,
                target_name, visibility, restricted_module_path
         FROM $stage.reexports WHERE unit_key = ?1
         ORDER BY module_path, bound_name, target_crate_key, target_module_path, target_name",
    ))?;
    let mut reexport_rows = reexport_statement.query([unit.unit_key.as_slice()])?;
    let mut insert_reexport = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_reexport_routes(
             summary_id, module_path, bound_name, target_unit_key, dependency_ordinal,
             target_module_path, target_name, visibility, restricted_module_path)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;
    while let Some(row) = reexport_rows.next()? {
        let module_path: String = row.get(0)?;
        let bound_name: String = row.get(1)?;
        let target_unit_key = digest_from_row(row.get(2)?)?;
        let target_module_path: String = row.get(3)?;
        let target_name: String = row.get(4)?;
        let visibility: String = row.get(5)?;
        let restricted_module_path: Option<String> = row.get(6)?;
        let dependency_ordinal = dependency_ordinal_for(target_unit_key);
        insert_reexport.execute(params![
            summary_id,
            module_path,
            bound_name,
            target_unit_key.as_slice(),
            dependency_ordinal,
            target_module_path,
            target_name,
            visibility,
            restricted_module_path
        ])?;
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
    let mut insert_glob_reexport = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_glob_reexport_routes(
             summary_id, module_path, target_unit_key, dependency_ordinal,
             target_module_path, visibility, restricted_module_path)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    while let Some(row) = glob_reexport_rows.next()? {
        let module_path: String = row.get(0)?;
        let target_unit_key = digest_from_row(row.get(1)?)?;
        let target_module_path: String = row.get(2)?;
        let visibility: String = row.get(3)?;
        let restricted_module_path: Option<String> = row.get(4)?;
        let dependency_ordinal = dependency_ordinal_for(target_unit_key);
        insert_glob_reexport.execute(params![
            summary_id,
            module_path,
            target_unit_key.as_slice(),
            dependency_ordinal,
            target_module_path,
            visibility,
            restricted_module_path
        ])?;
        rows_written += 1;
    }

    let mut export_statement = conn.prepare_cached(&staged::sql(
        "SELECT module_path, namespace, name, origin, visibility,
                restricted_module_path, declaration_blob_id,declaration_site,
                target_crate_key,target_module_path,target_name,
                declaration_kind,target_occurrences
         FROM $stage.exports WHERE unit_key = ?1
         ORDER BY module_path, namespace, name",
    ))?;
    let mut export_rows = export_statement.query([unit.unit_key.as_slice()])?;
    let mut insert_export = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_exports(
             summary_id, module_path, namespace, name, identity_id, visibility,
             restricted_module_path, origin, declaration_member_ordinal, declaration_site,
             alias_dependency_ordinal, target_unit_key, alias_identity_id,
             target_module_path, target_name, declaration_kind, occurrences)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
    )?;
    while let Some(row) = export_rows.next()? {
        let module_path: String = row.get(0)?;
        let namespace: String = row.get(1)?;
        let name: String = row.get(2)?;
        let origin: String = row.get(3)?;
        let visibility: String = row.get(4)?;
        let restricted_module_path: Option<String> = row.get(5)?;
        let declaration_blob_id: Option<i64> = row.get(6)?;
        let (identity_id, _) = identity_for_name(conn, &namespace, &name)?.ok_or_else(|| {
            StoreError::corrupt(format!(
                "{}: Rust summary export {module_path}::{namespace}:{name} has no identity",
                unit.label
            ))
        })?;
        let (
            declaration_member_ordinal,
            stored_site,
            alias_dependency_ordinal,
            target_unit_key,
            alias_identity_id,
            target_module_path,
            target_name,
        ) = if origin == "declaration" {
            let identities = conn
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
                .collect::<rusqlite::Result<Vec<_>>>()?;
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
            // The export names the member that holds the topology's declaring blob, at the
            // topology's declaring site (the identity query above proved it is a definition
            // site of that blob). The file that places the module is not the declaring file when
            // the declaration is in an `include!`d file, and a fragment-local identity digest is
            // not unique across files, so the member is never found by matching an identity.
            // Among members of that blob, one placed at this module path comes first (the same
            // bytes at two paths declare it once per module), then the lowest ordinal. When no
            // member holds the blob the row has no local member: a reader sees the declaration
            // as unavailable, never as another file's.
            let declaring_blob = declaration_blob_id.ok_or_else(|| {
                StoreError::corrupt(format!(
                    "{}: Rust declaration export {module_path}::{namespace}:{name} has no declaring blob",
                    unit.label
                ))
            })?;
            let member_ordinal: Option<i64> = conn
                .prepare_cached(
                    // The placement is a correlated EXISTS, not a join: a LEFT JOIN of the
                    // placements view is materialized and gets an automatic index.
                    "SELECT members.member_ordinal
                     FROM resolution_unit_summary_members AS members
                     WHERE members.summary_id = ?1 AND members.blob_id = ?2
                     ORDER BY NOT EXISTS (
                       SELECT 1 FROM rust_unit_summary_placements AS placement
                       WHERE placement.summary_id = members.summary_id
                         AND placement.member_ordinal = members.member_ordinal
                         AND placement.module_path = ?3),
                       members.member_ordinal
                     LIMIT 1",
                )?
                .query_row(params![summary_id, declaring_blob, module_path], |row| {
                    row.get(0)
                })
                .optional()?;
            if member_ordinal.is_none() {
                return Err(StoreError::corrupt(format!(
                    "{}: own Rust export {module_path}::{namespace}:{name} has no placed declaring member for blob {declaring_blob}",
                    unit.label
                )));
            }
            let source_site = row.get::<_, i64>(7)?;
            (
                member_ordinal,
                member_ordinal.map(|_| source_site),
                None,
                None,
                None,
                None,
                None,
            )
        } else {
            let target_unit_key = digest_from_row(row.get::<_, Vec<u8>>(8)?)?;
            let target_module_path: String = row.get(9)?;
            let target_name: String = row.get(10)?;
            let target = walk.export_target(
                conn,
                reader,
                unit.unit_key,
                topology_id,
                &namespace,
                (target_unit_key, target_module_path, target_name),
                &dependency_ordinals,
            )?;
            // A target the walk cannot prove is a gap in the shared exports
            // (`unresolved_reexport`), and it has no child row either.
            let Some(target) = target else {
                continue;
            };
            (
                None,
                None,
                target.dependency_ordinal,
                Some(target.target_unit_key),
                Some(target.identity.identity_id),
                Some(target.target_module_path),
                Some(target.target_name),
            )
        };
        // Carry metadata from the exact source row whose local member/site or
        // symbolic target was mapped above. Both export tables enforce target
        // uniqueness, so another same-name target cannot supply this metadata.
        insert_export.execute(params![
            summary_id,
            module_path,
            namespace,
            name,
            identity_id,
            visibility,
            restricted_module_path,
            origin,
            declaration_member_ordinal,
            stored_site,
            alias_dependency_ordinal,
            target_unit_key.map(|key| key.to_vec()),
            alias_identity_id,
            target_module_path,
            target_name,
            row.get::<_, String>(11)?,
            row.get::<_, i64>(12)?
        ])?;
        rows_written += 1;
    }

    // Readers rely on the current derivation-version filter. NULL exact_fqn
    // with fqn_ambiguous=0 means unknown, never absent.
    rows_written += conn.prepare_cached(&staged::with_sources(&format!(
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
    )))?.execute(params![summary_id, unit.unit_key.as_slice()])?;
    rows_written += conn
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
        .execute(params![summary_id, unit.unit_key.as_slice()])?;
    rows_written += conn
        .prepare_cached(GENERATED_NAME_OCCURRENCES_SQL)?
        .execute([summary_id])?;
    rows_written += write_rust_binding_authority(conn, unit, topology_id, summary_id)?;
    rows_written += write_rust_inherent_impls(conn, unit, topology_id, summary_id)?;
    rows_written += write_rust_trait_endpoints(
        conn,
        unit,
        topology_id,
        summary_id,
        &dependency_ordinal_for,
        reader,
    )?;
    rows_written += write_rust_effective_bindings(conn, unit, topology_id, summary_id, reader)?;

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
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct RustClosureBindingRef {
    unit_key: [u8; 32],
    module_path: String,
    name: String,
    namespace: String,
    identity_id: Option<i64>,
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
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
    external_targets: Vec<RustClosureBinding>,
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

/// The closure's bindings indexed by key, with ordered binding IDs grouped by
/// module path. An import route asks for the bindings of one target module, the
/// fixpoint asks once per import per round, and attaching provider edges asks
/// twice per import, so that question reads the module's group instead of
/// scanning every binding of the unit: the scan made the Rust unit-summary
/// reconcile of this repository's own crates quadratic in the writer thread
/// (#5990, #6357). Each group keeps key order, so iterating a group
/// visits the same bindings in the same order as the original ordered map.
/// Point lookup hashes the full key. Module traversal reads dense IDs directly,
/// without hashing or comparing the strings again. Everything here belongs to
/// one derivation and is dropped after its rows are written.
#[derive(Default)]
struct RustClosureBindings {
    by_key: HashMap<RustClosureBindingKey, u32>,
    by_module: HashMap<String, Vec<u32>>,
    bindings: Vec<RustClosureBinding>,
}

impl RustClosureBindings {
    fn in_module<'a>(
        &'a self,
        module_path: &str,
    ) -> impl Iterator<Item = &'a RustClosureBinding> + 'a {
        self.by_module
            .get(module_path)
            .into_iter()
            .flatten()
            .map(|&id| &self.bindings[id as usize])
    }

    fn values(&self) -> impl Iterator<Item = &RustClosureBinding> {
        // Hash iteration never determines row order. Keys are unique and their
        // total order is exactly the original BTreeMap's traversal order.
        let mut bindings = self.bindings.iter().collect::<Vec<_>>();
        bindings.sort_unstable_by(|left, right| left.key.cmp(&right.key));
        bindings.into_iter()
    }
}

fn rust_closure_insert_binding(
    bindings: &mut RustClosureBindings,
    next_route_ordinal: &mut i64,
    key: RustClosureBindingKey,
    binder_scope: i64,
    owner_unit_key: [u8; 32],
    first_import: Option<(i64, i64)>,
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
    };
    let id = u32::try_from(bindings.bindings.len()).expect("too many Rust closure bindings");
    let module = bindings
        .by_module
        .entry(key.module_path.clone())
        .or_default();
    // IDs have insertion order, not key order. Keep the module index sorted by
    // the unchanged key Ord so candidate discovery assigns the same routes and
    // first imports. Only successful insertion compares keys; visits use IDs.
    let position = module
        .binary_search_by(|&id| bindings.bindings[id as usize].key.cmp(key))
        .expect_err("vacant binding key is already in its module index");
    module.insert(position, id);
    bindings.bindings.push(binding);
    entry.insert(id);
    (route_ordinal, true)
}

/// The effective bindings of another unit at one module, which a closure consumer reads. Only
/// name-level columns are selected, and every one of them is in the unit's output supplement
/// (`output_supplement::HASHED_COLUMNS`): the dense columns of the row (member, binder scope,
/// import and route ordinals) are not read, so an edit that only moves them cannot change what a
/// consumer derives. The order is by name too: the consumer numbers its own bindings in this order.
pub(crate) const CLOSURE_BINDINGS_IN_MODULE_SQL: &str =
    "SELECT DISTINCT module_path, name, namespace,
        visibility_kind, visibility_crate_root, visibility_module_path,
        target_unit_key, target_identity_id, target_module_path, target_name
 FROM rust_resolution_unit_summary_effective_bindings
 INDEXED BY rust_resolution_unit_summary_effective_bindings_module_name
 WHERE summary_id = ?1 AND module_path = ?2
 ORDER BY name, namespace, target_unit_key, target_module_path, target_name,
          visibility_kind, visibility_crate_root, visibility_module_path";

/// [`CLOSURE_BINDINGS_IN_MODULE_SQL`] for one name.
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
    name: Option<&str>,
) -> Result<Vec<RustClosureBinding>> {
    let mut statement = conn.prepare_cached(if name.is_some() {
        CLOSURE_BINDINGS_NAMED_SQL
    } else {
        CLOSURE_BINDINGS_IN_MODULE_SQL
    })?;
    let mut rows = if let Some(name) = name {
        statement.query(params![summary_id, module_path, name])?
    } else {
        statement.query(params![summary_id, module_path])?
    };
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
        });
    }
    Ok(bindings)
}

fn write_rust_effective_bindings(
    conn: &Connection,
    unit: &UnitInputs,
    _topology_id: i64,
    summary_id: i64,
    reader: &mut ForeignReader<'_>,
) -> Result<usize> {
    let written = write_rust_effective_bindings_from_provenance(
        conn,
        unit,
        summary_id,
        reader,
        &staged_binding_provenance_read_sql(),
        &unit.unit_key.as_slice(),
    )?;
    Ok(written)
}

// Both sources yield the same provenance shape. The fixpoint and publication
// logic are shared with the test-only replay of the old source selector.
fn write_rust_effective_bindings_from_provenance(
    conn: &Connection,
    unit: &UnitInputs,
    summary_id: i64,
    reader: &mut ForeignReader<'_>,
    provenance_sql: &str,
    provenance_key: &dyn rusqlite::ToSql,
) -> Result<usize> {
    let mut rows_written = 0;
    for table in [
        "rust_resolution_unit_summary_effective_bindings",
        "rust_resolution_unit_summary_import_route_provenance",
        "rust_resolution_unit_summary_binding_completeness",
    ] {
        rows_written += conn.execute(
            &format!("DELETE FROM {table} WHERE summary_id = ?1"),
            [summary_id],
        )?;
    }

    let members = {
        let mut statement = conn.prepare_cached(
            "SELECT members.member_ordinal, members.blob_id, members.rel_path,
                    json(naming.package_components), json(naming.root_components)
             FROM resolution_unit_summary_members AS members
             JOIN rust_resolution_unit_summary_file_naming AS naming
               ON naming.summary_id = members.summary_id
              AND naming.member_ordinal = members.member_ordinal
             WHERE members.summary_id = ?1 ORDER BY members.member_ordinal",
        )?;
        statement
            .query_map([summary_id], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut member_identity: HashMap<i64, RustPathIdentity> = HashMap::default();
    for (ordinal, _, _, package_json, root_json) in &members {
        let package: Vec<String> = serde_json::from_str(package_json).map_err(|error| {
            StoreError::corrupt(format!(
                "invalid Rust member package components {package_json:?}: {error}"
            ))
        })?;
        let root: Vec<String> = serde_json::from_str(root_json).map_err(|error| {
            StoreError::corrupt(format!(
                "invalid Rust member root components {root_json:?}: {error}"
            ))
        })?;
        member_identity.insert(
            *ordinal,
            RustPathIdentity {
                package: package.join("."),
                crate_root_package: root.join("."),
            },
        );
    }
    let root_member: Option<i64> = conn
        .prepare_cached(
            "SELECT member_ordinal FROM rust_unit_summary_placements
             WHERE summary_id = ?1 AND module_path = 'crate'
             ORDER BY member_ordinal LIMIT 1",
        )?
        .query_row([summary_id], |row| row.get(0))
        .optional()?;

    let mut bindings = RustClosureBindings::default();
    let mut next_route_ordinal = 0_i64;
    let mut provenance = BTreeSet::new();
    {
        let mut statement = conn.prepare_cached(
            "SELECT exports.module_path, exports.namespace, exports.name,
                    exports.identity_id, exports.visibility,
                    exports.restricted_module_path, exports.declaration_member_ordinal
             FROM rust_resolution_unit_summary_exports AS exports
             WHERE exports.summary_id = ?1 AND exports.origin = 'declaration'
               AND NOT (exports.namespace = 'type' AND EXISTS (
                 SELECT 1
                 FROM resolution_unit_summary_members AS members
                 JOIN source_native_declaration_bridges AS bridges
                   ON bridges.blob_id = members.blob_id
                 JOIN source_rust_module_declarations AS modules
                   ON modules.blob_id = bridges.blob_id
                  AND modules.declaration_id = bridges.declaration_id
                 JOIN rust_unit_summary_placements AS placements
                   ON placements.summary_id = members.summary_id
                  AND placements.member_ordinal = members.member_ordinal
                  AND placements.module_path = exports.module_path
                 WHERE members.summary_id = exports.summary_id
                   AND members.member_ordinal = exports.declaration_member_ordinal
                   AND bridges.source_site = exports.declaration_site
                   AND modules.module_name = exports.name
               ))
             ORDER BY exports.declaration_member_ordinal, exports.module_path,
                      exports.namespace, exports.name",
        )?;
        let mut rows = statement.query([summary_id])?;
        while let Some(row) = rows.next()? {
            let module_path: String = row.get(0)?;
            let namespace: String = row.get(1)?;
            let name: String = row.get(2)?;
            let identity_id: i64 = row.get(3)?;
            let visibility: String = row.get(4)?;
            let restricted_module_path: Option<String> = row.get(5)?;
            let member_ordinal: i64 = row.get(6)?;
            let identity = member_identity.get(&member_ordinal).ok_or_else(|| {
                StoreError::corrupt(format!(
                    "Rust declaration export has no member identity: member={member_ordinal}, path={module_path:?}, name={name:?}"
                ))
            })?;
            let root = &identity.crate_root_package;
            let domain = match visibility.as_str() {
                "public" => RustBindingDomain::Public,
                "crate" => RustBindingDomain::Crate(root.clone()),
                "private" => {
                    RustBindingDomain::Module(rust_closure_module_key(&module_path, root)?)
                }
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
            );
        }
    }

    {
        let mut statement = conn.prepare_cached(
            "SELECT child.module_path, placement.parent_module_path,
                    parent.member_ordinal, declaration.module_name, property.visibility
             FROM rust_unit_summary_containers AS child
             JOIN rust_unit_summary_placements AS placement
               ON placement.summary_id = child.summary_id
              AND placement.module_path = child.module_path
             JOIN rust_unit_summary_placements AS parent_placement
               ON parent_placement.summary_id = child.summary_id
              AND parent_placement.module_path = placement.parent_module_path
             JOIN resolution_unit_summary_members AS parent
               ON parent.summary_id = parent_placement.summary_id
              AND parent.member_ordinal = parent_placement.member_ordinal
             JOIN source_rust_module_declarations AS declaration
               ON declaration.blob_id = parent.blob_id
              AND child.module_path = placement.parent_module_path || '::' || declaration.module_name
             JOIN source_rust_declaration_properties AS property
               ON property.blob_id = declaration.blob_id
              AND property.declaration_id = declaration.declaration_id
             WHERE child.summary_id = ?1 AND child.kind = 'module'
               AND child.module_path <> 'crate'
             ORDER BY parent.member_ordinal, placement.parent_module_path,
                      declaration.module_name, declaration.declaration_id",
        )?;
        let mut rows = statement.query([summary_id])?;
        while let Some(row) = rows.next()? {
            let child_module_path: String = row.get(0)?;
            let parent_module_path: String = row.get(1)?;
            let member_ordinal: i64 = row.get(2)?;
            let name: String = row.get(3)?;
            let visibility: String = row.get(4)?;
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
            );
        }
    }

    // The closure reads another unit's effective bindings only through the
    // reader: that unit must have settled in this pass, and the read is recorded
    // whether it finds bindings or none.
    let mut summary_for_target =
        |key| -> Result<Option<i64>> { reader.consume(key, ReadKind::ClosureBindings) };

    let mut imports = Vec::new();
    {
        let mut statement = conn.prepare_cached(provenance_sql)?;
        let mut rows = statement.query(params![summary_id, provenance_key])?;
        while let Some(row) = rows.next()? {
            let member_ordinal: i64 = row.get(0)?;
            let import_id: i64 = row.get(1)?;
            let import_ordinal: i64 = row.get(2)?;
            let binder_scope: i64 = row.get(3)?;
            let module_path: String = row.get(4)?;
            let namespace: String = row.get(5)?;
            let bound_name: String = row.get(6)?;
            let provider = (
                digest_from_row(row.get(7)?)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
            );
            let visibility: String = row.get(10)?;
            let local_start: Option<i64> = row.get(11)?;
            let is_extern_crate: bool = row.get(12)?;
            let canonical_target = (
                digest_from_row(row.get(13)?)?,
                row.get::<_, String>(14)?,
                row.get::<_, String>(15)?,
            );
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
                external_targets: Vec::new(),
            };
            if route.target_unit_key != unit.unit_key
                && let Some(child_summary_id) = summary_for_target(route.target_unit_key)?
            {
                route.external_targets = read_live_rust_closure_bindings(
                    conn,
                    child_summary_id,
                    route.target_unit_key,
                    &route.target_module_path,
                    route.target_name.as_deref(),
                )?;
                route.external_targets.retain(|binding| {
                    rust_closure_namespace_matches(
                        route.namespace.as_deref(),
                        &binding.key.namespace,
                    )
                });
            }
            imports.push(route);
        }
    }
    let mut unresolved_complete = BTreeSet::new();
    loop {
        let mut inserted_any = false;
        for import in &imports {
            let candidates = if import.target_unit_key == unit.unit_key {
                bindings
                    .in_module(&import.target_module_path)
                    .filter(|binding| {
                        import
                            .target_name
                            .as_deref()
                            .is_none_or(|name| binding.key.name == name)
                    })
                    .cloned()
                    .collect::<Vec<_>>()
            } else {
                import.external_targets.clone()
            };
            for candidate in candidates {
                if candidate.key.origin_unit_key != import.canonical_target.0
                    || candidate.key.origin_module_path != import.canonical_target.1
                    || candidate.key.origin_name != import.canonical_target.2
                {
                    continue;
                }
                if import.namespace.as_deref().is_some_and(|namespace| {
                    !rust_closure_namespace_matches(Some(namespace), &candidate.key.namespace)
                }) {
                    continue;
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
                    continue;
                };
                if !effective_domain.contains_module(&import.importer_module) {
                    continue;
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
                let (_, inserted) = rust_closure_insert_binding(
                    &mut bindings,
                    &mut next_route_ordinal,
                    key,
                    import.binder_scope,
                    unit.unit_key,
                    Some((import.import_id, import.import_ordinal)),
                );
                inserted_any |= inserted;
            }
        }
        if !inserted_any {
            break;
        }
    }

    // Provider edges cannot gate publication of already admitted canonical
    // bindings. Attach them after the direct binding set has been materialized.
    for import in &imports {
        let candidates = if import.provider.0 == unit.unit_key {
            bindings
                .in_module(&import.provider.1)
                .filter(|binding| binding.key.name == import.provider.2)
                .cloned()
                .collect::<Vec<_>>()
        } else if let Some(provider_summary) = summary_for_target(import.provider.0)? {
            read_live_rust_closure_bindings(
                conn,
                provider_summary,
                import.provider.0,
                &import.provider.1,
                Some(&import.provider.2),
            )?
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
            for binding in bindings.in_module(&import.module_path).filter(|binding| {
                binding.key.member_ordinal == import.member_ordinal
                    && import.bound_name.as_deref() == Some(binding.key.name.as_str())
                    && binding.key.namespace == candidate.key.namespace
                    && binding.key.origin_unit_key == import.canonical_target.0
                    && binding.key.origin_module_path == import.canonical_target.1
                    && binding.key.origin_name == import.canonical_target.2
            }) {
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

    {
        let mut statement = conn.prepare_cached(
            "SELECT members.member_ordinal, targets.module_path
             FROM resolution_unit_summary_members AS members
             JOIN source_rust_import_targets AS targets ON targets.blob_id = members.blob_id
             WHERE members.summary_id = ?1 AND targets.is_glob = 1
               AND NOT EXISTS (
                 SELECT 1 FROM rust_resolution_unit_summary_glob_imports AS routes
                 WHERE routes.summary_id = members.summary_id
                   AND routes.member_ordinal = members.member_ordinal
                   AND routes.source_import_id = targets.source_import_id
               )",
        )?;
        for row in statement.query_map([summary_id], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
        })? {
            let (member, subject) = row?;
            unresolved_complete.insert((member, "unresolved_import".to_owned(), subject));
        }
    }

    for import in &imports {
        let found = if import.target_unit_key == unit.unit_key {
            bindings
                .in_module(&import.target_module_path)
                .any(|binding| {
                    import
                        .target_name
                        .as_deref()
                        .is_none_or(|name| binding.key.name == name)
                        && import
                            .namespace
                            .as_deref()
                            .is_none_or(|namespace| binding.key.namespace == namespace)
                })
        } else {
            !import.external_targets.is_empty()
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

    let mut insert_binding = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_effective_bindings(
             summary_id, member_ordinal, module_path, binder_scope, name, namespace,
             visibility_kind, visibility_crate_root, visibility_module_path,
             target_unit_key, target_identity_id,
             target_module_path, target_name, route_provenance_ordinal,
             source_import_id, source_import_ordinal)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
    )?;
    for binding in bindings.values() {
        let (visibility_kind, visibility_crate_root, visibility_module_path) =
            rust_closure_domain_columns(&match &binding.key.domain {
                RustClosureDomain::Public => RustBindingDomain::Public,
                RustClosureDomain::Crate(crate_root) => {
                    RustBindingDomain::Crate(crate_root.clone())
                }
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
        insert_binding.execute(params![
            summary_id,
            binding.key.member_ordinal,
            binding.key.module_path,
            binding.binder_scope,
            binding.key.name,
            binding.key.namespace,
            visibility_kind,
            visibility_crate_root,
            visibility_module_path,
            binding.key.origin_unit_key.as_slice(),
            binding.key.origin_identity_id,
            binding.key.origin_module_path,
            binding.key.origin_name,
            binding.route_ordinal,
            source.map(|(import_id, _)| import_id),
            source.map(|(_, import_ordinal)| import_ordinal)
        ])?;
        rows_written += 1;
    }
    let mut insert_provenance = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_import_route_provenance(
             summary_id, member_ordinal, import_id, import_ordinal,
             route_provenance_ordinal, hop_ordinal, target_unit_key,
             target_binding_module_path, target_binding_name, namespace,
             target_identity_id)
         VALUES(?1, ?2, ?3, ?4, ?5, 0, ?6, ?7, ?8, ?9, ?10)",
    )?;
    for route in provenance {
        insert_provenance.execute(params![
            summary_id,
            route.member_ordinal,
            route.import_id,
            route.import_ordinal,
            route.route_ordinal,
            route.target.unit_key.as_slice(),
            route.target.module_path,
            route.target.name,
            route.target.namespace,
            route.target.identity_id
        ])?;
        rows_written += 1;
    }

    let mut insert_completeness = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_binding_completeness(
             summary_id, member_ordinal, complete, gap_kind, gap_subject)
         VALUES(?1, ?2, ?3, ?4, ?5)",
    )?;
    for (member_ordinal, ..) in &members {
        // Unit-wide gaps are checked by the reader, without copying them per member.
        let member_gaps: BTreeSet<(String, String)> = unresolved_complete
            .iter()
            .filter(|(member, _, _)| member == member_ordinal)
            .map(|(_, kind, subject)| (kind.clone(), subject.clone()))
            .collect();
        if member_gaps.is_empty() {
            insert_completeness.execute(params![summary_id, member_ordinal, 1, "complete", ""])?;
            rows_written += 1;
        } else {
            for (kind, subject) in member_gaps {
                insert_completeness.execute(params![
                    summary_id,
                    member_ordinal,
                    0,
                    kind,
                    subject
                ])?;
                rows_written += 1;
            }
        }
    }
    Ok(rows_written)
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
    _topology_id: i64,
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
    let mut written = conn
        .prepare_cached(&staged_binding_authority_owner_handles_sql())?
        .execute(params![summary_id, key])?;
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
    written += conn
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
        .execute(params![summary_id, key])?;
    written += conn
        .prepare_cached(&staged_binding_authority_names_sql())?
        .execute(params![summary_id, key])?;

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
    let alternatives_sql = staged_binding_authority_alternatives_sql();
    reject(
        "alternative has no placed own member or has a lexical provider in another unit",
        offenders(
            &staged_binding_authority_alternatives_validation_sql(&alternatives_sql),
            &[&summary_id, &key],
        )?,
    )?;
    written += conn
        .prepare_cached(&staged_binding_authority_alternatives_insert_sql(
            &alternatives_sql,
        ))?
        .execute(params![summary_id, key])?;

    // Evidence is explanatory provenance. Only evidence in this unit carries
    // dense ids (or, for owner-wide evidence, the owner's handle); evidence from
    // another unit is its unit key, module path and kind.
    // Path/key and capture order retain the old blocker index's tie order
    // when different evidence rows map to the same ordered coordinates.
    let blockers_sql = staged_binding_authority_blockers_sql();
    reject(
        "blocker evidence in this unit has no placed member or module owner",
        offenders(&format!(
            "SELECT json_array(owner_handle, namespace, name, reason, evidence_kind, evidence_module_path, evidence_rel_path, evidence_key)
             FROM ({blockers_sql})
             WHERE (evidence_form = 'local' AND evidence_member_ordinal IS NULL)
                OR (evidence_form = 'owner' AND evidence_owner_handle IS NULL)"
        ), &[&summary_id, &key])?,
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
    _topology_id: i64,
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
        let offenders = conn
            .prepare_cached(&sql)?
            .query_map(params![summary_id, key], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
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
    written += conn
        .prepare_cached(&format!(
            "{subjects_sql}
             INSERT INTO main.rust_resolution_unit_summary_inherent_impls(
                 summary_id, impl_member_ordinal, impl_site, impl_declaration_id, subject_ordinal,
                 subject_form, subject_member_ordinal, subject_site, subject_unit_key,
                 subject_module_path, subject_kind, subject_namespace, subject_name,
                 subject_origin)
             SELECT ?1, impl_member_ordinal, impl_site, impl_declaration_id,
                    row_number() OVER (PARTITION BY impl_member_ordinal, impl_site
                        ORDER BY subject_form, subject_member_ordinal, subject_site,
                                 subject_unit_key, subject_module_path, subject_kind,
                                 subject_namespace, subject_name, subject_origin) - 1,
                    subject_form, subject_member_ordinal, subject_site, subject_unit_key,
                    subject_module_path, subject_kind, subject_namespace, subject_name,
                    subject_origin
               FROM subjects"
        ))?
        .execute(params![summary_id, key])?;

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
    written += conn
        .prepare_cached(&format!(
            "{unresolved_sql}
             INSERT INTO main.rust_resolution_unit_summary_unresolved_inherent_impls(
                 summary_id, spelling, impl_member_ordinal, impl_site, impl_declaration_id,
                 reason, target_module_path)
             SELECT ?1, spelling, impl_member_ordinal, impl_site, impl_declaration_id, reason,
                    target_module_path
               FROM unresolved"
        ))?
        .execute(params![summary_id, key])?;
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
/// `rust_crate_container_sources`), shared by resolved/unresolved endpoint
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
               subject_declaring_name AS target_name, NULL AS impl_owner_module_path
          FROM $stage.trait_impls WHERE unit_key = ?2
        UNION ALL
        SELECT unit_key, impl_blob_id, impl_site, impl_rel_path, impl_declaration_id,
               'trait', trait_declaring_crate_key, trait_declaring_module_path,
               trait_declaring_name, NULL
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
               members.member_ordinal, relation.relation_key AS source_relation_key
          FROM impl_endpoints AS impls
          JOIN resolution_trait_implementations AS relation
            ON relation.blob_id = impls.impl_blob_id AND relation.impl_site = impls.impl_site
           AND relation.side = impls.endpoint_role AND relation.terminal_spelling IS NOT NULL
          JOIN sources_selected AS owners
            ON owners.unit_key = impls.unit_key
           AND owners.blob_id = impls.impl_blob_id AND owners.rel_path = impls.impl_rel_path
           AND (impls.impl_owner_module_path IS NULL
                OR owners.container_path = impls.impl_owner_module_path)
          JOIN resolution_unit_summary_members AS members
            ON members.summary_id = ?1 AND members.blob_id = owners.blob_id
           AND members.rel_path = owners.rel_path AND members.source_role = owners.source_kind{IMPL_OWNER_SCOPE_JOIN_SQL}
         WHERE {IMPL_OWNER_SCOPE_PREDICATE_SQL}
      )
      SELECT owner_module_path, member_ordinal, source_relation_key, endpoint_role, impl_site,
             impl_declaration_id, target_crate_key, target_module_path, target_name
        FROM endpoints
       ORDER BY owner_module_path, member_ordinal, source_relation_key, endpoint_role"
    ))
}

/// What another unit's live summary names at the declaring item's module and name. It reads
/// name-level columns only; `output_supplement::COLUMNS` checks that.
pub(crate) const TRAIT_ENDPOINT_NAME_SQL: &str = "SELECT identity_id
    FROM main.rust_resolution_unit_summary_exports
    WHERE summary_id = ?1 AND module_path = ?2 AND namespace = 'type' AND name = ?3
      AND origin = 'declaration'
    ORDER BY +identity_id
    LIMIT 1";

/// The same lookup in the unit's own summary, which also places the endpoint at the
/// declaring member. Only the own unit's member ordinal is ever read.
/// The sort expressions let the planner seek the name rather than walk exports
/// in identity order. Equal identities use the same smallest member in either
/// planner statistics state.
pub(super) const OWN_TRAIT_ENDPOINT_NAME_SQL: &str =
    "SELECT identity_id, declaration_member_ordinal
    FROM main.rust_resolution_unit_summary_exports
    WHERE summary_id = ?1 AND module_path = ?2 AND namespace = 'type' AND name = ?3
      AND origin = 'declaration'
    ORDER BY +identity_id, declaration_member_ordinal
    LIMIT 1";

fn write_rust_trait_endpoints(
    conn: &Connection,
    unit: &UnitInputs,
    _topology_id: i64,
    summary_id: i64,
    dependency_ordinal_for: &impl Fn([u8; 32]) -> Option<usize>,
    reader: &mut ForeignReader<'_>,
) -> Result<usize> {
    // unresolved_spelling is the SEEK spelling: the bound target name when a route
    // bound the endpoint, otherwise the source terminal spelling. IMPL_GAPS_SQL in
    // rust_crate_derivation.rs persists binding.target_name as detail.bound_name.
    // Keep the staged row's source spelling for the relation join below.
    let unresolved_endpoints_sql = staged::with_sources(&format!(
        ", {UNRESOLVED_TRAIT_ROWS_SQL}, impl_placements AS (
        SELECT owners.container_path AS owner_module_path, members.member_ordinal,
               relation.relation_key, unresolved.side, unresolved.impl_site,
               unresolved.impl_declaration_id,
               CASE WHEN unresolved.reason='bound_without_declaration' THEN
                 -- Seek this subject's selected gap row by (unit, kind, subject)
                -- instead of ranking the unit's whole gap inventory. The chosen
                -- row is the first by (priority, row_ordinal): discovery before
                -- derived, then capture order, which is exactly GAPS' choice = 1.
                (SELECT json_extract(evidence.value, '$.bound_name')
                  FROM (SELECT detail FROM (
                          SELECT detail, 0 AS priority, row_ordinal FROM $stage.discovery_gaps
                           WHERE unit_key = ?2 AND gap_kind = 'unresolved_trait_impl'
                             AND subject = unresolved.owner_module_path || '::' || unresolved.spelling
                          UNION ALL
                          SELECT detail, 1, row_ordinal FROM $stage.gaps
                           WHERE unit_key = ?2 AND gap_kind = 'unresolved_trait_impl'
                             AND subject = unresolved.owner_module_path || '::' || unresolved.spelling)
                        ORDER BY priority, row_ordinal LIMIT 1) AS gap,
                       json_each(gap.detail, '$.evidence') AS evidence
                  WHERE json_extract(evidence.value, '$.side')=unresolved.side
                    AND json_extract(evidence.value, '$.impl_site')=unresolved.impl_site)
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
        JOIN resolution_unit_summary_members AS members
          ON members.summary_id = ?1 AND members.blob_id = owners.blob_id
         AND members.rel_path = owners.rel_path AND members.source_role = owners.source_kind{IMPL_OWNER_SCOPE_JOIN_SQL}
       WHERE unresolved.choice = 1
         AND (unresolved.side = 'trait' OR unresolved.reason != 'resolved')
         AND {IMPL_OWNER_SCOPE_PREDICATE_SQL}
      )
      SELECT owner_module_path, member_ordinal, relation_key, side, impl_site,
             impl_declaration_id, spelling, reason, target_module_path
        FROM impl_placements
       ORDER BY owner_module_path, member_ordinal, relation_key, side"
    ));
    let mut insert = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_trait_endpoints(
             summary_id, member_ordinal, owner_module_path, source_relation_key,
             endpoint_role, endpoint_state, impl_site, impl_declaration_id,
             target_unit_key, target_module_path, target_identity_id,
             local_target_member_ordinal, dependency_ordinal,
             unresolved_spelling, unresolved_reason)
         VALUES(?1, ?2, ?3, ?4, ?5, 'resolved', ?6, ?7, ?8, ?9, ?10, ?11, ?12, NULL, NULL)",
    )?;
    // Resolved rows sort before an unnamed row of the same endpoint, so an
    // already resolved endpoint keeps its identity.
    let mut insert_unnamed = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_trait_endpoints(
             summary_id, member_ordinal, owner_module_path, source_relation_key,
             endpoint_role, endpoint_state, impl_site, impl_declaration_id,
             target_unit_key, target_module_path, target_identity_id,
             local_target_member_ordinal, dependency_ordinal,
             unresolved_spelling, unresolved_reason)
         VALUES(?1, ?2, ?3, ?4, ?5, 'unresolved', ?6, ?7, NULL, ?8, NULL, NULL, NULL, ?9,
                'bound_without_declaration')
         ON CONFLICT(summary_id, member_ordinal, owner_module_path, source_relation_key, endpoint_role) DO NOTHING",
    )?;
    let mut written = 0;
    let mut statement = conn.prepare_cached(&resolved_trait_endpoints_sql())?;
    let mut rows = statement.query(params![summary_id, unit.unit_key.as_slice()])?;
    while let Some(row) = rows.next()? {
        let owner_module_path: String = row.get(0)?;
        let member_ordinal: usize = row.get(1)?;
        let source_relation_key: i64 = row.get(2)?;
        let endpoint_role: String = row.get(3)?;
        let impl_site: u32 = row.get(4)?;
        let impl_declaration_id: Option<u32> = row.get(5)?;
        let target_unit_key = row
            .get::<_, Option<Vec<u8>>>(6)?
            .map(digest_from_row)
            .transpose()?;
        let target_module_path: Option<String> = row.get(7)?;
        let target_name: Option<String> = row.get(8)?;
        // The declaring unit's export is read by the name the worker recorded. Another unit's
        // read is recorded either way: it records the identity it found, or an absence when
        // the unit has no such declaration or no settled summary.
        let (target_identity_id, target_member_ordinal) =
            match (target_unit_key, &target_module_path, &target_name) {
                (Some(target_unit_key), Some(module_path), Some(name)) => {
                    let found: Option<(i64, Option<usize>)> = if target_unit_key == unit.unit_key {
                        conn.prepare_cached(OWN_TRAIT_ENDPOINT_NAME_SQL)?
                            .query_row(params![summary_id, module_path, name], |row| {
                                Ok((row.get(0)?, row.get(1)?))
                            })
                            .optional()?
                    } else {
                        match reader.fetch(target_unit_key)? {
                            Some(summary) => conn
                                .prepare_cached(TRAIT_ENDPOINT_NAME_SQL)?
                                .query_row(params![summary, module_path, name], |row| {
                                    Ok((row.get(0)?, None))
                                })
                                .optional()?,
                            None => None,
                        }
                    };
                    if target_unit_key != unit.unit_key {
                        reader.note(
                            target_unit_key,
                            if found.is_some() {
                                ReadKind::TraitEndpoint
                            } else {
                                ReadKind::Absence
                            },
                        );
                    }
                    found.map_or((None, None), |(identity, ordinal)| {
                        (Some(identity), ordinal)
                    })
                }
                // The worker named no single declaration: nothing to read.
                _ => (None, None),
            };
        let Some(target_identity_id) = target_identity_id else {
            // The declaration is indexed but the summary cannot name it: the
            // owning unit has no live summary in this pass (a unit on or behind
            // a dependency cycle is derived before a unit it consumes). The
            // endpoint seeks the bound target name, including through an alias.
            let spelling = target_name.clone();
            let spelling = spelling.ok_or_else(|| {
                StoreError::corrupt(format!(
                    "{}: Rust {endpoint_role} endpoint has no spelling: relation={source_relation_key}, site={impl_site}, target={target_unit_key:?}::{target_module_path:?}::{target_name:?}",
                    unit.label
                ))
            })?;
            insert_unnamed.execute(params![
                summary_id,
                member_ordinal,
                owner_module_path,
                source_relation_key,
                endpoint_role,
                impl_site,
                impl_declaration_id,
                target_module_path,
                spelling
            ])?;
            written += 1;
            continue;
        };
        let target_unit_key = target_unit_key.expect("a named endpoint has a declaring unit");
        let target_module_path =
            target_module_path.expect("a named endpoint has a declaring module");
        let dependency_ordinal = dependency_ordinal_for(target_unit_key);
        let local_target_member_ordinal = if target_unit_key == unit.unit_key {
            Some(target_member_ordinal.expect("declaration exports have a member ordinal"))
        } else {
            None
        };
        insert.execute(params![
            summary_id,
            member_ordinal,
            owner_module_path,
            source_relation_key,
            endpoint_role,
            impl_site,
            impl_declaration_id,
            target_unit_key.as_slice(),
            target_module_path,
            target_identity_id,
            local_target_member_ordinal,
            dependency_ordinal
        ])?;
        written += 1;
    }
    drop(rows);
    drop(statement);

    let mut insert = conn.prepare_cached(
        "INSERT INTO rust_resolution_unit_summary_trait_endpoints(
             summary_id, member_ordinal, owner_module_path, source_relation_key,
             endpoint_role, endpoint_state, impl_site, impl_declaration_id,
             target_unit_key, target_module_path, target_identity_id,
             local_target_member_ordinal, dependency_ordinal,
             unresolved_spelling, unresolved_reason)
         VALUES(?1, ?2, ?3, ?4, ?5, 'unresolved', ?6, ?7, NULL, ?8, NULL, NULL, NULL, ?9, ?10)",
    )?;
    let mut statement = conn.prepare_cached(&unresolved_endpoints_sql)?;
    let mut rows = statement.query(params![summary_id, unit.unit_key.as_slice()])?;
    while let Some(row) = rows.next()? {
        insert.execute(params![
            summary_id,
            row.get::<_, usize>(1)?,
            row.get::<_, String>(0)?,
            row.get::<_, i64>(2)?,
            row.get::<_, String>(3)?,
            row.get::<_, u32>(4)?,
            row.get::<_, Option<u32>>(5)?,
            row.get::<_, Option<String>>(8)?,
            row.get::<_, String>(6)?,
            row.get::<_, String>(7)?
        ])?;
        written += 1;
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
        _topology_id: i64,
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
        assert!(rust_gap_kind_is_incomplete(kind), "{kind}");
    }
    for kind in ["unknown_activation", "external_dependency"] {
        assert!(!rust_gap_kind_is_incomplete(rust_gap_kind(kind).unwrap()));
    }
    let error = rust_gap_kind("unknown_kind").unwrap_err().to_string();
    assert!(
        error.contains("Rust crate topology has unknown gap kind \"unknown_kind\""),
        "{error}"
    );
}

fn rust_gap_kind_is_incomplete(kind: &str) -> bool {
    matches!(
        kind,
        "unit_summary_unavailable"
            | "unresolved_import"
            | "unresolved_reexport"
            | "open_export_inventory"
            | "unresolved_visibility"
    )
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
        // Inline/include placements can repeat the same file-level context.
        rows.sort_unstable();
        rows.dedup();
        tx.commit()?;
        Ok(rows)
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
        let requested_paths = serde_json::to_string(rel_paths).map_err(|error| {
            StoreError::corrupt(format!("Rust binding-surface paths serialize: {error}"))
        })?;
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        conn.execute_batch(RUST_IMPORT_GRAPH_MEMBER_SELECTION_SQL)?;
        let tx = conn.transaction()?;
        let mut statement = tx.prepare_cached(RUST_SUMMARY_BINDING_SURFACES_SQL)?;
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
        tx.commit()?;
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
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn rust_summary_package_rows(
        &self,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<Vec<RustSummaryPackageRow>> {
        let Some(snapshot) = snapshots.get("rust") else {
            return Ok(Vec::new());
        };
        // The generation check and the rows must come from one snapshot, or a
        // concurrent generation replacement could return a partial set.
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        let tx = conn.transaction()?;
        let rows = Self::rust_summary_package_rows_on_connection(&tx, snapshot, None)?;
        tx.commit()?;
        Ok(rows)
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
        super::require_current_generation(conn, "rust", snapshot.generation)?;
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
    ) -> Result<Vec<RustCargoFileOwnerRow>> {
        let Some(snapshot) = snapshots.get("rust") else {
            return Ok(Vec::new());
        };
        let mut conn = self.read_conn_for_workspace(snapshots)?;
        let tx = conn.transaction()?;
        super::require_current_generation(&tx, "rust", snapshot.generation)?;
        let rows = tx
            .prepare_cached(CARGO_FILE_OWNER_ROWS_SQL)?
            .query_map([], |row| {
                Ok(RustCargoFileOwnerRow {
                    rel_path: row.get(0)?,
                    manifest_rel_path: row.get(1)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        tx.commit()?;
        Ok(rows)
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
        super::require_current_generation(conn, "rust", snapshot.generation)?;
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
                SELECT 1 FROM main.rust_resolution_unit_summary_placement_attributes AS placement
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

pub(super) fn staged_binding_authority_blockers_sql() -> String {
    staged::sql(STAGED_BINDING_AUTHORITY_BLOCKERS_SQL)
}

// Blob-first placement probes preserve duplicate placement and macro rehoming rules.
pub(super) fn staged_binding_authority_alternatives_sql() -> String {
    const DECLARING_MODULES_SQL: &str = "
        SELECT alt.target_module_path
         WHERE alt.origin = 'declaration' OR alt.declaration_site IS NULL
        UNION
        SELECT CASE exports.origin WHEN 'declaration' THEN exports.module_path
                                   ELSE exports.target_module_path END
          FROM $stage.exports AS exports INDEXED BY $stage_index.exports_endpoint
         WHERE alt.origin <> 'declaration' AND alt.declaration_site IS NOT NULL
           AND exports.unit_key = ?2 AND exports.target_crate_key = ?2 AND exports.module_path = alt.target_module_path
           AND exports.namespace = alt.namespace AND exports.name = alt.target_name
           AND exports.declaration_blob_id = alt.declaration_blob_id
           AND exports.declaration_site = alt.declaration_site";
    let target_members_sql = format!(
        "
        SELECT members.member_ordinal AS member_ordinal, members.rel_path AS rel_path,
               naming.module_path AS module_path
          FROM main.resolution_unit_summary_members AS members INDEXED BY resolution_unit_summary_members_blob
          CROSS JOIN main.resolution_unit_summary_placements AS placement
            ON placement.summary_id = members.summary_id
           AND placement.member_ordinal = members.member_ordinal
          CROSS JOIN main.rust_resolution_unit_summary_placement_attributes AS naming
            USING(summary_id, container_path, member_ordinal)
         WHERE members.summary_id = ?1 AND members.blob_id = alt.declaration_blob_id
           AND naming.module_path IN ({DECLARING_MODULES_SQL})
        UNION
        SELECT members.member_ordinal, members.rel_path, ''
          FROM main.resolution_unit_summary_members AS members INDEXED BY resolution_unit_summary_members_blob
         WHERE members.summary_id = ?1 AND members.blob_id = alt.declaration_blob_id
           AND NOT EXISTS(
               SELECT 1 FROM main.resolution_unit_summary_members AS placed INDEXED BY resolution_unit_summary_members_blob
                 CROSS JOIN main.resolution_unit_summary_placements AS placement
                   ON placement.summary_id = placed.summary_id
                  AND placement.member_ordinal = placed.member_ordinal
                 CROSS JOIN main.rust_resolution_unit_summary_placement_attributes AS naming
                   USING(summary_id, container_path, member_ordinal)
                WHERE placed.summary_id = ?1 AND placed.blob_id = alt.declaration_blob_id
                  AND naming.module_path IN ({DECLARING_MODULES_SQL}))"
    );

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
               CASE WHEN alt.target_crate_key = ?2
                         AND alt.declaration_blob_id IS NOT NULL
                    THEN (SELECT member_ordinal FROM ({target_members_sql}) ORDER BY rel_path, member_ordinal LIMIT 1) END AS target_member_ordinal,
               CASE WHEN alt.target_crate_key = ?2
                         AND alt.declaration_blob_id IS NOT NULL
                    THEN (SELECT count(DISTINCT module_path) FROM ({target_members_sql})) END AS target_member_matches,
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
           SELECT 1 FROM main.rust_resolution_unit_summary_placement_attributes AS placement
           WHERE placement.summary_id = ?1 AND placement.module_path = blocker.evidence_module_path
             AND placement.member_ordinal = evidence_member.member_ordinal
             AND placement.source_kind = evidence_member.source_role
         )
        LEFT JOIN temp.rust_unit_summary_owner_handles AS evidence_handles
          ON blocker.evidence_crate_key = ?2 AND blocker.evidence_kind = 'owner'
         AND evidence_handles.module_path = blocker.evidence_module_path
         AND evidence_handles.rel_path = '' AND evidence_handles.scope_identity = x''
        WHERE blocker.unit_key = ?2";
