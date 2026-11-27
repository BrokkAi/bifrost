//! Content-addressed Cargo crate reconciliation with query-local SQL scheduling.
#[path = "rust_declaration_placements.rs"]
#[doc(hidden)]
pub mod declaration_placements;
#[path = "rust_package_routes.rs"]
pub(super) mod package_routes;
#[doc(hidden)]
pub use package_routes::rust_package_route_publication_exists;

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::collections::HashSet;
use std::ops::ControlFlow;

use std::path::Component;
use std::path::Path;
use std::path::PathBuf;

use std::sync::Mutex;

use brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition;
use brokk_bifrost_core::retention_budget::{
    BudgetRegion, BudgetedValue, RetainedBytes, RetentionBudget,
};

use brokk_bifrost_rust::cargo_config::RustCargoConfigDocument;
use brokk_bifrost_rust::cargo_config::RustCargoConfiguration;
use brokk_bifrost_rust::cargo_config::RustCompileContext;
use brokk_bifrost_rust::cargo_config::is_cargo_configuration_path;

use brokk_bifrost_rust::selected_context::RustCallerTargetKind;
use brokk_bifrost_rust::selected_context::RustCargoDependencyKind;
use brokk_bifrost_rust::selected_context::RustCargoEdition;
use brokk_bifrost_rust::selected_context::RustCrateTarget;
use brokk_bifrost_rust::selected_context::RustSelectedActivation;
use brokk_bifrost_rust::selected_context::RustSelectedManifestMount;
use brokk_bifrost_rust::selected_context::rust_crate_targets;
use brokk_bifrost_rust::selected_context::{
    ManifestPartialScope, rust_broad_target_discovery_completeness, rust_manifest_partial_scope,
};

use git2::Oid;

use rayon::prelude::*;

use rusqlite::Connection;
use rusqlite::OptionalExtension;
use rusqlite::functions::FunctionFlags;
use rusqlite::params;

use sha2::Digest;
use sha2::Sha256;

use super::unit_schedule;

use super::AnalyzerStore;
use super::GenerationId;
use super::Result;
use super::StoreError;
use super::WorkspaceId;
use super::WorkspaceProjectionIncarnation;
use super::WorkspaceSnapshotId;
use super::WorkspaceSnapshots;
use super::require_workspace_projection_incarnation;

use crate::analyzer::pool_memo::install_on_dedicated_build_pool;

pub(super) const REPLACED_BLOB_ID_SQL: &str = "SELECT id FROM blobs WHERE blob_oid = ?1 AND lang = ?2 AND generation = ?3 AND parse_variant = ?4 AND (EXISTS(SELECT 1 FROM rust_crate_container_sources WHERE blob_id = blobs.id) OR EXISTS(SELECT 1 FROM resolution_unit_summary_members WHERE blob_id = blobs.id) OR EXISTS(SELECT 1 FROM rust_placement_root_route_seals WHERE blob_id = blobs.id))";
pub(super) const REINSERT_BLOB_SQL: &str =
    "INSERT INTO blobs(id, blob_oid, lang, generation, parse_variant) VALUES(?1, ?2, ?3, ?4, ?5)";

pub(super) const INSERT_NAMING_SQL: &str =
    "INSERT INTO rust_crate_file_naming VALUES(?1,?2,jsonb(?3),jsonb(?4))";

pub(super) const INSERT_MODULE_SQL: &str =
    "INSERT INTO rust_crate_containers VALUES(?1, ?2, 'module', ?3)";

pub(super) const MODULE_WALK_SQL: &str = include_str!("rust_crate_module_walk.sql");

pub(super) const ITEM_MACRO_DECISIONS_SQL: &str =
    include_str!("rust_crate_item_macro_decisions.sql");

#[cfg(any(test, feature = "test-support"))]
pub(super) use brokk_bifrost_core::cache_gc::DELETE_UNBOUND_TOPOLOGIES_SQL;

#[path = "rust_crate_derivation.rs"]
#[doc(hidden)]
pub mod derivation;
#[path = "rust_crate_walk_evidence.rs"]
mod walk_evidence;

use super::rust_unit_summaries::declared_inputs;

type CrateKey = [u8; 32];

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static FAIL_NEXT_RECONCILE_AS_STALE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(feature = "test-support")]
type SummaryWaveObserver = Box<dyn FnOnce(&AnalyzerStore, &WorkspaceSnapshotId)>;

#[cfg(feature = "test-support")]
thread_local! {
    static BEFORE_SUMMARY_WAVE: std::cell::RefCell<Option<SummaryWaveObserver>> =
        const { std::cell::RefCell::new(None) };
}

/// The version of the crate-row derivation rules themselves: the statements
/// under `store/rust_crate_*.sql`, the module route walk, the order
/// `derive_exports` runs them in, and the dependency waves, which decide which
/// dependencies each crate is derived with. It is the Rust crate derivation
/// lever (#11570), one change name per line in
/// `levers/rust-crate-derivation.tokens`. This history is frozen after #11173 M6-0;
/// new changes append to `rust-unit-summary-derivation.tokens`, whose producer
/// identity folds both histories and the resolution bundle epoch.
///
/// `derivation_identity` composes it with the summary lever and the Rust
/// resolution bundle epoch, the producer of the per-file facts (#13383). The
/// composite is hashed into every topology digest and stored as raw bytes in
/// `rust_crate_reconciliations.derivation_identity`, so a store built under
/// earlier rules or an earlier bundle re-derives its crate rows although its
/// revision is unchanged. The source facts are covered by the selected
/// generation instead.
///
/// The topology digest also folds in the Rust analysis epoch, which versions the
/// per-blob payloads the derivation reads. Keeping the two apart is the point:
/// rotating the epoch for a consumer-side change would make every Rust blob
/// dirty and force a full reparse of a warm store.
fn rust_crate_derivation_identity() -> [u8; 32] {
    static IDENTITY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        brokk_bifrost_core::lever_tokens::lever_identity(
            "rust-crate-derivation",
            brokk_bifrost_core::lever_file!("rust-crate-derivation.tokens"),
        )
    });
    *IDENTITY
}

/// The version a head one change older derived under, for tests that build a
/// store under it and upgrade.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn derivation_identity_before_last_token() -> [u8; 32] {
    static OLDER: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        brokk_bifrost_core::lever_tokens::lever_identity_before_last_token(
            "rust-crate-derivation",
            brokk_bifrost_core::lever_file!("rust-crate-derivation.tokens"),
        )
    });
    super::rust_unit_summaries::identity_with_crate_input(compose_derivation_identity(*OLDER))
}
/// Set by `crate_topology_digests_follow_the_derivation_identity` and
/// `warm_derivation_identity_rotation_replaces_same_revision_versions` so that a
/// test can derive under a second version and compare. Nothing else writes it.
#[cfg(any(test, feature = "test-support"))]
static DERIVATION_IDENTITY_OVERRIDE: std::sync::Mutex<Option<[u8; 32]>> =
    std::sync::Mutex::new(None);

#[cfg(any(test, feature = "test-support"))]
static FORCED_INPUT_OVERRIDE: std::sync::Mutex<Option<bool>> = std::sync::Mutex::new(None);

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_forced_input_for_test(value: Option<bool>) {
    *FORCED_INPUT_OVERRIDE
        .lock()
        .expect("forced input override lock") = value;
}

pub(super) fn declared_forced_value(value: bool) -> bool {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(value) = *FORCED_INPUT_OVERRIDE
        .lock()
        .expect("forced input override lock")
    {
        return value;
    }
    value
}

#[cfg(any(test, feature = "test-support"))]
static MISSING_FACT_PUBLICATION: std::sync::Mutex<bool> = std::sync::Mutex::new(false);

/// Isolated-process input seam: the payload remains unchanged and admitted.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct MissingFactPublicationGuard(bool);

#[cfg(any(test, feature = "test-support"))]
impl Drop for MissingFactPublicationGuard {
    fn drop(&mut self) {
        *MISSING_FACT_PUBLICATION
            .lock()
            .expect("publication input override lock") = self.0;
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn missing_fact_publication_for_test() -> MissingFactPublicationGuard {
    let mut value = MISSING_FACT_PUBLICATION
        .lock()
        .expect("publication input override lock");
    let previous = *value;
    *value = true;
    MissingFactPublicationGuard(previous)
}

pub(super) fn source_fact_publication(conn: &Connection, blob: i64) -> Result<Option<String>> {
    #[cfg(any(test, feature = "test-support"))]
    if *MISSING_FACT_PUBLICATION
        .lock()
        .expect("publication input override lock")
    {
        return Ok(None);
    }
    Ok(conn
        .prepare_cached("SELECT publication_state FROM source_fact_manifests WHERE blob_id=?1")?
        .query_row([blob], |row| row.get(0))
        .optional()?)
}

/// The old crate-only identity, used solely to seed v1 frontier test rows.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn legacy_crate_identity_for_test() -> [u8; 32] {
    crate_input_identity()
}

/// The derivation version this process derives under.
#[doc(hidden)]
pub fn derivation_identity() -> [u8; 32] {
    super::rust_unit_summaries::rust_unit_summary_derivation_identity()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustContentConsumerQueryEvent {
    pub changed: Vec<[u8; 32]>,
    pub certified: Vec<[u8; 32]>,
    pub candidates: Vec<[u8; 32]>,
}

#[cfg(any(test, feature = "test-support"))]
impl AnalyzerStore {
    #[doc(hidden)]
    pub fn observe_rust_content_consumer_queries_for_test(&self) {
        self.cache_budget
            .rust_content_consumer_query_events
            .lock()
            .expect("content-consumer query events lock")
            .clear();
        self.cache_budget
            .rust_content_consumer_query_observation
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    #[doc(hidden)]
    pub fn take_rust_content_consumer_queries_for_test(
        &self,
    ) -> Vec<RustContentConsumerQueryEvent> {
        self.cache_budget
            .rust_content_consumer_query_observation
            .store(false, std::sync::atomic::Ordering::SeqCst);
        std::mem::take(
            &mut *self
                .cache_budget
                .rust_content_consumer_query_events
                .lock()
                .expect("content-consumer query events lock"),
        )
    }
}

// Only the unified producer consumes this frozen input. All topology,
// reconciliation and request currency consumers use derivation_identity().
pub(super) fn crate_input_identity() -> [u8; 32] {
    compose_derivation_identity(rust_crate_derivation_identity())
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn derivation_identity_override() -> Option<[u8; 32]> {
    *DERIVATION_IDENTITY_OVERRIDE
        .lock()
        .expect("derivation version override lock")
}

fn compose_derivation_identity(rules: [u8; 32]) -> [u8; 32] {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    use brokk_bifrost_core::analyzer::model::Language;
    let mut hash = CanonicalHasher::new(b"bifrost-rust-crate-derivation:v1");
    hash.field("derivation-rules", &rules);
    hash.field(
        "resolution-producer",
        super::resolution::resolution_bundle_epoch(Language::Rust).as_bytes(),
    );
    hash.finish()
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_derivation_identity(version: Option<[u8; 32]>) {
    *DERIVATION_IDENTITY_OVERRIDE
        .lock()
        .expect("derivation version override lock") = version;
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum LegacyCargoDiscovery {
    TargetRootsAsManifests,
    DependencyNamesAndTables,
}

#[cfg(any(test, feature = "test-support"))]
static LEGACY_CARGO_DISCOVERY: Mutex<Option<LegacyCargoDiscovery>> = Mutex::new(None);

/// Process-wide fixture setting. Only set this inside an isolated upgrade test child.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_legacy_cargo_discovery(discovery: Option<LegacyCargoDiscovery>) {
    *LEGACY_CARGO_DISCOVERY.lock().unwrap() = discovery;
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn legacy_cargo_discovery() -> Option<LegacyCargoDiscovery> {
    *LEGACY_CARGO_DISCOVERY.lock().unwrap()
}

#[doc(hidden)]
pub struct Member {
    #[doc(hidden)]
    pub module_path: String,
    #[doc(hidden)]
    pub blob_id: i64,
    #[doc(hidden)]
    pub scope: i64,
    #[doc(hidden)]
    pub rel_path: String,
    #[doc(hidden)]
    pub placement: String,
    /// The module that declares this one; `None` only for the crate root.
    #[doc(hidden)]
    pub parent_path: Option<String>,
}
struct Gap {
    kind: &'static str,
    subject: String,
    detail: String,
    inventory_owner_module: Option<String>,
}

// The configuration values are JSON arrays of scalar strings. Targets,
// dependency kinds, identity, availability and prior outputs are separate rows.
const STAGED_TARGET_SQL: &str = "SELECT crate_key,manifest_path,root_path,target_kind,crate_name,edition,cfg,features,inventory_complete,manifest_version,inventory_error,features_complete,extern_prelude_open,compile_role,target_triple,configuration_directory FROM temp.rust_schedule_targets WHERE unit_id = ?1";
const STAGED_DEPENDENCIES_SQL: &str = "SELECT extern_name,kind,dependency_key FROM temp.rust_schedule_dependencies WHERE crate_key = ?1 ORDER BY ordinal";
const WAVE_UNIT_SQL: &str = "SELECT wave.unit_id, wave.forced, targets.admission_reason
                                FROM temp.rust_schedule_wave_order AS ordered
                                JOIN temp.rust_schedule_wave AS wave USING(unit_id)
                                JOIN temp.rust_schedule_targets AS targets USING(unit_id)
                                WHERE ordered.ordinal = ?1";
const LIVE_AVAILABILITY_SQL: &str =
    "/* debug-only */ SELECT 1 FROM temp.rust_schedule_live WHERE crate_key = ?1";
const LIVE_DIRECT_SELECTION_SQL: &str =
    "SELECT topology_id FROM temp.rust_schedule_live WHERE crate_key = ?1";
// Both topology derivation and narrow verification use this exact forcing
// rule. A cyclic component cannot observe a peer's carried publication.
const RUST_VISIBLE_TOPOLOGY_PREDICATE: &str = "NOT EXISTS (
 SELECT 1 FROM temp.rust_schedule_targets AS own
 JOIN temp.unit_schedule_components AS component ON component.unit_id=own.unit_id AND component.cyclic=1
 JOIN temp.unit_schedule_components AS peer ON peer.component_id=component.component_id
 JOIN temp.rust_schedule_targets AS dependency ON dependency.unit_id=peer.unit_id
 WHERE own.crate_key=?1 AND dependency.crate_key=live.crate_key)";
static RUST_VISIBLE_TOPOLOGIES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "SELECT live.crate_key,live.topology_id FROM temp.rust_schedule_live live WHERE {RUST_VISIBLE_TOPOLOGY_PREDICATE}"
    )
});
// Keep the point form only as the existing planner/visibility test oracle.
#[cfg(any(test, feature = "test-support"))]
static RUST_VISIBLE_TOPOLOGY_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "SELECT live.topology_id FROM temp.rust_schedule_live live WHERE live.crate_key=?2 AND {RUST_VISIBLE_TOPOLOGY_PREDICATE}"
    )
});

pub(super) const RUST_SCHEDULE_SCHEMA_SQL: &str = "
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_targets(
 unit_id INTEGER PRIMARY KEY, crate_key BLOB NOT NULL UNIQUE,
 manifest_path TEXT NOT NULL, root_path TEXT NOT NULL, target_kind TEXT NOT NULL,
 crate_name TEXT NOT NULL, edition TEXT NOT NULL,
 cfg TEXT NOT NULL CHECK(json_valid(cfg)), features TEXT NOT NULL CHECK(json_valid(features)),
 inventory_complete INTEGER NOT NULL, manifest_version INTEGER, inventory_error TEXT,
 features_complete INTEGER NOT NULL, extern_prelude_open INTEGER NOT NULL,
 -- The Cargo owner directory whose configuration the cfg set comes from.
 configuration_directory TEXT NOT NULL DEFAULT '',
 -- The build the cfg set describes; a NULL role is an unavailable one.
 compile_role TEXT CHECK(compile_role IN ('host','target')),
 target_triple TEXT CHECK(target_triple IS NULL OR compile_role = 'target'),
 reached INTEGER NOT NULL DEFAULT 0, pending INTEGER NOT NULL DEFAULT 0,
 admission_reason TEXT CHECK(admission_reason IN (
   'owner','scc_peer','interface_moved_dependent','interface_unknown_dependent',
   'proof_missing','proof_failed','proof_unknown','full_pass'))
) STRICT;
CREATE INDEX IF NOT EXISTS temp.rust_schedule_targets_pending ON rust_schedule_targets(pending, unit_id);
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_dependencies(
 crate_key BLOB NOT NULL, ordinal INTEGER NOT NULL, extern_name TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('normal','dev','build')), dependency_key BLOB,
 PRIMARY KEY(crate_key, ordinal)
) WITHOUT ROWID, STRICT;
CREATE INDEX IF NOT EXISTS temp.rust_schedule_dependencies_dependency ON rust_schedule_dependencies(dependency_key);
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_previous(crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL, summary_id INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_live(crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_unavailable(crate_key BLOB PRIMARY KEY, manifest_version INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_reached(crate_key BLOB PRIMARY KEY) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_detached(topology_id INTEGER PRIMARY KEY) STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_blocked(crate_key BLOB PRIMARY KEY) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_wave(unit_id INTEGER PRIMARY KEY, forced INTEGER NOT NULL) STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_wave_order(ordinal INTEGER PRIMARY KEY, unit_id INTEGER NOT NULL) STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_outputs(crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_moved(crate_key BLOB PRIMARY KEY, admission_reason TEXT NOT NULL) WITHOUT ROWID, STRICT;
-- Last selection inspected during this pass, filled only for derived units.
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_content_selections(crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_content_detached(crate_key BLOB PRIMARY KEY, path TEXT NOT NULL) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_next(ordinal INTEGER PRIMARY KEY, crate_key BLOB NOT NULL UNIQUE, admission_reason TEXT NOT NULL DEFAULT 'scc_peer') STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_pending_order(ordinal INTEGER PRIMARY KEY, unit_id INTEGER NOT NULL UNIQUE) STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_retire(crate_key BLOB PRIMARY KEY, opened INTEGER NOT NULL) WITHOUT ROWID, STRICT;
CREATE TEMP TABLE IF NOT EXISTS rust_schedule_dropped_dev_dependencies(
 crate_key BLOB NOT NULL, extern_name TEXT NOT NULL, from_manifest TEXT NOT NULL,
 to_manifest TEXT NOT NULL, test_applicability TEXT NOT NULL CHECK(test_applicability='test_cfg'),
 PRIMARY KEY(crate_key, extern_name)
) WITHOUT ROWID, STRICT;";

const RUST_READY_WAVE_SQL: &str = "INSERT INTO temp.rust_schedule_wave
 SELECT target.unit_id, 0 FROM temp.rust_schedule_targets AS target
 WHERE target.pending = 1
   -- A cycle retry keeps the original forced-wave visibility, even when a
   -- peer already has a publication from an earlier attempt in this pass.
   AND NOT EXISTS (SELECT 1 FROM temp.unit_schedule_components AS component
       WHERE component.unit_id=target.unit_id AND component.cyclic=1)
   AND NOT EXISTS (SELECT 1 FROM temp.rust_schedule_blocked AS blocked WHERE blocked.crate_key = target.crate_key)
   AND NOT EXISTS (SELECT 1 FROM temp.rust_schedule_dependencies AS edge
       WHERE edge.crate_key = target.crate_key AND edge.dependency_key IS NOT NULL
         AND NOT EXISTS (SELECT 1 FROM temp.rust_schedule_unavailable AS unavailable WHERE unavailable.crate_key = edge.dependency_key)
         AND NOT EXISTS (SELECT 1 FROM temp.rust_schedule_live AS live WHERE live.crate_key = edge.dependency_key))";

const RUST_FORCE_COMPONENT_SQL: &str = "SELECT component.component_id
 FROM temp.rust_schedule_targets AS target
 JOIN temp.unit_schedule_components AS component USING(unit_id)
 WHERE target.pending = 1 AND NOT EXISTS (
   SELECT 1 FROM temp.unit_schedule_components AS member
   JOIN temp.rust_schedule_targets AS peer USING(unit_id)
   WHERE member.component_id = component.component_id AND (
     EXISTS (SELECT 1 FROM temp.rust_schedule_blocked AS blocked WHERE blocked.crate_key = peer.crate_key)
     OR EXISTS (
       SELECT 1 FROM temp.rust_schedule_dependencies AS edge
       JOIN temp.rust_schedule_targets AS dependency ON dependency.crate_key = edge.dependency_key
       JOIN temp.unit_schedule_components AS dependency_component ON dependency_component.unit_id = dependency.unit_id
       WHERE edge.crate_key = peer.crate_key AND dependency.pending = 1
         AND dependency_component.component_id <> component.component_id
         AND NOT EXISTS (SELECT 1 FROM temp.rust_schedule_live AS live WHERE live.crate_key = edge.dependency_key))))
 ORDER BY (SELECT ordinal FROM temp.rust_schedule_pending_order WHERE unit_id = target.unit_id) LIMIT 1";

fn stage_crate(conn: &Connection, ordinal: i64, item: &PreparedCrate) -> Result<()> {
    let target = &item.target;
    conn.prepare_cached("INSERT INTO temp.rust_schedule_targets
        (unit_id,crate_key,manifest_path,root_path,target_kind,crate_name,edition,cfg,features,inventory_complete,manifest_version,inventory_error,features_complete,extern_prelude_open,compile_role,target_triple,configuration_directory)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)")?.execute( params![ordinal, item.key.as_slice(), stable_path(&target.manifest_path), stable_path(&target.root_path), target_kind(target.kind), target.name, edition(target.edition), serde_json::to_string(&target.cfg_atoms).expect("cfg string sets serialize"), serde_json::to_string(&target.features).expect("feature string sets serialize"), target.inventory_complete, item.manifest_version, item.inventory_error, target.features_complete, target.extern_prelude_open, compile_role(&target.compile), compile_triple(&target.compile), stable_path(&target.configuration_directory)])?;
    for (ordinal, (name, kind, dependency)) in item.dependencies.iter().enumerate() {
        conn.prepare_cached("INSERT INTO temp.rust_schedule_dependencies VALUES(?1,?2,?3,?4,?5)")?
            .execute(params![
                item.key.as_slice(),
                ordinal as i64,
                name,
                kind,
                dependency.as_ref().map(|key| key.as_slice())
            ])?;
    }
    for gap in &target.dropped_dev_dependencies {
        conn.prepare_cached("INSERT INTO temp.rust_schedule_dropped_dev_dependencies VALUES(?1,?2,?3,?4,'test_cfg')")?
            .execute(params![item.key.as_slice(), gap.extern_name, stable_path(&gap.from_manifest), stable_path(&gap.to_manifest)])?;
    }
    Ok(())
}

/// The receipt's compile role of a build, or `None` for an unavailable one.
fn compile_role(compile: &RustCompileContext) -> Option<&'static str> {
    match compile {
        RustCompileContext::Host => Some("host"),
        RustCompileContext::Target(_) => Some("target"),
        RustCompileContext::Unavailable => None,
    }
}

fn compile_triple(compile: &RustCompileContext) -> Option<&str> {
    match compile {
        RustCompileContext::Target(triple) => triple.as_deref(),
        RustCompileContext::Host | RustCompileContext::Unavailable => None,
    }
}

fn read_staged_crate(conn: &Connection, id: i64, forced: bool) -> Result<PreparedCrate> {
    let forced = declared_forced_value(forced);
    let (
        key,
        manifest,
        root,
        kind,
        name,
        edition_value,
        cfg,
        features,
        complete,
        version,
        inventory_error,
        features_complete,
        extern_prelude_open,
        compile,
        configuration_directory,
    ) = conn
        .prepare_cached(STAGED_TARGET_SQL)?
        .query_row([id], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, bool>(8)?,
                row.get::<_, Option<i64>>(9)?,
                row.get::<_, Option<String>>(10)?,
                row.get::<_, bool>(11)?,
                row.get::<_, bool>(12)?,
                match row.get::<_, Option<String>>(13)?.as_deref() {
                    Some("host") => RustCompileContext::Host,
                    Some("target") => RustCompileContext::Target(row.get(14)?),
                    None => RustCompileContext::Unavailable,
                    Some(role) => unreachable!("staged compile role is checked: {role}"),
                },
                row.get::<_, String>(15)?,
            ))
        })?;
    let key = crate_key_from_row(key)?;
    let dependencies = conn
        .prepare_cached(STAGED_DEPENDENCIES_SQL)?
        .query_map([key.as_slice()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<Vec<u8>>>(2)?,
            ))
        })?
        .map(|row| {
            let (name, kind, key) = row?;
            let kind = match kind.as_str() {
                "normal" => "normal",
                "dev" => "dev",
                "build" => "build",
                _ => unreachable!("staged dependency kind is checked"),
            };
            Ok((name, kind, key.map(crate_key_from_row).transpose()?))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(PreparedCrate {
        key,
        manifest_version: version,
        inventory_error: inventory_error.clone(),
        forced,
        dependencies,
        target: RustCrateTarget {
            root_unavailable: None,
            manifest_path: PathBuf::from(manifest),
            root_path: PathBuf::from(root),
            kind: match kind.as_str() {
                "lib" => RustCallerTargetKind::Library,
                "bin" => RustCallerTargetKind::Binary,
                "test" => RustCallerTargetKind::Test,
                "example" => RustCallerTargetKind::Example,
                "bench" => RustCallerTargetKind::Bench,
                "build" => RustCallerTargetKind::Build,
                _ => unreachable!("only Cargo targets are staged"),
            },
            name,
            edition: match edition_value.as_str() {
                "2015" => RustCargoEdition::Rust2015,
                "2018" => RustCargoEdition::Rust2018,
                "2021" => RustCargoEdition::Rust2021,
                "2024" => RustCargoEdition::Rust2024,
                _ => unreachable!("only supported editions are staged"),
            },
            cfg_atoms: serde_json::from_str(&cfg).expect("staged cfg string arrays decode"),
            features: serde_json::from_str(&features).expect("staged feature string arrays decode"),
            features_complete,
            feature_projection: Vec::new(),
            // The S1 lookup and the summary writer read this owner's host
            // configuration, so a staged target keeps the directory it was
            // discovered with.
            configuration_directory: PathBuf::from(configuration_directory),
            compile,
            dependencies: Vec::new(),
            dropped_dev_dependencies: conn.prepare_cached("SELECT from_manifest,to_manifest,extern_name FROM temp.rust_schedule_dropped_dev_dependencies WHERE crate_key=?1 ORDER BY extern_name")?
                .query_map([key.as_slice()], |row| Ok(brokk_bifrost_rust::selected_context::DevDependencyCycleEdgeDropped {
                    from_manifest: PathBuf::from(row.get::<_, String>(0)?),
                    to_manifest: PathBuf::from(row.get::<_, String>(1)?),
                    extern_name: row.get(2)?,
                }))?.collect::<rusqlite::Result<Vec<_>>>()?,
            inventory_complete: complete && !forced,
            inventory_error,
            extern_prelude_open,
        },
    })
}

struct PreparedCrate {
    target: RustCrateTarget,
    key: CrateKey,
    manifest_version: Option<i64>,
    inventory_error: Option<String>,
    forced: bool,
    dependencies: Vec<(String, &'static str, Option<CrateKey>)>,
}
/// One acquisition serves the pre-export lookup and the staged exporter.
struct SelectedS1Context {
    inputs: S1SemanticInputs,
    selected: S1SelectedBindings,
}

#[derive(Clone, Copy)]
pub(super) enum DirectDependencyAvailability {
    Missing,
    Unpublished,
    Published,
}

/// Soundness boundary of a `broad_complete = 0` Rust crate topology.
/// Ordered as a 3-state max-lattice: `None < Manifest < Global`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum BroadPartialScope {
    None,
    Manifest,
    Global,
}

impl BroadPartialScope {
    const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Manifest => "manifest",
            Self::Global => "global",
        }
    }
}

struct S1SemanticInputs {
    cfg: String,
    broad_complete: bool,
    broad_partial_scope: BroadPartialScope,
    workspace_root_dir: String,
    dependency_availability: Vec<Option<DirectDependencyAvailability>>,
    naming_rows: Vec<(String, String, String)>,
    root_placed: bool,
    attributes: Vec<String>,
}

/// Selection-proof reads acquired for this attempt (used by `lookup_s1` and
/// declared-input verification).
struct S1SelectionProof {
    walk_probes: HashSet<String>,
    naming_probes: HashSet<String>,
    source_publication_reads: BTreeMap<i64, Option<String>>,
    /// The listing certificate's failures (`None` without a certificate) and
    /// each member file's naming probes: the attempt's own reads that answer
    /// its walk evidence's path questions.
    listing_failures: Option<Vec<(String, String)>>,
    naming_questions: Vec<(String, Vec<String>)>,
}

/// Acquired export payload used only when S1 misses or backfills walk evidence.
struct S1ExportPayload {
    walk: BudgetedValue<PreparedModuleWalk>,
    modules: Vec<Member>,
    gaps: Vec<Gap>,
}

/// Exact placement and fact handles acquired for this attempt. The legacy
/// digest still hashes their dense coordinates until portable S1 activation.
struct S1SelectedBindings {
    proof: S1SelectionProof,
    export: S1ExportPayload,
}

impl S1SelectedBindings {
    fn declared_walk(&self, forced: bool) -> declared_inputs::WalkState {
        let capped = self.export.walk.rows.iter().any(|row| row.depth_capped);
        declared_inputs::WalkState {
            forced,
            unbounded: capped
                || self
                    .export
                    .walk
                    .rows
                    .iter()
                    .any(|row| row.activation < 0 || row.blob.is_none()),
            capped,
        }
    }

    fn declared_probes(&self) -> declared_inputs::Probes {
        self.proof
            .naming_probes
            .iter()
            .map(|probe| (probe.clone(), false))
            .chain(
                self.proof
                    .walk_probes
                    .iter()
                    .map(|probe| (probe.clone(), true)),
            )
            .collect()
    }

    fn declaration(&self, forced: bool) -> declared_inputs::Declaration {
        let counts = active_placement_counts(&self.export.walk.rows);
        let inactive = inactive_placements(&self.export.walk.rows, &counts)
            .filter_map(|(row, _)| Some((row.path.clone()?, row.blob?)));
        declared_inputs::Declaration {
            state: self.declared_walk(forced),
            probes: declared_inputs::override_probes(self.declared_probes()),
            placed: self
                .export
                .modules
                .iter()
                .map(|member| (member.rel_path.clone(), member.blob_id))
                .chain(inactive)
                .collect(),
        }
    }
}

/// The legacy topology digest's inputs, with OIDs resolved before hashing.
pub(super) struct LegacyRawInputs<'a> {
    pub epoch: &'a str,
    pub derivation_identity: [u8; 32],
    pub unit_key: CrateKey,
    pub edition: &'static str,
    pub cfg: &'a str,
    pub dropped_dev_edges: &'a [(String, String, &'a str)],
    pub inventory_error: Option<&'a str>,
    pub inventory_complete: bool,
    pub broad_complete: bool,
    pub broad_partial_scope: &'a str,
    pub workspace_root_dir: &'a str,
    pub extern_prelude_open: bool,
    pub rows: &'a [LegacyRawRow<'a>],
    pub placed: &'a [LegacyPlacedModule<'a>],
    pub dependencies: &'a [LegacyDependency<'a>],
    pub naming: &'a [(&'a str, &'a str)],
}

pub(super) struct LegacyRawRow<'a> {
    pub module_path: &'a str,
    pub path: Option<&'a str>,
    pub placement: &'a str,
    pub parent_path: Option<&'a str>,
    pub activation: i64,
    pub scope: i64,
    pub depth_capped: bool,
    pub mount_start: Option<i64>,
    pub frontier: bool,
    pub mount_oid: Option<String>,
    /// Absent only for an unplaced row. A selected path has an OID even
    /// before its source facts have published a blob row.
    pub source_oid: Option<String>,
}

pub(super) struct LegacyPlacedModule<'a> {
    pub module_path: &'a str,
    pub oid: String,
    pub rel_path: &'a str,
    pub placement: &'a str,
}

pub(super) struct LegacyDependency<'a> {
    pub name: &'a str,
    pub kind: &'static str,
    pub assigned: Option<(CrateKey, DirectDependencyAvailability)>,
}

pub(super) fn legacy_raw_fold(input: &LegacyRawInputs<'_>) -> CrateKey {
    let mut digest = Sha256::new();
    hash_cell(&mut digest, input.epoch.as_bytes());
    hash_cell(&mut digest, &input.derivation_identity);
    hash_cell(&mut digest, &input.unit_key);
    hash_cell(&mut digest, input.edition.as_bytes());
    hash_cell(&mut digest, b"all-workspace-features-plus-global-test-v1");
    hash_cell(&mut digest, input.cfg.as_bytes());
    for (from, to, extern_name) in input.dropped_dev_edges {
        hash_cell(&mut digest, from.as_bytes());
        hash_cell(&mut digest, to.as_bytes());
        hash_cell(&mut digest, extern_name.as_bytes());
    }
    if let Some(error) = input.inventory_error {
        hash_cell(&mut digest, error.as_bytes());
    }
    // Selected completeness can change while broad completeness is already
    // false (for example, without a complete listing certificate).
    hash_cell(&mut digest, &[u8::from(input.inventory_complete)]);
    hash_cell(&mut digest, &[u8::from(input.broad_complete)]);
    hash_cell(&mut digest, input.broad_partial_scope.as_bytes());
    hash_cell(&mut digest, input.workspace_root_dir.as_bytes());
    // The extern-prelude premise (#14451): a changed premise is a new topology.
    hash_cell(&mut digest, &[u8::from(input.extern_prelude_open)]);
    let mut broad_row_digests: Vec<CrateKey> = Vec::with_capacity(input.rows.len());
    for row in input.rows {
        let mut row_digest = Sha256::new();
        for value in [
            row.module_path.as_bytes(),
            row.path.unwrap_or("").as_bytes(),
            row.placement.as_bytes(),
            row.parent_path.unwrap_or("").as_bytes(),
        ] {
            hash_cell(&mut row_digest, value);
        }
        for value in [
            row.activation,
            row.scope,
            i64::from(row.depth_capped),
            row.mount_start.unwrap_or(-1),
            i64::from(row.frontier),
        ] {
            hash_cell(&mut row_digest, &value.to_le_bytes());
        }
        hash_cell(
            &mut row_digest,
            row.mount_oid.as_deref().unwrap_or("no_mount").as_bytes(),
        );
        hash_cell(
            &mut row_digest,
            row.source_oid.as_deref().unwrap_or("unplaced").as_bytes(),
        );
        broad_row_digests.push(row_digest.finalize().into());
    }
    broad_row_digests.sort_unstable();
    for row_digest in broad_row_digests {
        hash_cell(&mut digest, &row_digest);
    }
    for member in input.placed {
        hash_cell(&mut digest, member.module_path.as_bytes());
        hash_cell(&mut digest, member.oid.as_bytes());
        hash_cell(&mut digest, member.rel_path.as_bytes());
        hash_cell(&mut digest, member.placement.as_bytes());
    }
    for dependency in input.dependencies {
        hash_cell(&mut digest, dependency.name.as_bytes());
        hash_cell(&mut digest, dependency.kind.as_bytes());
        if let Some((key, available)) = &dependency.assigned {
            hash_cell(&mut digest, key);
            match available {
                DirectDependencyAvailability::Published => {
                    hash_cell(&mut digest, b"available");
                    hash_cell(&mut digest, b"published");
                }
                DirectDependencyAvailability::Unpublished => {
                    hash_cell(&mut digest, b"available");
                    hash_cell(&mut digest, b"unpublished");
                }
                DirectDependencyAvailability::Missing => {
                    hash_cell(&mut digest, b"unsupported_manifest");
                }
            }
        }
    }
    for (package, root) in input.naming {
        hash_cell(&mut digest, package.as_bytes());
        hash_cell(&mut digest, root.as_bytes());
    }
    digest.finalize().into()
}

/// For each current Rust summary: its unit, the raw topology digest its
/// frontier recorded, and the same digest folded again from the summary's
/// sealed walk receipt with the topology's edition, cfg, naming and broad
/// completeness. The second digest is `Err` when the receipt cannot be read.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[allow(clippy::type_complexity)]
pub fn walk_receipt_raw_digests_for_test(
    conn: &Connection,
) -> Result<Vec<(CrateKey, CrateKey, std::result::Result<CrateKey, String>)>> {
    use super::rust_unit_summaries::walk_receipt::recorded_walk;
    let units: Vec<(
        Vec<u8>,
        i64,
        i64,
        i64,
        [u8; 32],
        String,
        String,
        bool,
        String,
        String,
        bool,
    )> = conn
        .prepare_cached(
            "SELECT version.unit_key,version.summary_id,rust.topology_id,version.generation,
                    frontier.raw_input,topology.edition,json(topology.cfg_atoms),topology.broad_complete,
                    topology.broad_partial_scope,topology.workspace_root_dir,
                    topology.extern_prelude_open
             FROM resolution_unit_summary_versions AS version
             JOIN rust_resolution_unit_summary_versions AS rust
               USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from)
             JOIN rust_crate_topologies AS topology ON topology.topology_id=rust.topology_id
             JOIN rust_content_frontiers AS frontier ON frontier.topology_id=rust.topology_id
              AND frontier.consumer_unit=version.unit_key AND frontier.generation=version.generation
             WHERE version.lang='rust' AND version.valid_until IS NULL
             ORDER BY version.unit_key",
        )?
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
                row.get(8)?,
                row.get(9)?,
                row.get(10)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut digests = Vec::with_capacity(units.len());
    for (
        unit,
        summary,
        topology,
        generation,
        raw,
        edition,
        cfg,
        broad_complete,
        broad_partial_scope,
        workspace_root_dir,
        extern_prelude_open,
    ) in units
    {
        let unit = crate_key_from_row(unit)?;
        let recorded = match recorded_walk(conn, summary, generation)? {
            Ok(recorded) => recorded,
            Err(unavailable) => {
                digests.push((unit, raw, Err(format!("{unavailable:?}"))));
                continue;
            }
        };
        let naming: HashMap<String, (String, String)> = conn
            .prepare_cached(
                "SELECT rel_path,json(package_components),json(root_components)
                 FROM rust_crate_file_naming WHERE topology_id=?1",
            )?
            .query_map([topology], |row| {
                Ok((row.get(0)?, (row.get(1)?, row.get(2)?)))
            })?
            .collect::<rusqlite::Result<_>>()?;
        let placed = recorded.legacy_placed();
        let mut named = HashSet::new();
        let naming: Vec<(&str, &str)> = placed
            .iter()
            .filter(|member| named.insert(member.rel_path))
            .map(|member| {
                let (package, root) = &naming[member.rel_path];
                (package.as_str(), root.as_str())
            })
            .collect();
        let rows = recorded.legacy_rows();
        let dependencies = recorded.legacy_dependencies();
        let dropped_dev_edges = recorded.legacy_dropped_edges();
        let input = LegacyRawInputs {
            epoch: &recorded.analysis_epoch,
            derivation_identity: derivation_identity(),
            unit_key: unit,
            edition: ["2015", "2018", "2021", "2024"]
                .into_iter()
                .find(|known| *known == edition)
                .expect("topology editions are checked"),
            cfg: &cfg,
            dropped_dev_edges: &dropped_dev_edges,
            inventory_error: recorded.inventory_error.as_deref(),
            inventory_complete: recorded.raw_inventory_complete,
            broad_complete,
            broad_partial_scope: &broad_partial_scope,
            workspace_root_dir: &workspace_root_dir,
            extern_prelude_open,
            rows: &rows,
            placed: &placed,
            dependencies: &dependencies,
            naming: &naming,
        };
        digests.push((unit, raw, Ok(legacy_raw_fold(&input))));
    }
    Ok(digests)
}

fn selected_path_probes<'a>(
    walk_probes: &'a HashSet<String>,
    naming_probes: &'a HashSet<String>,
) -> impl Iterator<Item = &'a String> {
    walk_probes.union(naming_probes)
}

impl SelectedS1Context {
    fn legacy_raw_digest(
        &self,
        conn: &Connection,
        epoch: &str,
        item: &PreparedCrate,
    ) -> Result<CrateKey> {
        let blob_oid = |blob| -> rusqlite::Result<String> {
            conn.prepare_cached(SQL_BLOBS_8)?
                .query_row([blob], |entry| entry.get(0))
        };
        let S1ExportPayload { walk, modules, .. } = &self.selected.export;
        let mut rows = Vec::with_capacity(walk.rows.len());
        for row in &walk.rows {
            let mount_oid = row.mount_blob.map(blob_oid).transpose()?;
            let source_oid = match (row.blob, &row.path) {
                (Some(blob), _) => Some(blob_oid(blob)?),
                (None, Some(path)) => Some(
                    conn.prepare_cached(
                        "SELECT blob_oid FROM selected_workspace_file_versions
                     WHERE lang = 'rust' AND rel_path = ?1",
                    )?
                    .query_row([path], |entry| entry.get(0))?,
                ),
                (None, None) => None,
            };
            rows.push(LegacyRawRow {
                module_path: &row.module_path,
                path: row.path.as_deref(),
                placement: &row.placement,
                parent_path: row.parent_path.as_deref(),
                activation: row.activation,
                scope: row.scope,
                depth_capped: row.depth_capped,
                mount_start: row.mount_start,
                frontier: row.frontier,
                mount_oid,
                source_oid,
            });
        }
        let mut placed = Vec::with_capacity(modules.len());
        for member in modules {
            placed.push(LegacyPlacedModule {
                module_path: &member.module_path,
                oid: blob_oid(member.blob_id)?,
                rel_path: &member.rel_path,
                placement: &member.placement,
            });
        }
        let dependencies: Vec<_> = item
            .dependencies
            .iter()
            .zip(&self.inputs.dependency_availability)
            .map(|((name, kind, key), available)| LegacyDependency {
                name,
                kind,
                assigned: key.map(|key| {
                    (
                        key,
                        available.expect("workspace dependency availability was selected"),
                    )
                }),
            })
            .collect();
        let dropped_dev_edges: Vec<_> = item
            .target
            .dropped_dev_dependencies
            .iter()
            .map(|edge| {
                (
                    stable_path(&edge.from_manifest),
                    stable_path(&edge.to_manifest),
                    edge.extern_name.as_str(),
                )
            })
            .collect();
        let naming: Vec<_> = self
            .inputs
            .naming_rows
            .iter()
            .map(|(_, package, root)| (package.as_str(), root.as_str()))
            .collect();
        let input = LegacyRawInputs {
            epoch,
            derivation_identity: derivation_identity(),
            unit_key: item.key,
            edition: edition(item.target.edition),
            cfg: &self.inputs.cfg,
            dropped_dev_edges: &dropped_dev_edges,
            inventory_error: item.inventory_error.as_deref(),
            inventory_complete: item.target.inventory_complete,
            broad_complete: self.inputs.broad_complete,
            broad_partial_scope: self.inputs.broad_partial_scope.as_str(),
            workspace_root_dir: &self.inputs.workspace_root_dir,
            extern_prelude_open: item.target.extern_prelude_open,
            rows: &rows,
            placed: &placed,
            dependencies: &dependencies,
            naming: &naming,
        };
        Ok(legacy_raw_fold(&input))
    }
}

/// The legacy publication attestation is a conservative interior identity.
/// S2 will use an opaque identity here when the portable product is activated.
pub(super) struct S1InteriorIdentity {
    summary_id: i64,
    lookup: CrateKey,
    legacy_context: CrateKey,
    unit: CrateKey,
    declared_reads: Vec<super::unit_summaries::UnitRead>,
    declared_files: Vec<super::unit_summaries::UnitInputFile>,
}

impl S1InteriorIdentity {
    pub(super) fn unit(&self) -> CrateKey {
        self.unit
    }

    pub(super) fn matches_declared_inputs(
        &self,
        candidate: &super::unit_summaries::UnitInputs,
    ) -> bool {
        let same_reads = self.declared_reads.iter().all(|early| {
            candidate.reads.iter().any(|current| {
                early.kind == current.kind
                    && early.key_digest == current.key_digest
                    && early.digest == current.digest
            })
        });
        let probe_values = candidate
            .input_files
            .iter()
            .filter(|file| {
                matches!(
                    file.role,
                    super::unit_summaries::UnitSummaryInputRole::PathProbe
                )
            })
            .map(|file| (&file.rel_path, &file.value));
        same_reads
            && probe_values.eq(self
                .declared_files
                .iter()
                .map(|file| (&file.rel_path, &file.value)))
    }

    pub(super) fn nominates(&self, candidate: Option<(i64, bool)>, lookup: &CrateKey) -> bool {
        candidate.is_some_and(|(id, _)| id == self.summary_id) && self.lookup == *lookup
    }

    pub(super) fn matches_context(&self, context: Option<CrateKey>) -> bool {
        Some(self.legacy_context) == context
    }
}

struct AttestedS1Frontier {
    interior: S1InteriorIdentity,
    reads: Vec<derivation::TopologyRead>,
    /// The attested summary has no walk receipt (an old writer's header
    /// update dropped it). The hit then computes its evidence once so the
    /// barrier can restore the receipt for the summary it accepts.
    receipt_absent: bool,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum S1Event {
    ExporterStarted(CrateKey),
    SummaryDeriveStarted(CrateKey),
    Hit(CrateKey),
    Refused(CrateKey),
    ReplayRefused(CrateKey),
    LegacyTopologyVerified(CrateKey),
    /// An attested hit restored its summary's missing walk receipt.
    ReceiptBackfilled(CrateKey),
    /// A read-only connection left a hit's summary without its receipt.
    ReceiptBackfillSkipped(CrateKey),
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_s1_events_for_test(store: &AnalyzerStore) -> Vec<S1Event> {
    std::mem::take(&mut *store.cache_budget.rust_s1_events.lock().unwrap())
}

#[derive(Debug)]
enum S1ReuseRefusal {
    MissingAttestation,
    UnverifiableFrontier,
    PlacedSourcesChanged,
}

enum S1Lookup {
    Attested(AttestedS1Frontier),
    Miss,
    Refused(S1ReuseRefusal),
    VerifiedLegacyTopology(derivation::VerifiedFrontier),
}

enum S1WaveOutcome {
    Attested(AttestedS1Frontier),
    StagedExport(Vec<derivation::TopologyRead>),
    Refused(S1ReuseRefusal, Vec<derivation::TopologyRead>),
    VerifiedLegacyTopology(Vec<derivation::TopologyRead>),
}

struct DerivedCrate {
    outcome: S1WaveOutcome,
    key: CrateKey,
    topology_id: i64,
}

type SummaryLanguage =
    std::sync::Arc<Mutex<Box<dyn super::unit_summaries::UnitSummaryLanguage + Send>>>;

// Move newly reached owners and their component peers into the pending wave order.
fn admit_next_rust_units(schedule: &Connection) -> Result<()> {
    schedule.execute_batch("INSERT OR IGNORE INTO temp.rust_schedule_next(crate_key)
                    SELECT peers.crate_key FROM temp.rust_schedule_next next
                    JOIN temp.rust_schedule_targets target USING(crate_key)
                    JOIN temp.unit_schedule_components component USING(unit_id)
                    JOIN temp.unit_schedule_components member ON member.component_id=component.component_id
                    JOIN temp.rust_schedule_targets peers ON peers.unit_id=member.unit_id;
                    DELETE FROM temp.rust_schedule_next WHERE crate_key IN (
                        SELECT crate_key FROM temp.rust_schedule_targets WHERE pending=1);
                    DELETE FROM temp.rust_schedule_live WHERE crate_key IN (SELECT crate_key FROM temp.rust_schedule_next);
                    UPDATE temp.rust_schedule_targets SET reached=1,pending=1,
                        admission_reason=(SELECT admission_reason FROM temp.rust_schedule_next next WHERE next.crate_key=rust_schedule_targets.crate_key)
                        WHERE crate_key IN (SELECT crate_key FROM temp.rust_schedule_next);
                    INSERT OR IGNORE INTO temp.rust_schedule_reached SELECT crate_key FROM temp.rust_schedule_next;
                    INSERT OR IGNORE INTO temp.rust_schedule_pending_order(unit_id)
                        SELECT target.unit_id FROM temp.rust_schedule_next next
                        JOIN temp.rust_schedule_targets target USING(crate_key) ORDER BY next.ordinal;
                    DELETE FROM temp.rust_schedule_next;")?;
    Ok(())
}

/// Which crates one reconcile pass derives.
///
/// `Everything` is the from-scratch pass: it walks every Cargo target and
/// every detached file, and it is the oracle the scoped pass is checked
/// against. `Reached` carries the crates a set of changed paths named through
/// the crate rows, closed under "a dependent of a crate whose summary output
/// changed or is unknown" and "the other members of a dependency cycle", because a
/// cycle is derived as one wave whose members do not see each other. Every
/// other live crate keeps the topology the previous pass derived for it, read
/// back by key rather than recomputed.
///
/// This is which crates, not how to reconcile: both values run the same pass.
/// `from_revision` is the head revision the crate rows were current for
/// before the change; the pass advances the reconciliation marker only from
/// there. `created` lists the changed Rust paths that exist now but did not
/// at `from_revision`: a created file that no reached crate places gets its
/// detached topology from them.
///
/// A reached crate that no Cargo target places is a detached crate, and only
/// the detached pass derives those. The scoped pass carries every crate it did
/// not reach forward, so it re-derives a reached detached crate from the file
/// the change named instead of dropping the summary the crate already had.
#[doc(hidden)]
pub enum CrateReconcileScope {
    Everything,
    Reached {
        crates: HashSet<CrateKey>,
        from_revision: i64,
        created: Vec<String>,
    },
}

/// Topology work deferred by the shared Rust summary pass.
#[derive(Debug)]
pub(super) enum RustSummaryTopology {
    Discover,
    Units(BTreeSet<CrateKey>),
}

/// One legacy walk row: the occurrences of `rust_crate_module_walk.sql` that
/// `WalkGrouper` folds together. `mount_blob` and `mount_start` are the mounting
/// file and the byte its `mod` declaration starts at, present only for a module
/// the walk reached through a module route; they carry the textual
/// `macro_rules!` scope from the mounting file into the mounted one.
#[derive(Debug, PartialEq, Eq)]
struct WalkRow {
    module_path: String,
    blob: Option<i64>,
    scope: i64,
    path: Option<String>,
    placement: String,
    mount_blob: Option<i64>,
    mount_start: Option<i64>,
    activation: i64,
    parent_path: Option<String>,
    frontier: bool,
    depth_capped: bool,
    /// The files every placement the walk folded into this row names: `#[path]`
    /// and `include!` targets and the default candidates of `mod name;`.
    path_candidates: Vec<String>,
}

fn rust_listing_covers_walk_path(candidate: &str) -> bool {
    brokk_bifrost_rust::cargo_routes::is_rust_listing_path(Path::new(candidate))
}

fn walk_source_facts_complete(conn: &Connection, blob: i64) -> Result<bool> {
    Ok(source_fact_publication(conn, blob)?.as_deref() == Some("complete"))
}

impl WalkRow {
    fn missing_path_covered_by_listing(&self) -> bool {
        // Absence requires listing coverage for every candidate. An active
        // row with no candidates names an unrepresentable path, such as an
        // escaping include!.
        (self.activation == 0 || !self.path_candidates.is_empty())
            && self
                .path_candidates
                .iter()
                .all(|candidate| rust_listing_covers_walk_path(candidate))
    }

    // A fold-only hit is unproven: a case-insensitive volume may resolve
    // it, but the walk's exact join did not. Check unused candidates even
    // beside a selected sibling (for example, foo.rs and Foo/mod.rs).
    fn candidate_needs_exact_check(
        selected_path: Option<&str>,
        candidate: &str,
        has_folded_path: impl FnOnce(&str) -> bool,
    ) -> bool {
        selected_path != Some(candidate)
            && has_folded_path(&brokk_bifrost_rust::cargo_routes::rust_case_fold_key(
                candidate,
            ))
    }

    fn placement_gap(&self, counts: &HashMap<&str, usize>) -> Option<&'static str> {
        walk_placement_gap(
            self.activation,
            self.blob.is_some(),
            &self.module_path,
            counts,
        )
    }
}

/// The placement gap of one walk row, or `None` for a member. `placed` is
/// whether the row's file has a blob; `counts` comes from `placement_counts`.
/// The recorded walk evidence applies the same rule to its rows.
pub(super) fn walk_placement_gap(
    activation: i64,
    placed: bool,
    module_path: &str,
    counts: &HashMap<&str, usize>,
) -> Option<&'static str> {
    if activation == 0 {
        Some("inactive_placement")
    } else if activation < 0 {
        Some("unknown_activation")
    } else if !placed {
        Some("unplaced_module")
    } else if counts.get(module_path).copied().unwrap_or(0) > 1 {
        Some("duplicate_placement")
    } else {
        None
    }
}

/// One row of `rust_crate_module_walk.sql`: one way the walk reached a module
/// or an included file. Only the walk reads `site_key` and `parent_site_key`.
struct OccurrenceRow {
    module_path: String,
    blob: Option<i64>,
    scope: i64,
    path: Option<String>,
    placement: String,
    mount_blob: Option<i64>,
    mount_start: Option<i64>,
    activation: i64,
    parent_path: Option<String>,
    frontier: bool,
    depth: i64,
    path_candidates: Vec<String>,
}

impl OccurrenceRow {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        let path_candidates = match row.get::<_, Option<String>>(11)? {
            None => Vec::new(),
            Some(text) => serde_json::from_str(&text).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    11,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?,
        };
        Ok(Self {
            module_path: row.get(0)?,
            blob: row.get(1)?,
            scope: row.get(2)?,
            path: row.get(3)?,
            placement: row.get(4)?,
            mount_blob: row.get(5)?,
            mount_start: row.get(6)?,
            activation: row.get(7)?,
            parent_path: row.get(8)?,
            frontier: row.get(9)?,
            depth: row.get(10)?,
            path_candidates,
        })
    }
}

/// One occurrence of the final walk pass, linked to the legacy row it folds
/// into and to the occurrence that declared it.
#[derive(Debug, PartialEq, Eq)]
struct WalkOccurrence {
    walk_row: usize,
    /// `None` only for the crate root.
    parent: Option<usize>,
    /// The dense module declaration or `include!` invocation occurrence in the
    /// parent's blob. `None` for the crate root, and for an include edge whose
    /// invocation occurrence was not recorded, which no portable key can name.
    site: Option<i64>,
    depth: i64,
    /// The activation before a capped row is relabelled unknown.
    activation: i64,
    path_candidates: Vec<String>,
}

const WALK_DEPTH_CAP: i64 = 256;

/// The most occurrences one walk pass keeps for its walk evidence. Nested
/// `include!`s can multiply occurrences exponentially while the grouped rows
/// stay few (each of 17 files including the next twice is 2^17 occurrences),
/// so the walk groups them as they stream from SQLite and keeps occurrences
/// only up to this bound; beyond it the attempt records no walk evidence.
const WALK_OCCURRENCE_LIMIT: usize = 1 << 16;

/// The grouped fields of a walk row, in the legacy row order.
type WalkGroupKey = (
    String,
    Option<String>,
    String,
    Option<i64>,
    Option<i64>,
    i64,
    bool,
    bool,
    Option<i64>,
    i64,
    Option<String>,
);

/// Fold the walk's occurrences into the legacy rows, in the legacy row order,
/// as they stream from the walk statement.
///
/// One file reached from two module files is two modules, not an ambiguity.
/// rustc compiles the file once per placement, and the two results are distinct
/// modules with distinct paths, distinct items and distinct type identities, so
/// the walk publishes a row for each. The ambiguity the crate rows cannot hold
/// is two files under one module path (`foo.rs` and `foo/mod.rs` both present),
/// which `active_placement_counts` detects; the walk does not label it, because
/// a module path can also repeat through an `include!`, which is the same
/// module. Several include routes can reach the same source file in the same
/// module. That is one crate member: its source facts are keyed by blob and
/// module, and the member tables cannot represent duplicate copies of the same
/// row, so an active uncapped include drops its mount before grouping. A
/// depth-capped occurrence is an unknown activation.
///
/// `path_candidates` never splits a row, because two cfg branches may name
/// different candidates that reach one mounted blob; a row lists each
/// candidate of its occurrences once, in byte order. The rows are ordered by
/// module path, path, placement, mount blob and start, activation, frontier,
/// cap, blob, scope and parent path, absent values first, which is a total
/// order because those are all the grouped fields.
#[derive(Default)]
struct WalkGrouper {
    groups: HashMap<WalkGroupKey, usize>,
    rows: Vec<WalkRow>,
    candidates: Vec<BTreeSet<String>>,
    /// Each kept occurrence, with its group in `walk_row` and `parent` unset
    /// until `finish`, and its parent's site key; `None` once the pass
    /// exceeds the bound.
    occurrences: Option<Vec<(WalkOccurrence, Option<String>)>>,
    sites: HashMap<String, usize>,
    discarded: bool,
}

impl WalkGrouper {
    /// Groups one row of the walk. Its ancestry columns (`site_key`,
    /// `parent_site_key`, `site_id`) are read only while the pass keeps
    /// occurrences.
    fn push(&mut self, walked: &rusqlite::Row<'_>) -> rusqlite::Result<()> {
        let OccurrenceRow {
            module_path,
            blob,
            scope,
            path,
            placement,
            mount_blob,
            mount_start,
            activation,
            parent_path,
            frontier,
            depth,
            path_candidates,
        } = OccurrenceRow::from_row(walked)?;
        assert!(
            (0..=WALK_DEPTH_CAP).contains(&depth),
            "walk depth out of range: {depth}"
        );
        let capped = depth == WALK_DEPTH_CAP;
        let folded_mount = placement == "include" && activation == 1 && !capped;
        let row = WalkRow {
            module_path,
            blob,
            scope,
            path,
            mount_blob: mount_blob.filter(|_| !folded_mount),
            mount_start: mount_start.filter(|_| !folded_mount),
            activation: if activation == 1 && capped {
                -1
            } else {
                activation
            },
            placement,
            parent_path,
            frontier,
            depth_capped: capped,
            path_candidates: Vec::new(),
        };
        let key: WalkGroupKey = (
            row.module_path.clone(),
            row.path.clone(),
            row.placement.clone(),
            row.mount_blob,
            row.mount_start,
            row.activation,
            row.frontier,
            row.depth_capped,
            row.blob,
            row.scope,
            row.parent_path.clone(),
        );
        let group = *self.groups.entry(key).or_insert_with(|| {
            self.rows.push(row);
            self.candidates.push(BTreeSet::new());
            self.rows.len() - 1
        });
        if self.discarded {
            self.candidates[group].extend(path_candidates);
            return Ok(());
        }
        let occurrences = self.occurrences.get_or_insert_with(Vec::new);
        if occurrences.len() == WALK_OCCURRENCE_LIMIT {
            self.occurrences = None;
            self.sites = HashMap::new();
            self.discarded = true;
            self.candidates[group].extend(path_candidates);
            return Ok(());
        }
        let site_key: String = walked.get(12)?;
        let parent_site_key: Option<String> = walked.get(13)?;
        let site: Option<i64> = walked.get(14)?;
        self.candidates[group].extend(path_candidates.iter().cloned());
        assert!(
            self.sites
                .insert(site_key.clone(), occurrences.len())
                .is_none(),
            "walk occurrence key repeats: {site_key}"
        );
        occurrences.push((
            WalkOccurrence {
                walk_row: group,
                parent: None,
                site,
                depth,
                activation,
                path_candidates,
            },
            parent_site_key,
        ));
        Ok(())
    }

    /// The legacy rows in order, and the occurrences linked to their row and
    /// parent, or `None` when the pass had more than the bound.
    fn finish(self) -> (Vec<WalkRow>, Option<Vec<WalkOccurrence>>) {
        #[allow(clippy::type_complexity)]
        fn order(
            row: &WalkRow,
        ) -> (
            &str,
            Option<&str>,
            &str,
            Option<i64>,
            Option<i64>,
            i64,
            bool,
            bool,
            Option<i64>,
            i64,
            Option<&str>,
        ) {
            (
                row.module_path.as_str(),
                row.path.as_deref(),
                row.placement.as_str(),
                row.mount_blob,
                row.mount_start,
                row.activation,
                row.frontier,
                row.depth_capped,
                row.blob,
                row.scope,
                row.parent_path.as_deref(),
            )
        }
        let Self {
            rows,
            candidates,
            occurrences,
            sites,
            ..
        } = self;
        let mut sorted: Vec<usize> = (0..rows.len()).collect();
        sorted.sort_by(|left, right| order(&rows[*left]).cmp(&order(&rows[*right])));
        let mut position = vec![0; rows.len()];
        for (index, group) in sorted.iter().enumerate() {
            position[*group] = index;
        }
        let mut slots: Vec<Option<(WalkRow, BTreeSet<String>)>> =
            rows.into_iter().zip(candidates).map(Some).collect();
        let rows = sorted
            .iter()
            .map(|group| {
                let (mut row, candidates) =
                    slots[*group].take().expect("each group is placed once");
                row.path_candidates = candidates.into_iter().collect();
                row
            })
            .collect();
        let occurrences = occurrences.map(|occurrences| {
            occurrences
                .into_iter()
                .map(|(mut occurrence, parent_site_key)| {
                    occurrence.parent = parent_site_key.map(|key| {
                        *sites
                            .get(&key)
                            .unwrap_or_else(|| panic!("walk occurrence parent is missing: {key}"))
                    });
                    assert_eq!(
                        occurrence.parent.is_none(),
                        occurrence.depth == 0,
                        "only the walk root has no declaring occurrence"
                    );
                    occurrence.walk_row = position[occurrence.walk_row];
                    occurrence
                })
                .collect()
        });
        (rows, occurrences)
    }
}

// A file placed under different module paths supplies distinct modules. Only
// active non-include placements of the same module path conflict; includes
// contribute to their host module rather than declaring another placement.
fn active_placement_counts(rows: &[WalkRow]) -> HashMap<&str, usize> {
    placement_counts(rows.iter().map(|row| {
        (
            row.module_path.as_str(),
            row.placement.as_str(),
            row.activation,
        )
    }))
}

/// The active declared placements of each module path, from each row's module
/// path, placement and activation.
pub(super) fn placement_counts<'a>(
    rows: impl IntoIterator<Item = (&'a str, &'a str, i64)>,
) -> HashMap<&'a str, usize> {
    let mut counts = HashMap::new();
    for (module_path, placement, activation) in rows {
        if placement != "include" && activation == 1 {
            *counts.entry(module_path).or_insert(0) += 1;
        }
    }
    counts
}

fn inactive_placements<'a>(
    rows: &'a [WalkRow],
    counts: &'a HashMap<&'a str, usize>,
) -> impl Iterator<Item = (&'a WalkRow, bool)> {
    rows.iter().filter_map(|row| {
        row.path.as_ref()?;
        let duplicate_active =
            row.activation == 1 && row.placement_gap(counts) == Some("duplicate_placement");
        (row.activation != 1 || duplicate_active).then_some((row, duplicate_active))
    })
}

/// One item-position macro decision used while walking a crate's module tree.
/// A passthrough replays its item arguments; a no-route decision proves the
/// invocation cannot create a module, either because the local matcher proves
/// it expands to no item or source macro scope proves its name unavailable.
#[derive(Debug, PartialEq, Eq)]
struct ItemMacroDecision {
    blob_id: i64,
    invocation_occurrence_id: i64,
    /// The activation the visible definition's rules add to each item they
    /// replay, encoded like an item's `cfg_condition`. The empty `any()` cfg
    /// expression is the closed route for a proven invisible invocation.
    decoration_cfg: String,
    no_route: bool,
}

// Pass-owned inputs only: selected source snapshots and cfg are immutable during
// reconciliation. Foreign selections are deliberately NOT retained here; every
// retry derives and validates a fresh foreign-read witness.
struct PreparedModuleWalk {
    rows: Vec<WalkRow>,
    gates: Vec<ItemMacroDecision>,
    /// The final pass's occurrences, which the walk evidence records, or
    /// `None` when the pass had more than `WALK_OCCURRENCE_LIMIT`.
    occurrences: Option<Vec<WalkOccurrence>>,
}
impl RetainedBytes for PreparedModuleWalk {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.rows.capacity() * std::mem::size_of::<WalkRow>()
            + self.gates.capacity() * std::mem::size_of::<ItemMacroDecision>()
            + self.occurrences.as_ref().map_or(0, Vec::capacity)
                * std::mem::size_of::<WalkOccurrence>()
            + self
                .occurrences
                .iter()
                .flatten()
                .map(|occurrence| {
                    occurrence.path_candidates.capacity() * std::mem::size_of::<String>()
                        + occurrence
                            .path_candidates
                            .iter()
                            .map(String::capacity)
                            .sum::<usize>()
                })
                .sum::<usize>()
            + self
                .rows
                .iter()
                .map(|row| {
                    row.module_path.capacity()
                        + row.placement.capacity()
                        + row.path.as_ref().map_or(0, String::capacity)
                        + row.parent_path.as_ref().map_or(0, String::capacity)
                        + row.path_candidates.capacity() * std::mem::size_of::<String>()
                        + row
                            .path_candidates
                            .iter()
                            .map(String::capacity)
                            .sum::<usize>()
                })
                .sum::<usize>()
            + self
                .gates
                .iter()
                .map(|gate| gate.decoration_cfg.capacity())
                .sum::<usize>()
    }
}

struct ModuleWalkMemo(BudgetRegion<CrateKey, PreparedModuleWalk>);
impl ModuleWalkMemo {
    fn new(owner: &RetentionBudget) -> Self {
        Self(owner.region("store.rust-module-walk-request", None))
    }
}
impl Drop for ModuleWalkMemo {
    fn drop(&mut self) {
        self.0.invalidate_all();
    }
}

/// Warm-path cost counters for tests, kept per workspace so tests running in
/// parallel never mix their samples: certificates staged, then VM steps of the
/// family-shortcut membership, the carried-candidate selection, the
/// proven-owners statement and the provider family comparisons.
#[cfg(any(test, feature = "test-support"))]
static WARM_PATH_STATS: std::sync::LazyLock<Mutex<HashMap<String, [u64; 5]>>> =
    std::sync::LazyLock::new(Default::default);
#[cfg(any(test, feature = "test-support"))]
pub(super) const WARM_CERTIFICATES: usize = 0;
#[cfg(any(test, feature = "test-support"))]
pub(super) const WARM_MEMBERSHIP_STEPS: usize = 1;
#[cfg(any(test, feature = "test-support"))]
pub(super) const WARM_CARRIED_STEPS: usize = 2;
#[cfg(any(test, feature = "test-support"))]
pub(super) const WARM_PROVEN_STEPS: usize = 3;
#[cfg(any(test, feature = "test-support"))]
pub(super) const WARM_FAMILY_DIFF_STEPS: usize = 4;

#[cfg(any(test, feature = "test-support"))]
pub(super) fn note_warm_path_stat(workspace_id: &str, counter: usize, value: u64) {
    WARM_PATH_STATS
        .lock()
        .unwrap()
        .entry(workspace_id.to_owned())
        .or_default()[counter] += value;
}

/// Takes this workspace's warm-path counters (certificates, membership steps,
/// carried selection steps, proven owners steps, family comparison steps)
/// since the last call.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_warm_path_stats_for_test(workspace_id: &str) -> [u64; 5] {
    WARM_PATH_STATS
        .lock()
        .unwrap()
        .remove(workspace_id)
        .unwrap_or_default()
}

/// The phase of comparing carried consumers' provider capture families, which
/// can take long on a large workspace and stops between providers on
/// cancellation.
pub const RUST_PROVIDER_CERTIFICATION_PHASE: &str =
    "certifying carried Rust consumers' provider capture families";

// Single-use certificates from one batch, consumed by the directly following
// content verification. The lease/token rejects cross-pass or later-wave use.
struct FreshCarriedSummaries {
    keys_json: String,
    token: super::unit_summaries::SummaryPublicationToken,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}
impl FreshCarriedSummaries {
    fn verify<T>(
        self,
        state: &super::unit_summaries::UnitSummaryPassState,
        verify: impl FnOnce(&str) -> Result<T>,
    ) -> Result<T> {
        state.assert_publication_token(&self.token);
        let result = verify(&self.keys_json);
        state.assert_publication_token(&self.token);
        result
    }
}

struct SummaryBarrier {
    state: super::unit_summaries::UnitSummaryPassState,
    moved: Vec<(CrateKey, &'static str)>,
    fresh_carried: Option<FreshCarriedSummaries>,
}

#[derive(Default)]
struct ReverificationSelections {
    units: BTreeMap<CrateKey, ReverificationUnit>,
    identities: BTreeMap<i64, derivation::SummaryPublication>,
}

struct ReverificationUnit {
    topology: Option<i64>,
    pending: Option<bool>,
    cyclic: Option<i64>,
}

impl ReverificationSelections {
    fn extend(
        &mut self,
        schedule: &Connection,
        source: &Connection,
        snapshot: &WorkspaceSnapshotId,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
        keys: impl Iterator<Item = CrateKey>,
    ) -> Result<()> {
        use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;

        let missing = keys
            .filter(|key| !self.units.contains_key(key))
            .map(|key| lower_hex_string(&key))
            .collect::<BTreeSet<_>>();
        if missing.is_empty() {
            return Ok(());
        }
        let encoded = serde_json::to_string(&missing).expect("unit keys serialize");
        let mut selections = schedule.prepare_cached(
            "SELECT unhex(requested.value), live.topology_id, target.pending, component.component_id
             FROM json_each(?1) AS requested
             LEFT JOIN temp.rust_schedule_live AS live ON live.crate_key=unhex(requested.value)
             LEFT JOIN temp.rust_schedule_targets AS target ON target.crate_key=unhex(requested.value)
             LEFT JOIN temp.unit_schedule_components AS component ON component.unit_id=target.unit_id
               AND component.cyclic=1",
        )?;
        let mut rows = selections.query([encoded])?;
        let mut missing_selected = Vec::new();
        while let Some(row) = rows.next()? {
            let unit: CrateKey = row.get(0)?;
            let topology = row.get(1)?;
            if let Some(id) = topology
                && !self.identities.contains_key(&id)
            {
                missing_selected.push((unit, id));
            }
            self.units.insert(
                unit,
                ReverificationUnit {
                    topology,
                    pending: row.get(2)?,
                    cyclic: row.get(3)?,
                },
            );
        }

        if !missing_selected.is_empty() {
            let loaded = derivation::selected_summary_publications(
                source,
                snapshot,
                missing_selected,
                owner,
            )?;
            self.identities
                .extend(loaded.iter().map(|(&id, &publication)| (id, publication)));
        }
        Ok(())
    }

    fn content(&self, key: CrateKey) -> Option<derivation::TopologyDigest> {
        self.units[&key]
            .topology
            .and_then(|id| self.identities.get(&id).map(|p| p.context_publication))
    }

    fn read(&self, consumer: CrateKey, key: CrateKey) -> derivation::TopologyRead {
        let provider = &self.units[&key];
        let hidden = self.units[&consumer]
            .cyclic
            .is_some_and(|group| provider.cyclic == Some(group));
        let selected = provider
            .topology
            .filter(|id| !hidden && self.identities.contains_key(id));
        derivation::TopologyRead {
            unit_key: key,
            selected,
            availability: if selected.is_some() {
                derivation::TopologyAvailability::Present
            } else if provider.pending.is_some() || provider.topology.is_some() {
                derivation::TopologyAvailability::Unavailable
            } else {
                derivation::TopologyAvailability::Absent
            },
            kind: super::unit_summaries::ReadKind::ClosureBindings,
        }
    }
}

struct ContentConsumerVerification {
    moved: Vec<(CrateKey, &'static str)>,
    proofs: BTreeMap<CrateKey, Vec<derivation::TopologyRead>>,
}

#[cfg(any(test, feature = "test-support"))]
impl AnalyzerStore {
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: diagnostic inspection of topology capture inputs in tests"
    )]
    pub fn rust_topology_capture_inputs_for_test(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> BTreeMap<String, String> {
        let conn = self.read_conn().unwrap();
        let mut statement = conn.prepare_cached("SELECT t.crate_key,t.crate_name,t.target_kind,hex(t.cfg_atoms),hex(t.topology_digest) FROM rust_crate_versions v JOIN rust_crate_topologies t USING(topology_id) WHERE v.valid_until IS NULL ORDER BY t.crate_key").unwrap();
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                ))
            })
            .unwrap()
            .map(|row| {
                let (key, name, kind, cfg, digest) = row.unwrap();
                let key: [u8; 32] = key.try_into().unwrap();
                let label = format!("{name}:{kind}:{cfg}");
                let Some(frontier) = self.cache_budget.rust_content_frontier(snapshot, &key) else {
                    return (label, format!("topology={digest} no retained frontier"));
                };
                let witnesses: Vec<_> = frontier
                    .readers
                    .iter()
                    .map(|(unit, reader, digest)| {
                        (
                            reader.as_str(),
                            crate::analyzer::canonical_hash::lower_hex_string(unit),
                            self.cache_budget
                                .rust_foreign_witness(key, *unit, *reader, digest)
                                .map(|witness| format!("{witness:?}")),
                        )
                    })
                    .collect();
                (
                    label,
                    format!(
                        "topology={digest} raw={} availability={:?} witnesses={witnesses:?}",
                        crate::analyzer::canonical_hash::lower_hex_string(&frontier.raw_input),
                        frontier.availability
                    ),
                )
            })
            .collect()
    }
}

impl AnalyzerStore {
    // Staged discovery outputs have one owner: the summary writer's TEMP
    // schema. This handoff owns only the discovery inputs until this job ends.
    fn stage_rust_feature_rows(&self, rows: Vec<(CrateKey, RustCrateTarget)>) -> Result<()> {
        self.execute_selection_publication(move |conn| {
            let staged = rows
                .iter()
                .map(
                    |(key, target)| super::rust_feature_projections::StagedFeatureRow {
                        key,
                        manifest_path: &target.manifest_path,
                        configuration_directory: &target.configuration_directory,
                        features_complete: target.features_complete,
                        packages: &target.feature_projection,
                    },
                )
                .collect::<Vec<_>>();
            super::rust_feature_projections::stage(conn, &staged)?;
            Ok::<_, StoreError>(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn reverify_rust_content_consumers(
        &self,
        snapshots: &WorkspaceSnapshots,
        schedule: &Connection,
        changed: &[CrateKey],
        fresh_carried: &str,
        budget: &super::cache_budget::StoreCacheBudget,
        cancellation: &crate::CancellationToken,
        request_connections: &RequestCrateConnections,
    ) -> Result<ContentConsumerVerification> {
        if changed.is_empty() {
            return Ok(ContentConsumerVerification {
                moved: Vec::new(),
                proofs: BTreeMap::new(),
            });
        }
        let snapshot = &snapshots["rust"];
        let (dedicated, baseline) = request_connections.acquire(self)?;
        let snapshot_tx = dedicated.begin_pinned_snapshot_and_select(self, snapshots)?;
        let verification = (|| -> Result<ContentConsumerVerification> {
            let source = &dedicated.conn;
            let encoded = serde_json::to_string(
                &changed
                    .iter()
                    .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
                    .collect::<Vec<_>>(),
            )
            .expect("changed unit keys serialize");
            let candidates = source
                .prepare_cached(SQL_RUST_CONTENT_CONSUMERS)?
                .query_map(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        encoded,
                        derivation_identity(),
                        fresh_carried
                    ],
                    |row| row.get::<_, [u8; 32]>(0),
                )?
                .collect::<rusqlite::Result<BTreeSet<_>>>()?;
            #[cfg(any(test, feature = "test-support"))]
            if self
                .cache_budget
                .rust_content_consumer_query_observation
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                let certified = serde_json::from_str::<Vec<String>>(fresh_carried)
                    .expect("fresh carried keys serialize as JSON");
                let certified = certified
                    .iter()
                    .map(|key| {
                        brokk_bifrost_core::analyzer::canonical_hash::parse_lower_sha256(
                            &key.to_ascii_lowercase(),
                        )
                        .expect("fresh carried keys are SHA-256 digests")
                    })
                    .collect();
                self.cache_budget
                    .rust_content_consumer_query_events
                    .lock()
                    .expect("content-consumer query events lock")
                    .push(RustContentConsumerQueryEvent {
                        changed: changed.to_vec(),
                        certified,
                        candidates: candidates.iter().copied().collect(),
                    });
            }
            if candidates.is_empty() {
                return Ok(ContentConsumerVerification {
                    moved: Vec::new(),
                    proofs: BTreeMap::new(),
                });
            }
            let mut selections = ReverificationSelections::default();
            selections.extend(
                schedule,
                source,
                snapshot,
                &budget.owner,
                candidates.iter().copied(),
            )?;
            let unscheduled: Vec<_> = candidates
                .iter()
                .filter(|key| selections.units[*key].pending.is_none())
                .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
                .collect();
            let (owners, retiring) = if unscheduled.is_empty() {
                (BTreeMap::new(), BTreeSet::new())
            } else {
                let owners = source
                    .prepare_cached(SQL_RUST_CONTENT_UNSCHEDULED_OWNERS)?
                    .query_map(
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.0,
                            serde_json::to_string(&unscheduled).expect("consumer keys serialize"),
                            derivation_identity()
                        ],
                        |row| {
                            Ok((
                                row.get::<_, [u8; 32]>(0)?,
                                (
                                    row.get::<_, i64>(1)?,
                                    row.get::<_, String>(2)?,
                                    row.get::<_, String>(3)?,
                                ),
                            ))
                        },
                    )?
                    .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
                let retirement_candidates: BTreeSet<_> = owners
                    .values()
                    .filter(|(_, kind, _)| kind != "detached")
                    .map(|(topology, _, _)| *topology)
                    .collect();
                let retiring = if retirement_candidates.is_empty() {
                    BTreeSet::new()
                } else {
                    schedule
                        .prepare_cached(
                            "SELECT topology_id FROM temp.rust_schedule_detached
                             WHERE topology_id IN (SELECT value FROM json_each(?1))",
                        )?
                        .query_map(
                            [serde_json::to_string(&retirement_candidates)
                                .expect("retirement candidate ids serialize")],
                            |row| row.get::<_, i64>(0),
                        )?
                        .collect::<rusqlite::Result<BTreeSet<_>>>()?
                };
                (owners, retiring)
            };
            // Both the durable arena and a provider diff are acquired only
            // while verifying one consumer. Optional eviction must be able to
            // release them before the next consumer reloads its evidence.
            let changes = derivation::foreign_capture::SummaryChangeMemo::new(&budget.owner);
            let mut staging = derivation::ForeignVerificationStaging::new(source, &budget.owner);
            let mut proofs = BTreeMap::new();
            let mut moved = Vec::new();
            for consumer in candidates {
                match selections.units[&consumer].pending {
                    Some(true) => continue, // Already unsettled under the existing gate.
                    None => {
                        let owner = owners.get(&consumer);
                        let Some((topology, kind, path)) = owner else {
                            // A known unselected topology has no current owner to
                            // publish. Its stale summary selection is retired below.
                            continue;
                        };
                        if kind == "detached" {
                            // Route this owner through the existing detached walk.
                            // Cache eviction must never disguise an unknown reader.
                            schedule.prepare_cached("INSERT OR IGNORE INTO temp.rust_schedule_content_detached VALUES(?1,?2)")?.execute(params![consumer.as_slice(), path])?;
                            // Candidate selections were read as a batch, so
                            // later consumers still see this provider's pre-wave state.
                            schedule
                                .prepare_cached(
                                    "DELETE FROM temp.rust_schedule_live WHERE crate_key=?1",
                                )?
                                .execute([consumer.as_slice()])?;
                            continue;
                        }
                        if retiring.contains(topology) {
                            continue;
                        } // Explicitly staged Cargo retirement.
                        return Err(StoreError::corrupt(format!(
                            "foreign topology consumer has no scheduled owner or retirement: {consumer:?}, topology={topology}, kind={kind}"
                        )));
                    }
                    Some(false) => {}
                }
                let content = selections.content(consumer);
                let acquired = if let Some(content) = content {
                    super::rust_frontier_evidence::acquire(
                        source,
                        budget,
                        snapshot,
                        derivation::SelectedFrontier {
                            unit_key: consumer,
                            content_key: content,
                        },
                        None,
                        cancellation,
                    )?
                } else {
                    None
                };
                crate::profiling::note_with(|| {
                    format!(
                        "rust_crates.content_consumer_probe unit={}",
                        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&consumer)
                    )
                });
                let outcome = if let Some(acquired) = &acquired {
                    // Acquire only one evidence arena at a time. Batch its
                    // provider keys and share the selected rows across the wave.
                    selections.extend(
                        schedule,
                        source,
                        snapshot,
                        &budget.owner,
                        acquired
                            .metadata()
                            .availability
                            .iter()
                            .map(|&(key, _, _)| key),
                    )?;
                    match derivation::verify_acquired_frontier_at(
                        source,
                        budget,
                        snapshot,
                        acquired,
                        None,
                        cancellation,
                        derivation::FrontierSelection {
                            identities: Some(&selections.identities),
                            changes: Some(&changes),
                            staging: Some(&mut staging),
                            publications_verified: true,
                            read: &mut |key| Ok(selections.read(consumer, key)),
                        },
                    )? {
                        Ok(verified) if content == Some(verified.content_key) => {
                            derivation::RetainedFrontier::Verified(verified)
                        }
                        Ok(_) => derivation::RetainedFrontier::AcquiredFailed(
                            derivation::FrontierRefusal::ContentKeyMoved,
                        ),
                        Err(refusal) => derivation::RetainedFrontier::AcquiredFailed(refusal),
                    }
                } else {
                    derivation::RetainedFrontier::Missing
                };
                match outcome {
                    derivation::RetainedFrontier::Verified(verified) => {
                        proofs.insert(consumer, verified.reads);
                    }
                    derivation::RetainedFrontier::Missing => {
                        moved.push((consumer, "proof_missing"));
                    }
                    derivation::RetainedFrontier::AcquiredFailed(refusal) => {
                        crate::profiling::note_with(|| {
                            format!(
                                "rust_crates.content_consumer_refused unit={} reason={refusal:?}",
                                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                                    &consumer
                                )
                            )
                        });
                        moved.push((consumer, "proof_failed"));
                    }
                }
            }
            Ok(ContentConsumerVerification { moved, proofs })
        })()?;
        drop(snapshot_tx);
        if let Some((dedicated, baseline)) = dedicated.finish_read(baseline)? {
            request_connections.recycle(dedicated, baseline);
        }
        Ok(verification)
    }
}

/// Private RAII owner for one Rust crate derivation pass's dedicated
/// read-only-main, writable-TEMP connection.
///
/// Uses `temp_store = MEMORY` via `open_readonly_temp_connection`, counts
/// against `ReaderPool` concurrency without touching any pooled reader or
/// its #13416 selection memo. Pinned snapshots and permits end before
/// publication. Only proved-empty connections survive until the end of this pass.
struct DedicatedCrateDerivationConnection<'a> {
    conn: Connection,
    // Dropped after `conn` so SQLite closes before releasing the slot.
    _permit: Option<super::ReaderConcurrencyPermit<'a>>,
}

/// One pass keeps its revision lease until its physical read transaction
/// ends. Field order releases the transaction before the lease.
struct CrateDerivationSnapshot<'a> {
    _transaction: rusqlite::Transaction<'a>,
    _revision_pin: super::RevisionPin,
}

impl<'a> DedicatedCrateDerivationConnection<'a> {
    fn open(store: &'a AnalyzerStore) -> Result<Self> {
        let permit = store.readers.acquire_concurrency_permit();
        let conn = crate::cache_db::open_readonly_temp_connection(&store.readers.source)
            .map_err(StoreError::new)?;
        super::resolution_lexical::register_resolution_identity_functions(&conn)?;
        register_point_export_functions(&conn)?;
        conn.pragma_update(
            None,
            "mmap_size",
            crate::cache_db::DERIVATION_MMAP_SIZE_BYTES,
        )?;
        Ok(Self {
            conn,
            _permit: Some(permit),
        })
    }

    /// Single TEMP-schema setup boundary for the pass (create, clear, and
    /// future #13024 validation).
    fn prepare_pass_temp(&self, _store: &AnalyzerStore) -> Result<()> {
        #[cfg(any(test, feature = "test-support"))]
        _store
            .workspace_selection_counters
            .view_creations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        super::ensure_revisioned_workspace_views(&self.conn)?;
        self.conn.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS rust_schedule_live(crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL) WITHOUT ROWID, STRICT;
             DELETE FROM temp.rust_schedule_live;
             CREATE TEMP TABLE IF NOT EXISTS rust_schedule_known(crate_key BLOB PRIMARY KEY);
             DELETE FROM temp.rust_schedule_known;",
        )?;
        derivation::prepare_tables(&self.conn)?;
        Ok(())
    }

    fn finish_read(
        mut self,
        baseline: CrateTempBaseline,
    ) -> Result<Option<(Self, CrateTempBaseline)>> {
        let clear = baseline.is_clear(&self.conn)?;
        // Permits are thread-owned; never transfer one with an idle connection
        // or hold one while publication on the writer may check out a reader.
        drop(self._permit.take());
        Ok(clear.then_some((self, baseline)))
    }

    fn begin_pinned_snapshot_and_select(
        &self,
        store: &AnalyzerStore,
        snapshots: &WorkspaceSnapshots,
    ) -> Result<CrateDerivationSnapshot<'_>> {
        // This connection bypasses ReaderGuard's selection funnel. Publish
        // and verify its lease before the first main-database snapshot read.
        let revision_pin = store.pin_revisions(snapshots)?;
        let tx = self.conn.unchecked_transaction()?;
        // Force an initial read on `main` so SQLite acquires one physical
        // WAL snapshot before materializing selection and holds it through
        // the pass.
        tx.prepare_cached("SELECT 1 FROM main.sqlite_schema LIMIT 1")?
            .query_row([], |_| Ok(()))
            .optional()?;
        #[cfg(any(test, feature = "test-support"))]
        store
            .workspace_selection_counters
            .selection_writes
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        store.apply_workspace_selection_in_tx(&tx, None, snapshots)?;
        Ok(CrateDerivationSnapshot {
            _transaction: tx,
            _revision_pin: revision_pin,
        })
    }
}

// Request-owned dedicated connections, with worker-local preference and an
// idle handoff to follow-up verification. Never retained across requests or
// inserted in the ordinary reader pool.
#[derive(Default)]
struct RequestCrateConnections {
    idle: Mutex<HashMap<std::thread::ThreadId, (Connection, CrateTempBaseline)>>,
}

// Both clear and proof SQL are compiled from this one inventory immediately
// after setup. Any catalog difference (including an unknown empty table) refuses reuse.
// Full catalog equality catches unknown tables and changes to views/indexes
// without executing a separate PRAGMA (table-valued PRAGMAs also execute a
// nested statement). This value is pass-private, never persisted in SQLite.
const DERIVATION_TEMP_SCHEMA_SQL: &str = "SELECT json_group_array(json_array(type,name,tbl_name,sql) ORDER BY type,name) FROM temp.sqlite_schema";
struct CrateTempBaseline {
    schema: String,
    clear_sql: String,
    proof_sql: String,
}
impl CrateTempBaseline {
    fn capture(conn: &Connection) -> Result<Self> {
        let schema: String = conn
            .prepare_cached(DERIVATION_TEMP_SCHEMA_SQL)?
            .query_row([], |row| row.get(0))?;
        let tables = conn
            .prepare_cached("SELECT name FROM temp.sqlite_schema WHERE type='table' ORDER BY name")?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut clear_sql = String::new();
        let mut proof_sql = format!("SELECT ?1 = ({DERIVATION_TEMP_SCHEMA_SQL})");
        for name in &tables {
            assert!(
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            );
            clear_sql.push_str(&format!("DELETE FROM temp.{name};"));
            proof_sql.push_str(&format!(" AND NOT EXISTS(SELECT 1 FROM temp.{name})"));
        }
        let baseline = Self {
            schema,
            clear_sql,
            proof_sql,
        };
        assert!(
            baseline.is_clear(conn)?,
            "new derivation TEMP baseline must be empty"
        );
        Ok(baseline)
    }
    fn clear(&self, conn: &Connection) -> Result<()> {
        conn.execute_batch(&self.clear_sql)?;
        Ok(())
    }
    fn is_clear(&self, conn: &Connection) -> Result<bool> {
        if !conn.is_autocommit() {
            return Ok(false);
        }
        let _classifier = brokk_bifrost_core::attribution::classifier_statements();
        Ok(conn
            .prepare_cached(&self.proof_sql)?
            .query_row([&self.schema], |row| row.get(0))?)
    }
}

impl RequestCrateConnections {
    fn acquire<'a>(
        &self,
        store: &'a AnalyzerStore,
    ) -> Result<(DedicatedCrateDerivationConnection<'a>, CrateTempBaseline)> {
        let idle = {
            let mut idle = self.idle.lock().unwrap();
            let worker = std::thread::current().id();
            // Follow-up verification runs on the coordinator. Hand off only
            // proved-empty autocommit connections, without a thread's permit.
            let slot = if idle.contains_key(&worker) {
                Some(worker)
            } else {
                idle.keys().next().copied()
            };
            slot.and_then(|slot| idle.remove(&slot))
        };
        if let Some((conn, baseline)) = idle {
            let permit = store.readers.acquire_concurrency_permit();
            let dedicated = DedicatedCrateDerivationConnection {
                conn,
                _permit: Some(permit),
            };
            baseline.clear(&dedicated.conn)?;
            crate::profiling::note("rust_crates.derivation_connection_reuse");
            Ok((dedicated, baseline))
        } else {
            let dedicated = DedicatedCrateDerivationConnection::open(store)?;
            dedicated.prepare_pass_temp(store)?;
            let baseline = CrateTempBaseline::capture(&dedicated.conn)?;
            Ok((dedicated, baseline))
        }
    }

    fn recycle(
        &self,
        dedicated: DedicatedCrateDerivationConnection<'_>,
        baseline: CrateTempBaseline,
    ) {
        assert!(dedicated._permit.is_none());
        let DedicatedCrateDerivationConnection { conn, _permit } = dedicated;
        assert!(
            self.idle
                .lock()
                .unwrap()
                .insert(std::thread::current().id(), (conn, baseline))
                .is_none()
        );
    }
}

/// The selected publications that own or claim a Rust source.
#[doc(hidden)]
pub struct SelectedRustTopologyCoverage {
    pub owners: Vec<([u8; 32], bool)>,
    pub unavailable_claims: Vec<([u8; 32], [u8; 32], String)>,
}

impl RetainedBytes for SelectedRustTopologyCoverage {
    fn retained_bytes(&self) -> usize {
        self.owners.retained_bytes() + self.unavailable_claims.retained_bytes()
    }
}

#[doc(hidden)]
pub fn selected_rust_topology_coverage(
    conn: &Connection,
    path: &str,
) -> Result<Option<SelectedRustTopologyCoverage>> {
    // Reconciliation can publish crate versions before it publishes their unit
    // summaries. The staged unit epoch covers those summaries; check the file's
    // live crate versions as well, within the same held WAL read snapshot.
    // Compare the persisted owners before applying the overlay's unplacements.
    let publication_matches: bool = conn
        .prepare_cached(
            "WITH published AS (
               SELECT DISTINCT crates.topology_id
               FROM main.rust_crate_container_sources AS source
               CROSS JOIN temp.selected_rust_crates AS crates USING (topology_id)
               WHERE source.rel_path = ?1
             ), staged AS (
               SELECT DISTINCT units.topology_id
               FROM main.rust_crate_container_sources AS source
               CROSS JOIN temp.selected_rust_unit_summaries AS units USING (topology_id)
               WHERE source.rel_path = ?1
             )
             SELECT NOT EXISTS (
                SELECT topology_id FROM published EXCEPT SELECT topology_id FROM staged
             ) AND NOT EXISTS (
                SELECT topology_id FROM staged EXCEPT SELECT topology_id FROM published
             )",
        )?
        .query_row([path], |row| row.get(0))?;
    if !publication_matches {
        return Ok(None);
    }
    let owners = conn
        .prepare_cached(
            "SELECT DISTINCT crates.crate_key, crates.broad_complete
         FROM temp.selected_resolution_mounts AS mount
         CROSS JOIN temp.selected_rust_container_placements AS placement USING (mount_ordinal)
         CROSS JOIN temp.selected_rust_unit_summaries AS units USING (summary_id)
         CROSS JOIN temp.selected_rust_crates AS crates ON crates.topology_id = units.topology_id
         WHERE mount.persisted_relative_path = ?1 AND mount.storage_language = 'rust'
         ORDER BY crates.crate_key, crates.broad_complete",
        )?
        .query_map([path], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let unavailable_claims = conn
        .prepare_cached(
            "SELECT DISTINCT target.unit_key, target.configuration_digest, target.reason
         FROM main.rust_package_target_claims AS claim
         CROSS JOIN main.rust_package_unavailable_targets AS target USING (route_set_id, unit_key)
         CROSS JOIN main.rust_package_route_versions AS package USING (route_set_id)
         CROSS JOIN temp.selected_workspace_revisions AS selected
         WHERE claim.rel_path = ?1 AND selected.lang = 'rust'
           AND package.workspace_id = selected.workspace_id
           AND package.generation = selected.generation
           AND package.valid_from <= selected.revision
           AND (package.valid_until IS NULL OR selected.revision < package.valid_until)
         ORDER BY target.unit_key, target.configuration_digest, target.reason",
        )?
        .query_map([path], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(SelectedRustTopologyCoverage {
        owners,
        unavailable_claims,
    }))
}

enum ManifestBindingRoster {
    Cargo(BTreeMap<CrateKey, i64>),
    Detached(BTreeSet<CrateKey>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustUnitManifestBinding {
    Bound(i64),
    Detached,
    FailClosed(RustUnitManifestBindingFailure),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustUnitManifestBindingFailure {
    Unpublished,
    Missing,
    Mismatched,
}

pub(super) const RUST_MANIFEST_BINDING_NEWER_RECEIPT_SQL: &str =
    "SELECT 1 FROM rust_unit_manifest_binding_receipts
     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
       AND revision > ?3 AND roster = ?4
     LIMIT 1";
pub(super) const RUST_MANIFEST_BINDING_OPEN_SQL: &str =
    "SELECT binding_id, unit_key, valid_from, manifest_file_version_id
     FROM rust_unit_manifest_bindings INDEXED BY rust_unit_manifest_bindings_open
     WHERE workspace_id = ?1 AND generation = ?2 AND valid_until IS NULL";

// Nonempty intervals do not overlap. The newest nonempty row starting at or
// before the revision is the only candidate, so test its end after the seek.
pub(super) const RUST_UNIT_MANIFEST_BINDING_SQL: &str =
    "SELECT binding.binding_id, binding.manifest_file_version_id,
            file.file_version_id IS NOT NULL
     FROM rust_unit_manifest_binding_receipts AS receipt
     LEFT JOIN rust_unit_manifest_bindings AS binding ON binding.binding_id = (
         SELECT candidate.binding_id FROM rust_unit_manifest_bindings AS candidate
         WHERE candidate.workspace_id = ?1 AND candidate.generation = ?2
           AND candidate.unit_key = ?3 AND candidate.valid_from <= ?4
           AND (candidate.valid_until IS NULL OR candidate.valid_until > candidate.valid_from)
         ORDER BY candidate.valid_from DESC LIMIT 1
     ) AND (binding.valid_until IS NULL OR ?4 < binding.valid_until)
     LEFT JOIN workspace_file_versions AS file
       ON file.file_version_id = binding.manifest_file_version_id
      AND file.workspace_id = ?1 AND file.lang = 'rust' AND file.generation = ?2
      AND file.input_kind = 'configuration' AND file.file_present = 1
      AND file.valid_from <= ?4 AND (file.valid_until IS NULL OR ?4 < file.valid_until)
     WHERE receipt.workspace_id = ?1 AND receipt.lang = 'rust'
       AND receipt.generation = ?2 AND receipt.revision = ?4 AND receipt.roster = ?5
       AND receipt.derivation_identity = ?6";

/// Read discovery's binding at the selected coordinates. Summary publication
/// can source `manifest_file_version_id` here independently of topology.
/// The caller supplies its selected kind because a unit key is opaque and a
/// NULL file version is valid only for a detached unit. Availability still
/// requires its own publication proof. Read at a revision whose discovery
/// published the requested roster under the current derivation identity.
/// Upgraded stores gain receipts on the first reconcile. Older retained
/// revisions without a receipt fail closed as `Unpublished`.
pub fn rust_unit_manifest_binding(
    conn: &Connection,
    workspace_id: &WorkspaceId,
    generation: GenerationId,
    unit_key: &[u8; 32],
    revision: i64,
    expected_kind: RustCallerTargetKind,
) -> Result<RustUnitManifestBinding> {
    use RustUnitManifestBinding::{Bound, Detached, FailClosed};
    use RustUnitManifestBindingFailure::{Mismatched, Missing, Unpublished};

    let detached = expected_kind == RustCallerTargetKind::Detached;
    let roster = if detached { "detached" } else { "cargo" };
    let row = conn
        .prepare_cached(RUST_UNIT_MANIFEST_BINDING_SQL)?
        .query_row(
            params![
                workspace_id.as_str(),
                generation.0,
                unit_key,
                revision,
                roster,
                derivation_identity()
            ],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, bool>(2)?,
                ))
            },
        )
        .optional()?;
    Ok(match row {
        None => FailClosed(Unpublished),
        Some((None, _, _)) => FailClosed(Missing),
        Some((_, None, _)) if detached => Detached,
        Some((_, Some(manifest), true)) if !detached => Bound(manifest),
        Some(_) => FailClosed(Mismatched),
    })
}

impl AnalyzerStore {
    fn publish_manifest_bindings<T: Send + 'static>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        active: Option<package_routes::ActiveAttempt>,
        read_roster: impl FnOnce() -> Result<(ManifestBindingRoster, T)> + Send + 'static,
    ) -> Result<T> {
        let snapshot = snapshot.clone();
        self.execute_selection_publication(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if let Some(active) = active {
                active.require_current(&tx, &snapshot)?;
            }
            let workspace = snapshot.workspace_id.as_str();
            let generation = snapshot.generation.0;
            let revision = snapshot.revision;
            if !tx.prepare_cached(
                "SELECT 1 FROM workspace_revisions
                 WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3",
            )?.exists(params![workspace, generation, revision])? {
                return Err(StoreError::stale_generation(format!(
                    "Rust manifest binding publication has no workspace revision {revision} for workspace {workspace} generation {generation}"
                )));
            }
            super::require_current_generation(&tx, "rust", snapshot.generation)?;
            let (roster, staged) = read_roster()?;
            let detached = matches!(&roster, ManifestBindingRoster::Detached(_));
            let mut roster: BTreeMap<_, _> = match roster {
                ManifestBindingRoster::Cargo(rows) => {
                    rows.into_iter().map(|(key, manifest)| (key, Some(manifest))).collect()
                }
                ManifestBindingRoster::Detached(rows) => {
                    rows.into_iter().map(|key| (key, None)).collect()
                }
            };
            #[cfg(debug_assertions)]
            let staged_cargo = (!detached).then(|| roster.clone());
            let producer = derivation_identity();
            let roster_kind = if detached { "detached" } else { "cargo" };
            let record_receipt = || -> Result<()> {
                tx.prepare_cached(
                    "INSERT INTO rust_unit_manifest_binding_receipts
                       (workspace_id, lang, generation, revision, roster, derivation_identity)
                     VALUES(?1, 'rust', ?2, ?3, ?4, ?5) ON CONFLICT DO NOTHING",
                )?.execute(params![workspace, generation, revision, roster_kind, producer])?;
                Ok(())
            };
            // An unchanged roster still advances its history. Check every
            // producer of this roster. The other roster's receipts describe
            // separate intervals and cannot establish newer history here.
            let newer_receipt = tx.prepare_cached(RUST_MANIFEST_BINDING_NEWER_RECEIPT_SQL)?
                .exists(params![workspace, generation, revision, roster_kind])?;
            if newer_receipt {
                // A later publication exists. Verify this revision's bindings
                // without rewriting intervals visible to later readers.
                let mut historical = tx.prepare_cached(
                    "SELECT unit_key, manifest_file_version_id
                     FROM rust_unit_manifest_bindings
                     WHERE workspace_id = ?1 AND generation = ?2 AND valid_from <= ?3
                       AND (valid_until IS NULL OR valid_until > ?3)",
                )?;
                let mut published = BTreeMap::new();
                for row in historical.query_map(params![workspace, generation, revision], |row| {
                    Ok((row.get::<_, CrateKey>(0)?, row.get::<_, Option<i64>>(1)?))
                })? {
                    let (key, manifest) = row?;
                    if manifest.is_none() == detached || roster.contains_key(&key) {
                        published.insert(key, manifest);
                    }
                }
                if published != roster {
                    return Err(StoreError::new(format!(
                        "Rust manifest binding publication at revision {revision} of workspace {workspace} \
                         generation {generation} is older than the published bindings and disagrees with \
                         them: published {published:?}, staged {roster:?}"
                    )));
                }
                drop(historical);
                record_receipt()?;
                tx.commit()?;
                return Ok(staged);
            }
            let open = tx.prepare_cached(RUST_MANIFEST_BINDING_OPEN_SQL)?
                .query_map(params![workspace, generation], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, CrateKey>(1)?, row.get::<_, i64>(2)?, row.get::<_, Option<i64>>(3)?))
                })?.collect::<rusqlite::Result<Vec<_>>>()?;
            let mut bindings_changed = false;
            for (binding_id, key, opened, manifest) in open {
                if manifest.is_none() != detached && !roster.contains_key(&key) {
                    continue;
                }
                debug_assert!(opened <= revision, "open interval must have a publication receipt");
                if roster.get(&key) == Some(&manifest) {
                    roster.remove(&key);
                    continue;
                }
                bindings_changed = true;
                // Retain [R,R) on same-revision replacement, just as for
                // an older interval. The open index admits its successor.
                assert_eq!(tx.prepare_cached(
                    "UPDATE rust_unit_manifest_bindings SET valid_until = ?2
                     WHERE binding_id = ?1 AND valid_until IS NULL",
                )?.execute(params![binding_id, revision])?, 1);
            }
            let rows: Vec<_> = roster.into_iter().map(|(key, manifest)| {
                (workspace, generation, key, revision, manifest)
            }).collect();
            super::row_batch::insert_typed_rows(
                &tx,
                "INSERT INTO rust_unit_manifest_bindings
                    (workspace_id, lang, generation, unit_key, valid_from, manifest_file_version_id) VALUES",
                "(?, 'rust', ?, ?, ?, ?)",
                &rows,
                &crate::CancellationToken::default(),
            )?;
            if bindings_changed || !rows.is_empty() {
                // The intervals are shared by producers. Same-revision
                // receipts for the old roster no longer certify these rows.
                tx.prepare_cached(
                    "DELETE FROM rust_unit_manifest_binding_receipts
                     WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
                       AND revision = ?3 AND roster = ?4 AND derivation_identity <> ?5",
                )?.execute(params![workspace, generation, revision, roster_kind, producer])?;
            }
            #[cfg(debug_assertions)]
            if let Some(staged_cargo) = staged_cargo {
                let published = tx.prepare_cached(
                    "/* debug-only */ SELECT unit_key, manifest_file_version_id
                     FROM rust_unit_manifest_bindings
                     WHERE workspace_id = ?1 AND generation = ?2 AND valid_until IS NULL
                       AND manifest_file_version_id IS NOT NULL",
                )?.query_map(params![workspace, generation], |row| {
                    Ok((row.get::<_, CrateKey>(0)?, row.get::<_, Option<i64>>(1)?))
                })?.collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
                debug_assert_eq!(published, staged_cargo, "staged and published Cargo binding");
            }
            record_receipt()?;
            tx.commit()?;
            Ok(staged)
        })
    }
}

/// Recorded exact-path absence probe callback for non-`.rs` `#[path]` / `include!` targets.
pub type NonRsModuleProbe<'a> =
    &'a (dyn Fn(&Path) -> brokk_bifrost_core::analyzer::project::ProjectPathAbsence + Sync);

fn is_ignore_rule_file_path(path: &str) -> bool {
    Path::new(path)
        .file_name()
        .is_some_and(|name| name == ".gitignore" || name == ".bifrostignore")
}

/// Live partial (`broad_complete = 0`) crates in `snapshot` with their
/// `broad_partial_scope` and non-`.rs` / non-`Cargo.toml` probe keys in
/// `rust_crate_path_probes`, so warm reopen can re-probe only those exact keys
/// and re-derive only crates whose non-`.rs` probe status changed offline.
const SQL_LIVE_PARTIAL_NON_RS_PROBED_CRATE_KEYS: &str =
    "SELECT v.crate_key, t.broad_partial_scope, p.probe_key
     FROM rust_crate_versions v
     JOIN rust_crate_topologies t USING(topology_id)
     JOIN rust_crate_path_probes p USING(topology_id)
     WHERE v.workspace_id = ?1
       AND v.lang = 'rust'
       AND v.generation = ?2
       AND v.valid_until IS NULL
       AND t.broad_complete = 0
       AND p.probe_key NOT LIKE '%.rs'
       AND p.probe_key != 'cargo.toml'
       AND p.probe_key NOT LIKE '%/cargo.toml'";

impl AnalyzerStore {
    /// Whether `probe_key` (already case-folded via `rust_case_fold_key`) is
    /// recorded in `rust_crate_path_probes` for any live crate in `snapshot`.
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (update routing); must not produce answers"
    )]
    pub fn has_rust_crate_path_probe(
        &self,
        snapshot: &WorkspaceSnapshotId,
        probe_key: &str,
    ) -> Result<bool> {
        let conn = self.read_conn()?;
        let exists: bool = conn
            .prepare_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM rust_crate_path_probes AS probes
                    JOIN rust_crate_versions AS versions USING(topology_id)
                    WHERE probes.probe_key = ?3
                      AND versions.workspace_id = ?1
                      AND versions.lang = 'rust'
                      AND versions.generation = ?2
                      AND versions.valid_until IS NULL
                )",
            )?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    probe_key
                ],
                |row| row.get(0),
            )?;
        Ok(exists)
    }

    /// Whether any live partial (`broad_complete = 0`) crate in `snapshot` has
    /// a non-`.rs` probe key (so an ignore-rule edit can affect its scope).
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (update routing); must not produce answers"
    )]
    pub fn has_live_partial_non_rs_crate_probes(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<bool> {
        let conn = self.read_conn()?;
        let exists: bool = conn
            .prepare_cached(
                "SELECT EXISTS(
                    SELECT 1
                    FROM rust_crate_versions v
                    JOIN rust_crate_topologies t USING(topology_id)
                    JOIN rust_crate_path_probes p USING(topology_id)
                    WHERE v.workspace_id = ?1
                      AND v.lang = 'rust'
                      AND v.generation = ?2
                      AND v.valid_until IS NULL
                      AND t.broad_complete = 0
                      AND p.probe_key NOT LIKE '%.rs'
                      AND p.probe_key != 'cargo.toml'
                      AND p.probe_key NOT LIKE '%/cargo.toml'
                )",
            )?
            .query_row(
                params![snapshot.workspace_id.as_str(), snapshot.generation.0],
                |row| row.get(0),
            )?;
        Ok(exists)
    }

    /// Return only the partial crates (and their triggering probe keys) whose
    /// recorded non-`.rs` probe outcome disagrees with the cached
    /// `broad_partial_scope`:
    /// - `manifest` with any probe no longer `ProvenAbsent` (file appeared or became ignored),
    /// - `global` with all non-`.rs` probes now `ProvenAbsent` (present file deleted or unignored).
    ///
    /// When no probed non-`.rs` target changed offline, returns empty (zero re-derivations).
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    fn invalidated_non_rs_probed_crates(
        &self,
        snapshot: &WorkspaceSnapshotId,
        non_rs_probe: NonRsModuleProbe<'_>,
    ) -> Result<(HashSet<CrateKey>, Vec<String>)> {
        use brokk_bifrost_core::analyzer::project::ProjectPathAbsence;
        let conn = self.read_conn()?;
        let mut stmt = conn.prepare_cached(SQL_LIVE_PARTIAL_NON_RS_PROBED_CRATE_KEYS)?;
        let mut by_crate: HashMap<CrateKey, (String, Vec<String>)> = HashMap::new();
        for row in stmt.query_map(
            params![snapshot.workspace_id.as_str(), snapshot.generation.0],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )? {
            let (raw_key, scope, probe_key) = row?;
            let crate_key = crate_key_from_row(raw_key)?;
            by_crate
                .entry(crate_key)
                .or_insert_with(|| (scope, Vec::new()))
                .1
                .push(probe_key);
        }
        let mut invalidated_crates = HashSet::new();
        let mut invalidated_paths = Vec::new();
        for (crate_key, (scope, probe_keys)) in by_crate {
            match scope.as_str() {
                "manifest" => {
                    for probe_key in &probe_keys {
                        if non_rs_probe(Path::new(probe_key)) != ProjectPathAbsence::ProvenAbsent {
                            invalidated_crates.insert(crate_key);
                            invalidated_paths.push(probe_key.clone());
                            break;
                        }
                    }
                }
                "global"
                    if !probe_keys.is_empty()
                        && probe_keys.iter().all(|probe_key| {
                            non_rs_probe(Path::new(probe_key)) == ProjectPathAbsence::ProvenAbsent
                        }) =>
                {
                    invalidated_crates.insert(crate_key);
                    invalidated_paths.push(probe_keys[0].clone());
                }
                _ => {}
            }
        }
        Ok((invalidated_crates, invalidated_paths))
    }
}

impl AnalyzerStore {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fail_next_rust_crate_reconcile_as_stale_for_test(&self) {
        FAIL_NEXT_RECONCILE_AS_STALE.with(|pending| assert!(!pending.replace(true)));
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn observe_next_rust_summary_wave_for_test(
        observe: impl FnOnce(&AnalyzerStore, &WorkspaceSnapshotId) + 'static,
    ) {
        BEFORE_SUMMARY_WAVE.with(|slot| {
            assert!(slot.borrow_mut().replace(Box::new(observe)).is_none());
        });
    }

    // Claim with the real writer recipe while a test holds another pass at a
    // wave boundary. Production summary scheduling still uses the pass lease.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn supersede_rust_route_attempt_for_test(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<()> {
        let incarnation = self.capture_workspace_projection_incarnation(snapshot)?;
        let snapshot = snapshot.clone();
        self.execute_selection_publication(move |conn| {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let base = package_routes::PublicationBase::capture(
                &tx,
                &snapshot,
                &CrateReconcileScope::Everything,
            )?;
            let _owner = super::sealed_families::Scope::new(
                &tx,
                super::sealed_families::Owner::CrateTopology,
            );
            base.claim(&tx, &snapshot, incarnation)?;
            #[cfg(any(test, debug_assertions, feature = "test-support"))]
            drop(_owner);
            tx.commit()?;
            Ok(())
        })
    }

    pub fn reconcile_rust_crates(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        self.reconcile_rust_crates_with_probe(snapshot, None)
    }

    #[doc(hidden)]
    pub fn reconcile_rust_crates_with_probe(
        &self,
        snapshot: &WorkspaceSnapshotId,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let incarnation = self.capture_workspace_projection_incarnation(snapshot)?;
        self.reconcile_rust_crates_in_scope(
            snapshot,
            incarnation,
            CrateReconcileScope::Everything,
            non_rs_probe,
        )
    }

    /// Reconcile every Rust crate unless the crate rows are already current.
    ///
    /// They are current when the last complete reconcile of this generation
    /// ran against this head revision under this derivation version. Every
    /// input of every topology digest is then unchanged: the analysis epoch
    /// is the generation's, the files and manifests are the revision's, and
    /// the rules are the derivation version's. A warm start that changed
    /// nothing therefore walks no crate. A missing marker, as after a first
    /// build, an epoch rotation or a failed pass, runs the full pass.
    #[doc(hidden)]
    pub fn reconcile_rust_crates_unless_current(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let incarnation = self.capture_workspace_projection_incarnation(snapshot)?;
        self.reconcile_rust_crates_unless_current_with_probe(snapshot, incarnation, None)
    }

    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn reconcile_rust_crates_unless_current_with_probe(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        assert_eq!(snapshot.lang, "rust");
        let current = {
            let conn = self.read_conn()?;
            require_workspace_projection_incarnation(&conn, snapshot, incarnation)?;
            package_routes::current_publication_finished(&conn, snapshot)?.is_some()
        };
        let feature_certificate = if current {
            let conn = self.read_conn()?;
            Some(super::rust_feature_projections::certificate(
                &conn, snapshot,
            )?)
        } else {
            None
        };
        if matches!(
            feature_certificate,
            Some(super::rust_feature_projections::RustFeatureCertificate::Invalid)
        ) {
            return self.recover_rust_unit_summaries(snapshot, incarnation);
        }
        let feature_current = matches!(
            feature_certificate,
            Some(
                super::rust_feature_projections::RustFeatureCertificate::Current(_)
                    | super::rust_feature_projections::RustFeatureCertificate::NoSelectedUnits
            )
        );
        if feature_current {
            if let Some(probe) = non_rs_probe {
                let (invalidated, _) = self.invalidated_non_rs_probed_crates(snapshot, probe)?;
                if !invalidated.is_empty() {
                    return self.reconcile_rust_crates_in_scope(
                        snapshot,
                        incarnation,
                        CrateReconcileScope::Reached {
                            crates: invalidated,
                            from_revision: snapshot.revision,
                            created: Vec::new(),
                        },
                        non_rs_probe,
                    );
                }
            }
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.reconcile: skipped, rows current for generation {} revision {}",
                    snapshot.generation.0, snapshot.revision
                )
            });
            return self.recover_rust_unit_summaries(snapshot, incarnation);
        }
        // The marker names the last complete pass under this derivation
        // version. The paths the revision log changed since then reach the
        // crates they place. No marker, or a marker not before the head (a
        // revision image built an older head), runs the full pass.
        let marker = self
            .read_conn()?
            .prepare_cached(SQL_RUST_CRATE_RECONCILIATION_PREVIOUS)?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    derivation_identity()
                ],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        let Some(previous_revision) = marker else {
            return self.reconcile_rust_crates_in_scope(
                snapshot,
                incarnation,
                CrateReconcileScope::Everything,
                non_rs_probe,
            );
        };
        if previous_revision >= snapshot.revision {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.reconcile: full pass, marker revision {previous_revision} is not before head {}",
                    snapshot.revision
                )
            });
            return self.reconcile_rust_crates_in_scope(
                snapshot,
                incarnation,
                CrateReconcileScope::Everything,
                non_rs_probe,
            );
        }
        // A revision can differ from the marker's by its listing certificate
        // alone, as when a symlink appeared while the process was down. No file
        // version changed, so the range read below names no path, yet every
        // crate's broad completeness folds in the certificate.
        let previous = WorkspaceSnapshotId {
            workspace_id: snapshot.workspace_id.clone(),
            lang: "rust".into(),
            generation: snapshot.generation,
            revision: previous_revision,
        };
        let certificate_differs = {
            let conn = self.read_conn()?;
            super::rust_listing_certificate_at(&conn, &previous)?
                != super::rust_listing_certificate_at(&conn, snapshot)?
        };
        if certificate_differs {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.reconcile: full pass, listing certificate differs between marker revision {previous_revision} and head {}",
                    snapshot.revision
                )
            });
            return self.reconcile_rust_crates_in_scope(
                snapshot,
                incarnation,
                CrateReconcileScope::Everything,
                non_rs_probe,
            );
        }
        // Revision rows of the current generation are never pruned: cache_gc
        // reclaims only whole stale generations. So the range read below
        // is complete, and no fallback is needed for an incomplete set.
        let mut changed_paths = self
            .read_conn()?
            .prepare_cached(SQL_WORKSPACE_FILE_CHANGES_BETWEEN)?
            .query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    previous_revision,
                    snapshot.revision
                ],
                |row| row.get::<_, String>(0),
            )?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if let Some(probe) = non_rs_probe {
            let (_, invalidated_paths) = self.invalidated_non_rs_probed_crates(snapshot, probe)?;
            changed_paths.extend(invalidated_paths);
        }
        self.reconcile_rust_crates_after_changes_with_probe(
            &previous,
            snapshot,
            incarnation,
            &changed_paths,
            non_rs_probe,
        )
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: writer checks for publication beyond the carry predecessor"
    )]
    fn has_later_rust_crate_publication(&self, snapshot: &WorkspaceSnapshotId) -> Result<bool> {
        Ok(self
            .read_conn()?
            .prepare_cached(SQL_RUST_CRATE_LATER_PUBLICATION)?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision
                ],
                |row| row.get(0),
            )?)
    }

    /// Keep shared crate summaries current even when topology rows already
    /// match this revision. A previous per-unit failure must be retried on a
    /// warm start. The Rust point and reverse readers answer from these
    /// summary rows, so a failed pass is an error for the caller: nothing
    /// falls back to older rows.
    #[doc(hidden)]
    pub fn reconcile_rust_unit_summaries(
        &self,
        snapshot: &WorkspaceSnapshotId,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let incarnation = self.capture_workspace_projection_incarnation(snapshot)?;
        self.recover_rust_unit_summaries(snapshot, incarnation)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); the historical-recovery guard decides whether to run the writer and must not produce answers"
    )]
    fn recover_rust_unit_summaries(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        {
            use super::unit_summaries::UnitSummaryLanguage as _;
            let conn = self.read_conn()?;
            let later: bool = conn
                .prepare_cached(super::unit_summaries::LATER_OPEN_VERSION_SQL)?
                .query_row(
                    params![
                        snapshot.workspace_id.as_str(),
                        "rust",
                        snapshot.generation.get(),
                        snapshot.revision,
                        super::rust_unit_summaries::RustUnitSummaries
                            .profile_digest()
                            .as_slice()
                    ],
                    |row| row.get(0),
                )?;
            // A later revision owns the open versions, and this revision's
            // covering publications are its summaries: nothing to recover.
            if later
                && conn
                    .prepare_cached(derivation::HISTORICAL_SUMMARIES_COVERED_SQL)?
                    .query_row(
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.get(),
                            snapshot.revision,
                            super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                                .as_slice()
                        ],
                        |row| row.get::<_, bool>(0),
                    )?
            {
                return Ok(super::unit_summaries::UnitSummaryReconciliation::default());
            }
        }
        let report = self.reconcile_unit_summaries_in_projection(
            snapshot,
            incarnation,
            super::rust_unit_summaries::RustUnitSummaries,
            &crate::CancellationToken::default(),
        )?;
        crate::profiling::note_with(|| format!("rust_unit_summaries.reconcile: {report:?}"));
        #[cfg(any(test, feature = "test-support"))]
        {
            let conn = self
                .read_conn()
                .expect("open the Rust summary differential reader");
            super::rust_unit_summaries::assert_differential(&conn, snapshot);
        }
        Ok(report)
    }

    /// Check the complete topology/summary differential for current Rust heads.
    /// Integration tests use the same member, export and dependency assertions
    /// as the automatic unit-test check after reconciliation.
    #[cfg(feature = "test-support")]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn assert_rust_summary_differential_for_test(&self) {
        let conn = self
            .read_conn()
            .expect("open the Rust summary differential reader");
        let snapshots = conn
            .prepare_cached(
                "SELECT heads.workspace_id, heads.generation, heads.revision
                 FROM workspace_heads AS heads
                 LEFT JOIN analysis_epochs AS epochs ON epochs.lang = heads.lang
                 WHERE heads.lang = 'rust'
                   AND heads.generation = COALESCE(epochs.generation, 0)
                 ORDER BY heads.workspace_id",
            )
            .expect("prepare current Rust workspace heads")
            .query_map([], |row| {
                Ok(WorkspaceSnapshotId {
                    workspace_id: super::WorkspaceId(row.get(0)?),
                    lang: "rust".into(),
                    generation: super::GenerationId::from_persisted(row.get(1)?),
                    revision: row.get(2)?,
                })
            })
            .expect("read current Rust workspace heads")
            .collect::<rusqlite::Result<Vec<_>>>()
            .expect("collect current Rust workspace heads");
        assert!(
            !snapshots.is_empty(),
            "the Rust differential requires a published workspace head"
        );
        for snapshot in snapshots {
            super::rust_unit_summaries::assert_differential(&conn, &snapshot);
        }
    }

    /// Reconcile the crates a set of changed paths reached.
    ///
    /// One changed file costs its own crates and, when its summary output
    /// changed or is unknown, their dependents. Everything else keeps the topology the last
    /// pass derived. Cargo manifests, locks and configuration, and created or
    /// deleted package target roots, require the whole workspace. Other source
    /// changes reach recorded placements (including inactive ones) and
    /// case-folded probes, whose declarations also bind the content of hits.
    ///
    /// `previous` is the snapshot the crate rows were reconciled against
    /// before these changes.
    #[doc(hidden)]
    pub fn reconcile_rust_crates_after_changes(
        &self,
        previous: &WorkspaceSnapshotId,
        snapshot: &WorkspaceSnapshotId,
        changed_paths: &[String],
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let incarnation = self.capture_workspace_projection_incarnation(snapshot)?;
        self.reconcile_rust_crates_after_changes_with_probe(
            previous,
            snapshot,
            incarnation,
            changed_paths,
            None,
        )
    }

    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: writer checks the exact prior route receipt"
    )]
    pub fn reconcile_rust_crates_after_changes_with_probe(
        &self,
        previous: &WorkspaceSnapshotId,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        changed_paths: &[String],
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        assert_eq!(snapshot.lang, "rust");
        assert_eq!(previous.workspace_id, snapshot.workspace_id);
        let covered = {
            let conn = self.read_conn()?;
            require_workspace_projection_incarnation(&conn, snapshot, incarnation)?;
            package_routes::covered_base(&conn, previous)?
        };
        if previous.generation != snapshot.generation
            || !covered
            || self.has_later_rust_crate_publication(previous)?
        {
            // The analyzer can advance its file selection even when crate
            // reconcile fails. Scoped changes are relative to that selection,
            // while carry uses the open crate rows. Require a completed
            // predecessor with no later route or binding publication.
            return self.reconcile_rust_crates_in_scope(
                snapshot,
                incarnation,
                CrateReconcileScope::Everything,
                non_rs_probe,
            );
        }
        let scope = self.rust_crate_reconcile_scope(snapshot, previous.revision, changed_paths)?;
        self.reconcile_rust_crates_in_scope(snapshot, incarnation, scope, non_rs_probe)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reconcile_rust_crates_scoped_for_test(
        &self,
        snapshot: &WorkspaceSnapshotId,
        scope: CrateReconcileScope,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let incarnation = self.capture_workspace_projection_incarnation(snapshot)?;
        self.reconcile_rust_crates_in_scope(snapshot, incarnation, scope, None)
    }

    /// A scoped reconcile under the caller's token, so a test can cancel the
    /// incremental path that `reconcile_rust_crates_after_changes` takes.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reconcile_rust_crates_scoped_cancellable_for_test(
        &self,
        snapshot: &WorkspaceSnapshotId,
        scope: CrateReconcileScope,
        cancellation: &crate::CancellationToken,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let incarnation = self.capture_workspace_projection_incarnation(snapshot)?;
        self.reconcile_rust_crates_with_language(
            snapshot,
            incarnation,
            scope,
            Box::new(super::rust_unit_summaries::RustUnitSummaries),
            cancellation.clone(),
            Default::default(),
            HashSet::new(),
            None,
        )
    }

    /// An edit that keeps a manifest's identity (a comment, metadata or a
    /// profile) publishes a new file version without deriving a crate.
    /// Relink its topology interval so earlier snapshots keep their bindings.
    fn relink_meaning_preserving_manifests(
        &self,
        snapshot: &WorkspaceSnapshotId,
        active: package_routes::ActiveAttempt,
    ) -> Result<()> {
        let snapshot = snapshot.clone();
        self.execute_selection_publication(move |conn| -> Result<()> {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            active.require_current(&tx, &snapshot)?;
            let _owner = super::sealed_families::Scope::new(
                &tx,
                super::sealed_families::Owner::CrateTopology,
            );
            let bindings = params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision
            ];
            let crates = tx
                .prepare_cached(SQL_RELINK_CRATE_MANIFESTS)?
                .query_map(bindings, |row| {
                    Ok((
                        row.get::<_, [u8; 32]>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for (key, opened, topology, manifest) in crates {
                end_open_crate_version(&tx, &snapshot, &key, opened)?;
                tx.prepare_cached(SQL_RUST_CRATE_VERSIONS_17)?
                    .execute(params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        key,
                        snapshot.revision,
                        manifest,
                        topology
                    ])?;
            }
            #[cfg(any(test, debug_assertions, feature = "test-support"))]
            drop(_owner);
            tx.commit()?;
            Ok(())
        })
    }

    /// Resolve changed paths to their placements and path-set dependencies.
    #[doc(hidden)]
    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub fn rust_crate_reconcile_scope(
        &self,
        snapshot: &WorkspaceSnapshotId,
        from_revision: i64,
        changed_paths: &[String],
    ) -> Result<CrateReconcileScope> {
        // The legacy `.cargo/config` has no extension.
        if changed_paths
            .iter()
            .any(|path| is_cargo_configuration_path(Path::new(path)))
        {
            return Ok(CrateReconcileScope::Everything);
        }
        // Extensions compare ignoring ASCII case, as the language of a selected
        // file does: a selected src/foo.RS is a Rust source.
        let has_extension = |path: &str, wanted: &str| {
            Path::new(path)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case(wanted))
        };
        let (rust_paths, other_paths): (Vec<_>, Vec<_>) = changed_paths.iter().partition(|path| {
            has_extension(path, "rs") || has_extension(path, "toml") || has_extension(path, "lock")
        });
        if rust_paths.is_empty() && other_paths.is_empty() {
            return Ok(CrateReconcileScope::Reached {
                crates: HashSet::new(),
                from_revision,
                created: Vec::new(),
            });
        }
        if rust_paths
            .iter()
            .any(|path| has_extension(path, "toml") || has_extension(path, "lock"))
        {
            return Ok(CrateReconcileScope::Everything);
        }
        let snapshots = WorkspaceSnapshots::from_iter([("rust".to_string(), snapshot.clone())]);
        let conn = self.read_conn_for_workspace(&snapshots)?;
        let previous = WorkspaceSnapshotId {
            revision: from_revision,
            ..snapshot.clone()
        };
        let Some(roster) = super::rust_feature_projections::selected_roster(&conn, &previous)?
        else {
            // An uncertified inventory cannot prove that a changed path has no owner.
            return Ok(CrateReconcileScope::Everything);
        };
        let mut reached: HashSet<_> = roster
            .iter()
            .filter(|unit| unit.summary_id.is_none())
            .map(|unit| unit.unit_key)
            .collect();
        let selected = serde_json::to_string(
            &roster
                .iter()
                .filter_map(|unit| {
                    unit.summary_id.map(|summary| {
                        serde_json::json!([
                            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                                &unit.unit_key
                            ),
                            summary
                        ])
                    })
                })
                .collect::<Vec<_>>(),
        )
        .expect("selected summary witnesses serialize");
        // Only presence changes can alter Cargo target discovery.
        let mut file_at = conn.prepare_cached(
            "SELECT 1 FROM workspace_file_versions
             WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2
               AND rel_path = ?3 AND COALESCE(file_present,1)=1 AND valid_from <= ?4
               AND (valid_until IS NULL OR valid_until > ?4) LIMIT 1",
        )?;
        let mut exists_at = |path: &str, revision: i64| -> Result<bool> {
            Ok(file_at
                .query_row(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        path,
                        revision
                    ],
                    |_| Ok(()),
                )
                .optional()?
                .is_some())
        };
        let mut path_events = Vec::new();
        let mut created = Vec::new();
        for path in &rust_paths {
            let existed = exists_at(path, from_revision)?;
            let exists = exists_at(path, snapshot.revision)?;
            if !existed && exists {
                created.push(path.to_string());
            }
            if !existed || !exists {
                path_events.push(path.as_str());
            }
        }
        if !path_events.is_empty() {
            let inputs = load_selected_cargo_inputs(&conn, snapshot)?;
            for manifest in &inputs.manifests {
                let Some(package) = &manifest.facts.package else {
                    continue;
                };
                let directory = manifest.relative_path.parent().unwrap_or(Path::new(""));
                let directory_key =
                    brokk_bifrost_rust::cargo_routes::rust_case_fold_key(&stable_path(directory));
                for path in &path_events {
                    let key = brokk_bifrost_rust::cargo_routes::rust_case_fold_key(path);
                    let relative = Path::new(&key).strip_prefix(Path::new(&directory_key)).ok();
                    let matches_root = |root: &Path| {
                        brokk_bifrost_rust::selected_context::normalize_selected_path(
                            directory, root,
                        )
                        .is_some_and(|root| {
                            brokk_bifrost_rust::cargo_routes::rust_case_fold_key(&stable_path(
                                &root,
                            )) == key
                        })
                    };
                    if relative.is_some_and(|relative| {
                        brokk_bifrost_rust::cargo_routes::auto_cargo_target_kind(
                            relative, true, true, true, true,
                        )
                        .is_some()
                    }) || matches_root(&package.library_path)
                        || package.build_script.as_deref().is_some_and(matches_root)
                        || package.explicit_targets.iter().any(|target| {
                            target.candidate_paths.iter().any(|root| matches_root(root))
                        })
                    {
                        return Ok(CrateReconcileScope::Everything);
                    }
                }
            }
        }
        if !path_events.is_empty() {
            // An existing .rs probe hit is declared under its exact selected
            // spelling, even without a placement. Only .rs presence events can
            // introduce a spelling that needs a folded lookup.
            let events = path_events
                .iter()
                .map(|path| brokk_bifrost_rust::cargo_routes::rust_case_fold_key(path))
                .collect::<HashSet<_>>();
            #[cfg(test)]
            let probe_cpu = crate::profiling::thread_cpu_time();
            let mut probes = conn.prepare_cached(SELECTED_SCOPE_PROBES_SQL)?;
            let mut rows = probes.query([&selected])?;
            let mut decoded = 0;
            while let Some(row) = rows.next()? {
                decoded += 1;
                let path: String = row.get(1)?;
                if events.contains(&brokk_bifrost_rust::cargo_routes::rust_case_fold_key(&path)) {
                    reached.insert(row.get::<_, [u8; 32]>(0)?);
                }
            }
            #[cfg(test)]
            SCOPE_PROBE_WORK.with(|work| {
                let (statements, prior_rows) = work.get();
                work.set((statements + 1, prior_rows + decoded));
                SCOPE_PROBE_CPU_NS.with(|cpu| {
                    cpu.set((crate::profiling::thread_cpu_time() - probe_cpu).as_nanos())
                });
            });
            crate::profiling::note_with(|| {
                format!("rust_crates.scope_probe_batch statements=1 rows={decoded}")
            });
        }
        if !other_paths.is_empty() {
            // Non-.rs files are absent from workspace_file_versions, so their
            // path_probe rows are stored already case-folded. Seek directly by
            // (rel_path, summary_id) via resolution_unit_summary_input_files_path
            // constrained to selected summaries so neither unrelated .rs probes
            // nor retained historical summaries are scanned.
            let folded_other = serde_json::to_string(
                &other_paths
                    .iter()
                    .map(|path| brokk_bifrost_rust::cargo_routes::rust_case_fold_key(path))
                    .collect::<Vec<_>>(),
            )
            .expect("folded non-.rs paths serialize");
            let mut non_rs_probes = conn.prepare_cached(SELECTED_NON_RS_PROBE_SUMMARIES_SQL)?;
            for key in non_rs_probes.query_map(params![&selected, &folded_other], |row| {
                row.get::<_, [u8; 32]>(0)
            })? {
                reached.insert(key?);
            }
            if other_paths
                .iter()
                .any(|path| is_ignore_rule_file_path(path))
            {
                let mut partial = conn.prepare_cached(SELECTED_PARTIAL_NON_RS_PROBED_UNITS_SQL)?;
                for key in partial.query_map([&selected], |row| row.get::<_, [u8; 32]>(0))? {
                    reached.insert(key?);
                }
            }
        }
        let mut statement = conn.prepare_cached(SQL_RUST_CRATE_TOPOLOGIES_FOR_PATH)?;
        for path in rust_paths {
            for key in statement.query_map(params![selected, path.as_str()], |row| {
                row.get::<_, [u8; 32]>(0)
            })? {
                reached.insert(key?);
            }
        }
        Ok(CrateReconcileScope::Reached {
            crates: reached,
            from_revision,
            created,
        })
    }

    #[cfg_attr(
        any(test, feature = "test-support"),
        expect(
            clippy::disallowed_methods,
            reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
        )
    )]
    fn reconcile_rust_crates_in_scope(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        scope: CrateReconcileScope,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let outcome =
            self.reconcile_rust_crates_in_scope_body(snapshot, incarnation, scope, non_rs_probe);
        #[cfg(any(test, feature = "test-support"))]
        if outcome.is_ok() {
            let conn = self.read_conn()?;
            super::rust_unit_summaries::assert_differential(&conn, snapshot);
        }
        outcome
    }

    fn reconcile_rust_crates_in_scope_body(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        scope: CrateReconcileScope,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        self.reconcile_rust_crates_with_language(
            snapshot,
            incarnation,
            scope,
            Box::new(super::rust_unit_summaries::RustUnitSummaries),
            crate::CancellationToken::default(),
            Default::default(),
            HashSet::new(),
            non_rs_probe,
        )
    }

    /// Deliberate-corruption controls observe publication before the migration
    /// oracle, which correctly rejects the damaged provider's representation.
    /// Normal reconciliation and recovery still run that oracle unchanged.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reconcile_rust_crates_for_deliberate_corruption_controls(
        &self,
        snapshot: &WorkspaceSnapshotId,
        scope: CrateReconcileScope,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let incarnation = self.capture_workspace_projection_incarnation(snapshot)?;
        self.reconcile_rust_crates_in_scope_body(snapshot, incarnation, scope, None)
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    pub(super) fn reconcile_rust_topology_owned_summaries(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        language: Box<dyn super::unit_summaries::UnitSummaryLanguage + Send>,
        cancellation: crate::CancellationToken,
        requested: RustSummaryTopology,
        report: super::unit_summaries::UnitSummaryReconciliation,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        let required_summary_products: HashSet<CrateKey> = match &requested {
            RustSummaryTopology::Discover => HashSet::new(),
            RustSummaryTopology::Units(requested) => requested.iter().copied().collect(),
        };
        let scope = match requested {
            RustSummaryTopology::Discover => CrateReconcileScope::Everything,
            RustSummaryTopology::Units(requested) => {
                let conn = self.read_conn()?;
                // The certificate may have been withdrawn since the shared pass.
                if matches!(
                    super::rust_feature_projections::certificate(&conn, snapshot)?,
                    super::rust_feature_projections::RustFeatureCertificate::NotCurrent
                ) {
                    CrateReconcileScope::Everything
                } else {
                    CrateReconcileScope::Reached {
                        crates: requested.into_iter().collect(),
                        from_revision: snapshot.revision,
                        created: Vec::new(),
                    }
                }
            }
        };
        // Preflight already proved these owners need fresh summary products.
        // Preserve that demand on their first worker handoff: a topology-only
        // hit cannot settle them, and its unknown output would reach consumers
        // before the requested summary can publish its unchanged interface.
        self.reconcile_rust_crates_with_language(
            snapshot,
            incarnation,
            scope,
            language,
            cancellation,
            report,
            required_summary_products,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_rust_crates_with_language(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        scope: CrateReconcileScope,
        language: Box<dyn super::unit_summaries::UnitSummaryLanguage + Send>,
        cancellation: crate::CancellationToken,
        report: super::unit_summaries::UnitSummaryReconciliation,
        required_summary_products: HashSet<CrateKey>,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<super::unit_summaries::UnitSummaryReconciliation> {
        #[cfg(any(test, feature = "test-support"))]
        if FAIL_NEXT_RECONCILE_AS_STALE.with(|pending| pending.replace(false)) {
            return Err(StoreError::stale_generation(
                "injected stale Rust crate reconcile",
            ));
        }
        let language: SummaryLanguage = std::sync::Arc::new(Mutex::new(language));
        // Acquire before enqueueing any writer job. Workers publish topology
        // without this lease; only summary drivers compete for it.
        let Some(guard) = self.summary_pass_gate.acquire(&cancellation)? else {
            // A cancelled request never started a pass: nothing is staged, so no cleanup job.
            return Ok(super::unit_summaries::UnitSummaryReconciliation {
                cancelled: true,
                ..report
            });
        };
        let guard = std::sync::Arc::new(guard);
        // Start after the pass lease excludes preceding Rust requests. Declare
        // this guard before request caches so it observes their final release,
        // as well as the outer cleanup job, on every exit path.
        let pressure = super::rust_unit_summaries::staged::RequestPressure::begin(
            self.retention_budget(),
            snapshot,
            #[cfg(any(test, feature = "test-support"))]
            self.cache_budget.rust_staged_requests.clone(),
        );
        let request_budget = self
            .cache_budget
            .for_rust_request_with_memory(self.retention_budget(), pressure.memory());
        let cleanup_cancellation = cancellation.clone();
        // A panic in a derivation worker or writer job must not skip the cleanup: the
        // persistent writer survives it, and the next pass would inherit this pass's
        // staging. Clean up, then resume the unwind so the panic is still reported.
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let reconcile = |scope, report, required| {
                self.reconcile_rust_crates_with_summary_pass(
                    snapshot,
                    incarnation,
                    scope,
                    guard.clone(),
                    language.clone(),
                    cancellation.clone(),
                    report,
                    &request_budget,
                    required,
                    ModuleWalkMemo::new(self.retention_budget()),
                    non_rs_probe,
                )
            };
            match reconcile(scope, report, required_summary_products.clone()) {
                Ok(ControlFlow::Continue(report)) => Ok(report),
                Ok(ControlFlow::Break(mut report)) if cancellation.is_cancelled() => {
                    report.cancelled = true;
                    Ok(report)
                }
                Ok(ControlFlow::Break(report)) => reconcile(
                    CrateReconcileScope::Everything,
                    report,
                    required_summary_products,
                )
                .map(|outcome| {
                    let ControlFlow::Continue(report) = outcome else {
                        unreachable!("a full Rust pass has no carried inputs to hydrate");
                    };
                    report
                }),
                Err(error) => Err(error),
            }
        }));
        // The outer span includes the writer-queue wait; the inner one only the job.
        let cleanup_timing = crate::profiling::scope("rust_crates.summary_cleanup");
        let (cleanup, cleanup_state) = self.execute_selection_publication(move |conn| {
            let _timing = crate::profiling::scope("rust_crates.summary_cleanup.job");
            let state = super::rust_unit_summaries::staged::cleanup_state(conn);
            let result = (|| -> Result<()> {
                let _staging_cancellation =
                    super::rust_unit_summaries::staged::CancellationScope::enter(
                        &cleanup_cancellation,
                    );
                let staged: bool = conn
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name = 'rust_unit_summary_units')",
                    )?
                    .query_row([], |row| row.get(0))?;
                if staged {
                    super::unit_summaries::clear_pass(
                        conn,
                        language
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .as_ref(),
                    )?;
                }
                Ok(())
            })();
            // Preserve this writer's diagnostic owner across the return to the
            // caller thread. A caller-local counter would hide failed cleanup.
            (result, state)
        });
        drop(cleanup_timing);
        // The inner state is dropped before final discovery publication. Keep
        // this lease until the writer has also cleared the shared TEMP tables.
        drop(guard);
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(panic) => {
                if let Err(error) = &cleanup {
                    eprintln!(
                        "Rust summary cleanup after a panicking reconciliation failed: {error}"
                    );
                }
                std::panic::resume_unwind(panic)
            }
        };
        if let Err(error) = cleanup {
            super::rust_unit_summaries::staged::report_cleanup_error(&error, &cleanup_state);
        }
        crate::profiling::note_with(|| format!("rust_crates.summary_outcome: {outcome:?}"));
        outcome
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
    )]
    #[allow(clippy::too_many_arguments)]
    fn reconcile_rust_crates_with_summary_pass(
        &self,
        snapshot: &WorkspaceSnapshotId,
        incarnation: WorkspaceProjectionIncarnation,
        scope: CrateReconcileScope,
        guard: std::sync::Arc<super::unit_summaries::SummaryPassGuard>,
        language: SummaryLanguage,
        cancellation: crate::CancellationToken,
        report: super::unit_summaries::UnitSummaryReconciliation,
        request_budget: &super::cache_budget::StoreCacheBudget,
        mut required_summary_products: HashSet<CrateKey>,
        module_walks: ModuleWalkMemo,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<
        ControlFlow<
            super::unit_summaries::UnitSummaryReconciliation,
            super::unit_summaries::UnitSummaryReconciliation,
        >,
    > {
        let request_connections = RequestCrateConnections::default();
        let carried_context =
            brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        assert_eq!(snapshot.lang, "rust");
        let started = std::time::Instant::now();
        let snapshots = WorkspaceSnapshots::from_iter([("rust".to_string(), snapshot.clone())]);
        let placement_incarnation = {
            let conn = self.read_conn_for_workspace(&snapshots)?;
            super::rust_placement_root_routes::revision_incarnation(&conn, snapshot)?
        };
        let (previous_roster, repair_roster) =
            if let CrateReconcileScope::Reached { from_revision, .. } = &scope {
                let previous = WorkspaceSnapshotId {
                    revision: *from_revision,
                    ..snapshot.clone()
                };
                let conn = self.read_conn_for_workspace(&snapshots)?;
                let roster = super::rust_feature_projections::selected_roster(&conn, &previous)?;
                let repair = roster.is_none()
                    && *from_revision == snapshot.revision
                    && matches!(
                        super::rust_feature_projections::certificate(&conn, &previous)?,
                        super::rust_feature_projections::RustFeatureCertificate::Invalid
                    );
                (roster, repair)
            } else {
                (None, false)
            };
        let mut scope = if matches!(&scope, CrateReconcileScope::Reached { .. })
            && previous_roster.is_none()
            && !repair_roster
        {
            CrateReconcileScope::Everything
        } else {
            scope
        };
        if let CrateReconcileScope::Reached { crates, .. } = &mut scope {
            // Explicit owner calls can carry no source-path events. Known
            // unpublished units still need recovery, not silent retirement.
            crates.extend(
                previous_roster
                    .iter()
                    .flatten()
                    .filter(|unit| unit.summary_id.is_none())
                    .map(|unit| unit.unit_key),
            );
        }
        let previous_roster_charge = previous_roster.as_ref().map(|units| {
            let bytes = brokk_bifrost_core::allocation_size::allocation_size(
                units.capacity()
                    * std::mem::size_of::<super::rust_feature_projections::DiscoveredRustUnit>(),
            );
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                &request_budget.owner,
                bytes,
            )
        });
        let (route_publication, active, scope) = {
            let snapshot = snapshot.clone();
            self.execute_selection_publication(move |conn| {
                let tx =
                    conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                // A same-revision retry can have prior topology writes but no
                // valid coverage. Start full when scoped coverage has expired.
                let scope = match &scope {
                    CrateReconcileScope::Reached { from_revision, .. }
                        if !package_routes::covered_base(
                            &tx,
                            &WorkspaceSnapshotId {
                                revision: *from_revision,
                                ..snapshot.clone()
                            },
                        )? =>
                    {
                        CrateReconcileScope::Everything
                    }
                    _ => scope,
                };
                let base = package_routes::PublicationBase::capture(&tx, &snapshot, &scope)?;
                let _owner = super::sealed_families::Scope::new(
                    &tx,
                    super::sealed_families::Owner::CrateTopology,
                );
                let active = base.claim(&tx, &snapshot, incarnation)?;
                #[cfg(any(test, debug_assertions, feature = "test-support"))]
                drop(_owner);
                tx.commit()?;
                Ok::<_, StoreError>((base, active, scope))
            })?
        };
        if matches!(scope, CrateReconcileScope::Reached { .. }) {
            self.relink_meaning_preserving_manifests(snapshot, active)?;
        }
        let scope_kind = match &scope {
            CrateReconcileScope::Everything => "Everything".to_owned(),
            CrateReconcileScope::Reached { from_revision, .. } => {
                format!("Reached from revision {from_revision}")
            }
        };
        let prelude_timing = crate::profiling::scope("rust_crates.reconcile.inputs");
        let witnesses = package_routes::route_inputs::open_witness_spool()?;
        let (
            crates,
            paths,
            epoch,
            inventory_errors,
            naming,
            configuration,
            broad_targets,
            manifest_partial_scopes,
            failed_manifests,
            manifest_paths,
            manifest_map,
            mut target_map,
            selected_inputs,
            discovery_inputs_complete,
        ) = {
            let selected = self.read_conn_for_workspace(&snapshots)?;
            let conn = selected.unchecked_transaction()?;
            active.require_current(&conn, snapshot)?;
            #[cfg(any(test, feature = "test-support"))]
            let _trace = StatementTrace::with_memory(
                &conn,
                self.crate_statement_counter.lock().unwrap().clone(),
                Some(request_budget.rust_staged_memory.clone()),
            );
            let SelectedCargoInputs {
                manifests,
                configuration_files: _,
                mut inventory_errors,
                manifest_versions,
            } = load_selected_cargo_inputs(&conn, snapshot)?;
            let paths = conn
                .prepare_cached(SQL_SELECTED_WORKSPACE_FILE_VERSIONS_3)?
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let naming =
                brokk_bifrost_rust::crate_naming::RustSelectedCargoNaming::from_selected_inputs(
                    paths.iter().map(|(path, _)| PathBuf::from(path)),
                    &manifests,
                )
                .map_err(StoreError::new)?;
            // Reconciliation is certified publication, withdrawn on acquired changes.
            let configuration = super::rust_acquired_cargo_config::configuration(
                &conn,
                snapshot,
                &super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
            )?
            .unwrap_or_else(RustCargoConfiguration::unknown_acquired);
            let epoch: String = conn
                .prepare_cached(SQL_ANALYSIS_EPOCHS_4)?
                .query_row([], |row| row.get(0))?;
            let manifest_map: std::collections::BTreeMap<_, _> = manifests
                .iter()
                .map(|manifest| (manifest.relative_path.clone(), manifest.clone()))
                .collect();
            let manifest_paths: BTreeSet<PathBuf> = manifests
                .iter()
                .map(|manifest| manifest.relative_path.clone())
                .chain(
                    inventory_errors
                        .iter()
                        .filter(|error| {
                            !matches!(error.category, CargoInventoryErrorCategory::Configuration)
                        })
                        .map(|error| error.path.clone()),
                )
                .collect();
            let source_paths: BTreeSet<_> = paths
                .iter()
                .filter(|(path, _)| path.ends_with(".rs"))
                .map(|(path, _)| PathBuf::from(path))
                .collect();
            // These rows belong to this exact listing revision. A missing or
            // unreadable certificate remains workspace-wide incomplete below.
            let listing_failures = Self::rust_source_listing_failures_on(
                &conn,
                snapshot,
                super::rust_source_listing_derivation_identity(),
            )?;
            let failed_manifests = inventory_errors
                .iter()
                .filter(|error| {
                    !matches!(error.category, CargoInventoryErrorCategory::Configuration)
                })
                .map(|error| error.path.clone())
                .collect();
            let discovery_complete = rust_broad_target_discovery_completeness(
                &manifest_map,
                &source_paths,
                &configuration,
                &failed_manifests,
            );
            let omission_affected = listing_failures.as_deref().map(|failures| {
                brokk_bifrost_rust::selected_context::rust_listing_failures_affect_cargo(
                    &manifest_map,
                    &configuration,
                    failures,
                )
            });
            let discovery_inputs_complete = listing_failures.as_ref().is_some_and(Vec::is_empty)
                && manifests.iter().all(|manifest| {
                    configuration.acquisition_is_complete(
                        manifest.relative_path.parent().expect("manifest directory"),
                    )
                })
                && discovery_complete.values().all(|complete| *complete);
            let broad_targets: HashMap<_, _> = manifests
                .iter()
                .map(|manifest| {
                    (
                        manifest.relative_path.clone(),
                        discovery_complete[&manifest.relative_path]
                            && !omission_affected
                                .as_ref()
                                .is_some_and(|affected| affected[&manifest.relative_path]),
                    )
                })
                .collect();
            let manifest_partial_scopes: HashMap<_, _> = manifests
                .iter()
                .map(|manifest| {
                    (
                        manifest.relative_path.clone(),
                        rust_manifest_partial_scope(
                            Some(&manifest.relative_path),
                            &manifest.relative_path,
                            &manifest_map,
                            &failed_manifests,
                        ),
                    )
                })
                .collect();
            let target_paths = paths
                .iter()
                .map(|(path, oid)| Ok((PathBuf::from(path), Oid::from_str(oid)?)))
                .collect::<Result<Vec<_>>>()?;
            let discover_targets = rust_crate_targets;
            #[cfg(any(test, feature = "test-support"))]
            let discover_targets: fn(_, _, &_) -> _ = match legacy_cargo_discovery() {
                Some(LegacyCargoDiscovery::DependencyNamesAndTables) => {
                    brokk_bifrost_rust::selected_context::rust_crate_targets_with_legacy_dependencies
                }
                _ => discover_targets,
            };
            let targets = discover_targets(target_paths, manifests, &configuration);
            let targets = match targets {
                Ok(targets) => targets,
                Err(error) => {
                    inventory_errors.push(CargoInventoryError {
                        path: PathBuf::new(),
                        category: CargoInventoryErrorCategory::TargetInventory,
                        diagnostic: error,
                    });
                    Vec::new()
                }
            };
            let mut target_map = package_routes::TargetMap {
                boundaries: manifest_paths.clone(),
                manifests: manifest_versions
                    .iter()
                    .map(|(p, v)| (p.clone(), (*v, manifest_map[p].content_oid)))
                    .collect(),
                ..Default::default()
            };
            let libraries: HashMap<_, _> = targets
                .iter()
                .filter(|target| target.kind == RustCallerTargetKind::Library)
                .map(|target| (target.manifest_path.clone(), crate_key(target)))
                .collect();
            let crates = targets
                .into_iter()
                .filter_map(|target| {
                    let key = crate_key(&target);
                    target_map.owners.insert(key, target.manifest_path.clone());
                    let atoms =
                        brokk_bifrost_rust::selected_context::merge_rust_configuration_atoms(
                            &target.cfg_atoms,
                            &target.features,
                        );
                    let mut configuration = Sha256::new();
                    hash_cell(
                        &mut configuration,
                        stable_path(&target.root_path).as_bytes(),
                    );
                    hash_cell(
                        &mut configuration,
                        serde_json::to_string(&atoms)
                            .expect("cfg atoms serialize")
                            .as_bytes(),
                    );
                    hash_cell(
                        &mut configuration,
                        &[
                            u8::from(target.features_complete),
                            u8::from(target.inventory_complete),
                        ],
                    );
                    target_map
                        .configurations
                        .insert(key, configuration.finalize().into());
                    let dependencies = target
                        .dependencies
                        .iter()
                        .map(|dependency| {
                            (
                                dependency.extern_name.clone(),
                                dependency_kind(dependency.kind),
                                dependency
                                    .manifest_path
                                    .as_ref()
                                    .and_then(|manifest| libraries.get(manifest))
                                    .copied(),
                            )
                        })
                        .collect();
                    let item = PreparedCrate {
                        key,
                        inventory_error: target.inventory_error.clone(),
                        forced: false,
                        manifest_version: Some(manifest_versions[&target.manifest_path]),
                        dependencies,
                        target,
                    };
                    if item.target.root_unavailable.is_some() {
                        target_map.unavailable.push(item);
                        None
                    } else {
                        Some(item)
                    }
                })
                .collect::<Vec<_>>();
            let selected_inputs =
                declared_inputs::selected_snapshot_inputs(&conn, snapshot, listing_failures)?;
            (
                crates,
                paths,
                epoch,
                inventory_errors,
                naming,
                configuration,
                broad_targets,
                manifest_partial_scopes,
                failed_manifests,
                manifest_paths,
                manifest_map,
                target_map,
                selected_inputs,
                discovery_inputs_complete,
            )
        };
        let unpublished_roots = if let CrateReconcileScope::Reached { crates, .. } = &scope {
            let unpublished = previous_roster
                .iter()
                .flatten()
                .filter(|unit| unit.summary_id.is_none() && crates.contains(&unit.unit_key))
                .map(|unit| unit.unit_key)
                .collect::<HashSet<_>>();
            // Resolve roots from freshly selected paths and the existing key
            // recipe, never from uncovered projection metadata.
            paths
                .iter()
                .filter(|(path, _)| unpublished.contains(&detached_key(Path::new(path))))
                .map(|(path, _)| path.clone())
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let selected_inputs = declared_inputs::SelectedDeclarations::new(selected_inputs, &paths);
        let feature_input_digest = {
            let conn = self.read_conn_for_workspace(&snapshots)?;
            super::rust_feature_projections::input_digest(&conn, snapshot)?
        };
        drop(prelude_timing);
        let waves_timing = crate::profiling::scope("rust_crates.reconcile.waves");
        let schedule = Connection::open_in_memory()?;
        schedule.execute_batch(unit_schedule::SCHEMA_SQL)?;
        schedule.execute_batch(RUST_SCHEDULE_SCHEMA_SQL)?;
        let feature_cancellation = cancellation.clone();
        // These exact typed target facts also publish the package carrier below.
        // They have no topology to wait for; an ordinary missing dependency
        // remains blocked. The private scheduler connection owns this set for
        // precisely this reconciliation, just like rust_schedule_live.
        for unit in &target_map.unavailable {
            schedule
                .prepare_cached("INSERT INTO temp.rust_schedule_unavailable VALUES(?1,?2)")?
                .execute(params![unit.key, unit.manifest_version])?;
        }
        self.execute_selection_publication(move |conn| {
            let _staging_cancellation =
                super::rust_unit_summaries::staged::CancellationScope::enter(&feature_cancellation);
            super::rust_unit_summaries::prepare_feature_stage(conn, Some(&feature_input_digest))
        })?;
        // Any inventory target can become pending in a later wave, including
        // a component peer without a carried topology. Keep its discovery
        // inputs staged until the pass's final live set is known.
        self.stage_rust_feature_rows(
            crates
                .iter()
                .map(|item| (item.key, item.target.clone()))
                .collect(),
        )?;
        // Targets are an input query result only until their normalized rows
        // have been staged. No target or topology arena survives into waves.
        let mut inventory = crates
            .iter()
            .map(|item| super::rust_unit_summaries::SummaryInventoryUnit {
                key: item.key,
                topology_id: None,
                selected_digest: None,
                inventory_complete: item.target.inventory_complete
                    && item.inventory_error.is_none(),
                pending: false,
                label: format!("{} [{}]", item.target.name, target_kind(item.target.kind)),
                dependencies: item
                    .dependencies
                    .iter()
                    .filter_map(|(_, _, key)| *key)
                    .collect(),
            })
            .collect::<Vec<_>>();
        for (ordinal, item) in crates.into_iter().enumerate() {
            stage_crate(&schedule, ordinal as i64, &item)?;
        }
        // STAGED_TARGET_SQL reads the same exact manifest ID. This receipt
        // certifies only the discovered Cargo roster and manifest bindings.
        // Ownership claims and topology workers can still fail.
        let schedule = self.publish_manifest_bindings(snapshot, Some(active), move || {
            let roster = schedule
                .prepare_cached(
                    "SELECT crate_key, manifest_version FROM temp.rust_schedule_targets
                     UNION ALL
                     SELECT crate_key, manifest_version FROM temp.rust_schedule_unavailable",
                )?
                .query_map([], |row| Ok((row.get(0)?, row.get::<_, i64>(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            Ok((ManifestBindingRoster::Cargo(roster), schedule))
        })?;
        // Cargo roster authority is independent of topology and unavailable
        // walks. Publish the roster before walking so a failed walk cannot
        // erase an established binding.
        let (walk_inputs, walks_complete) = {
            let selected = self.read_conn_for_workspace(&snapshots)?;
            let conn = selected.unchecked_transaction()?;
            active.require_current(&conn, snapshot)?;
            #[cfg(any(test, feature = "test-support"))]
            let _trace = StatementTrace::with_memory(
                &conn,
                self.crate_statement_counter.lock().unwrap().clone(),
                Some(request_budget.rust_staged_memory.clone()),
            );
            target_map.prepare_inputs(self, &conn, snapshot, &paths, &witnesses)?
        };
        schedule.execute_batch("INSERT INTO temp.unit_schedule_units SELECT unit_id FROM temp.rust_schedule_targets;
            INSERT INTO temp.unit_schedule_edges
            SELECT DISTINCT owner.unit_id, dependency.unit_id, 1
            FROM temp.rust_schedule_dependencies AS edges
            JOIN temp.rust_schedule_targets AS owner ON owner.crate_key = edges.crate_key
            JOIN temp.rust_schedule_targets AS dependency ON dependency.crate_key = edges.dependency_key;")?;
        unit_schedule::build(&schedule)?;
        let mut selected_digests = HashMap::new();
        let (from_revision, created) = match scope {
            CrateReconcileScope::Everything => {
                schedule
                    .prepare_cached(
                        "UPDATE temp.rust_schedule_targets SET reached = 1, pending = 1, admission_reason = 'full_pass'",
                    )?
                    .execute([])?;
                (None, Vec::new())
            }
            CrateReconcileScope::Reached {
                crates,
                from_revision,
                created,
            } => {
                for key in crates {
                    schedule
                        .prepare_cached("INSERT INTO temp.rust_schedule_reached VALUES(?1)")?
                        .execute([key.as_slice()])?;
                    schedule.prepare_cached("UPDATE temp.rust_schedule_targets SET admission_reason='owner' WHERE crate_key=?1")?.execute([key.as_slice()])?;
                }
                schedule.execute_batch("INSERT OR IGNORE INTO temp.rust_schedule_reached
                    SELECT peers.crate_key FROM temp.rust_schedule_reached AS seeds
                    JOIN temp.rust_schedule_targets AS target ON target.crate_key = seeds.crate_key
                    JOIN temp.unit_schedule_components AS component ON component.unit_id = target.unit_id
                    JOIN temp.unit_schedule_components AS member ON member.component_id = component.component_id
                    JOIN temp.rust_schedule_targets AS peers ON peers.unit_id = member.unit_id;
                    UPDATE temp.rust_schedule_targets SET reached = 1, pending = 1,
                        admission_reason = COALESCE(admission_reason,'scc_peer')
                    WHERE crate_key IN (SELECT crate_key FROM temp.rust_schedule_reached);")?;
                {
                    let previous = WorkspaceSnapshotId {
                        revision: from_revision,
                        ..snapshot.clone()
                    };
                    let previous_snapshots =
                        WorkspaceSnapshots::from_iter([("rust".into(), previous)]);
                    let source = self.read_conn_for_workspace(&previous_snapshots)?;
                    let mut query = source.prepare_cached(SQL_RUST_CRATE_LIVE_TOPOLOGIES)?;
                    let mut rows = query.query(params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        rusqlite::types::Value::Null,
                        derivation_identity(),
                        serde_json::to_string(
                            &previous_roster
                                .iter()
                                .flatten()
                                .map(|unit| unit.unit_key)
                                // This pass has just rediscovered these Cargo
                                // targets, independently of old projection rows.
                                .chain(inventory.iter().map(|unit| unit.key))
                                // Invalid coverage never supplies inventory keys.
                                // Selected paths independently name all detached
                                // candidates; the carried validator checks them
                                // after fresh feature/input staging below.
                                .chain(
                                    paths
                                        .iter()
                                        .filter(|_| repair_roster)
                                        .map(|(path, _)| detached_key(Path::new(path)))
                                )
                                .map(|key| {
                                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                                        &key,
                                    )
                                })
                                .collect::<Vec<_>>()
                        )
                        .expect("known unit keys serialize")
                    ])?;
                    let mut digest_query = source.prepare_cached(
                        "SELECT topology_digest FROM rust_crate_topologies WHERE topology_id=?1",
                    )?;
                    while let Some(row) = rows.next()? {
                        let key: CrateKey = row.get(0)?;
                        let topology_id: i64 = row.get(1)?;
                        let topology_digest: CrateKey =
                            digest_query.query_row([topology_id], |row| row.get(0))?;
                        selected_digests.insert(key, topology_digest);
                        schedule
                            .prepare_cached(
                                "INSERT INTO temp.rust_schedule_previous VALUES(?1,?2,?3)",
                            )?
                            .execute(params![key, topology_id, row.get::<_, i64>(2)?])?;
                    }
                }
                schedule.execute_batch("INSERT INTO temp.rust_schedule_live
                    SELECT crate_key,topology_id FROM temp.rust_schedule_previous WHERE crate_key NOT IN (SELECT crate_key FROM temp.rust_schedule_reached);
                    INSERT INTO temp.rust_schedule_detached
                    SELECT previous.topology_id FROM temp.rust_schedule_previous AS previous
                    JOIN temp.rust_schedule_reached USING(crate_key)
                    WHERE NOT EXISTS (SELECT 1 FROM temp.rust_schedule_targets AS targets WHERE targets.crate_key = previous.crate_key);")?;
                (Some(from_revision), created)
            }
        };
        schedule.prepare_cached("INSERT INTO temp.rust_schedule_pending_order(unit_id) SELECT unit_id FROM temp.rust_schedule_targets WHERE pending = 1 ORDER BY unit_id")?.execute( [])?;
        let summary_order = schedule
            .prepare_cached(unit_schedule::ORDER_SQL)?
            .query_map([], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let carried = schedule
            .prepare_cached("SELECT targets.crate_key,live.topology_id,targets.pending FROM temp.rust_schedule_targets AS targets
                LEFT JOIN temp.rust_schedule_live AS live USING(crate_key)")?
            .query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?, row.get::<_, bool>(2)?))
            })?
            .map(|row| {
                let (key, id, pending) = row?;
                Ok((crate_key_from_row(key)?, (id, pending)))
            })
            .collect::<Result<HashMap<_, _>>>()?;
        for unit in &mut inventory {
            (unit.topology_id, unit.pending) = *carried
                .get(&unit.key)
                .expect("selected targets have staged scheduling state");
            unit.selected_digest = unit.topology_id.map(|_| selected_digests[&unit.key]);
        }
        drop(carried);
        let (carried_detached, carried_detached_paths) = {
            let source = self.read_conn_for_workspace(&snapshots)?;
            // Legacy discovery still identifies detached roots. Summary
            // staging uses the selected key and a matching summary context.
            let selected: String = schedule
                .prepare_cached(
                    "SELECT json_group_array(json_array(hex(crate_key),topology_id,recover)) FROM (
                   SELECT crate_key,topology_id,0 AS recover FROM temp.rust_schedule_live
                   UNION ALL
                   SELECT previous.crate_key,previous.topology_id,1
                   FROM temp.rust_schedule_detached
                   JOIN temp.rust_schedule_previous AS previous USING(topology_id)
                 )",
                )?
                .query_row([], |row| row.get(0))?;
            let mut selections = Vec::new();
            let mut paths = BTreeMap::new();
            for row in source
                .prepare_cached(
                    "WITH selected(unit_key,topology_id,recover) AS (
                       SELECT unhex(value->>0),value->>1,value->>2 FROM json_each(?1)
                     ) SELECT selected.topology_id,selected.unit_key,topology.crate_name,
                            CASE WHEN selected.recover=0 THEN (SELECT context.crate_name || ' [' || context.target_kind || ']'
                             FROM resolution_unit_summary_versions versions
                             JOIN rust_resolution_unit_summary_versions attachment
                               USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                             JOIN resolution_unit_summaries summary USING(summary_id)
                             JOIN rust_resolution_unit_summary_contexts context USING(summary_id)
                             WHERE versions.workspace_id=?2 AND versions.lang='rust'
                               AND versions.generation=?3 AND versions.profile_digest=zeroblob(32)
                               AND versions.valid_from<=?4 AND (versions.valid_until IS NULL OR ?4<versions.valid_until)
                               AND versions.unit_key=selected.unit_key AND attachment.topology_id=selected.topology_id
                               AND summary.publication_state='complete' AND context.target_kind='detached') END
                     FROM selected JOIN rust_crate_topologies topology USING(topology_id)
                     WHERE topology.target_kind='detached'",
                )?
                .query_map(
                    params![selected,
                        snapshot.workspace_id.as_str(), snapshot.generation.0, snapshot.revision],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, CrateKey>(1)?,
                        row.get::<_, String>(2)?, row.get::<_, Option<String>>(3)?)),
                )?
            {
                let (topology_id, key, path, label) = row?;
                if let Some(label) = label {
                    selections.push(super::rust_unit_summaries::SummarySelection {
                        key,
                        topology_id,
                        detached_label: Some(label),
                        selected_digest: Some(selected_digests[&key]),
                    });
                    paths.insert(key, PathBuf::from(path));
                } else {
                    // Explicitly reached roots and survivors without a receipt
                    // both need their existing detached ownership revisited.
                    schedule.prepare_cached("INSERT INTO temp.rust_schedule_content_detached VALUES(?1,?2)")?
                        .execute(params![key, path])?;
                    schedule.prepare_cached("DELETE FROM temp.rust_schedule_live WHERE crate_key=?1")?
                        .execute([key])?;
                }
            }
            // Detached roots whose compatibility version is still live but whose
            // summary attachment is missing are absent from selected_summary_rows_sql!().
            // Route them through detached recovery so carried parents cannot absorb them.
            if from_revision.is_some() {
                for row in source
                    .prepare_cached(
                        "SELECT versions.crate_key, topology.crate_name
                         FROM rust_crate_versions versions
                         JOIN rust_crate_topologies topology USING(topology_id)
                         WHERE versions.workspace_id=?1 AND versions.lang='rust'
                           AND versions.generation=?2 AND versions.valid_until IS NULL
                           AND topology.target_kind='detached'
                           AND NOT EXISTS (
                             SELECT 1 FROM resolution_unit_summary_versions summary_versions
                             JOIN rust_resolution_unit_summary_versions attachment
                               USING(workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                             JOIN resolution_unit_summaries summary USING(summary_id)
                             WHERE summary_versions.workspace_id=?1 AND summary_versions.lang='rust'
                               AND summary_versions.generation=?2 AND summary_versions.profile_digest=zeroblob(32)
                               AND summary_versions.valid_from<=?3
                               AND (summary_versions.valid_until IS NULL OR ?3<summary_versions.valid_until)
                               AND summary_versions.unit_key=versions.crate_key
                               AND attachment.topology_id=versions.topology_id
                               AND summary.publication_state='complete'
                           )",
                    )?
                    .query_map(
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.0,
                            snapshot.revision
                        ],
                        |row| Ok((row.get::<_, CrateKey>(0)?, row.get::<_, String>(1)?)),
                    )?
                {
                    let (key, path) = row?;
                    schedule
                        .prepare_cached(
                            "INSERT OR IGNORE INTO temp.rust_schedule_content_detached VALUES(?1,?2)",
                        )?
                        .execute(params![key, path])?;
                }
            }
            (selections, paths)
        };
        drop(selected_digests);
        let carried_detached_keys = carried_detached_paths.keys().copied().collect::<Vec<_>>();
        let detached_paths_for_stage = carried_detached_paths.clone();
        let summary_snapshot = snapshot.clone();
        let publication_language = language.clone();
        let publication_budget = (*request_budget).clone();
        let inventory_cancellation = cancellation.clone();
        let prepared = self.execute_selection_publication(move |conn| {
            let _staging_cancellation =
                super::rust_unit_summaries::staged::CancellationScope::enter(
                    &inventory_cancellation,
                );
            super::unit_summaries::initialize_staging(conn)?;
            super::rust_unit_summaries::stage_inventory(conn, &inventory, &summary_order)?;
            super::rust_unit_summaries::attach_selections(conn, &carried_detached)?;
            let configuration_directory = detached_configuration_directory();
            let staged = detached_paths_for_stage
                .iter()
                .map(
                    |(key, path)| super::rust_feature_projections::StagedFeatureRow {
                        key,
                        manifest_path: path,
                        configuration_directory: &configuration_directory,
                        features_complete: true,
                        packages: &[],
                    },
                )
                .collect::<Vec<_>>();
            super::rust_feature_projections::stage(conn, &staged)?;
            let language = publication_language.lock().unwrap();
            // Carried handles come from selected summaries and do not require
            // a legacy rust_crate_versions row. Discovery already schedules
            // unpublished summary handles for the scoped publication barrier.
            // Hydration also selects the folded path map needed by fresh workers.
            let unknown =
                super::rust_unit_summaries::declared_inputs::hydrate(conn, &summary_snapshot)?;
            let mut detached_recipe_repairs = BTreeMap::new();
            if !unknown.is_empty() {
                if from_revision.is_none() {
                    super::unit_summaries::clear_pass(conn, language.as_ref())?;
                    return Err(StoreError::new(format!(
                        "full Rust pass has unverified carried walk inputs in temp.rust_summary_walk_inputs: {unknown:?}"
                    )));
                }
                crate::profiling::note_with(|| {
                    format!("rust_crates.reconcile: retry unverified walk recipes {unknown:?}")
                });
                let unknown_keys = unknown.iter().collect::<HashSet<_>>();
                detached_recipe_repairs = detached_paths_for_stage
                    .iter()
                    .filter(|(key, _)| unknown_keys.contains(key))
                    .map(|(key, path)| (path.to_string_lossy().into_owned(), *key))
                    .collect();
                if !detached_recipe_repairs.is_empty() {
                    // The detached worker stages a fresh projection. Retire the
                    // carried projection first, keeping the pending summary handle
                    // to block reuse until the worker settles it.
                    let detached_keys = detached_recipe_repairs
                        .values()
                        .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
                        .collect::<Vec<_>>();
                    let detached_keys =
                        serde_json::to_string(&detached_keys).expect("unit keys serialize");
                    super::rust_feature_projections::retire_staged_units(conn, &detached_keys)?;
                }
                let keys = unknown
                    .iter()
                    .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
                    .collect::<Vec<_>>();
                let keys = serde_json::to_string(&keys).expect("unit keys serialize");
                // Reached detached roots use their previous summary members
                // to seed the detached phase. Keep their handles for retirement.
                schedule
                    .prepare_cached(
                        "INSERT OR IGNORE INTO temp.rust_schedule_detached
                     SELECT live.topology_id FROM temp.rust_schedule_live live
                     JOIN json_each(?1) keys ON live.crate_key=unhex(keys.value)
                     WHERE NOT EXISTS(SELECT 1 FROM temp.rust_schedule_targets target
                                      WHERE target.crate_key=live.crate_key)",
                    )?
                    .execute([&keys])?;
                schedule
                    .prepare_cached(
                        "INSERT INTO temp.rust_schedule_next(crate_key,admission_reason)
                     SELECT unhex(value),'proof_unknown' FROM json_each(?1)",
                    )?
                    .execute([&keys])?;
                admit_next_rust_units(&schedule)?;
                let reached = schedule
                    .prepare_cached("SELECT crate_key FROM temp.rust_schedule_reached")?
                    .query_map([], |row| row.get::<_, [u8; 32]>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                super::rust_unit_summaries::note_pending(conn, &reached)?;
            }
            let mut state = super::unit_summaries::begin_prepared_pass_fenced(
                conn,
                &summary_snapshot,
                super::unit_summaries::SummaryWriteFence::RustActive(active),
                language.as_ref(),
                guard,
            )?;
            state.witness_budget = Some(publication_budget);
            let units = state.report.units;
            state.report = report;
            state.report.units = units;
            super::rust_unit_summaries::reuse_unaffected_carried(
                conn,
                &summary_snapshot,
                &mut state,
                language.as_ref(),
            )?;
            Ok::<_, StoreError>((schedule, state, detached_recipe_repairs, unknown))
        });
        let (schedule, mut summary_state, mut detached_recipe_repairs, unknown) = prepared?;
        required_summary_products.extend(unknown);
        // On an incremental pass, any pending target without a current-producer
        // carried summary cannot settle from a topology-only S1 hit; force
        // summary products on its first worker handoff.
        if from_revision.is_some() {
            let mut stmt = schedule.prepare_cached(
                "SELECT t.crate_key FROM temp.rust_schedule_targets t
                 WHERE t.pending = 1
                   AND NOT EXISTS (SELECT 1 FROM temp.rust_schedule_previous p WHERE p.crate_key = t.crate_key)",
            )?;
            let missing_summary = stmt
                .query_map([], |row| row.get::<_, Vec<u8>>(0))?
                .map(|key| crate_key_from_row(key?))
                .collect::<Result<Vec<_>>>()?;
            required_summary_products.extend(missing_summary);
        }

        // Targets are staged above and never change during the pass, so its
        // workers share this one read-only set instead of copying the whole
        // target inventory into their own TEMP schema for every crate.
        let scheduled = schedule
            .prepare_cached("SELECT crate_key FROM temp.rust_schedule_targets")?
            .query_map([], |row| row.get::<_, Vec<u8>>(0))?
            .map(|key| crate_key_from_row(key?))
            .collect::<Result<HashSet<_>>>()?;
        // The one shared set is charged once for the whole pass, on the
        // request owner, and released when the pass ends.
        let _scheduled_charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire_required(
                &request_budget.owner,
                brokk_bifrost_semantic::analyzer::semantic::service::retained_hash_table_bytes::<
                    CrateKey,
                >(scheduled.capacity()),
            );
        #[cfg(any(test, feature = "test-support"))]
        request_budget
            .rust_scheduled_unit_rows
            .fetch_add(scheduled.len() as u64, std::sync::atomic::Ordering::Relaxed);
        let schedule = Mutex::new(schedule);
        let mut forced_cycles = Vec::new();
        let mut forced_unavailable = Vec::new();
        let mut derived_count = 0;
        drop(previous_roster_charge);
        let mut force_exports = BTreeSet::new();
        loop {
            if cancellation.is_cancelled() {
                summary_state.report.cancelled = true;
                break;
            }
            let pending_topologies = schedule
                .lock()
                .unwrap()
                .prepare_cached(
                    "SELECT crate_key FROM temp.rust_schedule_targets WHERE pending=1
                    UNION SELECT crate_key FROM temp.rust_schedule_content_detached",
                )?
                .query_map([], |row| row.get::<_, Vec<u8>>(0))?
                .map(|key| crate_key_from_row(key?))
                .collect::<Result<Vec<_>>>()?;
            let no_pending: bool = schedule
                .lock()
                .unwrap()
                .prepare_cached(
                    "SELECT NOT EXISTS(SELECT 1 FROM temp.rust_schedule_targets WHERE pending=1)",
                )?
                .query_row([], |row| row.get(0))?;
            let publication_language = language.clone();
            let publication_snapshot = snapshot.clone();
            let statements = self.statement_counter();
            let retry_cancellation = cancellation.clone();
            summary_state = self.execute_selection_publication(move |conn| {
                let producer = publication_language.lock().unwrap();
                super::rust_unit_summaries::note_pending(conn, &pending_topologies)?;
                super::rust_unit_summaries::publish_ready_carried(
                    conn,
                    &publication_snapshot,
                    &mut summary_state,
                    &statements,
                    producer.as_ref(),
                    &retry_cancellation,
                )?;
                if !summary_state.report.cancelled
                    && no_pending
                    && summary_state.needs_topology.is_empty()
                {
                    summary_state.retry_unsettled(
                        conn,
                        &publication_snapshot,
                        producer.as_ref(),
                        &statements,
                        &retry_cancellation,
                    )?;
                }
                Ok::<_, StoreError>(summary_state)
            })?;
            if summary_state.report.cancelled {
                return Ok(ControlFlow::Continue(summary_state.report));
            }
            {
                let conn = schedule.lock().unwrap();
                // The shared verifier currently merges absent and failed witnesses.
                // Preserve that uncertainty without acquiring or checking again.
                force_exports.append(&mut summary_state.s1_replay_refusals);
                for key in std::mem::take(&mut summary_state.needs_topology) {
                    // An owner can become pending after the carried turn has
                    // inspected its proof. The new worker owns a fresh witness.
                    drop(summary_state.topology_reads.remove(&key));
                    if let Some(path) = carried_detached_paths.get(&key) {
                        conn.prepare_cached("INSERT OR IGNORE INTO temp.rust_schedule_content_detached VALUES(?1,?2)")?
                            .execute(params![key, path.to_str().expect("selected path is UTF-8")])?;
                    }
                    required_summary_products.insert(key);
                    conn.prepare_cached("DELETE FROM temp.rust_schedule_live WHERE crate_key=?1")?
                        .execute([key.as_slice()])?;
                    conn.prepare_cached("UPDATE temp.rust_schedule_targets SET reached=1,pending=1,admission_reason=CASE WHEN pending=1 THEN admission_reason ELSE 'proof_unknown' END WHERE crate_key=?1")?.execute([key.as_slice()])?;
                    conn.prepare_cached(
                        "INSERT OR IGNORE INTO temp.rust_schedule_reached VALUES(?1)",
                    )?
                    .execute([key.as_slice()])?;
                    conn.prepare_cached("INSERT OR IGNORE INTO temp.rust_schedule_pending_order(unit_id) SELECT unit_id FROM temp.rust_schedule_targets WHERE crate_key=?1")?.execute([key.as_slice()])?;
                }
            }
            let wave_count = {
                let conn = schedule.lock().unwrap();
                if conn.prepare_cached("SELECT NOT EXISTS(SELECT 1 FROM temp.rust_schedule_targets WHERE pending = 1)")?.query_row(
                    [],
                    |row| row.get::<_, bool>(0),
                )? {
                    break;
                }
                conn.execute_batch(
                    "DELETE FROM temp.rust_schedule_blocked; DELETE FROM temp.rust_schedule_wave;",
                )?;
                if from_revision.is_some() {
                    let source_conn = self.read_conn_for_workspace(&snapshots)?;
                    let source = source_conn.unchecked_transaction()?;
                    source.execute_batch(CREATE_PENDING_CRATES_SQL)?;
                    source
                        .prepare_cached("DELETE FROM temp.rust_crate_pending_keys")?
                        .execute([])?;
                    {
                        let mut query = conn.prepare_cached(
                            "SELECT targets.crate_key, leader.crate_key
                        FROM temp.rust_schedule_targets AS targets
                        JOIN temp.unit_schedule_components AS component USING(unit_id)
                        JOIN temp.rust_schedule_targets AS leader ON leader.unit_id = (
                            SELECT min(member.unit_id) FROM temp.unit_schedule_components AS member
                            WHERE member.component_id = component.component_id)
                        WHERE targets.pending = 1",
                        )?;
                        let mut rows = query.query([])?;
                        while let Some(row) = rows.next()? {
                            source
                                .prepare_cached(INSERT_PENDING_CRATE_SQL)?
                                .execute(params![
                                    row.get::<_, Vec<u8>>(0)?,
                                    row.get::<_, Vec<u8>>(1)?
                                ])?;
                        }
                        let mut blocked =
                            source.prepare_cached(SQL_RUST_CRATE_PENDING_ANCESTORS)?;
                        let rows = blocked.query_map(
                            params![
                                snapshot.workspace_id.as_str(),
                                snapshot.generation.0,
                                snapshot.revision,
                                derivation_identity()
                            ],
                            |row| row.get::<_, Vec<u8>>(0),
                        )?;
                        for key in rows {
                            conn.prepare_cached(
                                "INSERT INTO temp.rust_schedule_blocked VALUES(?1)",
                            )?
                            .execute([key?])?;
                        }
                    }
                    source.rollback()?;
                }
                let ready = conn.prepare_cached(RUST_READY_WAVE_SQL)?.execute([])?;
                if ready == 0 {
                    // Rust forces exactly one dependency-ready component once.
                    // Its members cannot consume each other's outputs.
                    let component: i64 = conn
                        .prepare_cached(RUST_FORCE_COMPONENT_SQL)?
                        .query_row([], |row| row.get(0))?;
                    conn.prepare_cached(
                        "INSERT INTO temp.rust_schedule_wave
                        SELECT targets.unit_id, 1 FROM temp.rust_schedule_targets AS targets
                        JOIN temp.unit_schedule_components AS component USING(unit_id)
                        WHERE targets.pending = 1 AND component.component_id = ?1",
                    )?
                    .execute([component])?;
                    let names = conn.prepare_cached("SELECT targets.crate_name || ':' || targets.target_kind
                        FROM temp.rust_schedule_wave AS wave JOIN temp.rust_schedule_targets AS targets USING(unit_id)
                        ORDER BY targets.unit_id")?.query_map([], |row| row.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                    let cyclic: bool = conn.prepare_cached("SELECT cyclic FROM temp.unit_schedule_components WHERE component_id = ?1 LIMIT 1")?.query_row( [component], |row| row.get(0))?;
                    if cyclic {
                        forced_cycles.push(names);
                    } else {
                        forced_unavailable.extend(names);
                    }
                }
                conn.execute_batch("DELETE FROM temp.rust_schedule_wave_order;
                    DELETE FROM temp.rust_schedule_outputs;
                    INSERT INTO temp.rust_schedule_wave_order(unit_id)
                    SELECT wave.unit_id FROM temp.rust_schedule_wave AS wave
                    JOIN temp.rust_schedule_pending_order AS pending USING(unit_id) ORDER BY pending.ordinal;")?;
                conn.prepare_cached("SELECT count(*) FROM temp.rust_schedule_wave")?
                    .query_row([], |row| row.get::<_, usize>(0))?
            };
            // Each worker loads one target and streams settled rows into its
            // own TEMP schema. Results stay private until the whole wave ends.
            let outcomes = Mutex::new(BTreeMap::new());
            let failures = install_on_dedicated_build_pool(|| {
                (1..=wave_count)
                    .into_par_iter()
                    .filter_map(|ordinal| {
                        carried_context.run(|| {
                            let derive =
                                || -> Result<()> {
                                    let (item, admission_reason) = {
                                        let conn = schedule.lock().unwrap();
                                        let (id, forced, reason) = conn
                                            .prepare_cached(WAVE_UNIT_SQL)?
                                            .query_row([ordinal as i64], |row| {
                                                Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?, row.get::<_, String>(2)?))
                                            })?;
                                        (read_staged_crate(&conn, id, forced)?, reason)
                                    };
                                    crate::profiling::note_with(|| format!(
                                        "rust_crates.admission unit={} name={} kind={} reason={admission_reason}",
                                        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&item.key),
                                        item.target.name, target_kind(item.target.kind)
                                    ));
                                    let derived = self.derive_rust_crate(
                                        &item,
                                        &snapshots,
                                        active,
                                        &epoch,
                                        Some(&schedule),
                                        &scheduled,
                                        force_exports.contains(&item.key),
                                        &naming,
                                        &selected_inputs,
                                        broad_targets
                                            .get(&item.target.manifest_path)
                                            .copied()
                                            .unwrap_or(false),
                                        manifest_partial_scopes
                                            .get(&item.target.manifest_path)
                                            .unwrap_or(&ManifestPartialScope::Global),
                                        &cancellation,
                                        request_budget,
                                        &module_walks,
                                        &request_connections,
                                        required_summary_products.contains(&item.key),
                                        non_rs_probe,
                                    )?;
                                    outcomes
                                        .lock()
                                        .unwrap()
                                        .insert(derived.key, derived.outcome);
                                    schedule.lock().unwrap().prepare_cached(
                                    "INSERT INTO temp.rust_schedule_outputs VALUES(?1,?2)"
                                )?.execute(
                                    params![
                                        derived.key.as_slice(),
                                        derived.topology_id
                                    ],
                                )?;
                                    Ok(())
                                };
                            derive().err()
                        })
                    })
                    .collect::<Vec<_>>()
            });
            derived_count += wave_count;
            if !failures.is_empty() {
                let non_cancelled: Vec<_> = failures
                    .into_iter()
                    .filter(|error| !error.is_cancelled())
                    .collect();
                if non_cancelled.is_empty() {
                    summary_state.report.cancelled = true;
                    return Ok(ControlFlow::Continue(summary_state.report));
                }
                let message = format!("crate derivation wave failed: {non_cancelled:?}");
                return Err(
                    if non_cancelled.iter().any(StoreError::is_stale_generation) {
                        StoreError::stale_generation(message)
                    } else {
                        StoreError::new(message)
                    },
                );
            }
            let conn = schedule.lock().unwrap();
            conn.execute_batch(
                "DELETE FROM temp.rust_schedule_moved;
                INSERT INTO temp.rust_schedule_live SELECT * FROM (
SELECT * FROM temp.rust_schedule_outputs
) WHERE true ON CONFLICT(crate_key) DO UPDATE SET topology_id=excluded.topology_id;",
            )?;
            let mut outcomes = outcomes.into_inner().unwrap();
            let outputs = conn.prepare_cached("SELECT outputs.crate_key,outputs.topology_id FROM temp.rust_schedule_outputs AS outputs
                JOIN temp.rust_schedule_targets AS targets USING(crate_key) ORDER BY targets.unit_id")?
                .query_map([], |row| Ok((row.get::<_, CrateKey>(0)?, row.get::<_, i64>(1)?)))?
                .map(|row| {
                    let (key, topology) = row?;
                    Ok((key, topology, outcomes.remove(&key).expect("wave output has an outcome")))
                }).collect::<rusqlite::Result<Vec<_>>>()?;
            assert!(
                outcomes.is_empty() && outputs.len() == wave_count,
                "wave handoff mismatches selected inventory: expected {wave_count} outputs, got {}, unselected keys {:?}",
                outputs.len(),
                outcomes.keys().collect::<Vec<_>>(),
            );
            let pending = conn
                .prepare_cached(
                    "SELECT crate_key FROM temp.rust_schedule_targets WHERE pending = 1",
                )?
                .query_map([], |row| row.get::<_, Vec<u8>>(0))?
                .map(|key| crate_key_from_row(key?))
                .collect::<Result<Vec<_>>>()?;
            let outputs = outputs
                .into_iter()
                .map(|(key, topology_id, outcome)| {
                    (
                        super::rust_unit_summaries::SummarySelection {
                            key,
                            topology_id,
                            detached_label: None,
                            selected_digest: None,
                        },
                        outcome,
                    )
                })
                .collect();
            let SummaryBarrier {
                state: next_state,
                moved,
                fresh_carried,
            } = self.publish_rust_summary_barrier(
                snapshot,
                summary_state,
                outputs,
                pending,
                language.clone(),
                cancellation.clone(),
            )?;
            summary_state = next_state;
            if summary_state.report.cancelled {
                return Ok(ControlFlow::Continue(summary_state.report));
            }
            for (key, reason) in moved {
                conn.prepare_cached("INSERT INTO temp.rust_schedule_moved VALUES(?1,?2)")?
                    .execute(params![key.as_slice(), reason])?;
            }
            conn.execute_batch("UPDATE temp.rust_schedule_targets SET pending = 0 WHERE unit_id IN (SELECT unit_id FROM temp.rust_schedule_wave);")?;
            if from_revision.is_some() {
                conn.execute_batch("INSERT OR IGNORE INTO temp.rust_schedule_content_selections
                    SELECT previous.crate_key,previous.topology_id FROM temp.rust_schedule_outputs outputs
                    JOIN temp.rust_schedule_previous previous USING(crate_key);")?;
                let changed = changed_s1_capture_authorities(&conn)?;
                let ContentConsumerVerification {
                    moved: content_consumers,
                    proofs: verified_carried,
                } = match fresh_carried
                    .expect("uncancelled barrier returns carried certificate")
                    .verify(&summary_state, |keys| {
                        self.reverify_rust_content_consumers(
                            &snapshots,
                            &conn,
                            &changed,
                            keys,
                            request_budget,
                            &cancellation,
                            &request_connections,
                        )
                    }) {
                    Ok(verified) => verified,
                    Err(error) if error.is_cancelled() => {
                        summary_state.report.cancelled = true;
                        return Ok(ControlFlow::Continue(summary_state.report));
                    }
                    Err(error) => return Err(error),
                };
                // Transfer only to still-unattempted carried owners. The read-only
                // verifier observed this pass's published wave selections. These
                // records are attempt-local; replay validates them again before
                // any ForeignReader consumption, without acquiring rows twice.
                let proof_snapshot = snapshot.clone();
                let proof_language = language.clone();
                let (next_state, needed_products) = self.execute_selection_publication(move |writer| {
                    let keys = verified_carried
                        .keys()
                        .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
                        .collect::<Vec<_>>();
                    let producer = proof_language.lock().unwrap();
                    let dependencies_current = super::rust_unit_summaries::currentness::CARRIED_SUMMARY_DEPENDENCIES_CURRENT_SQL;
                    let eligible = writer.prepare_cached(&format!(
                        "SELECT units.crate_key,({dependencies_current}) FROM temp.rust_unit_summary_units units
                        JOIN temp.rust_unit_summary_carried carried USING(unit_id)
                        JOIN main.rust_crate_topologies topology USING(topology_id)
                        WHERE units.attempted=0 AND units.pending=0
                          AND carried.topology_digest=topology.topology_digest
                          AND units.crate_key IN (SELECT unhex(value) FROM json_each(?9))"))?
                        .query_map(params![proof_snapshot.workspace_id.as_str(), "rust",proof_snapshot.generation.0,
                            rusqlite::types::Null,proof_snapshot.revision,
                            summary_state.producer_epoch.as_deref().expect("a prepared Rust owner has a producer epoch"),
                            producer.derivation_identity().as_slice(),producer.profile_digest().as_slice(),
                            serde_json::to_string(&keys).expect("verified keys serialize")],
                            |row| Ok((row.get::<_,[u8;32]>(0)?,row.get::<_,bool>(1)?)))?
                        .collect::<rusqlite::Result<BTreeMap<_,_>>>()?;
                    let mut needed_products = Vec::new();
                    for (key, reads) in verified_carried {
                        let Some(current) = eligible.get(&key) else {
                            continue;
                        };
                        if !*current {
                            // The worker's topology projection is current, but
                            // the summary consumes a changed or unsettled input.
                            // Preserve normal output-cutoff scheduling; if that
                            // scheduler needs the worker, acquire products on
                            // its FIRST handoff instead of forcing a second one.
                            needed_products.push(key);
                            continue;
                        }
                        // A later wave can select a new dependency topology while
                        // this owner is still carried. The verifier above checked
                        // these reads against that selection, so replace the stale
                        // attempt-local proof. Replay still validates before use.
                        use super::unit_summaries::RustTopologyWitness;
                        // Never replace a worker-owned publication attempt with
                        // a speculative carried proof, even if SQL scheduling
                        // eligibility is changed later.
                        assert!(
                            !matches!(
                                summary_state.topology_reads.get(&key),
                                Some(RustTopologyWitness::Produced(_))
                            ),
                            "a produced summary attempt cannot become carried: {key:?}"
                        );
                        summary_state.report.rust_carried_proof_owners.insert(key);
                        summary_state
                            .topology_reads
                            .insert(key, RustTopologyWitness::CarriedSummary(reads));
                    }
                    Ok::<_, StoreError>((summary_state, needed_products))
                })?;
                summary_state = next_state;
                required_summary_products.extend(needed_products);
                // Keep missing evidence distinct from failed evidence. B4's
                // sole read-only currentness projection can discharge the
                // former without inventing a second validity predicate here.
                for (key, reason) in content_consumers {
                    conn.prepare_cached(
                        "INSERT OR IGNORE INTO temp.rust_schedule_next(crate_key,admission_reason) VALUES(?1,?2)",
                    )?
                    .execute(params![key.as_slice(), reason])?;
                }
                // Unlike output-cutoff discovery, a unit already reached this
                // pass can have genuinely new consumed dense content. Settle it
                // again; identical selections above never fire discovery twice.
                admit_next_rust_units(&conn)?;
            }

            if from_revision.is_some() {
                // Changed or unknown summary outputs reach consumers. Expand reached
                // consumers to their components before removing carried rows.
                {
                    let source = self.read_conn_for_workspace(&snapshots)?;
                    let mut moved = conn.prepare_cached(
                        "SELECT crate_key,admission_reason FROM temp.rust_schedule_moved",
                    )?;
                    let mut keys = moved.query([])?;
                    while let Some(row) = keys.next()? {
                        let key: CrateKey = row.get(0)?;
                        let reason: String = row.get(1)?;
                        schedule_moved_dependents(&source, &conn, snapshot, &key, &reason)?;
                        conn.execute_batch("INSERT INTO temp.rust_schedule_next(crate_key)
                    SELECT * FROM (
SELECT peers.crate_key FROM temp.rust_schedule_next AS next
                    JOIN temp.rust_schedule_targets AS target USING(crate_key)
                    JOIN temp.unit_schedule_components AS component USING(unit_id)
                    JOIN temp.unit_schedule_components AS member ON member.component_id = component.component_id
                    JOIN temp.rust_schedule_targets AS peers ON peers.unit_id = member.unit_id
                    ORDER BY next.ordinal, peers.unit_id
) WHERE true ON CONFLICT DO NOTHING;
                    DELETE FROM temp.rust_schedule_next WHERE crate_key IN (SELECT crate_key FROM temp.rust_schedule_reached);
                    DELETE FROM temp.rust_schedule_live WHERE crate_key IN (SELECT crate_key FROM temp.rust_schedule_next);
                    UPDATE temp.rust_schedule_targets SET reached = 1, pending = 1,
                    admission_reason=(SELECT admission_reason FROM temp.rust_schedule_next next WHERE next.crate_key=rust_schedule_targets.crate_key)
                    WHERE crate_key IN (SELECT crate_key FROM temp.rust_schedule_next);
                    INSERT INTO temp.rust_schedule_reached SELECT crate_key FROM temp.rust_schedule_next;
                    INSERT INTO temp.rust_schedule_pending_order(unit_id)
                    SELECT * FROM (
SELECT targets.unit_id FROM temp.rust_schedule_next AS next
                    JOIN temp.rust_schedule_targets AS targets USING(crate_key) ORDER BY next.ordinal
) WHERE true ON CONFLICT DO NOTHING;
                    DELETE FROM temp.rust_schedule_next;")?;
                    }
                }
            }
        }
        drop(waves_timing);
        if summary_state.report.cancelled || cancellation.is_cancelled() {
            summary_state.report.cancelled = true;
            return Ok(ControlFlow::Continue(summary_state.report));
        }

        let mut detached_roots = Vec::new();
        let mut package_topologies_complete = true;
        {
            let schedule = schedule.lock().unwrap();
            let source = self.read_conn_for_workspace(&snapshots)?;
            // Carrying the identical topology also carries its exact previous
            // ownership claims. Re-read structured source rows only for changed
            // units or a missing prior projection, in this one statement.
            let live = schedule
                .prepare_cached(
                    "SELECT live.topology_id, previous.crate_key IS NOT NULL
                 FROM temp.rust_schedule_live live
                 LEFT JOIN temp.rust_schedule_previous previous
                   ON previous.crate_key=live.crate_key AND previous.topology_id=live.topology_id",
                )?
                .query_map([], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let selected = serde_json::to_string(&live).expect("topology identities serialize");
            let mut claims = source.prepare_cached(SQL_TARGET_MAP_CLAIMS)?;
            for row in claims.query_map(
                params![
                    selected,
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    from_revision.unwrap_or(snapshot.revision),
                    derivation_identity()
                ],
                |row| {
                    Ok((
                        row.get::<_, [u8; 32]>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, bool>(4)?,
                    ))
                },
            )? {
                let (key, kind, name, path, broad_complete) = row?;
                if kind == "detached" {
                    detached_roots.push((key, PathBuf::from(name)));
                } else {
                    package_topologies_complete &= broad_complete;
                    target_map
                        .claims
                        .entry(key)
                        .or_default()
                        .extend(path.map(PathBuf::from));
                }
            }
        }
        target_map.claimed_paths = target_map
            .claims
            .values()
            .flat_map(|paths| paths.iter().cloned())
            .collect();
        {
            let schedule = schedule.lock().unwrap();
            for (key, path) in &detached_roots {
                if target_map.suppresses_detached(path) {
                    schedule
                        .prepare_cached("DELETE FROM temp.rust_schedule_live WHERE crate_key=?1")?
                        .execute([key.as_slice()])?;
                }
            }
        }
        let detached_timing = crate::profiling::scope("rust_crates.reconcile.detached");
        // Seed previous placements of reached crates as well as new files: an
        // edit can leave a previously placed file detached without creating it.
        // Cargo placements also absorb carried detached roots. This cannot
        // cascade: retiring a detached topology adds no Cargo placements.
        let (mut detached_paths, retired_detached_keys) = {
            let conn = schedule.lock().unwrap();
            conn.prepare_cached("CREATE TEMP TABLE IF NOT EXISTS rust_schedule_paths(path TEXT PRIMARY KEY) WITHOUT ROWID")?.execute( [])?;
            conn.prepare_cached("DELETE FROM temp.rust_schedule_paths")?
                .execute([])?;
            if let Some(previous_revision) = from_revision
                && !repair_roster
            {
                let source = self.read_conn_for_workspace(&snapshots)?;
                target_map.reseed_released_admissions(
                    &source,
                    &conn,
                    snapshot,
                    previous_revision,
                    &paths,
                )?;
                let mut previous_claims = source.prepare_cached("SELECT DISTINCT claim.rel_path FROM rust_package_route_versions package JOIN rust_package_unavailable_targets target USING(route_set_id) JOIN rust_package_target_claims claim ON claim.route_set_id=target.route_set_id AND claim.unit_key=target.unit_key WHERE package.workspace_id=?1 AND package.generation=?2 AND package.valid_from<=?3 AND (package.valid_until IS NULL OR ?3<package.valid_until)")?;
                for path in previous_claims.query_map(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        previous_revision
                    ],
                    |row| row.get::<_, String>(0),
                )? {
                    let path = path?;
                    if !target_map.suppresses_detached(Path::new(&path)) {
                        conn.prepare_cached(
                            "INSERT OR IGNORE INTO temp.rust_schedule_paths VALUES(?1)",
                        )?
                        .execute([path])?;
                    }
                }
                // Created files may have no previous topology to seed them.
                for path in created.iter().chain(&unpublished_roots) {
                    conn.prepare_cached(
                        "INSERT OR IGNORE INTO temp.rust_schedule_paths VALUES(?1)",
                    )?
                    .execute([path])?;
                }
                let mut query = conn.prepare_cached(
                    "SELECT previous.summary_id FROM temp.rust_schedule_previous AS previous
                     JOIN temp.rust_schedule_reached USING(crate_key)",
                )?;
                for id in query.query_map([], |row| row.get::<_, i64>(0))? {
                    for path in source
                        .prepare_cached(PREVIOUS_MEMBER_PATHS_SQL)?
                        .query_map([id?], |row| row.get::<_, String>(0))?
                    {
                        conn.prepare_cached(
                            "INSERT OR IGNORE INTO temp.rust_schedule_paths VALUES(?1)",
                        )?
                        .execute([path?])?;
                    }
                }
            } else {
                for (path, _) in &paths {
                    conn.prepare_cached("INSERT INTO temp.rust_schedule_paths VALUES(?1)")?
                        .execute([path])?;
                }
            }
            let mut source = self.read_conn_for_workspace(&snapshots)?;
            conn.execute_batch(
                "CREATE TEMP TABLE rust_schedule_cargo_paths(path TEXT PRIMARY KEY) WITHOUT ROWID;",
            )?;
            let mut cargo = conn.prepare_cached(
                "SELECT topology_id FROM temp.rust_schedule_live
                 WHERE crate_key IN
                   (SELECT crate_key FROM temp.rust_schedule_targets WHERE reached = 1)",
            )?;
            for id in cargo.query_map([], |row| row.get::<_, i64>(0))? {
                for path in source
                    .prepare_cached(SQL_RUST_CRATE_MODULES_5)?
                    .query_map([id?], |row| row.get::<_, String>(0))?
                {
                    conn.prepare_cached(
                        "INSERT OR IGNORE INTO temp.rust_schedule_cargo_paths VALUES(?1)",
                    )?
                    .execute([path?])?;
                }
            }
            // Look up detached roots by the placed paths, so the cost follows
            // the reached crates rather than every live crate.
            let previous = WorkspaceSnapshotId {
                revision: from_revision.unwrap_or(snapshot.revision),
                ..snapshot.clone()
            };
            let previous_snapshots = WorkspaceSnapshots::from_iter([("rust".into(), previous)]);
            self.select_workspace_snapshots(&mut source, &previous_snapshots)?;
            let mut absorbed = Vec::new();
            let mut placed =
                conn.prepare_cached("SELECT path FROM temp.rust_schedule_cargo_paths")?;
            for path in placed.query_map([], |row| row.get::<_, String>(0))? {
                for id in source
                    .prepare_cached(SELECTED_DETACHED_AT_PATH_SQL)?
                    .query_map(
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.get(),
                            path?,
                            derivation_identity()
                        ],
                        |row| row.get::<_, i64>(0),
                    )?
                {
                    absorbed.push(id?);
                }
            }
            if !absorbed.is_empty() {
                conn.prepare_cached(
                    "DELETE FROM temp.rust_schedule_live
                     WHERE topology_id IN (SELECT value FROM json_each(?1))",
                )?
                .execute([serde_json::to_string(&absorbed).expect("topology ids serialize")])?;
            }
            let mut retired_detached_keys = if carried_detached_keys.is_empty() {
                Vec::new()
            } else {
                let staged: Vec<String> = carried_detached_keys
                    .iter()
                    .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
                    .collect();
                conn.prepare_cached(
                    "SELECT unhex(value) FROM json_each(?1)
                     WHERE NOT EXISTS (
                       SELECT 1 FROM temp.rust_schedule_live WHERE crate_key = unhex(value)
                     )",
                )?
                .query_map(
                    [serde_json::to_string(&staged).expect("carried detached keys serialize")],
                    |row| row.get::<_, Vec<u8>>(0),
                )?
                .map(|row| crate_key_from_row(row?))
                .collect::<Result<Vec<_>>>()?
            };
            self.select_workspace_snapshots(&mut source, &snapshots)?;
            let mut query = conn.prepare_cached("SELECT live.crate_key,live.topology_id,
                EXISTS(SELECT 1 FROM temp.rust_schedule_reached reached WHERE reached.crate_key=live.crate_key),
                CASE WHEN ?1 THEN EXISTS(SELECT 1 FROM temp.rust_schedule_targets target WHERE target.crate_key=live.crate_key) ELSE 0 END
                FROM temp.rust_schedule_live live")?;
            let has_recipe_repairs = !detached_recipe_repairs.is_empty();
            for row in query.query_map([has_recipe_repairs], |row| {
                Ok((
                    row.get::<_, [u8; 32]>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, bool>(2)?,
                    row.get::<_, bool>(3)?,
                ))
            })? {
                let (key, id, produced_here, cargo) = row?;
                let paths = if produced_here {
                    // Own worker products are still the producer's staging input
                    // until M6c-1 relocates them. A missing publication cannot
                    // authorize reading another unit's topology payload.
                    source
                        .prepare_cached(SQL_RUST_CRATE_MODULES_5)?
                        .query_map([id], |row| row.get::<_, String>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?
                } else {
                    source
                        .prepare_cached(SELECTED_MEMBER_PATHS_SQL)?
                        .query_map(
                            params![
                                snapshot.workspace_id.as_str(),
                                snapshot.generation.get(),
                                key.as_slice(),
                                derivation_identity()
                            ],
                            |row| row.get::<_, String>(0),
                        )?
                        .collect::<rusqlite::Result<Vec<_>>>()?
                };
                for path in paths {
                    // Full discovery can publish this root alongside a detached
                    // parent that includes it. Only Cargo placement absorbs it.
                    if cargo {
                        if let Some(key) = detached_recipe_repairs.remove(&path) {
                            retired_detached_keys.push(key);
                        }
                    } else if detached_recipe_repairs.contains_key(&path) {
                        continue;
                    }
                    conn.prepare_cached("DELETE FROM temp.rust_schedule_paths WHERE path = ?1")?
                        .execute([path])?;
                }
            }
            // Recovery revisits an already selected detached root, even when
            // another detached topology also places its file. Cargo ownership
            // and selected file presence are still checked by the detached walk.
            conn.execute_batch(
                "INSERT OR IGNORE INTO temp.rust_schedule_paths
                SELECT path FROM temp.rust_schedule_content_detached;",
            )?;
            let detached_paths = conn
                .prepare_cached("SELECT path FROM temp.rust_schedule_paths ORDER BY path")?
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            (detached_paths, retired_detached_keys)
        };
        if !retired_detached_keys.is_empty() {
            // Carried detached units that left temp.rust_schedule_live -- whether
            // suppressed, absorbed by Cargo, routed by content verification, or
            // deferred via needs_topology for summary/frontier recovery -- must
            // have their initially staged feature rows and summary staging entries
            // retired before the detached pass runs. Paths that stay detached are
            // restaged and re-attached when derived below; absorbed, suppressed,
            // or deleted roots leave no stale entry behind so the summary
            // finalizer closes versions that no longer own a unit.
            for key in &retired_detached_keys {
                summary_state.retire_carried_topology_witness(key);
            }
            let keys = serde_json::to_string(
                &retired_detached_keys
                    .iter()
                    .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
                    .collect::<Vec<_>>(),
            )
            .expect("unit keys serialize");
            self.execute_selection_publication(move |conn| {
                for table in [
                    "rust_discovery_feature_packages",
                    "rust_discovery_features",
                    "rust_summary_walk_inputs",
                    "rust_summary_probe_inputs",
                    "rust_summary_expected_reads",
                    "rust_unit_summary_proven_owners",
                    "rust_unit_summary_dirty",
                ]
                .into_iter()
                .chain(super::rust_unit_summaries::walk_receipt::STAGING_TABLES)
                {
                    conn.prepare_cached(&format!(
                        "DELETE FROM temp.{table} WHERE unit_key IN (SELECT unhex(value) FROM json_each(?1))"
                    ))?
                    .execute([&keys])?;
                }
                conn.prepare_cached(
                    "DELETE FROM temp.rust_unit_summary_proven_reads
                     WHERE owner IN (SELECT unhex(value) FROM json_each(?1))",
                )?
                .execute([&keys])?;
                conn.prepare_cached(
                    "DELETE FROM temp.unit_summary_edges
                     WHERE unit_id IN (
                       SELECT unit_id FROM temp.rust_unit_summary_units
                       WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1))
                     )
                        OR dependency_unit_id IN (
                       SELECT unit_id FROM temp.rust_unit_summary_units
                       WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1))
                     )",
                )?
                .execute([&keys])?;
                for table in [
                    "unit_summary_order",
                    "unit_summary_work",
                    "unit_summary_candidates",
                    "unit_summary_reads",
                    "unit_summary_fixpoint",
                    "rust_unit_summary_carried",
                    "rust_unit_summary_proven_reuse",
                    "rust_unit_summary_reuse_blocked",
                    "rust_unit_summary_reuse_candidates",
                ] {
                    conn.prepare_cached(&format!(
                        "DELETE FROM temp.{table}
                         WHERE unit_id IN (
                           SELECT unit_id FROM temp.rust_unit_summary_units
                           WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1))
                         )"
                    ))?
                    .execute([&keys])?;
                }
                conn.prepare_cached(
                    "DELETE FROM temp.rust_unit_summary_units
                     WHERE crate_key IN (SELECT unhex(value) FROM json_each(?1))",
                )?
                .execute([&keys])?;
                Ok::<_, StoreError>(())
            })?;
        }
        // Finish discovery of detached units after Cargo claims are known.
        // Include both carried roots and new roots before deriving any of them.
        detached_paths.retain(|path| {
            !target_map.suppresses_detached(Path::new(path))
                && paths
                    .binary_search_by(|(selected, _)| selected.cmp(path))
                    .is_ok()
        });
        let detached_keys = {
            let candidates: HashSet<_> = detached_roots.into_iter().map(|(key, _)| key).collect();
            let schedule = schedule.lock().unwrap();
            let mut keys =
                schedule.prepare_cached("SELECT crate_key FROM temp.rust_schedule_live")?;
            let mut detached = BTreeSet::new();
            for key in keys.query_map([], |row| row.get::<_, CrateKey>(0))? {
                let key = key?;
                if candidates.contains(&key) {
                    detached.insert(key);
                }
            }
            detached.extend(detached_paths.iter().map(|path| {
                crate_key_for_target(Path::new(path), RustCallerTargetKind::Detached, path)
            }));
            detached
        };
        self.publish_manifest_bindings(snapshot, Some(active), move || {
            Ok((ManifestBindingRoster::Detached(detached_keys), ()))
        })?;
        let mut detached_outputs = Vec::new();
        let mut attested_detached = BTreeMap::new();
        let mut derive_detached = |item: &PreparedCrate, force_export, require_summary_products| {
            // A detached unit has one target and no manifest.
            let detached_scope = rust_manifest_partial_scope(
                None,
                &item.target.root_path,
                &manifest_map,
                &failed_manifests,
            );
            let result = self.derive_rust_crate(
                item,
                &snapshots,
                active,
                &epoch,
                None,
                &HashSet::new(),
                force_export,
                &naming,
                &selected_inputs,
                true,
                &detached_scope,
                &cancellation,
                request_budget,
                &module_walks,
                &request_connections,
                require_summary_products,
                non_rs_probe,
            )?;
            derived_count += 1;
            schedule
                .lock()
                .unwrap()
                .prepare_cached("INSERT INTO temp.rust_schedule_live(crate_key,topology_id) VALUES(?1,?2) ON CONFLICT(crate_key) DO UPDATE SET topology_id=excluded.topology_id")?
                .execute(params![
                    result.key.as_slice(),
                    result.topology_id
                ])?;
            Ok::<_, StoreError>((
                super::rust_unit_summaries::SummarySelection {
                    key: result.key,
                    topology_id: result.topology_id,
                    detached_label: Some(format!("{} [detached]", item.target.name)),
                    selected_digest: None,
                },
                result.outcome,
            ))
        };

        let unavailable_manifests = inventory_errors
            .iter()
            .filter(|error| {
                matches!(
                    error.category,
                    CargoInventoryErrorCategory::ManifestSyntax
                        | CargoInventoryErrorCategory::ManifestSemantics
                        | CargoInventoryErrorCategory::MissingSource
                )
            })
            .map(|error| (error.path.clone(), error.diagnostic.clone()))
            .collect();
        // Reuse the same detached input construction for an ordinary reached
        // root and for a summary-only regeneration after frontier reuse.
        let prepare_detached = |path: &str| -> Result<PreparedCrate> {
            let root_path = PathBuf::from(path);
            // Detached files use the selected broad root profile. Their
            // source directory is not a separately acquired Cargo build owner.
            let configuration_directory = detached_configuration_directory();
            let cfg_atoms = configuration.cfg_atoms(&configuration_directory);
            let extern_prelude_open = configuration.has_extern_flags(&configuration_directory);
            let compile = configuration.compile_context(&configuration_directory);
            let (edition, edition_error) =
                match brokk_bifrost_rust::selected_context::rust_detached_edition(
                    &root_path,
                    &manifest_map,
                    &unavailable_manifests,
                    &mut |_| true,
                ) {
                    Ok(brokk_bifrost_rust::selected_context::RustSelectedBuildOutcome::Ready(
                        edition,
                    )) => (edition, None),
                    Ok(brokk_bifrost_rust::selected_context::RustSelectedBuildOutcome::Stopped) => {
                        unreachable!("progress is always live")
                    }
                    Err(cause) => {
                        // The edition is unknown: inventory_error and
                        // inventory_complete=false record that fact. The NOT NULL
                        // column still needs a value. Readers that do not gate on
                        // completeness (prelude, derives, edition helpers) can still
                        // publish edition-dependent results; #12943 adds the unit
                        // Unavailable carrier that prevents that publication.
                        (
                            brokk_bifrost_rust::selected_context::DETACHED_DEFAULT_EDITION,
                            Some(cause),
                        )
                    }
                };
            let target = RustCrateTarget {
                root_unavailable: None,
                manifest_path: root_path.clone(),
                root_path: root_path.clone(),
                kind: RustCallerTargetKind::Detached,
                name: path.to_owned(),
                edition,
                cfg_atoms,
                features: BTreeSet::new(),
                features_complete: true,
                feature_projection: Vec::new(),
                configuration_directory,
                compile,
                dependencies: Vec::new(),
                dropped_dev_dependencies: Vec::new(),
                inventory_complete: edition_error.is_none(),
                inventory_error: edition_error.clone(),
                extern_prelude_open,
            };
            Ok(PreparedCrate {
                key: crate_key(&target),
                manifest_version: None,
                inventory_error: {
                    let errors: Vec<_> = edition_error
                        .into_iter()
                        .chain(
                            inventory_errors
                                .iter()
                                .filter(|error| {
                                    error.affects_detached(&target.root_path, &manifest_paths)
                                })
                                .map(|error| {
                                    format!("{}: {}", error.path.display(), error.diagnostic)
                                }),
                        )
                        .collect();
                    (!errors.is_empty()).then(|| format!("{errors:?}"))
                },
                dependencies: Vec::new(),
                forced: false,
                target,
            })
        };
        for path in detached_paths {
            if cancellation.is_cancelled() {
                summary_state.report.cancelled = true;
                break;
            }
            if target_map.suppresses_detached(Path::new(&path)) {
                continue;
            }
            // A deleted reached root has no topology to derive.
            if paths
                .binary_search_by(|(selected, _)| selected.cmp(&path))
                .is_err()
            {
                continue;
            }
            let item = prepare_detached(&path)?;
            self.stage_rust_feature_rows(vec![(item.key, item.target.clone())])?;
            match derive_detached(&item, false, required_summary_products.contains(&item.key)) {
                Ok(output) => {
                    if matches!(output.1, S1WaveOutcome::Attested(_)) {
                        attested_detached.insert(output.0.key, item);
                    }
                    detached_outputs.push(output);
                }
                Err(error) if error.is_cancelled() => {
                    summary_state.report.cancelled = true;
                    return Ok(ControlFlow::Continue(summary_state.report));
                }
                Err(error) => return Err(error),
            }
        }
        drop(detached_timing);
        if summary_state.report.cancelled || cancellation.is_cancelled() {
            summary_state.report.cancelled = true;
            return Ok(ControlFlow::Continue(summary_state.report));
        }

        let close_timing = crate::profiling::scope("rust_crates.reconcile.close_versions");
        let summary_snapshot = snapshot.clone();
        let snapshot = snapshot.clone();
        {
            let conn = schedule.lock().unwrap();
            let source = self.read_conn_for_workspace(&snapshots)?;
            let mut query = source.prepare_cached(SQL_RUST_CRATE_VERSIONS_6)?;
            for row in query.query_map(
                params![snapshot.workspace_id.as_str(), snapshot.generation.0],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?)),
            )? {
                let (key, opened) = row?;
                if !conn
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM temp.rust_schedule_live WHERE crate_key = ?1)",
                    )?
                    .query_row([&key], |row| row.get::<_, bool>(0))?
                {
                    conn.prepare_cached("INSERT INTO temp.rust_schedule_retire VALUES(?1,?2)")?
                        .execute(params![key, opened])?;
                }
            }
        }
        if !detached_outputs.is_empty() {
            summary_state = self
                .publish_rust_summary_barrier(
                    &summary_snapshot,
                    summary_state,
                    detached_outputs,
                    Vec::new(),
                    language.clone(),
                    cancellation.clone(),
                )?
                .state;
        }
        if summary_state.report.cancelled || cancellation.is_cancelled() {
            summary_state.report.cancelled = true;
            return Ok(ControlFlow::Continue(summary_state.report));
        }
        // Detached units run after the Cargo scheduler. Retry their rejected
        // attestations once here with the exporter forced, so this turn can
        // only supply a fresh topology witness to the barrier.
        let mut detached_retries = Vec::new();
        for key in std::mem::take(&mut summary_state.s1_replay_refusals) {
            assert!(summary_state.needs_topology.remove(&key));
            let item = attested_detached
                .remove(&key)
                .expect("a detached S1 refusal belongs to an attested detached attempt");
            match derive_detached(&item, true, false) {
                Ok(output) => detached_retries.push(output),
                Err(error) if error.is_cancelled() => {
                    summary_state.report.cancelled = true;
                    return Ok(ControlFlow::Continue(summary_state.report));
                }
                Err(error) => return Err(error),
            }
        }
        if !detached_retries.is_empty() {
            summary_state = self
                .publish_rust_summary_barrier(
                    &summary_snapshot,
                    summary_state,
                    detached_retries,
                    Vec::new(),
                    language.clone(),
                    cancellation.clone(),
                )?
                .state;
        }
        if summary_state.report.cancelled || cancellation.is_cancelled() {
            summary_state.report.cancelled = true;
            return Ok(ControlFlow::Continue(summary_state.report));
        }
        loop {
            let carried_cancellation = cancellation.clone();
            let carried_snapshot = summary_snapshot.clone();
            let statements = self.statement_counter();
            let publication_language = language.clone();
            summary_state = self.execute_selection_publication(move |conn| {
                let _trace = super::unit_summaries::StatementCount::register(conn, &statements);
                summary_state.report.units = conn
                    .prepare_cached("SELECT count(*) FROM temp.unit_summary_order")?
                    .query_row([], |row| row.get(0))?;
                super::rust_unit_summaries::publish_ready_carried(
                    conn,
                    &carried_snapshot,
                    &mut summary_state,
                    &statements,
                    publication_language.lock().unwrap().as_ref(),
                    &carried_cancellation,
                )?;
                if summary_state.needs_topology.is_empty() {
                    summary_state.retry_unsettled(
                        conn,
                        &carried_snapshot,
                        publication_language.lock().unwrap().as_ref(),
                        &statements,
                        &carried_cancellation,
                    )?;
                }
                Ok::<_, StoreError>(summary_state)
            })?;
            if summary_state.report.cancelled || cancellation.is_cancelled() {
                summary_state.report.cancelled = true;
                return Ok(ControlFlow::Continue(summary_state.report));
            }
            // Detached roots are first discovered after the Cargo retry loop
            // on a full reconcile. A verified topology is not a staged product:
            // give a summary-only miss its ordinary worker derivation here.
            if summary_state.needs_topology.is_empty() {
                break;
            }
            let source = self.read_conn_for_workspace(&snapshots)?;
            let mut retry_outputs = Vec::new();
            let deferred = std::mem::take(&mut summary_state.needs_topology);
            for key in deferred {
                let detached_path: Option<String> = source
                    .prepare_cached(
                        "SELECT topology.crate_name FROM rust_crate_versions version
                     JOIN rust_crate_topologies topology USING(topology_id)
                     WHERE version.workspace_id=?1 AND version.generation=?2
                       AND version.crate_key=?3 AND version.valid_from<=?4
                       AND (version.valid_until IS NULL OR ?4<version.valid_until)
                       AND topology.target_kind='detached'",
                    )?
                    .query_row(
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.get(),
                            key.as_slice(),
                            snapshot.revision
                        ],
                        |row| row.get(0),
                    )
                    .optional()?;
                let Some(path) = detached_path else {
                    // A late Cargo deferral remains unavailable through the
                    // existing owner failure; it is not a detached fallback.
                    summary_state.needs_topology.insert(key);
                    continue;
                };
                if cancellation.is_cancelled() {
                    summary_state.report.cancelled = true;
                    break;
                }
                let item = prepare_detached(&path)?;
                assert_eq!(
                    item.key, key,
                    "detached regeneration keeps its logical owner"
                );
                // The first detached attempt (or carried inventory setup)
                // already staged this pass's discovery projection. A summary
                // producer miss changes no discovery input; retain that exact
                // projection rather than inserting its unit key a second time.
                match derive_detached(&item, false, true) {
                    Ok(output) => retry_outputs.push(output),
                    Err(error) if error.is_cancelled() => {
                        summary_state.report.cancelled = true;
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            if retry_outputs.is_empty() || summary_state.report.cancelled {
                break;
            }
            let SummaryBarrier {
                state: next_state,
                fresh_carried,
                ..
            } = self.publish_rust_summary_barrier(
                &summary_snapshot,
                summary_state,
                retry_outputs,
                Vec::new(),
                language.clone(),
                cancellation.clone(),
            )?;
            summary_state = next_state;
            // As at M5's initial detached barrier, no content verification
            // follows this detached-only drain. If that phase is added later,
            // it must consume the certificate before any further publication.
            let _expired_without_content_verification = fresh_carried;
        }
        // A cancelled retry leaves units unsettled. finish_pass would close
        // them, retiring live summaries the pass never replaced, so return the
        // cancelled report first, as the initial detached loop does.
        if summary_state.report.cancelled || cancellation.is_cancelled() {
            summary_state.report.cancelled = true;
            return Ok(ControlFlow::Continue(summary_state.report));
        }
        let statements = self.statement_counter();
        let publication_language = language.clone();
        let finish_cancellation = cancellation.clone();
        let mut report = self.execute_selection_publication(move |conn| {
            let _trace = super::unit_summaries::StatementCount::register(conn, &statements);
            summary_state.report.units = conn
                .prepare_cached("SELECT count(*) FROM temp.unit_summary_order")?
                .query_row([], |row| row.get(0))?;
            let producer = publication_language.lock().unwrap();
            super::rust_unit_summaries::publish_ready_carried(
                conn,
                &summary_snapshot,
                &mut summary_state,
                &statements,
                producer.as_ref(),
                &finish_cancellation,
            )?;
            if summary_state.report.cancelled || finish_cancellation.is_cancelled() {
                summary_state.report.cancelled = true;
                return Ok::<_, StoreError>(summary_state.report);
            }
            super::unit_summaries::settle_pass(
                conn,
                &mut summary_state,
                &summary_snapshot,
                producer.as_ref(),
                &finish_cancellation,
                &statements,
            )?;
            summary_state.report.cancelled =
                summary_state.report.cancelled || finish_cancellation.is_cancelled();
            if !summary_state.report.cancelled && !summary_state.needs_topology.is_empty() {
                return Err(StoreError::corrupt(format!(
                    "Rust topology owner finished with deferred units: {:?}",
                    summary_state.needs_topology
                )));
            }
            Ok::<_, StoreError>(summary_state.report)
        })?;
        // Only a fully completed pass may certify its live set. Per-unit
        // publications are sealed independently and survive an aborted pass;
        // retirement and the revision/feature certificates must wait for retry.
        if report.cancelled || cancellation.is_cancelled() {
            report.cancelled = true;
            return Ok(ControlFlow::Continue(report));
        }
        let (package_inputs, roster_complete) = {
            let selected = self.read_conn_for_workspace(&snapshots)?;
            let source = selected.unchecked_transaction()?;
            active.require_current(&source, &snapshot)?;
            target_map.finish_inputs(
                &schedule.lock().unwrap(),
                &source,
                &snapshot,
                &paths,
                walk_inputs,
                &witnesses,
            )?
        };
        let route_inputs_complete = discovery_inputs_complete
            && roster_complete
            && package_topologies_complete
            && walks_complete
            && inventory_errors.is_empty();
        let live_count: usize = schedule
            .lock()
            .unwrap()
            .prepare_cached("SELECT count(*) FROM temp.rust_schedule_live")?
            .query_row([], |row| row.get(0))?;
        let live_feature_keys: String = schedule
            .lock()
            .unwrap()
            .prepare_cached("SELECT json_group_array(hex(crate_key)) FROM temp.rust_schedule_live")?
            .query_row([], |row| row.get(0))?;
        #[cfg(any(test, feature = "test-support"))]
        let counter = self.crate_statement_counter.lock().unwrap().clone();
        #[cfg(any(test, feature = "test-support"))]
        let feature_counter = self
            .feature_publication_statement_counter
            .lock()
            .unwrap()
            .clone();
        #[cfg(any(test, feature = "test-support"))]
        let publication_memory = request_budget.rust_staged_memory.clone();
        let statements = self.statement_counter();
        #[cfg(test)]
        {
            use super::workspace_inputs::projection_incarnation_tests::{
                PublicationBoundary, before_crate_publication, check_route_publication_failure,
            };
            before_crate_publication(PublicationBoundary::Routes);
            check_route_publication_failure()?;
        }
        let report = self.execute_rust_claim_publication(move |conn| {
            if cancellation.is_cancelled() {
                report.cancelled = true;
                return Ok(report);
            }
            let language = language.lock().unwrap();
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            active.require_current(&tx, &snapshot)?;
            let retirements = {
                let _trace = super::unit_summaries::StatementCount::register(&tx, &statements);
                super::unit_summaries::retire_unsettled(&tx, &snapshot, language.as_ref(), &report)?
            };
            let _owner = super::sealed_families::Scope::new(
                &tx,
                super::sealed_families::Owner::CrateTopology,
            );
            // Prune discovery inputs only after every wave has settled. One
            // set-based delete per family removes unreached inventory targets
            // without discarding a peer that became pending in a later wave.
            for table in ["rust_discovery_feature_packages", "rust_discovery_features"] {
                tx.prepare_cached(&format!(
                    "DELETE FROM temp.{table} WHERE unit_key NOT IN (SELECT unhex(value) FROM json_each(?1))"
                ))?.execute([&live_feature_keys])?;
            }
            #[cfg(debug_assertions)]
            {
                let orphans: Vec<Vec<u8>> = tx
                    .prepare_cached(
                        "/* debug-only */ SELECT unit_key FROM temp.rust_discovery_features
                    WHERE unit_key NOT IN (SELECT unhex(value) FROM json_each(?1))",
                    )?
                    .query_map(
                        [&live_feature_keys],
                        |row| row.get(0),
                    )?
                    .collect::<rusqlite::Result<_>>()?;
                debug_assert!(
                    orphans.is_empty(),
                    "retired feature units remain staged: {orphans:?}"
                );
            }
            #[cfg(any(test, feature = "test-support"))]
            let trace = StatementTrace::with_memory(
                &tx,
                counter,
                Some(publication_memory.clone()),
            );
            let schedule = schedule.into_inner().unwrap();
            {
                let mut query = schedule
                    .prepare_cached("SELECT crate_key,opened FROM temp.rust_schedule_retire")?;
                for row in query.query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
                })? {
                    let (key, opened) = row?;
                    end_open_crate_version(&tx, &snapshot, &key, opened)?;
                }
            }
            if !package_routes::topology_set_matches(&tx, &snapshot, &schedule)? {
                return Err(package_routes::PublicationBase::stale(&snapshot));
            }
            route_publication.advance(&tx, &snapshot, active)?;
            target_map.publish(&tx, &snapshot, &package_inputs, &paths, &witnesses)?;
            package_routes::finish_publication(&tx, &snapshot, route_inputs_complete)?;
            active.clear(&tx, &snapshot)?;
            #[cfg(debug_assertions)]
            {
                let scheduled = schedule
                    .prepare_cached(
                        "/* debug-only */ SELECT crate_key FROM temp.rust_schedule_unavailable",
                    )?
                    .query_map([], |row| row.get::<_, [u8; 32]>(0))?
                    .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                let published = tx
                    .prepare_cached(
                        "/* debug-only */ SELECT target.unit_key FROM rust_package_route_versions package
                     JOIN rust_package_unavailable_targets target USING(route_set_id)
                     WHERE package.workspace_id=?1 AND package.generation=?2
                       AND package.valid_from<=?3
                       AND (package.valid_until IS NULL OR ?3<package.valid_until)",
                    )?
                    .query_map(
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.0,
                            snapshot.revision
                        ],
                        |row| row.get::<_, [u8; 32]>(0),
                    )?
                    .collect::<rusqlite::Result<BTreeSet<_>>>()?;
                debug_assert_eq!(
                    scheduled, published,
                    "scheduled unavailable targets equal the atomically published carrier"
                );
            }
            let staged_features = super::rust_feature_projections::staged_rows(&tx)?;
            #[cfg(any(test, feature = "test-support"))]
            // The outer pass trace already names these statements in the
            // request totals; this one only feeds the feature counter.
            let feature_trace = StatementTrace::with_memory(&tx, feature_counter, None);
            super::rust_feature_projections::publish(
                &tx,
                &snapshot,
                &feature_input_digest,
                &staged_features,
            )?;

            #[cfg(any(test, feature = "test-support"))]
            drop(feature_trace);
            #[cfg(any(test, feature = "test-support"))]
            drop(trace);
            #[cfg(any(test, debug_assertions, feature = "test-support"))]
            drop(_owner);
            super::rust_placement_root_routes::publish(
                &tx, &snapshot, placement_incarnation, &cancellation,
            )?;
            if cancellation.is_cancelled() {
                report.cancelled = true;
                return Ok(report);
            }
            tx.commit()?;
            retirements.record(&mut report);
            let _trace = super::unit_summaries::StatementCount::register(conn, &statements);
            super::unit_summaries::finish_report(conn, &snapshot, language.as_ref(), report)
        })?;
        if report.cancelled {
            return Ok(ControlFlow::Continue(report));
        }
        drop(close_timing);
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.reconcile: {:.1} ms, scope {scope_kind}, {} crates, {} derived, \
                 forced_cycles={forced_cycles:?}, forced_unavailable={forced_unavailable:?}",
                started.elapsed().as_secs_f64() * 1000.0,
                live_count,
                derived_count
            )
        });
        // The outer request owns its caches until final cleanup. Time the
        // large local module-walk release here, before returning to that job.
        let drop_timing = crate::profiling::scope("rust_crates.reconcile.drop_locals");
        drop(module_walks);
        drop(drop_timing);
        Ok(ControlFlow::Continue(report))
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_rust_summary_barrier(
        &self,
        snapshot: &WorkspaceSnapshotId,
        mut state: super::unit_summaries::UnitSummaryPassState,
        outputs: Vec<(super::rust_unit_summaries::SummarySelection, S1WaveOutcome)>,
        pending: Vec<CrateKey>,
        publication_language: SummaryLanguage,
        cancellation: crate::CancellationToken,
    ) -> Result<SummaryBarrier> {
        #[cfg(feature = "test-support")]
        if let Some(observe) = BEFORE_SUMMARY_WAVE.with(|slot| slot.borrow_mut().take()) {
            observe(self, snapshot);
        }
        #[cfg(test)]
        super::workspace_inputs::projection_incarnation_tests::before_crate_publication(
            super::workspace_inputs::projection_incarnation_tests::PublicationBoundary::SummaryStaged,
        );
        let snapshot = snapshot.clone();
        let statements = self.statement_counter();
        self.execute_selection_publication(move |conn| {
            state.fence.require_current(conn, &snapshot)
                .map_err(|error| error.context("Rust summary wave"))?;
            let _trace = super::unit_summaries::StatementCount::register(conn, &statements);
            // Capture before any publication: a carried validation or a same-revision
            // replacement can remove the version consumers previously observed.
            let producer = publication_language.lock().unwrap();
            let language = producer.as_ref();
            // #11187: canonical foreign captures contain only symbolic rows.
            // Their interface digest now covers every dependency input to the
            // topology key, so coordinate-only output changes stop here.
            let topologies: Vec<i64> = outputs
                .iter()
                .map(|(selection, _)| selection.topology_id)
                .collect();
            let mut previous = Vec::with_capacity(outputs.len());
            let mut owners = BTreeSet::new();
            for (selection, _) in &outputs {
                let key = selection.key;
                assert!(owners.insert(key), "one topology output per owner: {key:?}");
                state.retire_carried_topology_witness(&key);
                let output = match state.report.interface_touched.get(&key) {
                    Some(output) => output.clone(),
                    None => {
                        super::unit_summaries::live_unit_interface(conn, &snapshot, language, &key)?
                    }
                };
                previous.push((key, output));
            }
            let mut attestations = BTreeMap::new();
            // Attested hits whose summary lost its receipt, by attested summary.
            let mut backfills = BTreeMap::new();
            let mut wave_topology_reads = HashMap::new();
            let mut all_topologies = Vec::with_capacity(outputs.len());
            let mut selections = Vec::with_capacity(outputs.len());
            for (selection, outcome) in outputs {
                use super::unit_summaries::RustTopologyWitness;
                let unit = selection.key;
                all_topologies.push(selection.topology_id);
                selections.push(selection);
                let reads = match outcome {
                    S1WaveOutcome::Attested(hit) => {
                        if hit.receipt_absent {
                            backfills.insert(unit, hit.interior.summary_id);
                        }
                        attestations.insert(unit, hit.interior);
                        RustTopologyWitness::S1Verified(hit.reads)
                    }
                    S1WaveOutcome::Refused(reason, reads) => {
                        crate::profiling::note_with(|| {
                            format!("rust_crates.s1_reuse_refused unit={unit:?} reason={reason:?}")
                        });
                        #[cfg(any(test, feature = "test-support"))]
                        if let Some(budget) = &state.witness_budget {
                            budget.rust_s1_events.lock().unwrap().push(S1Event::Refused(unit));
                        }
                        RustTopologyWitness::Produced(reads)
                    }
                    S1WaveOutcome::VerifiedLegacyTopology(reads) => {
                        crate::profiling::note_with(|| {
                            format!("rust_crates.s1_legacy_topology_verified unit={unit:?}")
                        });
                        #[cfg(any(test, feature = "test-support"))]
                        if let Some(budget) = &state.witness_budget {
                            budget
                                .rust_s1_events
                                .lock()
                                .unwrap()
                                .push(S1Event::LegacyTopologyVerified(unit));
                        }
                        RustTopologyWitness::S1Verified(reads)
                    }
                    S1WaveOutcome::StagedExport(reads) => RustTopologyWitness::Produced(reads),
                };
                match &reads {
                    RustTopologyWitness::Produced(_) => {
                        state.report.rust_produced_owners.insert(unit);
                    }
                    RustTopologyWitness::S1Verified(_) => {
                        state.report.rust_topology_reuse_owners.insert(unit);
                    }
                    RustTopologyWitness::CarriedSummary(_) | RustTopologyWitness::CarriedTopology(_) => unreachable!("only workers enter the output barrier"),
                }
                assert!(
                    wave_topology_reads.insert(unit, reads).is_none(),
                    "a topology witness belongs to one pending publication attempt: {unit:?}"
                );
            }
            super::rust_unit_summaries::note_pending(conn, &pending)?;
            super::rust_unit_summaries::publish_ready_carried(
                conn,
                &snapshot,
                &mut state,
                &statements,
                language,
                &cancellation,
            )?;
            if state.report.cancelled {
                return Ok(SummaryBarrier {
                    state,
                    moved: Vec::new(),
                    fresh_carried: None,
                });
            }
            // Attach the existing topology for attested units. Let the single
            // shared lookup decide whether they need ordinary invalidation.
            let attached = super::rust_unit_summaries::attach_selections(conn, &selections)?;
            let units = attached.iter().map(|&(id, _)| id).collect::<Vec<_>>();
            let scheduled = attached.iter()
                .filter_map(|&(id, key)| (!attestations.contains_key(&key)).then_some(id))
                .collect::<Vec<_>>();
            state.report.units = conn
                .prepare_cached("SELECT count(*) FROM temp.unit_summary_order")?
                .query_row([], |row| row.get(0))?;
            state.invalidate_scheduled_units(conn, &scheduled)?;
            super::rust_unit_summaries::note_attempted(conn, &units)?;
            for (id, key) in attached {
                if cancellation.is_cancelled() {
                    state.report.cancelled = true;
                    break;
                }
                if let Some(reads) = wave_topology_reads.remove(&key) {
                    assert!(
                        state.topology_reads.insert(key, reads).is_none(),
                        "a topology witness belongs to one pending publication attempt: {key:?}"
                    );
                }
                if let Some(hit) = attestations.remove(&key) {
                    let failures = state.report.failed.len();
                    state.publish_attested_s1(
                        conn, &snapshot, language, &cancellation, &statements, id, hit,
                    )?;
                    if state.needs_topology.contains(&key) {
                        state.s1_replay_refusals.insert(key);
                    }
                    if let Some(attested) = backfills.remove(&key) {
                        let accepted = !state.needs_topology.contains(&key)
                            && !state.report.cancelled
                            && state.report.failed.len() == failures;
                        let backfill = super::rust_unit_summaries::walk_receipt::backfill_receipt(
                            conn,
                            &snapshot,
                            &key,
                            attested,
                            accepted,
                            &cancellation,
                            state.fence,
                        )?;
                        #[cfg(any(test, feature = "test-support"))]
                        if let Some(budget) = &state.witness_budget {
                            use super::rust_unit_summaries::walk_receipt::Backfill;
                            let event = match backfill {
                                Backfill::Written => Some(S1Event::ReceiptBackfilled(key)),
                                Backfill::Skipped => Some(S1Event::ReceiptBackfillSkipped(key)),
                                Backfill::Dropped => None,
                            };
                            budget.rust_s1_events.lock().unwrap().extend(event);
                        }
                        crate::profiling::note_with(|| {
                            format!("rust_crates.walk_receipt_backfill unit={key:?} outcome={backfill:?}")
                        });
                    }
                } else {
                    state.publish_scheduled_unit(
                        conn, &snapshot, language, &cancellation, &statements, id,
                    )?;
                }
                if state.report.cancelled {
                    break;
                }
            }
            if state.report.cancelled {
                return Ok(SummaryBarrier {
                    state,
                    moved: Vec::new(),
                    fresh_carried: None,
                });
            }
            super::rust_unit_summaries::repair_settled_versions(
                conn,
                &snapshot,
                &topologies,
                &mut state.report,
                state.fence,
            )?;
            let mut moved = Vec::new();
            for (key, previous) in previous {
                match super::unit_summaries::interface_cutoff(
                    conn,
                    &snapshot,
                    language,
                    &key,
                    previous.as_deref(),
                )? {
                    super::unit_summaries::InterfaceCutoff::Unchanged => {}
                    super::unit_summaries::InterfaceCutoff::Changed => {
                        moved.push((key, "interface_moved_dependent"))
                    }
                    super::unit_summaries::InterfaceCutoff::Unknown => {
                        // This is the producer's unknown cutoff; no dependent
                        // proof was inspected by this propagation step.
                        moved.push((key, "interface_unknown_dependent"))
                    }
                }
            }
            let moved_keys = moved.iter().map(|(key, _)| *key).collect::<Vec<_>>();
            super::rust_unit_summaries::nominate_missing_consumed_readers(
                conn,
                &snapshot,
                &moved_keys,
            )?;
            // This publication can settle a previously unavailable provider
            // without changing its interface. Certify its carried readers NOW,
            // before optional cold frontier verification, using the same full
            // currentness authority and every-hit test oracle as the later batch.
            super::rust_unit_summaries::reuse_current_carried_batch(
                conn, &snapshot, &mut state, language, &cancellation,
            )?;
            if state.report.cancelled {
                return Ok(SummaryBarrier {
                    state,
                    moved: Vec::new(),
                    fresh_carried: None,
                });
            }
            use derivation::foreign_capture::Reader;
            // This selection names only fresh ordinary-currentness hits. Its
            // complete durable family census is an additional requirement,
            // never a substitute for the shared header/input proof above. A
            // frontier whose census fails falls to the durable loader, which
            // validates the header-level proof and every payload it reads;
            // an unchanged provider's payload is validated when that provider
            // next needs verification.
            // Stage the wave's census-filtered frontiers once per barrier: the
            // wave selection runs first without the census so unrelated
            // workspace frontiers never enter the census subqueries, and both
            // transitions and membership read the staged set.
            let budget = &state
                .witness_budget
                .as_ref()
                .expect("Rust owner has a witness budget")
                .owner;
            use brokk_bifrost_core::allocation_size::allocation_size;
            use brokk_bifrost_core::retention_budget::AllocationCharge;
            let clear_barrier_stage = |conn: &Connection| -> Result<()> {
                conn.prepare_cached("DELETE FROM temp.rust_unit_summary_family_certificates")?
                    .execute([])?;
                conn.prepare_cached("DELETE FROM temp.rust_unit_summary_barrier_frontiers")?
                    .execute([])?;
                Ok(())
            };
            clear_barrier_stage(conn)?;
            let staged_frontiers = conn
                .prepare_cached(BARRIER_STAGE_FRONTIERS_SQL.as_str())?
                .execute(params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision,
                    derivation_identity(),
                    super::rust_frontier_evidence::producer_identity().as_slice(),
                ])?;
            // Each staged frontier row (an 8-byte frontier id, a 32-byte
            // consumer key, and a B-tree cell) is charged while it is staged.
            let _frontiers_charge =
                AllocationCharge::acquire_required(budget, staged_frontiers * (40 + 56));
            let transitions = conn
                .prepare_cached(BARRIER_FRONTIER_TRANSITIONS_SQL)?
                .query_map(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        snapshot.revision,
                        derivation_identity(),
                    ],
                    |row| {
                        Ok((
                            row.get::<_, [u8; 32]>(0)?,
                            row.get::<_, derivation::SummaryDigest>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            // Charge the complete transition backing before optional diff
            // admission observes this owner. No grouping map is retained.
            let _transitions_charge = AllocationCharge::acquire_required(
                budget,
                allocation_size(
                    transitions.capacity()
                        * std::mem::size_of::<([u8; 32], derivation::SummaryDigest, i64)>(),
                ),
            );
            // Certificates are staged once, keyed by (provider unit, old digest,
            // selected topology), so the membership check below seeks each
            // changed provider-reader row instead of scanning a JSON array.
            // Each staged row is charged while it is staged.
            let mut certificates: Vec<([u8; 32], derivation::SummaryDigest, i64)> =
                Vec::with_capacity(transitions.len());
            let _certificates_charge = AllocationCharge::acquire_required(
                budget,
                allocation_size(
                    certificates.capacity()
                        * std::mem::size_of::<([u8; 32], derivation::SummaryDigest, i64)>(),
                ),
            );
            let changes = derivation::foreign_capture::SummaryChangeMemo::new(budget);
            // Each transition can compare a provider's whole capture family, so
            // a cancelled request stops between providers instead of holding the
            // summary-pass lease and the writer until every family is compared.
            let certifying = cancellation.enter_phase(RUST_PROVIDER_CERTIFICATION_PHASE);
            #[cfg(any(test, feature = "test-support"))]
            derivation::foreign_capture::FAMILY_DIFF_STEPS.with(|steps| steps.set(0));
            for &(unit, old, new) in &transitions {
                if cancellation.is_cancelled() {
                    clear_barrier_stage(conn)?;
                    state.report.cancelled = true;
                    return Ok(SummaryBarrier {
                        state,
                        moved: Vec::new(),
                        fresh_carried: None,
                    });
                }
                if derivation::foreign_capture::provider_captures_unchanged(
                    conn,
                    &snapshot,
                    unit,
                    old,
                    new,
                    &changes,
                    &cancellation,
                )? {
                    certificates.push((unit, old, new));
                }
            }
            drop(certifying);
            #[cfg(any(test, feature = "test-support"))]
            note_warm_path_stat(
                snapshot.workspace_id.as_str(),
                WARM_FAMILY_DIFF_STEPS,
                derivation::foreign_capture::FAMILY_DIFF_STEPS.with(std::cell::Cell::get),
            );
            // Staged in typed 64-row batches; each staged row (two digests, the
            // topology id, a B-tree cell and its key entry) is charged while it
            // is staged.
            let _staged_charge =
                AllocationCharge::acquire_required(budget, certificates.len() * (72 + 56));
            for chunk in certificates.chunks(64) {
                let rows: Vec<_> = chunk
                    .iter()
                    .map(|(unit, old, new)| (unit.as_slice(), old.as_bytes().as_slice(), *new))
                    .collect();
                if !super::row_batch::insert_typed_rows(
                    conn,
                    "INSERT OR IGNORE INTO temp.rust_unit_summary_family_certificates(provider_unit,old_digest,topology_id) VALUES",
                    "(?,?,?)",
                    &rows,
                    &cancellation,
                )? {
                    clear_barrier_stage(conn)?;
                    state.report.cancelled = true;
                    return Ok(SummaryBarrier {
                    state,
                    moved: Vec::new(),
                    fresh_carried: None,
                });
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            note_warm_path_stat(
                snapshot.workspace_id.as_str(),
                WARM_CERTIFICATES,
                certificates.len() as u64,
            );
            let known = serde_json::to_string(
                &Reader::ALL
                    .iter()
                    .map(|reader| reader.as_str())
                    .collect::<Vec<_>>(),
            )
            .expect("reader names serialize");
            let _known_charge =
                AllocationCharge::acquire_required(budget, allocation_size(known.capacity()));
            // Family-wide equality is independent of persisted key lists. An
            // unknown/missing provider, own-unit read, or nonempty family keeps
            // the original durable acquisition and full verification path.
            // Excluded consumers skip their durable load, so their headers
            // must pass the loader's header-level proof here: member counts,
            // the root digest over the reader digests, and the captured
            // provider identities that the certificates above match.
            let mut membership = conn.prepare_cached(BARRIER_FRONTIER_MEMBERSHIP_SQL)?;
            #[cfg(any(test, feature = "test-support"))]
            membership.reset_status(rusqlite::StatementStatus::VmStep);
            let (keys_json, excluded_frontiers): (String, String) = membership.query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    snapshot.revision,
                    derivation_identity(),
                    &known,
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
            #[cfg(any(test, feature = "test-support"))]
            note_warm_path_stat(
                snapshot.workspace_id.as_str(),
                WARM_MEMBERSHIP_STEPS,
                membership.get_status(rusqlite::StatementStatus::VmStep) as u64,
            );
            drop(membership);
            // Both result buffers are charged from the moment they exist: the
            // consumer keys for as long as the certified summaries hold them,
            // the excluded frontier list while its headers are verified.
            let charge =
                AllocationCharge::acquire_required(budget, allocation_size(keys_json.capacity()));
            let _excluded_charge = AllocationCharge::acquire_required(
                budget,
                allocation_size(excluded_frontiers.capacity()),
            );
            clear_barrier_stage(conn)?;
            drop(_staged_charge);
            drop(_frontiers_charge);
            // Every excluded frontier's changed providers are certified
            // `(provider_unit, old_digest)` transitions from `certificates`
            // above (unchanged providers have `captured_publication_digest =
            // current.summary_digest`, which is disjoint from `old_digest`).
            // Authenticate excluded frontier headers and stream only those
            // changed providers' footprints without reading unchanged
            // providers' footprints or decoding `reader.keys`.
            let changed_providers: BTreeSet<super::rust_frontier_evidence::ProviderIdentity> =
                certificates
                    .iter()
                    .map(|&(unit, old, _)| (unit, Some(old)))
                    .collect();
            let _changed_providers_charge = AllocationCharge::acquire_required(
                budget,
                changed_providers.len().saturating_mul(
                    std::mem::size_of::<super::rust_frontier_evidence::ProviderIdentity>()
                        .saturating_add(std::mem::size_of::<usize>()),
                ),
            );
            // Validating each excluded frontier's header and changed-reader
            // footprints is part of the same certification and stops on
            // cancellation.
            let certifying = cancellation.enter_phase(RUST_PROVIDER_CERTIFICATION_PHASE);
            if !super::rust_frontier_evidence::verify_member_headers(
                conn,
                &excluded_frontiers,
                super::rust_frontier_evidence::ShortcutFootprintScope::Providers(
                    &changed_providers,
                ),
                &cancellation,
                budget,
            )? {
                state.report.cancelled = true;
                return Ok(SummaryBarrier {
                    state,
                    moved: Vec::new(),
                    fresh_carried: None,
                });
            }
            drop(certifying);
            let certified = FreshCarriedSummaries {
                keys_json,
                token: state.publication_token(),
                _charge: charge,
            };
            Ok(SummaryBarrier {
                state,
                moved,
                fresh_carried: Some(certified),
            })
        })
    }

    /// Run the module walk to a fixpoint over its item-position macro
    /// invocations.
    ///
    /// Each pass decides visible passthroughs, no-item invocations, and
    /// invocations whose same-named local macro is proven unavailable. The
    /// decisions change gated routes, which changes the mounted files and
    /// therefore the next pass's scope. Recompute until both the module
    /// placements and their macro decisions reach a fixed point.
    fn walk_crate_modules(
        &self,
        conn: &Connection,
        root_path: String,
        cfg: &str,
    ) -> Result<PreparedModuleWalk> {
        self.walk_crate_modules_observing(conn, root_path, cfg, |_| {})
    }

    fn walk_crate_modules_observing(
        &self,
        conn: &Connection,
        root_path: String,
        cfg: &str,
        mut observe: impl FnMut(&[WalkRow]),
    ) -> Result<PreparedModuleWalk> {
        let mut decisions: Vec<ItemMacroDecision> = Vec::new();
        loop {
            let admitted = serde_json::Value::Array(
                decisions
                    .iter()
                    .map(|decision| {
                        serde_json::json!([
                            decision.blob_id,
                            decision.invocation_occurrence_id,
                            decision.decoration_cfg,
                            decision.no_route
                        ])
                    })
                    .collect(),
            )
            .to_string();
            let mut grouper = WalkGrouper::default();
            let mut statement = conn.prepare_cached(MODULE_WALK_SQL)?;
            let mut walked = statement.query(params![root_path, cfg, admitted])?;
            while let Some(row) = walked.next()? {
                grouper.push(row)?;
            }
            drop(walked);
            drop(statement);
            let (rows, occurrences) = grouper.finish();
            observe(&rows);
            // Only an active placement carries macro scope: a module the walk
            // left inactive, duplicated or undecided is not a member, so its
            // file neither inherits the mounting file's `macro_rules!` nor
            // offers its own invocations for decision.
            let counts = active_placement_counts(&rows);
            let mounted = rows
                .iter()
                .filter(|row| row.frontier && row.placement_gap(&counts).is_none());
            let mounts = serde_json::Value::Array(
                mounted
                    .clone()
                    .filter_map(|row| {
                        (row.placement != "include").then_some(())?;
                        Some(serde_json::json!([
                            row.blob?,
                            row.mount_blob?,
                            row.mount_start?
                        ]))
                    })
                    .collect(),
            )
            .to_string();
            let members = serde_json::Value::Array(
                mounted
                    .filter_map(|row| row.blob.map(serde_json::Value::from))
                    .collect(),
            )
            .to_string();
            let decided = conn
                .prepare_cached(ITEM_MACRO_DECISIONS_SQL)?
                .query_map(params![mounts, members, cfg], |row| {
                    Ok(ItemMacroDecision {
                        blob_id: row.get(0)?,
                        invocation_occurrence_id: row.get(1)?,
                        decoration_cfg: row.get(2)?,
                        no_route: row.get(3)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            if decided == decisions {
                return Ok(PreparedModuleWalk {
                    rows,
                    gates: decided,
                    occurrences,
                });
            }
            decisions = decided;
        }
    }

    /// The selected topology is the compatibility projection for the legacy
    /// key. A matching lookup only nominates a summary; only its exact attested
    /// M5 frontier can authorize skipping the exporter.
    #[allow(clippy::too_many_arguments)]
    fn lookup_s1(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        scheduled: &HashSet<CrateKey>,
        item: &PreparedCrate,
        selected_bindings: &S1SelectedBindings,
        selected_inputs: &declared_inputs::SelectedDeclarations<'_>,
        topology: i64,
        content: derivation::TopologyDigest,
        raw: CrateKey,
        budget: &super::cache_budget::StoreCacheBudget,
        cancellation: &crate::CancellationToken,
    ) -> Result<S1Lookup> {
        let unit = item.key;
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust S1 lookup cancelled"));
        }
        let frontier = conn
            .prepare_cached(
                "SELECT f.raw_input,s.summary_id,s.lookup_digest,f.publication_context,r.summary_id IS NULL
             FROM rust_content_frontiers f
             LEFT JOIN resolution_unit_summaries s ON s.summary_id=f.summary_id AND s.complete=1
             LEFT JOIN rust_resolution_unit_summary_walk_receipts r ON r.summary_id=s.summary_id
             WHERE f.workspace_id=?1 AND f.generation=?2 AND f.consumer_unit=?3 AND f.content_key=?4
               AND f.topology_id=?5 AND f.derivation_identity=?6",
            )?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    unit.as_slice(),
                    content.as_slice(),
                    topology,
                    super::rust_frontier_evidence::producer_identity().as_slice()
                ],
                |row| {
                    Ok((
                        row.get::<_, CrateKey>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, Option<CrateKey>>(2)?,
                        row.get::<_, Option<CrateKey>>(3)?,
                        row.get::<_, bool>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((recorded_raw, attested_id, attested_lookup, context, receipt_absent)) = frontier
        else {
            return Ok(S1Lookup::Refused(S1ReuseRefusal::MissingAttestation));
        };
        if recorded_raw != raw {
            return Ok(S1Lookup::Miss);
        }
        // The raw key admits the compatibility topology for comparison
        // against the exact paths and blobs in the current walk.
        let declaration = selected_bindings.declaration(item.forced);
        let placed = declared_inputs::topology_placed(conn, topology)?;
        if declaration.placed != placed {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.s1_placed_sources_changed crate={} walk={:?} topology={placed:?}",
                    item.target.name, declaration.placed,
                )
            });
            return Ok(S1Lookup::Refused(S1ReuseRefusal::PlacedSourcesChanged));
        }
        let verified = derivation::verify_retained_frontier(
            conn,
            budget,
            snapshot,
            derivation::SelectedFrontier {
                unit_key: unit,
                content_key: content,
            },
            Some(&raw),
            cancellation,
            |key| derivation::admit_foreign_unit(conn, scheduled, key),
        )?;
        let Some(verified) = verified else {
            return Ok(S1Lookup::Refused(S1ReuseRefusal::UnverifiableFrontier));
        };
        debug_assert_eq!(verified.content_key, content);
        // Carry the attested key and the selected declaration. The barrier
        // checks the declaration before computing the one shared lookup.
        let (Some(summary_id), Some(lookup), Some(legacy_context)) =
            (attested_id, attested_lookup, context)
        else {
            return Ok(S1Lookup::VerifiedLegacyTopology(verified));
        };
        let mut declared_files = Vec::new();
        let Some(declared_reads) = declared_inputs::collect_selected_reads(
            conn,
            snapshot,
            &unit,
            &declaration,
            selected_inputs,
            &stable_path(&item.target.configuration_directory),
            &mut declared_files,
        )?
        else {
            // The ordinary summary turn can materialize a missing probe list.
            return Ok(S1Lookup::VerifiedLegacyTopology(verified));
        };
        let mut check_read = conn.prepare_cached(
            "SELECT kind, digest FROM resolution_unit_summary_reads
             WHERE summary_id=?1 AND key_digest=?2",
        )?;
        for read in &declared_reads {
            let matched = check_read
                .query_row(params![summary_id, read.key_digest.as_slice()], |row| {
                    Ok(row.get::<_, String>(0)? == read.kind
                        && row.get::<_, [u8; 32]>(1)? == read.digest)
                })
                .optional()?
                .unwrap_or(false);
            if !matched {
                return Ok(S1Lookup::VerifiedLegacyTopology(verified));
            }
        }
        declared_files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(S1Lookup::Attested(AttestedS1Frontier {
            interior: S1InteriorIdentity {
                summary_id,
                lookup,
                legacy_context,
                unit,
                declared_reads,
                declared_files,
            },
            reads: verified.reads,
            receipt_absent,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_selected_s1(
        &self,
        conn: &Connection,
        item: &PreparedCrate,
        snapshot: &WorkspaceSnapshotId,
        naming: &brokk_bifrost_rust::crate_naming::RustSelectedCargoNaming,
        selected_inputs: &declared_inputs::SelectedDeclarations<'_>,
        broad_target_complete: bool,
        manifest_partial_scope: &ManifestPartialScope,
        module_walks: &ModuleWalkMemo,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<SelectedS1Context> {
        let atoms = brokk_bifrost_rust::selected_context::merge_rust_configuration_atoms(
            &item.target.cfg_atoms,
            &item.target.features,
        );
        let cfg = serde_json::to_string(&atoms).expect("cfg strings serialize");
        let walk = if let Some(walk) = module_walks.0.get(&item.key) {
            BudgetedValue::Retained(walk)
        } else {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_crates.module_walk name={} kind={}",
                    item.target.name,
                    target_kind(item.target.kind)
                )
            });
            let walk = self.walk_crate_modules(conn, stable_path(&item.target.root_path), &cfg)?;
            module_walks.0.insert(item.key, walk)
        };
        let rows = &walk.rows;
        let mut walk_probes = HashSet::new();
        walk_probes.insert(brokk_bifrost_rust::cargo_routes::rust_case_fold_key(
            &stable_path(&item.target.root_path),
        ));
        for row in rows {
            for path in row.path.iter().chain(row.path_candidates.iter()) {
                walk_probes.insert(brokk_bifrost_rust::cargo_routes::rust_case_fold_key(path));
            }
        }
        let counts = active_placement_counts(rows);
        let mut modules = Vec::new();
        let mut gaps = Vec::new();
        for gap in &item.target.dropped_dev_dependencies {
            gaps.push(Gap {
                kind: "dev_dependency_cycle_edge_dropped",
                subject: gap.extern_name.clone(),
                inventory_owner_module: None,
                detail: serde_json::json!({"from": stable_path(&gap.from_manifest), "to": stable_path(&gap.to_manifest),
                    "extern_name": gap.extern_name, "test_applicability": "test_cfg"}).to_string(),
            });
        }
        if let Some(error) = &item.inventory_error {
            gaps.push(Gap {
                kind: "unsupported_manifest",
                subject: stable_path(&item.target.root_path),
                inventory_owner_module: None,
                detail: serde_json::json!({"reason": error}).to_string(),
            });
        }
        for row in rows.iter().filter(|row| row.frontier) {
            let WalkRow {
                module_path,
                blob,
                scope,
                path,
                placement,
                activation,
                parent_path,
                ..
            } = row;
            if let Some(kind) = row.placement_gap(&counts) {
                gaps.push(Gap {
                    kind,
                    subject: module_path.clone(),
                    inventory_owner_module: parent_path
                        .as_ref()
                        .filter(|_| kind == "unknown_activation")
                        .cloned(),
                    detail: if kind == "unknown_activation" {
                        serde_json::json!({"subject_level": "binding", "namespace": "type", "path": path, "activation": activation})
                    } else {
                        serde_json::json!({"path": path, "activation": activation})
                    }.to_string(),
                });
            } else {
                assert_eq!(
                    parent_path.is_none(),
                    module_path == "crate",
                    "only the crate root has no declaring module: {module_path}"
                );
                modules.push(Member {
                    module_path: module_path.clone(),
                    blob_id: blob.expect("placed module has blob"),
                    scope: *scope,
                    rel_path: path.clone().expect("placed module has path"),
                    placement: placement.clone(),
                    parent_path: parent_path.clone(),
                });
            }
        }
        for (name, _, key) in &item.dependencies {
            if key.is_none() {
                gaps.push(Gap {
                    kind: "external_dependency",
                    subject: name.clone(),
                    inventory_owner_module: None,
                    detail: "{}".into(),
                });
            }
        }
        let listing_failures = Self::rust_source_listing_failures_on(
            conn,
            snapshot,
            super::rust_source_listing_derivation_identity(),
        )?;
        let listing_complete = match &listing_failures {
            None => false,
            Some(failures) => failures.iter().all(|(prefix, reason)| {
                if !brokk_bifrost_rust::cargo_routes::rust_listing_failure_is_path_bounded(
                    prefix, reason,
                ) {
                    return false;
                }
                let prefix = PathBuf::from(
                    brokk_bifrost_rust::cargo_routes::rust_omission_path_key(prefix),
                );
                // A missing descendant cannot bound its own routes. Likewise
                // an unknown activation or a capped walk may hide any path.
                let unbounded = rows
                    .iter()
                    .any(|row| row.depth_capped || row.activation < 0 || row.blob.is_none());
                !unbounded
                    && !walk_probes.iter().any(|candidate| {
                        Path::new(&brokk_bifrost_rust::cargo_routes::rust_omission_path_key(
                            candidate,
                        ))
                        .starts_with(&prefix)
                    })
            }),
        };
        let mut published_facts = true;
        let mut source_publication_reads = BTreeMap::new();
        let mut broad_partial_scope = BroadPartialScope::None;
        if !listing_complete {
            broad_partial_scope = broad_partial_scope.max(BroadPartialScope::Global);
        }
        if rows.iter().any(|row| row.depth_capped) {
            broad_partial_scope = broad_partial_scope.max(BroadPartialScope::Global);
        }
        if !broad_target_complete || item.forced || item.inventory_error.is_some() {
            broad_partial_scope = broad_partial_scope.max(BroadPartialScope::Manifest);
        }
        for row in rows {
            if let Some(blob) = row.blob {
                let publication = match source_publication_reads.entry(blob) {
                    std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(source_fact_publication(conn, blob)?)
                    }
                };
                if publication.as_deref() != Some("complete") {
                    published_facts = false;
                    // A parse-error or unpublished module file could hide
                    // `#[path = "../../..."]` reaching anywhere in the repo.
                    broad_partial_scope = broad_partial_scope.max(BroadPartialScope::Global);
                }
            } else if let Some(path) = &row.path {
                let listed: bool = conn.prepare_cached("SELECT EXISTS(SELECT 1 FROM selected_workspace_file_versions WHERE lang = 'rust' AND rel_path = ?1)")?.query_row(
                    [path],
                    |entry| entry.get(0),
                )?;
                if listed {
                    published_facts = false;
                    broad_partial_scope = broad_partial_scope.max(BroadPartialScope::Global);
                }
            } else {
                // A module or include! target the selection lacks proves
                // absence only when the listing certificate covers the names of
                // its candidates. A symlink or a file such as gen.inc may still
                // be Rust. The candidates of one row normally agree; requiring
                // all of them fails closed when they do not. An active row with
                // no candidates names a path the workspace cannot represent (an
                // escaping or absolute #[path] or include!), which the listing
                // cannot certify absent.
                if row.activation != 0 && row.path_candidates.is_empty() {
                    published_facts = false;
                    broad_partial_scope = broad_partial_scope.max(BroadPartialScope::Global);
                }
                for candidate in &row.path_candidates {
                    if !brokk_bifrost_rust::cargo_routes::is_rust_listing_path(Path::new(candidate))
                    {
                        published_facts = false;
                        let proven_absent = non_rs_probe.is_some_and(|probe| {
                            probe(Path::new(candidate))
                                == brokk_bifrost_core::analyzer::project::ProjectPathAbsence::ProvenAbsent
                        });
                        if proven_absent {
                            broad_partial_scope =
                                broad_partial_scope.max(BroadPartialScope::Manifest);
                        } else {
                            broad_partial_scope =
                                broad_partial_scope.max(BroadPartialScope::Global);
                        }
                    }
                }
            }
            // A candidate the walk did not take that equals a selected file
            // ignoring case is unproven whatever its name: a case-insensitive
            // volume compiles that file, and the walk's exact join cannot tell
            // which volume the selection came from (see `rust_case_fold_key`,
            // which the per-unit path facts share). That holds beside a taken
            // candidate too: `mod foo;` with foo.rs and Foo/mod.rs selected
            // names two files there. A fold hit is rare, so only then is the
            // candidate checked for an exact selected file, which the walk
            // places itself.
            for candidate in &row.path_candidates {
                if row.path.as_deref() == Some(candidate.as_str())
                    || !selected_inputs.contains_folded_path(
                        &brokk_bifrost_rust::cargo_routes::rust_case_fold_key(candidate),
                    )
                {
                    continue;
                }
                let exact: bool = conn
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM selected_workspace_file_versions
                         WHERE lang = 'rust' AND rel_path = ?1)",
                    )?
                    .query_row([candidate], |entry| entry.get(0))?;
                if !exact {
                    published_facts = false;
                    broad_partial_scope = broad_partial_scope.max(BroadPartialScope::Global);
                }
            }
        }
        let broad_complete = broad_target_complete
            && listing_complete
            && published_facts
            && rows.iter().all(|row| !row.depth_capped)
            && !item.forced
            && item.inventory_error.is_none();
        let workspace_root_dir = match manifest_partial_scope {
            ManifestPartialScope::Directory(dir) => dir.clone(),
            ManifestPartialScope::Global => String::new(),
        };
        let broad_partial_scope = if broad_complete {
            BroadPartialScope::None
        } else if broad_partial_scope == BroadPartialScope::Manifest
            && matches!(manifest_partial_scope, ManifestPartialScope::Global)
        {
            BroadPartialScope::Global
        } else {
            broad_partial_scope
        };
        debug_assert_eq!(
            broad_complete,
            broad_partial_scope == BroadPartialScope::None
        );
        // A direct dependency's live selection, and whether a summary is
        // published from it. The topology proof hashes both: a dependency read
        // while its summary was unpublished must not let the old proof be
        // reused once the summary is published again under the same topology.
        let live_direct: Vec<(CrateKey, i64)> = item
            .dependencies
            .iter()
            .filter_map(|(_, _, key)| *key)
            .map(|key| {
                conn.prepare_cached(LIVE_DIRECT_SELECTION_SQL)?
                    .query_row([key.as_slice()], |row| row.get::<_, i64>(0))
                    .optional()
                    .map(|topology| topology.map(|topology| (key, topology)))
            })
            .filter_map(|selection| selection.transpose())
            .collect::<rusqlite::Result<_>>()?;
        let published: HashSet<String> = if live_direct.is_empty() {
            HashSet::new()
        } else {
            let requested: Vec<_> = live_direct
                .iter()
                .map(|(key, topology)| {
                    serde_json::json!([
                        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(key),
                        topology
                    ])
                })
                .collect();
            conn.prepare_cached(derivation::PUBLISHED_SELECTIONS_SQL)?
                .query_map(
                    params![
                        serde_json::to_string(&requested).expect("selections serialize"),
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        snapshot.revision,
                        super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                            .as_slice()
                    ],
                    |row| row.get::<_, String>(0),
                )?
                .collect::<rusqlite::Result<_>>()?
        };
        let live_direct: HashMap<CrateKey, i64> = live_direct.into_iter().collect();
        let mut dependency_availability = Vec::with_capacity(item.dependencies.len());
        for (name, _, key) in &item.dependencies {
            let available = if let Some(key) = key {
                // #11187: demanded canonical captures below key all foreign content.
                // The legacy topology surface also includes function-local facts;
                // hashing it here breaks scoped/full parity for interface-neutral edits.
                if live_direct.contains_key(key) {
                    let hex = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(key);
                    Some(if published.contains(&hex) {
                        DirectDependencyAvailability::Published
                    } else {
                        DirectDependencyAvailability::Unpublished
                    })
                } else {
                    gaps.push(Gap {
                        kind: "unsupported_manifest",
                        subject: name.clone(),
                        inventory_owner_module: None,
                        detail: serde_json::json!({"unavailable_dependency_crate_key": key})
                            .to_string(),
                    });
                    Some(DirectDependencyAvailability::Missing)
                }
            } else {
                None
            };
            dependency_availability.push(available);
        }
        // Listing admission above uses the walk probes alone. Naming adds
        // publication probes without widening that earlier predicate domain.
        let mut naming_rows = Vec::new();
        let mut named_paths = HashSet::new();
        let mut naming_probes = HashSet::new();
        let mut naming_questions = Vec::new();
        for member in &modules {
            if !named_paths.insert(&member.rel_path) {
                continue;
            }
            let probes: Vec<String> = naming
                .path_probes(Path::new(&member.rel_path))
                .into_iter()
                .map(|path| stable_path(&path))
                .collect();
            for path in &probes {
                naming_probes.insert(brokk_bifrost_rust::cargo_routes::rust_case_fold_key(path));
            }
            naming_questions.push((member.rel_path.clone(), probes));
            let components = |anchor| -> Result<String> {
                let fq = naming
                    .resolve_package_anchor(anchor, "", Path::new(&member.rel_path))
                    .ok_or_else(|| {
                        StoreError::corrupt("selected member has no naming authority")
                    })?;
                let interner = brokk_bifrost_core::analyzer::fq_name::segment_interner();
                Ok(serde_json::to_string(
                    &fq.segments()
                        .iter()
                        .map(|segment| interner.resolve(*segment).0)
                        .collect::<Vec<_>>(),
                )
                .expect("components serialize"))
            };
            let package =
                components(brokk_bifrost_core::analyzer::PackageAnchor::OwnModule { pop: 0 })?;
            let root = components(brokk_bifrost_core::analyzer::PackageAnchor::CrateRoot)?;
            naming_rows.push((member.rel_path.clone(), package, root));
        }
        let root_blob = modules
            .iter()
            .find(|member| member.parent_path.is_none())
            .map(|member| member.blob_id);
        let root_placed = root_blob.is_some();
        if !root_placed && !gaps.iter().any(|gap| gap.subject == "crate") {
            gaps.push(Gap {
                kind: "unplaced_module",
                subject: "crate".into(),
                inventory_owner_module: None,
                detail: serde_json::json!({
                    "path": stable_path(&item.target.root_path),
                    "activation": 1
                })
                .to_string(),
            });
        }
        let attributes = match root_blob {
            Some(root_blob) => conn
                .prepare_cached(SQL_ROOT_INNER_ATTRIBUTES)?
                .query_map([root_blob], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
            None => Vec::new(),
        };
        Ok(SelectedS1Context {
            inputs: S1SemanticInputs {
                cfg,
                broad_complete,
                broad_partial_scope,
                workspace_root_dir,
                dependency_availability,
                naming_rows,
                root_placed,
                attributes,
            },
            selected: S1SelectedBindings {
                proof: S1SelectionProof {
                    walk_probes,
                    naming_probes,
                    source_publication_reads,
                    listing_failures,
                    naming_questions,
                },
                export: S1ExportPayload {
                    walk,
                    modules,
                    gaps,
                },
            },
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn derive_rust_crate(
        &self,
        item: &PreparedCrate,
        snapshots: &WorkspaceSnapshots,
        active: package_routes::ActiveAttempt,
        epoch: &str,
        schedule: Option<&Mutex<Connection>>,
        scheduled: &HashSet<CrateKey>,
        force_export: bool,
        naming: &brokk_bifrost_rust::crate_naming::RustSelectedCargoNaming,
        selected_inputs: &declared_inputs::SelectedDeclarations<'_>,
        broad_target_complete: bool,
        manifest_partial_scope: &ManifestPartialScope,
        cancellation: &crate::CancellationToken,
        budget: &super::cache_budget::StoreCacheBudget,
        module_walks: &ModuleWalkMemo,
        request_connections: &RequestCrateConnections,
        require_summary_products: bool,
        non_rs_probe: Option<NonRsModuleProbe<'_>>,
    ) -> Result<DerivedCrate> {
        let _crate_timing = crate::profiling::scope_with(|| {
            format!(
                "rust_crates.crate name={} kind={} root={}",
                item.target.name,
                target_kind(item.target.kind),
                stable_path(&item.target.root_path)
            )
        });
        let (dedicated, baseline) = request_connections.acquire(self)?;
        let snapshot_tx = dedicated.begin_pinned_snapshot_and_select(self, snapshots)?;
        let conn = &dedicated.conn;
        if let Some(schedule) = schedule {
            let schedule = schedule.lock().unwrap();
            let visible = schedule
                .prepare_cached(RUST_VISIBLE_TOPOLOGIES_SQL.as_str())?
                .query_map([item.key.as_slice()], |row| {
                    Ok(serde_json::json!([
                        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                            &row.get::<_, [u8; 32]>(0)?
                        ),
                        row.get::<_, i64>(1)?
                    ]))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            conn.prepare_cached(
                "INSERT INTO temp.rust_schedule_live
                SELECT unhex(value->>0),value->>1 FROM json_each(?1)",
            )?
            .execute([
                serde_json::to_string(&visible).expect("visible topology selections serialize")
            ])?;
        }
        // Run debug-only sanity checks before installing StatementTrace so
        // neither they nor SQLite's internal `PRAGMA function_list`
        // sub-statement inflate dev-profile production SQL work counters.
        debug_assert!(
            conn.prepare_cached(LIVE_AVAILABILITY_SQL)?
                .query_row([item.key.as_slice()], |_| Ok(()))
                .optional()?
                .is_none(),
            "a crate is published only after its own derivation returns"
        );
        debug_assert_crate_functions(conn);
        #[cfg(any(test, feature = "test-support"))]
        let trace = StatementTrace::with_memory(
            conn,
            self.crate_statement_counter.lock().unwrap().clone(),
            Some(budget.rust_staged_memory.clone()),
        );
        let context = self.prepare_selected_s1(
            conn,
            item,
            &snapshots["rust"],
            naming,
            selected_inputs,
            broad_target_complete,
            manifest_partial_scope,
            module_walks,
            non_rs_probe,
        )?;
        let raw_digest = context.legacy_raw_digest(conn, epoch, item)?;
        let current = conn
            .prepare_cached(super::rust_frontier_evidence::CURRENT_TOPOLOGY_SQL)?
            .query_row(
                params![
                    snapshots["rust"].workspace_id.as_str(),
                    snapshots["rust"].generation.0,
                    item.key.as_slice(),
                    snapshots["rust"].revision
                ],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, derivation::TopologyDigest>(2)?,
                    ))
                },
            )
            .optional()?;
        let lookup = if let Some((topology_id, _, content_key)) = current.as_ref()
            && !force_export
        {
            Self::lookup_s1(
                conn,
                &snapshots["rust"],
                scheduled,
                item,
                &context.selected,
                selected_inputs,
                *topology_id,
                *content_key,
                raw_digest,
                budget,
                cancellation,
            )?
        } else {
            S1Lookup::Miss
        };
        let forced_summary_products = require_summary_products
            && matches!(
                &lookup,
                S1Lookup::Attested(_) | S1Lookup::VerifiedLegacyTopology(_)
            );
        let lookup = if forced_summary_products {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.forced_summary_products unit={:?} name={:?}",
                    item.key, item.target.name
                )
            });
            S1Lookup::Miss
        } else {
            lookup
        };
        let declared_state = context.selected.declared_walk(item.forced);
        let declared_probes = context.selected.declared_probes();
        let SelectedS1Context {
            inputs:
                S1SemanticInputs {
                    cfg,
                    broad_complete,
                    broad_partial_scope,
                    workspace_root_dir,
                    dependency_availability,
                    naming_rows,
                    root_placed,
                    attributes,
                },
            selected:
                S1SelectedBindings {
                    proof:
                        S1SelectionProof {
                            walk_probes,
                            naming_probes,
                            source_publication_reads,
                            listing_failures,
                            naming_questions,
                        },
                    export:
                        S1ExportPayload {
                            walk,
                            modules,
                            gaps,
                        },
                },
        } = context;
        // An attested hit keeps its summary's receipt and reads nothing more.
        // Every other attempt, and a hit whose summary lost its receipt, reads
        // its evidence on the pinned reader before export; a refusal only
        // stops it from sealing a new receipt.
        let walk_evidence = match &lookup {
            S1Lookup::Attested(hit) if !hit.receipt_absent => None,
            S1Lookup::Attested(_)
            | S1Lookup::Miss
            | S1Lookup::Refused(_)
            | S1Lookup::VerifiedLegacyTopology(_) => Some(walk_evidence::walk_evidence(
                conn,
                item,
                &walk,
                &dependency_availability,
                broad_target_complete,
                &source_publication_reads,
                selected_inputs,
                listing_failures.as_deref(),
                &naming_questions,
            )?),
        };
        let gate_decisions = &walk.gates;
        let prelude = if !root_placed || attributes.iter().any(|name| name == "no_core") {
            "none"
        } else if attributes.iter().any(|name| name == "no_std") {
            "core"
        } else {
            "std"
        };
        let witness_cpu = crate::profiling::enabled().then(crate::profiling::thread_cpu_time);
        // The enum scopes come from the crate-local census the exporter
        // stages.
        let mut enum_census = None;
        let (digest, derived, existing, outcome) = match lookup {
            S1Lookup::Attested(hit) => {
                let (id, surface, content_key) =
                    current.expect("an attested frontier has a selected owning topology");
                // The restored receipt needs the exporter's enum census, which
                // this hit stages alone, as the verified legacy turn does.
                if let Some(Ok(evidence)) = &walk_evidence {
                    derivation::prepare_tables(conn)?;
                    derivation::stage_enum_census(conn, &modules, &cfg)?;
                    enum_census = Some(walk_evidence::enum_scopes(conn, evidence)?);
                }
                crate::profiling::note_with(|| {
                    format!(
                        "rust_crates.cached_content_frontier crate={} reads={:?}",
                        item.target.name, hit.reads
                    )
                });
                (
                    content_key,
                    None,
                    Some((id, surface)),
                    S1WaveOutcome::Attested(hit),
                )
            }
            S1Lookup::VerifiedLegacyTopology(verified) => {
                let (id, surface, content_key) =
                    current.expect("a verified legacy frontier has a selected owning topology");
                // This turn writes a new summary without running the
                // exporter, so it stages the exporter's census alone.
                if let Some(Ok(evidence)) = &walk_evidence {
                    derivation::prepare_tables(conn)?;
                    derivation::stage_enum_census(conn, &modules, &cfg)?;
                    enum_census = Some(walk_evidence::enum_scopes(conn, evidence)?);
                }
                (
                    content_key,
                    None,
                    Some((id, surface)),
                    S1WaveOutcome::VerifiedLegacyTopology(verified.reads),
                )
            }
            miss => {
                let rows = derivation::derive_exports(
                    conn,
                    item,
                    &modules,
                    &gaps,
                    gate_decisions,
                    &cfg,
                    derivation::ExportDerivationContext {
                        cancellation,
                        owner: self.retention_budget(),
                        request: budget.rust_verification.clone(),
                        snapshot: &snapshots["rust"],
                        budget,
                        scheduled,
                        #[cfg(any(test, feature = "test-support"))]
                        publication_events: &budget.rust_publication_events,
                        #[cfg(any(test, feature = "test-support"))]
                        derive_events: &budget.rust_derive_events,
                        #[cfg(any(test, feature = "test-support"))]
                        s1_events: &budget.rust_s1_events,
                        seed_statements: &budget.rust_seed_statements,
                    },
                )?;
                if let Some(Ok(evidence)) = &walk_evidence {
                    enum_census = Some(walk_evidence::enum_scopes(conn, evidence)?);
                }
                let digest = derivation::topology_content_key(
                    &raw_digest,
                    &rows.foreign_reads,
                    &rows.foreign_content,
                );
                let existing = if let Some((id, surface, content_key)) = &current
                    && *content_key == digest
                {
                    Some((*id, surface.clone()))
                } else {
                    conn.prepare_cached(SQL_RUST_CRATE_TOPOLOGIES_9)?
                        .query_row([digest.as_slice()], |row| {
                            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                        })
                        .optional()?
                };
                let reads = rows.foreign_reads.clone();
                if let Some(start) = witness_cpu.filter(|_| existing.is_some()) {
                    let cpu = crate::profiling::thread_cpu_time() - start;
                    crate::profiling::note_with(|| {
                        format!(
                            "rust_crates.cached_topology_witness crate={} topology={existing:?} cpu={cpu:?} reads={reads:?}",
                            item.target.name
                        )
                    });
                }
                let outcome = match miss {
                    S1Lookup::Miss => S1WaveOutcome::StagedExport(reads),
                    S1Lookup::Refused(reason) => S1WaveOutcome::Refused(reason, reads),
                    S1Lookup::Attested(_) | S1Lookup::VerifiedLegacyTopology(_) => {
                        unreachable!("verified publications are handled above")
                    }
                };
                (digest, Some(rows), existing, outcome)
            }
        };
        // The worker owns these rows. No worker TEMP table is read after cleanup.
        let mut derived = derived;
        if let Some(derived) = &mut derived {
            use rusqlite::types::Value;
            let public_surface_digest = derived.surface_digest();
            let products = &mut derived.products;
            products.forced_summary_products = forced_summary_products;
            products.crate_name = item.target.name.clone();
            products.target_kind = target_kind(item.target.kind).to_owned();
            // The worker's spool already holds the derived families. The rest of
            // the unit's products stream into it from structures already in
            // memory, in bounded chunks; none is collected into a vector first.
            let spool = products.spool();
            let scalar = |s: &str| Value::Text(s.to_owned());
            let optional_text =
                |s: &Option<String>| s.as_deref().map(scalar).unwrap_or(Value::Null);
            spool.append(
                "sources",
                modules.iter().map(|member| {
                    Ok(vec![
                        scalar(&member.module_path),
                        Value::Integer(member.blob_id),
                        Value::Integer(member.scope),
                        scalar(&member.rel_path),
                        scalar(&member.placement),
                        optional_text(&member.parent_path),
                    ])
                }),
            )?;
            spool.append(
                "walk",
                walk.rows.iter().map(|row| {
                    Ok(vec![
                        scalar(&row.module_path),
                        row.blob.map(Value::Integer).unwrap_or(Value::Null),
                        Value::Integer(row.scope),
                        optional_text(&row.path),
                        scalar(&row.placement),
                        row.mount_blob.map(Value::Integer).unwrap_or(Value::Null),
                        row.mount_start.map(Value::Integer).unwrap_or(Value::Null),
                        Value::Integer(row.activation),
                        optional_text(&row.parent_path),
                        Value::Integer(i64::from(row.frontier)),
                        Value::Integer(i64::from(row.depth_capped)),
                    ])
                }),
            )?;
            spool.append(
                "path_candidates",
                walk.rows.iter().enumerate().flat_map(|(ordinal, row)| {
                    row.path_candidates
                        .iter()
                        .map(move |path| Ok(vec![Value::Integer(ordinal as i64), scalar(path)]))
                }),
            )?;
            spool.append(
                "naming",
                naming_rows.iter().map(|(path, package, root)| {
                    Ok(vec![scalar(path), scalar(package), scalar(root)])
                }),
            )?;
            spool.append(
                "dependencies",
                item.dependencies.iter().map(|(name, kind, key)| {
                    Ok(vec![
                        scalar(name),
                        scalar(kind),
                        key.map(|k| Value::Blob(k.to_vec())).unwrap_or(Value::Null),
                    ])
                }),
            )?;
            spool.append(
                "discovery_gaps",
                gaps.iter().map(|gap| {
                    Ok(vec![
                        scalar(gap.kind),
                        scalar(&gap.subject),
                        scalar(&gap.detail),
                    ])
                }),
            )?;
            spool.append(
                "path_probes",
                selected_path_probes(&walk_probes, &naming_probes)
                    .map(|path| Ok(vec![scalar(path)])),
            )?;
            let manifest_bytes: Option<Vec<u8>> = if let Some(version) = item.manifest_version {
                conn.prepare_cached(
                    "SELECT inputs.source_bytes FROM workspace_file_versions manifest
                    JOIN workspace_input_sources inputs ON inputs.content_oid=manifest.blob_oid
                    WHERE manifest.file_version_id=?1",
                )?
                .query_row([version], |row| row.get(0))?
            } else {
                None
            };
            assert_eq!(item.manifest_version.is_some(), manifest_bytes.is_some());
            // Read the spool once; publication reuses this answer instead of
            // repeating the query, and short-circuiting cannot skip it.
            let unplaced_module_gap = spool.has_text("gaps", "gap_kind", "unplaced_module")?;
            let inventory_complete = item.target.inventory_complete
                && gaps.iter().all(|gap| {
                    matches!(
                        gap.kind,
                        "inactive_placement"
                            | "external_dependency"
                            | "dev_dependency_cycle_edge_dropped"
                    )
                })
                && !unplaced_module_gap;
            spool.append(
                "context",
                std::iter::once(Ok(vec![
                    scalar(target_kind(item.target.kind)),
                    scalar(&item.target.name),
                    scalar(edition(item.target.edition)),
                    scalar(&cfg),
                    Value::Integer(i64::from(inventory_complete)),
                    scalar(prelude),
                    Value::Integer(i64::from(broad_complete)),
                    item.manifest_version
                        .map(Value::Integer)
                        .unwrap_or(Value::Null),
                    manifest_bytes.map(Value::Blob).unwrap_or(Value::Null),
                    Value::Blob(public_surface_digest.to_vec()),
                ])),
            )?;
            use super::unit_summaries::{
                InputFileValue, MemberInput, UnitInputFile, UnitSummaryInputRole,
                member_input_for_derivation,
            };
            // The published order is (role, rel_path) with a stable sort. The
            // roles sort as cargo_config < inactive_source < own_manifest <
            // workspace_manifest, so the inactive rows, which scale with the
            // family, stream between the bounded configuration inputs (at most
            // one per ancestor directory) in one append and are never held as
            // a Vec<UnitInputFile>. Only the (path, blob) keys are sorted and
            // deduplicated, and that backing is charged at allocator size from
            // allocation until the append ends.
            let counts = active_placement_counts(&walk.rows);
            let is_inactive = |row: &&_| {
                let row: &WalkRow = row;
                row.path.is_some()
                    && (row.activation != 1
                        || row.placement_gap(&counts) == Some("duplicate_placement"))
            };
            let inactive_count = walk.rows.iter().filter(is_inactive).count();
            let _inactive_charge =
                super::rust_unit_summaries::staged::owned::ResidentCharge::acquire(
                    budget,
                    brokk_bifrost_core::allocation_size::allocation_size(
                        inactive_count * std::mem::size_of::<(&String, Option<i64>)>(),
                    ),
                );
            let mut inactive = Vec::with_capacity(inactive_count);
            inactive.extend(
                walk.rows
                    .iter()
                    .filter(is_inactive)
                    .map(|row| (row.path.as_ref().unwrap(), row.blob)),
            );
            inactive.sort_unstable();
            inactive.dedup();
            let mut configuration = Vec::new();
            super::rust_unit_summaries::declare_configuration_inputs(
                conn,
                &snapshots["rust"],
                &stable_path(&item.target.manifest_path),
                &stable_path(&item.target.configuration_directory),
                &mut configuration,
            )?;
            configuration.sort_by(|a, b| {
                (a.role.as_str(), &a.rel_path).cmp(&(b.role.as_str(), &b.rel_path))
            });
            let inactive_role = UnitSummaryInputRole::InactiveSource.as_str();
            let split = configuration.partition_point(|file| file.role.as_str() < inactive_role);
            let after = configuration.split_off(split);
            let input_row = |file: UnitInputFile| {
                Ok(vec![
                    scalar(file.role.as_str()),
                    scalar(&file.rel_path),
                    scalar(file.value.kind()),
                    file.value.stored(),
                ])
            };
            let inactive_rows = inactive.into_iter().map(|(path, blob)| {
                let oid: String = if let Some(blob) = blob {
                    conn.prepare_cached(SQL_BLOBS_8)?
                        .query_row([blob], |row| row.get(0))?
                } else {
                    conn.prepare_cached("SELECT blob_oid FROM selected_workspace_file_versions WHERE lang='rust' AND rel_path=?1")?.query_row([path],|row|row.get(0))?
                };
                let value = match blob
                    .map(|blob| member_input_for_derivation(conn, "rust", blob, &oid))
                    .transpose()?
                {
                    Some(MemberInput::Surface(fp)) => InputFileValue::Fingerprint(fp),
                    Some(MemberInput::NoFactsOid(oid)) => InputFileValue::NoFactsOid(oid),
                    None => InputFileValue::NoFactsOid(oid),
                };
                input_row(UnitInputFile {
                    role: UnitSummaryInputRole::InactiveSource,
                    rel_path: path.clone(),
                    value,
                })
            });
            spool.append(
                "input_files",
                configuration
                    .into_iter()
                    .map(input_row)
                    .chain(inactive_rows)
                    .chain(after.into_iter().map(input_row)),
            )?;
            // Commit the capture before the handoff; every family is complete.
            spool.seal()?;
            products.unplaced_module_gap = unplaced_module_gap;
            products.charge(budget, &snapshots["rust"], item.key, raw_digest, digest.0);
        }
        // Move the outgoing proof and its charge out of the derived rows, which
        // publish no witness, so one charged copy reaches publication.
        let (foreign_content, foreign_content_charge) = match derived.as_mut() {
            Some(rows) => (
                Some(std::mem::take(&mut rows.foreign_content)),
                rows.foreign_content_charge.take(),
            ),
            None => (None, None),
        };
        debug_assert!(
            foreign_content.as_ref().is_none_or(|proof| {
                use brokk_bifrost_core::retention_budget::RetainedBytes;
                foreign_content_charge
                    .as_ref()
                    .is_some_and(|charge| charge.bytes() >= proof.retained_bytes() as u64)
            }),
            "the outgoing Rust witness proof reaches publication charged"
        );
        #[cfg(any(test, feature = "test-support"))]
        drop(trace);
        drop(snapshot_tx);
        let reusable = dedicated.finish_read(baseline)?;
        let snapshot = snapshots["rust"].clone();
        let key = item.key;
        let manifest_version = item.manifest_version;
        let mut target = item.target.clone();
        target.inventory_complete &= gaps.iter().all(|gap| {
            matches!(
                gap.kind,
                "inactive_placement" | "external_dependency" | "dev_dependency_cycle_edge_dropped"
            )
        });
        target.inventory_complete &= match derived.as_ref() {
            Some(rows) => rows.inventory_complete(),
            None => true,
        };
        let dependencies = item.dependencies.clone();
        let epoch = epoch.to_string();
        // `None` stages nothing; `Some(None)` withdraws an earlier attempt's.
        let walk_evidence = walk_evidence.map(|evidence| match (evidence, enum_census) {
            (Ok(evidence), Some(Ok(scopes))) => Some((evidence, scopes)),
            (Ok(_), None) => {
                unreachable!("every unattested attempt with evidence reads the census")
            }
            (Ok(_), Some(Err(_))) | (Err(_), _) => None,
        });
        #[cfg(any(test, feature = "test-support"))]
        let counter = self.crate_statement_counter.lock().unwrap().clone();
        let publication_cache = budget.clone();
        let publication_cancellation = cancellation.clone();
        #[cfg(test)]
        if target.kind == RustCallerTargetKind::Detached {
            super::workspace_inputs::projection_incarnation_tests::before_crate_publication(
                super::workspace_inputs::projection_incarnation_tests::PublicationBoundary::Detached,
            );
        }
        self.execute_selection_publication(move |conn| -> Result<DerivedCrate> {
            #[cfg(any(test, feature = "test-support"))]
            crate::profiling::note_with(|| format!("rust_crates.topology_writer_job unit={key:?}"));
            let rows = &walk.rows;
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_crates.publication name={} kind={}",
                    target.name,
                    target_kind(target.kind)
                )
            });
            if derived.is_some() {
                // Only a product-bearing worker opens pass staging. ATTACH
                // precedes the unit transaction and uses this request's token.
                #[cfg(any(test, feature = "test-support"))]
                let _trace = StatementTrace::with_memory(
                    conn,
                    counter.clone(),
                    Some(publication_cache.rust_staged_memory.clone()),
                );
                let _staging_cancellation =
                    super::rust_unit_summaries::staged::CancellationScope::enter(
                        &publication_cancellation,
                    );
                super::rust_unit_summaries::staged::prepare(conn)?;
            }
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            active.require_current(&tx, &snapshot)?;
            for (blob,expected) in &source_publication_reads {
                let current=source_fact_publication(&tx,*blob)?;
                if &current!=expected {
                    return Err(StoreError::missing_required_source_facts(format!("Rust source fact publication changed during derivation: blob={blob}, expected={expected:?}, current={current:?}")));
                }
            }
            let admissions=rows.iter().filter_map(|row|row.path.as_ref().map(|path|(path,row.blob))).collect::<BTreeMap<_,_>>();
            for (path,expected) in admissions {
                let current=tx.prepare_cached("SELECT blobs.id FROM workspace_file_versions files
                    LEFT JOIN blobs ON blobs.blob_oid=files.blob_oid AND blobs.lang='rust'
                        AND blobs.generation=files.generation AND blobs.parse_variant=x''
                    WHERE files.workspace_id=?1 AND files.lang='rust' AND files.input_kind='source' AND files.generation=?2
                        AND files.valid_from<=?3 AND (files.valid_until IS NULL OR ?3<files.valid_until)
                        AND COALESCE(files.file_present,1)=1 AND files.rel_path=?4")?
                    .query_row(params![snapshot.workspace_id.as_str(),snapshot.generation.get(),snapshot.revision,path],|entry|entry.get::<_,Option<i64>>(0)).optional()?.flatten();
                if current!=expected {
                    return Err(StoreError::missing_required_source_facts(format!("Rust walk source admission changed during derivation: path={path}, expected={expected:?}, current={current:?}")));
                }
            }
            let _owner = super::sealed_families::Scope::new(
                &tx,
                super::sealed_families::Owner::CrateTopology,
            );
            #[cfg(any(test, feature = "test-support"))]
            let trace = StatementTrace::with_memory(
                &tx,
                counter,
                Some(publication_cache.rust_staged_memory.clone()),
            );
            if let Some(derived) = &derived {
                derived.products.stage(
                    &tx,
                    &snapshot,
                    &key,
                    &raw_digest,
                    &digest.0,
                    &publication_cancellation,
                )?;
            }
            let (topology_id, _surface) = if let Some((id, surface)) = existing {
                if let Some(derived) = &derived {
                    derived.repair_cascaded_children(&tx, id)?;
                }
                (id, surface.try_into().expect("schema checks digest length"))
            } else {
                tx.prepare_cached(SQL_RUST_CRATE_TOPOLOGIES_10)?
                    .execute(params![
                        digest.as_slice(),
                        key.as_slice(),
                        epoch,
                        target_kind(target.kind),
                        target.name,
                        edition(target.edition),
                        cfg,
                        target.inventory_complete,
                        prelude,
                        broad_complete,
                        target.extern_prelude_open,
                        broad_partial_scope.as_str(),
                        workspace_root_dir,
                    ])?;
                let id = tx.last_insert_rowid();
                let mut probes = selected_path_probes(&walk_probes, &naming_probes);
                loop {
                    let batch = probes
                        .by_ref()
                        .take(64)
                        .map(|key| (id, key))
                        .collect::<Vec<_>>();
                    if batch.is_empty() {
                        break;
                    }
                    assert!(super::row_batch::insert_typed_rows(
                        &tx,
                        "INSERT INTO rust_crate_path_probes(topology_id,probe_key) VALUES",
                        "(?, ?)",
                        &batch,
                        &crate::CancellationToken::default(),
                    )?);
                }
                for (path, package, root) in naming_rows {
                    tx.prepare_cached(INSERT_NAMING_SQL)?
                        .execute(params![id, path, package, root])?;
                }
                let counts = active_placement_counts(rows);
                for (row, duplicate_active) in inactive_placements(rows, &counts) {
                    // Cargo rejects duplicate active module files. Keep each as a
                    // possible broad member without changing selected gaps.
                    tx.prepare_cached(INSERT_INACTIVE_PLACEMENT_SQL)?
                        .execute(params![
                            id,
                            row.module_path,
                            row.path,
                            row.placement,
                            row.mount_blob.unwrap_or(-1),
                            row.mount_start.unwrap_or(-1),
                            row.scope,
                            row.blob,
                            if duplicate_active { -1 } else { row.activation }
                        ])?;
                }
                for member in &modules {
                    if member.placement != "include" {
                        tx.prepare_cached(INSERT_MODULE_SQL)?.execute(params![
                            id,
                            member.module_path,
                            member.placement
                        ])?;
                    }
                }
                for member in modules {
                    tx.prepare_cached(derivation::SQL_RUST_CRATE_MEMBER_IDENTITY)?
                        .execute(params![id, member.module_path, member.blob_id])?;
                    tx.prepare_cached(SQL_RUST_CRATE_MODULES_11)?
                        .execute(params![
                            id,
                            member.module_path,
                            member.blob_id,
                            member.scope,
                            member.rel_path,
                            if member.placement == "include" {
                                "include"
                            } else {
                                "declared"
                            },
                            member.parent_path
                        ])?;
                }
                for (name, kind, dependency) in dependencies {
                    tx.prepare_cached(SQL_RUST_CRATE_DEPENDENCIES_12)?
                        .execute(params![
                            id,
                            name,
                            if dependency.is_some() {
                                "workspace"
                            } else {
                                "external"
                            },
                            dependency.map(|key| key.to_vec()),
                            kind
                        ])?;
                }
                for gap in gaps {
                    derivation::assert_gap_subject_level(gap.kind, &gap.detail);
                    tx.prepare_cached(SQL_RUST_CRATE_GAPS_13)?.execute(params![
                        id,
                        gap.kind,
                        gap.subject,
                        gap.detail
                    ])?;
                }
                // Borrow, do not consume: the spool must outlive `tx`. Its
                // cleanup waits for the staging ownership lock, and another
                // process can hold that lock while it waits for this cache's
                // write lock, so a spool dropped here would stall both passes.
                // The captured `derived` drops after the closure body, once
                // `tx` has committed or rolled back.
                let surface = derived
                    .as_ref()
                    .expect("a new topology has derived rows")
                    .publish(&tx, id)?;
                tx.prepare_cached(SQL_RUST_CRATE_TOPOLOGIES_14)?
                    .execute(params![surface.as_slice(), id])?;
                (id, surface)
            };
            let open: Option<(i64, i64, Option<i64>)> = tx
                .prepare_cached(SQL_RUST_CRATE_VERSIONS_15)?
                .query_row(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        key.as_slice()
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            // A manifest-only edit can preserve topology; keep its manifest link
            // live for the route-question currentness check.
            if open.map(|(topology, _, manifest)| (topology, manifest))
                != Some((topology_id, manifest_version))
            {
                if let Some((_, opened, _)) = open {
                    end_open_crate_version(&tx, &snapshot, key.as_slice(), opened)?;
                }
                tx.prepare_cached(SQL_RUST_CRATE_VERSIONS_17)?
                    .execute(params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.0,
                        key.as_slice(),
                        snapshot.revision,
                        manifest_version,
                        topology_id
                    ])?;
            }
            let foreign_reads = match &outcome {
                S1WaveOutcome::Attested(hit) => &hit.reads,
                S1WaveOutcome::StagedExport(reads)
                | S1WaveOutcome::Refused(_, reads)
                | S1WaveOutcome::VerifiedLegacyTopology(reads) => reads,
            };
            let frontier = if let Some(witnesses) = &foreign_content {
                let evidence = super::cache_budget::RustFrontierEvidence {
                    raw_input: raw_digest,
                    content_key: digest,
                    reads: foreign_reads,
                    witnesses,
                    identities: super::rust_frontier_evidence::publication_identities(
                        &tx,
                        &snapshot,
                        foreign_reads,
                        &publication_cache.owner,
                    )?,
                };
                let persisted = super::rust_frontier_evidence::persist(
                    &tx,
                    &snapshot,
                    key,
                    topology_id,
                    &evidence,
                    &publication_cache,
                    &publication_cancellation,
                )?;
                Some((evidence, persisted))
            } else {
                None
            };
            #[cfg(any(test, feature = "test-support"))]
            super::rust_unit_summaries::staged::note_temp_highwater(&tx)?;
            #[cfg(any(test, feature = "test-support"))]
            drop(trace);
            #[cfg(any(test, debug_assertions, feature = "test-support"))]
            drop(_owner);
            super::rust_unit_summaries::declared_inputs::stage(
                &tx,
                &key,
                declared_state,
                declared_probes,
            )?;
            if let Some(evidence) = &walk_evidence {
                let backfill_for = match &outcome {
                    S1WaveOutcome::Attested(hit) => Some(hit.interior.summary_id),
                    _ => None,
                };
                super::rust_unit_summaries::walk_receipt::stage_walk_evidence(
                    &tx,
                    &key,
                    &epoch,
                    evidence
                        .as_ref()
                        .map(|(evidence, scopes)| (evidence, scopes.as_slice())),
                    backfill_for,
                    &publication_cancellation,
                )?;
            }
            super::rust_unit_summaries::declared_inputs::note_worker_reads(&tx, &snapshot, &key, topology_id)?;
            tx.commit()?;
            if let Some((evidence, persisted)) = frontier {
                if !persisted {
                    publication_cache.forget_rust_content_frontier(&snapshot, &key, &digest);
                } else if let Err(cause) =
                    publication_cache.remember_rust_content_frontier(&snapshot, key, evidence)
                {
                    crate::profiling::note_with(|| {
                        format!("rust_crates.frontier_retention_refused cause={cause:?}")
                    });
                }
            }
            drop(foreign_content_charge);
            Ok(DerivedCrate {
                outcome,
                key,
                topology_id,
            })
        })
        .inspect(|_| {
            if let Some((dedicated, baseline)) = reusable {
                request_connections.recycle(dedicated, baseline);
            }
        })
    }
}

/// This legacy selector names immutable capture authority by topology ID.
/// The outward cutoff cannot certify unchanged private or absence captures.
fn changed_s1_capture_authorities(conn: &Connection) -> Result<Vec<CrateKey>> {
    conn.prepare_cached(
        "INSERT INTO temp.rust_schedule_content_selections
         SELECT crate_key,topology_id FROM temp.rust_schedule_outputs WHERE true
         ON CONFLICT(crate_key) DO UPDATE SET topology_id=excluded.topology_id
         WHERE topology_id<>excluded.topology_id RETURNING crate_key",
    )?
    .query_map([], |row| row.get::<_, Vec<u8>>(0))?
    .map(|row| crate_key_from_row(row?))
    .collect()
}

/// End a crate's open version row at the revision a reconcile publishes.
///
/// A validity interval is closed at the revision that superseded it, so a row
/// that opened at an earlier revision is closed at this one. A row that opened
/// at this revision was not superseded: an earlier pass at the same revision
/// wrote it, and this pass replaces it. That is what a derivation-version
/// rotation on a warm store does, because an upgrade changes no file and so
/// opens no revision. `[R, R)` is an empty interval the schema rejects, and the
/// primary key ends in `valid_from`, so that row is withdrawn instead. A row
/// that opened after this revision means the reconcile is publishing an older
/// snapshot than the rows already describe; that is an error, not a row to
/// write beside it.
fn end_open_crate_version(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    key: &[u8],
    opened: i64,
) -> Result<()> {
    let statement = match opened.cmp(&snapshot.revision) {
        std::cmp::Ordering::Less => SQL_RUST_CRATE_VERSIONS_16,
        std::cmp::Ordering::Equal => SQL_RUST_CRATE_VERSIONS_WITHDRAW,
        std::cmp::Ordering::Greater => {
            return Err(StoreError::new(format!(
                "Rust crate reconcile at revision {} of workspace {} generation {} found crate {key:02x?} \
                 open since the later revision {opened}",
                snapshot.revision,
                snapshot.workspace_id.as_str(),
                snapshot.generation.0
            )));
        }
    };
    let changed = conn.prepare_cached(statement)?.execute(params![
        snapshot.revision,
        snapshot.workspace_id.as_str(),
        snapshot.generation.0,
        key
    ])?;
    assert_eq!(
        changed, 1,
        "crate {key:02x?} must have exactly one open version row"
    );
    Ok(())
}

/// A crate key as the schema guarantees it: exactly 32 bytes.
#[doc(hidden)]
pub fn crate_key_from_row(key: Vec<u8>) -> Result<CrateKey> {
    key.try_into()
        .map_err(|key: Vec<u8>| StoreError::corrupt(format!("crate key is {} bytes", key.len())))
}

fn hash_cell(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u64).to_le_bytes());
    digest.update(value);
}
fn crate_key(target: &RustCrateTarget) -> CrateKey {
    crate_key_parts(
        &target.manifest_path,
        target_kind(target.kind),
        &target.name,
    )
}
fn detached_key(root: &Path) -> CrateKey {
    crate_key_parts(
        root,
        target_kind(RustCallerTargetKind::Detached),
        &stable_path(root),
    )
}
fn crate_key_for_target(manifest: &Path, kind: RustCallerTargetKind, name: &str) -> CrateKey {
    crate_key_parts(manifest, target_kind(kind), name)
}
fn crate_key_parts(manifest: &Path, kind: &str, name: &str) -> CrateKey {
    let mut digest = Sha256::new();
    let manifest = stable_path(manifest);
    for value in [manifest.as_str(), kind, name] {
        hash_cell(&mut digest, value.as_bytes());
    }
    digest.finalize().into()
}
fn target_kind(kind: RustCallerTargetKind) -> &'static str {
    match kind {
        RustCallerTargetKind::Library => "lib",
        RustCallerTargetKind::Binary => "bin",
        RustCallerTargetKind::Test => "test",
        RustCallerTargetKind::Example => "example",
        RustCallerTargetKind::Bench => "bench",
        RustCallerTargetKind::Build => "build",
        RustCallerTargetKind::Detached => "detached",
    }
}
#[doc(hidden)]
pub fn edition(edition: RustCargoEdition) -> &'static str {
    match edition {
        RustCargoEdition::Rust2015 => "2015",
        RustCargoEdition::Rust2018 => "2018",
        RustCargoEdition::Rust2021 => "2021",
        RustCargoEdition::Rust2024 => "2024",
    }
}
fn dependency_kind(kind: RustCargoDependencyKind) -> &'static str {
    match kind {
        RustCargoDependencyKind::Normal => "normal",
        RustCargoDependencyKind::Development => "dev",
        RustCargoDependencyKind::Build => "build",
    }
}
/// `base` joined with the relative `path`, normalizing `.` and `..`; `None`
/// when the path is absolute or leaves the workspace.
pub(in crate::analyzer::store::rust_crates) fn join_relative(
    base: &str,
    path: &str,
) -> Option<String> {
    let mut result = PathBuf::from(base);
    for part in Path::new(path).components() {
        match part {
            Component::CurDir => {}
            Component::Normal(part) => result.push(part),
            Component::ParentDir => {
                if !result.pop() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(stable_path(&result))
}

/// The file or directory a module declaration names, relative to the
/// workspace: the one rule of the module route walk (`rust_crate_module_walk.sql`)
/// and of the selected placement fill, which asks where an added `mod x;`
/// could be mounted. A `#[path]` value is relative to `path_dir` (the directory
/// of the declaring source file), any other declaration to `module_dir` (the
/// directory of the declaring module's children). `suffix` is `.rs` or
/// `/mod.rs` for the two files an ordinary `mod x;` names, and empty for the
/// directory an inline module opens. `None` when the join leaves the workspace.
pub(in crate::analyzer::store::rust_crates) fn module_candidate(
    module_dir: Option<&str>,
    path_dir: Option<&str>,
    name: &str,
    path_attribute: Option<&str>,
    suffix: &str,
) -> Option<String> {
    let base = if path_attribute.is_none() {
        module_dir?
    } else {
        path_dir?
    };
    match path_attribute {
        Some(path) => join_relative(base, path),
        None => join_relative(base, &format!("{name}{suffix}")),
    }
}

/// The files a `mod x;` declaration can mount, as a JSON array: the single
/// `#[path]` target, or `x.rs` and `x/mod.rs`. `None` when the join leaves the
/// workspace. This is the walk's `path_candidate` column.
fn module_candidates(
    module_dir: Option<&str>,
    path_dir: Option<&str>,
    name: &str,
    path_attribute: Option<&str>,
) -> Option<String> {
    let files = module_candidate_paths(module_dir, path_dir, name, path_attribute)?;
    Some(serde_json::to_string(&files).expect("paths serialize"))
}

pub(in crate::analyzer::store::rust_crates) fn module_candidate_paths(
    module_dir: Option<&str>,
    path_dir: Option<&str>,
    name: &str,
    path_attribute: Option<&str>,
) -> Option<Vec<String>> {
    let rs = module_candidate(module_dir, path_dir, name, path_attribute, ".rs")?;
    let files = if path_attribute.is_some() {
        vec![rs]
    } else {
        vec![
            rs,
            module_candidate(module_dir, path_dir, name, path_attribute, "/mod.rs")?,
        ]
    };
    Some(files)
}

/// The directory of the children of a module that a declared source file
/// opened, recovered from where the walk found that file. An ordinary
/// `mod x;` mounts `<module_dir>/x.rs` or `<module_dir>/x/mod.rs`, and both
/// open the children directory `<module_dir>/x`; a `#[path]` file and the
/// crate root open the directory they sit in. This inverts the walk's child row.
pub(in crate::analyzer::store::rust_crates) fn module_file_dir(
    placement: &str,
    rel_path: &str,
) -> Option<String> {
    let directory = rel_path.rsplit_once('/').map_or("", |(parent, _)| parent);
    match placement {
        "mod_declaration" if !rel_path.ends_with("/mod.rs") => {
            rel_path.strip_suffix(".rs").map(str::to_owned)
        }
        _ => Some(directory.to_owned()),
    }
}

// Cargo discovers configuration from its invocation directory. A detached file
// has no Cargo build owner, so analysis models invocation from the workspace
// root, matching the broad root cfg profile. The enclosing-manifest edition
// fallback (detached_caller_edition, #12830) does not create a build owner.
fn detached_configuration_directory() -> PathBuf {
    PathBuf::new()
}

/// The path key used by Rust topology rows.
#[doc(hidden)]
pub fn stable_path(path: &Path) -> String {
    path.to_str()
        .expect("workspace path is UTF-8")
        .replace('\\', "/")
}
#[doc(hidden)]
pub fn register_point_export_functions(conn: &Connection) -> Result<()> {
    register_functions(conn)?;
    derivation::register_export_functions(conn)
}

/// Every connection the store hands out receives the crate SQL functions when
/// it is opened (`AnalyzerStore::from_parts` and `read_conn_with_acquisition`).
/// A derivation must not register them again: replacing an existing SQLite
/// function expires every prepared statement on the connection, so each crate
/// derivation used to recompile every cached statement on its reader.
fn debug_assert_crate_functions(conn: &Connection) {
    if cfg!(debug_assertions) {
        let registered = conn
            .prepare_cached(
                "/* debug-only */ SELECT name, narg FROM pragma_function_list WHERE builtin = 0",
            )
            .and_then(|mut statement| {
                statement
                    .query_map([], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .expect("list the connection's SQL functions");
        let missing: Vec<_> = [
            ("cr_parent", 1),
            ("cr_join", 2),
            ("cr_module_candidate", 5),
            ("cr_module_candidates", 4),
            ("cr_module_file_dir", 2),
            ("cr_cfg", 2),
            ("cr_authority_cfg", 2),
            ("cr_authority_namespace", 1),
            ("cr_lookup_digest", 2),
            ("cr_visibility", 1),
            ("cr_visibility_segments", 1),
            ("cr_restriction", 3),
        ]
        .into_iter()
        .filter(|(name, narg)| {
            !registered
                .iter()
                .any(|(present, arity)| present == name && arity == narg)
        })
        .collect();
        assert!(
            missing.is_empty(),
            "crate derivation connection lacks SQL functions {missing:?}; registered: {registered:?}"
        );
    }
}

pub(super) fn register_functions(conn: &Connection) -> Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    conn.create_scalar_function("cr_parent", 1, flags, |context| {
        let path: Option<String> = context.get(0)?;
        Ok(path.map(|path| stable_path(Path::new(&path).parent().unwrap_or(Path::new("")))))
    })?;
    conn.create_scalar_function("cr_join", 2, flags, |context| {
        let base: Option<String> = context.get(0)?;
        let path: Option<String> = context.get(1)?;
        // An escaping inline #[path] has no directory. Descendants retain
        // that missing placement instead of passing NULL to a String reader.
        Ok(base
            .zip(path)
            .and_then(|(base, path)| join_relative(&base, &path)))
    })?;
    // The module walk's path rule, shared with the selected placement fill so
    // that the two cannot drift. See `module_candidate`.
    conn.create_scalar_function("cr_module_candidate", 5, flags, |context| {
        let module_dir: Option<String> = context.get(0)?;
        let path_dir: Option<String> = context.get(1)?;
        let name: String = context.get(2)?;
        let path_attribute: Option<String> = context.get(3)?;
        let suffix: String = context.get(4)?;
        Ok(module_candidate(
            module_dir.as_deref(),
            path_dir.as_deref(),
            &name,
            path_attribute.as_deref(),
            &suffix,
        ))
    })?;
    conn.create_scalar_function("cr_module_candidates", 4, flags, |context| {
        let module_dir: Option<String> = context.get(0)?;
        let path_dir: Option<String> = context.get(1)?;
        let name: String = context.get(2)?;
        let path_attribute: Option<String> = context.get(3)?;
        Ok(module_candidates(
            module_dir.as_deref(),
            path_dir.as_deref(),
            &name,
            path_attribute.as_deref(),
        ))
    })?;
    conn.create_scalar_function("cr_module_file_dir", 2, flags, |context| {
        let placement: String = context.get(0)?;
        let rel_path: String = context.get(1)?;
        Ok(module_file_dir(&placement, &rel_path))
    })?;
    // Native lookup recipes persist vocabulary ordinals. Convert once when
    // crossing into the crate binding relation's three namespace domains.
    conn.create_scalar_function("cr_authority_namespace", 1, flags, |context| {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        let namespace =
            super::resolution_prepare::resolution_rows::namespace_from_code(context.get(0)?)
                .map_err(|error| {
                    rusqlite::Error::SqliteFailure(
                        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
                        Some(error.to_string()),
                    )
                })?;
        Ok(match namespace {
            ResolutionNamespace::Type | ResolutionNamespace::Macro => namespace.label(),
            _ => ResolutionNamespace::Value.label(),
        })
    })?;
    conn.create_scalar_function("cr_authority_cfg", 2, flags, |context| {
        let encoded: String = context.get(0)?;
        let atoms: String = context.get(1)?;
        let condition = super::resolution_prepare::rust_authority::decode_cfg(&encoded);
        let atoms = serde_json::from_str(&atoms)
            .map_err(|error| rusqlite::Error::UserFunctionError(Box::new(error)))?;
        Ok(
            match brokk_bifrost_rust::cfg::crate_activation(&atoms, &condition) {
                RustSelectedActivation::Active => 1,
                RustSelectedActivation::Inactive => 0,
                RustSelectedActivation::Unknown => -1,
            },
        )
    })?;
    conn.create_scalar_function("cr_cfg", 2, flags, |context| {
        let encoded: String = context.get(0)?;
        let atoms: String = context.get(1)?;
        let condition =
            decode_rust_cfg_condition(&encoded).expect("persisted cfg encoding is valid");
        let atoms = serde_json::from_str(&atoms)
            .map_err(|error| rusqlite::Error::UserFunctionError(Box::new(error)))?;
        Ok(
            match brokk_bifrost_rust::cfg::crate_activation(&atoms, &condition) {
                RustSelectedActivation::Active => 1,
                RustSelectedActivation::Inactive => 0,
                RustSelectedActivation::Unknown => -1,
            },
        )
    })?;
    Ok(())
}

#[cfg(any(test, feature = "test-support"))]
struct StatementTrace {
    _subscription: Option<brokk_bifrost_core::cache_db::sql_profile::TestStatementSubscription>,
}
#[cfg(any(test, feature = "test-support"))]
impl StatementTrace {
    /// Count each pass statement and name it in the request report.
    fn with_memory(
        conn: &Connection,
        counter: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
        memory: Option<std::sync::Arc<super::rust_unit_summaries::staged::StagedMemory>>,
    ) -> Self {
        let subscription = (counter.is_some() || memory.is_some()).then(|| {
            let path = conn.path().unwrap_or("").to_owned();
            brokk_bifrost_core::cache_db::sql_profile::subscribe_test_statements(
                conn,
                std::sync::Arc::new(move |sql| {
                    // Spool statements are counted by the request's spool counters,
                    // not as writer or worker pass work. Arming the reader
                    // differential must not charge its paired legacy executions
                    // to production reconciliation work.
                    if !sql.starts_with("/* debug-only */")
                        && !sql.starts_with(super::rust_unit_summaries::staged::owned::SQL_MARK)
                        && !derivation::capture_equality::oracle_read_active()
                    {
                        if let Some(counter) = &counter {
                            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        if let Some(memory) = &memory {
                            memory.note_pass_statement(sql);
                        }
                        derivation::capture_equality::record_reconcile_statement(&path, sql);
                    }
                }),
            )
        });
        Self {
            _subscription: subscription,
        }
    }
}

/// Cargo manifests and configuration files of one snapshot, parsed from their
/// retained sources. A file that cannot be parsed is reported in
/// `inventory_errors` and left out of the other fields.
#[derive(Debug)]
enum CargoInventoryErrorCategory {
    ManifestSyntax,
    #[cfg(any(test, feature = "test-support"))]
    LegacyNonManifestSyntax,
    ManifestSemantics,
    MissingSource,
    Configuration,
    TargetInventory,
}

#[derive(Debug)]
struct CargoInventoryError {
    path: PathBuf,
    category: CargoInventoryErrorCategory,
    diagnostic: String,
}

impl CargoInventoryError {
    fn affects_detached(&self, source: &Path, manifests: &BTreeSet<PathBuf>) -> bool {
        if !matches!(self.category, CargoInventoryErrorCategory::ManifestSyntax) {
            return true;
        }
        source
            .parent()
            .into_iter()
            .flat_map(Path::ancestors)
            .map(|directory| directory.join("Cargo.toml"))
            .find(|manifest| manifests.contains(manifest))
            .is_some_and(|manifest| manifest == self.path)
    }
}

struct SelectedCargoInputs {
    manifests: Vec<RustSelectedManifestMount>,
    configuration_files: Vec<(PathBuf, RustCargoConfigDocument)>,
    inventory_errors: Vec<CargoInventoryError>,
    manifest_versions: HashMap<PathBuf, i64>,
}

fn parse_selected_manifest(
    path: &str,
    oid: &str,
    source: Vec<u8>,
) -> Result<std::result::Result<RustSelectedManifestMount, String>> {
    Ok(RustSelectedManifestMount::from_retained_source(
        PathBuf::from(path),
        Oid::from_str(oid)?,
        source.into_boxed_slice(),
    ))
}

fn load_selected_cargo_inputs(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
) -> Result<SelectedCargoInputs> {
    let mut statement = conn.prepare_cached(SQL_WORKSPACE_FILE_VERSIONS_2)?;
    let rows = statement
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            },
        )?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut inputs = SelectedCargoInputs {
        manifests: Vec::new(),
        configuration_files: Vec::new(),
        inventory_errors: Vec::new(),
        manifest_versions: HashMap::new(),
    };
    #[cfg(any(test, feature = "test-support"))]
    let parse_other_inputs =
        legacy_cargo_discovery() == Some(LegacyCargoDiscovery::TargetRootsAsManifests);
    for (version, path, oid, source) in rows {
        // The Rust configuration inputs also hold Cargo.lock, rust-toolchain
        // files and Cargo's target-layout roots (`src/bin/<name>/main.rs`),
        // which other readers consume. Read as a manifest, a target root is a
        // TOML error that every detached crate inherits as an inventory gap.
        let configuration = is_cargo_configuration_path(Path::new(&path));
        let is_manifest = Path::new(&path)
            .file_name()
            .is_some_and(|name| name == "Cargo.toml");
        let skip = !configuration && !is_manifest;
        #[cfg(any(test, feature = "test-support"))]
        let skip = skip && !parse_other_inputs;
        if skip {
            continue;
        }
        let Some(source) = source else {
            inputs.inventory_errors.push(CargoInventoryError {
                path: PathBuf::from(&path),
                category: if configuration {
                    CargoInventoryErrorCategory::Configuration
                } else {
                    CargoInventoryErrorCategory::MissingSource
                },
                diagnostic: "retained manifest source is missing".to_owned(),
            });
            continue;
        };
        if configuration {
            match RustCargoConfigDocument::from_source_bytes(&source) {
                Ok(document) => inputs
                    .configuration_files
                    .push((PathBuf::from(path), document)),
                Err(error) => inputs.inventory_errors.push(CargoInventoryError {
                    path: PathBuf::from(&path),
                    category: CargoInventoryErrorCategory::Configuration,
                    diagnostic: error,
                }),
            }
            continue;
        }
        let document = brokk_bifrost_rust::cargo_manifest::RustCargoManifestDocument::from_retained_source_classified(
            Oid::from_str(&oid)?, source.into_boxed_slice());
        let manifest = match document {
            Ok(document) => {
                RustSelectedManifestMount::from_document(PathBuf::from(&path), document)
                    .map_err(|error| (CargoInventoryErrorCategory::ManifestSemantics, error))
            }
            Err(error) => {
                let category = match &error {
                    brokk_bifrost_rust::cargo_manifest::RustCargoManifestError::Syntax(_) => {
                        #[cfg(any(test, feature = "test-support"))]
                        if parse_other_inputs && !is_manifest {
                            // Before the fix, this spurious parse failure
                            // affected all detached files.
                            CargoInventoryErrorCategory::LegacyNonManifestSyntax
                        } else {
                            CargoInventoryErrorCategory::ManifestSyntax
                        }
                        #[cfg(not(any(test, feature = "test-support")))]
                        CargoInventoryErrorCategory::ManifestSyntax
                    }
                    brokk_bifrost_rust::cargo_manifest::RustCargoManifestError::RetainedSource(
                        _,
                    ) => CargoInventoryErrorCategory::MissingSource,
                };
                Err((category, error.diagnostic().to_owned()))
            }
        };
        let manifest = match manifest {
            Ok(manifest) => manifest,
            Err((category, diagnostic)) => {
                inputs.inventory_errors.push(CargoInventoryError {
                    path: PathBuf::from(&path),
                    category,
                    diagnostic,
                });
                continue;
            }
        };
        inputs
            .manifest_versions
            .insert(PathBuf::from(path), version);
        inputs.manifests.push(manifest);
    }
    Ok(inputs)
}

impl AnalyzerStore {
    /// Read the selected Cargo configuration files at the requested paths, parsed
    /// as crate routing parses them. A path with no selected file is absent. A
    /// selected file whose source is missing or does not parse is a failure,
    /// because it cannot establish package identity.
    #[doc(hidden)]
    pub fn rust_selected_cargo_configuration_at_paths(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<std::result::Result<RustCargoConfiguration, Vec<String>>> {
        let directory = paths
            .iter()
            .filter_map(|path| Path::new(path).parent().and_then(Path::parent))
            .max_by_key(|path| path.components().count())
            .unwrap_or(Path::new(""));
        // Kind-2 consumers record their derived answer, not its internal inputs.
        if let Some(configuration) = super::rust_acquired_cargo_config::configuration_at_directory(
            conn,
            snapshot,
            &super::dependency_file_evidence::NonQueryEvidenceReadRecorder,
            directory,
        )? {
            return Ok(Ok(configuration));
        }
        let mut statement = conn.prepare_cached(SQL_SELECTED_CONFIGURATION_INPUTS_AT_PATHS)?;
        let rows = statement.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                serde_json::to_string(paths).expect("configuration paths serialize")
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                    row.get::<_, Option<bool>>(3)?,
                ))
            },
        )?;
        let mut files = Vec::new();
        let mut failures = Vec::new();
        for row in rows {
            let (path, oid, source, present) = row?;
            assert!(
                is_cargo_configuration_path(Path::new(&path)),
                "{path:?} is not a Cargo configuration file"
            );
            if oid.is_none() || present == Some(false) {
                continue;
            }
            let Some(source) = source else {
                failures.push(format!("{path}: retained configuration source is missing"));
                continue;
            };
            match RustCargoConfigDocument::from_source_bytes(&source) {
                Ok(document) => files.push((PathBuf::from(path), document)),
                Err(error) => failures.push(format!("{path}: {error}")),
            }
        }
        Ok(if failures.is_empty() {
            Ok(RustCargoConfiguration::from_files(files))
        } else {
            Err(failures)
        })
    }

    /// Load only the requested selected manifests, with identity evidence for
    /// both present and absent paths. Never consults the filesystem.
    ///
    /// The third element lists each requested manifest that is selected but
    /// unreadable, as the whole-index loader words its inventory errors. A
    /// path with no selected manifest is not a failure.
    #[doc(hidden)]
    pub fn rust_selected_manifest_mounts_at_paths(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        paths: &[String],
    ) -> Result<(Vec<RustSelectedManifestMount>, [u8; 32], Vec<String>)> {
        let mut statement = conn.prepare_cached(SQL_SELECTED_CONFIGURATION_INPUTS_AT_PATHS)?;
        let rows = statement.query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                serde_json::to_string(paths).expect("manifest paths serialize")
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<Vec<u8>>>(2)?,
                ))
            },
        )?;
        let mut hash = brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher::new(
            b"rust-route-naming-inputs:v1",
        );
        let mut manifests = Vec::new();
        let mut failures = Vec::new();
        for row in rows {
            let (path, oid, source) = row?;
            hash.value(path.as_bytes());
            hash.value(oid.as_deref().unwrap_or("").as_bytes());
            let Some(oid) = oid else {
                continue;
            };
            let Some(source) = source else {
                failures.push(format!("{path}: retained manifest source is missing"));
                continue;
            };
            match parse_selected_manifest(&path, &oid, source)? {
                Ok(manifest) => manifests.push(manifest),
                Err(error) => failures.push(format!("{path}: {error}")),
            }
        }
        Ok((manifests, hash.finish(), failures))
    }
}

/// The selected Rust configuration input (a manifest or a Cargo configuration
/// file) at each requested path, with a NULL version for an absent path.
const SQL_SELECTED_CONFIGURATION_INPUTS_AT_PATHS: &str =
    "SELECT requested.value, versions.blob_oid, sources.source_bytes, versions.file_present
     FROM json_each(?4) AS requested
     LEFT JOIN workspace_file_versions AS versions
       ON versions.rel_path = requested.value
      AND versions.workspace_id = ?1 AND versions.lang = 'rust'
      AND versions.generation = ?2 AND versions.input_kind = 'configuration'
      AND versions.valid_from <= ?3
      AND (versions.valid_until IS NULL OR ?3 < versions.valid_until)
     LEFT JOIN workspace_input_sources AS sources
       ON sources.content_oid = versions.blob_oid
     ORDER BY requested.value";
pub(super) const SQL_WORKSPACE_FILE_VERSIONS_2: &str = "SELECT versions.file_version_id, versions.rel_path, versions.blob_oid, sources.source_bytes
                 FROM workspace_file_versions AS versions
                 LEFT JOIN workspace_input_sources AS sources ON sources.content_oid = versions.blob_oid
                 WHERE versions.workspace_id = ?1 AND versions.lang = 'rust' AND versions.generation = ?2
                   AND versions.input_kind = 'configuration' AND versions.valid_from <= ?3
                   AND (versions.valid_until IS NULL OR ?3 < versions.valid_until)
                 ORDER BY versions.rel_path";
pub(super) const SQL_SELECTED_WORKSPACE_FILE_VERSIONS_3: &str =
    "SELECT files.rel_path, files.blob_oid FROM selected_workspace_file_versions AS files
                 WHERE files.lang = 'rust' ORDER BY files.rel_path";
// Summary-only repair uses the exact completed revision even when another
// pass has already advanced some open topology rows.
pub(super) const SQL_RUST_CRATE_RECONCILIATION_CURRENT: &str =
    "SELECT 1 FROM rust_crate_reconciliations
     WHERE workspace_id = ?1 AND generation = ?2 AND revision = ?3 AND derivation_identity = ?4
       AND EXISTS (
           SELECT 1 FROM rust_unit_manifest_binding_receipts
           WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3
             AND roster = 'cargo' AND derivation_identity = ?4
       )
       AND EXISTS (
           SELECT 1 FROM rust_unit_manifest_binding_receipts
           WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND revision = ?3
             AND roster = 'detached' AND derivation_identity = ?4
       )
       AND NOT EXISTS(
           SELECT 1 FROM rust_package_route_active_attempts
           WHERE workspace_id = ?1 AND generation = ?2 AND revision >= ?3
       )";
/// Carry reads open topology rows. It must reject later partial publication.
/// Package relinks can commit independently of the marker and open new route
/// versions. Retirements without successors commit with the marker.
pub(super) const SQL_RUST_CRATE_LATER_PUBLICATION: &str = "SELECT EXISTS (
         SELECT 1 FROM rust_unit_manifest_binding_receipts AS later_receipt
         WHERE later_receipt.workspace_id = ?1 AND later_receipt.lang = 'rust'
           AND later_receipt.generation = ?2 AND later_receipt.revision > ?3
     ) OR EXISTS (
         SELECT 1 FROM rust_package_route_versions AS later_route
         WHERE later_route.workspace_id = ?1 AND later_route.generation = ?2
           AND later_route.valid_from > ?3
     )";
/// The revision of the last complete reconcile of this generation under this
/// derivation version, at whatever revision that pass ran. The marker table
/// keeps one row per generation; the ORDER BY states the choice rather than
/// relying on that. A pass that fails writes no marker, so the row names the
/// last pass that completed.
pub(super) const SQL_RUST_CRATE_RECONCILIATION_PREVIOUS: &str =
    "SELECT revision FROM rust_crate_reconciliations
     WHERE workspace_id = ?1 AND generation = ?2 AND derivation_identity = ?3
     ORDER BY revision DESC LIMIT 1";
/// The Rust paths the revision log changed in the range (from, to]: a file
/// version that opened or closed at one of those revisions. A path added,
/// changed or removed in the range appears here, whatever its input kind.
pub(super) const SQL_WORKSPACE_FILE_CHANGES_BETWEEN: &str = "SELECT DISTINCT versions.rel_path
     FROM workspace_file_versions AS versions
     WHERE versions.workspace_id = ?1 AND versions.lang = 'rust' AND versions.generation = ?2
       AND ((versions.valid_from > ?3 AND versions.valid_from <= ?4)
         OR (versions.valid_until > ?3 AND versions.valid_until <= ?4))";
pub(super) const SQL_RELINK_CRATE_MANIFESTS: &str =
    "SELECT version.crate_key,version.valid_from,version.topology_id,current.file_version_id
     FROM rust_crate_versions version
     JOIN workspace_file_versions superseded ON superseded.file_version_id=version.manifest_file_version_id
     JOIN workspace_file_versions current
       ON current.workspace_id=superseded.workspace_id AND current.lang=superseded.lang
      AND current.generation=superseded.generation AND current.input_kind=superseded.input_kind
      AND current.rel_path=superseded.rel_path AND current.valid_from<=?3
      AND (current.valid_until IS NULL OR ?3<current.valid_until)
     WHERE version.workspace_id=?1 AND version.generation=?2 AND version.lang='rust' AND version.valid_until IS NULL
       AND current.file_version_id<>superseded.file_version_id";
pub(super) const SQL_ANALYSIS_EPOCHS_4: &str =
    "SELECT epoch FROM analysis_epochs WHERE lang = 'rust'";
pub(super) const SQL_RUST_CRATE_MODULES_5: &str =
    "SELECT rel_path FROM rust_crate_container_sources WHERE topology_id = ?1";
// Selected topologies are scalar identities, not retained source data. The
// previous carrier supplies unchanged units' claims; an absent projection falls
// back to the same structured module rows used for changed units.
const SQL_TARGET_MAP_CLAIMS: &str = "WITH live AS MATERIALIZED (
 SELECT topology.topology_id,topology.crate_key,topology.target_kind,topology.crate_name,topology.broad_complete,
        json_extract(selected.value,'$[1]') AS carried
 FROM json_each(?1) selected
 JOIN rust_crate_topologies topology ON topology.topology_id=json_extract(selected.value,'$[0]')
), prior AS MATERIALIZED (
 SELECT claim.unit_key,claim.rel_path FROM rust_package_route_versions package
 JOIN rust_package_target_claims claim USING(route_set_id)
 JOIN live ON live.crate_key=claim.unit_key AND live.carried=1 AND live.target_kind<>'detached'
 WHERE package.workspace_id=?2 AND package.generation=?3 AND package.derivation_identity=?5
   AND package.valid_from<=?4 AND (package.valid_until IS NULL OR ?4<package.valid_until)
), unprojected AS MATERIALIZED (
 SELECT live.* FROM live WHERE live.target_kind<>'detached'
   AND NOT EXISTS(SELECT 1 FROM prior WHERE prior.unit_key=live.crate_key)
)
 SELECT live.crate_key,live.target_kind,live.crate_name,prior.rel_path,live.broad_complete
 FROM live JOIN prior ON prior.unit_key=live.crate_key
 UNION ALL
 SELECT live.crate_key,live.target_kind,live.crate_name,source.rel_path,live.broad_complete
 FROM unprojected live LEFT JOIN rust_crate_container_sources source ON source.topology_id=live.topology_id
 UNION ALL
 SELECT live.crate_key,live.target_kind,live.crate_name,NULL,live.broad_complete FROM live WHERE live.target_kind='detached'";

/// Exact selected publications restored into a scoped pass. The only retained
/// scheduler data are the stable unit key and transitional producer locator;
/// no legacy surface digest is read, compared or transported.
pub(super) const SQL_RUST_CRATE_LIVE_TOPOLOGIES: &str = concat!(
    "SELECT selected.unit_key,selected.topology_id,selected.summary_id FROM (",
    super::rust_feature_projections::selected_summary_rows_sql!(),
    ") selected WHERE selected.unit_key IN (SELECT unhex(value) FROM json_each(?5))"
);

// Own-worker staging still writes topology placements until M6c-1.
const INSERT_INACTIVE_PLACEMENT_SQL: &str = "INSERT INTO rust_crate_inactive_placements(
 topology_id,module_path,rel_path,placement,mount_blob_id,mount_start_byte,scope_ordinal,blob_id,activation)
 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)
 ON CONFLICT(topology_id,module_path,rel_path,placement,mount_blob_id,mount_start_byte,scope_ordinal)
 DO UPDATE SET activation = CASE WHEN activation = -1 OR excluded.activation = -1 THEN -1 ELSE 0 END";

#[cfg(test)]
thread_local! { static SCOPE_PROBE_CPU_NS: std::cell::Cell<u128> = const { std::cell::Cell::new(0) }; static SCOPE_PROBE_WORK: std::cell::Cell<(usize,usize)> = const { std::cell::Cell::new((0,0)) }; }

// ?1 contains only this selection's exact (unit key, summary id) witnesses.
const SELECTED_SCOPE_PROBES_SQL: &str = "SELECT unhex(selected.value->>0), probe.rel_path
 FROM json_each(?1) selected
 CROSS JOIN resolution_unit_summary_input_files probe ON probe.summary_id=selected.value->>1
 WHERE probe.source_role='path_probe'";

// ?1 contains this selection's exact (unit key, summary id) witnesses;
// ?2 is a JSON array of case-folded non-.rs changed paths. Filter ?2 to paths
// that exist as a path_probe first (O(|changed|) seeks, exiting immediately on
// unrelated batches), then seek only matching (rel_path, summary_id) pairs for
// selected summaries so neither unrelated paths nor retained history are scanned.
const SELECTED_NON_RS_PROBE_SUMMARIES_SQL: &str = "WITH changed(rel_path) AS MATERIALIZED (
   SELECT DISTINCT input.value
   FROM json_each(?2) input
   WHERE EXISTS(
     SELECT 1 FROM resolution_unit_summary_input_files probe
       INDEXED BY resolution_unit_summary_input_files_path
     WHERE probe.rel_path=input.value
       AND probe.source_role='path_probe'
   )
 )
 SELECT DISTINCT unhex(selected.value->>0)
 FROM changed
 CROSS JOIN json_each(?1) selected
 WHERE EXISTS(
   SELECT 1 FROM resolution_unit_summary_input_files probe
     INDEXED BY resolution_unit_summary_input_files_path
   WHERE probe.rel_path=changed.rel_path
     AND probe.summary_id=selected.value->>1
     AND probe.source_role='path_probe'
 )";

// ?1 contains this selection's exact (unit key, summary id) witnesses.
// Used only on .gitignore / .bifrostignore edits; skips complete summaries
// before checking whether a partial summary carries any non-.rs path probe.
const SELECTED_PARTIAL_NON_RS_PROBED_UNITS_SQL: &str = "SELECT unhex(selected.value->>0)
 FROM json_each(?1) selected
 LEFT JOIN rust_resolution_unit_summary_contexts ctx
   ON ctx.summary_id=selected.value->>1
 WHERE COALESCE(ctx.broad_complete, 0) != 1
   AND EXISTS(
     SELECT 1 FROM resolution_unit_summary_input_files probe
     WHERE probe.summary_id=selected.value->>1
       AND probe.source_role='path_probe'
       AND lower(probe.rel_path) NOT LIKE '%.rs'
       AND lower(probe.rel_path) != 'cargo.toml'
       AND lower(probe.rel_path) NOT LIKE '%/cargo.toml'
   )";

pub(super) const SQL_RUST_CRATE_TOPOLOGIES_FOR_PATH: &str = "SELECT unhex(selected.value->>0)
 FROM json_each(?1) selected
 WHERE EXISTS(SELECT 1 FROM resolution_unit_summary_members member
   WHERE member.summary_id=selected.value->>1 AND member.rel_path=?2)
 OR EXISTS(SELECT 1 FROM resolution_unit_summary_input_files input
   WHERE input.summary_id=selected.value->>1 AND input.source_role IN ('inactive_source','path_probe')
     AND input.rel_path=?2)";

// Visit the sealed direct-edge index from the moved key. Stale producer
// versions still describe prior edges; they cannot authorize carry.
pub(super) const SQL_RUST_SUMMARY_DIRECT_DEPENDENTS: &str = "SELECT DISTINCT versions.unit_key
    FROM resolution_unit_summary_dependencies edge INDEXED BY resolution_unit_summary_dependencies_unit
    CROSS JOIN resolution_unit_summary_versions versions INDEXED BY resolution_unit_summary_versions_summary
      ON versions.summary_id=edge.summary_id
    CROSS JOIN resolution_unit_summaries summary ON summary.summary_id=versions.summary_id
    WHERE edge.dependency_unit_key=?3 AND edge.boundary='workspace'
      AND versions.workspace_id=?1 AND versions.lang='rust' AND versions.generation=?2
      AND versions.profile_digest=zeroblob(32) AND versions.valid_from<=?4
      AND (versions.valid_until IS NULL OR ?4<versions.valid_until)
      AND summary.publication_state='complete'";

pub(super) const SQL_RUST_PREPARED_DEPENDENTS: &str =
    "SELECT DISTINCT crate_key FROM temp.rust_schedule_dependencies WHERE dependency_key=?1";

pub(super) fn schedule_moved_dependents(
    source: &Connection,
    schedule: &Connection,
    snapshot: &WorkspaceSnapshotId,
    provider: &CrateKey,
    reason: &str,
) -> Result<()> {
    let mut owners = source
        .prepare_cached(SQL_RUST_SUMMARY_DIRECT_DEPENDENTS)?
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                provider,
                snapshot.revision
            ],
            |row| row.get::<_, CrateKey>(0),
        )?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    // Set difference is the discovery fallback. A prepared edge missing from
    // the sealed result is evidence the selected receipt cannot prove that
    // owner's current inventory. An empty reverse result certifies nothing.
    for owner in schedule
        .prepare_cached(SQL_RUST_PREPARED_DEPENDENTS)?
        .query_map([provider], |row| row.get::<_, CrateKey>(0))?
    {
        owners.insert(owner?);
    }
    let mut insert = schedule.prepare_cached(
        "INSERT INTO temp.rust_schedule_next(crate_key,admission_reason) VALUES(?1,?2) ON CONFLICT DO NOTHING",
    )?;
    for owner in owners {
        insert.execute(params![owner, reason])?;
    }
    Ok(())
}

/// The chain golden compares the direct edges of intact selected summaries
/// with their compatibility publications at each incremental revision.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test-only reverse-edge parity oracle"
)]
pub fn assert_rust_barrier_direct_edges_match_legacy(store: &AnalyzerStore) -> Result<()> {
    let snapshot = store
        .read_conn()?
        .prepare_cached(
            "SELECT workspace_id,generation,revision FROM workspace_heads WHERE lang='rust'",
        )?
        .query_row([], |row| {
            Ok(WorkspaceSnapshotId {
                workspace_id: super::WorkspaceId(row.get(0)?),
                lang: "rust".into(),
                generation: super::GenerationId::from_persisted(row.get(1)?),
                revision: row.get(2)?,
            })
        })?;
    let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
    let conn = store.read_conn_for_workspace(&snapshots)?;
    let mut keys = conn.prepare_cached(
        "SELECT unit_key FROM resolution_unit_summary_versions
        WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND valid_until IS NULL",
    )?;
    let mut legacy = conn.prepare_cached(SQL_RUST_CRATE_DEPENDENTS)?;
    let mut sealed = conn.prepare_cached(SQL_RUST_SUMMARY_DIRECT_DEPENDENTS)?;
    for key in keys.query_map(
        params![snapshot.workspace_id.as_str(), snapshot.generation.0],
        |row| row.get::<_, CrateKey>(0),
    )? {
        let key = key?;
        let old = legacy
            .query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    key,
                    derivation_identity()
                ],
                |row| row.get::<_, CrateKey>(0),
            )?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        let new = sealed
            .query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    key,
                    snapshot.revision
                ],
                |row| row.get::<_, CrateKey>(0),
            )?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        assert_eq!(old, new, "direct reverse edges for {key:?}");
    }
    Ok(())
}

/// The live crates that depend on one crate.
///
/// A changed or unknown dependency summary output reaches these consumers.
/// An unchanged output cuts them off; the summary comparison also covers
/// the topology surface that each consumer's topology digest folds.
// The id was captured from an exact selected publication before workers ran.
const PREVIOUS_MEMBER_PATHS_SQL: &str =
    "SELECT DISTINCT rel_path FROM resolution_unit_summary_members WHERE summary_id=?1";

pub(super) const SELECTED_MEMBER_PATHS_SQL: &str = concat!(
 "SELECT DISTINCT member.rel_path FROM (",
 super::rust_feature_projections::selected_summary_rows_sql!(),
 ") selected CROSS JOIN resolution_unit_summary_members member ON member.summary_id=selected.summary_id
 WHERE selected.unit_key=?3");

pub(super) const SELECTED_DETACHED_AT_PATH_SQL: &str = concat!(
    "SELECT selected.topology_id FROM resolution_unit_summary_members member INDEXED BY resolution_unit_summary_members_path CROSS JOIN (",
    super::rust_feature_projections::selected_summary_rows_sql!(),
    ") selected ON selected.summary_id=member.summary_id
 WHERE member.rel_path=?3 AND selected.target_kind='detached'
 AND EXISTS(SELECT 1 FROM rust_resolution_unit_summary_placement_attributes placement
   WHERE placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
     AND placement.module_path='crate' AND placement.placement='root'
     AND placement.source_kind='declared' AND member.source_role='declared')"
);

#[cfg(any(test, feature = "test-support"))]
pub(super) const SELECTED_DETACHED_UNITS_SQL: &str = concat!(
    "SELECT DISTINCT selected.unit_key,selected.topology_id,member.rel_path FROM (",
    super::rust_feature_projections::selected_summary_rows_sql!(),
    ") selected JOIN resolution_unit_summary_members member ON member.summary_id=selected.summary_id
      JOIN rust_resolution_unit_summary_placement_attributes placement ON placement.summary_id=member.summary_id AND placement.member_ordinal=member.member_ordinal
      WHERE placement.module_path='crate' AND placement.placement='root'
        AND placement.source_kind='declared' AND member.source_role='declared'
        AND selected.target_kind='detached'
        AND selected.topology_id IN (SELECT value FROM json_each(?3))"
);

#[cfg(any(test, feature = "test-support"))]
pub(super) const SQL_RUST_CRATE_DEPENDENTS: &str = concat!(
    "SELECT DISTINCT selected.unit_key FROM resolution_unit_summary_dependencies dependency INDEXED BY resolution_unit_summary_dependencies_unit CROSS JOIN (",
    super::rust_feature_projections::selected_summary_rows_sql!(),
    ") selected ON selected.summary_id=dependency.summary_id WHERE dependency.dependency_unit_key=?3"
);

pub(super) const SQL_RUST_CONTENT_CONSUMERS: &str = concat!(
 "WITH changed(unit_key) AS MATERIALIZED (SELECT unhex(value) FROM json_each(?3)), selected AS NOT MATERIALIZED (",
 super::rust_feature_projections::selected_summary_rows_sql!(),
 ") SELECT selected.unit_key FROM changed
 CROSS JOIN resolution_unit_summary_dependencies dependency INDEXED BY resolution_unit_summary_dependencies_unit
   ON dependency.dependency_unit_key=changed.unit_key
 CROSS JOIN selected ON selected.summary_id=dependency.summary_id
 UNION SELECT selected.unit_key FROM changed
 CROSS JOIN resolution_unit_summary_consumed_units consumed INDEXED BY resolution_unit_summary_consumed_units_reverse
   ON consumed.consumed_unit_key=changed.unit_key
 CROSS JOIN selected ON selected.summary_id=consumed.summary_id
 EXCEPT SELECT unhex(value) FROM json_each(?5)");
pub(super) const SQL_RUST_CONTENT_UNSCHEDULED_OWNERS: &str = concat!(
    "SELECT selected.unit_key,selected.topology_id,selected.target_kind,selected.crate_name FROM json_each(?3) keys CROSS JOIN (",
    super::rust_feature_projections::selected_summary_rows_sql!(),
    ") selected ON selected.unit_key=unhex(keys.value)"
);

// Recorded non-direct readers must also reverify actual foreign content when
// a selected topology moves without moving its symbolic summary output. Rust
// uses the schema-enforced singleton profile; direct edges are queried above.
#[cfg(any(test, feature = "test-support"))]
pub(super) const SQL_RUST_CRATE_TRANSITIVE_CONSUMERS: &str = concat!(
    "SELECT DISTINCT selected.unit_key FROM resolution_unit_summary_consumed_units consumed
 INDEXED BY resolution_unit_summary_consumed_units_reverse CROSS JOIN (",
    super::rust_feature_projections::selected_summary_rows_sql!(),
    ") selected ON selected.summary_id=consumed.summary_id WHERE consumed.consumed_unit_key=?3"
);

#[doc(hidden)]
pub const CREATE_PENDING_CRATES_SQL: &str =
    "CREATE TEMP TABLE IF NOT EXISTS rust_crate_pending_keys(
    crate_key BLOB NOT NULL PRIMARY KEY,
    component_key BLOB NOT NULL
) WITHOUT ROWID, STRICT";
#[doc(hidden)]
pub const INSERT_PENDING_CRATE_SQL: &str =
    "INSERT INTO temp.rust_crate_pending_keys(crate_key, component_key) VALUES(?1, ?2)";
#[doc(hidden)]
pub const SQL_RUST_CRATE_PENDING_ANCESTORS: &str = include_str!("rust_crate_pending_ancestors.sql");

pub(super) const SQL_RUST_CRATE_VERSIONS_6: &str = "SELECT crate_key, valid_from FROM rust_crate_versions WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND valid_until IS NULL";
#[doc(hidden)]
pub const SQL_BLOBS_8: &str = "SELECT blob_oid FROM blobs WHERE id = ?1";
pub(super) const SQL_RUST_CRATE_TOPOLOGIES_9: &str = "SELECT topology_id, export_surface_digest FROM rust_crate_topologies WHERE topology_digest = ?1 AND publication_state = 'complete'";
pub(super) const SQL_RUST_CRATE_TOPOLOGIES_10: &str = "INSERT INTO rust_crate_topologies(topology_digest, crate_key, producer_epoch, target_kind, crate_name, edition, prelude, cfg_atoms, inventory_complete, publication_state, broad_complete, extern_prelude_open, broad_partial_scope, workspace_root_dir) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?9, jsonb(?7), ?8, 'building', ?10, ?11, ?12, ?13)";
/// The crate root file's top-level inner attribute names, for the crate's
/// prelude: `no_core` selects none, `no_std` selects core, and otherwise the
/// crate uses std's.
pub(super) const SQL_ROOT_INNER_ATTRIBUTES: &str =
    "SELECT name FROM source_rust_inner_attributes WHERE blob_id = ?1 ORDER BY ordinal";
pub(super) const SQL_RUST_CRATE_MODULES_11: &str =
    "INSERT INTO rust_crate_container_sources VALUES(?1, ?2, ?3, ?4, ?5, ?6, NULL, ?7)";
#[doc(hidden)]
pub const SQL_RUST_CRATE_DEPENDENCIES_12: &str =
    "INSERT INTO rust_crate_dependencies VALUES(?1, ?2, ?3, ?4, ?5)";
pub(super) const SQL_RUST_CRATE_GAPS_13: &str = "INSERT INTO rust_crate_gaps VALUES(?1, ?2, ?3, jsonb(?4)) ON CONFLICT(topology_id, gap_kind, subject) DO NOTHING";
pub(super) const SQL_RUST_CRATE_TOPOLOGIES_14: &str = "UPDATE rust_crate_topologies SET export_surface_digest = ?1, publication_state = 'complete' WHERE topology_id = ?2";
pub(super) const SQL_RUST_CRATE_VERSIONS_15: &str = "SELECT topology_id, valid_from, manifest_file_version_id FROM rust_crate_versions WHERE workspace_id = ?1 AND lang = 'rust' AND generation = ?2 AND crate_key = ?3 AND valid_until IS NULL";
// The two ways `end_open_crate_version` ends an open row, bound alike: close it
// at a later revision, or withdraw the one this revision opened.
pub(super) const SQL_RUST_CRATE_VERSIONS_16: &str = "UPDATE rust_crate_versions SET valid_until = ?1 WHERE workspace_id = ?2 AND lang = 'rust' AND generation = ?3 AND crate_key = ?4 AND valid_until IS NULL";
pub(super) const SQL_RUST_CRATE_VERSIONS_WITHDRAW: &str = "DELETE FROM rust_crate_versions WHERE workspace_id = ?2 AND lang = 'rust' AND generation = ?3 AND crate_key = ?4 AND valid_from = ?1 AND valid_until IS NULL";
pub(super) const SQL_RUST_CRATE_VERSIONS_17: &str =
    "INSERT INTO rust_crate_versions VALUES(?1, 'rust', ?2, ?3, ?4, NULL, ?5, ?6)";
static BARRIER_STAGE_FRONTIERS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        "WITH wave_frontiers AS MATERIALIZED (
            SELECT frontier.frontier_id,frontier.consumer_unit,
              frontier.provider_count,frontier.reader_count,
              frontier.key_count,frontier.footprint_count
            FROM temp.rust_unit_summary_proven_owners owners
            CROSS JOIN temp.rust_unit_summary_units units ON units.crate_key=owners.unit_key
            CROSS JOIN temp.unit_summary_order ordered ON ordered.unit_id=units.unit_id
            CROSS JOIN temp.rust_unit_summary_carried carried ON carried.unit_id=units.unit_id
            CROSS JOIN main.rust_crate_topologies topology ON topology.topology_id=units.topology_id
            CROSS JOIN main.rust_content_frontiers frontier ON frontier.workspace_id=?1
              AND frontier.generation=?2
              AND frontier.consumer_unit=owners.unit_key
              AND frontier.content_key=topology.topology_digest
            WHERE units.attempted=1 AND ordered.unit_key=owners.unit_key
              AND frontier.topology_id=topology.topology_id
              AND frontier.summary_id=carried.summary_id
              AND frontier.derivation_identity=?5
        ),
        cr_foreign AS (
            SELECT crate_key,topology_id FROM temp.rust_unit_summary_units
            WHERE topology_id IS NOT NULL AND pending=0
        ),
        selected_publications AS ({}),
        current_publications AS (
            SELECT selected_publications.crate_key,candidate.summary_id,candidate.summary_digest,cr_foreign.topology_id
            FROM selected_publications JOIN cr_foreign USING(crate_key)
            JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=selected_publications.summary_id
            WHERE candidate.unit_key=selected_publications.crate_key AND {}
        )
        INSERT INTO temp.rust_unit_summary_barrier_frontiers(frontier_id,consumer_unit)
        SELECT frontier.frontier_id,frontier.consumer_unit
        FROM wave_frontiers frontier
        WHERE {}",
        derivation::selected_publication_rows_sql!("cr_foreign"),
        super::unit_summaries::summary_intact!(),
        super::rust_frontier_evidence::frontier_member_census_sql(
            // The loader's changed set: the provider's captured
            // publication differs from its selected summary now.
            "provider.captured_publication_digest IS NOT (SELECT current.summary_digest
              FROM current_publications current
              WHERE current.crate_key=provider.provider_unit)"
        )
    )
});
pub(super) const BARRIER_FRONTIER_TRANSITIONS_SQL: &str = concat!(
    "WITH cr_foreign AS (
        SELECT crate_key,topology_id FROM temp.rust_unit_summary_units
        WHERE topology_id IS NOT NULL AND pending=0
      ), selected_publications AS (",
    derivation::selected_publication_rows_sql!("cr_foreign"),
    "), current_publications AS (
        SELECT selected_publications.crate_key,candidate.summary_id,candidate.summary_digest,cr_foreign.topology_id
        FROM selected_publications JOIN cr_foreign USING(crate_key)
        JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=selected_publications.summary_id
        WHERE candidate.unit_key=selected_publications.crate_key AND ",
    super::unit_summaries::summary_intact!(),
    ")
    SELECT DISTINCT provider.provider_unit,provider.captured_publication_digest,
      selected.topology_id
    FROM temp.rust_unit_summary_barrier_frontiers frontiers
    CROSS JOIN main.rust_frontier_providers provider ON provider.frontier_id=frontiers.frontier_id
    CROSS JOIN temp.rust_unit_summary_units selected ON selected.crate_key=provider.provider_unit
    CROSS JOIN current_publications current ON current.crate_key=selected.crate_key
    WHERE selected.pending=0 AND provider.availability='present'
      AND provider.captured_publication_digest<>current.summary_digest
      AND provider.provider_unit<>frontiers.consumer_unit"
);
pub(super) const BARRIER_FRONTIER_MEMBERSHIP_SQL: &str = concat!(
    "SELECT json_group_array(hex(frontiers.consumer_unit)),json_group_array(frontiers.frontier_id)
    FROM temp.rust_unit_summary_barrier_frontiers frontiers
    WHERE NOT EXISTS(SELECT 1 FROM main.rust_frontier_providers provider
        LEFT JOIN temp.rust_unit_summary_units selected ON selected.crate_key=provider.provider_unit
        LEFT JOIN main.resolution_unit_summary_versions versions
          ON versions.workspace_id=?1 AND versions.lang='rust' AND versions.generation=?2
          AND versions.unit_key=selected.crate_key AND versions.profile_digest=zeroblob(32)
          AND versions.valid_from<=?3 AND (versions.valid_until IS NULL OR versions.valid_until>?3)
        LEFT JOIN main.rust_resolution_unit_summary_versions rust_versions
          ON rust_versions.workspace_id=versions.workspace_id AND rust_versions.lang=versions.lang
          AND rust_versions.generation=versions.generation AND rust_versions.unit_key=versions.unit_key
          AND rust_versions.profile_digest=versions.profile_digest AND rust_versions.valid_from=versions.valid_from
          AND rust_versions.summary_id=versions.summary_id AND rust_versions.topology_id=selected.topology_id
        LEFT JOIN main.resolution_unit_summaries candidate
          ON candidate.summary_id=versions.summary_id AND candidate.summary_id=rust_versions.summary_id
          AND candidate.unit_key=selected.crate_key AND candidate.lang='rust' AND candidate.unit_kind='rust_crate'
          AND candidate.derivation_identity=?4
          AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
          AND candidate.complete=1 AND candidate.publication_state='complete'
          AND ",
    super::unit_summaries::summary_intact!(),
    "
        LEFT JOIN main.rust_frontier_readers reader USING(provider_id)
        WHERE provider.frontier_id=frontiers.frontier_id AND (
          provider.provider_unit=frontiers.consumer_unit OR provider.availability<>'present'
          OR selected.topology_id IS NULL OR selected.pending<>0 OR candidate.summary_id IS NULL
          OR reader.reader NOT IN (SELECT value FROM json_each(?5))
          OR provider.captured_publication_digest IS NULL
          OR (provider.captured_publication_digest<>candidate.summary_digest
            AND (reader.reader IS NULL OR NOT EXISTS(SELECT 1 FROM temp.rust_unit_summary_family_certificates certificate
              WHERE certificate.provider_unit=provider.provider_unit
                AND certificate.old_digest=provider.captured_publication_digest
                AND certificate.topology_id=selected.topology_id)))))"
);
#[cfg(any(test, feature = "test-support"))]
pub(super) fn sql_pins() -> Vec<(&'static str, &'static str, usize)> {
    let mut pins = vec![
        (
            "rust_crate_repair_version_candidates",
            super::rust_unit_summaries::REPAIR_VERSION_CANDIDATES_SQL,
            5,
        ),
        (
            "rust_crate_previous_member_paths",
            PREVIOUS_MEMBER_PATHS_SQL,
            1,
        ),
        ("rust_crate_insert_module", INSERT_MODULE_SQL, 3),
        (
            "rust_crate_selected_live_summaries",
            SQL_RUST_CRATE_LIVE_TOPOLOGIES,
            5,
        ),
        (
            "rust_crate_selected_member_paths",
            SELECTED_MEMBER_PATHS_SQL,
            4,
        ),
        (
            "rust_crate_selected_detached_units",
            SELECTED_DETACHED_UNITS_SQL,
            4,
        ),
        (
            "rust_crate_selected_detached_at_path",
            SELECTED_DETACHED_AT_PATH_SQL,
            4,
        ),
        (
            "rust_crate_selected_summary_paths",
            SQL_RUST_CRATE_TOPOLOGIES_FOR_PATH,
            2,
        ),
        (
            "rust_crate_selected_summary_probe_batch",
            SELECTED_SCOPE_PROBES_SQL,
            1,
        ),
        (
            "rust_crate_selected_non_rs_probe_summaries",
            SELECTED_NON_RS_PROBE_SUMMARIES_SQL,
            2,
        ),
        (
            "rust_crate_selected_partial_non_rs_probed_units",
            SELECTED_PARTIAL_NON_RS_PROBED_UNITS_SQL,
            1,
        ),
        (
            "rust_crate_selected_summary_dependents",
            SQL_RUST_CRATE_DEPENDENTS,
            4,
        ),
        (
            "rust_crate_content_consumers",
            SQL_RUST_CONTENT_CONSUMERS,
            5,
        ),
        (
            "rust_crate_selected_summary_unscheduled_owners",
            SQL_RUST_CONTENT_UNSCHEDULED_OWNERS,
            4,
        ),
        (
            "rust_crate_transitive_consumers",
            SQL_RUST_CRATE_TRANSITIVE_CONSUMERS,
            4,
        ),
        (
            "rust_crate_schedule_visible_topologies",
            RUST_VISIBLE_TOPOLOGIES_SQL.as_str(),
            1,
        ),
        (
            "rust_crate_schedule_visible_topology",
            RUST_VISIBLE_TOPOLOGY_SQL.as_str(),
            2,
        ),
        ("rust_crate_insert_naming", INSERT_NAMING_SQL, 4),
        ("rust_crate_insert_pending_key", INSERT_PENDING_CRATE_SQL, 2),
        (
            "rust_crate_pending_ancestors",
            SQL_RUST_CRATE_PENDING_ANCESTORS,
            4,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_topologies_1",
            DELETE_UNBOUND_TOPOLOGIES_SQL,
            0,
        ),
        (
            "rust_crate_reconcile_sql_workspace_file_versions_2",
            SQL_WORKSPACE_FILE_VERSIONS_2,
            3,
        ),
        (
            "rust_crate_reconcile_sql_selected_workspace_file_versions_3",
            SQL_SELECTED_WORKSPACE_FILE_VERSIONS_3,
            0,
        ),
        (
            "rust_crate_reconcile_sql_reconciliation_previous",
            SQL_RUST_CRATE_RECONCILIATION_PREVIOUS,
            3,
        ),
        (
            "rust_crate_reconcile_sql_workspace_file_changes_between",
            SQL_WORKSPACE_FILE_CHANGES_BETWEEN,
            4,
        ),
        (
            "rust_crate_reconcile_sql_analysis_epochs_4",
            SQL_ANALYSIS_EPOCHS_4,
            0,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_containers_5",
            SQL_RUST_CRATE_MODULES_5,
            1,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_versions_6",
            SQL_RUST_CRATE_VERSIONS_6,
            2,
        ),
        ("rust_crate_replaced_blob_id", REPLACED_BLOB_ID_SQL, 4),
        ("rust_crate_reinsert_blob", REINSERT_BLOB_SQL, 5),
        ("rust_crate_reconcile_sql_blobs_8", SQL_BLOBS_8, 1),
        (
            "rust_crate_reconcile_sql_rust_crate_topologies_9",
            SQL_RUST_CRATE_TOPOLOGIES_9,
            1,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_topologies_10",
            SQL_RUST_CRATE_TOPOLOGIES_10,
            13,
        ),
        (
            "rust_crate_reconcile_sql_root_inner_attributes",
            SQL_ROOT_INNER_ATTRIBUTES,
            1,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_containers_11",
            SQL_RUST_CRATE_MODULES_11,
            7,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_dependencies_12",
            SQL_RUST_CRATE_DEPENDENCIES_12,
            5,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_gaps_13",
            SQL_RUST_CRATE_GAPS_13,
            4,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_topologies_14",
            SQL_RUST_CRATE_TOPOLOGIES_14,
            2,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_versions_15",
            SQL_RUST_CRATE_VERSIONS_15,
            3,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_versions_16",
            SQL_RUST_CRATE_VERSIONS_16,
            4,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_versions_withdraw",
            SQL_RUST_CRATE_VERSIONS_WITHDRAW,
            4,
        ),
        (
            "rust_crate_reconcile_sql_rust_crate_versions_17",
            SQL_RUST_CRATE_VERSIONS_17,
            6,
        ),
    ];
    pins.extend(derivation::sql_pins());
    pins.extend(declaration_placements::sql_pins());
    pins.extend(super::rust_frontier_evidence::sql_pins());
    pins.extend(derivation::foreign_capture::family_sql_pins());
    pins.extend(package_routes::sql_pins());
    pins.extend(unit_schedule::sql_pins());
    pins.extend([
        ("rust_crate_target_map_claims", SQL_TARGET_MAP_CLAIMS, 5),
        ("rust_crate_schedule_ready", RUST_READY_WAVE_SQL, 0),
        ("rust_crate_schedule_force", RUST_FORCE_COMPONENT_SQL, 0),
        ("rust_crate_schedule_staged_target", STAGED_TARGET_SQL, 1),
        (
            "rust_crate_schedule_staged_dependencies",
            STAGED_DEPENDENCIES_SQL,
            1,
        ),
        ("rust_crate_schedule_wave_unit", WAVE_UNIT_SQL, 1),
        (
            "rust_crate_schedule_live_availability",
            LIVE_AVAILABILITY_SQL,
            1,
        ),
    ]);
    pins.extend([
        (
            "rust_crate_export_source_edges",
            derivation::EXPORT_SOURCES_SQL,
            0,
        ),
        (
            "rust_crate_export_declarations",
            derivation::DECLARATIONS_SQL,
            0,
        ),
        (
            "rust_crate_import_routes",
            derivation::ROUTES_SQL.as_str(),
            0,
        ),
        ("rust_crate_export_fixpoint", derivation::FIXPOINT_SQL, 0),
        (
            "rust_barrier_stage_frontiers",
            BARRIER_STAGE_FRONTIERS_SQL.as_str(),
            5,
        ),
        (
            "rust_barrier_frontier_transitions",
            BARRIER_FRONTIER_TRANSITIONS_SQL,
            4,
        ),
        (
            "rust_barrier_frontier_membership",
            BARRIER_FRONTIER_MEMBERSHIP_SQL,
            5,
        ),
    ]);
    pins
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn prepare_pin_context(conn: &Connection) -> Result<()> {
    conn.execute_batch(package_routes::CLAIM_STAGE_SQL)?;
    package_routes::prepare_expected_topologies_pin_context(conn)?;
    register_point_export_functions(conn)?;
    conn.execute_batch(unit_schedule::SCHEMA_SQL)?;
    conn.execute_batch(RUST_SCHEDULE_SCHEMA_SQL)?;
    conn.execute_batch(CREATE_PENDING_CRATES_SQL)?;
    conn.execute_batch("CREATE TEMP TABLE IF NOT EXISTS rust_schedule_live(crate_key BLOB PRIMARY KEY, topology_id INTEGER NOT NULL) WITHOUT ROWID, STRICT")?;
    derivation::prepare_tables(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The legacy rows of one walk pass as `WalkGrouper` folds them, checked
    /// against the SQL grouping the walk did before it returned occurrences.
    fn walk_pass_rows(conn: &Connection, root: &str, cfg: &str, admitted: &str) -> Vec<WalkRow> {
        let grouped = format!(
            "SELECT module_path, blob_id, scope_ordinal, rel_path, placement, mount_blob_id,
                    mount_start_byte, activation, parent_path, frontier, depth_capped,
                    (SELECT json_group_array(DISTINCT candidate.value)
                     FROM json_each(walk.path_candidates) AS placed
                     CROSS JOIN json_each(placed.value) AS candidate)
             FROM (SELECT module_path, blob_id, scope_ordinal, rel_path, placement,
                     CASE WHEN placement = 'include' AND activation = 1 AND depth < 256
                          THEN NULL ELSE mount_blob_id END AS mount_blob_id,
                     CASE WHEN placement = 'include' AND activation = 1 AND depth < 256
                          THEN NULL ELSE mount_start_byte END AS mount_start_byte,
                     CASE WHEN activation <> 1 THEN activation WHEN depth = 256 THEN -1
                          ELSE activation END AS activation,
                     parent_path, frontier, depth = 256 AS depth_capped,
                     json_group_array(DISTINCT json(path_candidate))
                       FILTER (WHERE path_candidate IS NOT NULL) AS path_candidates
                   FROM ({MODULE_WALK_SQL}) GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11) AS walk
             ORDER BY 1, 4, 5, 6, 7, 8, 10, 11, 2, 3, 9"
        );
        let oracle: Vec<WalkRow> = conn
            .prepare(&grouped)
            .unwrap()
            .query_map(params![root, cfg, admitted], |row| {
                let mut path_candidates: Vec<String> =
                    serde_json::from_str(&row.get::<_, String>(11)?).unwrap();
                path_candidates.sort();
                Ok(WalkRow {
                    module_path: row.get(0)?,
                    blob: row.get(1)?,
                    scope: row.get(2)?,
                    path: row.get(3)?,
                    placement: row.get(4)?,
                    mount_blob: row.get(5)?,
                    mount_start: row.get(6)?,
                    activation: row.get(7)?,
                    parent_path: row.get(8)?,
                    frontier: row.get(9)?,
                    depth_capped: row.get(10)?,
                    path_candidates,
                })
            })
            .unwrap()
            .map(|row| row.unwrap())
            .collect();
        let mut grouper = WalkGrouper::default();
        let mut statement = conn.prepare(MODULE_WALK_SQL).unwrap();
        let mut walked = statement.query(params![root, cfg, admitted]).unwrap();
        while let Some(row) = walked.next().unwrap() {
            grouper.push(row).unwrap();
        }
        drop(walked);
        let (rows, _) = grouper.finish();
        assert_eq!(rows, oracle, "Rust grouping must equal the SQL grouping");
        rows
    }
    use brokk_bifrost_test_macros::hardwon;

    /// Publishes one empty Rust file as a complete source blob and returns its oid.
    fn publish_empty_member(store: &AnalyzerStore, generation: super::super::GenerationId) -> Oid {
        use super::super::{
            resolution, sealed_families, source_facts, test_blob_file, test_blob_oid,
        };
        use crate::analyzer::Language;
        // The language adapter's full source publisher depends on this
        // crate. An empty Rust file needs only its module root, empty
        // canonical facts and item markers, and an empty resolution bundle.
        let storage = source_facts::SourceFactStorage {
            cost: |facts| {
                let (rows, bytes) = source_facts::rust_items::rust_item_source_cost(
                    &facts.rust_items,
                    &facts.rust_types,
                );
                Some((rows + 3, bytes))
            },
            insert: |tx, blob, facts, cancellation| {
                let root = facts.rust_modules.as_ref().unwrap().root;
                let occurrence = facts.occurrences.occurrence(root);
                tx.execute(
                        "INSERT INTO source_rust_module_manifests
                         (blob_id,facts_version,root_occurrence_id,root_start_byte,root_end_byte,root_provenance)
                         VALUES(?1,1,?2,?3,?4,?5)",
                        params![blob, root.get(), occurrence.range.start_byte, occurrence.range.end_byte,
                            source_facts::provenance_code(occurrence.provenance)],
                    )?;
                tx.execute(
                    "INSERT INTO source_rust_module_scopes VALUES(?1,0,NULL,NULL,'',1,NULL)",
                    [blob],
                )?;
                tx.execute(
                    "INSERT INTO source_rust_module_inventory VALUES(?1,0,0,NULL,'')",
                    [blob],
                )?;
                source_facts::rust_items::insert_rust_item_source_facts_tx(
                    tx,
                    blob,
                    facts,
                    cancellation,
                )
            },
        };
        let source = "";
        let oid = test_blob_oid(source);
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let parsed = brokk_bifrost_rust::declarations::parse_rust_file_with(
            &brokk_bifrost_rust::crate_naming::RustCrateNamingCaches::new(store.retention_budget()),
            &test_blob_file(),
            source,
            &parser.parse(source, None).unwrap(),
        );
        let facts = parsed.source_facts.unwrap();
        store
                .conn
                .execute(move |conn| -> Result<()> {
                    let tx = conn.transaction()?;
                    let fixture = sealed_families::Fixture::new(&tx);
                    tx.execute(
                        "INSERT INTO blobs(blob_oid,lang,generation) VALUES(?1,'rust',?2)",
                        params![oid.to_string(), generation.0],
                    )?;
                    let blob = tx.last_insert_rowid();
                    tx.execute(
                        "INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,
                      stored_unit_count,range_count,signature_count,signature_metadata_count,
                      supertype_count,child_count,import_statement_count,type_identifier_count,
                      is_complete,source_facts_version,publication_witness,declaration_visibility_version)
                     VALUES(?1,'rust',0,'',0,0,0,0,0,0,0,0,1,?2,1,?3)",
                        params![blob, source_facts::SOURCE_FACTS_VERSION,
                            brokk_bifrost_core::analyzer::source_facts::SOURCE_DECLARATION_VISIBILITY_VERSION],
                    )?;
                    let cancellation = crate::CancellationToken::default();
                    source_facts::insert_source_facts_tx(
                        Some(&storage),
                        &tx,
                        blob,
                        &facts,
                        &[],
                        &[],
                        &cancellation,
                    )?;
                    let bundle = resolution::PreparedResolutionBundle::new(
                        Language::Rust,
                        Default::default(),
                        Default::default(),
                        Vec::new(),
                        Default::default(),
                        Vec::new(),
                        Default::default(),
                        Vec::new(),
                        &cancellation,
                    )
                    .unwrap();
                    assert!(resolution::insert_prepared_bundle_tx(
                        &tx,
                        blob,
                        "rust",
                        &bundle,
                        &cancellation
                    )?);
                    assert!(
                        super::super::unit_summaries::member_input_selected(
                            &tx, "rust", blob, &oid.to_string(),
                        )?.is_none(),
                        "the fixture must admit facts without a current surface set"
                    );
                    drop(fixture);
                    tx.commit()?;
                    Ok(())
                })
                .unwrap();
        oid
    }

    #[test]
    #[hardwon("#11173: optional module walks exceeded the retention budget during reconciliation")]
    fn full_reconciliation_preserves_rows_when_module_walks_are_evicted() {
        use super::super::{WorkspaceConfigurationInput, WorkspaceFileRow, WorkspaceId};
        use crate::analyzer::Language;

        type TableRows = Vec<Vec<rusqlite::types::Value>>;
        fn reconcile(capacity: u64) -> (Vec<TableRows>, u64) {
            let owner = RetentionBudget::for_test_capacity(capacity);
            let store =
                AnalyzerStore::open_ephemeral_temp_file(&Default::default(), &owner).unwrap();
            let generation = store
                .ensure_language_epoch_value("rust", "module-walk")
                .unwrap();
            store
                .ensure_resolution_producer_epoch("rust", Language::Rust)
                .unwrap();
            let roots = 12;
            let oid = publish_empty_member(&store, generation);
            let mut configuration = Vec::new();
            let mut files = Vec::new();
            for index in 0..roots {
                configuration.push(WorkspaceConfigurationInput::new(
                    format!("crate{index}/Cargo.toml"),
                    format!("[package]\nname = 'crate{index}'\nversion = '0.1.0'\n")
                        .into_bytes()
                        .into_boxed_slice(),
                ));
                files.push(WorkspaceFileRow {
                    rel_path: format!("crate{index}/src/lib.rs"),
                    blob_oid: oid,
                    decision: None,
                });
            }
            let snapshot = store
                .sync_workspace_inputs_with_rust_listing(
                    &WorkspaceId("a".repeat(64)),
                    "rust",
                    generation,
                    &files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configuration,
                    &[],
                    &[],
                    &[],
                    None,
                )
                .unwrap();
            let cancellation = crate::CancellationToken::default();
            let guard = store
                .summary_pass_gate
                .acquire(&cancellation)
                .unwrap()
                .unwrap();
            let memo = ModuleWalkMemo::new(&owner);
            let region = memo.0.clone();
            let request_budget = store.cache_budget.for_rust_request(&owner);
            let ControlFlow::Continue(report) = store
                .reconcile_rust_crates_with_summary_pass(
                    &snapshot,
                    store
                        .capture_workspace_projection_incarnation(&snapshot)
                        .unwrap(),
                    CrateReconcileScope::Everything,
                    std::sync::Arc::new(guard),
                    std::sync::Arc::new(Mutex::new(Box::new(
                        super::super::rust_unit_summaries::RustUnitSummaries,
                    ))),
                    cancellation,
                    Default::default(),
                    &request_budget,
                    HashSet::new(),
                    memo,
                    None,
                )
                .unwrap()
            else {
                panic!("a full Rust pass has no carried inputs to hydrate");
            };
            assert!(report.failed.is_empty() && !report.cancelled, "{report:?}");
            let fingerprints = store.conn.execute(|conn| {
                conn.query_row(
                    "SELECT count(*) FROM resolution_unit_summary_input_files AS file
                     WHERE file.source_role='path_probe' AND file.input_value_kind='fingerprint'
                       AND EXISTS(SELECT 1 FROM resolution_unit_summary_members member
                         WHERE member.summary_id=file.summary_id AND member.rel_path=file.rel_path)",
                    [],
                    |row| row.get::<_, usize>(0),
                )
            }).unwrap();
            assert_eq!(
                fingerprints, roots,
                "the barrier must supply the admitted probe fingerprints"
            );
            region.run_pending_tasks();
            let stats = region.stats();
            assert_eq!(
                stats.entries, 0,
                "entries live only for the reconciliation pass"
            );
            let rows = store
                .conn
                .execute(|conn| -> rusqlite::Result<_> {
                    [
                        "rust_crate_topologies",
                        "rust_crate_containers",
                        "rust_crate_versions",
                    ]
                    .into_iter()
                    .map(|table| {
                        let mut statement =
                            conn.prepare(&format!("SELECT * FROM {table} ORDER BY 1,2,3"))?;
                        let columns = statement.column_count();
                        statement
                            .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())?
                            .collect()
                    })
                    .collect::<rusqlite::Result<Vec<TableRows>>>()
                })
                .unwrap();
            assert_eq!(rows[0].len(), roots);
            assert_eq!(rows[1].len(), roots);
            (rows, stats.evictions)
        }
        let (roomy, roomy_evictions) = reconcile(64 * 1024 * 1024);
        let (tight, tight_evictions) = reconcile(4 * 1024);
        assert_eq!(roomy_evictions, 0);
        assert!(tight_evictions > 0, "module walks must actually be evicted");
        assert_eq!(roomy, tight);
    }

    /// Delegates to the real Rust language and panics once after the pass has staged.
    struct PanicAfterStaging {
        panic: std::sync::atomic::AtomicBool,
    }
    impl super::super::unit_summaries::UnitSummaryLanguage for PanicAfterStaging {
        fn lang(&self) -> &'static str {
            super::super::rust_unit_summaries::RustUnitSummaries.lang()
        }
        fn unit_kind(&self) -> &'static str {
            super::super::rust_unit_summaries::RustUnitSummaries.unit_kind()
        }
        fn derivation_identity(&self) -> [u8; 32] {
            super::super::rust_unit_summaries::RustUnitSummaries.derivation_identity()
        }
        fn retire_unsettled_on_cancel(&self) -> bool {
            super::super::rust_unit_summaries::RustUnitSummaries.retire_unsettled_on_cancel()
        }
        fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
            super::super::rust_unit_summaries::RustUnitSummaries.stage(conn, snapshot)
        }
        fn stage_unchanged(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            epoch: &str,
        ) -> Result<usize> {
            super::super::rust_unit_summaries::RustUnitSummaries
                .stage_unchanged(conn, snapshot, epoch)
        }
        fn clear_stage(&self, conn: &Connection) -> Result<()> {
            super::super::rust_unit_summaries::RustUnitSummaries.clear_stage(conn)
        }
        fn inputs(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            unit_id: i64,
        ) -> Result<super::super::unit_summaries::UnitInputs> {
            super::super::rust_unit_summaries::RustUnitSummaries.inputs(conn, snapshot, unit_id)
        }
        fn derive(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            unit: &super::super::unit_summaries::UnitInputs,
            dependencies: &[super::super::unit_summaries::ConsumedDependency],
            epoch: &str,
            reader: &mut super::super::unit_summaries::ForeignReader<'_>,
        ) -> Result<super::super::unit_summaries::UnitOutputs> {
            assert!(
                !self.panic.swap(false, std::sync::atomic::Ordering::SeqCst),
                "injected panic after staging"
            );
            super::super::rust_unit_summaries::RustUnitSummaries.derive(
                conn,
                snapshot,
                unit,
                dependencies,
                epoch,
                reader,
            )
        }
        fn write_language_rows(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            unit: &super::super::unit_summaries::UnitInputs,
            dependencies: &[super::super::unit_summaries::ConsumedDependency],
            summary_id: i64,
            reader: &mut super::super::unit_summaries::ForeignReader<'_>,
        ) -> Result<usize> {
            super::super::rust_unit_summaries::RustUnitSummaries.write_language_rows(
                conn,
                snapshot,
                unit,
                dependencies,
                summary_id,
                reader,
            )
        }
        fn publication_digests(
            &self,
            conn: &Connection,
            summary_id: i64,
            hash: brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher,
            budget: Option<&brokk_bifrost_core::retention_budget::RetentionBudget>,
        ) -> Result<super::super::unit_summaries::PublicationDigests> {
            super::super::rust_unit_summaries::RustUnitSummaries
                .publication_digests(conn, summary_id, hash, budget)
        }
        fn write_language_version(
            &self,
            conn: &Connection,
            snapshot: &WorkspaceSnapshotId,
            unit: &super::super::unit_summaries::UnitInputs,
            summary_id: i64,
        ) -> Result<usize> {
            super::super::rust_unit_summaries::RustUnitSummaries
                .write_language_version(conn, snapshot, unit, summary_id)
        }
    }

    #[test]
    #[hardwon(
        "#14219: a panic after summary staging skipped the writer cleanup and the next reconciliation inherited the staged rows"
    )]
    fn a_panic_after_staging_leaves_the_writer_clean_for_the_next_reconciliation() {
        use super::super::{WorkspaceConfigurationInput, WorkspaceFileRow, WorkspaceId};
        use crate::analyzer::Language;

        fn prepared() -> (AnalyzerStore, WorkspaceSnapshotId) {
            let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
            let store =
                AnalyzerStore::open_ephemeral_temp_file(&Default::default(), &owner).unwrap();
            let generation = store
                .ensure_language_epoch_value("rust", "module-walk")
                .unwrap();
            store
                .ensure_resolution_producer_epoch("rust", Language::Rust)
                .unwrap();
            let oid = publish_empty_member(&store, generation);
            let mut configuration = Vec::new();
            let mut files = Vec::new();
            for index in 0..3 {
                configuration.push(WorkspaceConfigurationInput::new(
                    format!("crate{index}/Cargo.toml"),
                    format!("[package]\nname = 'crate{index}'\nversion = '0.1.0'\n")
                        .into_bytes()
                        .into_boxed_slice(),
                ));
                files.push(WorkspaceFileRow {
                    rel_path: format!("crate{index}/src/lib.rs"),
                    blob_oid: oid,
                    decision: None,
                });
            }
            let snapshot = store
                .sync_workspace_inputs_with_rust_listing(
                    &WorkspaceId("a".repeat(64)),
                    "rust",
                    generation,
                    &files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &configuration,
                    &[],
                    &[],
                    &[],
                    None,
                )
                .unwrap();
            (store, snapshot)
        }
        fn rows(store: &AnalyzerStore) -> Vec<Vec<Vec<rusqlite::types::Value>>> {
            store
                .conn
                .execute(|conn| -> rusqlite::Result<_> {
                    [
                        "rust_crate_topologies",
                        "rust_crate_containers",
                        "rust_crate_versions",
                    ]
                    .into_iter()
                    .map(|table| {
                        let mut statement =
                            conn.prepare(&format!("SELECT * FROM {table} ORDER BY 1,2,3"))?;
                        let columns = statement.column_count();
                        statement
                            .query_map([], |row| (0..columns).map(|i| row.get(i)).collect())?
                            .collect()
                    })
                    .collect()
                })
                .unwrap()
        }
        let (store, snapshot) = prepared();
        let panicking = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            store.reconcile_rust_crates_with_language(
                &snapshot,
                store
                    .capture_workspace_projection_incarnation(&snapshot)
                    .unwrap(),
                CrateReconcileScope::Everything,
                Box::new(PanicAfterStaging {
                    panic: std::sync::atomic::AtomicBool::new(true),
                }),
                crate::CancellationToken::default(),
                Default::default(),
                HashSet::new(),
                None,
            )
        }));
        assert!(
            !matches!(panicking, Ok(Ok(_))),
            "the injected panic must surface: {panicking:?}"
        );
        // The same writer runs the next pass; it must not see the aborted pass's staging.
        store.reconcile_rust_crates(&snapshot).unwrap();
        let (fresh, fresh_snapshot) = prepared();
        fresh.reconcile_rust_crates(&fresh_snapshot).unwrap();
        assert_eq!(rows(&store), rows(&fresh));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "c72fa8d28429: a staged detached binding could be published after its workspace revision was retired"
    )]
    #[hardwon(
        "64d8e670e05f: a detached interval at revision 2 survived legacy teardown and prevented publication at recreated revision 1"
    )]
    fn manifest_binding_publication_cannot_restore_a_retired_workspace() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let snapshot = WorkspaceSnapshotId {
            workspace_id: workspace.clone(),
            lang: "rust".into(),
            generation: GenerationId::BOOTSTRAP,
            revision: 2,
        };
        let key = [1; 32];
        let id = workspace.clone();
        store.conn.execute_fixture(move |conn| {
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES(?1, 'rust', 0, 1), (?1, 'rust', 0, 2)",
                [id.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_heads VALUES(?1, 'rust', 0, 2)",
                [id.as_str()],
            )
            .unwrap();
        });
        store
            .publish_manifest_bindings(&snapshot, None, move || {
                Ok((ManifestBindingRoster::Detached(BTreeSet::from([key])), ()))
            })
            .unwrap();
        // The old teardown knows only the workspace parents.
        store
            .conn
            .execute_fixture(|conn| {
                conn.execute_batch("DELETE FROM workspace_heads; DELETE FROM workspace_revisions;")
            })
            .unwrap();

        let error = store
            .publish_manifest_bindings(&snapshot, None, move || {
                Ok((ManifestBindingRoster::Detached(BTreeSet::from([key])), ()))
            })
            .unwrap_err();
        let error = error.to_string();
        assert!(
            error.contains("no workspace revision 2")
                && error.contains(workspace.as_str())
                && error.contains("generation 0"),
            "{error}"
        );
        let conn = store.conn.lock().unwrap();
        let counts: (i64, i64) = conn
            .query_row(
                "SELECT (SELECT count(*) FROM rust_unit_manifest_bindings),
                    (SELECT count(*) FROM rust_unit_manifest_binding_receipts)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(counts, (0, 0));
        assert_eq!(
            rust_unit_manifest_binding(
                &conn,
                &workspace,
                snapshot.generation,
                &key,
                snapshot.revision,
                RustCallerTargetKind::Detached,
            )
            .unwrap(),
            RustUnitManifestBinding::FailClosed(RustUnitManifestBindingFailure::Unpublished)
        );
        drop(conn);

        let id = workspace.clone();
        let revision = store
            .conn
            .execute_fixture(move |conn| -> Result<i64> {
                let tx = conn.transaction()?;
                let revision = super::super::workspace_inputs::open_workspace_revision(
                    &tx,
                    &id,
                    "rust",
                    GenerationId::BOOTSTRAP,
                    None,
                )?;
                tx.commit()?;
                Ok(revision)
            })
            .unwrap();
        assert_eq!(revision, 1);
        let recreated = WorkspaceSnapshotId {
            revision,
            ..snapshot
        };
        store
            .publish_manifest_bindings(&recreated, None, move || {
                Ok((ManifestBindingRoster::Detached(BTreeSet::from([key])), ()))
            })
            .unwrap();
        let conn = store.conn.lock().unwrap();
        assert_eq!(
            rust_unit_manifest_binding(
                &conn,
                &workspace,
                recreated.generation,
                &key,
                recreated.revision,
                RustCallerTargetKind::Detached
            )
            .unwrap(),
            RustUnitManifestBinding::Detached,
        );
    }

    #[test]
    #[hardwon(
        "910c66287bdf: a later Cargo-only receipt prevented an older detached roster from completing"
    )]
    #[hardwon(
        "e5bb7606dd63: replacing a binding at its opening revision erased its empty interval"
    )]
    fn manifest_binding_historical_detached_roster_can_finish_after_newer_cargo() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let workspace = WorkspaceId("a".repeat(64));
        let snapshot = |revision| WorkspaceSnapshotId {
            workspace_id: workspace.clone(),
            lang: "rust".into(),
            generation: GenerationId::BOOTSTRAP,
            revision,
        };
        let id = workspace.clone();
        store.conn.execute_fixture(move |conn| {
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id, lang, generation, revision) VALUES
                 (?1,'rust',0,1), (?1,'rust',0,2), (?1,'rust',0,3)",
                [id.as_str()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_file_versions
                 (file_version_id, workspace_id, lang, generation, rel_path, blob_oid,
                  input_kind, valid_from, file_present)
                 VALUES(1,?1,'rust',0,'Cargo.toml',printf('%040x',1),'configuration',1,1)",
                [id.as_str()],
            )
            .unwrap();
        });
        store
            .publish_manifest_bindings(&snapshot(1), None, || {
                Ok((ManifestBindingRoster::Detached(BTreeSet::new()), ()))
            })
            .unwrap();
        // Both passes reached Cargo and stopped there. The newer pass opened
        // a Cargo interval that the older detached pass must leave alone.
        for (revision, cargo_key) in [(2, [2; 32]), (3, [3; 32])] {
            store
                .publish_manifest_bindings(&snapshot(revision), None, move || {
                    Ok((
                        ManifestBindingRoster::Cargo(BTreeMap::from([(cargo_key, 1)])),
                        (),
                    ))
                })
                .unwrap();
        }
        let detached_key = [4; 32];
        store
            .publish_manifest_bindings(&snapshot(2), None, move || {
                Ok((
                    ManifestBindingRoster::Detached(BTreeSet::from([detached_key])),
                    (),
                ))
            })
            .unwrap();

        store
            .publish_manifest_bindings(&snapshot(2), None, || {
                Ok((ManifestBindingRoster::Detached(BTreeSet::new()), ()))
            })
            .unwrap();
        {
            let conn = store.conn.lock().unwrap();
            assert_eq!(
                rust_unit_manifest_binding(
                    &conn,
                    &workspace,
                    GenerationId::BOOTSTRAP,
                    &detached_key,
                    2,
                    RustCallerTargetKind::Detached
                )
                .unwrap(),
                RustUnitManifestBinding::FailClosed(RustUnitManifestBindingFailure::Missing),
            );
        }
        store
            .publish_manifest_bindings(&snapshot(2), None, move || {
                Ok((
                    ManifestBindingRoster::Detached(BTreeSet::from([detached_key])),
                    (),
                ))
            })
            .unwrap();

        let conn = store.conn.lock().unwrap();
        let binding = |key: &[u8; 32], revision, kind| {
            rust_unit_manifest_binding(
                &conn,
                &workspace,
                GenerationId::BOOTSTRAP,
                key,
                revision,
                kind,
            )
            .unwrap()
        };
        use RustCallerTargetKind::{Detached as DetachedKind, Library};
        use RustUnitManifestBinding::{Bound, Detached, FailClosed};
        use RustUnitManifestBindingFailure::Unpublished;
        let history = conn
            .prepare(
                "SELECT valid_from, valid_until FROM rust_unit_manifest_bindings
             WHERE unit_key=?1 ORDER BY binding_id",
            )
            .unwrap()
            .query_map([detached_key], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(history, [(2, Some(2)), (2, None)]);
        assert_eq!(binding(&detached_key, 2, DetachedKind), Detached);
        assert_eq!(
            binding(&detached_key, 3, DetachedKind),
            FailClosed(Unpublished)
        );
        assert_eq!(binding(&[2; 32], 2, Library), Bound(1));
        assert_eq!(binding(&[3; 32], 3, Library), Bound(1));
    }

    #[test]
    #[hardwon(
        "#13400: an intentionally unavailable dependency forced unrelated healthy crates incomplete"
    )]
    fn unavailable_dependency_never_hides_an_unpublished_dependency() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(unit_schedule::SCHEMA_SQL).unwrap();
        conn.execute_batch(RUST_SCHEDULE_SCHEMA_SQL).unwrap();
        let owner = [1u8; 32];
        let unavailable = [2u8; 32];
        let failed = [3u8; 32];
        conn.execute(
            "INSERT INTO temp.rust_schedule_targets(unit_id,crate_key,manifest_path,root_path,target_kind,crate_name,edition,cfg,features,inventory_complete,features_complete,extern_prelude_open,pending)
             VALUES(1,?1,'Cargo.toml','src/lib.rs','lib','consumer','2021','[]','[]',1,1,0,1)",
            [owner.as_slice()],
        ).unwrap();
        for (ordinal, key) in [unavailable, failed].into_iter().enumerate() {
            conn.execute(
                "INSERT INTO temp.rust_schedule_dependencies VALUES(?1,?2,?3,'normal',?4)",
                params![
                    owner.as_slice(),
                    ordinal as i64,
                    format!("dependency{ordinal}"),
                    key.as_slice()
                ],
            )
            .unwrap();
        }
        conn.execute(
            "INSERT INTO temp.rust_schedule_unavailable VALUES(?1,1)",
            [unavailable.as_slice()],
        )
        .unwrap();
        assert_eq!(
            conn.execute(RUST_READY_WAVE_SQL, []).unwrap(),
            0,
            "a separate unclassified missing dependency still blocks"
        );
        conn.execute(
            "INSERT INTO temp.rust_schedule_live VALUES(?1,1)",
            params![failed.as_slice()],
        )
        .unwrap();
        assert_eq!(
            conn.execute(RUST_READY_WAVE_SQL, []).unwrap(),
            1,
            "a known unavailable dependency does not require a topology"
        );
        assert_eq!(
            conn.query_row("SELECT forced FROM temp.rust_schedule_wave", [], |row| row
                .get::<_, i64>(
                0
            ))
            .unwrap(),
            0
        );
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM temp.rust_schedule_dependencies WHERE dependency_key=?1",
                [unavailable.as_slice()],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1,
            "readiness retains the dependency edge"
        );
        conn.execute_batch(
            "DELETE FROM temp.rust_schedule_wave; DELETE FROM temp.rust_schedule_unavailable;",
        )
        .unwrap();
        assert_eq!(
            conn.execute(RUST_READY_WAVE_SQL, []).unwrap(),
            0,
            "missing publication is not inferred to be intentionally unavailable"
        );
    }

    #[test]
    #[hardwon(
        "#11799: syntax-invalid manifests must keep their own files partial until a nested manifest boundary"
    )]
    fn syntax_errors_stop_at_nested_manifest_boundaries() {
        let manifests = [
            "Cargo.toml",
            "broken/Cargo.toml",
            "broken/nested/Cargo.toml",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        let error = CargoInventoryError {
            path: PathBuf::from("broken/Cargo.toml"),
            category: CargoInventoryErrorCategory::ManifestSyntax,
            diagnostic: "syntax failure".to_owned(),
        };
        assert!(error.affects_detached(Path::new("broken/src/lib.rs"), &manifests));
        assert!(!error.affects_detached(Path::new("elsewhere.rs"), &manifests));
        assert!(!error.affects_detached(Path::new("broken/nested/src/lib.rs"), &manifests));
        for category in [
            CargoInventoryErrorCategory::ManifestSemantics,
            CargoInventoryErrorCategory::MissingSource,
            CargoInventoryErrorCategory::Configuration,
            CargoInventoryErrorCategory::TargetInventory,
        ] {
            let error = CargoInventoryError {
                path: PathBuf::from("broken/Cargo.toml"),
                category,
                diagnostic: "other failure".to_owned(),
            };
            assert!(error.affects_detached(Path::new("elsewhere.rs"), &manifests));
            assert!(error.affects_detached(Path::new("broken/nested/src/lib.rs"), &manifests));
        }
    }

    #[test]
    #[hardwon("#10774+#10830: a target-layout .rs root was parsed as a Cargo manifest")]
    fn cargo_inputs_mount_only_cargo_toml_as_a_manifest() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE workspace_file_versions(
            file_version_id INTEGER PRIMARY KEY, workspace_id, lang, generation,
            input_kind, valid_from, valid_until, rel_path, blob_oid);
            CREATE TABLE workspace_input_sources(content_oid, source_bytes);",
        )
        .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("test".into()),
            lang: "rust".into(),
            generation: super::super::GenerationId(1),
            revision: 1,
        };
        // Every kind of Rust configuration input a package records.
        for (path, source) in [
            ("Cargo.toml", "[package]\nname = 'app'\nversion = '0.1.0'\n"),
            (
                "Cargo.lock",
                "version = 3\n\n[[package]]\nname = 'app'\nversion = '0.1.0'\n",
            ),
            ("rust-toolchain.toml", "[toolchain]\nchannel = 'stable'\n"),
            ("src/bin/tool/main.rs", "mod app;\nfn main() {}\n"),
            (".cargo/config.toml", "[build]\n"),
        ] {
            let oid = Oid::hash_object(git2::ObjectType::Blob, source.as_bytes())
                .unwrap()
                .to_string();
            conn.execute(
                "INSERT INTO workspace_input_sources VALUES(?1, ?2)",
                params![oid, source.as_bytes()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO workspace_file_versions(workspace_id, lang, generation, input_kind,
                 valid_from, valid_until, rel_path, blob_oid)
                 VALUES('test', 'rust', 1, 'configuration', 1, NULL, ?1, ?2)",
                params![path, oid],
            )
            .unwrap();
        }
        let inputs = load_selected_cargo_inputs(&conn, &snapshot).unwrap();
        assert_eq!(
            inputs
                .manifests
                .iter()
                .map(|manifest| manifest.relative_path.clone())
                .collect::<Vec<_>>(),
            [PathBuf::from("Cargo.toml")],
            "Cargo.lock, the toolchain file and a target-layout root are not manifests"
        );
        assert_eq!(
            inputs
                .configuration_files
                .iter()
                .map(|(path, _)| path.clone())
                .collect::<Vec<_>>(),
            [PathBuf::from(".cargo/config.toml")]
        );
        assert!(
            inputs.inventory_errors.is_empty(),
            "{:?}",
            inputs.inventory_errors
        );
    }

    #[test]
    fn rust_route_naming_reads_only_requested_manifests_and_tracks_absence() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE workspace_file_versions(
            workspace_id, lang, generation, input_kind, valid_from, valid_until,
            rel_path, blob_oid, file_present);
            CREATE TABLE workspace_input_sources(content_oid, source_bytes);",
        )
        .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("test".into()),
            lang: "rust".into(),
            generation: super::super::GenerationId(1),
            revision: 1,
        };
        let source = b"[package]\nname = 'app'\nversion = '0.1.0'\n";
        let oid = Oid::hash_object(git2::ObjectType::Blob, source)
            .unwrap()
            .to_string();
        conn.execute(
            "INSERT INTO workspace_input_sources VALUES(?1, ?2)",
            params![oid, source.as_slice()],
        )
        .unwrap();
        for path in ["Cargo.toml", "other/Cargo.toml", "third/Cargo.toml"] {
            conn.execute("INSERT INTO workspace_file_versions VALUES('test','rust',1,'configuration',1,NULL,?1,?2,1)", params![path, oid]).unwrap();
        }
        let paths = vec!["Cargo.toml".to_string(), "src/Cargo.toml".to_string()];
        let (mounts, before, failures) =
            AnalyzerStore::rust_selected_manifest_mounts_at_paths(&conn, &snapshot, &paths)
                .unwrap();
        assert!(failures.is_empty(), "an absent manifest is not a failure");
        assert_eq!(mounts.len(), 1, "unrelated manifests must never be parsed");
        assert_eq!(mounts[0].relative_path, PathBuf::from("Cargo.toml"));
        conn.execute("INSERT INTO workspace_file_versions VALUES('test','rust',1,'configuration',1,NULL,'src/Cargo.toml',?1,1)", params![oid]).unwrap();
        let (mounts, after, _) =
            AnalyzerStore::rust_selected_manifest_mounts_at_paths(&conn, &snapshot, &paths)
                .unwrap();
        assert_eq!(mounts.len(), 2);
        assert_ne!(
            before, after,
            "a formerly absent governing manifest changes identity"
        );
    }

    #[test]
    #[hardwon("#9737: a reader held across reconciliation deadlocked a single-connection store")]
    fn changed_listing_certificate_reconciles_on_pooled_store() {
        // This regression now runs on the pooled store.
        let store = std::sync::Arc::new(AnalyzerStore::open_ephemeral().unwrap());
        let generation = store
            .ensure_language_epoch_value("rust", "single-connection")
            .unwrap();
        let version = super::super::rust_source_listing_derivation_identity();
        let first = store
            .sync_workspace_inputs_with_rust_listing(
                &super::super::WorkspaceId("a".repeat(64)),
                "rust",
                generation,
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                &[],
                Some(crate::analyzer::store::RustListingInput::new(
                    version,
                    Vec::new(),
                )),
            )
            .unwrap();
        store.reconcile_rust_crates_unless_current(&first).unwrap();
        // Only the certificate differs: no file version changed.
        let second = store
            .publish_rust_source_listing(
                &first,
                store
                    .capture_workspace_projection_incarnation(&first)
                    .unwrap(),
                crate::analyzer::store::RustListingInput::new(
                    version,
                    vec![("src/link.rs".into(), "symlink".into())],
                ),
                Default::default(),
            )
            .unwrap();
        assert!(
            store
                .rust_listing_certificates_differ(&first, &second)
                .unwrap()
        );
        let (done, finished) = std::sync::mpsc::channel();
        let worker = std::sync::Arc::clone(&store);
        std::thread::spawn(move || {
            done.send(
                worker
                    .reconcile_rust_crates_unless_current(&second)
                    .map(|_| ()),
            )
            .unwrap();
        });
        finished
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("reconciliation must not wait on a reader its own caller holds")
            .unwrap();
    }

    #[test]
    #[hardwon(
        "#11173: a cancelled topology reconcile still retired units and moved the reconciliation marker"
    )]
    fn cancelled_topology_and_detached_passes_preserve_certificates_and_retry() {
        use super::super::{WorkspaceId, rust_source_listing_derivation_identity};
        // A previously published detached unit has disappeared. Its reached
        // path is still queued, but only a completed pass may retire it.
        let setup = || {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let generation = store
                .ensure_language_epoch_value("rust", "cancel-finalization")
                .unwrap();
            let first = store
                .sync_workspace_inputs_with_rust_listing(
                    &WorkspaceId("a".repeat(64)),
                    "rust",
                    generation,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    Some(crate::analyzer::store::RustListingInput::new(
                        rust_source_listing_derivation_identity(),
                        Vec::new(),
                    )),
                )
                .unwrap();
            store.reconcile_rust_crates_unless_current(&first).unwrap();
            let second = store
                .publish_rust_source_listing(
                    &first,
                    store
                        .capture_workspace_projection_incarnation(&first)
                        .unwrap(),
                    crate::analyzer::store::RustListingInput::new(
                        rust_source_listing_derivation_identity(),
                        vec![("gone.rs".into(), "symlink".into())],
                    ),
                    Default::default(),
                )
                .unwrap();
            store
                .conn
                .execute(move |conn| -> Result<()> {
                    let _fixture = super::super::sealed_families::Fixture::new(conn);
                    conn.execute(
                        SQL_RUST_CRATE_TOPOLOGIES_10,
                        params![
                            [8u8; 32].as_slice(),
                            [9u8; 32].as_slice(),
                            "cancel-finalization",
                            "detached",
                            "gone.rs",
                            "2021",
                            "[]",
                            1,
                            "std",
                            1,
                            0,
                            "none",
                            "",
                        ],
                    )?;
                    let topology = conn.last_insert_rowid();
                    conn.execute(
                        SQL_RUST_CRATE_TOPOLOGIES_14,
                        params![[7u8; 32].as_slice(), topology],
                    )?;
                    conn.execute(
                        SQL_RUST_CRATE_VERSIONS_17,
                        params![
                            first.workspace_id.as_str(),
                            generation.0,
                            [9u8; 32].as_slice(),
                            first.revision,
                            Option::<i64>::None,
                            topology,
                        ],
                    )?;
                    Ok(())
                })
                .unwrap();
            (store, second)
        };
        let rows = |store: &AnalyzerStore| {
            store
                .conn
                .execute(|conn| -> rusqlite::Result<_> {
                    let projections = [
                        "rust_crate_versions",
                        "rust_feature_discoveries",
                        "rust_feature_projections",
                        "resolution_unit_summary_versions",
                        "rust_package_route_publications",
                    ]
                    .into_iter()
                    .map(|table| {
                        let mut stmt =
                            conn.prepare(&format!("SELECT * FROM {table} ORDER BY 1,2,3"))?;
                        let columns = stmt.column_count();
                        stmt.query_map([], |row| (0..columns).map(|i| row.get(i)).collect())?
                            .collect()
                    })
                    .collect::<rusqlite::Result<Vec<Vec<Vec<rusqlite::types::Value>>>>>()?;
                    let marker = conn.query_row(
                        "SELECT revision, derivation_identity, route_publication_attempt
                             FROM rust_crate_reconciliations",
                        [],
                        |r| {
                            Ok((
                                r.get::<_, i64>(0)?,
                                r.get::<_, [u8; 32]>(1)?,
                                r.get::<_, [u8; 16]>(2)?,
                            ))
                        },
                    )?;
                    Ok((projections, (marker.0, marker.1), marker.2))
                })
                .unwrap()
        };
        let scope = |revision| CrateReconcileScope::Reached {
            crates: HashSet::from([[9u8; 32]]),
            from_revision: revision - 1,
            created: vec!["gone.rs".into()],
        };
        for checks in [1, 3] {
            let (store, snapshot) = setup();
            let before = rows(&store);
            let token = crate::CancellationToken::cancel_after_checks_for_test(checks);
            let report = store
                .reconcile_rust_crates_with_language(
                    &snapshot,
                    store
                        .capture_workspace_projection_incarnation(&snapshot)
                        .unwrap(),
                    scope(snapshot.revision),
                    Box::new(super::super::rust_unit_summaries::RustUnitSummaries),
                    token.clone(),
                    Default::default(),
                    HashSet::new(),
                    None,
                )
                .unwrap();
            assert!(
                token.cancel_after_checks_tripped_for_test(),
                "checks={checks}"
            );
            assert!(report.cancelled, "checks={checks}: {report:?}");
            assert_eq!(
                rows(&store),
                before,
                "cancelled pass retired a unit or published a certificate; checks={checks}"
            );
            let report = store
                .reconcile_rust_crates_with_language(
                    &snapshot,
                    store
                        .capture_workspace_projection_incarnation(&snapshot)
                        .unwrap(),
                    scope(snapshot.revision),
                    Box::new(super::super::rust_unit_summaries::RustUnitSummaries),
                    crate::CancellationToken::default(),
                    Default::default(),
                    HashSet::new(),
                    None,
                )
                .unwrap();
            assert!(!report.cancelled);
            let (fresh, fresh_snapshot) = setup();
            fresh
                .reconcile_rust_crates_with_language(
                    &fresh_snapshot,
                    fresh
                        .capture_workspace_projection_incarnation(&fresh_snapshot)
                        .unwrap(),
                    scope(fresh_snapshot.revision),
                    Box::new(super::super::rust_unit_summaries::RustUnitSummaries),
                    crate::CancellationToken::default(),
                    Default::default(),
                    HashSet::new(),
                    None,
                )
                .unwrap();
            let (projections, marker, attempt) = rows(&store);
            let (fresh_projections, fresh_marker, fresh_attempt) = rows(&fresh);
            assert_ne!(marker, before.1, "uncancelled retry must finalize");
            assert_eq!(
                (projections, marker),
                (fresh_projections, fresh_marker),
                "retry differs from an uninterrupted pass; checks={checks}"
            );
            assert_ne!(attempt, before.2);
            assert_ne!(attempt, fresh_attempt);
        }
    }

    #[test]
    #[hardwon(
        "1c8296807d35: a cancelled late detached retry retired live summaries through finish_pass"
    )]
    fn cancelled_late_detached_retry_preserves_live_summaries() {
        use super::super::{
            RustListingInput, WorkspaceFileRow, WorkspaceId,
            rust_source_listing_derivation_identity, rust_unit_summaries::RustUnitSummaries,
            test_blob_oid,
        };
        use brokk_bifrost_core::gitblob::BlobKey;

        let setup = || {
            let store = AnalyzerStore::open_ephemeral().unwrap();
            let generation = store
                .ensure_language_epoch_value("rust", "cancel-detached-retry")
                .unwrap();
            store
                .ensure_resolution_producer_epoch("rust", crate::analyzer::Language::Rust)
                .unwrap();
            let files = ["loose.rs", "other.rs"].map(|path| WorkspaceFileRow {
                rel_path: path.into(),
                blob_oid: test_blob_oid(path),
                decision: None,
            });
            let keys = files
                .each_ref()
                .map(|file| BlobKey::unvaried(file.blob_oid, "rust"));
            store.register_blobs(&keys, generation).unwrap();
            // Publish the minimal facts for two empty standalone modules.
            // A registered blob alone cannot supply the summary's surface set.
            store
                .conn
                .execute(|conn| -> rusqlite::Result<()> {
                    let _fixture = super::super::sealed_families::Fixture::new(conn);
                    conn.execute(
                        "INSERT INTO blob_meta(
                           blob_id, lang, contains_tests, content_package, stored_unit_count,
                           range_count, signature_count, signature_metadata_count, supertype_count,
                           child_count, import_statement_count, type_identifier_count, is_complete,
                           source_facts_version, publication_witness
                         ) SELECT id, lang, 0, '', 0, 0, 0, 0, 0, 0, 0, 0, 1, ?1, id FROM blobs",
                        [super::super::source_facts::SOURCE_FACTS_VERSION],
                    )?;
                    conn.execute_batch(
                        "INSERT INTO source_fact_manifests(
                           blob_id, facts_version, source_bytes, occurrence_count, declaration_count,
                           declaration_unit_count, node_count, role_count, occurrence_role_count,
                           logical_rows, payload_bytes, publication_state
                         ) SELECT blob_id, source_facts_version, 0, 1, 0, 0, 0, 0, 0, 8, 0, 'building'
                           FROM blob_meta;
                         INSERT INTO source_occurrence_arenas
                           SELECT id, jsonb('[[0,0,1,1,0]]') FROM blobs;
                         INSERT INTO source_rust_module_manifests SELECT 0, id, 1, 0, 0, 0 FROM blobs;
                         INSERT INTO source_rust_module_scopes
                           SELECT id, 0, NULL, NULL, '', 1, NULL FROM blobs;
                         INSERT INTO source_rust_module_inventory SELECT id, 0, 0, NULL, '' FROM blobs;
                         INSERT INTO source_rust_item_manifests SELECT id, 2, 4, 0, 1, 1, 1 FROM blobs;
                         INSERT INTO source_rust_item_syntax SELECT id, 0, 0 FROM blobs;
                         INSERT INTO source_rust_item_contexts
                           SELECT id, 0, 0, NULL, NULL, 0, 0, 0, 0, NULL FROM blobs;
                         INSERT INTO source_rust_impl_census_files SELECT id, 1, 0, 0, 1 FROM blobs;
                         UPDATE source_fact_manifests SET publication_state='complete';
                         INSERT INTO resolution_fragment_interiors(
                           blob_id, lang, semantic_language, producer_epoch, interior_digest,
                           expected_semantic_site_count, logical_rows, payload_bytes, publication_state
                         ) SELECT id, 'rust', 'rust', producer_epoch, zeroblob(32), 0, 1, 0, 'complete'
                           FROM blobs JOIN resolution_producer_epochs USING(lang);",
                    )
                })
                .unwrap();
            let snapshot = store
                .sync_workspace_inputs_with_rust_listing(
                    &WorkspaceId("a".repeat(64)),
                    "rust",
                    generation,
                    &files,
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    &[],
                    Some(RustListingInput::new(
                        rust_source_listing_derivation_identity(),
                        Vec::new(),
                    )),
                )
                .unwrap();
            (store, snapshot)
        };
        let reconcile = |store: &AnalyzerStore, snapshot: &WorkspaceSnapshotId, scope, token| {
            store
                .reconcile_rust_crates_with_language(
                    snapshot,
                    store
                        .capture_workspace_projection_incarnation(snapshot)
                        .unwrap(),
                    scope,
                    Box::new(RustUnitSummaries),
                    token,
                    Default::default(),
                    HashSet::new(),
                    None,
                )
                .unwrap()
        };
        let versions = |store: &AnalyzerStore| {
            store
                .conn
                .execute(|conn| {
                    [
                        "resolution_unit_summary_versions",
                        "rust_resolution_unit_summary_versions",
                    ]
                    .into_iter()
                    .map(|table| {
                        let mut stmt =
                            conn.prepare(&format!("SELECT * FROM {table} ORDER BY 1,2,3,4,5,6"))?;
                        let columns = stmt.column_count();
                        stmt.query_map([], |row| (0..columns).map(|i| row.get(i)).collect())?
                            .collect::<rusqlite::Result<Vec<Vec<rusqlite::types::Value>>>>()
                    })
                    .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
        };
        let live = |store: &AnalyzerStore| {
            store
                .conn
                .execute(|conn| {
                    let mut stmt = conn.prepare(
                        "SELECT topology.crate_name, summary.summary_digest,
                            summary.output_digest, summary.interface_digest
                     FROM resolution_unit_summary_versions version
                     JOIN rust_resolution_unit_summary_versions rust_version
                       USING(workspace_id, lang, generation, unit_key, profile_digest, valid_from)
                     JOIN resolution_unit_summaries summary ON summary.summary_id = version.summary_id
                     JOIN rust_crate_topologies topology USING(topology_id)
                     WHERE version.valid_until IS NULL
                     ORDER BY topology.crate_name",
                    )?;
                    stmt.query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, Vec<u8>>(1)?,
                            row.get::<_, Vec<u8>>(2)?,
                            row.get::<_, Vec<u8>>(3)?,
                        ))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()
                })
                .unwrap()
        };

        let (store, snapshot) = setup();
        let initial = reconcile(
            &store,
            &snapshot,
            CrateReconcileScope::Everything,
            crate::CancellationToken::default(),
        );
        assert!(
            !initial.cancelled && initial.failed.is_empty(),
            "{initial:?}"
        );
        assert_eq!(
            live(&store)
                .iter()
                .map(|row| row.0.as_str())
                .collect::<Vec<_>>(),
            ["loose.rs", "other.rs"]
        );
        store.take_rust_staged_measurements_for_test();
        // A summary-only rotation cancelled after topology commit and before
        // the summary barrier leaves the old summary and an unattested frontier.
        let loose_key = store
            .conn
            .execute(|conn| -> rusqlite::Result<CrateKey> {
                let _fixture = super::super::sealed_families::Fixture::new(conn);
                let loose_key: CrateKey = conn.query_row(
                    "SELECT crate_key FROM rust_crate_topologies WHERE crate_name='loose.rs'",
                    [],
                    |row| row.get(0),
                )?;
                assert_eq!(
                    conn.execute(
                        "UPDATE resolution_unit_summaries SET derivation_identity=?2,
                           lookup_digest=CAST(printf('%032x', summary_id) AS BLOB),
                           summary_digest=CAST(printf('%032x', summary_id) AS BLOB)
                         WHERE summary_id IN (
                           SELECT summary_id FROM rust_content_frontiers WHERE consumer_unit=?1
                         )",
                        params![
                            loose_key.as_slice(),
                            super::super::rust_unit_summaries::rust_unit_summary_derivation_identity_before_last_token(),
                        ],
                    )?,
                    1
                );
                assert_eq!(
                    conn.execute(
                        "UPDATE rust_content_frontiers SET summary_id=NULL, publication_context=NULL
                         WHERE consumer_unit=?1",
                        [loose_key.as_slice()],
                    )?,
                    1
                );
                Ok(loose_key)
            })
            .unwrap();
        take_s1_events_for_test(&store);
        // Reach only loose.rs. The first worker reuses its topology, so it
        // supplies no staged products to the summary pass. other.rs is carried.
        let reached = || CrateReconcileScope::Reached {
            crates: HashSet::from([loose_key]),
            from_revision: snapshot.revision,
            created: Vec::new(),
        };
        let before_versions = versions(&store);
        let before_live = live(&store);
        // Step through cancellation checks until the late retry has entered
        // the exporter. Its entry event distinguishes this from cancelling
        // after topology reuse but before entering the drain.
        let late_retry_events = [
            S1Event::LegacyTopologyVerified(loose_key),
            S1Event::ExporterStarted(loose_key),
        ];
        let mut cancelled_in_drain = false;
        for checks in 1..=256 {
            let token = crate::CancellationToken::cancel_after_checks_for_test(checks);
            let report = reconcile(&store, &snapshot, reached(), token.clone());
            let events = take_s1_events_for_test(&store);
            assert!(
                token.cancel_after_checks_tripped_for_test() && report.cancelled,
                "checks={checks}, events={events:?}, report={report:?}"
            );
            assert_eq!(
                versions(&store),
                before_versions,
                "cancelled retry retired summary versions: checks={checks}, events={events:?}"
            );
            assert_eq!(live(&store), before_live);
            // Each cancellation probe starts from the same completed base.
            // The earlier attempt's unfinished row otherwise forces the
            // next same-revision request through a full replay.
            let tested_snapshot = snapshot.clone();
            store
                .conn
                .execute_fixture(move |conn| -> Result<()> {
                    conn.execute(
                        "DELETE FROM rust_package_route_active_attempts
                     WHERE workspace_id=?1 AND generation=?2 AND revision=?3",
                        params![
                            tested_snapshot.workspace_id.as_str(),
                            tested_snapshot.generation.get(),
                            tested_snapshot.revision
                        ],
                    )?;
                    assert!(package_routes::covered_base(conn, &tested_snapshot)?);
                    Ok(())
                })
                .unwrap();
            if events == late_retry_events {
                eprintln!("Cancelled in late detached retry: checks={checks}, events={events:?}");
                assert!(
                    report.rust_topology_reuse_owners.contains(&loose_key)
                        && report.rust_produced_owners.is_empty(),
                    "cancellation must follow topology reuse and precede product publication: {report:?}"
                );
                cancelled_in_drain = true;
                break;
            }
        }
        assert!(
            cancelled_in_drain,
            "cancellation never reached the late detached exporter"
        );

        let retry = reconcile(
            &store,
            &snapshot,
            reached(),
            crate::CancellationToken::default(),
        );
        assert!(!retry.cancelled && retry.failed.is_empty(), "{retry:?}");
        let measurements = store.take_rust_staged_measurements_for_test();
        assert_eq!(
            measurements
                .iter()
                .filter(|entry| entry.forced_summary_products)
                .map(|entry| entry.crate_name.as_str())
                .collect::<Vec<_>>(),
            ["loose.rs"],
            "{measurements:?}"
        );

        let (fresh_store, fresh_snapshot) = setup();
        let fresh = reconcile(
            &fresh_store,
            &fresh_snapshot,
            CrateReconcileScope::Everything,
            crate::CancellationToken::default(),
        );
        assert!(!fresh.cancelled && fresh.failed.is_empty(), "{fresh:?}");
        assert_eq!(live(&store), live(&fresh_store));
    }

    #[test]
    fn sql_cfg_preserves_incomplete_features() {
        use brokk_bifrost_core::analyzer::rust_facts::{
            RustCfgCondition, encode_rust_cfg_condition,
        };

        let conn = Connection::open_in_memory().unwrap();
        register_functions(&conn).unwrap();
        let condition =
            encode_rust_cfg_condition(&RustCfgCondition::Atom("feature = \"x\"".into()));
        let activation: (i32, i32) = conn
            .query_row(
                r#"SELECT cr_cfg(?1, '[]'),
                          cr_cfg(?1, '["bifrost_incomplete_features"]')"#,
                params![condition],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            activation,
            (0, -1),
            "complete: Inactive; incomplete: Unknown"
        );
    }

    #[test]
    #[hardwon("#6861: descendants of an escaping inline path must retain missing placement")]
    fn module_path_joins_propagate_missing_directory() {
        let conn = Connection::open_in_memory().unwrap();
        register_functions(&conn).unwrap();
        let joined: (Option<String>, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT cr_join('src', 'alt'),
                    cr_join('src', '../../outside'),
                    cr_join(cr_join('src', '../../outside'), 'child.rs')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(joined, (Some("src/alt".to_owned()), None, None));
    }

    #[test]
    fn inactive_parent_walks_both_child_candidates_without_selecting_them() {
        use brokk_bifrost_core::analyzer::rust_facts::{
            RustCfgCondition, encode_rust_cfg_condition,
        };
        let conn = Connection::open_in_memory().unwrap();
        register_functions(&conn).unwrap();
        conn.execute_batch(
            "CREATE TABLE blobs(id,blob_oid,lang,generation,parse_variant BLOB NOT NULL DEFAULT x'');
             INSERT INTO blobs(id,blob_oid,lang,generation) VALUES
               (1,'root','rust',0),(2,'inner','rust',0),(3,'child-a','rust',0),(4,'child-b','rust',0);
             CREATE TABLE workspace_file_versions(file_version_id,rel_path,blob_oid,lang,generation);
             INSERT INTO workspace_file_versions VALUES
               (1,'src/lib.rs','root','rust',0),
               (2,'src/inner.rs','inner','rust',0),
               (3,'src/inner/child.rs','child-a','rust',0),
               (4,'src/inner/child/mod.rs','child-b','rust',0);
             CREATE VIEW selected_workspace_file_versions AS SELECT * FROM workspace_file_versions;
             CREATE TABLE source_declarations(blob_id,declaration_id,start_byte,end_byte);
             INSERT INTO source_declarations VALUES(1,0,0,10),(2,0,0,10);
             CREATE TABLE source_rust_module_declarations(
               blob_id,declaration_id,module_name,body_occurrence_id,path_attribute,
               body_start_byte,body_end_byte);
             INSERT INTO source_rust_module_declarations VALUES
               (1,0,'inner',NULL,NULL,NULL,NULL),(2,0,'child',NULL,NULL,NULL,NULL);
             CREATE TABLE source_rust_module_scopes(blob_id,ordinal,parent_ordinal,declaration_id);
             CREATE TABLE source_rust_declaration_properties(blob_id,declaration_id,cfg_condition);
             INSERT INTO source_rust_declaration_properties VALUES(2,0,'always');
             CREATE TABLE source_rust_module_routes(blob_id,ordinal,scope_ordinal,declaration_id);
             INSERT INTO source_rust_module_routes VALUES(1,0,0,0),(2,0,0,0);
             CREATE TABLE source_rust_module_route_gates(blob_id,route_ordinal,invocation_occurrence_id);
             CREATE TABLE source_rust_item_macro_expansions(
               blob_id,invocation_occurrence_id,invocation_start_byte,invocation_end_byte);
             CREATE TABLE rust_include_edges(
               blob_id,ordinal,relative_path,include_start,invocation_occurrence_id);",
        ).unwrap();
        let off = encode_rust_cfg_condition(&RustCfgCondition::Atom("feature = \"off\"".into()));
        conn.execute(
            "INSERT INTO source_rust_declaration_properties VALUES(1,0,?1)",
            [off],
        )
        .unwrap();
        let rows: Vec<(String, String, i64, bool)> =
            walk_pass_rows(&conn, "src/lib.rs", "[]", "[]")
                .into_iter()
                .map(|row| {
                    let path = row.path.expect("every fixture row is placed");
                    (row.module_path, path, row.activation, row.frontier)
                })
                .collect();
        assert!(rows.contains(&("crate::inner".into(), "src/inner.rs".into(), 0, true)));
        assert!(rows.contains(&(
            "crate::inner::child".into(),
            "src/inner/child.rs".into(),
            0,
            false
        )));
        assert!(rows.contains(&(
            "crate::inner::child".into(),
            "src/inner/child/mod.rs".into(),
            0,
            false
        )));
    }

    #[test]
    #[hardwon(
        "#9737: carrying each #[path] candidate in the walk's DISTINCT split one gap row per cfg branch"
    )]
    fn path_candidates_do_not_split_the_walks_rows() {
        use brokk_bifrost_core::analyzer::rust_facts::{
            RustCfgCondition, encode_rust_cfg_condition,
        };
        let conn = Connection::open_in_memory().unwrap();
        register_functions(&conn).unwrap();
        // lib.rs: #[cfg(a)] #[path = "a/m.rs"] mod m;
        //         #[cfg(not(a))] #[path = "b/m.rs"] mod m;
        //         mod n;
        // src/a/m.rs and src/b/m.rs are one blob (identical content) holding
        // `#[path = "gen.inc"] mod g;`. Both activations are unknown, and the
        // child has one mount (blob and start byte) under two candidates.
        conn.execute_batch(
            "CREATE TABLE blobs(id,blob_oid,lang,generation,parse_variant BLOB NOT NULL DEFAULT x'');
             INSERT INTO blobs(id,blob_oid,lang,generation) VALUES(1,'root','rust',0),(2,'m','rust',0);
             CREATE TABLE workspace_file_versions(file_version_id,rel_path,blob_oid,lang,generation);
             INSERT INTO workspace_file_versions VALUES
               (1,'src/lib.rs','root','rust',0),
               (2,'src/a/m.rs','m','rust',0),
               (3,'src/b/m.rs','m','rust',0);
             CREATE VIEW selected_workspace_file_versions AS SELECT * FROM workspace_file_versions;
             CREATE TABLE source_declarations(blob_id,declaration_id,start_byte,end_byte);
             INSERT INTO source_declarations VALUES(1,0,0,10),(1,1,20,30),(1,2,40,50),(2,0,0,10);
             CREATE TABLE source_rust_module_declarations(
               blob_id,declaration_id,module_name,body_occurrence_id,path_attribute,
               body_start_byte,body_end_byte);
             INSERT INTO source_rust_module_declarations VALUES
               (1,0,'m',NULL,'a/m.rs',NULL,NULL),
               (1,1,'m',NULL,'b/m.rs',NULL,NULL),
               (1,2,'n',NULL,NULL,NULL,NULL),
               (2,0,'g',NULL,'gen.inc',NULL,NULL);
             CREATE TABLE source_rust_module_scopes(blob_id,ordinal,parent_ordinal,declaration_id);
             CREATE TABLE source_rust_declaration_properties(blob_id,declaration_id,cfg_condition);
             CREATE TABLE source_rust_module_routes(blob_id,ordinal,scope_ordinal,declaration_id);
             INSERT INTO source_rust_module_routes VALUES(1,0,0,0),(1,1,0,1),(1,2,0,2),(2,0,0,0);
             CREATE TABLE source_rust_module_route_gates(blob_id,route_ordinal,invocation_occurrence_id);
             CREATE TABLE source_rust_item_macro_expansions(
               blob_id,invocation_occurrence_id,invocation_start_byte,invocation_end_byte);
             CREATE TABLE rust_include_edges(
               blob_id,ordinal,relative_path,include_start,invocation_occurrence_id);",
        )
        .unwrap();
        for (blob, declaration, condition) in [
            (1, 0, RustCfgCondition::Atom("a".into())),
            (1, 1, RustCfgCondition::NotAtom("a".into())),
            (1, 2, RustCfgCondition::Always),
            (2, 0, RustCfgCondition::Always),
        ] {
            conn.execute(
                "INSERT INTO source_rust_declaration_properties VALUES(?1,?2,?3)",
                params![blob, declaration, encode_rust_cfg_condition(&condition)],
            )
            .unwrap();
        }
        let rows: Vec<(String, Option<String>, i64, Vec<String>)> =
            walk_pass_rows(&conn, "src/lib.rs", "[]", "[]")
                .into_iter()
                .map(|row| {
                    (
                        row.module_path,
                        row.path,
                        row.activation,
                        row.path_candidates,
                    )
                })
                .collect();
        // The row set is what the walk published before it carried candidates:
        // one root, one row per unselected-cfg file placement, and one gap row
        // for g (no path, no blob), not one per candidate.
        assert_eq!(
            rows,
            vec![
                ("crate".to_owned(), Some("src/lib.rs".to_owned()), 1, vec![]),
                (
                    "crate::m".to_owned(),
                    Some("src/a/m.rs".to_owned()),
                    -1,
                    vec!["src/a/m.rs".to_owned()]
                ),
                (
                    "crate::m".to_owned(),
                    Some("src/b/m.rs".to_owned()),
                    -1,
                    vec!["src/b/m.rs".to_owned()]
                ),
                (
                    "crate::m::g".to_owned(),
                    None,
                    -1,
                    vec!["src/a/gen.inc".to_owned(), "src/b/gen.inc".to_owned()]
                ),
                // `mod n;` names n.rs and n/mod.rs, and the walk carries both.
                (
                    "crate::n".to_owned(),
                    None,
                    1,
                    vec!["src/n.rs".to_owned(), "src/n/mod.rs".to_owned()]
                ),
            ]
        );
    }

    #[test]
    #[hardwon(
        "4fb16a86137c: duplicate module placements leaked macro_use scope into item decisions"
    )]
    fn duplicate_module_placements_do_not_supply_macro_scope() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = Connection::open_in_memory().unwrap();
        register_functions(&conn).unwrap();
        // Minimal query-input projection of this two-file crate:
        // lib.rs: #[path = "macros.rs"] mod duplicate;
        //         #[macro_use] #[path = "macros.rs"] mod duplicate;
        //         pass! { pub struct Leaked; }
        // macros.rs: macro_rules! pass { ($item:item) => { $item }; }
        // Keep the fixture at the store boundary: both production SQL queries
        // and the production fixed-point loop run against these source rows.
        conn.execute_batch(
            "CREATE TABLE blobs(id, blob_oid, lang, generation, parse_variant BLOB NOT NULL DEFAULT x'');
             INSERT INTO blobs(id, blob_oid, lang, generation) VALUES(1,'root','rust',0),(2,'macros','rust',0);
             CREATE TABLE workspace_file_versions(file_version_id, rel_path, blob_oid, lang, generation);
             INSERT INTO workspace_file_versions VALUES
               (1,'src/lib.rs','root','rust',0),(2,'src/macros.rs','macros','rust',0);
             CREATE VIEW selected_workspace_file_versions AS SELECT * FROM workspace_file_versions;
             CREATE TABLE source_declarations(blob_id, declaration_id, start_byte, end_byte);
             INSERT INTO source_declarations VALUES(1,0,0,10),(1,1,20,30);
             CREATE TABLE source_rust_module_declarations(
               blob_id, declaration_id, module_name, body_occurrence_id,
               path_attribute, body_start_byte, body_end_byte, macro_use);
             INSERT INTO source_rust_module_declarations VALUES
               (1,0,'duplicate',NULL,'macros.rs',NULL,NULL,0),
               (1,1,'duplicate',NULL,'macros.rs',NULL,NULL,1);
             CREATE TABLE source_rust_module_scopes(blob_id, ordinal, parent_ordinal, declaration_id);
             CREATE TABLE source_rust_declaration_properties(blob_id, declaration_id, cfg_condition, macro_exported);
             INSERT INTO source_rust_declaration_properties VALUES(1,0,'always',0),(1,1,'always',0);
             CREATE TABLE source_rust_module_routes(blob_id, ordinal, scope_ordinal, declaration_id);
             INSERT INTO source_rust_module_routes VALUES(1,0,0,0),(1,1,0,1);
             CREATE TABLE source_rust_module_route_gates(blob_id, route_ordinal, invocation_occurrence_id);
             CREATE TABLE rust_include_edges(
               blob_id, ordinal, relative_path, include_start, invocation_occurrence_id);
             CREATE TABLE source_rust_item_macro_expansions(
               blob_id, invocation_occurrence_id, invocation_start_byte, invocation_end_byte,
               source_position, expansion_kind);
             INSERT INTO source_rust_item_macro_expansions VALUES(1,7,40,70,0,0);
             CREATE TABLE source_rust_macro_invocations(blob_id, occurrence_id, macro_name);
             INSERT INTO source_rust_macro_invocations VALUES(1,7,'pass');
             CREATE TABLE rust_item_macros(
               blob_id, declaration_id, macro_name, passthrough, decoration_cfg,
               scope_start, scope_end, visible_after);
             INSERT INTO rust_item_macros VALUES(2,0,'pass',1,'always',0,100,60);
             CREATE TABLE source_rust_item_contexts(
               blob_id, context_kind, parent_occurrence_id, start_byte, end_byte);
             INSERT INTO source_rust_item_contexts VALUES(2,0,NULL,0,100);
             CREATE TABLE source_rust_macro_inputs(blob_id, invocation_occurrence_id, native_gap_site);
             INSERT INTO source_rust_macro_inputs VALUES(1,7,7);
             CREATE TABLE source_rust_import_targets(blob_id, bound_name, is_glob, is_macro_use);",
        )
        .unwrap();

        let PreparedModuleWalk {
            rows,
            gates: decisions,
            ..
        } = store
            .walk_crate_modules(&conn, "src/lib.rs".to_string(), "[]")
            .unwrap();
        let duplicate_mounts: Vec<_> = rows
            .iter()
            .filter(|row| row.module_path == "crate::duplicate" && row.activation == 1)
            .map(|row| (row.blob, row.mount_start))
            .collect();
        assert_eq!(
            duplicate_mounts,
            vec![(Some(2), Some(0)), (Some(2), Some(20))]
        );
        let admitted: Vec<_> = decisions
            .iter()
            .map(|decision| {
                (
                    decision.blob_id,
                    decision.invocation_occurrence_id,
                    decision.decoration_cfg.as_str(),
                    decision.no_route,
                )
            })
            .collect();
        assert_eq!(
            admitted,
            vec![],
            "rejected duplicate mounts cannot export pass!"
        );
    }

    #[test]
    #[hardwon("#12239: an inactive later macro_rules! shadowed the active definition")]
    fn textual_macro_sql_agrees_with_cfg_fold() {
        use brokk_bifrost_rust::cfg::{RustMacroDefinitionOutcome, select_textual_macro};
        for (first, second) in [
            ("always", "expression [{\"Any\":0}]"),
            ("expression [{\"Any\":0}]", "always"),
            ("always", "unknown"),
            ("always", "always"),
        ] {
            let conn = Connection::open_in_memory().unwrap();
            register_functions(&conn).unwrap();
            conn.execute_batch("CREATE TABLE blobs(id, blob_oid, lang, generation, parse_variant BLOB NOT NULL DEFAULT x'');
             INSERT INTO blobs(id, blob_oid, lang, generation) VALUES(1,'root','rust',0),(2,'macros','rust',0);
             CREATE TABLE workspace_file_versions(file_version_id, rel_path, blob_oid, lang, generation);
             INSERT INTO workspace_file_versions VALUES
               (1,'src/lib.rs','root','rust',0),(2,'src/macros.rs','macros','rust',0);
             CREATE VIEW selected_workspace_file_versions AS SELECT * FROM workspace_file_versions;
             CREATE TABLE source_declarations(blob_id, declaration_id, start_byte, end_byte);
             INSERT INTO source_declarations VALUES(1,0,0,10),(1,1,20,30);
             CREATE TABLE source_rust_module_declarations(
               blob_id, declaration_id, module_name, body_occurrence_id,
               path_attribute, body_start_byte, body_end_byte, macro_use);
             INSERT INTO source_rust_module_declarations VALUES
               (1,0,'duplicate',NULL,'macros.rs',NULL,NULL,0),
               (1,1,'duplicate',NULL,'macros.rs',NULL,NULL,1);
             CREATE TABLE source_rust_module_scopes(blob_id, ordinal, parent_ordinal, declaration_id);
             CREATE TABLE source_rust_declaration_properties(blob_id, declaration_id, cfg_condition, macro_exported);
             INSERT INTO source_rust_declaration_properties VALUES(1,0,'always',0),(1,1,'always',0);
             CREATE TABLE source_rust_module_routes(blob_id, ordinal, scope_ordinal, declaration_id);
             INSERT INTO source_rust_module_routes VALUES(1,0,0,0),(1,1,0,1);
             CREATE TABLE source_rust_module_route_gates(blob_id, route_ordinal, invocation_occurrence_id);
             CREATE TABLE rust_include_edges(
               blob_id, ordinal, relative_path, include_start, invocation_occurrence_id);
             CREATE TABLE source_rust_item_macro_expansions(
               blob_id, invocation_occurrence_id, invocation_start_byte, invocation_end_byte,
               source_position, expansion_kind);
             INSERT INTO source_rust_item_macro_expansions VALUES(1,7,40,70,0,0);
             CREATE TABLE source_rust_macro_invocations(blob_id, occurrence_id, macro_name);
             INSERT INTO source_rust_macro_invocations VALUES(1,7,'pass');
             CREATE TABLE rust_item_macros(
               blob_id, declaration_id, macro_name, passthrough, decoration_cfg,
               scope_start, scope_end, visible_after);
             INSERT INTO rust_item_macros VALUES(2,0,'pass',1,'always',0,100,60);
             CREATE TABLE source_rust_item_contexts(
               blob_id, context_kind, parent_occurrence_id, start_byte, end_byte);
             INSERT INTO source_rust_item_contexts VALUES(2,0,NULL,0,100);
             CREATE TABLE source_rust_macro_inputs(blob_id, invocation_occurrence_id, native_gap_site);
             INSERT INTO source_rust_macro_inputs VALUES(1,7,7);
             CREATE TABLE source_rust_import_targets(blob_id, bound_name, is_glob, is_macro_use);").unwrap();
            conn.execute_batch("DELETE FROM rust_item_macros; DELETE FROM source_rust_declaration_properties; INSERT INTO rust_item_macros VALUES(1,2,'pass',1,'always',0,100,10),(1,3,'pass',1,'expression [{\"Any\":0}]',0,100,20);").unwrap();
            conn.execute(
                "INSERT INTO source_rust_declaration_properties VALUES(1,2,?1,0),(1,3,?2,0)",
                params![first, second],
            )
            .unwrap();
            let selected = select_textual_macro([(3, second), (2, first)], |(_, cfg)| {
                let condition =
                    brokk_bifrost_core::analyzer::rust_facts::decode_rust_cfg_condition(cfg)
                        .unwrap();
                brokk_bifrost_rust::cfg::crate_activation(&Default::default(), &condition)
            });
            let expected = match selected {
                RustMacroDefinitionOutcome::Resolved((2, _)) => vec!["always".to_owned()],
                RustMacroDefinitionOutcome::Resolved((3, _)) => {
                    vec!["expression [{\"Any\":0}]".to_owned()]
                }
                RustMacroDefinitionOutcome::Resolved(other) => {
                    panic!("unexpected definition: {other:?}")
                }
                RustMacroDefinitionOutcome::Missing
                | RustMacroDefinitionOutcome::UnprovenActivation => vec![],
                RustMacroDefinitionOutcome::Ambiguous => panic!("textual fold cannot be ambiguous"),
            };
            let rows = conn
                .prepare_cached(ITEM_MACRO_DECISIONS_SQL)
                .unwrap()
                .query_map(params!["[]", "[1]", "[]"], |row| row.get::<_, String>(2))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert_eq!(rows, expected, "cfg pair {first:?}, {second:?}");
        }
    }

    #[test]
    fn scope_probe_batches_fold_only_selected_rows_on_presence_changes() {
        use super::super::rust_feature_projections::tests::{seed_discovery, seed_summary};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let base = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let units = (1..=4)
            .map(|id| ([id; 32], "Cargo.toml"))
            .collect::<Vec<_>>();
        {
            let conn = store.conn.lock().unwrap();
            let _fixture = super::super::sealed_families::Fixture::new(&conn);
            for revision in 1..=4 {
                conn.execute(
                    "INSERT OR IGNORE INTO workspace_revisions(workspace_id,lang,generation,revision)
                     VALUES(?1,'rust',0,?2)",
                    params![base.workspace_id.as_str(), revision],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO workspace_heads VALUES(?1,'rust',0,3)",
                [base.workspace_id.as_str()],
            )
            .unwrap();
            for id in 1..=5 {
                // The fifth retained payload is not selected at any tested
                // snapshot. A selected published unit without a projection
                // would correctly invalidate the discovery inventory.
                let selected = super::WorkspaceSnapshotId {
                    revision: if id == 5 { 4 } else { 1 },
                    ..base.clone()
                };
                seed_summary(&conn, &selected, id, [id; 32], "lib");
                for ordinal in 0..1024 {
                    let path = if ordinal == 0 {
                        "src/Foo.rs".to_owned()
                    } else {
                        format!("unit{id}/probes/candidate{ordinal}.rs")
                    };
                    conn.execute("INSERT INTO resolution_unit_summary_input_files(summary_id,input_ordinal,rel_path,source_role,input_value_kind,input_value)
                        VALUES(?1,?2,?3,'path_probe',?4,?5)",
                        params![id,ordinal,path,if ordinal==0 {"no_facts_oid"} else {"absent"},
                            (ordinal==0).then(||"a".repeat(40))]).unwrap();
                }
            }
            conn.execute("INSERT INTO resolution_unit_summary_members(summary_id,member_ordinal,rel_path,source_role,member_no_facts_oid)
                VALUES(1,0,'src/lib.rs','declaration',?1)",["a".repeat(40)]).unwrap();
            for (path, from, until) in [
                ("src/lib.rs", 1, None),
                ("src/Foo.rs", 1, None),
                ("src/foo.rs", 2, Some(3)),
            ] {
                conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from,valid_until)
                    VALUES(?1,'rust',0,?2,?3,?4,?5,?6)",params![base.workspace_id.as_str(),path,"a".repeat(40),"d".repeat(64),from,until]).unwrap();
            }
            seed_discovery(&conn, &base, &units);
        }
        SCOPE_PROBE_WORK.with(|work| work.set((0, 0)));
        let body = store
            .rust_crate_reconcile_scope(&base, 1, &["src/lib.rs".into()])
            .unwrap();
        assert!(
            matches!(body,CrateReconcileScope::Reached { crates, .. } if crates==HashSet::from([[1;32]]))
        );
        let body = store
            .rust_crate_reconcile_scope(&base, 1, &["src/Foo.rs".into()])
            .unwrap();
        assert!(
            matches!(body,CrateReconcileScope::Reached { crates,.. } if crates==HashSet::from([[1;32],[2;32],[3;32],[4;32]])),
            "ordinary edits reach unplaced probe owners by exact selected spelling"
        );
        assert_eq!(
            SCOPE_PROBE_WORK.with(std::cell::Cell::get),
            (0, 0),
            "the exact path seeks include every recorded selected probe hit"
        );
        let created = WorkspaceSnapshotId {
            revision: 2,
            ..base.clone()
        };
        let scope = store
            .rust_crate_reconcile_scope(&created, 1, &["src/foo.rs".into(), "src/absent.rs".into()])
            .unwrap();
        assert!(
            matches!(scope,CrateReconcileScope::Reached { crates,created,.. } if crates==HashSet::from([[1;32],[2;32],[3;32],[4;32]]) && created==["src/foo.rs"])
        );
        assert_eq!(
            SCOPE_PROBE_WORK.with(std::cell::Cell::get),
            (1, 4096),
            "one scan per batch, excluding undiscovered summary5"
        );
        eprintln!(
            "B3 scope create-event batch: statements=1 rows=4096 cpu_ns={}",
            SCOPE_PROBE_CPU_NS.with(std::cell::Cell::get)
        );
        // Publish the same discovered unit roster at the intermediate head;
        // the probe reader must still find its owner when the alias is deleted.
        {
            let conn = store.conn.lock().unwrap();
            let _fixture = super::super::sealed_families::Fixture::new(&conn);
            seed_discovery(&conn, &created, &units);
        }
        SCOPE_PROBE_WORK.with(|work| work.set((0, 0)));
        let deleted = WorkspaceSnapshotId {
            revision: 3,
            ..base
        };
        let scope = store
            .rust_crate_reconcile_scope(&deleted, 2, &["src/foo.rs".into()])
            .unwrap();
        assert!(
            matches!(scope,CrateReconcileScope::Reached { crates,.. } if crates==HashSet::from([[1;32],[2;32],[3;32],[4;32]]))
        );
        assert_eq!(SCOPE_PROBE_WORK.with(std::cell::Cell::get), (1, 4096));
    }

    #[test]
    fn scope_probe_reaches_non_rs_probed_and_ignore_rule_partial_summaries_only() {
        use super::super::rust_feature_projections::tests::{seed_discovery, seed_summary};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let base = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("b".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let units = (1..=3)
            .map(|id| ([id; 32], "Cargo.toml"))
            .collect::<Vec<_>>();
        {
            let conn = store.conn.lock().unwrap();
            let _fixture = super::super::sealed_families::Fixture::new(&conn);
            for revision in 1..=2 {
                conn.execute(
                    "INSERT OR IGNORE INTO workspace_revisions(workspace_id,lang,generation,revision)
                     VALUES(?1,'rust',0,?2)",
                    params![base.workspace_id.as_str(), revision],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO workspace_heads VALUES(?1,'rust',0,1)",
                [base.workspace_id.as_str()],
            )
            .unwrap();
            for (id, rev, broad_complete, probe_path) in [
                (1u8, 1i64, 0i64, "fixtures/a/unproven.inc"),
                (2u8, 1i64, 0i64, "src/missing.rs"),
                (3u8, 1i64, 1i64, "fixtures/c/other.inc"),
                (4u8, 2i64, 0i64, "fixtures/a/unproven.inc"),
            ] {
                let selected = WorkspaceSnapshotId {
                    revision: rev,
                    ..base.clone()
                };
                seed_summary(&conn, &selected, id, [id; 32], "lib");
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_contexts SET broad_complete = ?2 WHERE summary_id = ?1",
                    params![id, broad_complete],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO resolution_unit_summary_input_files(summary_id,input_ordinal,rel_path,source_role,input_value_kind,input_value)
                     VALUES(?1,0,?2,'path_probe','absent',NULL)",
                    params![id, probe_path],
                )
                .unwrap();
            }
            seed_discovery(&conn, &base, &units);
        }

        // Non-.rs content/presence change seeks by rel_path index and never
        // scans SELECTED_SCOPE_PROBES_SQL.
        SCOPE_PROBE_WORK.with(|work| work.set((0, 0)));
        let exact = store
            .rust_crate_reconcile_scope(&base, 1, &["fixtures/a/unproven.inc".into()])
            .unwrap();
        assert!(
            matches!(exact, CrateReconcileScope::Reached { crates, .. } if crates == HashSet::from([[1; 32]])),
            "non-.rs probe must reach selected unit 1 and exclude unselected unit 4"
        );
        assert_eq!(
            SCOPE_PROBE_WORK.with(std::cell::Cell::get),
            (0, 0),
            "non-.rs probe lookup must use rel_path index, not full probe scan"
        );

        // Case-folded non-.rs path matches too.
        let folded = store
            .rust_crate_reconcile_scope(&base, 1, &["fixtures/a/UNPROVEN.INC".into()])
            .unwrap();
        assert!(
            matches!(folded, CrateReconcileScope::Reached { crates, .. } if crates == HashSet::from([[1; 32]]))
        );

        // Unprobed non-.rs file reaches nothing.
        let unprobed = store
            .rust_crate_reconcile_scope(&base, 1, &["README.md".into()])
            .unwrap();
        assert!(matches!(
            unprobed,
            CrateReconcileScope::Reached { crates, .. } if crates.is_empty()
        ));

        // Ignore-rule edits reach only selected partial (broad_complete = 0) units
        // with at least one non-.rs probe in a single batched query: unit 1 only
        // (excludes .rs-only unit 2, complete unit 3, and unselected unit 4).
        for ignore_path in [".gitignore", "sub/.bifrostignore"] {
            SCOPE_PROBE_WORK.with(|work| work.set((0, 0)));
            let ignore_scope = store
                .rust_crate_reconcile_scope(&base, 1, &[ignore_path.into()])
                .unwrap();
            assert!(
                matches!(ignore_scope, CrateReconcileScope::Reached { crates, .. } if crates == HashSet::from([[1; 32]])),
                "{ignore_path} must reach only selected partial non-.rs probed unit 1"
            );
            assert_eq!(SCOPE_PROBE_WORK.with(std::cell::Cell::get), (0, 0));
        }
    }

    #[test]
    fn selected_live_roster_answers_do_not_include_the_unused_surface_slot() {
        use super::super::rust_feature_projections::tests::seed_summary;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        for id in 1..=4 {
            seed_summary(&conn, &snapshot, id, [id; 32], "lib");
        }
        store
            .select_writer_workspace_snapshots(
                &conn,
                &WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]),
            )
            .unwrap();
        let mut old=conn.prepare("SELECT version.crate_key,version.topology_id,topology.export_surface_digest
            FROM rust_crate_versions version JOIN rust_crate_topologies topology USING(topology_id)
            WHERE version.workspace_id=?1 AND version.generation=?2 AND version.valid_until IS NULL").unwrap();
        let expected = old
            .query_map(params![snapshot.workspace_id.as_str(), 0], |row| {
                Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, i64>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        let mut selected = conn.prepare(SQL_RUST_CRATE_LIVE_TOPOLOGIES).unwrap();
        assert_eq!(selected.column_count(), 3);
        assert_eq!(
            selected.column_name(2).unwrap(),
            "summary_id",
            "the prior-publication witness replaces no surface meaning"
        );
        conn.execute_batch(RUST_SCHEDULE_SCHEMA_SQL).unwrap();
        assert_eq!(
            conn.prepare("SELECT * FROM temp.rust_schedule_live")
                .unwrap()
                .column_count(),
            2,
            "live worker transport has no surface slot"
        );
        let actual = selected
            .query_map(
                params![
                    snapshot.workspace_id.as_str(),
                    0,
                    rusqlite::types::Value::Null,
                    derivation_identity(),
                    serde_json::to_string(
                        &(1u8..=4)
                            .map(|id| {
                                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                                    &[id; 32],
                                )
                            })
                            .collect::<Vec<_>>()
                    )
                    .unwrap()
                ],
                |row| Ok((row.get::<_, [u8; 32]>(0)?, row.get::<_, i64>(1)?)),
            )
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        assert_eq!(actual, expected);
        assert_eq!(actual.len(), 4);
        use rusqlite::types::Value;
        let witness = serde_json::to_string(
            &(1u8..=4)
                .map(|id| {
                    serde_json::json!([
                        brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&[id; 32]),
                        id
                    ])
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let identity = derivation_identity();
        let parameters = |key: Value| {
            vec![
                Value::Text(snapshot.workspace_id.as_str().into()),
                Value::Integer(0),
                key,
                Value::Blob(identity.to_vec()),
            ]
        };
        let pinned_sql = |name: &str| {
            super::super::planner_statistics::pinned_plans::pinned_queries()
                .into_iter()
                .find(|pin| pin.name == name)
                .unwrap_or_else(|| panic!("missing pinned query {name}"))
                .sql
        };
        let non_rs_probe_sql = pinned_sql("rust_crate_selected_non_rs_probe_summaries");
        let partial_non_rs_sql = pinned_sql("rust_crate_selected_partial_non_rs_probed_units");
        for state in brokk_bifrost_core::cache_gc::PlannerStatisticsState::BOTH {
            state.install(&conn);
            for (sql, args, required) in [
                (
                    SQL_RUST_CRATE_DEPENDENTS,
                    parameters(Value::Blob(vec![2; 32])),
                    "resolution_unit_summary_dependencies_unit",
                ),
                (
                    SQL_RUST_CRATE_TRANSITIVE_CONSUMERS,
                    parameters(Value::Blob(vec![2; 32])),
                    "resolution_unit_summary_consumed_units_reverse",
                ),
                (
                    SQL_RUST_CONTENT_CONSUMERS,
                    parameters(Value::Text(
                        serde_json::json!([
                            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                                &[2; 32]
                            )
                        ])
                        .to_string(),
                    ))
                    .into_iter()
                    .chain([Value::Text("[]".into())])
                    .collect(),
                    "resolution_unit_summary_consumed_units_reverse",
                ),
                (
                    SQL_RUST_CRATE_TOPOLOGIES_FOR_PATH,
                    vec![
                        Value::Text(witness.clone()),
                        Value::Text("src/lib.rs".into()),
                    ],
                    "SEARCH member USING",
                ),
                (
                    SELECTED_SCOPE_PROBES_SQL,
                    vec![Value::Text(witness.clone())],
                    "SEARCH probe USING",
                ),
                (
                    non_rs_probe_sql.as_str(),
                    vec![
                        Value::Text(witness.clone()),
                        Value::Text(serde_json::json!(["fixtures/a/unproven.inc"]).to_string()),
                    ],
                    "resolution_unit_summary_input_files_path",
                ),
                (
                    partial_non_rs_sql.as_str(),
                    vec![Value::Text(witness.clone())],
                    "SEARCH probe EXISTS USING",
                ),
            ] {
                let plan = super::super::planner_statistics::pinned_plans::plan_rows_for_sql(
                    &conn, sql, &args,
                )
                .unwrap();
                assert!(
                    plan.iter().any(|row| row.contains(required)),
                    "{state}: {required}: {plan:?}"
                );
                assert!(
                    !plan.iter().any(|row| row.contains("AUTOMATIC")
                        || row.starts_with("SCAN member")
                        || row.starts_with("SCAN probe")
                        || row.starts_with("SCAN dependency")
                        || row.starts_with("SCAN consumed")),
                    "{state}: {plan:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#11173: revalidating one frontier scanned every live selection and topology digest")]
    fn content_consumer_selection_reads_scale_with_requested_frontier() {
        use brokk_bifrost_core::cache_db::sql_profile::{ListenerEvent, attach_listener};

        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(unit_schedule::SCHEMA_SQL).unwrap();
        conn.execute_batch(RUST_SCHEDULE_SCHEMA_SQL).unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: crate::analyzer::store::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: crate::analyzer::store::GenerationId::from_persisted(0),
            revision: 100,
        };
        let identity =
            crate::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity();
        conn.execute_batch(
            "CREATE TABLE rust_crate_topologies(topology_id INTEGER PRIMARY KEY, crate_key BLOB, topology_digest BLOB);
             CREATE TABLE rust_resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER,topology_id INTEGER);
             CREATE TABLE resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,valid_until INTEGER,summary_id INTEGER);
             CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY,lang TEXT,unit_kind TEXT,unit_key BLOB,summary_digest BLOB,complete INTEGER,publication_state TEXT,derivation_identity BLOB,producer_epoch TEXT,member_count INTEGER DEFAULT 0,export_count INTEGER DEFAULT 0,import_count INTEGER DEFAULT 0,consumed_count INTEGER DEFAULT 0);
             CREATE TABLE rust_resolution_unit_summary_walk_state(summary_id INTEGER PRIMARY KEY,forced INTEGER,walk_unbounded INTEGER,depth_capped INTEGER);
             CREATE TABLE resolution_unit_summary_members(summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_exports(summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_imports(summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_consumed_units(summary_id INTEGER);
             CREATE TABLE resolution_unit_summary_reads(summary_id INTEGER,ordinal INTEGER,kind TEXT,unit_key BLOB,digest BLOB);
             CREATE TABLE resolution_producer_epochs(lang TEXT,producer_epoch TEXT);
             CREATE TABLE rust_resolution_unit_summary_contexts(summary_id INTEGER PRIMARY KEY,crate_name TEXT);
             INSERT INTO resolution_producer_epochs VALUES('rust','p');
             INSERT INTO rust_resolution_unit_summary_contexts VALUES(1,'c1'),(3,'c');
             WITH RECURSIVE units(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM units WHERE id<500)
             INSERT INTO temp.rust_schedule_targets
               (unit_id,crate_key,manifest_path,root_path,target_kind,crate_name,edition,cfg,features,inventory_complete,features_complete,extern_prelude_open)
               SELECT id,unhex(printf('%064x',id)),'Cargo.toml','src/lib.rs','lib','fixture','2021','[]','[]',1,1,0 FROM units;
             INSERT INTO temp.rust_schedule_live
               SELECT crate_key,unit_id FROM temp.rust_schedule_targets;
             INSERT INTO rust_crate_topologies
               SELECT topology_id,crate_key,crate_key FROM temp.rust_schedule_live;
             UPDATE temp.rust_schedule_targets SET pending=1 WHERE unit_id=4;
             DELETE FROM temp.rust_schedule_live WHERE topology_id=4;
             DELETE FROM rust_crate_topologies WHERE topology_id=4;
             INSERT INTO temp.unit_schedule_components(unit_id,component_id,cyclic) VALUES(1,1,1),(2,1,1);",
        ).unwrap();
        // Publish unit 1 and unit 3's selected topologies; leave unit 5 selected
        // without a matching complete summary so ReverificationSelections must
        // classify unit 5 as Unavailable rather than Present.
        for id in [1i64, 3] {
            conn.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,complete,publication_state,derivation_identity,producer_epoch)
                 VALUES(?1,'rust','rust_crate',unhex(printf('%064x',?1)),unhex(printf('%064x',?1)),1,'complete',?2,'p')",
                params![id, identity.as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                [id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_reads VALUES(?1,0,'context_publication',unhex(printf('%064x',?1)),unhex(printf('%064x',?1)))",
                [id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO resolution_unit_summary_versions VALUES(?1,'rust',0,unhex(printf('%064x',?2)),zeroblob(32),1,NULL,?2)",
                params![snapshot.workspace_id.as_str(), id],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,unhex(printf('%064x',?2)),zeroblob(32),1,?2,?2)",
                params![snapshot.workspace_id.as_str(), id],
            )
            .unwrap();
        }

        let counts = std::sync::Arc::new(Mutex::new([0; 4]));
        let _trace = attach_listener(&conn, {
            let counts = counts.clone();
            std::sync::Arc::new(move |event| {
                let (kind, sql) = match event {
                    ListenerEvent::Statement { sql: Some(sql), .. } => (0, sql),
                    ListenerEvent::Row { sql: Some(sql), .. } => (1, sql),
                    _ => return,
                };
                let family = if sql.contains("temp.rust_schedule_") {
                    0
                } else if sql.contains("rust_resolution_unit_summary_versions") {
                    2
                } else {
                    return;
                };
                counts.lock().unwrap()[family + kind] += 1;
            })
        });

        let key = |last| {
            let mut key = [0; 32];
            key[31] = last;
            key
        };
        let consumer = key(1);
        let providers = [key(2), key(3), key(4), key(5), key(0)];
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut selected = ReverificationSelections::default();
        selected
            .extend(&conn, &conn, &snapshot, &owner, [consumer].into_iter())
            .unwrap();
        selected
            .extend(&conn, &conn, &snapshot, &owner, providers.into_iter())
            .unwrap();
        selected
            .extend(&conn, &conn, &snapshot, &owner, providers.into_iter())
            .unwrap();

        use derivation::TopologyAvailability::{Absent, Present, Unavailable};
        assert_eq!(
            selected.content(consumer),
            Some(derivation::TopologyDigest(consumer))
        );
        assert_eq!(
            providers.map(|provider| {
                let read = selected.read(consumer, provider);
                (read.selected, read.availability)
            }),
            [
                (None, Unavailable),
                (Some(3), Present),
                (None, Unavailable),
                (None, Unavailable),
                (None, Absent)
            ],
        );
        // Schedule statements/rows, then digest+publication statements/rows. Repeated
        // providers, including missing and unpublished ones, require no extra statement.
        assert_eq!(*counts.lock().unwrap(), [2, 6, 2, 2]);
    }

    #[test]
    fn batched_content_consumers_preserve_reverse_edge_and_owner_selection() {
        use super::super::rust_feature_projections::tests::seed_summary;
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::sealed_families::Fixture::new(&conn);
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let provider_a = [71u8; 32];
        let provider_b = [72u8; 32];
        for id in 1..=13 {
            let mut at = snapshot.clone();
            if id == 4 || id == 11 {
                at.workspace_id = super::super::WorkspaceId("b".repeat(64));
            }
            if id == 5 || id == 12 {
                at.generation = super::super::GenerationId::from_persisted(1);
            }
            seed_summary(&conn, &at, id, [id; 32], "lib");
            let provider = if id == 2 || id == 8 {
                provider_b
            } else {
                provider_a
            };
            if id <= 6 {
                conn.execute("INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,consumed_interface_digest,boundary)
                    VALUES(?1,0,?2,zeroblob(32),'workspace')",params![id,provider.as_slice()]).unwrap();
            } else {
                conn.execute("INSERT INTO resolution_unit_summary_consumed_units(summary_id,consumed_unit_key,consumed_interface_digest,read_reexport_hop,read_module_hop,read_endpoint,read_absence,read_closure_bindings,read_trait_endpoint)
                    VALUES(?1,?2,zeroblob(32),0,0,0,0,1,0)",params![id,provider.as_slice()]).unwrap();
            }
        }
        conn.execute("INSERT INTO resolution_unit_summary_dependencies(summary_id,dependency_ordinal,dependency_unit_key,consumed_interface_digest,boundary)
            VALUES(1,1,?1,zeroblob(32),'workspace')",[provider_b.as_slice()]).unwrap();
        conn.execute(
            "UPDATE resolution_unit_summary_versions SET valid_until=9 WHERE summary_id IN (3,9)",
            [],
        )
        .unwrap();
        conn.execute("UPDATE resolution_unit_summaries SET producer_epoch='outdated' WHERE summary_id IN (6,13)",[]).unwrap();
        conn.execute("UPDATE resolution_unit_summaries SET derivation_identity=zeroblob(32) WHERE summary_id=10",[]).unwrap();
        let at = WorkspaceSnapshotId {
            revision: 10,
            ..snapshot
        };
        store
            .select_writer_workspace_snapshots(
                &conn,
                &WorkspaceSnapshots::from_iter([("rust".into(), at.clone())]),
            )
            .unwrap();
        for changed in [
            vec![provider_a],
            vec![provider_b],
            vec![provider_a, provider_b],
            vec![[99; 32]],
        ] {
            let mut expected = BTreeSet::new();
            if changed.contains(&provider_a) {
                expected.extend([[1; 32], [7; 32]]);
            }
            if changed.contains(&provider_b) {
                expected.extend([[1; 32], [2; 32], [8; 32]]);
            }
            let mut individual = BTreeSet::new();
            for sql in [
                SQL_RUST_CRATE_DEPENDENTS,
                SQL_RUST_CRATE_TRANSITIVE_CONSUMERS,
            ] {
                for key in &changed {
                    individual.extend(
                        conn.prepare(sql)
                            .unwrap()
                            .query_map(
                                params![
                                    at.workspace_id.as_str(),
                                    0,
                                    key.as_slice(),
                                    derivation_identity()
                                ],
                                |row| row.get::<_, [u8; 32]>(0),
                            )
                            .unwrap()
                            .collect::<rusqlite::Result<Vec<_>>>()
                            .unwrap(),
                    );
                }
            }
            assert_eq!(individual, expected);
            let encoded = serde_json::to_string(
                &changed
                    .iter()
                    .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            let actual = conn
                .prepare(SQL_RUST_CONTENT_CONSUMERS)
                .unwrap()
                .query_map(
                    params![
                        at.workspace_id.as_str(),
                        0,
                        encoded,
                        derivation_identity(),
                        "[]"
                    ],
                    |row| row.get::<_, [u8; 32]>(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<BTreeSet<_>>>()
                .unwrap();
            assert_eq!(actual, expected, "changed={changed:?}");
            let certified = serde_json::to_string(&[2_u8, 7, 99].map(|key| {
                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&[key; 32])
            }))
            .unwrap();
            let unverified = conn
                .prepare_cached(SQL_RUST_CONTENT_CONSUMERS)
                .unwrap()
                .query_map(
                    params![
                        at.workspace_id.as_str(),
                        0,
                        encoded,
                        derivation_identity(),
                        certified
                    ],
                    |row| row.get::<_, [u8; 32]>(0),
                )
                .unwrap()
                .collect::<rusqlite::Result<BTreeSet<_>>>()
                .unwrap();
            let expected_unverified = expected
                .difference(&BTreeSet::from([[2; 32], [7; 32], [99; 32]]))
                .copied()
                .collect::<BTreeSet<_>>();
            assert_eq!(
                unverified, expected_unverified,
                "only fresh certificates exclude consumers"
            );
            if changed.len() == 2 {
                assert_eq!(actual, BTreeSet::from([[1; 32], [2; 32], [7; 32], [8; 32]]));
            }
        }
        let keys = serde_json::to_string(
            &(1..=13)
                .map(|id| brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&[id; 32]))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let owners = conn
            .prepare(SQL_RUST_CONTENT_UNSCHEDULED_OWNERS)
            .unwrap()
            .query_map(
                params![at.workspace_id.as_str(), 0, keys, derivation_identity()],
                |row| {
                    Ok((
                        row.get::<_, [u8; 32]>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .unwrap()
            .collect::<rusqlite::Result<BTreeSet<_>>>()
            .unwrap();
        assert_eq!(
            owners,
            [1u8, 2, 7, 8]
                .into_iter()
                .map(|id| (
                    [id; 32],
                    i64::from(id),
                    "lib".to_owned(),
                    format!("crate{id}")
                ))
                .collect()
        );
    }

    #[test]
    fn pass_connection_reuses_only_empty_temp_and_releases_publication_permit() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = AnalyzerStore::open_persistent(&dir.path().join("cache.sqlite")).unwrap();
        store.readers.capacity = 1;
        let store = std::sync::Arc::new(store);
        let pass = RequestCrateConnections::default();
        let (mut dedicated, baseline) = pass.acquire(&store).unwrap();
        let tx = dedicated
            .begin_pinned_snapshot_and_select(&store, &WorkspaceSnapshots::default())
            .unwrap();
        tx._transaction
            .execute(
                "INSERT INTO temp.rust_schedule_live(crate_key, topology_id) VALUES(?1,1)",
                [[1u8; 32].as_slice()],
            )
            .unwrap();
        drop(tx);
        assert!(
            baseline.is_clear(&dedicated.conn).unwrap(),
            "rollback restores the empty baseline"
        );
        drop(dedicated._permit.take());
        assert!(store.readers.state.lock().unwrap().holders.is_empty());
        let writer_store = store.clone();
        store
            .execute_selection_publication(move |_| -> Result<()> {
                // Capacity one: holding the worker permit here would block this
                // writer-thread checkout forever. It must be released first.
                #[expect(clippy::disallowed_methods, reason = "#12820: lifecycle test exercises writer-thread reader checkout, not semantic answers")]
                let reader = writer_store.read_conn()?;
                reader.query_row("SELECT 1", [], |_| Ok(()))?;
                Ok(())
            })
            .unwrap();
        pass.recycle(dedicated, baseline);
        let views = store.workspace_selection_counts_for_test().0;
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot)]);
        store.register_revisions_for_test(&snapshots);
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let schedule = Connection::open_in_memory().unwrap();
                    let verified = store
                        .reverify_rust_content_consumers(
                            &snapshots,
                            &schedule,
                            &[[7; 32]],
                            "[]",
                            &store.cache_budget,
                            &crate::CancellationToken::default(),
                            &pass,
                        )
                        .unwrap();
                    assert!(verified.moved.is_empty() && verified.proofs.is_empty());
                })
                .join()
                .unwrap();
        });
        assert_eq!(
            store.workspace_selection_counts_for_test().0,
            views,
            "derive then coordinator follow-up opens only one connection for this request worker"
        );
        assert!(store.readers.state.lock().unwrap().holders.is_empty());
        let (next, baseline) = pass.acquire(&store).unwrap();
        assert_eq!(store.workspace_selection_counts_for_test().0, views);
        assert_eq!(store.readers.state.lock().unwrap().holders.len(), 1);
        let tx = next
            .begin_pinned_snapshot_and_select(&store, &WorkspaceSnapshots::default())
            .unwrap();
        drop(tx);
        let statements = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        {
            let statements = statements.clone();
            let _listener = brokk_bifrost_core::cache_db::sql_profile::attach_listener(
                &next.conn,
                std::sync::Arc::new(move |event| {
                    if matches!(
                        event,
                        brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement { .. }
                    ) {
                        statements.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                }),
            );
            assert!(baseline.is_clear(&next.conn).unwrap());
        }
        assert_eq!(
            statements.load(std::sync::atomic::Ordering::Relaxed),
            1,
            "one combined SQL proof per reuse"
        );
        next.conn
            .execute(
                "INSERT INTO temp.rust_schedule_live VALUES(?1,1)",
                [[2u8; 32].as_slice()],
            )
            .unwrap();
        assert!(
            !baseline.is_clear(&next.conn).unwrap(),
            "nonempty schedule tables refuse reuse"
        );
        baseline.clear(&next.conn).unwrap();
        assert!(
            baseline.is_clear(&next.conn).unwrap(),
            "clear and proof cover the same tables"
        );
        next.conn
            .execute_batch("CREATE TEMP TABLE unexpected_state(value)")
            .unwrap();
        assert!(!baseline.is_clear(&next.conn).unwrap());
        drop(next);
        assert!(pass.idle.lock().unwrap().is_empty());
        let (mut fresh, baseline) = pass.acquire(&store).unwrap();
        assert_eq!(store.workspace_selection_counts_for_test().0, views + 1);
        drop(fresh._permit.take());
        pass.recycle(fresh, baseline);
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let (_active, _baseline) = pass.acquire(&store).unwrap();
            panic!("pass interrupted attempt");
        }));
        assert!(unwind.is_err());
        assert!(pass.idle.lock().unwrap().is_empty());
        assert!(store.readers.state.lock().unwrap().holders.is_empty());
        let error: Result<()> = (|| {
            let (active, _) = pass.acquire(&store)?;
            active.conn.execute("SELECT * FROM absent_pass_table", [])?;
            Ok(())
        })();
        assert!(error.is_err());
        assert!(pass.idle.lock().unwrap().is_empty());
        assert!(store.readers.state.lock().unwrap().holders.is_empty());
        // The inverse ordering also shares: reverify may precede derivation.
        let request = RequestCrateConnections::default();
        let views = store.workspace_selection_counts_for_test().0;
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    let schedule = Connection::open_in_memory().unwrap();
                    store
                        .reverify_rust_content_consumers(
                            &snapshots,
                            &schedule,
                            &[[7; 32]],
                            "[]",
                            &store.cache_budget,
                            &crate::CancellationToken::default(),
                            &request,
                        )
                        .unwrap();
                })
                .join()
                .unwrap();
        });
        assert_eq!(store.workspace_selection_counts_for_test().0, views + 1);
        let (connection, baseline) = request.acquire(&store).unwrap();
        assert_eq!(
            store.workspace_selection_counts_for_test().0,
            views + 1,
            "coordinator-first connection is handed to the subsequent derivation worker"
        );
        let tx = connection
            .begin_pinned_snapshot_and_select(&store, &snapshots)
            .unwrap();
        drop(tx);
        struct CloseProbe(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for CloseProbe {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = CloseProbe(closed.clone());
        connection
            .conn
            .create_scalar_function(
                "request_close_probe",
                0,
                FunctionFlags::SQLITE_UTF8,
                move |_| {
                    std::hint::black_box(&probe);
                    Ok(0)
                },
            )
            .unwrap();
        let (connection, baseline) = connection.finish_read(baseline).unwrap().unwrap();
        request.recycle(connection, baseline);
        assert!(!closed.load(std::sync::atomic::Ordering::Relaxed));
        drop(request);
        assert!(
            closed.load(std::sync::atomic::Ordering::Relaxed),
            "request return closes every idle SQLite connection"
        );
    }

    #[test]
    fn dedicated_crate_derivation_owner_is_destroyed_on_success_error_and_unwind() {
        let dir = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&dir.path().join("cache.sqlite")).unwrap();
        let snapshots = WorkspaceSnapshots::default();

        // Success path: open, prepare TEMP, pin snapshot, verify readonly-main + MEMORY TEMP, drop.
        {
            let dedicated = DedicatedCrateDerivationConnection::open(&store).unwrap();
            assert_eq!(
                store.readers.state.lock().unwrap().holders.len(),
                1,
                "dedicated connection must count against ReaderPool concurrency"
            );
            assert_eq!(
                store.readers.idle_len(),
                0,
                "dedicated connection must not populate or touch the ordinary reader pool"
            );
            let temp_store: i64 = dedicated
                .conn
                .query_row("PRAGMA temp_store", [], |row| row.get(0))
                .unwrap();
            assert_eq!(temp_store, 2, "dedicated connection must use MEMORY TEMP");
            assert!(
                dedicated
                    .conn
                    .execute("CREATE TABLE main.should_fail(x INTEGER)", [])
                    .is_err(),
                "dedicated connection must keep main read-only"
            );
            dedicated.prepare_pass_temp(&store).unwrap();
            let tx = dedicated
                .begin_pinned_snapshot_and_select(&store, &snapshots)
                .unwrap();
            drop(tx);
        }
        assert_eq!(store.readers.state.lock().unwrap().holders.len(), 0);
        assert_eq!(store.readers.idle_len(), 0);
        assert_eq!(store.active_readers.idle_len(), 0);

        // Error and panic-unwind paths release both the connection and the concurrency slot.
        let err_result: Result<()> = (|| {
            let dedicated = DedicatedCrateDerivationConnection::open(&store)?;
            assert_eq!(store.readers.state.lock().unwrap().holders.len(), 1);
            dedicated.prepare_pass_temp(&store)?;
            let _tx = dedicated.begin_pinned_snapshot_and_select(&store, &snapshots)?;
            dedicated
                .conn
                .execute("SELECT * FROM nonexistent_table_for_error_test", [])?;
            Ok(())
        })();
        assert!(err_result.is_err());
        assert_eq!(store.readers.state.lock().unwrap().holders.len(), 0);
        assert_eq!(store.readers.idle_len(), 0);

        let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let dedicated = DedicatedCrateDerivationConnection::open(&store).unwrap();
            assert_eq!(store.readers.state.lock().unwrap().holders.len(), 1);
            dedicated.prepare_pass_temp(&store).unwrap();
            panic!("simulated unwind during crate derivation");
        }));
        assert!(panic_result.is_err());
        assert_eq!(store.readers.state.lock().unwrap().holders.len(), 0);
        assert_eq!(store.readers.idle_len(), 0);
    }

    #[test]
    #[hardwon("#13570: dedicated crate snapshots bypassed revision leases")]
    fn dedicated_crate_derivation_pins_snapshot_against_concurrent_publication_and_gc() {
        let dir = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&dir.path().join("cache.sqlite")).unwrap();
        let workspace = super::super::WorkspaceId::for_root(dir.path());
        let workspace_str = workspace.as_str().to_string();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: workspace.clone(),
            lang: "rust".into(),
            generation: super::super::GenerationId(1),
            revision: 1,
        };
        let snapshots = WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);

        let oid_gen1 = "11".repeat(20);
        let oid_gen2 = "22".repeat(20);
        let proj_digest = "aa".repeat(32);

        // Seed generation 1, revision 1 with one blob and one file version.
        store.conn.execute({
            let oid_gen1 = oid_gen1.clone();
            let workspace_str = workspace_str.clone();
            let proj_digest = proj_digest.clone();
            move |conn| {
                conn.execute_batch(&format!(
                    "INSERT INTO analysis_epochs(lang, epoch, generation) VALUES('rust', 'test', 1)
                     ON CONFLICT(lang) DO UPDATE SET generation=excluded.generation;
                     INSERT INTO blobs(id, blob_oid, lang, generation, parse_variant)
                     VALUES(101, '{oid_gen1}', 'rust', 1, x'');
                     INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
                     VALUES('{workspace_str}', 'rust', 1, 1);
                     INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
                     VALUES('{workspace_str}', 'rust', 1, 1);
                     INSERT INTO workspace_file_versions(workspace_id, lang, generation, input_kind, projection_digest, valid_from, valid_until, rel_path, blob_oid, file_present)
                     VALUES('{workspace_str}', 'rust', 1, 'source', '{proj_digest}', 1, NULL, 'src/lib.rs', '{oid_gen1}', NULL);",
                ))
                .unwrap();
            }
        });

        let read_pass_rows = |conn: &Connection| -> Vec<(String, String, i64)> {
            conn.prepare(
                "SELECT f.rel_path, b.blob_oid, b.generation
                 FROM temp.selected_workspace_file_versions AS f
                 JOIN blobs AS b ON b.blob_oid = f.blob_oid AND b.lang = f.lang AND b.parse_variant = x''
                 ORDER BY f.rel_path, b.blob_oid",
            )
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap()
        };

        // Control run without interference.
        let expected = {
            let dedicated = DedicatedCrateDerivationConnection::open(&store).unwrap();
            dedicated.prepare_pass_temp(&store).unwrap();
            let _tx = dedicated
                .begin_pinned_snapshot_and_select(&store, &snapshots)
                .unwrap();
            read_pass_rows(&dedicated.conn)
        };
        assert_eq!(expected, vec![("src/lib.rs".to_string(), oid_gen1, 1)]);

        // Concurrent publication + GC during the pass:
        // Start the dedicated pass and pin its WAL snapshot before interference.
        let dedicated = DedicatedCrateDerivationConnection::open(&store).unwrap();
        dedicated.prepare_pass_temp(&store).unwrap();
        let tx = dedicated
            .begin_pinned_snapshot_and_select(&store, &snapshots)
            .unwrap();
        let leased =
            brokk_bifrost_core::cache_leases::live_leases(&dir.path().join("cache.sqlite"))
                .unwrap();
        assert_eq!(
            leased,
            vec![brokk_bifrost_core::cache_leases::RevisionKey {
                workspace_id: workspace.as_str().to_owned(),
                lang: "rust".into(),
                generation: 1,
                revision: 1,
            }],
            "the collector must see the dedicated pass's revision lease"
        );

        // Another connection publishes generation 2, revision 2 and runs GC to delete generation 1.
        store.conn.execute(move |conn| {
            conn.execute_batch(&format!(
                "UPDATE analysis_epochs SET generation = 2 WHERE lang = 'rust';
                 INSERT INTO blobs(id, blob_oid, lang, generation, parse_variant)
                 VALUES(102, '{oid_gen2}', 'rust', 2, x'');
                 INSERT INTO workspace_revisions(workspace_id, lang, generation, revision)
                 VALUES('{workspace_str}', 'rust', 2, 2);
                 INSERT INTO workspace_heads(workspace_id, lang, generation, revision)
                 VALUES('{workspace_str}', 'rust', 2, 2);
                 INSERT INTO workspace_file_versions(workspace_id, lang, generation, input_kind, projection_digest, valid_from, valid_until, rel_path, blob_oid, file_present)
                 VALUES('{workspace_str}', 'rust', 2, 'source', '{proj_digest}', 2, NULL, 'src/lib.rs', '{oid_gen2}', NULL);",
            ))
            .unwrap();
        });
        let reclaimed = store.reclaim_stale_generations(10_000).unwrap();
        assert!(reclaimed > 0, "GC must reclaim stale generation 1 rows");

        // The in-flight dedicated pass must still observe the exact generation 1 rows.
        let observed = read_pass_rows(&dedicated.conn);
        assert_eq!(observed, expected);

        drop(tx);
        assert!(
            store.lease_registry().unwrap().held().is_empty(),
            "ending the read snapshot must release its revision lease"
        );
        drop(dedicated);

        // A new pass cannot authorize the reclaimed old generation. Its
        // existing stale-generation error takes precedence over retirement.
        let after = DedicatedCrateDerivationConnection::open(&store).unwrap();
        after.prepare_pass_temp(&store).unwrap();
        let error = after
            .begin_pinned_snapshot_and_select(&store, &snapshots)
            .err()
            .expect("a stale generation must refuse a new dedicated pass");
        assert!(error.is_stale_generation(), "{error:?}");
        assert!(after.conn.is_autocommit());
        assert!(store.lease_registry().unwrap().held().is_empty());

        // Supersede revision 2 within the current generation and model the
        // collector's retired marker. This is the distinct RevisionRetired
        // path: generation 2 is still current when the new pass checks it.
        let current = WorkspaceSnapshotId {
            workspace_id: workspace.clone(),
            lang: "rust".into(),
            generation: super::super::GenerationId(2),
            revision: 2,
        };
        let current = WorkspaceSnapshots::from_iter([("rust".into(), current)]);
        store.conn.execute(move |conn| {
            conn.execute(
                "INSERT INTO workspace_revisions(workspace_id,lang,generation,revision)
                 VALUES(?1,'rust',2,3)",
                [workspace.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE workspace_heads SET revision=3
                 WHERE workspace_id=?1 AND lang='rust' AND generation=2",
                [workspace.as_str()],
            )
            .unwrap();
            conn.execute(
                "UPDATE workspace_revisions SET retiring=2
                 WHERE workspace_id=?1 AND lang='rust' AND generation=2 AND revision=2",
                [workspace.as_str()],
            )
            .unwrap();
        });
        let error = after
            .begin_pinned_snapshot_and_select(&store, &current)
            .err()
            .expect("a retired current-generation revision must refuse a new pass");
        assert!(error.is_revision_retired(), "{error:?}");
        assert!(after.conn.is_autocommit());
        assert!(store.lease_registry().unwrap().held().is_empty());
    }

    #[test]
    #[hardwon(
        "#14982: the barrier frontier census scanned all workspace frontiers instead of staging the wave first"
    )]
    fn rust_barrier_frontier_staging_cost_is_independent_of_unrelated_workspace_frontiers() {
        use brokk_bifrost_core::cache_gc::PlannerStatisticsState;
        use derivation::foreign_capture::Reader;

        let workspace = "a".repeat(64);
        let deriv_id = super::super::rust_frontier_evidence::producer_identity();
        let known = serde_json::to_string(
            &Reader::ALL
                .iter()
                .map(|reader| reader.as_str())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let make_key = |tag: u8, index: usize| -> [u8; 32] {
            let mut key = [0u8; 32];
            key[0] = tag;
            key[1..9].copy_from_slice(&(index as u64).to_be_bytes());
            key
        };

        struct BarrierCaseResult {
            stage_steps: i32,
            transitions: Vec<([u8; 32], [u8; 32], i64)>,
            keys_json: String,
            excluded_frontiers: String,
        }

        let run_case = |state: PlannerStatisticsState,
                        unrelated: usize,
                        provider_changed: bool,
                        certify_wave: bool,
                        damage_wave_census: bool,
                        damage_unrelated_census: bool,
                        historical_provider_version: bool|
         -> BarrierCaseResult {
            let mut conn = Connection::open_in_memory().unwrap();
            brokk_bifrost_core::cache_db::configure_connection(&mut conn).unwrap();
            brokk_bifrost_core::cache_db::migrate(&mut conn).unwrap();
            conn.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
            conn.execute_batch(super::super::rust_unit_summaries::STAGE_SCHEMA_SQL)
                .unwrap();
            conn.execute_batch(
                "CREATE TEMP TABLE IF NOT EXISTS unit_summary_order(
                    ordinal INTEGER PRIMARY KEY,
                    unit_id INTEGER NOT NULL UNIQUE,
                    unit_key BLOB UNIQUE
                ) STRICT;
                DELETE FROM temp.unit_summary_order;",
            )
            .unwrap();
            state.install(&conn);

            let total = unrelated + 1;
            let provider_keys_json = serde_json::to_string(
                &(0..16)
                    .map(|k| serde_json::json!(["module", "01".repeat(32), format!("crate::m{k}")]))
                    .collect::<Vec<_>>(),
            )
            .unwrap();

            for idx in 0..total {
                let consumer_key = make_key(1, idx);
                let provider_key = make_key(2, idx);
                let consumer_digest = make_key(3, idx);
                let captured_provider_digest = make_key(4, idx);
                let current_provider_digest = if provider_changed {
                    make_key(5, idx)
                } else {
                    captured_provider_digest
                };
                let consumer_topology = (idx as i64) * 2 + 1;
                let provider_topology = (idx as i64) * 2 + 2;
                let summary_id = (idx as i64) + 1;
                let frontier_id = (idx as i64) + 1;
                let provider_id = (idx as i64) + 1;
                let reader_id = (idx as i64) + 1;
                let consumer_unit_id = (idx as i64) * 2 + 1;
                let provider_unit_id = (idx as i64) * 2 + 2;

                conn.execute(
                    "INSERT INTO main.rust_crate_topologies(
                        topology_id,topology_digest,crate_key,producer_epoch,target_kind,
                        crate_name,edition,prelude,cfg_atoms,inventory_complete,
                        export_surface_digest,publication_state)
                     VALUES(?1,?3,?2,'1','lib','p','2021','std',jsonb('[]'),1,?3,'complete')",
                    params![
                        consumer_topology,
                        consumer_key.as_slice(),
                        consumer_digest.as_slice()
                    ],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO main.rust_crate_topologies(
                        topology_id,topology_digest,crate_key,producer_epoch,target_kind,
                        crate_name,edition,prelude,cfg_atoms,inventory_complete,
                        export_surface_digest,publication_state)
                     VALUES(?1,?3,?2,'1','lib','dep','2021','std',jsonb('[]'),1,?3,'complete')",
                    params![
                        provider_topology,
                        provider_key.as_slice(),
                        current_provider_digest.as_slice()
                    ],
                )
                .unwrap();
                let provider_summary_id = 1_000_000 + summary_id;
                conn.execute(
                    "INSERT OR IGNORE INTO main.resolution_producer_epochs VALUES('rust','1')",
                    [],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO main.resolution_unit_summaries(
                        summary_id,lang,unit_kind,unit_key,summary_digest,producer_epoch,
                        derivation_identity,complete,output_digest,publication_state,
                        interface_digest,consumed_count)
                     VALUES(?1,'rust','rust_crate',?2,?3,'1',?4,1,?3,'complete',?3,0)",
                    params![
                        provider_summary_id,
                        provider_key.as_slice(),
                        current_provider_digest.as_slice(),
                        derivation_identity(),
                    ],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO main.rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                    [provider_summary_id],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO main.resolution_unit_summary_versions(
                        workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                     VALUES(?1,'rust',0,?2,zeroblob(32),1,?3)",
                    params![
                        workspace.as_str(),
                        provider_key.as_slice(),
                        provider_summary_id
                    ],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO main.rust_resolution_unit_summary_versions(
                        workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id,topology_id)
                     VALUES(?1,'rust',0,?2,zeroblob(32),1,?3,?4)",
                    params![
                        workspace.as_str(),
                        provider_key.as_slice(),
                        provider_summary_id,
                        provider_topology,
                    ],
                )
                .unwrap();
                if historical_provider_version {
                    conn.execute(
                        "UPDATE main.resolution_unit_summary_versions SET valid_until=2
                         WHERE workspace_id=?1 AND lang='rust' AND generation=0 AND unit_key=?2 AND valid_from=1",
                        params![workspace.as_str(), provider_key.as_slice()],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO main.resolution_unit_summary_versions(
                            workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id)
                         VALUES(?1,'rust',0,?2,zeroblob(32),2,?3)",
                        params![workspace.as_str(), provider_key.as_slice(), provider_summary_id],
                    )
                    .unwrap();
                    conn.execute(
                        "INSERT INTO main.rust_resolution_unit_summary_versions(
                            workspace_id,lang,generation,unit_key,profile_digest,valid_from,summary_id,topology_id)
                         VALUES(?1,'rust',0,?2,zeroblob(32),2,?3,?4)",
                        params![
                            workspace.as_str(),
                            provider_key.as_slice(),
                            provider_summary_id,
                            provider_topology,
                        ],
                    )
                    .unwrap();
                }
                let key_count =
                    if (idx == 0 && damage_wave_census) || (idx > 0 && damage_unrelated_census) {
                        99
                    } else {
                        16
                    };
                conn.execute(
                    "INSERT INTO main.rust_content_frontiers(
                        frontier_id,workspace_id,generation,consumer_unit,topology_id,summary_id,
                        raw_input,content_key,derivation_identity,captured_identities_digest,
                        publication_context,provider_count,reader_count,key_count,footprint_count)
                     VALUES(?1,?2,0,?3,?4,?5,?6,?6,?7,?6,?6,1,1,?8,16)",
                    params![
                        frontier_id,
                        workspace.as_str(),
                        consumer_key.as_slice(),
                        consumer_topology,
                        summary_id,
                        consumer_digest.as_slice(),
                        deriv_id.as_slice(),
                        key_count,
                    ],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO main.rust_frontier_providers(
                        provider_id,frontier_id,provider_unit,captured_publication_digest,
                        availability,read_kind)
                     VALUES(?1,?2,?3,?4,'present','closure_bindings')",
                    params![
                        provider_id,
                        frontier_id,
                        provider_key.as_slice(),
                        captured_provider_digest.as_slice(),
                    ],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO main.rust_frontier_readers(
                        reader_id,provider_id,reader,expected_digest,key_count,footprint_complete,footprint_digest,keys)
                     VALUES(?1,?2,?3,?4,16,1,?5,jsonb(?6))",
                    params![
                        reader_id,
                        provider_id,
                        Reader::Containers.as_str(),
                        consumer_digest.as_slice(),
                        consumer_digest.as_slice(),
                        provider_keys_json.as_str(),
                    ],
                )
                .unwrap();
                for ordinal in 0..16i64 {
                    conn.execute(
                        "INSERT INTO main.rust_frontier_footprints_v2(
                            reader_id,family,module_any,module_path,name_any,name)
                         VALUES(?1,'containers',0,?2,1,'')",
                        params![reader_id, format!("crate::m{ordinal}")],
                    )
                    .unwrap();
                }

                conn.execute(
                    "INSERT INTO temp.rust_unit_summary_units(unit_id,topology_id,crate_key,label,attempted,pending)
                     VALUES(?1,?2,?3,'c',1,0)",
                    params![consumer_unit_id, consumer_topology, consumer_key.as_slice()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO temp.rust_unit_summary_units(unit_id,topology_id,crate_key,label,attempted,pending)
                     VALUES(?1,?2,?3,'dep',1,0)",
                    params![provider_unit_id, provider_topology, provider_key.as_slice()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO temp.unit_summary_order(ordinal,unit_id,unit_key) VALUES(?1,?2,?3)",
                    params![consumer_unit_id, consumer_unit_id, consumer_key.as_slice()],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO temp.rust_unit_summary_carried(unit_id,summary_id,topology_digest,topology_id)
                     VALUES(?1,?2,?3,?4)",
                    params![
                        consumer_unit_id,
                        summary_id,
                        consumer_digest.as_slice(),
                        consumer_topology
                    ],
                )
                .unwrap();
                // Only unit 0 belongs to this barrier's proven wave.
                if idx == 0 {
                    conn.execute(
                        "INSERT INTO temp.rust_unit_summary_proven_owners(unit_key) VALUES(?1)",
                        [consumer_key.as_slice()],
                    )
                    .unwrap();
                }
            }

            conn.execute("DELETE FROM temp.rust_unit_summary_barrier_frontiers", [])
                .unwrap();
            let mut stage = conn.prepare(BARRIER_STAGE_FRONTIERS_SQL.as_str()).unwrap();
            stage.reset_status(rusqlite::StatementStatus::VmStep);
            stage
                .execute(params![
                    workspace.as_str(),
                    0i64,
                    1i64,
                    derivation_identity(),
                    deriv_id.as_slice()
                ])
                .unwrap();
            let stage_steps = stage.get_status(rusqlite::StatementStatus::VmStep);

            let transitions = conn
                .prepare(BARRIER_FRONTIER_TRANSITIONS_SQL)
                .unwrap()
                .query_map(
                    params![workspace.as_str(), 0i64, 1i64, derivation_identity()],
                    |row| {
                        Ok((
                            row.get::<_, [u8; 32]>(0)?,
                            row.get::<_, [u8; 32]>(1)?,
                            row.get::<_, i64>(2)?,
                        ))
                    },
                )
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();

            conn.execute("DELETE FROM temp.rust_unit_summary_family_certificates", [])
                .unwrap();
            if certify_wave {
                for &(unit, old, new) in &transitions {
                    conn.execute(
                        "INSERT INTO temp.rust_unit_summary_family_certificates(provider_unit,old_digest,topology_id)
                         VALUES(?1,?2,?3)",
                        params![unit.as_slice(), old.as_slice(), new],
                    )
                    .unwrap();
                }
            }

            let (keys_json, excluded_frontiers): (String, String) = conn
                .prepare(BARRIER_FRONTIER_MEMBERSHIP_SQL)
                .unwrap()
                .query_row(
                    params![
                        workspace.as_str(),
                        0i64,
                        if historical_provider_version {
                            2i64
                        } else {
                            1i64
                        },
                        derivation_identity(),
                        known.as_str()
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();

            // An intact wave on an unchanged provider would pass the census
            // even with all footprint leaves in the legacy table. Its producer
            // domain must prevent staging before any payload is considered.
            if !provider_changed && unrelated == 1 && !historical_provider_version {
                let legacy = super::super::rust_frontier_evidence::legacy_v3_producer_identity();
                conn.execute(
                    "UPDATE rust_content_frontiers SET derivation_identity=?1 WHERE frontier_id=1",
                    [legacy.as_slice()],
                )
                .unwrap();
                conn.execute_batch(
                    "INSERT INTO rust_frontier_footprints
                     SELECT reader_id,row_number() OVER (PARTITION BY reader_id),family,
                            module_any,module_path,name_any,name
                     FROM rust_frontier_footprints_v2;
                     DELETE FROM rust_frontier_footprints_v2;
                     DELETE FROM temp.rust_unit_summary_barrier_frontiers;",
                )
                .unwrap();
                assert_eq!(
                    stage
                        .execute(params![
                            workspace.as_str(),
                            0i64,
                            1i64,
                            derivation_identity(),
                            deriv_id.as_slice()
                        ])
                        .unwrap(),
                    0,
                    "{state}: legacy v3 frontier entered the barrier census"
                );
            }

            BarrierCaseResult {
                stage_steps,
                transitions,
                keys_json,
                excluded_frontiers,
            }
        };

        let wave_consumer_hex =
            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&make_key(1, 0))
                .to_ascii_uppercase();
        let expected_keys = format!("[\"{wave_consumer_hex}\"]");

        for state in PlannerStatisticsState::BOTH {
            for provider_changed in [false, true] {
                let small = run_case(state, 1, provider_changed, true, false, true, false);
                let large = run_case(state, 64, provider_changed, true, false, true, false);
                assert_eq!(
                    small.transitions, large.transitions,
                    "{state} changed={provider_changed}: transitions"
                );
                assert_eq!(
                    small.keys_json, expected_keys,
                    "{state} changed={provider_changed}: certified keys"
                );
                assert_eq!(
                    large.keys_json, expected_keys,
                    "{state} changed={provider_changed}: certified keys"
                );
                assert_eq!(
                    small.excluded_frontiers, "[1]",
                    "{state} changed={provider_changed}: excluded frontiers"
                );
                assert_eq!(
                    large.excluded_frontiers, "[1]",
                    "{state} changed={provider_changed}: excluded frontiers"
                );
                if provider_changed {
                    assert_eq!(
                        small.transitions,
                        vec![(make_key(2, 0), make_key(4, 0), 2)],
                        "{state}: changed provider reported in transitions"
                    );
                } else {
                    assert!(
                        small.transitions.is_empty(),
                        "{state}: unchanged provider has no transitions"
                    );
                }
                // Staging only the 1-unit wave must not scale with the 64 unrelated
                // workspace frontiers (even when unrelated frontiers have damaged census).
                assert!(
                    large.stage_steps <= small.stage_steps + 32,
                    "{state} changed={provider_changed}: staging VM steps grew with unrelated frontiers: small={}, large={}",
                    small.stage_steps,
                    large.stage_steps
                );
            }

            // A changed provider without a family certificate excludes the wave frontier.
            let historical = run_case(state, 1, false, true, false, false, true);
            assert_eq!(
                historical.keys_json, expected_keys,
                "{state}: active version survives a closed historical version"
            );
            assert_eq!(
                historical.excluded_frontiers, "[1]",
                "{state}: historical provider version does not exclude frontier"
            );

            let uncertified = run_case(state, 8, true, false, false, false, false);
            assert_eq!(
                uncertified.transitions.len(),
                1,
                "{state}: uncertified still lists transition"
            );
            assert_eq!(
                uncertified.keys_json, "[]",
                "{state}: uncertified wave consumer excluded"
            );
            assert_eq!(
                uncertified.excluded_frontiers, "[]",
                "{state}: uncertified wave frontier excluded"
            );

            // A wave frontier whose census fails is refused before transitions and membership.
            let damaged = run_case(state, 8, true, true, true, false, false);
            assert!(
                damaged.transitions.is_empty(),
                "{state}: damaged wave frontier yields no transitions"
            );
            assert_eq!(
                damaged.keys_json, "[]",
                "{state}: damaged wave frontier excluded from keys"
            );
            assert_eq!(
                damaged.excluded_frontiers, "[]",
                "{state}: damaged wave frontier excluded from headers"
            );
        }
    }
}
