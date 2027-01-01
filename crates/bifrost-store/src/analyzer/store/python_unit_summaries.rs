//! Production Python environment summaries. Reconciliation stages file-local
//! inputs in SQL and persists outputs without retaining a workspace index.
// Python-only summaries use the empty parse variant.

pub use brokk_bifrost_store_api::python_unit_summaries::{
    PythonWorkspaceRoot, PythonWorkspaceRootUnknownCause,
};

fn python_unit_summary_derivation_identity() -> [u8; 32] {
    static IDENTITY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        brokk_bifrost_core::lever_tokens::lever_identity(
            "python-unit-summary-derivation",
            brokk_bifrost_core::lever_file!("python-unit-summary-derivation.tokens"),
        )
    });
    *IDENTITY
}

use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-support"))]
use std::sync::Arc;
use std::time::Instant;

use super::StoreError;
use super::python_binding_rows;

use super::AnalyzerStore;
use super::Result;
#[cfg(any(test, feature = "test-support"))]
use super::WorkspaceId;
use super::WorkspaceSnapshotId;
use super::unit_summaries::{
    self, ConsumedDependency, ForeignReader, UnitContainer, UnitGap, UnitInputs, UnitMember,
    UnitOutputs, UnitPlacement, UnitRead, UnitSummaryLanguage,
};
use crate::CancellationToken;

#[cfg(any(test, feature = "test-support"))]
use crate::analyzer::Language;
use brokk_bifrost_core::analyzer::canonical_hash::{CanonicalHasher, lower_hex_string};

use rusqlite::{Connection, OptionalExtension, params};

pub use brokk_bifrost_store_api::python_unit_summaries::{
    PythonEnvironmentReadyWitness, PythonSummaryAuthority, PythonSummaryCoverage,
    PythonSummaryObservation, PythonSummaryReceipt, PythonUncoveredCause,
};

/// Selected inputs only. Roots are configuration, not a retained module index.
pub use brokk_bifrost_resolution::store_jvm_python_api::PythonSummaryProfile;

trait PythonSummaryProfileStoreExt {
    fn validate(&self);
    fn digest(&self) -> [u8; 32];
}
impl PythonSummaryProfileStoreExt for PythonSummaryProfile {
    fn validate(&self) {
        assert!(!self.ordered || !matches!(self.authority, PythonSummaryAuthority::Workspace));
        if matches!(
            self.authority,
            PythonSummaryAuthority::CheckedRuntime { .. }
        ) {
            assert_eq!(
                self.roots.len(),
                1,
                "checked runtime has exactly one source root"
            );
        }
        for root in &self.roots {
            assert!(root.components().all(|part| matches!(
                part,
                std::path::Component::Normal(_) | std::path::Component::CurDir
            )));
        }
    }

    fn digest(&self) -> [u8; 32] {
        let mut hash = CanonicalHasher::new(b"python-environment-profile:v1");
        hash.field("authority", self.authority.label().as_bytes());
        hash.field("observation", self.observation.label().as_bytes());
        hash.field("ordered", &[u8::from(self.ordered)]);
        hash.field("target", &self.target_digest);
        if let Some(version) = self.python_version {
            hash.field("python-major", &version.major.to_le_bytes());
            hash.field("python-minor", &version.minor.to_le_bytes());
        }
        if let PythonSummaryAuthority::CheckedRuntime {
            project_config_digest,
        } = self.authority
        {
            hash.field("declared-environment", &project_config_digest);
        }
        for root in &self.roots {
            hash.field("root", portable(root).as_bytes());
        }
        hash.finish()
    }
}

pub use brokk_bifrost_resolution::operation::python::PythonSelectedEnvironment;

pub(crate) const STAGING: &str = "
CREATE TEMP TABLE IF NOT EXISTS py_env_files(
 rel_path TEXT PRIMARY KEY, blob_id INTEGER NOT NULL, blob_oid TEXT NOT NULL, scope INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS py_env_declared_roots(rel_path TEXT PRIMARY KEY, root_path TEXT NOT NULL) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS py_env_roots(slot INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE);
CREATE TEMP TABLE IF NOT EXISTS py_env_candidates(
 container TEXT PRIMARY KEY, module TEXT NOT NULL, parent TEXT NOT NULL, depth INTEGER NOT NULL,
 root INTEGER NOT NULL, kind TEXT NOT NULL, rel_path TEXT NOT NULL, blob_id INTEGER, scope INTEGER,
 state TEXT NOT NULL DEFAULT 'open', provider_digest BLOB NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS temp.py_env_candidates_name ON py_env_candidates(module,root,kind);
CREATE INDEX IF NOT EXISTS temp.py_env_candidates_path ON py_env_candidates(rel_path,blob_id);
CREATE INDEX IF NOT EXISTS temp.py_env_candidates_parent ON py_env_candidates(parent,state,root);
CREATE TEMP TABLE IF NOT EXISTS py_env_spellings(
 module TEXT NOT NULL, source_root TEXT NOT NULL, target TEXT NOT NULL, admitted INTEGER NOT NULL,
 PRIMARY KEY(module,source_root,target)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS temp.py_env_spellings_target ON py_env_spellings(target,module,source_root);
CREATE TEMP TABLE IF NOT EXISTS py_env_imports(
 rel_path TEXT NOT NULL, site INTEGER NOT NULL, level INTEGER NOT NULL, form TEXT NOT NULL,
 requested TEXT NOT NULL, bound TEXT NOT NULL, PRIMARY KEY(rel_path,site)
) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS py_env_segments(
 rel_path TEXT NOT NULL, site INTEGER NOT NULL, ordinal INTEGER NOT NULL, name TEXT NOT NULL,
 PRIMARY KEY(rel_path,site,ordinal)
) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS py_env_surfaces(
 rel_path TEXT NOT NULL, surface TEXT NOT NULL, policy TEXT NOT NULL,
 PRIMARY KEY(rel_path,surface)
) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS py_env_names(
 rel_path TEXT NOT NULL, surface TEXT NOT NULL, name TEXT NOT NULL, site INTEGER,
 PRIMARY KEY(rel_path,surface,name)
) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS py_env_route_inputs(
 rel_path TEXT NOT NULL, site INTEGER NOT NULL, importer TEXT NOT NULL,
 module TEXT NOT NULL, valid INTEGER NOT NULL, PRIMARY KEY(rel_path,site,importer)
) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS py_env_route_deletes(
 rel_path TEXT NOT NULL, site INTEGER NOT NULL, importer TEXT NOT NULL, target TEXT NOT NULL,
 PRIMARY KEY(rel_path,site,importer,target)
) WITHOUT ROWID;
CREATE TEMP TABLE IF NOT EXISTS py_env_routes(
 rel_path TEXT NOT NULL, site INTEGER NOT NULL, importer TEXT NOT NULL, target TEXT NOT NULL,
 module TEXT NOT NULL, level INTEGER NOT NULL, requested TEXT NOT NULL, bound TEXT NOT NULL,
 form TEXT NOT NULL, state TEXT NOT NULL, PRIMARY KEY(rel_path,site,importer,target)
) WITHOUT ROWID;";

const CLEAR: &str = "DELETE FROM temp.py_env_route_deletes; DELETE FROM temp.py_env_route_inputs; DELETE FROM temp.py_env_routes; DELETE FROM temp.py_env_names;
DELETE FROM temp.py_env_surfaces; DELETE FROM temp.py_env_segments; DELETE FROM temp.py_env_imports;
DELETE FROM temp.py_env_declared_roots; DELETE FROM temp.py_env_spellings; DELETE FROM temp.py_env_candidates; DELETE FROM temp.py_env_roots; DELETE FROM temp.py_env_files;";

const STAGE_BATCH_SIZE: usize = 256;

pub(crate) const SELECT_FILES: &str = "SELECT f.rel_path,f.blob_oid,b.id,s.format
FROM workspace_file_versions AS f
LEFT JOIN blobs AS b ON b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.parse_variant=x'' AND b.generation=f.generation
LEFT JOIN python_binding_source AS s ON s.blob_id=b.id
WHERE f.workspace_id=?1 AND f.lang='python' AND f.generation=?2 AND f.input_kind='source'
 AND f.valid_from<=?3 AND (f.valid_until IS NULL OR ?3<f.valid_until)
ORDER BY f.rel_path";
pub(crate) const STAGE_FILES: &str = "INSERT INTO temp.py_env_files
SELECT f.rel_path,b.id,f.blob_oid,0 FROM workspace_file_versions AS f
CROSS JOIN blobs AS b ON b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.parse_variant=x'' AND b.generation=f.generation
WHERE f.workspace_id=?1 AND f.lang='python' AND f.generation=?2 AND f.input_kind='source'
 AND f.valid_from<=?3 AND (f.valid_until IS NULL OR ?3<f.valid_until)";
// row_batch completes these prefixes with VALUES tuples; they are not
// standalone statements for the production query-plan registry.
pub(crate) fn stage_roots_prefix() -> &'static str {
    "INSERT OR IGNORE INTO temp.py_env_roots VALUES"
}
pub(crate) const STAGE_ROOT_ROW: &str = "(?,?)";
pub(crate) fn stage_candidates_prefix() -> &'static str {
    "INSERT OR IGNORE INTO temp.py_env_candidates
(container,module,parent,depth,root,kind,rel_path,blob_id,scope,provider_digest) VALUES"
}
pub(crate) const STAGE_CANDIDATE_ROW: &str = "(?,?,?,?,?,?,?,?,?,?)";
// The bound name is a scalar subquery, not LEFT JOINs. A generated surface view
// is a join of its source, the surface set and the id map, and SQLite never
// flattens a join that is the right operand of a LEFT JOIN: it materialized
// every event and slot in the store and probed them through an automatic index.
// A binding event and a slot are unique per (blob, id), so the subquery returns
// the same row the joins did. It compares surface_ordinal, the view's
// membership ordinal, which equals the `event` and `slot` columns but is the
// column SQLite can seek: the id map has a unique key on it.
pub(crate) const STAGE_IMPORTS: &str = "INSERT INTO temp.py_env_imports
SELECT f.rel_path,i.import_site,i.relative_level,
 CASE i.form WHEN 0 THEN 'module' WHEN 1 THEN 'from' WHEN 2 THEN 'star' END,
 CASE WHEN i.form=1 THEN json_extract(i.route,'$[' || i.module_segments || ']') ELSE '' END,
 CASE WHEN i.form=2 THEN '' ELSE (SELECT slots.name FROM temp.surface_python_events AS e
  CROSS JOIN temp.surface_python_slots AS slots ON slots.blob_id=e.blob_id AND slots.surface_ordinal=e.slot
  WHERE e.blob_id=i.blob_id AND e.surface_ordinal=i.binding_event) END
FROM temp.py_env_files AS f
CROSS JOIN temp.surface_python_imports AS i ON i.blob_id=f.blob_id";
pub(crate) const STAGE_SEGMENTS: &str = "INSERT INTO temp.py_env_segments
SELECT f.rel_path,i.import_site,CAST(j.key AS INTEGER),j.value
FROM temp.py_env_files AS f
CROSS JOIN temp.surface_python_imports AS i ON i.blob_id=f.blob_id
CROSS JOIN json_each(i.route) AS j WHERE CAST(j.key AS INTEGER)<i.module_segments";
pub(crate) const STAGE_SURFACES: &str = "INSERT INTO temp.py_env_surfaces
SELECT f.rel_path,surface.value,
 CASE surface.value WHEN 'module' THEN 'slots'
 WHEN 'curated' THEN CASE s.export_curated WHEN 0 THEN 'absent' WHEN 1 THEN 'curated' WHEN 2 THEN 'unknown' END
 WHEN 'wildcard' THEN CASE s.export_wildcard WHEN 0 THEN 'public_names' WHEN 1 THEN 'curated' WHEN 2 THEN 'unknown' END END
FROM temp.py_env_files AS f
CROSS JOIN temp.surface_python_source AS s ON s.blob_id=f.blob_id
CROSS JOIN json_each('[\"module\",\"curated\",\"wildcard\"]') AS surface";
pub(crate) const STAGE_MODULE_NAMES: &str = "INSERT INTO temp.py_env_names
SELECT f.rel_path,'module',slots.name,min(slots.slot)
FROM temp.py_env_files AS f
CROSS JOIN temp.surface_python_slots AS slots ON slots.blob_id=f.blob_id
WHERE slots.module_scope=1 GROUP BY f.rel_path,slots.name";
// A Listed surface implies readable operations after the last reset. The
// producer in bifrost-python/src/resolution/exports.rs::produce sets Listed
// only for a readable operation, and non-replacement operations require the
// preceding surface to be Listed. Thus only a readable replacement can recover
// from an unreadable operation; a deferred mutation also makes it Unreadable.
// Only members at or after that last replacement survive the straight-line fold.
pub(crate) const STAGE_CURATED_NAMES: &str = "INSERT OR IGNORE INTO temp.py_env_names
SELECT f.rel_path,'curated',member.value,slots.site
FROM temp.py_env_surfaces AS surface
CROSS JOIN temp.py_env_files AS f ON f.rel_path=surface.rel_path
CROSS JOIN temp.surface_python_exports AS op ON op.blob_id=f.blob_id
CROSS JOIN json_each(op.members) AS member
LEFT JOIN temp.py_env_names AS slots
 ON slots.rel_path=f.rel_path AND slots.surface='module' AND slots.name=member.value
WHERE surface.surface='curated' AND surface.policy='curated'
 AND op.surface_ordinal>=(SELECT max(reset.surface_ordinal) FROM temp.surface_python_exports AS reset
  WHERE reset.blob_id=f.blob_id AND reset.kind IN (0,1,6))";
pub(crate) const STAGE_WILDCARD_NAMES: &str = "INSERT INTO temp.py_env_names
SELECT names.rel_path,'wildcard',names.name,names.site
FROM temp.py_env_surfaces AS surface
CROSS JOIN temp.py_env_names AS names ON names.rel_path=surface.rel_path
 AND names.surface=CASE surface.policy WHEN 'public_names' THEN 'module' WHEN 'curated' THEN 'curated' END
WHERE surface.surface='wildcard'
 AND (surface.policy<>'public_names' OR substr(names.name,1,1)<>'_')";
pub(crate) const SELECT_ROUTE_INPUTS: &str = "SELECT imports.rel_path,imports.site,imports.level,providers.container,roots.path,
 (SELECT json_group_array(name) FROM
  (SELECT segments.name FROM temp.py_env_segments AS segments
   WHERE segments.rel_path=imports.rel_path AND segments.site=imports.site ORDER BY segments.ordinal))
FROM temp.py_env_imports AS imports
CROSS JOIN temp.py_env_candidates AS providers
 ON providers.rel_path=imports.rel_path AND providers.blob_id IS NOT NULL
CROSS JOIN temp.py_env_roots AS roots ON roots.slot=providers.root
ORDER BY imports.rel_path,imports.site,providers.container";
pub(crate) fn stage_route_inputs_prefix() -> &'static str {
    "INSERT INTO temp.py_env_route_inputs VALUES"
}
pub(crate) const STAGE_ROUTE_INPUT_ROW: &str = "(?,?,?,?,?)";
pub(crate) const STAGE_ROUTES: &str = "INSERT INTO temp.py_env_routes
SELECT context.rel_path,context.site,context.importer,coalesce(target.container,''),context.module,
 imports.level,imports.requested,imports.bound,imports.form,
 CASE WHEN target.container IS NOT NULL THEN 'activation_open'
 WHEN context.valid THEN 'provider_open' ELSE 'relative_context_open' END
FROM temp.py_env_route_inputs AS context
CROSS JOIN temp.py_env_imports AS imports ON imports.rel_path=context.rel_path AND imports.site=context.site
LEFT JOIN temp.py_env_candidates AS target
 ON target.module=context.module AND target.state IN ('selected','alternative') AND context.valid";
pub(crate) const STAGE_UNPLACED_ROUTES: &str = "INSERT INTO temp.py_env_routes
SELECT rel_path,site,'','','',level,requested,bound,form,'relative_context_open'
FROM temp.py_env_imports AS imports
WHERE NOT EXISTS(SELECT 1 FROM temp.py_env_candidates AS provider
 WHERE provider.rel_path=imports.rel_path AND provider.blob_id IS NOT NULL)";

pub fn portable(path: &Path) -> String {
    path.components()
        .map(|part| part.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}
fn key(domain: &'static [u8], parts: &[&str]) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(domain);
    for part in parts {
        hash.field("part", part.as_bytes());
    }
    hash.finish()
}
fn unit_key() -> [u8; 32] {
    key(b"python-environment-unit:v1", &["default"])
}
fn container(root: i64, path: &Path, kind: &str) -> String {
    lower_hex_string(&key(
        b"python-environment-container:v1",
        &[&root.to_string(), &portable(path), kind],
    ))
}
fn logical_container(module: &str) -> String {
    lower_hex_string(&key(b"python-environment-module:v1", &[module]))
}

/// One reconcile's selected membership and retained packaging bytes.
/// Never stored on an analyzer or shared between requests.
pub use brokk_bifrost_resolution::store_jvm_python_api::PythonEnvironmentSnapshotInputs;

trait PythonEnvironmentSnapshotInputsStoreExt: Sized {
    fn read(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<Self>;
}
impl PythonEnvironmentSnapshotInputsStoreExt for PythonEnvironmentSnapshotInputs {
    fn read(
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        let mut result = Self::default();
        let mut statement = conn.prepare_cached(SNAPSHOT_INPUTS_SQL)?;
        let mut rows = statement.query(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            serde_json::to_string(
                &brokk_bifrost_python::declarations::PYTHON_CONFIGURATION_INPUT_NAMES
            )
            .expect("configuration names are JSON strings")
        ])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    python_binding_rows::ENVIRONMENT_SOURCE_CANCELLED,
                ));
            }
            let path: String = row.get(0)?;
            let kind: String = row.get(1)?;
            if kind == "configuration"
                && Path::new(&path)
                    .file_name()
                    .is_none_or(|name| name != "__init__.py")
            {
                let oid: String = row.get(2)?;
                let bytes: Option<Vec<u8>> = row.get(3)?;
                let bytes = bytes.ok_or_else(|| {
                    StoreError::missing_required_source_facts(format!(
                        "python_retained_configuration_unavailable: path={path:?} oid={oid:?}"
                    ))
                })?;
                let decoded = brokk_bifrost_python::declarations::decode_python_packaging_manifest(
                    Path::new(&path),
                    bytes,
                )
                .ok();
                match decoded {
                    Some(source) => {
                        result.configuration.insert(PathBuf::from(&path), source);
                    }
                    None => {
                        result
                            .unavailable_configuration
                            .insert(PathBuf::from(&path));
                    }
                }
            }
            result.files.insert(PathBuf::from(path));
        }
        // Oversized markers prove file presence without retaining their bytes.
        // Other unavailable inputs remain unknown to the root algorithm; a
        // refused `.python-version` is toolchain evidence, not packaging.
        for gap in super::workspace_inputs::read_selected_unavailable_configuration(conn, snapshot)?
        {
            if Path::new(&gap.rel_path)
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    brokk_bifrost_python::declarations::PYTHON_CONFIGURATION_INPUT_NAMES
                        .contains(&name)
                })
            {
                let is_oversized_marker = gap.cause
                    == brokk_bifrost_resolution::workspace_inputs::UnavailableConfigurationCause::Oversized
                    && Path::new(&gap.rel_path)
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            brokk_bifrost_python::declarations::PYTHON_PACKAGE_MARKER_NAMES
                                .contains(&name)
                        });
                if is_oversized_marker {
                    result.files.insert(PathBuf::from(gap.rel_path));
                } else {
                    result
                        .unavailable_configuration
                        .insert(PathBuf::from(gap.rel_path));
                }
            }
        }
        Ok(result)
    }
}
pub(crate) const READY_HAS_FILES_SQL: &str = "SELECT EXISTS(SELECT 1 FROM workspace_file_versions WHERE workspace_id=?1 AND lang='python' AND generation=?2 AND input_kind='source' AND valid_from<=?3 AND (valid_until IS NULL OR ?3<valid_until))";
pub(crate) const READY_HAS_LIVE_SUMMARY_SQL: &str = "SELECT EXISTS(SELECT 1 FROM resolution_unit_summary_versions WHERE workspace_id=?1 AND lang='python' AND generation=?2 AND unit_key=?3 AND valid_from<=?4 AND (valid_until IS NULL OR ?4<valid_until) AND profile_digest=?5)";
pub(crate) const READY_MEMBERS_SQL: &str = "SELECT rel_path,source_role FROM resolution_unit_summary_members WHERE summary_id=?1 ORDER BY rel_path,source_role";
pub(crate) const READY_READS_SQL: &str = "SELECT kind,key_digest,digest FROM resolution_unit_summary_reads WHERE summary_id=?1 ORDER BY read_ordinal";
pub(crate) const READY_EXTENSIONS_SQL: &str = "SELECT extension.directory FROM python_package_path_extensions extension JOIN surface_sets sets ON sets.blob_id=extension.blob_id JOIN surface_ids ids ON ids.set_id=sets.set_id AND ids.id_space=5 AND ids.dense_id=extension.ordinal WHERE extension.blob_id=?1 AND sets.list_digest=?2 ORDER BY ids.surface_ordinal";
pub(crate) const SNAPSHOT_INPUTS_SQL: &str =
    "SELECT v.rel_path,v.input_kind,v.blob_oid,retained.source_bytes
FROM workspace_file_versions AS v
LEFT JOIN workspace_input_sources AS retained
 ON retained.content_oid=v.blob_oid AND v.input_kind='configuration'
WHERE v.workspace_id=?1 AND v.lang='python' AND v.generation=?2
 AND v.valid_from<=?3 AND (v.valid_until IS NULL OR ?3<v.valid_until)
 AND (v.input_kind='source' OR (v.input_kind='configuration'
  AND EXISTS (SELECT 1 FROM json_each(?4) AS name
   WHERE v.rel_path=name.value OR substr(v.rel_path, -length(name.value) - 1) = '/' || name.value)))
ORDER BY v.rel_path,v.input_kind";

impl AnalyzerStore {
    /// Select the live summary for one exact snapshot and environment profile.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn python_selected_summary(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
    ) -> Result<Option<i64>> {
        // A per-request lookup reads a pooled WAL snapshot, so it never waits
        // behind the writer, including a running reconcile.
        let language = PythonUnitSummaries {
            profile: profile.clone(),
            staging: None,
        };
        let conn = self.read_conn()?;
        let epoch: Option<String> = conn
            .prepare_cached(
                "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='python'",
            )?
            .query_row([], |row| row.get(0))
            .optional()?;
        let Some(epoch) = epoch else {
            return Ok(None);
        };
        Ok(language
            .live_summary(&conn, snapshot, &epoch, &unit_key())?
            .map(|(id, _)| id))
    }

    /// Verify the selected Python environment using only read-only snapshot inputs.
    pub fn python_environment_ready<F>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
        producer_epoch: &str,
        workspace_root: F,
        cancellation: &CancellationToken,
    ) -> Result<bool>
    where
        F: Fn(&Path, &PythonEnvironmentSnapshotInputs) -> Result<PythonWorkspaceRoot>,
    {
        Ok(self
            .python_environment_ready_witness(
                snapshot,
                profile,
                producer_epoch,
                workspace_root,
                cancellation,
            )?
            .is_some())
    }
    pub fn python_environment_witness_current(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
        producer_epoch: &str,
        witness: PythonEnvironmentReadyWitness,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        if cancellation.is_cancelled() {
            return Ok(false);
        }
        let snapshots =
            super::WorkspaceSnapshots::from_iter([(snapshot.lang.clone(), snapshot.clone())]);
        let mut conn = self.revision_read(&snapshots)?;
        conn.with_read_transaction(|tx| {
            if cancellation.is_cancelled()
                || super::workspace_inputs::workspace_projection_incarnation_on(tx, snapshot)?
                    != Some(witness.incarnation)
            {
                return Ok(false);
            }
            if let Some(expected) = witness.summary_id {
                let active: Option<String> = tx
                    .prepare_cached(
                        "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='python'",
                    )?
                    .query_row([], |row| row.get(0))
                    .optional()?;
                if active.as_deref() != Some(producer_epoch) {
                    return Ok(false);
                }
                let language = PythonUnitSummaries {
                    profile: profile.clone(),
                    staging: None,
                };
                // `live_summary` enforces `surface_relations::members_current_sql`,
                // rejecting deleted or fingerprint-changed member `surface_sets` rows.
                Ok(language
                    .live_summary(tx, snapshot, producer_epoch, &unit_key())?
                    .map(|(id, _)| id)
                    == Some(expected))
            } else {
                let has_files: bool = tx.prepare_cached(READY_HAS_FILES_SQL)?.query_row(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        snapshot.revision
                    ],
                    |row| row.get(0),
                )?;
                let has_summary: bool = tx.prepare_cached(READY_HAS_LIVE_SUMMARY_SQL)?.query_row(
                    params![
                        snapshot.workspace_id.as_str(),
                        snapshot.generation.get(),
                        unit_key().as_slice(),
                        snapshot.revision,
                        profile.digest().as_slice()
                    ],
                    |row| row.get(0),
                )?;
                Ok(!has_files && !has_summary)
            }
        })
    }
    pub fn python_environment_ready_witness<F>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: &PythonSummaryProfile,
        producer_epoch: &str,
        workspace_root: F,
        cancellation: &CancellationToken,
    ) -> Result<Option<PythonEnvironmentReadyWitness>>
    where
        F: Fn(&Path, &PythonEnvironmentSnapshotInputs) -> Result<PythonWorkspaceRoot>,
    {
        use std::collections::{BTreeMap, BTreeSet};
        if cancellation.is_cancelled() {
            return Ok(None);
        }
        let snapshots =
            super::WorkspaceSnapshots::from_iter([(snapshot.lang.clone(), snapshot.clone())]);
        let mut conn = self.revision_read(&snapshots)?;
        conn.with_read_transaction(|tx| {
            if cancellation.is_cancelled() {
                return Ok(None);
            }
            let Some(incarnation) =
                super::workspace_inputs::workspace_projection_incarnation_on(tx, snapshot)?
            else {
                return Ok(None);
            };
            let has_files: bool = tx.prepare_cached(READY_HAS_FILES_SQL)?.query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.get(),
                    snapshot.revision
                ],
                |row| row.get(0),
            )?;
            if !has_files {
                let has_live_summary: bool =
                    tx.prepare_cached(READY_HAS_LIVE_SUMMARY_SQL)?.query_row(
                        params![
                            snapshot.workspace_id.as_str(),
                            snapshot.generation.get(),
                            unit_key().as_slice(),
                            snapshot.revision,
                            profile.digest().as_slice()
                        ],
                        |row| row.get(0),
                    )?;
                return Ok(
                    (!has_live_summary).then_some(PythonEnvironmentReadyWitness {
                        incarnation,
                        summary_id: None,
                    }),
                );
            }
            let active: Option<String> = tx
                .prepare_cached(
                    "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='python'",
                )?
                .query_row([], |row| row.get(0))
                .optional()?;
            if active.as_deref() != Some(producer_epoch) {
                return Ok(None);
            }
            let language = PythonUnitSummaries {
                profile: profile.clone(),
                staging: None,
            };
            let Some((summary, _)) =
                language.live_summary(tx, snapshot, producer_epoch, &unit_key())?
            else {
                return Ok(None);
            };
            let inputs = if matches!(profile.authority, PythonSummaryAuthority::Workspace) {
                match PythonEnvironmentSnapshotInputs::read(tx, snapshot, cancellation) {
                    Err(error) if error.is_cancelled() && cancellation.is_cancelled() => {
                        return Ok(None);
                    }
                    result => result?,
                }
            } else {
                PythonEnvironmentSnapshotInputs::default()
            };
            let list_digest =
                super::surface_relations::list_digest(super::surface_relations::PYTHON_RELATIONS);
            let mut files = BTreeMap::new();
            let mut statement = tx.prepare_cached(SELECT_FILES)?;
            let mut rows = statement.query(params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision
            ])?;
            loop {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let mut batch = Vec::with_capacity(STAGE_BATCH_SIZE);
                while batch.len() < STAGE_BATCH_SIZE {
                    let Some(row) = rows.next()? else { break };
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let path: String = row.get(0)?;
                    let blob: Option<i64> = row.get(2)?;
                    let format: Option<i64> = row.get(3)?;
                    let Some(blob) =
                        blob.filter(|_| format == Some(python_binding_rows::NATIVE_SOURCE_FORMAT))
                    else {
                        return Ok(None);
                    };
                    batch.push((path, blob));
                }
                if batch.is_empty() {
                    break;
                }
                let ids: Vec<i64> = batch.iter().map(|(_, blob)| *blob).collect();
                let fingerprints = super::surface_relations::admitted_surface_fingerprints(
                    tx,
                    &ids,
                    &list_digest,
                )?;
                for (path, blob) in batch {
                    let Some(fingerprint) = fingerprints.get(&blob).cloned() else {
                        return Ok(None);
                    };
                    files.insert(path, (blob, fingerprint));
                }
            }
            let members = tx
                .prepare_cached(READY_MEMBERS_SQL)?
                .query_map([summary], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if members.len() != files.len()
                || members
                    .iter()
                    .any(|(path, role)| role != "python" || !files.contains_key(path))
            {
                return Ok(None);
            }
            let mut roots = BTreeSet::new();
            let mut candidates = BTreeMap::new();
            let mut unknown = Vec::new();
            for path in files.keys() {
                if cancellation.is_cancelled() {
                    return Ok(None);
                }
                let selection = if matches!(profile.authority, PythonSummaryAuthority::Workspace) {
                    let root = workspace_root(Path::new(path), &inputs)?;
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    match root {
                        PythonWorkspaceRoot::Selected {
                            canonical,
                            declared,
                        } => Some((canonical, declared)),
                        PythonWorkspaceRoot::Unknown { manifest, cause } => {
                            unknown.push((path.clone(), manifest, cause));
                            continue;
                        }
                    }
                } else {
                    None
                };
                let selected_roots = selection
                    .as_ref()
                    .map(|v| vec![v.0.clone()])
                    .unwrap_or_else(|| profile.roots.clone());
                for (ordinal, root) in selected_roots.iter().enumerate() {
                    let (root, root_path, slot) =
                        root_identity(root, ordinal, selected_roots.len());
                    roots.insert(root_path);
                    let file = Path::new(path);
                    let Some((_, _, is_init)) = relative_source(file, &root) else {
                        continue;
                    };
                    let kind = if is_init { "package" } else { "module" };
                    candidates
                        .entry(container(slot, file, kind))
                        .or_insert((path.clone(), selection.as_ref().and_then(|s| s.1.clone())));
                }
            }
            if matches!(profile.authority, PythonSummaryAuthority::Workspace)
                && !unknown.is_empty()
                && roots.is_empty()
            {
                roots.insert(root_identity(Path::new(""), 0, 1).1);
            }
            let mut spellings = BTreeMap::new();
            if matches!(profile.authority, PythonSummaryAuthority::Workspace) {
                for (target, (path, declared)) in candidates {
                    if cancellation.is_cancelled() {
                        return Ok(None);
                    }
                    let rows = spelling_rows(
                        &path,
                        &target,
                        declared.as_deref(),
                        &inputs,
                        |root, expected| {
                            let marker = portable(&root.join("__init__.py"));
                            let Some((blob, _)) = files.get(&marker) else {
                                return Ok(false);
                            };
                            let mut statement = tx.prepare_cached(READY_EXTENSIONS_SQL)?;
                            let mut rows = statement.query(params![
                                blob,
                                super::surface_relations::list_digest(
                                    super::surface_relations::PYTHON_RELATIONS
                                )
                            ])?;
                            while let Some(row) = rows.next()? {
                                if cancellation.is_cancelled() {
                                    return Err(StoreError::cancelled(
                                        "Python readiness cancelled",
                                    ));
                                }
                                let relative: String = row.get(0)?;
                                if brokk_bifrost_core::path_utils::normalize_relative_path_from(
                                    root,
                                    Path::new(&relative),
                                )
                                .as_deref()
                                    == Some(expected)
                                {
                                    return Ok(true);
                                }
                            }
                            Ok(false)
                        },
                    );
                    let rows = match rows {
                        Err(error) if error.is_cancelled() && cancellation.is_cancelled() => {
                            return Ok(None);
                        }
                        result => result?,
                    };
                    for (module, root, target, admitted) in rows {
                        spellings.entry((module, root, target)).or_insert(admitted);
                    }
                }
            }
            let mut hash = CanonicalHasher::new(b"python-summary-relations:v1");
            hash.field("relation", &0u64.to_be_bytes());
            for root in roots {
                hash.field("row", b"");
                hash.field("text", root.as_bytes());
            }
            hash.field("relation", &1u64.to_be_bytes());
            for ((module, root, target), admitted) in spellings {
                hash.field("row", b"");
                for value in [module, root, target] {
                    hash.field("text", value.as_bytes());
                }
                hash.field("integer", &i64::from(admitted).to_be_bytes());
            }
            hash.field("relation", &2u64.to_be_bytes());
            for (path, (_, fingerprint)) in files {
                hash.field("row", b"");
                hash.field("text", path.as_bytes());
                hash.field("digest", &fingerprint);
            }
            let mut expected = [
                (
                    "configuration",
                    key(b"python-summary-read:v1", &["profile"]),
                    profile.digest(),
                ),
                (
                    "context_publication",
                    key(b"python-summary-read:v1", &["inventory"]),
                    digest_unknown(
                        hash.finish(),
                        &unknown,
                        &refused_python_paths(tx, snapshot)?,
                    ),
                ),
            ];
            expected.sort_by_key(|read| read.1);
            let actual = tx
                .prepare_cached(READY_READS_SQL)?
                .query_map([summary], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, [u8; 32]>(1)?,
                        row.get::<_, [u8; 32]>(2)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let ready = actual.len() == expected.len()
                && actual.iter().zip(expected).all(
                    |((kind, key, digest), (ekind, ekey, edigest))| {
                        kind == ekind && *key == ekey && *digest == edigest
                    },
                );
            Ok(ready.then_some(PythonEnvironmentReadyWitness {
                incarnation,
                summary_id: Some(summary),
            }))
        })
    }

    /// Reconcile one selected environment from retained inputs on one writer job.
    /// The root hook reads only the supplied operation-local snapshot inputs.
    pub fn reconcile_python_environment<F>(
        &self,
        snapshot: &WorkspaceSnapshotId,
        profile: PythonSummaryProfile,
        workspace_root: F,
        cancellation: &CancellationToken,
    ) -> Result<PythonSummaryReceipt>
    where
        F: Fn(&Path, &PythonEnvironmentSnapshotInputs) -> Result<PythonWorkspaceRoot>
            + Send
            + 'static,
    {
        profile.validate();
        let started = Instant::now();
        let report = self.reconcile_unit_summaries(
            snapshot,
            PythonUnitSummaries {
                profile,
                staging: Some(PythonEnvironmentStaging {
                    refused: std::sync::Mutex::new(Vec::new()),
                    unknown: std::sync::Mutex::new(Vec::new()),
                    workspace_root: Box::new(workspace_root),
                    cancellation: cancellation.clone(),
                    #[cfg(test)]
                    batch_size: STAGE_BATCH_SIZE,
                }),
            },
            cancellation,
        );
        // Only typed cancellation is recoverable here.
        // Missing retained rows and concurrent SQL errors still propagate.
        let report = match report {
            Err(error) if error.is_cancelled() && cancellation.is_cancelled() => {
                unit_summaries::UnitSummaryReconciliation {
                    cancelled: true,
                    ..Default::default()
                }
            }
            other => other?,
        };
        if report.derived > 0 || report.rows_written > 0 {
            brokk_bifrost_store_api::traits::StoreLifecycleApi::mark_pending_resolution_statistics(
                self,
            );
        }
        Ok(PythonSummaryReceipt {
            elapsed_micros: started.elapsed().as_micros(),
            statements: report.statements,
            rows_written: report.rows_written,
            derived: report.derived,
            unchanged: report.unchanged,
            cancelled: report.cancelled,
            failed: report.failed,
        })
    }
}

/// Explicit native test path. All source metadata is TEMP and must be restaged
/// after reconcile; persisted summary outputs can be read without that metadata.
#[cfg(any(test, feature = "test-support"))]
pub struct PythonEnvironmentPublication {
    pub store: AnalyzerStore,
    pub snapshot: WorkspaceSnapshotId,
    pub profile: PythonSummaryProfile,
}
#[cfg(any(test, feature = "test-support"))]
impl PythonEnvironmentPublication {
    pub fn open(
        path: &Path,
        workspace_root: &Path,
        source_epoch: &str,
        profile: PythonSummaryProfile,
    ) -> Result<Self> {
        profile.validate();
        let mut store = AnalyzerStore::open_persistent(path)?;
        // Native validation sessions need connection-private TEMP inventories even
        // when another profile uses the same database and persistent writer actor.
        let connection =
            crate::cache_db::open_unified_connection(path).map_err(super::StoreError::new)?;
        super::ensure_revisioned_workspace_views(&connection)?;
        store.conn = super::writer::StoreWriter::local(connection);
        *store.crate_statement_counter.lock().expect("counter lock") =
            Some(Arc::new(std::sync::atomic::AtomicUsize::new(0)));
        let generation = store.ensure_language_epoch_value("python", source_epoch)?;
        store.ensure_resolution_producer_epoch("python", Language::Python)?;
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId::for_root(workspace_root),
            lang: "python".to_owned(),
            generation,
            revision: 1,
        };
        Ok(Self {
            store,
            snapshot,
            profile,
        })
    }

    /// Exact retained environment selection for the dormant source probe.
    #[doc(hidden)]
    pub fn selected_summary(&self, revision: i64) -> Result<Option<i64>> {
        let mut snapshot = self.snapshot.clone();
        snapshot.revision = revision;
        self.store.python_selected_summary(&snapshot, &self.profile)
    }

    /// Read only persisted rows under the selected profile and revision.
    pub fn render(&self, revision: i64) -> Result<String> {
        let mut snapshot = self.snapshot.clone();
        snapshot.revision = revision;
        let profile = self.profile.clone();
        self.store
            .conn
            .execute(move |conn| render(conn, &snapshot, &profile))
    }
}

// Staging retains no workspace-sized row arrays. Each relation owns one
// chunk; row_batch selects the cached 64/8/1-row statement shapes on flush.
struct StagingRows<R> {
    insert_prefix: &'static str,
    row_sql: &'static str,
    rows: Vec<R>,
    capacity: usize,
}
impl<R: super::row_batch::RowBindings> StagingRows<R> {
    const CAPACITY: usize = 64;

    fn new(insert_prefix: &'static str, row_sql: &'static str) -> Self {
        Self::with_capacity(insert_prefix, row_sql, Self::CAPACITY)
    }

    fn with_capacity(insert_prefix: &'static str, row_sql: &'static str, capacity: usize) -> Self {
        assert!(capacity > 0);
        Self {
            insert_prefix,
            row_sql,
            rows: Vec::with_capacity(capacity),
            capacity,
        }
    }

    fn push(&mut self, conn: &Connection, row: R, cancellation: &CancellationToken) -> Result<()> {
        debug_assert!(self.rows.len() < self.capacity);
        self.rows.push(row);
        if self.rows.len() == self.capacity {
            self.flush(conn, cancellation)?;
        }
        Ok(())
    }

    fn flush(&mut self, conn: &Connection, cancellation: &CancellationToken) -> Result<()> {
        if !super::row_batch::insert_typed_rows(
            conn,
            self.insert_prefix,
            self.row_sql,
            &self.rows,
            cancellation,
        )? {
            return Err(StoreError::cancelled(
                python_binding_rows::ENVIRONMENT_SOURCE_CANCELLED,
            ));
        }
        self.rows.clear();
        check_cancelled(cancellation)
    }
}

type CandidateRow = (
    String,
    String,
    String,
    usize,
    i64,
    &'static str,
    String,
    Option<i64>,
    Option<i64>,
    [u8; 32],
);

fn root_identity(root: &Path, ordinal: usize, root_count: usize) -> (PathBuf, String, i64) {
    let root = root
        .components()
        .filter(|part| !matches!(part, std::path::Component::CurDir))
        .collect::<PathBuf>();
    let path = portable(&root);
    let digest = key(b"python-root-slot:v1", &[&path]);
    let slot = if root_count == 1 {
        i64::from_be_bytes(digest[..8].try_into().expect("eight bytes")) & i64::MAX
    } else {
        ordinal as i64
    };
    (root, path, slot)
}

fn relative_source<'a>(file: &'a Path, root: &Path) -> Option<(&'a Path, &'a Path, bool)> {
    let relative = file.strip_prefix(root).ok()?;
    let parent = relative.parent().expect("relative source parent");
    if relative
        .file_stem()
        .and_then(|part| part.to_str())
        .is_none_or(|part| part.contains('.'))
        || parent.components().any(|part| {
            part.as_os_str()
                .to_str()
                .is_none_or(|part| part.contains('.'))
        })
    {
        return None;
    }
    let is_init = relative.file_stem().is_some_and(|name| name == "__init__");
    if is_init && parent.components().next().is_none() {
        return None;
    }
    Some((relative, parent, is_init))
}

// Path placement uses the platform's Path semantics, including CurDir normalization.
// Each relation buffers at most one chunk during the selected-file query.
fn place_file(
    path: &str,
    blob_id: i64,
    roots: &[PathBuf],
    root_rows: &mut StagingRows<(i64, String)>,
    candidates: &mut StagingRows<CandidateRow>,
    conn: &Connection,
    cancellation: &CancellationToken,
) -> Result<()> {
    let file_path = Path::new(path);
    for (ordinal, root) in roots.iter().enumerate() {
        let (root, root_path, slot) = root_identity(root, ordinal, roots.len());
        root_rows.push(conn, (slot, root_path.clone()), cancellation)?;
        let Some((relative, parent, is_init)) = relative_source(file_path, &root) else {
            continue;
        };
        let mut components = Vec::new();
        for part in parent.components() {
            components.push(part.as_os_str().to_string_lossy().into_owned());
            let module = components.join(".");
            let parent_module = components[..components.len() - 1].join(".");
            let directory: PathBuf = parent.components().take(components.len()).collect();
            let absolute_relative = root.join(&directory);
            let provider = container(slot, &absolute_relative, "namespace");
            let provider_digest = key(b"python-namespace-provider:v1", &[&root_path, &module]);
            candidates.push(
                conn,
                (
                    provider,
                    module,
                    parent_module,
                    components.len(),
                    slot,
                    "namespace",
                    portable(&absolute_relative),
                    None,
                    None,
                    provider_digest,
                ),
                cancellation,
            )?;
        }
        let parent_module;
        let kind;
        if is_init {
            if components.is_empty() {
                continue;
            }
            parent_module = components[..components.len() - 1].join(".");
            kind = "package";
        } else {
            parent_module = components.join(".");
            components.push(
                relative
                    .file_stem()
                    .expect("Python file stem")
                    .to_string_lossy()
                    .into_owned(),
            );
            kind = "module";
        }
        let module = components.join(".");
        let provider = container(slot, file_path, kind);
        let provider_digest = key(b"python-source-provider:v1", &[&root_path, path, kind]);
        candidates.push(
            conn,
            (
                provider,
                module,
                parent_module,
                components.len(),
                slot,
                kind,
                path.to_owned(),
                Some(blob_id),
                Some(0),
                provider_digest,
            ),
            cancellation,
        )?;
    }
    Ok(())
}

type WorkspaceRoot =
    dyn Fn(&Path, &PythonEnvironmentSnapshotInputs) -> Result<PythonWorkspaceRoot> + Send;

struct PythonEnvironmentStaging {
    refused: std::sync::Mutex<Vec<String>>,
    unknown: std::sync::Mutex<
        Vec<(
            String,
            PathBuf,
            brokk_bifrost_store_api::python_unit_summaries::PythonWorkspaceRootUnknownCause,
        )>,
    >,
    workspace_root: Box<WorkspaceRoot>,
    cancellation: CancellationToken,
    #[cfg(test)]
    batch_size: usize,
}

struct PythonUnitSummaries {
    profile: PythonSummaryProfile,
    staging: Option<PythonEnvironmentStaging>,
}
/// The shared validity predicate plus the recorded member inputs.
pub(super) fn live_summary_sql() -> String {
    format!(
        "{} AND {}",
        unit_summaries::live_summary_select!("?8"),
        super::surface_relations::members_current_sql(
            "python",
            "versions.summary_id",
            "?1",
            "?3",
            "?5"
        )
    )
}
impl UnitSummaryLanguage for PythonUnitSummaries {
    fn lang(&self) -> &'static str {
        "python"
    }
    fn unit_kind(&self) -> &'static str {
        "python_environment"
    }
    fn derivation_identity(&self) -> [u8; 32] {
        python_unit_summary_derivation_identity()
    }
    fn profile_digest(&self) -> [u8; 32] {
        self.profile.digest()
    }
    fn live_summary(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        epoch: &str,
        unit: &[u8; 32],
    ) -> Result<Option<(i64, Vec<u8>)>> {
        Ok(conn
            .prepare_cached(&live_summary_sql())?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    "python",
                    snapshot.generation.get(),
                    unit.as_slice(),
                    snapshot.revision,
                    epoch,
                    self.derivation_identity(),
                    self.profile.digest().as_slice()
                ],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }
    fn stage(&self, conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<()> {
        conn.execute_batch(STAGING)?;
        conn.execute_batch(CLEAR)?;
        let staging = self
            .staging
            .as_ref()
            .expect("Python summary staging operation");
        staging.unknown.lock().expect("python unknown lock").clear();
        *staging.refused.lock().expect("python refused lock") =
            refused_python_paths(conn, snapshot)?;
        let inputs = if matches!(self.profile.authority, PythonSummaryAuthority::Workspace) {
            PythonEnvironmentSnapshotInputs::read(conn, snapshot, &staging.cancellation)?
        } else {
            PythonEnvironmentSnapshotInputs::default()
        };
        let mut statement = conn.prepare_cached(SELECT_FILES)?;
        let mut rows = statement.query(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision
        ])?;
        let mut roots_batch = StagingRows::new(stage_roots_prefix(), STAGE_ROOT_ROW);
        let mut staged_root = false;
        let mut candidates = StagingRows::new(stage_candidates_prefix(), STAGE_CANDIDATE_ROW);
        let mut declared_roots =
            StagingRows::new("INSERT INTO temp.py_env_declared_roots VALUES", "(?,?)");
        #[cfg(test)]
        let batch_size = staging.batch_size;
        #[cfg(not(test))]
        let batch_size = STAGE_BATCH_SIZE;
        loop {
            check_cancelled(&staging.cancellation)?;
            let mut selected_files = Vec::with_capacity(batch_size);
            while selected_files.len() < batch_size {
                let Some(row) = rows.next()? else { break };
                check_cancelled(&staging.cancellation)?;
                selected_files.push((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ));
            }
            if selected_files.is_empty() {
                break;
            }
            let ids: Vec<_> = selected_files
                .iter()
                .filter_map(|(_, _, blob, format)| {
                    blob.filter(|_| *format == Some(python_binding_rows::NATIVE_SOURCE_FORMAT))
                })
                .collect();
            let fingerprints = super::surface_relations::admitted_surface_fingerprints(
                conn,
                &ids,
                &super::surface_relations::list_digest(super::surface_relations::PYTHON_RELATIONS),
            )?;
            for (path, oid, blob, format) in selected_files {
                check_cancelled(&staging.cancellation)?;
                let Some(blob_id) =
                    blob.filter(|_| format == Some(python_binding_rows::NATIVE_SOURCE_FORMAT))
                else {
                    return Err(StoreError::missing_required_source_facts(format!(
                        "python_retained_input_unavailable: path={path:?} oid={oid:?} blob={blob:?} format={format:?}"
                    )));
                };
                // The native binding header above claims facts for this selected source.
                // Missing publication here is corruption/unavailability, unlike an
                // unclaimed no-facts member's legitimate tagged-OID key contribution.
                if let Some(fingerprint) = fingerprints.get(&blob_id) {
                    if fingerprint.len() != 32 {
                        return Err(StoreError::corrupt(format!(
                            "digest is {} bytes",
                            fingerprint.len()
                        )));
                    }
                } else if super::unit_summaries::member_surface_fingerprint(
                    conn, "python", blob_id,
                )?
                .is_none()
                {
                    return Err(StoreError::missing_required_source_facts(format!(
                        "python_retained_surface_unavailable: path={path:?} oid={oid:?} blob={blob_id}"
                    )));
                }
                let roots = if matches!(self.profile.authority, PythonSummaryAuthority::Workspace) {
                    let (canonical, declared) =
                        match (staging.workspace_root)(Path::new(&path), &inputs)? {
                            PythonWorkspaceRoot::Selected {
                                canonical,
                                declared,
                            } => (canonical, declared),
                            PythonWorkspaceRoot::Unknown { manifest, cause } => {
                                staging.unknown.lock().expect("python unknown lock").push((
                                    path.clone(),
                                    manifest,
                                    cause,
                                ));
                                continue;
                            }
                        };
                    if let Some(root) = declared {
                        declared_roots.push(
                            conn,
                            (path.clone(), portable(&root)),
                            &staging.cancellation,
                        )?;
                    }
                    vec![canonical]
                } else {
                    self.profile.roots.clone()
                };
                staged_root |= !roots.is_empty();
                place_file(
                    &path,
                    blob_id,
                    &roots,
                    &mut roots_batch,
                    &mut candidates,
                    conn,
                    &staging.cancellation,
                )?;
            }
        }
        if matches!(self.profile.authority, PythonSummaryAuthority::Workspace)
            && !staged_root
            && !staging
                .unknown
                .lock()
                .expect("python unknown lock")
                .is_empty()
        {
            let (_, root, slot) = root_identity(Path::new(""), 0, 1);
            roots_batch.push(conn, (slot, root), &staging.cancellation)?;
        }
        check_cancelled(&staging.cancellation)?;
        conn.prepare_cached(STAGE_FILES)?.execute(params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision
        ])?;
        roots_batch.flush(conn, &staging.cancellation)?;
        candidates.flush(conn, &staging.cancellation)?;
        declared_roots.flush(conn, &staging.cancellation)?;
        super::surface_relations::create_surface_views(
            conn,
            super::surface_relations::PYTHON_RELATIONS,
        )?;
        conn.execute_batch(&format!("DROP VIEW IF EXISTS temp.py_env_current_list; CREATE TEMP VIEW py_env_current_list AS SELECT x'{}' AS list_digest", lower_hex_string(&super::surface_relations::list_digest(super::surface_relations::PYTHON_RELATIONS))))?;
        #[cfg(any(test, feature = "test-support"))]
        let _fence = super::surface_relations::SurfaceReadGuard::new(
            conn,
            super::surface_relations::PYTHON_RELATIONS,
        )?;
        for sql in [
            STAGE_IMPORTS,
            STAGE_SEGMENTS,
            STAGE_SURFACES,
            STAGE_MODULE_NAMES,
            STAGE_CURATED_NAMES,
            STAGE_WILDCARD_NAMES,
        ] {
            check_cancelled(&staging.cancellation)?;
            conn.prepare_cached(sql)?.execute([])?;
        }
        check_cancelled(&staging.cancellation)?;
        let members: i64 = conn
            .prepare_cached("SELECT count(*) FROM temp.py_env_files")?
            .query_row([], |row| row.get(0))?;
        if members == 0 {
            return Ok(());
        }
        conn.prepare_cached("INSERT INTO temp.unit_summary_work VALUES(1)")?
            .execute([])?;
        // Component traversal is a Python filesystem placement rule. The shared
        // summary driver still owns recursion scheduling, publication and reuse.
        // Only the current depth's query rows live on the Rust heap.
        let max_depth: i64 = conn
            .prepare_cached("SELECT coalesce(max(depth),0) FROM temp.py_env_candidates")?
            .query_row([], |row| row.get(0))?;
        for depth in 1..=max_depth {
            // A child is admitted only by selected regular/namespace parents
            // from the SAME root. A module file is not a package search path.
            conn.prepare_cached("UPDATE temp.py_env_candidates AS child SET state='alternative' WHERE depth=?1 AND (parent='' OR EXISTS(SELECT 1 FROM temp.py_env_candidates AS parent WHERE parent.module=child.parent AND parent.root=child.root AND parent.kind IN ('package','namespace') AND parent.state IN ('selected','alternative')))")?.execute( [depth])?;
            // In one root, a regular package wins over its same-name module and
            // provisional namespace portion; a module wins over namespace.
            conn.prepare_cached("UPDATE temp.py_env_candidates AS candidate SET state='shadowed' WHERE depth=?1 AND state='alternative' AND EXISTS(SELECT 1 FROM temp.py_env_candidates AS winner WHERE winner.module=candidate.module AND winner.root=candidate.root AND winner.state='alternative' AND (CASE winner.kind WHEN 'package' THEN 0 WHEN 'module' THEN 1 ELSE 2 END)<(CASE candidate.kind WHEN 'package' THEN 0 WHEN 'module' THEN 1 ELSE 2 END))")?.execute( [depth])?;
            if self.profile.ordered {
                conn.prepare_cached("UPDATE temp.py_env_candidates AS candidate SET state='shadowed' WHERE depth=?1 AND state='alternative' AND EXISTS(SELECT 1 FROM temp.py_env_candidates AS winner WHERE winner.module=candidate.module AND winner.state='alternative' AND winner.kind<>'namespace' AND (candidate.kind='namespace' OR winner.root<candidate.root))")?.execute( [depth])?;
            }
            conn.prepare_cached("UPDATE temp.py_env_candidates AS candidate SET state='selected' WHERE depth=?1 AND state='alternative' AND (parent='' OR EXISTS(SELECT 1 FROM temp.py_env_candidates AS enclosing WHERE enclosing.module=candidate.parent AND enclosing.root=candidate.root AND enclosing.state='selected')) AND (NOT EXISTS(SELECT 1 FROM temp.py_env_candidates AS other WHERE other.module=candidate.module AND other.state='alternative' AND other.container<>candidate.container) OR NOT EXISTS(SELECT 1 FROM temp.py_env_candidates AS concrete WHERE concrete.module=candidate.module AND concrete.state='alternative' AND concrete.kind<>'namespace'))")?.execute( [depth])?;
        }
        if matches!(self.profile.authority, PythonSummaryAuthority::Workspace) {
            stage_spellings(conn, &inputs, &staging.cancellation)?;
        }
        build_routes(conn, &staging.cancellation)?;
        if matches!(self.profile.authority, PythonSummaryAuthority::Workspace) {
            narrow_workspace_routes(conn, &staging.cancellation)?;
            add_spelling_routes(conn, &staging.cancellation)?;
        }
        Ok(())
    }
    fn clear_stage(&self, conn: &Connection) -> Result<()> {
        conn.execute_batch(CLEAR)?;
        Ok(())
    }
    fn inputs(
        &self,
        conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        unit_id: i64,
    ) -> Result<UnitInputs> {
        let members = conn
            .prepare_cached(
                "SELECT blob_id,blob_oid,rel_path FROM temp.py_env_files ORDER BY rel_path",
            )?
            .query_map([], |row| {
                Ok(UnitMember {
                    blob_id: row.get(0)?,
                    blob_oid: row.get(1)?,
                    rel_path: row.get(2)?,
                    source_role: "python".into(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut containers = vec![UnitContainer {
            path: String::new(),
            parent_path: None,
        }];
        let mut statement = conn.prepare_cached(
            "SELECT DISTINCT module,parent FROM temp.py_env_candidates ORDER BY module",
        )?;
        for row in statement.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })? {
            let (module, parent) = row?;
            containers.push(UnitContainer {
                path: logical_container(&module),
                parent_path: Some(if parent.is_empty() {
                    String::new()
                } else {
                    logical_container(&parent)
                }),
            });
        }
        let mut placements = Vec::new();
        let ordinals = super::unit_summaries::member_ordinals(&members);
        let mut statement=conn.prepare_cached("SELECT container,module,blob_id,rel_path,scope FROM temp.py_env_candidates ORDER BY container")?;
        for row in statement.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<i64>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, Option<i64>>(4)?,
            ))
        })? {
            let (container, module, blob, path, scope) = row?;
            containers.push(UnitContainer {
                path: container.clone(),
                parent_path: Some(logical_container(&module)),
            });
            if let Some(blob) = blob {
                placements.push(UnitPlacement {
                    container_path: container,
                    member_ordinal: ordinals[&(blob, path.as_str(), "python")],
                    scope_ordinal: scope.map(super::unit_summaries::UnitCoordinate::Surface),
                });
            }
        }
        // Roots are authority inputs too, including negative __init__ observations
        // implied by the complete selected source membership. Read digests include
        // TEMP syntax but never SQLite blob ids or allocation order.
        let digest = digest_unknown(
            staging_input_digest(conn)?,
            &self
                .staging
                .as_ref()
                .expect("staging")
                .unknown
                .lock()
                .expect("python unknown lock"),
            &self
                .staging
                .as_ref()
                .expect("staging")
                .refused
                .lock()
                .expect("python refused lock"),
        );
        Ok(UnitInputs {
            unit_id,
            unit_key: unit_key(),
            label: "Python environment".into(),
            members,
            input_files: Vec::new(),
            reads: vec![
                UnitRead {
                    kind: "configuration",
                    key_digest: key(b"python-summary-read:v1", &["profile"]),
                    digest: self.profile.digest(),
                },
                UnitRead {
                    kind: "context_publication",
                    key_digest: key(b"python-summary-read:v1", &["inventory"]),
                    digest,
                },
            ],
            dependencies: Vec::new(),
            dependency_names: Vec::new(),
            containers,
            placements,
        })
    }
    fn derive(
        &self,
        conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _unit: &UnitInputs,
        _dependencies: &[ConsumedDependency],
        _epoch: &str,
        _consumed: &mut ForeignReader<'_>,
    ) -> Result<UnitOutputs> {
        let mut gaps = vec![UnitGap { kind:"python_environment_open",subject:"provider/activation/package_path".into(),
            detail:"{\"activation\":\"unproven\",\"package_path\":\"dynamic_uninspected\",\"external_providers\":\"unacquired\"}".into() }];
        if let Some(staging) = &self.staging {
            for path in staging.refused.lock().expect("python refused lock").iter() {
                gaps.push(UnitGap {
                    kind: "python_source_admission_refused",
                    subject: path.clone(),
                    detail: serde_json::json!({"has_imports": false}).to_string(),
                });
            }
            let unknown = staging.unknown.lock().expect("python unknown lock");
            if !unknown.is_empty() {
                let mut has_imports = conn.prepare_cached(
                    "SELECT EXISTS(SELECT 1 FROM temp.py_env_imports WHERE rel_path=?1)",
                )?;
                for (path, manifest, cause) in unknown.iter() {
                    check_cancelled(&staging.cancellation)?;
                    let has_imports: bool = has_imports.query_row([path], |row| row.get(0))?;
                    gaps.push(UnitGap { kind: "python_manifest_unknown", subject: path.clone(), detail: serde_json::json!({"manifest": portable(manifest), "cause": format!("{cause:?}"), "has_imports": has_imports}).to_string() });
                }
            }
        }

        let mut statement=conn.prepare_cached("SELECT rel_path FROM temp.py_env_files AS files WHERE NOT EXISTS(SELECT 1 FROM temp.py_env_candidates AS provider WHERE provider.blob_id IS NOT NULL AND provider.rel_path=files.rel_path) ORDER BY rel_path")?;
        for row in statement.query_map([], |row| row.get::<_, String>(0))? {
            let path = row?;
            gaps.push(UnitGap {
                kind: "python_unknown_placement",
                subject: path,
                detail: "{}".into(),
            });
        }
        Ok(UnitOutputs {
            rust_attestation: None,
            exports: Vec::new(),
            imports: Vec::new(),
            complete: false,
            gaps,
            public_surface_digest: Some({
                let mut hash = CanonicalHasher::new(b"python-summary-public:v1");
                hash.field("profile", &self.profile.digest());
                hash.field("relations", &public_surface_digest(conn)?);
                let base = hash.finish();
                if let Some(staging) = &self.staging {
                    digest_unknown(
                        base,
                        &staging.unknown.lock().expect("python unknown lock"),
                        &staging.refused.lock().expect("python refused lock"),
                    )
                } else {
                    base
                }
            }),
            derived_rows: None,
        })
    }
    fn write_language_rows(
        &self,
        conn: &Connection,
        _snapshot: &WorkspaceSnapshotId,
        _unit: &UnitInputs,
        _dependencies: &[ConsumedDependency],
        summary: i64,
        _outputs: &UnitOutputs,
        _reader: &mut ForeignReader<'_>,
    ) -> Result<usize> {
        let before = conn.total_changes();
        // Replacement of a corrupt/incomplete shared summary may reuse its id.
        conn.prepare_cached("DELETE FROM python_unit_summary_roots WHERE summary_id=?1")?
            .execute([summary])?;
        conn.prepare_cached("INSERT INTO python_unit_summary_roots SELECT ?1,slot,path,?2,?3,?4,?5 FROM temp.py_env_roots")?.execute(params![summary,self.profile.authority.label(),self.profile.ordered,self.profile.observation.label(),self.profile.target_digest.as_slice()])?;
        conn.prepare_cached("INSERT INTO python_unit_summary_providers SELECT ?1,c.container,c.module,c.parent,c.root,c.kind,c.state,c.rel_path,m.member_ordinal,c.provider_digest FROM temp.py_env_candidates c LEFT JOIN resolution_unit_summary_members m ON m.summary_id=?1 AND m.rel_path=c.rel_path AND c.blob_id IS NOT NULL")?.execute([summary])?;
        conn.prepare_cached("INSERT INTO python_unit_summary_spellings SELECT ?1,module,source_root,target,admitted FROM temp.py_env_spellings")?.execute( [summary])?;
        conn.prepare_cached("INSERT INTO python_unit_summary_imports(summary_id,member_ordinal,import_surface_ordinal,importer_container,target_container,module_name,relative_level,requested_name,bound_name,form,state) SELECT ?1,m.member_ordinal,r.site,r.importer,r.target,r.module,r.level,r.requested,r.bound,r.form,r.state FROM temp.py_env_routes r JOIN resolution_unit_summary_members m ON m.summary_id=?1 AND m.rel_path=r.rel_path")?.execute([summary])?;
        conn.prepare_cached("INSERT INTO python_unit_summary_surfaces SELECT ?1,providers.container,surfaces.surface,surfaces.policy FROM temp.py_env_candidates AS providers JOIN temp.py_env_surfaces AS surfaces ON surfaces.rel_path=providers.rel_path WHERE providers.blob_id IS NOT NULL")?.execute([summary])?;
        conn.prepare_cached("INSERT INTO python_unit_summary_export_names(summary_id,container_path,surface,name,slot_surface_ordinal) SELECT ?1,p.container,n.surface,n.name,n.site FROM temp.py_env_candidates p JOIN temp.py_env_names n ON n.rel_path=p.rel_path WHERE p.blob_id IS NOT NULL")?.execute([summary])?;
        Ok((conn.total_changes() - before) as usize)
    }
}

fn check_cancelled(cancellation: &CancellationToken) -> Result<()> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            python_binding_rows::ENVIRONMENT_SOURCE_CANCELLED,
        ));
    }
    Ok(())
}

// One selected file's path and one candidate's package chain at a time. Lookup
// spellings are rows; they never become additional providers or placements.
fn stage_spellings(
    conn: &Connection,
    inputs: &PythonEnvironmentSnapshotInputs,
    cancellation: &CancellationToken,
) -> Result<()> {
    let mut providers = conn.prepare_cached("SELECT provider.container,provider.rel_path,declared.root_path FROM temp.py_env_candidates provider LEFT JOIN temp.py_env_declared_roots declared ON declared.rel_path=provider.rel_path WHERE provider.blob_id IS NOT NULL ORDER BY provider.container")?;
    let mut rows = providers.query([])?;
    let mut spellings = StagingRows::new(
        "INSERT OR IGNORE INTO temp.py_env_spellings VALUES",
        "(?,?,?,?)",
    );
    while let Some(row) = rows.next()? {
        check_cancelled(cancellation)?;
        let target: String = row.get(0)?;
        let path: String = row.get(1)?;
        let declared = row.get::<_, Option<String>>(2)?.map(PathBuf::from);
        let rows = spelling_rows(
            &path,
            &target,
            declared.as_deref(),
            inputs,
            |root, expected| {
                let mut statement = conn.prepare_cached("SELECT extension.directory FROM temp.py_env_files marker JOIN temp.surface_python_path_extensions extension ON extension.blob_id=marker.blob_id WHERE marker.rel_path=?1 ORDER BY extension.surface_ordinal")?;
                let mut extensions = statement.query([portable(&root.join("__init__.py"))])?;
                while let Some(extension) = extensions.next()? {
                    check_cancelled(cancellation)?;
                    let relative: String = extension.get(0)?;
                    if brokk_bifrost_core::path_utils::normalize_relative_path_from(
                        root,
                        Path::new(&relative),
                    )
                    .as_deref()
                        == Some(expected)
                    {
                        return Ok(true);
                    }
                }
                Ok(false)
            },
        )?;
        for row in rows {
            spellings.push(conn, row, cancellation)?;
        }
    }
    spellings.flush(conn, cancellation)
}

// Shared placement rule for staged summaries and read-only certificate checks.
fn spelling_rows(
    path: &str,
    target: &str,
    declared: Option<&Path>,
    inputs: &PythonEnvironmentSnapshotInputs,
    mut has_extension: impl FnMut(&Path, &Path) -> Result<bool>,
) -> Result<Vec<(String, String, String, bool)>> {
    let path = Path::new(path);
    let parent = path.parent().expect("source parent");
    let mut components = parent
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    if path.file_stem().is_none_or(|stem| stem != "__init__") {
        components.push(
            path.file_stem()
                .expect("Python stem")
                .to_string_lossy()
                .into_owned(),
        );
    }
    let mut rows = Vec::new();
    for dropped in 1..components.len() {
        let root = path.components().take(dropped).collect::<PathBuf>();
        let module = components[dropped..].join(".");
        let mut chain = true;
        let mut directory = Some(parent);
        while let Some(current) = directory {
            if !inputs.contains(&current.join("__init__.py")) {
                chain = false;
                break;
            }
            if current == root {
                break;
            }
            directory = current.parent();
        }
        let admitted = if let Some(declared) = declared {
            if declared == root {
                true
            } else if let Ok(implied) = root.strip_prefix(declared) {
                let repeated = implied
                    .components()
                    .map(|part| part.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>();
                let repeated_shape =
                    !repeated.is_empty() && components[dropped..].starts_with(&repeated);
                if chain
                    && repeated_shape
                    && root
                        .file_name()
                        .is_some_and(|name| inputs.contains(&root.join(name).join("__init__.py")))
                {
                    let expected = root.join(implied);
                    has_extension(&root, &expected)?
                        && inputs.contains(&expected.join("__init__.py"))
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            chain
        };
        rows.push((module, portable(&root), target.to_owned(), admitted));
    }
    Ok(rows)
}

// Exact routes have already been narrowed by canonical root. Only an exact
// miss can recover through aliases, narrowed by their own implied roots.
fn add_spelling_routes(conn: &Connection, cancellation: &CancellationToken) -> Result<()> {
    let mut contexts = conn.prepare_cached("SELECT context.rel_path,context.site,context.importer,context.module FROM temp.py_env_route_inputs context JOIN temp.py_env_imports authored ON authored.rel_path=context.rel_path AND authored.site=context.site WHERE context.valid AND authored.level=0 AND instr(context.module,'.')>0 AND NOT EXISTS(SELECT 1 FROM temp.py_env_routes exact WHERE exact.rel_path=context.rel_path AND exact.site=context.site AND exact.importer=context.importer AND exact.target<>'')")?;
    let mut rows = contexts.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancellation)?;
        let path: String = row.get(0)?;
        let site: i64 = row.get(1)?;
        let importer: String = row.get(2)?;
        let module: String = row.get(3)?;
        let mut candidates = conn
            .prepare_cached(
                "SELECT target,source_root,admitted FROM temp.py_env_spellings WHERE module=?1",
            )?
            .query_map([&module], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    PathBuf::from(row.get::<_, String>(1)?),
                    row.get::<_, bool>(2)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        brokk_bifrost_python::source_support::retain_nearest_owning_root(
            Path::new(&path),
            &mut candidates,
            |candidate| candidate.1.clone(),
        );
        candidates.retain(|candidate| candidate.2);
        let [candidate] = candidates.as_slice() else {
            continue;
        };
        conn.prepare_cached("UPDATE temp.py_env_routes SET target=?4,state='activation_open' WHERE rel_path=?1 AND site=?2 AND importer=?3 AND target=''")?.execute( params![path,site,importer,candidate.0])?;
    }
    Ok(())
}

fn build_routes(conn: &Connection, cancellation: &CancellationToken) -> Result<()> {
    // Relative import context follows Path components, not textual slash splitting.
    // Read all structured segments in the same query, then batch the contexts.
    let mut statement = conn.prepare_cached(SELECT_ROUTE_INPUTS)?;
    let mut rows = statement.query([])?;
    let mut contexts = StagingRows::new(stage_route_inputs_prefix(), STAGE_ROUTE_INPUT_ROW);
    while let Some(row) = rows.next()? {
        check_cancelled(cancellation)?;
        let path: String = row.get(0)?;
        let site: i64 = row.get(1)?;
        let level: usize = row.get(2)?;
        let importer: String = row.get(3)?;
        let root: String = row.get(4)?;
        let segments: String = row.get(5)?;
        let mut components = Vec::new();
        let mut valid = true;
        if level > 0 {
            let relative = Path::new(&path)
                .strip_prefix(Path::new(&root))
                .expect("placed path under selected root");
            components = relative
                .parent()
                .expect("source parent")
                .components()
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect();
            if components.len() < level {
                valid = false;
            } else {
                components.truncate(components.len() - (level - 1));
            }
        }
        components.extend(
            serde_json::from_str::<Vec<String>>(&segments)
                .expect("JSON array of retained segment names"),
        );
        contexts.push(
            conn,
            (path, site, importer, components.join("."), valid),
            cancellation,
        )?;
    }
    check_cancelled(cancellation)?;
    contexts.flush(conn, cancellation)?;
    check_cancelled(cancellation)?;
    conn.prepare_cached(STAGE_ROUTES)?.execute([])?;
    check_cancelled(cancellation)?;
    conn.prepare_cached(STAGE_UNPLACED_ROUTES)?.execute([])?;
    check_cancelled(cancellation)?;
    Ok(())
}

// Global providers stay plural. Each import selects its owning source root,
// leaving genuine cross-root imports ambiguous when no candidate root owns it.
fn narrow_workspace_routes(conn: &Connection, cancellation: &CancellationToken) -> Result<()> {
    // This cursor reads only inputs, routes, candidates and roots; flushes write
    // only the distinct delete staging table until the cursor is dropped.
    let mut statement = conn.prepare_cached(
        "SELECT route.rel_path,route.site,route.importer,route.target,roots.path
         FROM temp.py_env_route_inputs context
         JOIN temp.py_env_routes route ON route.rel_path=context.rel_path
          AND route.site=context.site AND route.importer=context.importer
         LEFT JOIN temp.py_env_candidates provider ON provider.container=route.target
         LEFT JOIN temp.py_env_roots roots ON roots.slot=provider.root
         WHERE context.valid
         ORDER BY route.rel_path,route.site,route.importer,route.target,roots.path",
    )?;
    let mut rows = statement.query([])?;
    let mut group: Option<(String, i64, String)> = None;
    let mut candidates = Vec::<(String, PathBuf)>::new();
    let mut unmatched = Vec::<String>::new();
    #[cfg(any(test, feature = "test-support"))]
    const DELETE_BATCH_SIZE: usize = 8;
    #[cfg(not(any(test, feature = "test-support")))]
    const DELETE_BATCH_SIZE: usize = 64;
    let mut deletes = StagingRows::with_capacity(
        "INSERT INTO temp.py_env_route_deletes VALUES",
        "(?,?,?,?)",
        DELETE_BATCH_SIZE,
    );
    let finish = |key: &(String, i64, String),
                  candidates: &mut Vec<(String, PathBuf)>,
                  unmatched: &mut Vec<String>,
                  deletes: &mut StagingRows<(String, i64, String, String)>|
     -> Result<()> {
        check_cancelled(cancellation)?;
        let original = candidates.clone();
        brokk_bifrost_python::source_support::retain_nearest_owning_root(
            Path::new(&key.0),
            candidates,
            |candidate| candidate.1.clone(),
        );
        if candidates.len() != original.len() {
            let retained: std::collections::HashSet<_> =
                candidates.iter().map(|c| c.0.as_str()).collect();
            for target in original.into_iter().map(|c| c.0).chain(unmatched.drain(..)) {
                if !retained.contains(target.as_str()) {
                    deletes.push(
                        conn,
                        (key.0.clone(), key.1, key.2.clone(), target),
                        cancellation,
                    )?;
                }
            }
        }
        candidates.clear();
        unmatched.clear();
        Ok(())
    };
    while let Some(row) = rows.next()? {
        let key = (
            row.get::<_, String>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, String>(2)?,
        );
        if group.as_ref().is_some_and(|previous| *previous != key) {
            finish(
                group.as_ref().expect("previous group"),
                &mut candidates,
                &mut unmatched,
                &mut deletes,
            )?;
        }
        group = Some(key);
        let target = row.get(3)?;
        if let Some(root) = row.get::<_, Option<String>>(4)? {
            candidates.push((target, PathBuf::from(root)));
        } else {
            unmatched.push(target);
        }
    }
    if let Some(key) = group.as_ref() {
        finish(key, &mut candidates, &mut unmatched, &mut deletes)?;
    }
    drop(rows);
    drop(statement);
    deletes.flush(conn, cancellation)?;
    conn.prepare_cached("DELETE FROM temp.py_env_routes WHERE (rel_path,site,importer,target) IN (SELECT rel_path,site,importer,target FROM temp.py_env_route_deletes)")?.execute([])?;
    conn.prepare_cached("DELETE FROM temp.py_env_route_deletes")?
        .execute([])?;
    Ok(())
}

fn digest_unknown(
    base: [u8; 32],
    rows: &[(
        String,
        PathBuf,
        brokk_bifrost_store_api::python_unit_summaries::PythonWorkspaceRootUnknownCause,
    )],
    refused: &[String],
) -> [u8; 32] {
    let mut hash = CanonicalHasher::new(b"python-summary-placement-unknown:v1");
    hash.field("base", &base);
    let mut ordered: Vec<_> = rows.iter().collect();
    ordered.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| portable(&a.1).cmp(&portable(&b.1)))
    });
    for (path, manifest, cause) in ordered {
        hash.field("path", path.as_bytes());
        hash.field("manifest", portable(manifest).as_bytes());
        hash.field("cause", format!("{cause:?}").as_bytes());
    }
    if !refused.is_empty() {
        let mut ordered: Vec<_> = refused.iter().collect();
        ordered.sort();
        for path in ordered {
            hash.field("refused", path.as_bytes());
        }
    }
    hash.finish()
}

/// Read refused Python paths in SQL path order. These potential suppliers
/// have no workspace file version from which to derive a module.
fn refused_python_paths(conn: &Connection, snapshot: &WorkspaceSnapshotId) -> Result<Vec<String>> {
    let mut statement =
        conn.prepare_cached(super::workspace_inputs::SOURCE_ADMISSION_REFUSALS_SQL)?;
    let rows = statement.query_map(
        params![
            snapshot.workspace_id.as_str(),
            "python",
            snapshot.generation.get(),
            snapshot.revision
        ],
        |row| row.get::<_, String>(0),
    )?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn staging_input_digest(conn: &Connection) -> Result<[u8; 32]> {
    let current = super::surface_relations::current_surface_sql("sets", "blob");
    let surfaces = format!(
        "SELECT files.rel_path,sets.fingerprint FROM temp.py_env_files files
        LEFT JOIN main.blobs blob ON blob.id=files.blob_id
        LEFT JOIN main.surface_sets sets ON sets.blob_id=blob.id
          AND sets.list_digest=(SELECT list_digest FROM temp.py_env_current_list) AND {current}
        ORDER BY files.rel_path"
    );
    hash_queries(
        conn,
        &[
            "SELECT path FROM temp.py_env_roots ORDER BY path",
            "SELECT module,source_root,target,admitted FROM temp.py_env_spellings ORDER BY module,source_root,target",
            &surfaces,
        ],
        true,
    )
}
fn public_surface_digest(conn: &Connection) -> Result<[u8; 32]> {
    hash_queries(
        conn,
        &[
            "SELECT path FROM temp.py_env_roots ORDER BY path",
            "SELECT module,source_root,target,admitted FROM temp.py_env_spellings ORDER BY module,source_root,target",
            "SELECT container,module,parent,root,kind,state,rel_path,provider_digest FROM temp.py_env_candidates ORDER BY container",
            "SELECT rel_path,surface,policy FROM temp.py_env_surfaces AS surfaces WHERE EXISTS(SELECT 1 FROM temp.py_env_candidates AS provider WHERE provider.blob_id IS NOT NULL AND provider.rel_path=surfaces.rel_path) ORDER BY rel_path,surface",
            "SELECT rel_path,surface,name FROM temp.py_env_names AS names WHERE EXISTS(SELECT 1 FROM temp.py_env_candidates AS provider WHERE provider.blob_id IS NOT NULL AND provider.rel_path=names.rel_path) ORDER BY rel_path,surface,name",
            "SELECT DISTINCT rel_path,importer,target,module,level,requested,bound,form,state FROM temp.py_env_routes ORDER BY rel_path,importer,target,module,level,requested,bound,form,state",
        ],
        false,
    )
}
fn hash_queries(
    conn: &Connection,
    queries: &[&str],
    require_staged_surfaces: bool,
) -> Result<[u8; 32]> {
    let mut hash = CanonicalHasher::new(b"python-summary-relations:v1");
    for (ordinal, query) in queries.iter().enumerate() {
        // Relation positions belong to this derivation version, not SQL spelling.
        hash.field("relation", &(ordinal as u64).to_be_bytes());
        let mut statement = conn.prepare_cached(query)?;
        let columns = statement.column_count();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            if require_staged_surfaces
                && ordinal == 2
                && matches!(row.get_ref(1)?, rusqlite::types::ValueRef::Null)
            {
                return Err(StoreError::missing_required_source_facts(format!(
                    "python_retained_surface_unavailable: path={:?}",
                    row.get::<_, String>(0)?
                )));
            }
            hash.field("row", b"");
            for column in 0..columns {
                use rusqlite::types::ValueRef;
                match row.get_ref(column)? {
                    ValueRef::Null => hash.field("null", b""),
                    ValueRef::Integer(value) => hash.field("integer", &value.to_be_bytes()),
                    ValueRef::Real(_) => unreachable!("summary relations have no real values"),
                    ValueRef::Text(value) => hash.field("text", value),
                    ValueRef::Blob(value) => hash.field("digest", value),
                }
            }
        }
    }
    Ok(hash.finish())
}

#[cfg(any(test, feature = "test-support"))]
fn render(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    profile: &PythonSummaryProfile,
) -> Result<String> {
    use std::fmt::Write;
    let language = PythonUnitSummaries {
        profile: profile.clone(),
        staging: None,
    };
    let epoch: String = conn
        .prepare_cached(
            "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='python'",
        )?
        .query_row([], |row| row.get(0))?;
    let Some((summary, digest)) = language.live_summary(conn, snapshot, &epoch, &unit_key())?
    else {
        return Ok("no live Python environment\n".into());
    };
    let mut output = format!(
        "authority={} observation={} ordered={}\nobligations=activation,package_path,external_providers\n",
        profile.authority.label(),
        profile.observation.label(),
        profile.ordered
    );
    let digest: [u8; 32] = digest
        .try_into()
        .expect("summary output digest is 32 bytes");
    writeln!(output, "surface_digest={}", lower_hex_string(&digest)).expect("String write");
    let queries = [
        (
            "gaps",
            "SELECT gap_kind,subject FROM resolution_unit_summary_gaps WHERE summary_id=?1 ORDER BY gap_kind,subject",
        ),
        (
            "roots",
            "SELECT root_path,authority,observation FROM python_unit_summary_roots WHERE summary_id=?1 ORDER BY root_path",
        ),
        (
            "providers",
            "SELECT module_name,kind,state,rel_path FROM python_unit_summary_providers WHERE summary_id=?1 ORDER BY module_name,rel_path,kind",
        ),
        (
            "imports",
            "SELECT members.rel_path,site.dense_id,importer.module_name,imports.module_name,coalesce(target.rel_path,''),imports.requested_name,imports.bound_name,imports.form,imports.state FROM python_unit_summary_imports AS imports JOIN resolution_unit_summary_members AS members ON members.summary_id=imports.summary_id AND members.member_ordinal=imports.member_ordinal JOIN translated_members selected ON selected.member_ordinal=members.member_ordinal JOIN translated_sites site ON site.blob_id=selected.blob_id AND site.id_space=1 AND site.surface_ordinal=imports.import_surface_ordinal LEFT JOIN python_unit_summary_providers AS importer ON importer.summary_id=imports.summary_id AND importer.container_path=imports.importer_container LEFT JOIN python_unit_summary_providers AS target ON target.summary_id=imports.summary_id AND target.container_path=imports.target_container WHERE imports.summary_id=?1 ORDER BY members.rel_path,site.dense_id,importer.rel_path,target.rel_path",
        ),
        (
            "surfaces",
            "SELECT providers.rel_path,surfaces.surface,surfaces.policy FROM python_unit_summary_surfaces AS surfaces JOIN python_unit_summary_providers AS providers USING(summary_id,container_path) WHERE summary_id=?1 ORDER BY providers.rel_path,surfaces.surface",
        ),
        (
            "names",
            "SELECT providers.rel_path,names.surface,names.name,CASE WHEN names.slot_surface_ordinal IS NULL THEN 'unbound' ELSE 'slot' END FROM python_unit_summary_export_names AS names JOIN python_unit_summary_providers AS providers USING(summary_id,container_path) WHERE summary_id=?1 ORDER BY providers.rel_path,names.surface,names.name",
        ),
    ];
    for (label, query) in queries {
        writeln!(output, "[{label}]").expect("String write");
        let translated_query;
        let mut statement = if label == "imports" {
            translated_query = format!(
                "WITH translated_members AS ({}), translated_sites AS ({}) {}",
                super::surface_relations::member_blobs_at_revision_sql(),
                super::surface_relations::surface_dense_sql(),
                query
            );
            conn.prepare_cached(&translated_query)?
        } else {
            conn.prepare_cached(query)?
        };
        let columns = statement.column_count();
        let mut rows = if label == "imports" {
            statement.query(params![
                summary,
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision
            ])?
        } else {
            statement.query([summary])?
        };
        while let Some(row) = rows.next()? {
            for column in 0..columns {
                if column > 0 {
                    output.push_str(" | ");
                }
                match row.get_ref(column)? {
                    rusqlite::types::ValueRef::Text(value) => {
                        output.push_str(std::str::from_utf8(value).expect("UTF-8 SQL text"))
                    }
                    rusqlite::types::ValueRef::Integer(value) => {
                        write!(output, "{value}").expect("String write")
                    }
                    rusqlite::types::ValueRef::Null => output.push('-'),
                    _ => unreachable!("rendered scalar"),
                }
            }
            output.push('\n');
        }
    }
    Ok(output)
}

/// Selected environment authority for dormant temporal-source diagnostics.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn selected_binding_summary(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    profile: &PythonSummaryProfile,
) -> Result<Option<i64>> {
    let epoch: String = conn
        .prepare_cached(
            "SELECT producer_epoch FROM resolution_producer_epochs WHERE lang='python'",
        )?
        .query_row([], |row| row.get(0))?;
    PythonUnitSummaries {
        profile: profile.clone(),
        staging: None,
    }
    .live_summary(conn, snapshot, &epoch, &unit_key())
    .map(|selected| selected.map(|(summary, _)| summary))
}

#[cfg(test)]
mod surface_admission_tests {
    use super::*;

    fn language() -> PythonUnitSummaries {
        PythonUnitSummaries {
            profile: PythonSummaryProfile {
                authority: PythonSummaryAuthority::SuppliedAnalysis,
                observation: PythonSummaryObservation::Runtime,
                roots: vec![],
                ordered: false,
                target_digest: [0; 32],
                python_version: None,
            },
            staging: Some(PythonEnvironmentStaging {
                refused: std::sync::Mutex::new(Vec::new()),
                unknown: std::sync::Mutex::new(Vec::new()),
                workspace_root: Box::new(|_, _| {
                    unreachable!("supplied roots do not call the hook")
                }),
                cancellation: CancellationToken::default(),
                batch_size: STAGE_BATCH_SIZE,
            }),
        }
    }
    fn snapshot() -> WorkspaceSnapshotId {
        WorkspaceSnapshotId {
            workspace_id: super::super::WorkspaceId("a".repeat(64)),
            lang: "python".into(),
            generation: super::super::GenerationId::from_persisted(0),
            revision: 1,
        }
    }

    #[test]
    fn unclaimed_no_facts_member_uses_content_oid() {
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        store
            .conn
            .execute(|conn| -> Result<()> {
                conn.execute(
                    "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,?1,'python')",
                    ["a".repeat(40)],
                )?;
                let mut unit = UnitInputs {
                    unit_id: 1,
                    unit_key: [0; 32],
                    label: "unclaimed".into(),
                    members: vec![UnitMember {
                        blob_id: 1,
                        blob_oid: "a".repeat(40),
                        rel_path: "main.py".into(),
                        source_role: "unclaimed".into(),
                    }],
                    input_files: Vec::new(),
                    reads: vec![],
                    dependencies: vec![],
                    dependency_names: vec![],
                    containers: vec![],
                    placements: vec![],
                };
                let inputs = unit_summaries::member_inputs(
                    conn,
                    &language(),
                    &unit,
                    &CancellationToken::default(),
                )?;
                let before = unit_summaries::lookup_digest(
                    &language(),
                    &snapshot(),
                    "epoch",
                    &unit,
                    &inputs,
                    &[],
                )?;
                conn.execute("UPDATE blobs SET blob_oid=?1 WHERE id=1", ["b".repeat(40)])?;
                unit.members[0].blob_oid = "b".repeat(40);
                let inputs = unit_summaries::member_inputs(
                    conn,
                    &language(),
                    &unit,
                    &CancellationToken::default(),
                )?;
                let after = unit_summaries::lookup_digest(
                    &language(),
                    &snapshot(),
                    "epoch",
                    &unit,
                    &inputs,
                    &[],
                )?;
                assert_ne!(before, after, "a no-facts member must track content edits");
                let count: i64 =
                    conn.query_row("SELECT count(*) FROM surface_sets", [], |row| row.get(0))?;
                assert_eq!(count, 0, "no empty fingerprint is published");
                Ok(())
            })
            .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11183: M2-rows review: a repair keeping the OID must re-key Go/Python summaries without withdrawal"
    )]
    fn repaired_no_facts_member_rekeys_without_content_change() {
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        store
            .conn
            .execute(|conn| -> Result<()> {
                conn.execute(
                    "INSERT INTO blobs(id,blob_oid,lang) VALUES(1,?1,'python')",
                    ["a".repeat(40)],
                )?;
                let unit = UnitInputs {
                    unit_id: 1,
                    unit_key: [0; 32],
                    label: "unclaimed".into(),
                    members: vec![UnitMember {
                        blob_id: 1,
                        blob_oid: "a".repeat(40),
                        rel_path: "main.py".into(),
                        source_role: "unclaimed".into(),
                    }],
                    input_files: Vec::new(),
                    reads: vec![],
                    dependencies: vec![],
                    dependency_names: vec![],
                    containers: vec![],
                    placements: vec![],
                };
                let inputs = unit_summaries::member_inputs(conn, &language(), &unit, &CancellationToken::default())?;
                let before = unit_summaries::lookup_digest(
                    &language(),
                    &snapshot(),
                    "epoch",
                    &unit,
                    &inputs,
                    &[],
                )?;
                // Repair the same blob with a complete source publication and
                // its surface. A bare surface row is not source authority.
                let _fixture = super::super::sealed_families::Fixture::new(conn);
                let identity = brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(crate::analyzer::Language::Python);
                let epoch = super::super::resolution::resolution_bundle_epoch(crate::analyzer::Language::Python);
                conn.execute("INSERT INTO blob_meta(blob_id,lang,contains_tests,content_package,stored_unit_count,range_count,signature_count,signature_metadata_count,supertype_count,child_count,import_statement_count,type_identifier_count,is_complete,source_facts_version,python_source_version) VALUES(1,'python',0,'',0,0,0,0,0,0,0,0,1,?1,1)",[identity.facts_version])?;
                conn.execute("INSERT INTO source_fact_manifests(blob_id,facts_version,structural_format_identity,source_bytes,occurrence_count,declaration_count,declaration_unit_count,node_count,role_count,occurrence_role_count,logical_rows,payload_bytes,publication_state) VALUES(1,?1,?2,0,0,0,0,0,0,0,1,0,'building')",params![identity.facts_version,identity.witness.as_ref().map(|w| w.as_slice())])?;
                conn.execute("INSERT INTO source_language_manifests(blob_id,family,facts_version,logical_rows,payload_bytes) VALUES(1,6,1,1,0)",[])?;
                conn.execute("INSERT INTO python_binding_source VALUES(1,?1,0,0)",[python_binding_rows::NATIVE_SOURCE_FORMAT])?;
                conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=1",[])?;
                conn.execute("INSERT INTO resolution_producer_epochs(lang,producer_epoch) VALUES('python',?1)",[epoch])?;
                conn.execute("INSERT INTO resolution_fragment_interiors(blob_id,lang,semantic_language,producer_epoch,interior_digest,expected_semantic_site_count,logical_rows,payload_bytes,publication_state) VALUES(1,'python','python',?1,zeroblob(32),0,1,0,'complete')",[epoch])?;
                conn.execute("INSERT INTO surface_sets(blob_id,generation,source_facts_version,go_source_version,producer_epoch,publication_witness,list_digest,fingerprint) SELECT 1,0,?1,NULL,?2,publication_witness,?3,?4 FROM blob_meta WHERE blob_id=1",params![identity.facts_version,epoch,super::super::surface_relations::list_digest(super::super::surface_relations::PYTHON_RELATIONS),[7u8;32].as_slice()])?;
                let inputs = unit_summaries::member_inputs(conn, &language(), &unit, &CancellationToken::default())?;
                assert_eq!(inputs, [unit_summaries::MemberInput::Surface([7; 32])]);
                let after = unit_summaries::lookup_digest(
                    &language(),
                    &snapshot(),
                    "epoch",
                    &unit,
                    &inputs,
                    &[],
                )?;
                assert_ne!(before, after, "same-OID repair must leave the no-facts key");
                assert_eq!(unit.members[0].blob_oid, "a".repeat(40));
                conn.pragma_update(None, "foreign_keys", false)?;
                // Two roster rows use the admitted blob. The third uses a
                // complete publication with no surface, at the batch boundary.
                conn.execute("INSERT INTO blobs(id,blob_oid,lang) VALUES(2,?1,'python')", ["c".repeat(40)])?;
                for table in ["blob_meta", "source_fact_manifests", "source_language_manifests", "python_binding_source", "resolution_fragment_interiors"] {
                    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
                    let names = stmt.query_map([], |row| row.get::<_, String>(1))?.collect::<rusqlite::Result<Vec<_>>>()?;
                    let columns = names.iter().map(|name| if name == "blob_id" { "2".to_owned() } else if table == "source_fact_manifests" && name == "publication_state" { "'building'".to_owned() } else { format!("\"{name}\"") }).collect::<Vec<_>>().join(",");
                    conn.execute(&format!("INSERT INTO {table} SELECT {columns} FROM {table} WHERE blob_id=1"), [])?;
                }
                conn.execute("UPDATE source_fact_manifests SET publication_state='complete' WHERE blob_id=2", [])?;
                for (path, oid) in [("a.py", "a"), ("b.py", "a"), ("c.py", "c")] {
                    conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'python',0,?2,?3,?4,1)", params!["a".repeat(64), path, oid.repeat(40), "b".repeat(64)])?;
                }
                conn.execute_batch("CREATE TEMP TABLE unit_summary_work(unit_id INTEGER PRIMARY KEY) STRICT")?;
                let mut small = language();
                small.profile.roots = vec![PathBuf::from(".")];
                small.staging.as_mut().unwrap().batch_size = 2;
                assert_eq!(conn.query_row("SELECT count(*) FROM surface_sets WHERE blob_id=2", [], |r| r.get::<_, i64>(0))?, 0);
                small.stage(conn, &snapshot())?;
                assert_eq!(conn.query_row("SELECT count(*) FROM surface_sets WHERE blob_id=2", [], |r| r.get::<_, i64>(0))?, 1);
                let candidates = |conn: &Connection| -> rusqlite::Result<Vec<(String, String, String)>> {
                    let mut stmt = conn.prepare("SELECT module,rel_path,state FROM temp.py_env_candidates ORDER BY module,rel_path")?;
                    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?.collect()
                };
                let first_candidates = candidates(conn)?;
                assert_eq!(first_candidates.len(), 3);
                let staged = |conn: &Connection| -> rusqlite::Result<Vec<(String, i64)>> {
                    let mut stmt = conn.prepare("SELECT rel_path,blob_id FROM temp.py_env_files ORDER BY rel_path")?;
                    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?.collect()
                };
                let first = staged(conn)?;
                assert_eq!(first.len(), 3);
                conn.execute("DELETE FROM temp.unit_summary_work", [])?;
                let mut normal = language();
                normal.profile.roots = vec![PathBuf::from(".")];
                normal.stage(conn, &snapshot())?;
                assert_eq!(first, staged(conn)?);
                assert_eq!(first_candidates, candidates(conn)?);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn claimed_python_facts_without_complete_publication_fail_closed() {
        let store = super::super::AnalyzerStore::open_ephemeral().unwrap();
        store.conn.execute(|conn| -> Result<()> {
            conn.pragma_update(None,"foreign_keys",false)?;
            conn.execute("INSERT INTO blobs(id,blob_oid,lang) VALUES(1,?1,'python')", ["a".repeat(40)])?;
            conn.execute("INSERT INTO python_binding_source VALUES(1,?1,0,0)", [python_binding_rows::NATIVE_SOURCE_FORMAT])?;
            conn.execute("INSERT INTO workspace_file_versions(workspace_id,lang,generation,rel_path,blob_oid,projection_digest,valid_from) VALUES(?1,'python',0,'main.py',?2,?3,1)",params!["a".repeat(64),"a".repeat(40),"b".repeat(64)])?;
            let error=language().stage(conn,&snapshot()).unwrap_err();
            assert!(error.is_missing_required_source_facts(),"{error:?}");
            assert!(error.to_string().contains("python_retained_surface_unavailable"),"{error:?}");
            Ok(())
        }).unwrap();
    }
}
