//! Attempt-owned surface outputs. No worker TEMP relation crosses connections.
//! OWN coordinates stay dense and structured until the M3 publication cutover.
use super::super::{Result, StoreError, WorkspaceSnapshotId};
use crate::CancellationToken;
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::retention_budget::AllocationCharge;
use rusqlite::{Connection, ToSql, params};

// All staging SQL uses this address. Changing the storage schema or table
// prefix must not require editing individual family writers or test oracles.
const SCHEMA: &str = "rust_summary_staging";
const TABLE_PREFIX: &str = "rust_summary_stage_";
pub(super) mod inventory;
pub(in crate::analyzer::store) mod owned;
mod storage;
pub(in crate::analyzer::store) use storage::CancellationScope;
// One small diagnostic/health record per live writer connection. The caller
// and writer share this record; unrelated stores never share failure counts.
#[derive(Default)]
pub(in crate::analyzer::store) struct CleanupState {
    failures: std::sync::atomic::AtomicU64,
    retry: std::sync::atomic::AtomicBool,
    // Kept until removal succeeds, even after SQLite has detached the file.
    file: std::sync::Mutex<Option<std::path::PathBuf>>,
    attached: std::sync::atomic::AtomicBool,
    prepared: std::sync::atomic::AtomicBool,
    files_created: std::sync::atomic::AtomicU64,
}
impl CleanupState {
    pub(in crate::analyzer::store) fn needs_retry(&self) -> bool {
        self.retry.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub(in crate::analyzer::store) fn set_retry(&self, retry: bool) {
        self.retry
            .store(retry, std::sync::atomic::Ordering::Relaxed);
    }
    #[cfg(any(test, feature = "test-support"))]
    fn count(&self) -> u64 {
        self.failures.load(std::sync::atomic::Ordering::Relaxed)
    }
}
fn cleanup_states() -> &'static std::sync::Mutex<
    std::collections::HashMap<
        brokk_bifrost_core::attribution::ConnectionTag,
        std::sync::Arc<CleanupState>,
    >,
> {
    static STATES: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<
                brokk_bifrost_core::attribution::ConnectionTag,
                std::sync::Arc<CleanupState>,
            >,
        >,
    > = std::sync::OnceLock::new();
    STATES.get_or_init(|| {
        brokk_bifrost_core::cache_db::sql_profile::on_connection_close(forget_cleanup_state);
        std::sync::Mutex::default()
    })
}
fn forget_cleanup_state(tag: brokk_bifrost_core::attribution::ConnectionTag) {
    cleanup_states().lock().unwrap().remove(&tag);
}
pub(in crate::analyzer::store) fn cleanup_state(conn: &Connection) -> std::sync::Arc<CleanupState> {
    use brokk_bifrost_core::cache_db::sql_profile;
    // Product writers already have a trace dispatcher. Direct integration
    // tests also need a close hook, without retaining a listener or the store.
    let _registration = sql_profile::connection_tag(conn)
        .is_none()
        .then(|| sql_profile::attach_listener(conn, std::sync::Arc::new(|_| {})));
    let tag = sql_profile::connection_tag(conn).expect("registered cleanup owner");
    cleanup_states()
        .lock()
        .unwrap()
        .entry(tag)
        .or_default()
        .clone()
}
pub(in crate::analyzer::store) fn report_cleanup_error(error: &StoreError, state: &CleanupState) {
    let failures = state
        .failures
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        .checked_add(1)
        .expect("cleanup counter overflow");
    state.set_retry(true);
    eprintln!("Rust summary cleanup failed (cleanup_failures={failures}): {error}");
    crate::profiling::note_with(|| {
        format!("rust_summary.cleanup_failure count={failures} error={error}")
    });
}
#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn cleanup_failure_count(conn: &Connection) -> u64 {
    cleanup_state(conn).count()
}

pub(in crate::analyzer::store) fn sql(template: &str) -> String {
    let qualified = template.replace("$stage.", &format!("{SCHEMA}.{TABLE_PREFIX}"));
    // SQLite requires an unqualified name in INDEXED BY.
    if qualified.contains("$stage_index.") {
        qualified.replace("$stage_index.", TABLE_PREFIX)
    } else {
        qualified
    }
}

// The placement bridge is shared by C2 children and C3 input/route selectors.
// Parameter2 binds the logical unit; parameter1 is available for its summary.
pub(super) fn with_sources(query: &str) -> String {
    sql(&format!(
        "{}, sources_selected AS (SELECT * FROM sources WHERE choice=1) {}",
        walk::SOURCES,
        query
    ))
}

pub(super) fn with_gaps(query: &str) -> String {
    sql(&format!("{} {}", walk::GAPS, query))
}

/// One producing worker's attempt. Every family lives in the worker's
/// disposable spool; nothing here holds a whole-unit row vector.
#[derive(Default)]
pub(in crate::analyzer::store) struct RustSummaryStagedProducts {
    pub(in crate::analyzer::store) spool: Option<owned::OwnedRows>,
    pub(in crate::analyzer::store) crate_name: String,
    pub(in crate::analyzer::store) target_kind: String,
    pub(in crate::analyzer::store) witness: Option<StagedWitness>,
    pub(in crate::analyzer::store) forced_summary_products: bool,
    /// Whether the spooled gaps include an `unplaced_module` row; read once
    /// while building products.
    pub(in crate::analyzer::store) unplaced_module_gap: bool,
    pub(in crate::analyzer::store) charge: AllocationCharge,
    pub(in crate::analyzer::store) memory: Option<StagedMemoryLease>,
}

/// Filled once, before worker cleanup, and checked at the selected writer.
/// Export collection is the builder; a charged product always has this frame.
pub(in crate::analyzer::store) struct StagedWitness {
    snapshot: WorkspaceSnapshotId,
    unit: [u8; 32],
    producer: [u8; 32],
    input: [u8; 32],
    content: [u8; 32],
}

// Named scalar columns, never a serialized row or a source-text interpretation.
// The ordinal preserves multiplicity even where every projected cell is equal.
const RELATIONS: &[(&str, &str)] = &[
    (
        "containers",
        "container_path TEXT, kind TEXT, source_kind TEXT",
    ),
    (
        "container_sources",
        "container_path TEXT, blob_id INTEGER, scope_ordinal INTEGER, rel_path TEXT, source_kind TEXT, enum_scope_node_key INTEGER, parent_container_path TEXT",
    ),
    (
        "exports",
        "module_path TEXT, namespace TEXT, name TEXT, origin TEXT, visibility TEXT, restricted_module_path TEXT, declaration_blob_id INTEGER, declaration_site INTEGER, target_crate_key BLOB, target_module_path TEXT, target_name TEXT, target_kind TEXT, target_occurrences INTEGER, declaration_kind TEXT",
    ),
    (
        "macro_items",
        "module_path TEXT, namespace TEXT, name TEXT, visibility TEXT, restricted_module_path TEXT, blob_id INTEGER, invocation_occurrence_id INTEGER, declaration_id INTEGER, module_item INTEGER",
    ),
    (
        "decided_item_macros",
        "blob_id INTEGER, invocation_occurrence_id INTEGER, decoration_cfg TEXT",
    ),
    (
        "reexports",
        "module_path TEXT, bound_name TEXT, target_crate_key BLOB, target_module_path TEXT, target_name TEXT, visibility TEXT, restricted_module_path TEXT",
    ),
    (
        "glob_reexports",
        "module_path TEXT, target_crate_key BLOB, target_module_path TEXT, visibility TEXT, restricted_module_path TEXT",
    ),
    (
        "imports",
        "module_path TEXT, namespace TEXT, bound_name TEXT, blob_id INTEGER, import_ordinal INTEGER, binder_scope INTEGER, target_crate_key BLOB, target_module_path TEXT, target_name TEXT",
    ),
    (
        "binding_provenance",
        "module_path TEXT, blob_id INTEGER, binder_scope INTEGER, namespace TEXT, name TEXT, import_ordinal INTEGER, provider_crate_key BLOB, provider_module_path TEXT, provider_blob_id INTEGER, provider_binder_scope INTEGER, provider_name TEXT, target_crate_key BLOB, target_module_path TEXT, target_name TEXT",
    ),
    (
        "binding_owners",
        "module_path TEXT, kind TEXT, rel_path TEXT, scope_identity BLOB, blob_id INTEGER, native_scope INTEGER, parent_module_path TEXT, parent_rel_path TEXT, parent_scope_identity BLOB, closed INTEGER",
    ),
    (
        "binding_names",
        "module_path TEXT, rel_path TEXT, scope_identity BLOB, namespace TEXT, name TEXT, complete INTEGER",
    ),
    (
        "binding_alternatives",
        "module_path TEXT, rel_path TEXT, scope_identity BLOB, namespace TEXT, name TEXT, target_crate_key BLOB, target_module_path TEXT, target_name TEXT, target_container_path TEXT, origin TEXT, declaration_blob_id INTEGER, declaration_site INTEGER, declaration_id INTEGER, visibility TEXT, restricted_module_path TEXT, provider_crate_key BLOB, provider_module_path TEXT, provider_rel_path TEXT, provider_scope_identity BLOB, glob_visibility TEXT, glob_restricted_module_path TEXT, declaring_rel_path TEXT, legacy_identity_digest BLOB, exact_fqn TEXT, target_kind TEXT, target_occurrences INTEGER",
    ),
    (
        "binding_blockers",
        "module_path TEXT, rel_path TEXT, scope_identity BLOB, namespace TEXT, name TEXT, reason TEXT, boundary TEXT, evidence_crate_key BLOB, evidence_module_path TEXT, evidence_rel_path TEXT, evidence_kind TEXT, evidence_key INTEGER, evidence_reason TEXT, evidence_name TEXT, evidence_namespace TEXT, evidence_occurrences INTEGER, inventory_only INTEGER",
    ),
    (
        "binding_inventory_decisions",
        "gap_id INTEGER, gap_kind TEXT, subject TEXT, module_path TEXT, equal_ordinal INTEGER, subject_level TEXT, gap_namespace TEXT, source_namespace TEXT, source_unit_key BLOB, source_module_path TEXT, blob_id INTEGER, source_placement TEXT, rel_path TEXT, declaration_id INTEGER, invocation_occurrence INTEGER, import_ordinal INTEGER, reason TEXT, boundary TEXT, decided INTEGER, replay_covered INTEGER, invocation_name TEXT, macro_name TEXT, invocation_origin TEXT, detail TEXT",
    ),
    (
        "binding_blocker_origins",
        "blocker_row_ordinal INTEGER, gap_id INTEGER",
    ),
    (
        "binding_name_coverage",
        "module_path TEXT, namespace TEXT, name TEXT, complete INTEGER, explicit_target_occurrences INTEGER",
    ),
    (
        "globs",
        "module_path TEXT, blob_id INTEGER, import_ordinal INTEGER, binder_scope INTEGER, target_crate_key BLOB, target_module_path TEXT",
    ),
    (
        "trait_impls",
        "subject_declaration_blob_id INTEGER, subject_declaration_site INTEGER, subject_rel_path TEXT, trait_declaration_blob_id INTEGER, trait_declaration_site INTEGER, trait_rel_path TEXT, impl_blob_id INTEGER, impl_site INTEGER, impl_rel_path TEXT, impl_declaration_id INTEGER, subject_declaring_crate_key BLOB, subject_declaring_module_path TEXT, subject_declaring_name TEXT, trait_declaring_crate_key BLOB, trait_declaring_module_path TEXT, trait_declaring_name TEXT",
    ),
    (
        "inherent_impls",
        "subject_declaration_blob_id INTEGER, subject_declaration_site INTEGER, subject_rel_path TEXT, impl_blob_id INTEGER, impl_site INTEGER, impl_rel_path TEXT, impl_declaration_id INTEGER, declaring_unit_key BLOB, declaring_module_path TEXT, target_kind TEXT, target_namespace TEXT, declaring_name TEXT, target_origin TEXT",
    ),
    (
        "unresolved_inherent_impls",
        "subject_name TEXT, impl_blob_id INTEGER, impl_site INTEGER, impl_rel_path TEXT, impl_declaration_id INTEGER, reason TEXT, target_module_path TEXT",
    ),
    (
        "unresolved_trait_impls",
        "side TEXT, spelling TEXT, impl_blob_id INTEGER, impl_site INTEGER, impl_rel_path TEXT, impl_declaration_id INTEGER, reason TEXT, target_module_path TEXT, declaration_blob_id INTEGER, declaration_site INTEGER, declaration_rel_path TEXT, owner_module_path TEXT, declaring_crate_key BLOB, declaring_module_path TEXT, declaring_name TEXT",
    ),
    (
        "gaps",
        "gap_kind TEXT, subject TEXT, detail TEXT, inventory_detail TEXT",
    ),
    (
        "context",
        "target_kind TEXT, crate_name TEXT, edition TEXT, cfg_atoms TEXT, inventory_complete INTEGER, prelude TEXT, broad_complete INTEGER, manifest_version INTEGER, manifest_bytes BLOB, public_surface_digest BLOB",
    ),
    (
        "sources",
        "module_path TEXT, blob_id INTEGER, scope_ordinal INTEGER, rel_path TEXT, placement TEXT, parent_path TEXT",
    ),
    (
        "walk",
        "module_path TEXT, blob_id INTEGER, scope_ordinal INTEGER, rel_path TEXT, placement TEXT, mount_blob_id INTEGER, mount_start_byte INTEGER, activation INTEGER, parent_path TEXT, frontier INTEGER, depth_capped INTEGER",
    ),
    ("path_candidates", "walk_ordinal INTEGER, rel_path TEXT"),
    (
        "naming",
        "rel_path TEXT, package_components TEXT, root_components TEXT",
    ),
    (
        "dependencies",
        "extern_name TEXT, dependency_kind TEXT, dependency_crate_key BLOB",
    ),
    ("discovery_gaps", "gap_kind TEXT, subject TEXT, detail TEXT"),
    (
        "input_files",
        "source_role TEXT, rel_path TEXT, input_value_kind TEXT, input_value ANY",
    ),
    ("path_probes", "probe_key TEXT"),
];

// Spool-only families never reach the staging file: topology publication reads
// them back from the worker's spool. Digest inputs are declared where they are
// captured. Names are engine constants, never source identifiers.
const SPOOL_ONLY: &[(&str, &str)] = &[(
    "public_module_reachability",
    "target_crate_key BLOB, target_module_path TEXT",
)];

impl RustSummaryStagedProducts {
    pub(in crate::analyzer::store) fn with_spool(spool: owned::OwnedRows) -> Self {
        Self {
            spool: Some(spool),
            ..Self::default()
        }
    }

    pub(in crate::analyzer::store) fn spool(&self) -> &owned::OwnedRows {
        self.spool
            .as_ref()
            .expect("a producing worker owns its spool")
    }

    pub(in crate::analyzer::store) fn charge(
        &mut self,
        budget: &super::super::cache_budget::StoreCacheBudget,
        snapshot: &WorkspaceSnapshotId,
        unit: [u8; 32],
        input: [u8; 32],
        content: [u8; 32],
    ) -> usize {
        assert!(
            !self.charge.is_charged(),
            "staged products are charged once"
        );
        assert!(self.witness.is_none(), "an attempt is bound once");
        // A producing worker always owns a spool; only the pressure telemetry
        // fixture charges a product without one.
        assert!(
            self.spool.as_ref().is_none_or(owned::OwnedRows::is_sealed),
            "seal the capture before charging the handoff"
        );
        self.witness = Some(StagedWitness {
            snapshot: snapshot.clone(),
            unit,
            producer: super::rust_unit_summary_derivation_identity(),
            input,
            content,
        });
        let witness = self.witness.as_ref().expect("attempt was just bound");
        // Fixed product state only. Rows live in the spool: its pager quota and
        // every capture or visit chunk are charged as they become resident.
        let bytes = std::mem::size_of::<Self>()
            + allocation_size(witness.snapshot.workspace_id.0.capacity())
            + allocation_size(witness.snapshot.lang.capacity())
            + allocation_size(self.crate_name.capacity())
            + allocation_size(self.target_kind.capacity());
        self.charge = AllocationCharge::acquire_required(&budget.owner, bytes);
        use std::sync::atomic::Ordering::Relaxed;
        let memory = &budget.rust_staged_memory;
        memory.grow(&budget.owner, bytes);
        let live_bytes = memory.live_bytes.load(Relaxed);
        let live_workers = memory.live_workers.fetch_add(1, Relaxed) + 1;
        memory.peak_workers.fetch_max(live_workers, Relaxed);
        let owner_accounted_bytes = budget.owner.accounted_bytes();
        let owner_occupied_bytes = budget.owner.occupied_bytes();
        let owner_evictions = budget.owner.eviction_count();
        self.memory = Some(StagedMemoryLease {
            memory: memory.clone(),
            bytes,
        });
        let (rows, spool_logical_bytes, spool_file_bytes) =
            self.spool.as_ref().map_or((0, 0, 0), |spool| {
                (
                    spool.total_rows() as usize,
                    spool.logical_bytes(),
                    spool.file_bytes(),
                )
            });
        crate::profiling::note_with(|| {
            format!(
                "rust_summary.staged name={:?} kind={:?} rows={rows} bytes={bytes} live_bytes={live_bytes} live_workers={live_workers} owner_accounted_bytes={owner_accounted_bytes} owner_occupied_bytes={owner_occupied_bytes} owner_capacity_bytes={} owner_evictions_total={owner_evictions} forced_summary_products={} spool_logical_bytes={spool_logical_bytes} spool_file_bytes={spool_file_bytes}",
                self.crate_name,
                self.target_kind,
                budget.owner.capacity_bytes(),
                self.forced_summary_products
            )
        });
        #[cfg(any(test, feature = "test-support"))]
        {
            let measurement = StagedMeasurement {
                crate_name: self.crate_name.clone(),
                target_kind: self.target_kind.clone(),
                rows,
                bytes,
                live_bytes,
                live_workers,
                owner_accounted_bytes,
                owner_occupied_bytes,
                owner_capacity_bytes: budget.owner.capacity_bytes(),
                owner_evictions_total: owner_evictions,
                forced_summary_products: self.forced_summary_products,
                spool_logical_bytes,
                spool_file_bytes,
            };
            if std::env::var_os("BIFROST_M6_STAGING_CENSUS").is_some() {
                eprintln!("C1 staged products: {measurement:?}");
            }
            budget
                .rust_staged_measurements
                .lock()
                .unwrap()
                .push(measurement);
        }
        bytes
    }

    pub(in crate::analyzer::store) fn stage(
        &self,
        conn: &Connection,
        snapshot: &WorkspaceSnapshotId,
        unit: &[u8; 32],
        input: &[u8; 32],
        content: &[u8; 32],
        cancellation: &CancellationToken,
    ) -> Result<()> {
        assert!(
            self.charge.is_charged(),
            "charge before crossing the worker boundary"
        );
        let witness = self
            .witness
            .as_ref()
            .expect("a charged product has an owned attempt witness");
        assert_eq!(
            witness.snapshot, *snapshot,
            "selected attempt snapshot changed"
        );
        assert_eq!(witness.unit, *unit, "selected attempt unit changed");
        assert_eq!(witness.input, *input, "selected attempt input changed");
        assert_eq!(
            witness.content, *content,
            "selected attempt content changed"
        );
        assert_eq!(
            witness.producer,
            super::rust_unit_summary_derivation_identity(),
            "selected attempt producer changed"
        );
        let spool = self.spool();
        // The caller's publication transaction replaces the complete attempt atomically.
        // The enclosing summary-pass lease owns these relations, including on failure.
        clear_unit(conn, unit)?;
        conn.prepare_cached(&sql(
            "INSERT INTO $stage.attempts VALUES(?1,?2,?3,?4,?5,?6,?7)",
        ))?
        .execute(params![
            unit.as_slice(),
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            super::rust_unit_summary_derivation_identity().as_slice(),
            input.as_slice(),
            content.as_slice()
        ])?;
        for &(name, columns) in RELATIONS {
            // Only trusted schema declarations are split, never Rust source syntax.
            let arity = columns.split(',').count() + 2;
            let row_sql = format!("({})", vec!["?"; arity].join(","));
            let prefix = sql(&format!("INSERT INTO $stage.{name} VALUES"));
            spool.visit(name, arity, |chunk, offset| {
                let ordinals: Vec<i64> = (offset..offset + chunk.len()).map(|n| n as i64).collect();
                let mut values: Vec<&dyn ToSql> = Vec::with_capacity(chunk.len() * arity);
                for (row, ordinal) in chunk.iter().zip(&ordinals) {
                    assert_eq!(row.len() + 2, arity, "staged {name} row: {row:?}");
                    values.push(unit);
                    values.push(ordinal);
                    values.extend(row.iter().map(|v| v as &dyn ToSql));
                }
                if !super::super::row_batch::insert_rows(
                    conn,
                    &prefix,
                    &row_sql,
                    arity,
                    &values,
                    cancellation,
                )? {
                    return Err(StoreError::cancelled("Rust staged publication cancelled"));
                }
                Ok(())
            })?;
        }
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust staged publication cancelled"));
        }
        Ok(())
    }
}

const SELECTED_SQL: &str = "SELECT EXISTS(SELECT 1 FROM $stage.attempts staged
             JOIN temp.rust_unit_summary_units selected ON selected.crate_key=staged.unit_key
             JOIN main.rust_crate_topologies topology ON topology.topology_id=selected.topology_id
               AND topology.topology_digest=staged.content_witness
             WHERE staged.unit_key=?1 AND staged.producer=?2)";

pub(in crate::analyzer::store) fn is_selected(conn: &Connection, unit: &[u8; 32]) -> Result<bool> {
    if !cleanup_state(conn)
        .prepared
        .load(std::sync::atomic::Ordering::Relaxed)
    {
        return Ok(false);
    }
    Ok(conn.prepare_cached(&sql(SELECTED_SQL))?.query_row(
        params![
            unit.as_slice(),
            super::rust_unit_summary_derivation_identity().as_slice()
        ],
        |row| row.get(0),
    )?)
}

pub(in crate::analyzer::store) fn prepare(conn: &Connection) -> Result<()> {
    let state = cleanup_state(conn);
    if state.prepared.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    let setup = (|| -> Result<()> {
        storage::attach(conn)?;
        create_staging_schema(conn)?;
        state
            .prepared
            .store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    })();
    if let Err(error) = setup {
        if let Err(cleanup) = storage::detach_and_remove(conn) {
            return Err(StoreError::new(format!(
                "{error}; staging cleanup: {cleanup}"
            )));
        }
        return Err(error);
    }
    Ok(())
}
fn create_staging_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(&sql("CREATE TABLE IF NOT EXISTS $stage.attempts(
        unit_key BLOB PRIMARY KEY,workspace_id TEXT NOT NULL,generation INTEGER NOT NULL,revision INTEGER NOT NULL,
        producer BLOB NOT NULL,input_witness BLOB NOT NULL,content_witness BLOB NOT NULL) WITHOUT ROWID,STRICT;"))?;
    for &(name, columns) in RELATIONS {
        conn.execute_batch(&sql(&format!(
            "CREATE TABLE IF NOT EXISTS $stage.{name}(
            unit_key BLOB NOT NULL,row_ordinal INTEGER NOT NULL,{columns},
            PRIMARY KEY(unit_key,row_ordinal)) WITHOUT ROWID,STRICT;"
        )))?;
    }
    // SQLite qualifies the index schema but requires an unqualified table
    // name here. Both addresses use the same central schema/prefix constants.
    conn.execute_batch(&format!(
        "CREATE INDEX IF NOT EXISTS {SCHEMA}.{TABLE_PREFIX}exports_endpoint
        ON {TABLE_PREFIX}exports(unit_key,module_path,namespace,name)"
    ))?;
    // Preserve the first-occurrence gap seeks and index the exact producer links.
    for (family, suffix, columns) in [
        ("discovery_gaps", "subject", "gap_kind,subject,row_ordinal"),
        ("gaps", "subject", "gap_kind,subject,row_ordinal"),
        (
            "binding_blocker_origins",
            "blocker",
            "blocker_row_ordinal,gap_id",
        ),
        ("binding_inventory_decisions", "origin", "gap_id"),
    ] {
        conn.execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS {SCHEMA}.{TABLE_PREFIX}{family}_{suffix}
             ON {TABLE_PREFIX}{family}(unit_key,{columns})"
        ))?;
    }
    Ok(())
}

/// Owns the private staging file for a planner replay.
#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) struct PlannerPinStage<'a> {
    conn: &'a Connection,
    _directory: tempfile::TempDir,
}

#[cfg(any(test, feature = "test-support"))]
impl<'a> PlannerPinStage<'a> {
    pub(in crate::analyzer::store) fn prepare(conn: &'a Connection) -> Result<Self> {
        let directory = crate::analyzer::store::private_tempdir(
            &std::env::temp_dir()
                .canonicalize()
                .map_err(StoreError::from)?,
            "bifrost-planner-pin-",
        )
        .map_err(StoreError::from)?;
        // macOS TMPDIR is under /var, a symlink to /private/var. The planner
        // connection opens with SQLITE_OPEN_NOFOLLOW and ATTACH inherits it,
        // so the staging file must be addressed by its canonical spelling
        // (#6778, #4604, #15361).
        let file = directory.path().join("planner-pin-stage.sqlite");
        let path = file
            .to_str()
            .ok_or_else(|| StoreError::new("Rust pin staging path is not UTF-8"))?;
        let attach = format!("ATTACH DATABASE ?1 AS {SCHEMA}");
        // The diagnostic connection can have a read-only main database.
        // Build the schema on a writable scratch connection first.
        {
            let writer = Connection::open_in_memory()?;
            writer.execute(&attach, [path])?;
            create_staging_schema(&writer)?;
        }
        conn.execute(&attach, [path])?;
        Ok(Self {
            conn,
            _directory: directory,
        })
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for PlannerPinStage<'_> {
    fn drop(&mut self) {
        self.conn.flush_prepared_statement_cache();
        if let Err(error) = self
            .conn
            .execute_batch(&format!("DETACH DATABASE {SCHEMA}"))
        {
            eprintln!("failed to detach Rust writer pin staging: {error}");
        }
    }
}

fn clear_unit(conn: &Connection, unit: &[u8; 32]) -> Result<()> {
    for &(name, _) in RELATIONS {
        conn.prepare_cached(&sql(&format!(
            "DELETE FROM $stage.{name} WHERE unit_key=?1"
        )))?
        .execute([unit.as_slice()])?;
    }
    conn.prepare_cached(&sql("DELETE FROM $stage.attempts WHERE unit_key=?1"))?
        .execute([unit.as_slice()])?;
    Ok(())
}
pub(in crate::analyzer::store) fn clear(conn: &Connection) -> Result<()> {
    if storage::owned_path(conn).is_none() {
        return Ok(());
    }
    let mut errors = Vec::new();
    #[cfg(any(test, feature = "test-support"))]
    if let Err(error) = record_temp_footprint(conn, "before-clear") {
        errors.push(error);
    }
    match storage::detach_and_remove(conn) {
        Ok(removed) => {
            #[cfg(any(test, feature = "test-support"))]
            {
                LAST_REMOVED_FILE.with(|path| *path.borrow_mut() = removed.clone());
                if let Err(error) = record_temp_footprint(conn, "after-clear") {
                    errors.push(error);
                }
            }
            crate::profiling::note_with(|| {
                format!("rust_summary.staging_cleanup removed={removed:?} residual_files=0")
            });
        }
        Err(error) => errors.push(error),
    }
    if !errors.is_empty() {
        return Err(StoreError::new(format!("Rust staging cleanup: {errors:?}")));
    }
    Ok(())
}

pub(in crate::analyzer::store) mod walk;

/// Request-owned counters, never retained as a workspace index.
#[derive(Default)]
pub(in crate::analyzer::store) struct StagedMemory {
    // Initialized by the first producer from inside the pool it runs in, so
    // the permit count is the real worker count, not the caller's pool.
    spool_slots: std::sync::OnceLock<std::sync::Arc<owned::Slots>>,
    live_bytes: std::sync::atomic::AtomicUsize,
    live_workers: std::sync::atomic::AtomicUsize,
    peak_bytes: std::sync::atomic::AtomicUsize,
    peak_workers: std::sync::atomic::AtomicUsize,
    owner_accounted_at_charge_max: std::sync::atomic::AtomicU64,
    owner_occupied_at_charge_max: std::sync::atomic::AtomicU64,
    // Per-unit spool cost, kept apart from the writer pass's maintenance.
    spools_created: std::sync::atomic::AtomicU64,
    spools_live: std::sync::atomic::AtomicUsize,
    spools_peak: std::sync::atomic::AtomicUsize,
    spool_statements: std::sync::atomic::AtomicU64,
    spool_rows: std::sync::atomic::AtomicU64,
    spool_logical_bytes: std::sync::atomic::AtomicU64,
    spool_file_bytes: std::sync::atomic::AtomicU64,
    spool_file_bytes_max: std::sync::atomic::AtomicU64,
    spool_oversized_rows: std::sync::atomic::AtomicU64,
    spool_cleanup_failures: std::sync::atomic::AtomicU64,
    #[cfg(any(test, feature = "test-support"))]
    spool_shapes: std::sync::Mutex<std::collections::BTreeMap<String, u64>>,
    #[cfg(any(test, feature = "test-support"))]
    spool_paths: std::sync::Mutex<Vec<std::path::PathBuf>>,
    #[cfg(any(test, feature = "test-support"))]
    spool_units: std::sync::Mutex<Vec<SpoolUnitReport>>,
    // The writer-pass side of the same report: worker derivation and
    // publication statements by shape, excluding spool and debug-only SQL.
    #[cfg(any(test, feature = "test-support"))]
    pass_shapes: std::sync::Mutex<std::collections::BTreeMap<String, u64>>,
}

/// Test hook: a nonzero value replaces the real worker count as the permit
/// count of requests that start afterwards, so a small fixture can produce many
/// more units than permits. Zero restores the actual pool size.
#[cfg(any(test, feature = "test-support"))]
static SPOOL_PERMIT_OVERRIDE: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
impl StagedMemory {
    fn spool_slots(&self) -> std::sync::Arc<owned::Slots> {
        self.spool_slots
            .get_or_init(|| {
                #[cfg(any(test, feature = "test-support"))]
                let forced = SPOOL_PERMIT_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed);
                #[cfg(not(any(test, feature = "test-support")))]
                let forced = 0;
                std::sync::Arc::new(owned::Slots::new(if forced == 0 {
                    rayon::current_num_threads()
                } else {
                    forced
                }))
            })
            .clone()
    }
    /// Charge-time accounting shared by products and spool chunks.
    fn grow(&self, owner: &brokk_bifrost_core::retention_budget::RetentionBudget, bytes: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        let live = self.live_bytes.fetch_add(bytes, Relaxed) + bytes;
        self.peak_bytes.fetch_max(live, Relaxed);
        self.owner_accounted_at_charge_max
            .fetch_max(owner.accounted_bytes(), Relaxed);
        self.owner_occupied_at_charge_max
            .fetch_max(owner.occupied_bytes(), Relaxed);
    }
    fn spool_opened(&self, path: &std::path::Path) {
        use std::sync::atomic::Ordering::Relaxed;
        #[cfg(any(test, feature = "test-support"))]
        self.spool_paths.lock().unwrap().push(path.to_path_buf());
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = path;
        self.spools_created.fetch_add(1, Relaxed);
        let live = self.spools_live.fetch_add(1, Relaxed) + 1;
        self.spools_peak.fetch_max(live, Relaxed);
    }
    /// One counted worker or writer pass statement, named by its first 80 characters.
    #[cfg(any(test, feature = "test-support"))]
    pub(in crate::analyzer::store) fn note_pass_statement(&self, sql: &str) {
        let shape: String = sql
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(80)
            .collect();
        *self.pass_shapes.lock().unwrap().entry(shape).or_default() += 1;
    }
    fn spool_closed(&self) {
        self.spools_live
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
    fn spool_captured(&self, rows: u64, logical_bytes: u64, file_bytes: u64) {
        use std::sync::atomic::Ordering::Relaxed;
        self.spool_rows.fetch_add(rows, Relaxed);
        self.spool_logical_bytes.fetch_add(logical_bytes, Relaxed);
        self.spool_file_bytes.fetch_add(file_bytes, Relaxed);
        self.spool_file_bytes_max.fetch_max(file_bytes, Relaxed);
    }
    fn note_spool_statement(&self, sql: Option<&str>) {
        self.spool_statements
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        #[cfg(any(test, feature = "test-support"))]
        if let Some(sql) = sql {
            *self
                .spool_shapes
                .lock()
                .unwrap()
                .entry(owned::statement_shape(sql))
                .or_default() += 1;
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = sql;
    }
}
impl Drop for StagedMemory {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::Relaxed;
        assert_eq!(self.live_bytes.load(Relaxed), 0);
        assert_eq!(self.live_workers.load(Relaxed), 0);
        assert_eq!(
            self.spools_live.load(Relaxed),
            0,
            "a spool outlived its request"
        );
        crate::profiling::note_with(|| {
            format!(
                "rust_summary.staged_peak bytes={} workers={} owner_accounted_at_charge_max={} owner_occupied_at_charge_max={} spools_created={} spools_peak={} spool_statements={} spool_rows={} spool_logical_bytes={} spool_file_bytes={} spool_file_bytes_max={} spool_oversized_rows={} spool_cleanup_failures={}",
                self.peak_bytes.load(Relaxed),
                self.peak_workers.load(Relaxed),
                self.owner_accounted_at_charge_max.load(Relaxed),
                self.owner_occupied_at_charge_max.load(Relaxed),
                self.spools_created.load(Relaxed),
                self.spools_peak.load(Relaxed),
                self.spool_statements.load(Relaxed),
                self.spool_rows.load(Relaxed),
                self.spool_logical_bytes.load(Relaxed),
                self.spool_file_bytes.load(Relaxed),
                self.spool_file_bytes_max.load(Relaxed),
                self.spool_oversized_rows.load(Relaxed),
                self.spool_cleanup_failures.load(Relaxed)
            )
        });
    }
}
/// Measures owner-wide pressure while this Rust request holds its pass lease.
/// The guard starts before request caches and drops after publication, cleanup
/// and cache release on success, error, cancellation and unwinding. Concurrent
/// work on the same owner is included; this is an interval, not causal tagging.
pub(in crate::analyzer::store) struct RequestPressure {
    owner: brokk_bifrost_core::retention_budget::RetentionBudget,
    snapshot: WorkspaceSnapshotId,
    start: u64,
    memory: std::sync::Arc<StagedMemory>,
    #[cfg(any(test, feature = "test-support"))]
    reports: std::sync::Arc<std::sync::Mutex<Vec<RequestPressureMeasurement>>>,
}
impl RequestPressure {
    pub(in crate::analyzer::store) fn begin(
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
        snapshot: &WorkspaceSnapshotId,
        #[cfg(any(test, feature = "test-support"))] reports: std::sync::Arc<
            std::sync::Mutex<Vec<RequestPressureMeasurement>>,
        >,
    ) -> Self {
        // Drain prior maintenance before the baseline, without collecting or
        // retaining region snapshots. Otherwise deferred earlier evictions
        // could be misattributed to this request.
        owner.run_pending_tasks();
        owner.reset_accounted_peak();
        Self {
            owner: owner.clone(),
            snapshot: snapshot.clone(),
            start: owner.eviction_count(),
            memory: std::sync::Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            reports,
        }
    }
    pub(in crate::analyzer::store) fn memory(&self) -> std::sync::Arc<StagedMemory> {
        self.memory.clone()
    }
}
impl Drop for RequestPressure {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::Relaxed;
        // Include deferred admission/eviction and all later publication work,
        // even when no product ever acquired a staging charge.
        self.owner.run_pending_tasks();
        let end = self.owner.eviction_count();
        let owner_accounted_peak = self.owner.accounted_peak_bytes();
        // Shared required memory is monotonic and has no budget back-pointer.
        // Its final value need not coincide with the accounted peak. Their
        // sum is an upper bound, not an observed occupied high-water mark.
        let final_shared_required = self.owner.process_required_bytes();
        let occupied_upper_bound = owner_accounted_peak.saturating_add(final_shared_required);
        let evictions = end
            .checked_sub(self.start)
            .expect("owner eviction total is monotonic");
        crate::profiling::note_with(|| {
            format!(
                "rust_summary.request_pressure snapshot={:?} owner_evictions_start={} owner_evictions_end={end} owner_evictions_delta={evictions} staged_peak_bytes={} staged_peak_workers={} spools_created={} spools_peak={} spool_statements={} owner_accounted_peak={owner_accounted_peak} final_shared_required={final_shared_required} occupied_upper_bound={occupied_upper_bound} unwinding={}",
                self.snapshot,
                self.start,
                self.memory.peak_bytes.load(Relaxed),
                self.memory.peak_workers.load(Relaxed),
                self.memory.spools_created.load(Relaxed),
                self.memory.spools_peak.load(Relaxed),
                self.memory.spool_statements.load(Relaxed),
                std::thread::panicking()
            )
        });
        #[cfg(any(test, feature = "test-support"))]
        {
            let measurement = RequestPressureMeasurement {
                snapshot: self.snapshot.clone(),
                owner_evictions_start: self.start,
                owner_evictions_end: end,
                owner_evictions_delta: evictions,
                staged_peak_bytes: self.memory.peak_bytes.load(Relaxed),
                spools_created: self.memory.spools_created.load(Relaxed),
                spools_peak: self.memory.spools_peak.load(Relaxed),
                spool_permit_limit: self.memory.spool_slots.get().map(|slots| slots.limit()),
                spool_statements: self.memory.spool_statements.load(Relaxed),
                spool_rows: self.memory.spool_rows.load(Relaxed),
                spool_logical_bytes: self.memory.spool_logical_bytes.load(Relaxed),
                spool_file_bytes: self.memory.spool_file_bytes.load(Relaxed),
                spool_file_bytes_max: self.memory.spool_file_bytes_max.load(Relaxed),
                spool_oversized_rows: self.memory.spool_oversized_rows.load(Relaxed),
                spool_cleanup_failures: self.memory.spool_cleanup_failures.load(Relaxed),
                spool_statement_shapes: self.memory.spool_shapes.lock().unwrap().clone(),
                spool_paths: self.memory.spool_paths.lock().unwrap().clone(),
                spool_units: self.memory.spool_units.lock().unwrap().clone(),
                pass_statement_shapes: self.memory.pass_shapes.lock().unwrap().clone(),
                owner_accounted_peak,
                final_shared_required,
                occupied_upper_bound,
                unwinding: std::thread::panicking(),
            };
            if std::env::var_os("BIFROST_M6_STAGING_CENSUS").is_some() {
                eprintln!("C1 request pressure: {measurement:?}");
            }
            self.reports.lock().unwrap().push(measurement);
        }
    }
}
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub struct RequestPressureMeasurement {
    pub snapshot: WorkspaceSnapshotId,
    pub owner_evictions_start: u64,
    pub owner_evictions_end: u64,
    pub owner_evictions_delta: u64,
    pub staged_peak_bytes: usize,
    /// Per-unit spools, reported apart from the writer pass maintenance and
    /// from live charged resident peaks: files created, the live connection and
    /// file peak, the permit cap, statements by shape, rows, logical payload
    /// bytes and file bytes (sum and largest), oversized rows, cleanup failures.
    pub spools_created: u64,
    pub spools_peak: usize,
    pub spool_permit_limit: Option<usize>,
    pub spool_statements: u64,
    pub spool_rows: u64,
    pub spool_logical_bytes: u64,
    pub spool_file_bytes: u64,
    pub spool_file_bytes_max: u64,
    pub spool_oversized_rows: u64,
    pub spool_cleanup_failures: u64,
    pub spool_statement_shapes: std::collections::BTreeMap<String, u64>,
    /// Every spool file this request created; none may exist after the request.
    pub spool_paths: Vec<std::path::PathBuf>,
    /// One report per spool: rows and payload by family, statements by shape.
    pub spool_units: Vec<SpoolUnitReport>,
    /// Worker derivation and publication statements by shape, to be read next
    /// to `spool_statement_shapes` (see `total_sql_by_shape`).
    pub pass_statement_shapes: std::collections::BTreeMap<String, u64>,
    /// Budget-wide peak; concurrent requests share the high-water interval.
    pub owner_accounted_peak: u64,
    pub final_shared_required: u64,
    /// Accounted peak plus final monotonic shared required memory. These
    /// maxima can occur at different times, so this is an upper bound.
    pub occupied_upper_bound: u64,
    pub unwinding: bool,
}

/// Everything one spool did, recorded when it closed. Statement shapes are
/// exact: setup and teardown are constants, data shapes follow the rows.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub struct SpoolUnitReport {
    pub label: String,
    /// Rows per family, including the digest projections dropped after hashing.
    pub rows: std::collections::BTreeMap<String, i64>,
    /// Text and blob payload bytes per family.
    pub payload: std::collections::BTreeMap<String, u64>,
    /// Topology publication read the spool (the topology was new).
    pub published: bool,
    /// The capture committed. An unsealed spool is an abandoned frontier attempt
    /// (a retry dropped it): it hashed but never staged, published or answered
    /// the inventory check.
    pub sealed: bool,
    pub shapes: std::collections::BTreeMap<String, u64>,
}

#[cfg(any(test, feature = "test-support"))]
impl SpoolUnitReport {
    /// The exact statements this unit must have run, from its row counts alone.
    ///
    /// Capture chunks close at 64 rows or when a chunk's payload reaches 64 KiB.
    /// The byte rule depends on each row's size, which row counts cannot give, so
    /// an exact prediction needs every family to stay under the byte limit; a
    /// family that does not is reported as an error, never approximated.
    pub fn expected_shapes(
        &self,
    ) -> std::result::Result<std::collections::BTreeMap<String, u64>, String> {
        use std::collections::BTreeMap;
        if let Some((family, bytes)) = self
            .payload
            .iter()
            .find(|(_, bytes)| **bytes >= owned::BYTE_LIMIT as u64)
        {
            return Err(format!(
                "{}: family {family} holds {bytes} payload bytes; chunks may close on the byte rule, which row counts cannot predict",
                self.label
            ));
        }
        let mut shapes = BTreeMap::<String, u64>::new();
        let mut add = |shape: String, count: u64| {
            if count > 0 {
                *shapes.entry(shape).or_default() += count;
            }
        };
        let rows = |family: &str| self.rows.get(family).copied().unwrap_or(0);
        // Setup, one capture transaction, the commit that seals it.
        add("pragma".into(), 5);
        add("BEGIN EXCLUSIVE".into(), 1);
        add("COMMIT".into(), 1 + u64::from(self.sealed));
        add("BEGIN".into(), 1);
        for (family, count) in &self.rows {
            if *count == 0 {
                continue;
            }
            add(format!("create {family}"), 1);
            // Whole chunks of 64, then the remainder, each split greedily over
            // the multi-row statement sizes.
            let (full, rest) = (
                (*count / owned::ROW_LIMIT as i64) as u64,
                (*count % owned::ROW_LIMIT as i64) as usize,
            );
            let mut chunks = vec![(owned::ROW_LIMIT, full)];
            chunks.push((rest, 1));
            for (size, times) in chunks {
                let mut left = size;
                for statement_rows in super::super::row_batch::ROWS_PER_STATEMENT {
                    add(
                        format!("insert {family} rows={statement_rows}"),
                        (left / statement_rows) as u64 * times,
                    );
                    left %= statement_rows;
                }
            }
        }
        // Digest hashing. Authority families filter by scope; names also
        // key-match; alternatives and blockers are indexed once.
        for family in [
            "binding_owners",
            "binding_names",
            "binding_alternatives",
            "binding_blockers",
        ] {
            if rows(family) > 0 {
                let keyed = family != "binding_owners";
                add(format!("hash-count {family}"), 3 + u64::from(keyed));
                add(format!("hash-rows {family}"), 1);
                if matches!(family, "binding_alternatives" | "binding_blockers") {
                    add(format!("create-index {family}"), 1);
                }
            }
        }
        if rows("binding_names") > 0 {
            add("binding name coverage".into(), 1);
        }
        for family in [
            "surface_exports",
            "surface_reexports",
            "surface_globs",
            "surface_macro_items",
            "surface_public",
            "surface_provenance",
            "surface_gap_levels",
        ] {
            if rows(family) > 0 {
                add(format!("hash-count {family}"), 2);
                add(format!("hash-rows {family}"), 1);
                add(format!("drop {family}"), 1);
            }
        }
        // The inventory check runs exactly once, while building products.
        if self.sealed && rows("gaps") > 0 {
            add("has_text gaps".into(), 1);
        }
        // Staging visits each staged relation once; publication, only for a new
        // topology, visits its own list, owners twice and enum sources twice.
        for &(family, _) in RELATIONS {
            if self.sealed && rows(family) > 0 {
                add(format!("visit {family}"), 1);
            }
        }
        if self.published {
            for family in [
                "containers",
                "public_module_reachability",
                "container_sources",
                "container_sources",
                "exports",
                "macro_items",
                "decided_item_macros",
                "reexports",
                "glob_reexports",
                "imports",
                "binding_provenance",
                "binding_owners",
                "binding_owners",
                "binding_names",
                "binding_alternatives",
                "binding_blockers",
                "globs",
                "trait_impls",
                "inherent_impls",
                "unresolved_inherent_impls",
                "unresolved_trait_impls",
                "gaps",
            ] {
                if rows(family) > 0 {
                    add(format!("visit {family}"), 1);
                }
            }
        }
        Ok(shapes)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl RequestPressureMeasurement {
    /// Check every spool's statements against `expected_shapes` and the
    /// request total against the per-unit sum. Ok carries the complete
    /// collection for the assertion message; Err names the first difference.
    pub fn check_spool_shapes(&self) -> std::result::Result<String, String> {
        let mut total = 0;
        for unit in &self.spool_units {
            let expected = unit.expected_shapes()?;
            if expected != unit.shapes {
                return Err(format!(
                    "{}: spool statements by shape differ from the row-count prediction\nexpected={expected:#?}\nactual={:#?}\nrows={:?}\npublished={}",
                    unit.label, unit.shapes, unit.rows, unit.published
                ));
            }
            total += unit.shapes.values().sum::<u64>();
        }
        if total != self.spool_statements {
            return Err(format!(
                "per-unit spool statements {total} differ from the request count {}: {:#?}",
                self.spool_statements, self.spool_statement_shapes
            ));
        }
        Ok(format!(
            "spools={} statements={} units={:#?}",
            self.spools_created, self.spool_statements, self.spool_units
        ))
    }

    /// Traced SQL of the request by shape: the statements under the pinned
    /// pass traces (worker derivation, Cargo inputs, topology and reconciliation
    /// publication) as `pass: ...` beside every spool statement as
    /// `spool: ...`. The summary barrier and the final cleanup job are counted
    /// by their own counters, not here; the complete per-statement total across
    /// all connections comes from the SQL profile (`BIFROST_SQL_PROFILE`),
    /// where spool statements carry the `/* spool */` marker.
    pub fn total_sql_by_shape(&self) -> std::collections::BTreeMap<String, u64> {
        self.pass_statement_shapes
            .iter()
            .map(|(shape, count)| (format!("pass: {shape}"), *count))
            .chain(
                self.spool_statement_shapes
                    .iter()
                    .map(|(shape, count)| (format!("spool: {shape}"), *count)),
            )
            .collect()
    }
}

pub(in crate::analyzer::store) struct StagedMemoryLease {
    memory: std::sync::Arc<StagedMemory>,
    bytes: usize,
}
impl Drop for StagedMemoryLease {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::Relaxed;
        self.memory.live_bytes.fetch_sub(self.bytes, Relaxed);
        self.memory.live_workers.fetch_sub(1, Relaxed);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
pub struct StagedMeasurement {
    pub crate_name: String,
    pub target_kind: String,
    pub rows: usize,
    pub bytes: usize,
    pub live_bytes: usize,
    pub live_workers: usize,
    pub owner_accounted_bytes: u64,
    pub owner_occupied_bytes: u64,
    pub owner_capacity_bytes: u64,
    pub owner_evictions_total: u64,
    pub forced_summary_products: bool,
    /// Logical payload bytes captured into this unit's spool.
    pub spool_logical_bytes: u64,
    /// Spool file bytes at seal, apart from live charged resident bytes.
    pub spool_file_bytes: u64,
}
#[cfg(any(test, feature = "test-support"))]
impl super::super::AnalyzerStore {
    /// See `SPOOL_PERMIT_OVERRIDE`; process-wide, so call it before the build.
    pub fn set_rust_spool_permit_limit_for_test(limit: usize) {
        SPOOL_PERMIT_OVERRIDE.store(limit, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn is_rust_staged_file_sql_for_test(sql: &str) -> bool {
        sql.contains(SCHEMA) || sql.starts_with("ATTACH ") || sql.starts_with("DETACH ")
    }
    pub fn rust_staged_file_open_count_for_test(&self) -> u64 {
        self.conn.execute(|conn| {
            cleanup_state(conn)
                .files_created
                .load(std::sync::atomic::Ordering::Relaxed)
        })
    }
    pub fn rust_staged_cleanup_failure_count_for_test(&self) -> u64 {
        self.conn.execute(|conn| cleanup_failure_count(conn))
    }
    pub fn take_rust_staged_request_pressure_for_test(&self) -> Vec<RequestPressureMeasurement> {
        std::mem::take(&mut *self.cache_budget.rust_staged_requests.lock().unwrap())
    }
    /// Take the request reports and require every spool's statements, by shape,
    /// to equal the prediction from its row counts. The complete by-shape
    /// collection is in the panic message; a passing request prints the
    /// request's spool shapes. Returns the reports for further assertions.
    pub fn assert_rust_spool_shapes_for_test(
        &self,
        context: &str,
    ) -> Vec<RequestPressureMeasurement> {
        let requests = self.take_rust_staged_request_pressure_for_test();
        for request in &requests {
            match request.check_spool_shapes() {
                Ok(_) => eprintln!(
                    "{context}: spool statements={} by shape={:?}",
                    request.spool_statements, request.spool_statement_shapes
                ),
                Err(error) => panic!("{context}: {error}"),
            }
        }
        requests
    }
    pub fn take_rust_staged_measurements_for_test(&self) -> Vec<StagedMeasurement> {
        std::mem::take(&mut *self.cache_budget.rust_staged_measurements.lock().unwrap())
    }
    pub fn assert_rust_staged_pass_empty_for_test(&self) {
        self.conn
            .execute(|conn| assert_pass_files_empty_for_test(conn));
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn assert_pass_files_empty_for_test(conn: &Connection) {
    assert!(
        storage::owned_path(conn).is_none(),
        "staging database or failed file removal survived its pass"
    );
    LAST_REMOVED_FILE.with(|removed| {
        if let Some(path) = removed.borrow().as_ref() {
            assert!(
                !path.try_exists().expect("inspect removed staging file"),
                "staging file survived: {}",
                path.display()
            );
        }
    });
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TEMP_PEAK_PAGES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static ATTACHED_PEAK_BYTES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static LAST_REMOVED_FILE: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
    static TEMP_FOOTPRINTS: std::cell::RefCell<Vec<TempFootprint>> = const { std::cell::RefCell::new(Vec::new()) };
}
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct TempFootprint {
    pub phase: &'static str,
    pub temp_store: i64,
    pub compiled_temp_store: String,
    pub page_size: u64,
    pub pages: u64,
    pub peak_pages: u64,
    pub free_pages: u64,
    pub attached_path: Option<std::path::PathBuf>,
    pub attached_pages: u64,
    pub attached_page_size: u64,
    pub attached_peak_bytes: u64,
    pub attached_file_bytes: u64,
    pub removed_file: Option<std::path::PathBuf>,
    pub residual_files: usize,
    pub staged_btree_bytes: u64,
    pub legacy_topology_btree_bytes: u64,
    pub cleanup_failures: u64,
}
#[cfg(any(test, feature = "test-support"))]
fn page_stat(conn: &Connection, schema: &str, stat: &str) -> Result<u64> {
    Ok(conn.query_row(
        &format!("/* debug-only */ PRAGMA {schema}.{stat}"),
        [],
        |row| row.get(0),
    )?)
}
#[cfg(any(test, feature = "test-support"))]
pub(in crate::analyzer::store) fn note_temp_highwater(conn: &Connection) -> Result<()> {
    if std::env::var_os("BIFROST_M6_STAGING_CENSUS").is_none() {
        return Ok(());
    }
    let pages = page_stat(conn, "temp", "page_count")?;
    let page_size = page_stat(conn, "temp", "page_size")?;
    let peak_pages = TEMP_PEAK_PAGES.with(|peak| {
        let next = peak.get().max(pages);
        peak.set(next);
        next
    });
    let attached_bytes = if storage::attached_path(conn).is_some() {
        page_stat(conn, SCHEMA, "page_count")? * page_stat(conn, SCHEMA, "page_size")?
    } else {
        0
    };
    let attached_peak = ATTACHED_PEAK_BYTES.with(|peak| {
        let next = peak.get().max(attached_bytes);
        peak.set(next);
        next
    });
    eprintln!(
        "C1 staging storage: temp_pages={pages} temp_page_size={page_size} temp_peak_pages={peak_pages} temp_peak_bytes={} attached_bytes={attached_bytes} attached_peak_bytes={attached_peak}",
        peak_pages * page_size
    );
    Ok(())
}
#[cfg(any(test, feature = "test-support"))]
fn record_temp_footprint(conn: &Connection, phase: &'static str) -> Result<()> {
    if std::env::var_os("BIFROST_M6_STAGING_CENSUS").is_none() {
        return Ok(());
    }
    note_temp_highwater(conn)?;
    fn family_bytes(conn: &Connection, schema: &str, pattern: &str) -> Result<u64> {
        let names = conn.prepare_cached(&format!("/* debug-only */ SELECT name FROM {schema}.sqlite_schema WHERE type IN ('table','index') AND (name GLOB ?1 OR tbl_name GLOB ?1)"))?
            .query_map([pattern],|row|row.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        let mut bytes = 0;
        for name in names {
            bytes += conn.query_row(&format!("/* debug-only */ SELECT COALESCE(sum(pgsize),0) FROM dbstat('{schema}') WHERE name=?1"),[name],|row|row.get::<_,u64>(0))?;
        }
        Ok(bytes)
    }
    let attached_path = storage::attached_path(conn);
    let attached_pages = if attached_path.is_some() {
        page_stat(conn, SCHEMA, "page_count")?
    } else {
        0
    };
    let attached_page_size = if attached_path.is_some() {
        page_stat(conn, SCHEMA, "page_size")?
    } else {
        0
    };
    let attached_file_bytes = attached_path
        .as_ref()
        .map(|path| std::fs::metadata(path).map(|m| m.len()))
        .transpose()
        .map_err(StoreError::from)?
        .unwrap_or(0);
    let removed_file = if phase == "after-clear" {
        LAST_REMOVED_FILE.with(|path| path.borrow().clone())
    } else {
        None
    };
    let residual_files = removed_file
        .as_ref()
        .map(|path| path.try_exists())
        .transpose()
        .map_err(StoreError::from)?
        .unwrap_or(false) as usize;
    let footprint = TempFootprint {
        phase,
        temp_store: conn.query_row("/* debug-only */ PRAGMA temp_store",[],|row|row.get(0))?,
        compiled_temp_store: conn.query_row("/* debug-only */ SELECT compile_options FROM pragma_compile_options WHERE compile_options GLOB 'TEMP_STORE=*'",[],|row|row.get(0))?,
        page_size: page_stat(conn,"temp","page_size")?,
        pages: page_stat(conn,"temp","page_count")?,
        peak_pages: TEMP_PEAK_PAGES.with(|peak|peak.get()),
        free_pages: page_stat(conn,"temp","freelist_count")?,
        staged_btree_bytes: if attached_path.is_some() {family_bytes(conn,SCHEMA,&format!("{TABLE_PREFIX}*"))?} else {0},
        legacy_topology_btree_bytes: family_bytes(conn,"main","rust_crate_*")?,
        attached_path,attached_pages,attached_page_size,attached_file_bytes,
        attached_peak_bytes: ATTACHED_PEAK_BYTES.with(|peak|peak.get()), removed_file,residual_files,
        cleanup_failures: cleanup_failure_count(conn),
    };
    eprintln!("C1 staging footprint: {footprint:?}");
    TEMP_FOOTPRINTS.with(|out| out.borrow_mut().push(footprint));
    if phase == "after-clear" {
        TEMP_PEAK_PAGES.with(|p| p.set(0));
        ATTACHED_PEAK_BYTES.with(|p| p.set(0));
    }
    Ok(())
}
#[cfg(any(test, feature = "test-support"))]
impl super::super::AnalyzerStore {
    pub fn take_rust_staged_temp_footprints_for_test(&self) -> Vec<TempFootprint> {
        self.conn
            .execute(|_| {
                Ok::<_, super::super::StoreError>(
                    TEMP_FOOTPRINTS.with(|rows| std::mem::take(&mut *rows.borrow_mut())),
                )
            })
            .unwrap()
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static INPUT_ASSEMBLIES: std::cell::RefCell<Vec<String>> = const {std::cell::RefCell::new(Vec::new())};
}
#[cfg(any(test, feature = "test-support"))]
pub(super) fn note_input_assembly(label: &str) {
    if !brokk_bifrost_core::cache_db::sql_profile::DebugOnlySqlScope::is_active() {
        INPUT_ASSEMBLIES.with(|n| n.borrow_mut().push(label.to_owned()));
    }
}

#[cfg(any(test, feature = "test-support"))]
impl super::super::AnalyzerStore {
    pub fn take_rust_staged_input_assemblies_for_test(&self) -> Vec<String> {
        self.conn
            .execute(|_| {
                Ok::<_, super::super::StoreError>(INPUT_ASSEMBLIES.with(|n| n.replace(Vec::new())))
            })
            .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::cache_budget::StoreCacheBudget;
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use rusqlite::types::Value;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: product-only pressure sampling missed late work and inherited earlier request evictions"
    )]
    fn m6_request_pressure_covers_late_work_empty_requests_and_unwinding() {
        let owner = RetentionBudget::for_test_capacity(1_000_000);
        let base = StoreCacheBudget::new(&owner);
        let reports = base.rust_staged_requests.clone();
        let region = owner.region::<u64, String>("pressure-fixture", None);
        drop(region.insert(1, "a".repeat(256)));
        drop(region.insert(2, "b".repeat(256)));
        drop(AllocationCharge::acquire_required(&owner, 2_000_000));
        owner.run_pending_tasks();
        assert_eq!(
            owner.eviction_count(),
            2,
            "prior requests establish a nonzero baseline"
        );
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        drop(region.insert(3, "c".repeat(256)));
        {
            let pressure = RequestPressure::begin(&owner, &snapshot, reports.clone());
            let budget = base.for_rust_request_with_memory(&owner, pressure.memory());
            // Telemetry fixture: pressure accounting needs no spool rows.
            let mut product = RustSummaryStagedProducts {
                crate_name: "late-pressure".into(),
                target_kind: "lib".into(),
                ..Default::default()
            };
            product.charge(&budget, &snapshot, [1; 32], [2; 32], [3; 32]);
            assert_eq!(owner.eviction_count(), 2);
            drop(product);
            // Publication/cleanup can require memory AFTER the last product
            // charge. A per-product sample cannot observe this eviction.
            let _publication_memory = AllocationCharge::acquire_required(&owner, 2_000_000);
        }
        {
            let rows = reports.lock().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(
                (
                    rows[0].owner_evictions_start,
                    rows[0].owner_evictions_end,
                    rows[0].owner_evictions_delta
                ),
                (2, 3, 1)
            );
            assert!(rows[0].staged_peak_bytes > 0);
            assert_eq!(rows[0].owner_accounted_peak, 2_000_000);
            assert!(rows[0].owner_accounted_peak > rows[0].staged_peak_bytes as u64);
            assert!(owner.accounted_bytes() < rows[0].owner_accounted_peak);
        }
        drop(region.insert(4, "d".repeat(256)));
        let cancelled: Result<()> = {
            let pressure = RequestPressure::begin(&owner, &snapshot, reports.clone());
            let _request = base.for_rust_request_with_memory(&owner, pressure.memory());
            let _late_work = AllocationCharge::acquire_required(&owner, 2_000_000);
            Err(StoreError::cancelled("request stopped without products"))
        };
        assert!(cancelled.is_err());
        {
            let pressure = RequestPressure::begin(&owner, &snapshot, reports.clone());
            let _request = base.for_rust_request_with_memory(&owner, pressure.memory());
        }
        drop(region.insert(5, "e".repeat(256)));
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let pressure = RequestPressure::begin(&owner, &snapshot, reports.clone());
            let _request = base.for_rust_request_with_memory(&owner, pressure.memory());
            let _late_work = AllocationCharge::acquire_required(&owner, 2_000_000);
            panic!("request unwound after late work");
        }));
        assert!(panic.is_err());
        let rows = reports.lock().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(
            (
                rows[1].owner_evictions_start,
                rows[1].owner_evictions_end,
                rows[1].owner_evictions_delta,
                rows[1].staged_peak_bytes
            ),
            (3, 4, 1, 0)
        );
        assert_eq!(
            (
                rows[2].owner_evictions_start,
                rows[2].owner_evictions_end,
                rows[2].owner_evictions_delta,
                rows[2].staged_peak_bytes
            ),
            (4, 4, 0, 0)
        );
        assert_eq!(
            (
                rows[3].owner_evictions_start,
                rows[3].owner_evictions_end,
                rows[3].owner_evictions_delta,
                rows[3].staged_peak_bytes
            ),
            (4, 5, 1, 0)
        );
        assert_eq!(rows[1].owner_accounted_peak, 2_000_000);
        assert!(rows[2].owner_accounted_peak < 2_000_000);
        assert_eq!(rows[3].owner_accounted_peak, 2_000_000);
        assert!(rows[3].unwinding);
        // None of these requests produced a spool: no files, no spool SQL.
        for row in rows.iter() {
            assert_eq!(
                (
                    row.spools_created,
                    row.spool_statements,
                    row.spool_units.len()
                ),
                (0, 0, 0),
                "{row:?}"
            );
        }
        assert!(rows[..3].iter().all(|row| !row.unwinding));
        for row in rows.iter() {
            assert_eq!(row.final_shared_required, 0);
            assert_eq!(row.occupied_upper_bound, row.owner_accounted_peak);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: attached staging ignored the cache synchronization policy"
    )]
    fn m6_staged_rows_survive_worker_close_cancelled_publication_and_retry() {
        let owner = RetentionBudget::new(1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let before = owner.accounted_bytes();
        let directory = tempfile::tempdir().unwrap();
        let spool =
            owned::OwnedRows::create_in(directory.path(), &budget, &CancellationToken::default())
                .unwrap();
        let spool_path = spool.path().to_path_buf();
        {
            let worker = Connection::open_in_memory().unwrap();
            worker.execute_batch("CREATE TEMP TABLE worker(source_role TEXT,rel_path TEXT,input_value_kind TEXT,input_value ANY) STRICT;
                INSERT INTO worker VALUES('inactive_source','a.rs','fingerprint',x'000102ff'),
                    ('inactive_source','a.rs','fingerprint',x'000102ff'),
                    ('cargo_config','x','absent',NULL),('own_manifest','Cargo.toml','no_facts_oid','0001');").unwrap();
            let mut statement = worker.prepare("SELECT * FROM worker").unwrap();
            let mut rows = statement.raw_query();
            spool
                .append(
                    "input_files",
                    std::iter::from_fn(|| match rows.next() {
                        Ok(Some(row)) => Some(
                            (0..4)
                                .map(|i| row.get::<_, Value>(i).map_err(StoreError::from))
                                .collect(),
                        ),
                        Ok(None) => None,
                        Err(error) => Some(Err(StoreError::from(error))),
                    }),
                )
                .unwrap();
            drop(rows);
            drop(statement);
            worker
                .execute_batch("DELETE FROM worker; DROP TABLE worker")
                .unwrap();
        }
        spool
            .append(
                "context",
                std::iter::once(Ok(vec![
                    Value::Text("lib".into()),
                    Value::Text("handoff".into()),
                    Value::Text("2021".into()),
                    Value::Text("[]".into()),
                    Value::Integer(1),
                    Value::Text("std".into()),
                    Value::Integer(1),
                    Value::Null,
                    Value::Null,
                    Value::Blob(vec![0; 32]),
                ])),
            )
            .unwrap();
        spool.seal().unwrap();
        let mut product = RustSummaryStagedProducts::with_spool(spool);
        product.crate_name = "handoff".into();
        product.target_kind = "lib".into();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: super::super::super::WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: super::super::super::GenerationId::from_persisted(0),
            revision: 1,
        };
        let charged = product.charge(&budget, &snapshot, [1; 32], [2; 32], [3; 32]);
        assert!(charged > 0);
        assert!(owner.accounted_bytes() >= before + charged as u64);
        let mut writer = Connection::open_in_memory().unwrap();
        let original_temp_store: i64 = writer
            .query_row("PRAGMA temp_store", [], |row| row.get(0))
            .unwrap();
        prepare(&writer).unwrap();
        assert_eq!(
            writer
                .query_row("PRAGMA temp_store", [], |row| row.get::<_, i64>(0))
                .unwrap(),
            original_temp_store
        );
        assert_eq!(
            writer
                .query_row(&format!("PRAGMA {SCHEMA}.synchronous"), [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            if brokk_bifrost_core::cache_db::sqlite_synchronous() == "OFF" {
                0
            } else {
                1
            }
        );
        let pass_path = storage::attached_path(&writer).unwrap();
        let wrong_unit = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            product
                .stage(
                    &writer,
                    &snapshot,
                    &[9; 32],
                    &[2; 32],
                    &[3; 32],
                    &CancellationToken::default(),
                )
                .unwrap();
        }));
        assert!(
            wrong_unit.is_err(),
            "a misrouted product must be rejected before staging"
        );
        let cancellation = CancellationToken::default();
        cancellation.cancel();
        {
            let tx = writer.transaction().unwrap();
            assert!(
                product
                    .stage(&tx, &snapshot, &[1; 32], &[2; 32], &[3; 32], &cancellation)
                    .is_err()
            );
            tx.rollback().unwrap();
        }
        clear(&writer).unwrap();
        assert!(
            !pass_path.try_exists().unwrap(),
            "cancelled pass left its file"
        );
        prepare(&writer).unwrap();
        let pass_path = storage::attached_path(&writer).unwrap();
        for _ in 0..2 {
            let tx = writer.transaction().unwrap();
            product
                .stage(
                    &tx,
                    &snapshot,
                    &[1; 32],
                    &[2; 32],
                    &[3; 32],
                    &CancellationToken::default(),
                )
                .unwrap();
            tx.commit().unwrap();
        }
        clear(&writer).unwrap();
        assert!(storage::attached_path(&writer).is_none());
        assert!(
            !pass_path.try_exists().unwrap(),
            "staging file survived cleanup"
        );
        let invalid = Connection::open_in_memory().unwrap();
        storage::attach(&invalid).unwrap();
        let invalid_path = storage::attached_path(&invalid).unwrap();
        invalid
            .execute_batch(&sql("CREATE VIEW $stage.exports AS SELECT 0"))
            .unwrap();
        assert!(
            prepare(&invalid).is_err(),
            "indexing an invalid view must fail setup"
        );
        assert!(storage::attached_path(&invalid).is_none());
        assert!(
            !invalid_path.try_exists().unwrap(),
            "failed setup left its file"
        );
        drop(product);
        assert!(
            !spool_path.try_exists().unwrap(),
            "the worker spool outlived its product"
        );
        assert_eq!(
            owner.accounted_bytes(),
            before,
            "request charge leaked after publication"
        );
        assert_eq!(
            budget
                .rust_staged_memory
                .live_bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: staging file cleanup failures skipped the remaining Rust TEMP clears"
    )]
    fn m6_staged_cleanup_continues_after_multiple_errors() {
        use rusqlite::hooks::{AuthAction, Authorization};
        let mut conn = Connection::open_in_memory().unwrap();
        super::super::super::unit_summaries::initialize_staging(&conn).unwrap();
        super::super::prepare_feature_stage(&conn, None).unwrap();
        prepare(&conn).unwrap();
        conn.execute_batch(
            "INSERT INTO temp.rust_unit_summary_units(unit_id,crate_key,label,pending)
            VALUES(0,zeroblob(32),'owner',0);
            INSERT INTO temp.rust_unit_feature_selection VALUES(zeroblob(32));
            INSERT INTO temp.rust_unit_summary_carried VALUES(0,1,zeroblob(32),1);
            INSERT INTO temp.unit_summary_work VALUES(0);",
        )
        .unwrap();
        let error = super::super::super::connection_authorizer::with_test_authorizer(
            &mut conn,
            |context| match context.action {
                AuthAction::Detach { .. }
                | AuthAction::Delete {
                    table_name:
                        "rust_unit_feature_selection"
                        | "rust_unit_summary_carried"
                        | "unit_summary_work",
                } => Authorization::Deny,
                _ => Authorization::Allow,
            },
            |conn| {
                super::super::super::unit_summaries::clear_pass(
                    conn,
                    &super::super::RustUnitSummaries,
                )
            },
        )
        .unwrap_err();
        let diagnostic = error.to_string();
        for expected in [
            "Rust staging cleanup",
            "rust_unit_feature_selection",
            "rust_unit_summary_carried",
            "not authorized",
        ] {
            assert!(
                diagnostic.contains(expected),
                "missing {expected:?} cleanup error: {diagnostic}"
            );
        }
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM temp.rust_unit_summary_units",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "later TEMP clears must run after file and feature clear failures"
        );
        for table in ["rust_unit_summary_carried", "unit_summary_work"] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM temp.{table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                1,
                "failed clear must leave {table} for recovery"
            );
        }
        assert!(cleanup_state(&conn).needs_retry());
        let old_path = storage::attached_path(&conn).unwrap();
        // The real new-pass boundary must recover Rust and shared TEMP rows
        // before initialize_staging checks for an unfinished prior pass.
        super::super::prepare_feature_stage(&conn, None).unwrap();
        super::super::super::unit_summaries::initialize_staging(&conn).unwrap();
        assert!(!cleanup_state(&conn).needs_retry());
        for table in ["rust_unit_summary_carried", "unit_summary_work"] {
            assert_eq!(
                conn.query_row(&format!("SELECT count(*) FROM temp.{table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                0,
                "new pass consumed stale {table}"
            );
        }
        assert!(
            !old_path.try_exists().unwrap(),
            "new pass must discard failed prior cleanup"
        );
        assert!(
            storage::attached_path(&conn).is_none(),
            "inventory setup must remain file-free"
        );
        super::super::stage_inventory(
            &conn,
            &[super::super::SummaryInventoryUnit {
                key: [0; 32],
                label: "owner".into(),
                topology_id: None,
                selected_digest: None,
                inventory_complete: true,
                pending: true,
                dependencies: Vec::new(),
            }],
            &[0],
        )
        .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM temp.rust_unit_summary_units",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        super::super::super::unit_summaries::clear_pass(&conn, &super::super::RustUnitSummaries)
            .unwrap();
        assert!(storage::attached_path(&conn).is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11173: caller-thread cleanup reporting was invisible to the writer's census metric"
    )]
    fn m6_cleanup_failure_metric_follows_the_writer_across_threads() {
        use rusqlite::hooks::{AuthAction, Authorization};
        let root = tempfile::tempdir().unwrap();
        let store =
            super::super::super::AnalyzerStore::open_persistent(&root.path().join("store.sqlite"))
                .unwrap();
        let other = super::super::super::AnalyzerStore::open_ephemeral().unwrap();
        let (error, state, writer_thread) = store.conn.execute(|conn| {
            super::super::super::unit_summaries::initialize_staging(conn).unwrap();
            super::super::prepare_feature_stage(conn, None).unwrap();
            prepare(conn).unwrap();
            let error = super::super::super::connection_authorizer::with_test_authorizer(
                conn,
                |context| match context.action {
                    AuthAction::Detach { .. } => Authorization::Deny,
                    _ => Authorization::Allow,
                },
                |conn| {
                    super::super::super::unit_summaries::clear_pass(
                        conn,
                        &super::super::RustUnitSummaries,
                    )
                },
            )
            .unwrap_err();
            (error, cleanup_state(conn), std::thread::current().id())
        });
        assert_ne!(
            writer_thread,
            std::thread::current().id(),
            "regression must cross the writer boundary"
        );
        assert_eq!(store.rust_staged_cleanup_failure_count_for_test(), 0);
        report_cleanup_error(&error, &state);
        assert_eq!(store.rust_staged_cleanup_failure_count_for_test(), 1);
        assert_eq!(
            other.rust_staged_cleanup_failure_count_for_test(),
            0,
            "unrelated stores must remain isolated"
        );
        store.conn.execute(|conn| {
            super::super::prepare_feature_stage(conn, None).unwrap();
            super::super::super::unit_summaries::clear_pass(conn, &super::super::RustUnitSummaries)
                .unwrap();
        });
        assert_eq!(
            store.rust_staged_cleanup_failure_count_for_test(),
            1,
            "successful recovery must retain failure evidence"
        );
        let weak = std::sync::Arc::downgrade(&state);
        drop(state);
        drop(store);
        assert!(
            weak.upgrade().is_none(),
            "closed writers must release diagnostic state"
        );
    }
}
