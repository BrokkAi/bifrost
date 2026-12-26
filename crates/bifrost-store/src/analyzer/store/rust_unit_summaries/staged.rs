//! Attempt-owned surface outputs. No worker TEMP relation crosses connections.
//! OWN coordinates stay dense and structured until the M3 publication cutover.
use super::super::{Result, StoreError, WorkspaceSnapshotId};
use crate::CancellationToken;
use brokk_bifrost_core::allocation_size::allocation_size;
use brokk_bifrost_core::retention_budget::AllocationCharge;
use rusqlite::{Connection, ToSql, params};

// All staging SQL uses this address. Changing the storage schema or table
// prefix must not require editing individual family writers or test oracles.
pub(in crate::analyzer::store) const SCHEMA: &str = "rust_summary_staging";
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
    deferred_snapshots: std::sync::Mutex<Vec<UnitStageSnapshot>>,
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
    let state = cleanup_states().lock().unwrap().remove(&tag);
    drop(state);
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
// Writer scratch for the binding-authority and inventory publication. Unlike the families above, the spool
// never fills these: the summary writer derives them from the staged gaps and
// decisions of one unit, reads them back inside the same writer step, and deletes them
// after use. They live in the pass file, not in TEMP, so their pages are reclaimed
// with the pass and never raise the long-lived writer connection's memory. Each table
// is keyed by the unit, so clear_unit reclaims a failed attempt's rows.
const WRITER_SCRATCH: &[(&str, &str)] = &[
    (
        "inventory_mirror",
        "unit_key BLOB NOT NULL,gap_kind TEXT NOT NULL,subject TEXT NOT NULL,detail TEXT NOT NULL,
         element_ordinal INTEGER NOT NULL,
         PRIMARY KEY(unit_key,gap_kind,subject,detail,element_ordinal)",
    ),
    (
        "inventory_mirror_ranked",
        "unit_key BLOB NOT NULL,gap_kind TEXT NOT NULL,subject TEXT NOT NULL,detail TEXT NOT NULL,
         equal_ordinal INTEGER NOT NULL,element_ordinal INTEGER NOT NULL,
         PRIMARY KEY(unit_key,gap_kind,subject,detail,equal_ordinal)",
    ),
    (
        "alternative_targets",
        "unit_key BLOB NOT NULL,declaration_blob_id INTEGER NOT NULL,
         target_module_path TEXT NOT NULL,is_direct INTEGER NOT NULL CHECK(is_direct IN (0,1)),
         namespace TEXT NOT NULL,target_name TEXT NOT NULL,declaration_site INTEGER NOT NULL,
         member_ordinal INTEGER,member_matches INTEGER NOT NULL,
         PRIMARY KEY(unit_key,declaration_blob_id,target_module_path,is_direct,namespace,
                     target_name,declaration_site)",
    ),
    (
        "inventory_decision_ids",
        "unit_key BLOB NOT NULL,gap_id INTEGER NOT NULL,decision_id INTEGER NOT NULL,
         element_ordinal INTEGER NOT NULL,
         PRIMARY KEY(unit_key,gap_id)",
    ),
];

pub(in crate::analyzer::store) const RELATIONS: &[(&str, &str)] = &[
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
        "subject_declaration_blob_id INTEGER, subject_declaration_site INTEGER, subject_rel_path TEXT, trait_declaration_blob_id INTEGER, trait_declaration_site INTEGER, trait_rel_path TEXT, impl_blob_id INTEGER, impl_site INTEGER, impl_rel_path TEXT, impl_declaration_id INTEGER, subject_declaring_crate_key BLOB, subject_declaring_module_path TEXT, subject_declaring_name TEXT, trait_declaring_crate_key BLOB, trait_declaring_module_path TEXT, trait_declaring_name TEXT, owner_module_path TEXT",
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
        "target_kind TEXT, crate_name TEXT, edition TEXT, cfg_atoms TEXT, inventory_complete INTEGER, prelude TEXT, broad_complete INTEGER, manifest_version INTEGER, manifest_bytes BLOB, public_surface_digest BLOB, extern_prelude_open INTEGER, broad_partial_scope TEXT, workspace_root_dir TEXT",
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

#[cfg(any(test, feature = "test-support"))]
pub(super) mod poison {
    use super::Connection;
    use brokk_bifrost_core::attribution::ConnectionTag;
    use brokk_bifrost_core::cache_db::sql_profile;
    use std::sync::{Mutex, OnceLock};

    fn poison_tests() -> &'static Mutex<
        std::collections::HashMap<ConnectionTag, std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    > {
        static TESTS: OnceLock<
            Mutex<
                std::collections::HashMap<
                    ConnectionTag,
                    std::sync::Arc<std::sync::atomic::AtomicUsize>,
                >,
            >,
        > = OnceLock::new();
        TESTS.get_or_init(Mutex::default)
    }

    pub struct ForeignGapPoisonGuard {
        tag: ConnectionTag,
        count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        _listener: sql_profile::ListenerGuard,
    }
    impl ForeignGapPoisonGuard {
        pub(in crate::analyzer::store) fn enable(conn: &Connection) -> Self {
            let listener = sql_profile::attach_listener(conn, std::sync::Arc::new(|_| {}));
            let tag = sql_profile::connection_tag(conn).expect("registered writer connection");
            let count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            assert!(
                poison_tests()
                    .lock()
                    .unwrap()
                    .insert(tag, count.clone())
                    .is_none()
            );
            Self {
                tag,
                count,
                _listener: listener,
            }
        }
        pub fn count(&self) -> usize {
            self.count.load(std::sync::atomic::Ordering::Relaxed)
        }
    }
    impl Drop for ForeignGapPoisonGuard {
        fn drop(&mut self) {
            poison_tests().lock().unwrap().remove(&self.tag);
        }
    }
    pub(in crate::analyzer::store) fn poison_test_counter(
        conn: &Connection,
    ) -> Option<std::sync::Arc<std::sync::atomic::AtomicUsize>> {
        sql_profile::connection_tag(conn)
            .and_then(|tag| poison_tests().lock().unwrap().get(&tag).cloned())
    }
}

// Spool-only families never reach the staging file: topology publication reads
// them back from the worker's spool. Digest inputs are declared where they are
// captured. Names are engine constants, never source identifiers.
pub(in crate::analyzer::store) const SPOOL_ONLY: &[(&str, &str)] = &[
    (
        "public_module_reachability",
        "target_crate_key BLOB, target_module_path TEXT",
    ),
    (
        "summary_propagated_gaps",
        "gap_kind TEXT, subject TEXT, detail BLOB",
    ),
    (
        "summary_reexports",
        "module_path TEXT, namespace TEXT, name TEXT, identity_id INTEGER, visibility TEXT, origin TEXT, restricted_module_path TEXT, dependency_ordinal INTEGER, target_unit_key BLOB, alias_identity_id INTEGER, target_module_path TEXT, target_name TEXT, declaration_kind TEXT, occurrences INTEGER",
    ),
    (
        "summary_identities",
        "namespace TEXT,name TEXT,identity_id INTEGER",
    ),
    (
        "summary_glob_imports",
        "member_ordinal INTEGER,source_import_id INTEGER,route_ordinal INTEGER,module_path TEXT,binder_scope INTEGER,target_unit_key BLOB,dependency_ordinal INTEGER,target_module_path TEXT",
    ),
    (
        "summary_trait_endpoints",
        "member_ordinal INTEGER, owner_module_path TEXT, relation_key INTEGER, endpoint_role TEXT, endpoint_state TEXT, impl_site INTEGER, impl_declaration_id INTEGER, target_unit_key BLOB, target_module_path TEXT, target_identity_id INTEGER, local_target_member_ordinal INTEGER, dependency_ordinal INTEGER, unresolved_spelling TEXT, unresolved_reason TEXT, ignore_conflict INTEGER",
    ),
    (
        "summary_effective_bindings",
        "member_ordinal INTEGER,module_path TEXT,binder_scope INTEGER,name TEXT,namespace TEXT,visibility_kind TEXT,visibility_crate_root TEXT,visibility_module_path TEXT,target_unit_key BLOB,target_identity_id INTEGER,target_module_path TEXT,target_name TEXT,route_ordinal INTEGER,source_import_id INTEGER,source_import_ordinal INTEGER",
    ),
    (
        "summary_binding_provenance",
        "member_ordinal INTEGER,import_id INTEGER,import_ordinal INTEGER,route_ordinal INTEGER,target_unit_key BLOB,target_module_path TEXT,target_name TEXT,namespace TEXT,target_identity_id INTEGER",
    ),
    (
        "summary_binding_completeness",
        "member_ordinal INTEGER,complete INTEGER,gap_kind TEXT,gap_subject TEXT",
    ),
];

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

    /// Summary derivation owns a second spool, separate from the topology
    /// worker's already sealed handoff. The spool charges its pager and row
    /// chunks; this charge covers the fixed product state.
    pub(super) fn charge_summary_derivation(
        &mut self,
        budget: &super::super::cache_budget::StoreCacheBudget,
    ) {
        assert!(
            !self.charge.is_charged(),
            "staged products are charged once"
        );
        self.charge =
            AllocationCharge::acquire_required(&budget.owner, std::mem::size_of::<Self>());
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

/// Output of the summary derive stage. Do not create a file, take a topology
/// permit, or charge a pager until a writer row actually exists.
pub(super) struct SummarySpool<'a> {
    source: &'a Connection,
    budget: &'a super::super::cache_budget::StoreCacheBudget,
    cancellation: &'a crate::CancellationToken,
    #[cfg(any(test, feature = "test-support"))]
    label: &'a str,
    spool: Option<owned::OwnedRows>,
}

impl<'a> SummarySpool<'a> {
    pub(super) fn new(
        source: &'a Connection,
        budget: &'a super::super::cache_budget::StoreCacheBudget,
        cancellation: &'a crate::CancellationToken,
        label: &'a str,
    ) -> Self {
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = label;
        Self {
            source,
            budget,
            cancellation,
            #[cfg(any(test, feature = "test-support"))]
            label,
            spool: None,
        }
    }

    pub(super) fn append(
        &mut self,
        family: &'static str,
        rows: impl IntoIterator<Item = Result<Vec<rusqlite::types::Value>>>,
    ) -> Result<()> {
        let mut rows = rows.into_iter();
        let Some(first) = rows.next() else {
            return Ok(());
        };
        let first = first?;
        if self.spool.is_none() {
            let spool =
                owned::OwnedRows::create_for_summary(self.source, self.budget, self.cancellation)?;
            #[cfg(any(test, feature = "test-support"))]
            spool.set_label(format!("summary derive {}", self.label));
            self.spool = Some(spool);
        }
        self.spool
            .as_ref()
            .expect("a first row creates the summary spool")
            .append(family, std::iter::once(Ok(first)).chain(rows))
    }

    pub(super) fn finish(self) -> Result<Option<RustSummaryStagedProducts>> {
        let Some(spool) = self.spool else {
            return Ok(None);
        };
        spool.seal()?;
        let mut products = RustSummaryStagedProducts::with_spool(spool);
        products.charge_summary_derivation(self.budget);
        Ok(Some(products))
    }

    pub(super) fn visit_pending(
        &self,
        family: &'static str,
        refs_per_row: usize,
        visitor: impl FnMut(&[Vec<rusqlite::types::Value>], usize) -> Result<()>,
    ) -> Result<()> {
        if let Some(spool) = &self.spool {
            spool.visit_pending(family, refs_per_row, visitor)?;
        }
        Ok(())
    }
}

const SELECTED_SQL: &str = "SELECT EXISTS(SELECT 1 FROM $stage.attempts staged
             JOIN temp.rust_unit_summary_units selected ON selected.crate_key=staged.unit_key
               AND selected.content_witness=staged.content_witness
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
    create_staging_schema_in(conn, SCHEMA)
}

fn create_staging_schema_in(conn: &Connection, schema: &str) -> Result<()> {
    let render =
        |template: &str| sql(template).replace(&format!("{SCHEMA}."), &format!("{schema}."));
    conn.execute_batch(&render("CREATE TABLE IF NOT EXISTS $stage.attempts(
        unit_key BLOB PRIMARY KEY,workspace_id TEXT NOT NULL,generation INTEGER NOT NULL,revision INTEGER NOT NULL,
        producer BLOB NOT NULL,input_witness BLOB NOT NULL,content_witness BLOB NOT NULL) WITHOUT ROWID,STRICT;"))?;
    for &(name, columns) in RELATIONS {
        conn.execute_batch(&render(&format!(
            "CREATE TABLE IF NOT EXISTS $stage.{name}(
            unit_key BLOB NOT NULL,row_ordinal INTEGER NOT NULL,{columns},
            PRIMARY KEY(unit_key,row_ordinal)) WITHOUT ROWID,STRICT;"
        )))?;
    }
    for &(name, columns) in WRITER_SCRATCH {
        conn.execute_batch(&render(&format!(
            "CREATE TABLE IF NOT EXISTS $stage.{name}({columns}) WITHOUT ROWID,STRICT;"
        )))?;
    }
    // SQLite qualifies the index schema but requires an unqualified table
    // name here. Both addresses use the same central schema/prefix constants.
    conn.execute_batch(&format!(
        "CREATE INDEX IF NOT EXISTS {schema}.{TABLE_PREFIX}exports_endpoint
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
            "CREATE INDEX IF NOT EXISTS {schema}.{TABLE_PREFIX}{family}_{suffix}
             ON {TABLE_PREFIX}{family}(unit_key,{columns})"
        ))?;
    }
    Ok(())
}

/// One unit's immutable stage-shaped input. The lease prevents reclamation
/// while the snapshot is between its writer and worker connections.
pub(in crate::analyzer::store) struct UnitStageSnapshot {
    path: std::path::PathBuf,
    lease: Option<brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock>,
    bytes: usize,
    charge: Option<AllocationCharge>,
    cancellation: CancellationToken,
    #[cfg(any(test, feature = "test-support"))]
    oracle_seals: Option<Vec<[u8; 32]>>,
}

#[cfg(any(test, feature = "test-support"))]
fn stage_reservations()
-> &'static std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, usize>> {
    static COUNTS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, usize>>,
    > = std::sync::OnceLock::new();
    COUNTS.get_or_init(Default::default)
}

#[cfg(any(test, feature = "test-support"))]
fn reservation_path(path: &std::path::Path) -> std::path::PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn stage_reservations_for_test(path: &std::path::Path) -> usize {
    stage_reservations()
        .lock()
        .unwrap()
        .get(&reservation_path(path))
        .copied()
        .unwrap_or(0)
}

impl UnitStageSnapshot {
    #[cfg(test)]
    pub(in crate::analyzer::store) fn test_path(&self) -> &std::path::Path {
        &self.path
    }
    /// Materialize a sealed topology spool directly into a private, indexed
    /// stage file. The caller drops the products after this returns, releasing
    /// the topology spool permit before returning the worker result.
    #[cfg(test)]
    pub(in crate::analyzer::store) fn from_owned_rows(
        source: &Connection,
        products: &RustSummaryStagedProducts,
        budget: &super::super::cache_budget::StoreCacheBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        let mut snapshot = Self::reserve_empty(source, budget, cancellation)?;
        snapshot.populate_from_owned_rows(products, budget, cancellation)?;
        Ok(snapshot)
    }

    /// Reserve a leased empty staging file once the worker knows it must emit
    /// staged products.
    pub(in crate::analyzer::store) fn reserve_empty(
        source: &Connection,
        budget: &super::super::cache_budget::StoreCacheBudget,
        cancellation: &CancellationToken,
    ) -> Result<Self> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(path) = super::super::reader_source_path(source) {
            *stage_reservations()
                .lock()
                .unwrap()
                .entry(reservation_path(&path))
                .or_default() += 1;
        }
        let _cancellation = storage::CancellationScope::enter(cancellation);
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust summary snapshot cancelled"));
        }
        let directory = storage::directory(source)?.canonicalize()?;
        let path = directory.join(format!("summary-stage-{}.sqlite", uuid::Uuid::new_v4()));
        let lease = {
            let _ownership = storage::coordinate(&directory)?;
            brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::try_acquire(
                &path,
                "Rust summary unit snapshot",
            )
            .map_err(StoreError::new)?
            .ok_or_else(|| StoreError::new("Rust summary snapshot lease is busy"))?
        };
        let mut snapshot = Self {
            path,
            lease: Some(lease),
            bytes: 0,
            charge: None,
            cancellation: cancellation.clone(),
            #[cfg(any(test, feature = "test-support"))]
            oracle_seals: None,
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(&snapshot.path)?);
        snapshot.charge = Some(AllocationCharge::acquire_required(
            &budget.owner,
            snapshot.resident_bytes(),
        ));
        Ok(snapshot)
    }

    /// Populate a reserved file through a separate connection, while its
    /// worker keeps the already attached stage untouched.
    pub(in crate::analyzer::store) fn populate_from_owned_rows(
        &mut self,
        products: &RustSummaryStagedProducts,
        budget: &super::super::cache_budget::StoreCacheBudget,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let _cancellation = storage::CancellationScope::enter(cancellation);
        let witness = products
            .witness
            .as_ref()
            .expect("a staged product has an attempt witness");
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust summary snapshot cancelled"));
        }
        let registration = brokk_bifrost_core::cache_db::open_owned_sqlite(
            &self.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        registration
            .close()
            .map_err(|(_, error)| StoreError::from(error))?;
        {
            let _pager = owned::ResidentCharge::acquire(budget, owned::PAGER_BYTES);
            let conn = Connection::open_in_memory()?;
            let path = self
                .path
                .to_str()
                .ok_or_else(|| StoreError::new("Rust summary snapshot path is not UTF-8"))?;
            conn.execute("ATTACH DATABASE ?1 AS rust_summary_staging", [path])?;
            conn.execute_batch("PRAGMA rust_summary_staging.cache_size=-1024")?;
            conn.execute_batch("BEGIN IMMEDIATE")?;
            create_staging_schema(&conn)?;
            products.stage(
                &conn,
                &witness.snapshot,
                &witness.unit,
                &witness.input,
                &witness.content,
                cancellation,
            )?;
            conn.execute_batch("COMMIT")?;
            conn.flush_prepared_statement_cache();
            conn.execute_batch("DETACH DATABASE rust_summary_staging")?;
        }
        self.bytes = usize::try_from(std::fs::metadata(&self.path)?.len()).unwrap_or(usize::MAX);
        Ok(())
    }

    pub(in crate::analyzer::store) fn copy_unit_from_staging(
        conn: &Connection,
        unit: &[u8; 32],
    ) -> Result<Self> {
        let cancellation = storage::cancellation();
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust summary snapshot cancelled"));
        }
        if !conn.is_autocommit() {
            return Err(StoreError::new("Rust summary snapshot requires autocommit"));
        }
        let directory = storage::directory(conn)?.canonicalize()?;
        let path = directory.join(format!("summary-stage-{}.sqlite", uuid::Uuid::new_v4()));
        let lease = {
            let _ownership = storage::coordinate(&directory)?;
            brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::try_acquire(
                &path,
                "Rust summary unit snapshot",
            )
            .map_err(StoreError::new)?
            .ok_or_else(|| StoreError::new("Rust summary snapshot lease is busy"))?
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(&path)?);
        let mut snapshot = Self {
            path,
            lease: Some(lease),
            bytes: 0,
            charge: None,
            cancellation: cancellation.clone(),
            #[cfg(any(test, feature = "test-support"))]
            oracle_seals: None,
        };
        let registration = brokk_bifrost_core::cache_db::open_owned_sqlite(
            &snapshot.path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        registration
            .close()
            .map_err(|(_, error)| StoreError::from(error))?;
        let path = snapshot
            .path
            .to_str()
            .ok_or_else(|| StoreError::new("Rust summary snapshot path is not UTF-8"))?;
        conn.execute("ATTACH DATABASE ?1 AS rust_unit_stage_snapshot", [path])?;
        let result = (|| -> Result<()> {
            conn.execute_batch("BEGIN IMMEDIATE")?;
            create_staging_schema_in(conn, "rust_unit_stage_snapshot")?;
            for name in std::iter::once("attempts")
                .chain(RELATIONS.iter().map(|(name, _)| *name))
                .chain(WRITER_SCRATCH.iter().map(|(name, _)| *name))
            {
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("Rust summary snapshot cancelled"));
                }
                conn.execute(&format!("INSERT INTO rust_unit_stage_snapshot.{TABLE_PREFIX}{name} SELECT * FROM {SCHEMA}.{TABLE_PREFIX}{name} WHERE unit_key=?1"), [unit.as_slice()])?;
            }
            conn.execute_batch("COMMIT")?;
            Ok(())
        })();
        let rollback = if conn.is_autocommit() {
            Ok(())
        } else {
            conn.execute_batch("ROLLBACK")
        };
        conn.flush_prepared_statement_cache();
        let detach = conn.execute_batch("DETACH DATABASE rust_unit_stage_snapshot");
        if let Err(detach_error) = detach {
            // Keep the file lease until the writer connection closes; an
            // attached SQLite database must never be unlinked underneath it.
            cleanup_state(conn)
                .deferred_snapshots
                .lock()
                .unwrap()
                .push(snapshot);
            return Err(StoreError::new(format!(
                "snapshot result: {result:?}; rollback: {rollback:?}; detach: {detach_error}"
            )));
        }
        rollback?;
        result?;
        snapshot.bytes =
            usize::try_from(std::fs::metadata(&snapshot.path)?.len()).unwrap_or(usize::MAX);
        Ok(snapshot)
    }

    /// Copy a single unit into the writer's existing pass stage in bounded
    /// chunks. The snapshot stays independently read-only throughout the copy.
    pub(in crate::analyzer::store) fn copy_unit_into_staging(
        &self,
        writer: &Connection,
        unit: &[u8; 32],
        budget: &super::super::cache_budget::StoreCacheBudget,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let _cancellation = storage::CancellationScope::enter(cancellation);
        use rusqlite::types::Value;
        let uri = super::super::unit_summaries::readonly_sqlite_uri(&self.path)?;
        let _pager = owned::ResidentCharge::acquire(budget, owned::PAGER_BYTES);
        let reader = Connection::open_with_flags(
            uri,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )?;
        reader.execute_batch("PRAGMA main.cache_size=-1024")?;
        if !reader.is_readonly("main")? {
            return Err(StoreError::new("Rust summary snapshot is not read-only"));
        }
        clear_unit(writer, unit)?;
        for (index, (name, arity)) in std::iter::once(("attempts", 7))
            .chain(
                RELATIONS
                    .iter()
                    .map(|(name, columns)| (*name, columns.split(',').count() + 2)),
            )
            .enumerate()
        {
            #[cfg(not(any(test, feature = "test-support")))]
            let _ = index;
            let order = if name == "attempts" {
                "unit_key"
            } else {
                "row_ordinal"
            };
            let mut statement = reader.prepare_cached(&format!(
                "SELECT * FROM main.{TABLE_PREFIX}{name} WHERE unit_key=?1 ORDER BY {order}"
            ))?;
            let mut rows = statement.query([unit.as_slice()])?;
            let prefix = sql(&format!("INSERT INTO $stage.{name} VALUES"));
            let row_sql = format!("({})", vec!["?"; arity].join(","));
            let mut charges = owned::FillCharges::new(budget);
            loop {
                if cancellation.is_cancelled() {
                    return Err(StoreError::cancelled("Rust staged publication cancelled"));
                }
                let mut chunk: Vec<Vec<Value>> = Vec::with_capacity(owned::ROW_LIMIT);
                let mut variable = 0usize;
                while chunk.len() < owned::ROW_LIMIT && variable < owned::BYTE_LIMIT {
                    let Some(row) = rows.next()? else { break };
                    let row = (0..arity)
                        .map(|index| row.get(index))
                        .collect::<rusqlite::Result<Vec<Value>>>()?;
                    charges.row(&row);
                    variable += owned::payload(&row);
                    chunk.push(row);
                }
                if chunk.is_empty() {
                    break;
                }
                let _bindings = owned::ResidentCharge::acquire(
                    budget,
                    allocation_size(chunk.len() * arity * std::mem::size_of::<&dyn ToSql>())
                        + 2 * variable,
                );
                let values: Vec<&dyn ToSql> = chunk
                    .iter()
                    .flatten()
                    .map(|value| value as &dyn ToSql)
                    .collect();
                if !super::super::row_batch::insert_rows(
                    writer,
                    &prefix,
                    &row_sql,
                    arity,
                    &values,
                    cancellation,
                )? {
                    return Err(StoreError::cancelled("Rust staged publication cancelled"));
                }
                drop(values);
                drop(chunk);
                charges.rows_released();
            }
        }
        Ok(())
    }

    fn resident_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.path.capacity())
            .saturating_add(self.path.as_os_str().len())
    }

    pub(in crate::analyzer::store) fn bytes(&self) -> usize {
        self.bytes.saturating_add(self.resident_bytes())
    }

    pub(in crate::analyzer::store) fn unaccounted_bytes(&self) -> usize {
        if self.charge.is_some() {
            self.bytes
        } else {
            self.bytes()
        }
    }

    pub(in crate::analyzer::store) fn attach_readonly(&self, conn: &Connection) -> Result<()> {
        if !conn.is_autocommit() {
            return Err(StoreError::new(
                "Rust summary snapshot attach requires autocommit",
            ));
        }
        self.attach_readonly_inner(conn)
    }

    // Main opens as a raw path without SQLITE_OPEN_URI; URI ATTACH relies on bundled SQLITE_USE_URI, pinned by the gate test.
    pub(in crate::analyzer::store) fn attach_empty_readonly_in_read_tx(
        &self,
        conn: &Connection,
    ) -> Result<()> {
        if conn.is_autocommit() || !conn.is_readonly("main")? || self.bytes != 0 {
            return Err(StoreError::new(
                "Rust empty snapshot requires a read transaction",
            ));
        }
        self.attach_readonly_inner(conn)?;
        if conn.transaction_state(Some(SCHEMA))? != rusqlite::TransactionState::None {
            return Err(StoreError::new(
                "Rust empty snapshot already has a transaction",
            ));
        }
        Ok(())
    }

    fn attach_readonly_inner(&self, conn: &Connection) -> Result<()> {
        let uri = super::super::unit_summaries::readonly_sqlite_uri(&self.path)?;
        conn.execute("ATTACH DATABASE ?1 AS rust_summary_staging", [uri])?;
        if !conn.is_readonly(SCHEMA)? {
            return Err(StoreError::new("Rust summary snapshot is not read-only"));
        }
        Ok(())
    }
}

impl Drop for UnitStageSnapshot {
    fn drop(&mut self) {
        let Some(directory) = self.path.parent() else {
            return;
        };
        let _cancellation = storage::CancellationScope::enter(&self.cancellation);
        let result = (|| -> Result<()> {
            let _ownership = storage::coordinate(directory)?;
            storage::remove_files(&self.path)?;
            drop(self.lease.take());
            storage::remove_snapshot_lock_files(&self.path)?;
            Ok(())
        })();
        if let Err(error) = result {
            eprintln!("Rust summary snapshot cleanup failed: {error}");
        }
    }
}

pub(super) fn cancellation() -> crate::CancellationToken {
    storage::cancellation()
}

pub(in crate::analyzer::store) fn detach_readonly_stage(conn: &Connection) -> Result<()> {
    conn.flush_prepared_statement_cache();
    conn.execute_batch("DETACH DATABASE rust_summary_staging")?;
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
    for &(name, _) in WRITER_SCRATCH {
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

/// Evidence held until the wave's summary publication transaction.
pub(in crate::analyzer::store) enum PendingFrontier {
    Produced(PendingProducedFrontier),
    Global {
        raw_input: [u8; 32],
        content_key: super::super::rust_crates::derivation::TopologyDigest,
        frontier_id: i64,
        reads: Vec<super::super::rust_crates::derivation::TopologyRead>,
        candidate: Box<super::super::rust_frontier_evidence::FrontierCandidate>,
        _map_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    },
}

/// One wave's producer proof, kept charged until summary publication or refusal.
pub(in crate::analyzer::store) struct PendingProducedFrontier {
    pub raw_input: [u8; 32],
    pub content_key: super::super::rust_crates::derivation::TopologyDigest,
    pub reads: Vec<super::super::rust_crates::derivation::TopologyRead>,
    pub witnesses: Vec<super::super::rust_crates::derivation::foreign_capture::WitnessEvidence>,
    pub _witness_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    pub _reads_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

/// The wave owns all unfinished proofs, including on cancellation and unwind.
pub(in crate::analyzer::store) struct FrontierWave(std::sync::Arc<StagedMemory>);
impl Drop for FrontierWave {
    fn drop(&mut self) {
        drop(std::mem::take(
            &mut *self.0.pending_frontiers.lock().unwrap(),
        ));
    }
}

/// Request-owned counters, never retained as a workspace index.
#[derive(Default)]
pub(in crate::analyzer::store) struct StagedMemory {
    pending_frontiers: std::sync::Mutex<std::collections::BTreeMap<[u8; 32], PendingFrontier>>,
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
    pub(in crate::analyzer::store) fn frontier_wave(self: &std::sync::Arc<Self>) -> FrontierWave {
        assert!(self.pending_frontiers.lock().unwrap().is_empty());
        FrontierWave(self.clone())
    }
    pub(in crate::analyzer::store) fn stage_frontier(
        &self,
        unit: [u8; 32],
        proof: PendingFrontier,
    ) {
        assert!(
            self.pending_frontiers
                .lock()
                .unwrap()
                .insert(unit, proof)
                .is_none(),
            "one proof per wave unit: {unit:?}"
        );
    }
    pub(in crate::analyzer::store) fn take_frontier(
        &self,
        unit: &[u8; 32],
    ) -> Option<PendingFrontier> {
        self.pending_frontiers.lock().unwrap().remove(unit)
    }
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
    /// Track verification diagnostics in the same request pressure as its products.
    pub(in crate::analyzer::store) fn charge_verification(
        &self,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
        bytes: usize,
    ) {
        self.grow(owner, bytes);
    }
    pub(in crate::analyzer::store) fn release_verification(&self, bytes: usize) {
        self.live_bytes
            .fetch_sub(bytes, std::sync::atomic::Ordering::Relaxed);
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
    /// Completed pre-seal reads of the derive-owned identity family.
    pub pending_identity_visits: u64,
    /// Sealed summary-family reads made by writer attempts, including retries.
    pub summary_writer_visits: std::collections::BTreeMap<String, u64>,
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
        // Native reducers run once for each nonempty input family. Keep these
        // SQL prefixes aligned with statement_shape's 80-character boundary.
        for (family, sql_prefix) in [
            (
                "inmem_authority_owners",
                "SELECT DISTINCT module_path,kind,rel_path,scope_identity,blob_id,native_scope,pa",
            ),
            (
                "inmem_authority_names",
                "SELECT DISTINCT module_path,rel_path,scope_identity,namespace,name,complete FROM",
            ),
            (
                "inmem_authority_alternatives",
                "SELECT DISTINCT module_path,rel_path,scope_identity,namespace,name,target_crate_",
            ),
            (
                "inmem_authority_blockers",
                "SELECT module_path,rel_path,scope_identity,namespace,name,reason,boundary,eviden",
            ),
            (
                "inmem_authority_blockers",
                "WITH ranked AS (SELECT dense_rank() OVER (ORDER BY module_path,rel_path,scope_id",
            ),
            (
                "inmem_inventory_decisions",
                "SELECT gap_id,gap_kind,subject,module_path,row_number() OVER (PARTITION BY gap_k",
            ),
            (
                "inmem_export_candidates",
                "SELECT module_path,namespace,name,origin,visibility,restricted_module_path,decla",
            ),
            (
                "inmem_reexport_candidates",
                "SELECT module_path,bound_name,target_crate_key,target_module_path,target_name,vi",
            ),
            (
                "reexports",
                "SELECT module_path,bound_name,target_crate_key,target_module_path,target_name FR",
            ),
            (
                "glob_reexports",
                "SELECT module_path,target_crate_key,target_module_path FROM main.rust_owned_glob",
            ),
            (
                "inmem_binding_provenance",
                "SELECT module_path,blob_id,binder_scope,namespace,name,import_ordinal,provider_c",
            ),
            (
                "surface_provenance_candidates",
                "SELECT module_path,rel_path,owner_kind,namespace,name,provider_crate_key,provide",
            ),
            (
                "inmem_enum_containers",
                "SELECT DISTINCT container_path,'enum','enum_declaration' FROM main.rust_owned_in",
            ),
            (
                "inmem_enum_sources",
                "SELECT container_path,blob_id,scope_ordinal,rel_path,source_kind,enum_scope_node",
            ),
            (
                "inmem_macro_candidates",
                "SELECT module_path,namespace,name,visibility,restricted_module_path,blob_id,invo",
            ),
            (
                "inmem_decided_macro_candidates",
                "SELECT blob_id,invocation_occurrence_id,decoration_cfg FROM main.rust_owned_inme",
            ),
            (
                "macro_items",
                "SELECT module_path,namespace,name FROM main.rust_owned_macro_items WHERE visibil",
            ),
            (
                "inmem_imports",
                "SELECT module_path,namespace,bound_name,blob_id,import_ordinal,binder_scope,targ",
            ),
            (
                "inmem_trait_impl_candidates",
                "SELECT subject_declaration_blob_id,subject_declaration_site,subject_rel_path,tra",
            ),
            (
                "inmem_inherent_impl_candidates",
                "SELECT subject_declaration_blob_id,subject_declaration_site,subject_rel_path,imp",
            ),
            (
                "inmem_unresolved_inherent_impl_candidates",
                "SELECT DISTINCT subject_name,impl_blob_id,impl_site,impl_rel_path,impl_declarati",
            ),
            (
                "inmem_unresolved_trait_impl_candidates",
                "SELECT DISTINCT side,spelling,impl_blob_id,impl_site,impl_rel_path,impl_declarat",
            ),
        ] {
            if rows(family) > 0 {
                add(format!("other: {sql_prefix}"), 1);
            }
        }
        for family in [
            "inmem_authority_owners",
            "inmem_authority_names",
            "inmem_authority_alternatives",
            "inmem_authority_blockers",
            "inmem_inventory_decisions",
            "inmem_export_candidates",
            "inmem_reexport_candidates",
            "inmem_binding_provenance",
            "inmem_enum_containers",
            "inmem_enum_sources",
            "inmem_macro_candidates",
            "inmem_decided_macro_candidates",
            "inmem_imports",
            "inmem_trait_impl_candidates",
            "inmem_inherent_impl_candidates",
            "inmem_unresolved_inherent_impl_candidates",
            "inmem_unresolved_trait_impl_candidates",
            "surface_provenance_candidates",
            "probe_surface_gap_evidence",
            "probe_impl_gap_evidence",
            "inmem_import_conflict_gaps",
        ] {
            if rows(family) > 0 {
                add(format!("drop {family}"), 1);
            }
        }
        for family in [
            "probe_surface_gap_evidence",
            "probe_impl_gap_evidence",
            "inmem_import_conflict_gaps",
        ] {
            if rows(family) > 0 {
                add(format!("visit {family}"), 1);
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
        if rows("summary_identities") > 0 {
            add(
                "visit summary_identities".into(),
                self.pending_identity_visits,
            );
        }
        // Every nonempty summary family, including propagated conditional gaps,
        // records each sealed writer visit. Empty families issue no visit SQL.
        for (family, visits) in &self.summary_writer_visits {
            if rows(family) == 0 {
                return Err(format!("writer visited empty summary family {family}"));
            }
            add(format!("visit {family}"), *visits);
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
    pub fn enable_rust_foreign_gap_poison_for_test(&self) -> super::ForeignGapPoisonGuard {
        self.conn
            .execute(|conn| poison::ForeignGapPoisonGuard::enable(conn))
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
    fn frontier_wave_releases_charges_for_taken_and_abandoned_proofs() {
        use brokk_bifrost_core::retention_budget::AllocationCharge;
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let baseline = owner.accounted_bytes();
        let memory = &budget.rust_staged_memory;
        let wave = memory.frontier_wave();
        let proof = || {
            PendingFrontier::Produced(PendingProducedFrontier {
                raw_input: [1; 32],
                content_key: super::super::super::rust_crates::derivation::TopologyDigest([2; 32]),
                reads: Vec::new(),
                witnesses: Vec::new(),
                _witness_charge: AllocationCharge::acquire_required(&owner, 128),
                _reads_charge: AllocationCharge::acquire_required(&owner, 256),
            })
        };
        memory.stage_frontier([1; 32], proof());
        memory.stage_frontier([2; 32], proof());
        assert!(owner.accounted_bytes() >= baseline + 768);
        let taken = memory.take_frontier(&[1; 32]).unwrap();
        drop(wave);
        assert!(memory.take_frontier(&[2; 32]).is_none());
        assert!(owner.accounted_bytes() >= baseline + 384);
        drop(taken);
        assert_eq!(owner.accounted_bytes(), baseline);
    }

    #[test]
    fn empty_summary_derive_rows_create_no_spool_file() {
        let owner = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let conn = Connection::open_in_memory().unwrap();
        let cancellation = CancellationToken::default();
        let before = owner.accounted_bytes();
        let mut spool = SummarySpool::new(&conn, &budget, &cancellation, "empty");
        let mut polled = false;
        spool
            .append(
                "summary_reexports",
                std::iter::from_fn(|| {
                    polled = true;
                    None::<Result<Vec<Value>>>
                }),
            )
            .unwrap();
        assert!(polled, "the summary row producer must run");
        assert!(spool.finish().unwrap().is_none());
        assert_eq!(
            budget
                .rust_staged_memory
                .spools_created
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert!(
            budget
                .rust_staged_memory
                .spool_paths
                .lock()
                .unwrap()
                .is_empty()
        );
        assert!(budget.rust_staged_memory.spool_slots.get().is_none());
        assert_eq!(owner.accounted_bytes(), before);
    }

    #[test]
    fn summary_spool_does_not_wait_for_a_topology_permit() {
        let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let slots = std::sync::Arc::new(owned::Slots::new(1));
        assert!(
            budget
                .rust_staged_memory
                .spool_slots
                .set(slots.clone())
                .is_ok()
        );
        let directory = tempfile::tempdir().unwrap();
        let conn = Connection::open(directory.path().join("store.sqlite")).unwrap();
        let cancellation = CancellationToken::default();
        let topology = owned::OwnedRows::create(&conn, &budget, &cancellation).unwrap();
        assert_eq!(slots.live(), 1, "the topology owns the only permit");
        let (finished, wait) = std::sync::mpsc::channel();
        let watchdog_token = cancellation.clone();
        let watchdog = std::thread::spawn(move || {
            if wait
                .recv_timeout(std::time::Duration::from_secs(3))
                .is_err()
            {
                watchdog_token.cancel();
            }
        });
        let mut summary = SummarySpool::new(&conn, &budget, &cancellation, "summary");
        let result = summary.append("summary_reexports", [Ok(vec![Value::Null; 14])]);
        let signaled = finished.send(());
        watchdog.join().unwrap();
        result.expect("summary spool must not wait for the topology permit");
        assert!(
            signaled.is_ok(),
            "summary spool must finish before the watchdog"
        );
        let summary = summary
            .finish()
            .unwrap()
            .expect("a nonempty summary owns a spool");
        assert_eq!(slots.live(), 1, "summary creation must not take a permit");
        drop(summary);
        drop(topology);
        assert_eq!(slots.live(), 0);
    }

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
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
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
                    Value::Integer(0),
                    Value::Text("none".into()),
                    Value::Text("".into()),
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
            "INSERT INTO temp.rust_unit_summary_units(unit_id,selected_unit_id,crate_key,label,pending)
            VALUES(0,0,zeroblob(32),'owner',0);
            INSERT INTO temp.rust_unit_feature_selection VALUES(zeroblob(32));
            INSERT INTO temp.rust_unit_summary_carried VALUES(0,1,zeroblob(32),0);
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
                pass_unit_id: None,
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

#[cfg(test)]
mod witness_tests {
    use super::*;

    #[test]
    fn staged_products_require_the_selected_content_witness() {
        let store = crate::analyzer::store::AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        conn.execute_batch(super::super::STAGE_SCHEMA_SQL).unwrap();
        prepare(&conn).unwrap();
        let unit = [0x42_u8; 32];
        let producer = super::super::rust_unit_summary_derivation_identity();
        conn.execute(
            "INSERT INTO temp.rust_unit_summary_units(crate_key,label,content_witness)
             VALUES(?1,'fixture',?2)",
            params![unit.as_slice(), [7_u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            &sql("INSERT INTO $stage.attempts
                  (unit_key,workspace_id,generation,revision,producer,input_witness,content_witness)
                  VALUES(?1,?2,0,1,?3,zeroblob(32),?4)"),
            params![
                unit.as_slice(),
                "a".repeat(64),
                producer.as_slice(),
                [7_u8; 32].as_slice()
            ],
        )
        .unwrap();
        assert!(is_selected(&conn, &unit).unwrap());
        conn.execute(
            "UPDATE temp.rust_unit_summary_units SET content_witness=?2 WHERE crate_key=?1",
            params![unit.as_slice(), [8_u8; 32].as_slice()],
        )
        .unwrap();
        assert!(
            !is_selected(&conn, &unit).unwrap(),
            "a staged attempt whose witness differs from the selected pass value is refused"
        );
    }
}

#[cfg(test)]
mod unit_snapshot_tests {
    use super::*;

    #[test]
    fn sqlite_mid_transaction_stage_attach_preserves_main_snapshot() {
        use rusqlite::{OpenFlags, TransactionState};
        let root = tempfile::tempdir().unwrap();
        // macOS TMPDIR is under /var, a symlink to /private/var, and
        // SQLITE_OPEN_NOFOLLOW refuses a symlink in any path component.
        let root_path = root.path().canonicalize().unwrap();
        let main = root_path.join("main.sqlite");
        let stage = root_path.join("summary-stage-mid-tx.sqlite");
        let lease = brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::try_acquire(
            &stage,
            "SQLite mid-transaction stage gate",
        )
        .unwrap()
        .unwrap();
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        drop(options.open(&stage).unwrap());
        let writer = Connection::open(&main).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE data(v INTEGER); INSERT INTO data VALUES(1)",
            )
            .unwrap();
        let worker = Connection::open_with_flags(
            &main,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        worker.execute_batch("PRAGMA temp_store=MEMORY; CREATE TEMP TABLE rust_module_walk_admitted(n INTEGER); BEGIN DEFERRED").unwrap();
        assert_eq!(
            worker
                .query_row("SELECT v FROM main.data", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        worker.execute_batch("DELETE FROM temp.rust_module_walk_admitted; INSERT INTO temp.rust_module_walk_admitted VALUES(1)").unwrap();
        writer
            .execute_batch("BEGIN IMMEDIATE; UPDATE data SET v=2; COMMIT")
            .unwrap();
        let uri = super::super::super::unit_summaries::readonly_sqlite_uri(&stage).unwrap();
        worker
            .execute("ATTACH DATABASE ?1 AS rust_summary_staging", [uri])
            .unwrap();
        assert!(!worker.is_autocommit());
        assert!(worker.is_readonly("main").unwrap());
        assert!(worker.is_readonly(SCHEMA).unwrap());
        assert_eq!(
            worker.transaction_state(Some("main")).unwrap(),
            TransactionState::Read
        );
        assert_eq!(
            worker.transaction_state(Some(SCHEMA)).unwrap(),
            TransactionState::None
        );
        let registration = brokk_bifrost_core::cache_db::open_owned_sqlite(
            &stage,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        registration.close().unwrap();
        let producer = Connection::open_in_memory().unwrap();
        producer
            .execute(
                "ATTACH DATABASE ?1 AS rust_summary_staging",
                [stage.to_str().unwrap()],
            )
            .unwrap();
        producer
            .execute_batch("PRAGMA rust_summary_staging.journal_mode=DELETE; BEGIN IMMEDIATE")
            .unwrap();
        create_staging_schema(&producer).unwrap();
        producer
            .execute(
                &sql("INSERT INTO $stage.containers VALUES(?1,0,'crate','module','source')"),
                [[1u8; 32].as_slice()],
            )
            .unwrap();
        producer
            .execute_batch("COMMIT; DETACH DATABASE rust_summary_staging")
            .unwrap();
        producer.close().unwrap();
        assert_eq!(
            worker
                .query_row(
                    &sql("SELECT count(*) FROM $stage.containers WHERE unit_key=?1"),
                    [[1u8; 32].as_slice()],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        let plan: String = worker
            .query_row(
                &sql("EXPLAIN QUERY PLAN SELECT * FROM $stage.containers WHERE unit_key=?1"),
                [[1u8; 32].as_slice()],
                |r| r.get(3),
            )
            .unwrap();
        assert!(
            plan.contains("PRIMARY KEY") || plan.contains("INDEX"),
            "{plan}"
        );
        assert_eq!(
            worker
                .query_row("SELECT v FROM main.data", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        worker
            .execute_batch("ROLLBACK; DETACH DATABASE rust_summary_staging")
            .unwrap();
        assert!(worker.is_autocommit());
        drop(lease);
    }

    #[test]
    fn main_data_version_survives_stage_attach_and_detects_writer_commit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("main.sqlite");
        let stage = directory.path().join("stage.sqlite");
        std::fs::File::create(&stage).unwrap();
        let writer = Connection::open(&path).unwrap();
        writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE data(v INTEGER); INSERT INTO data VALUES(1)",
            )
            .unwrap();
        let reader =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader
            .execute_batch("BEGIN DEFERRED; SELECT v FROM main.data")
            .unwrap();
        let first = brokk_bifrost_core::cache_db::main_data_version(&reader).unwrap();
        reader.execute_batch("ROLLBACK").unwrap();
        let uri = super::super::super::unit_summaries::readonly_sqlite_uri(&stage).unwrap();
        reader
            .execute("ATTACH DATABASE ?1 AS rust_summary_staging", [uri])
            .unwrap();
        reader
            .execute_batch("BEGIN DEFERRED; SELECT v FROM main.data")
            .unwrap();
        let second = brokk_bifrost_core::cache_db::main_data_version(&reader).unwrap();
        assert_eq!(first, second);
        reader.execute_batch("ROLLBACK").unwrap();
        writer
            .execute_batch("BEGIN IMMEDIATE; UPDATE data SET v=2; COMMIT")
            .unwrap();
        reader
            .execute_batch("BEGIN DEFERRED; SELECT v FROM main.data")
            .unwrap();
        assert_ne!(
            second,
            brokk_bifrost_core::cache_db::main_data_version(&reader).unwrap()
        );
        reader
            .execute_batch("ROLLBACK; DETACH DATABASE rust_summary_staging")
            .unwrap();
    }

    #[test]
    fn sqlite_pre_attached_empty_stage_preserves_main_snapshot() {
        use brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock;
        use rusqlite::{
            OpenFlags, TransactionState,
            hooks::{AuthAction, AuthContext, Authorization},
        };
        fn empty_stage(directory: &std::path::Path, name: &str) -> UnitStageSnapshot {
            let path = directory.join(name);
            let lease = AnalyzerCacheBuildLock::try_acquire(&path, "SQLite stage gate")
                .unwrap()
                .unwrap();
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            drop(options.open(&path).unwrap());
            UnitStageSnapshot {
                path,
                lease: Some(lease),
                bytes: 0,
                charge: None,
                cancellation: CancellationToken::default(),
                oracle_seals: None,
            }
        }
        let root = tempfile::tempdir().unwrap();
        // Canonical for SQLITE_OPEN_NOFOLLOW; macOS TMPDIR is under the /var symlink.
        let root_path = root.path().canonicalize().unwrap();
        let main = root_path.join("main.sqlite");
        let main_writer = Connection::open(&main).unwrap();
        main_writer
            .execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE data(v INTEGER); INSERT INTO data VALUES(1)",
            )
            .unwrap();
        let warm = empty_stage(&root_path, "summary-stage-warm.sqlite");
        let warm_path = warm.path.clone();
        assert_eq!(std::fs::metadata(&warm_path).unwrap().len(), 0);
        drop(warm);
        assert!(!warm_path.exists());
        let stage = empty_stage(&root_path, "summary-stage-gate.sqlite");
        let stage_path = stage.path.clone();
        assert_eq!(std::fs::metadata(&stage_path).unwrap().len(), 0);
        let worker = Connection::open_with_flags(
            super::super::super::unit_summaries::readonly_sqlite_uri(&main).unwrap(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .unwrap();
        stage.attach_readonly(&worker).unwrap();
        assert!(worker.is_readonly("main").unwrap());
        assert!(worker.is_readonly(SCHEMA).unwrap());
        worker
            .execute_batch("CREATE TEMP TABLE rust_module_walk_admitted(n INTEGER)")
            .unwrap();
        super::super::super::connection_authorizer::compose_guard(
            &worker,
            |ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Attach { .. } | AuthAction::Detach { .. } => Authorization::Deny,
                AuthAction::Insert { table_name }
                | AuthAction::Update { table_name, .. }
                | AuthAction::Delete { table_name }
                    if ctx.database_name != Some("temp")
                        || table_name != "rust_module_walk_admitted" =>
                {
                    Authorization::Deny
                }
                AuthAction::Read { table_name, .. }
                    if !matches!(
                        (ctx.database_name, table_name),
                        (Some("main"), "data")
                            | (Some("temp"), "rust_module_walk_admitted")
                            | (Some(SCHEMA), "rust_summary_stage_containers")
                            | (Some(SCHEMA), "rust_summary_stage_exports")
                    ) =>
                {
                    Authorization::Deny
                }
                _ => Authorization::Allow,
            },
        )
        .unwrap();
        worker.execute_batch("BEGIN DEFERRED").unwrap();
        assert_eq!(
            worker
                .query_row("SELECT v FROM main.data", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(
            worker.transaction_state(Some("main")).unwrap(),
            TransactionState::Read
        );
        assert_eq!(
            worker.transaction_state(Some(SCHEMA)).unwrap(),
            TransactionState::None
        );
        worker.execute_batch("INSERT INTO temp.rust_module_walk_admitted VALUES(1); DELETE FROM temp.rust_module_walk_admitted").unwrap();
        assert_eq!(
            worker.transaction_state(Some(SCHEMA)).unwrap(),
            TransactionState::None
        );
        main_writer
            .execute_batch("BEGIN IMMEDIATE; UPDATE data SET v=2; COMMIT")
            .unwrap();
        let registration = brokk_bifrost_core::cache_db::open_owned_sqlite(
            &stage_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .unwrap();
        registration.close().unwrap();
        let producer = Connection::open_in_memory().unwrap();
        producer
            .execute(
                "ATTACH DATABASE ?1 AS rust_summary_staging",
                [stage_path.to_str().unwrap()],
            )
            .unwrap();
        producer
            .execute_batch("PRAGMA rust_summary_staging.journal_mode=DELETE; BEGIN IMMEDIATE")
            .unwrap();
        create_staging_schema(&producer).unwrap();
        producer.execute(&sql("INSERT INTO $stage.attempts VALUES(?1,'w',0,1,zeroblob(32),zeroblob(32),zeroblob(32))"), [[1u8;32].as_slice()]).unwrap();
        producer
            .execute(
                &sql("INSERT INTO $stage.containers VALUES(?1,0,'crate','module','source')"),
                [[1u8; 32].as_slice()],
            )
            .unwrap();
        producer.execute_batch("COMMIT").unwrap();
        producer.flush_prepared_statement_cache();
        producer
            .execute_batch("DETACH DATABASE rust_summary_staging")
            .unwrap();
        producer.close().unwrap();
        super::super::super::connection_authorizer::compose_guard(
            &worker,
            |ctx: AuthContext<'_>| match ctx.action {
                AuthAction::Attach { .. }
                | AuthAction::Detach { .. }
                | AuthAction::Insert { .. }
                | AuthAction::Update { .. }
                | AuthAction::Delete { .. } => Authorization::Deny,
                AuthAction::Read { .. } if ctx.database_name == Some("temp") => Authorization::Deny,
                _ => Authorization::Allow,
            },
        )
        .unwrap();
        assert_eq!(
            worker
                .query_row(&sql("SELECT count(*) FROM $stage.containers"), [], |r| r
                    .get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert_eq!(worker.query_row(&sql("SELECT count(*) FROM $stage.exports INDEXED BY rust_summary_stage_exports_endpoint"), [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        assert_eq!(
            worker
                .query_row("SELECT v FROM main.data", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        worker.execute_batch("ROLLBACK").unwrap();
        super::super::super::connection_authorizer::clear_test_authorizer(&worker).unwrap();
        detach_readonly_stage(&worker).unwrap();
        drop(worker);
        drop(stage);
        assert!(!stage_path.exists());
        let failed = empty_stage(&root_path, "summary-stage-error.sqlite");
        let failed_path = failed.path.clone();
        let producer = Connection::open_in_memory().unwrap();
        producer
            .execute(
                "ATTACH DATABASE ?1 AS rust_summary_staging",
                [failed_path.to_str().unwrap()],
            )
            .unwrap();
        producer.execute_batch("BEGIN IMMEDIATE").unwrap();
        create_staging_schema(&producer).unwrap();
        assert!(
            producer
                .execute(&sql("INSERT INTO $stage.containers VALUES(1)"), [])
                .is_err()
        );
        producer.execute_batch("ROLLBACK").unwrap();
        producer.flush_prepared_statement_cache();
        producer
            .execute_batch("DETACH DATABASE rust_summary_staging")
            .unwrap();
        drop(producer);
        drop(failed);
        assert!(!failed_path.exists());
    }

    #[test]
    #[ignore = "subprocess helper for unit snapshot reclamation"]
    fn unit_snapshot_reclaim_child() {
        if let Some(path) = std::env::var_os("BIFROST_UNIT_SNAPSHOT_ORPHAN") {
            let path = std::path::PathBuf::from(path);
            let _lease = brokk_bifrost_core::cache_gc::AnalyzerCacheBuildLock::try_acquire(
                &path,
                "simulated Rust summary snapshot crash",
            )
            .unwrap()
            .unwrap();
            Connection::open(path)
                .unwrap()
                .execute_batch("CREATE TABLE x(n INTEGER)")
                .unwrap();
            // Exit without dropping the lease, as if the owner process died.
            std::process::exit(0);
        }
        let directory = std::path::PathBuf::from(
            std::env::var_os("BIFROST_UNIT_SNAPSHOT_RECLAIM_DIRECTORY").unwrap(),
        );
        let _ownership = storage::coordinate(&directory).unwrap();
        storage::reclaim_abandoned(&directory).unwrap();
    }

    #[test]
    fn snapshot_from_owned_rows_releases_the_topology_spool() {
        use crate::analyzer::store::{GenerationId, WorkspaceId};
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        let home = tempfile::tempdir().unwrap();
        let source = Connection::open(home.path().join("source.sqlite")).unwrap();
        let owner = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let budget = super::super::super::cache_budget::StoreCacheBudget::new(&owner)
            .for_rust_request(&owner);
        let cancel = CancellationToken::default();
        let spool = owned::OwnedRows::create(&source, &budget, &cancel).unwrap();
        spool
            .append(
                "containers",
                [Ok(vec![
                    "crate".to_string().into(),
                    "module".to_string().into(),
                    "source".to_string().into(),
                ])],
            )
            .unwrap();
        spool.seal().unwrap();
        let mut products = RustSummaryStagedProducts::with_spool(spool);
        let selected = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("w".into()),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        products.charge(&budget, &selected, [1; 32], [2; 32], [3; 32]);
        let mut snapshot = UnitStageSnapshot::reserve_empty(&source, &budget, &cancel).unwrap();
        assert_eq!(std::fs::metadata(&snapshot.path).unwrap().len(), 0);
        let preattached = Connection::open_in_memory().unwrap();
        snapshot.attach_readonly(&preattached).unwrap();
        preattached.execute_batch("BEGIN DEFERRED").unwrap();
        assert_eq!(
            preattached.transaction_state(Some(SCHEMA)).unwrap(),
            rusqlite::TransactionState::None
        );
        snapshot
            .populate_from_owned_rows(&products, &budget, &cancel)
            .unwrap();
        assert_eq!(
            preattached
                .query_row(&sql("SELECT count(*) FROM $stage.containers"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            1
        );
        preattached.execute_batch("ROLLBACK").unwrap();
        detach_readonly_stage(&preattached).unwrap();
        drop(products);
        assert_eq!(budget.rust_staged_memory.spool_slots().live(), 0);
        let writer = Connection::open(home.path().join("writer.sqlite")).unwrap();
        prepare(&writer).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        snapshot
            .copy_unit_into_staging(&writer, &[1; 32], &budget, &cancel)
            .unwrap();
        writer.execute_batch("COMMIT").unwrap();
        assert_eq!(
            writer
                .query_row(&sql("SELECT count(*) FROM $stage.containers"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            1
        );
        storage::detach_and_remove(&writer).unwrap();
        let worker = Connection::open_in_memory().unwrap();
        snapshot.attach_readonly(&worker).unwrap();
        assert!(worker.is_readonly(SCHEMA).unwrap());
        assert_eq!(
            worker
                .query_row(&sql("SELECT count(*) FROM $stage.containers"), [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap(),
            1
        );
        assert_eq!(
            worker
                .query_row(&sql("SELECT count(*) FROM $stage.exports"), [], |row| row
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
            0
        );
        detach_readonly_stage(&worker).unwrap();
        let path = snapshot.path.clone();
        let directory = path.parent().unwrap();
        {
            let _ownership = storage::coordinate(directory).unwrap();
            storage::reclaim_abandoned(directory).unwrap();
        }
        assert!(
            path.exists(),
            "reclamation must keep the live owned snapshot"
        );
        let snapshot = std::sync::Arc::new(snapshot);
        let staged_payload = snapshot.clone();
        assert!(std::sync::Arc::ptr_eq(&snapshot, &staged_payload));
        drop(staged_payload);
        drop(snapshot);
        assert!(!path.exists());

        // The spool preserves storage classes; an invalid second family fails
        // after the first was copied and must leave no snapshot or lease.
        let spool = owned::OwnedRows::create(&source, &budget, &cancel).unwrap();
        spool
            .append(
                "containers",
                [Ok(vec![
                    "crate".to_string().into(),
                    "module".to_string().into(),
                    "source".to_string().into(),
                ])],
            )
            .unwrap();
        spool
            .append(
                "container_sources",
                [Ok(vec![
                    rusqlite::types::Value::Blob(vec![1]),
                    1.into(),
                    0.into(),
                    "p".to_string().into(),
                    "source".to_string().into(),
                    rusqlite::types::Value::Null,
                    rusqlite::types::Value::Null,
                ])],
            )
            .unwrap();
        spool.seal().unwrap();
        let mut bad = RustSummaryStagedProducts::with_spool(spool);
        bad.charge(&budget, &selected, [1; 32], [2; 32], [3; 32]);
        let snapshot_files = || -> Vec<_> {
            std::fs::read_dir(directory)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .filter(|name| name.to_string_lossy().starts_with("summary-stage-"))
                .collect()
        };
        assert!(snapshot_files().is_empty());
        assert!(UnitStageSnapshot::from_owned_rows(&source, &bad, &budget, &cancel).is_err());
        assert!(
            snapshot_files().is_empty(),
            "failed copy must remove snapshot and lease"
        );
        let interrupted = CancellationToken::default();
        let mut reserved =
            UnitStageSnapshot::reserve_empty(&source, &budget, &interrupted).unwrap();
        let interrupted_path = reserved.path.clone();
        let interrupted_worker = Connection::open_in_memory().unwrap();
        reserved.attach_readonly(&interrupted_worker).unwrap();
        interrupted_worker.execute_batch("BEGIN DEFERRED").unwrap();
        interrupted.cancel();
        assert!(
            reserved
                .populate_from_owned_rows(&bad, &budget, &interrupted)
                .unwrap_err()
                .is_cancelled()
        );
        interrupted_worker.execute_batch("ROLLBACK").unwrap();
        detach_readonly_stage(&interrupted_worker).unwrap();
        drop(reserved);
        assert!(!interrupted_path.exists());
        let stopped = CancellationToken::default();
        stopped.cancel();
        assert!(
            UnitStageSnapshot::from_owned_rows(&source, &bad, &budget, &stopped)
                .err()
                .unwrap()
                .is_cancelled()
        );
        assert!(snapshot_files().is_empty());
    }

    #[test]
    fn snapshot_is_readonly_and_reclamation_respects_lease() {
        fn assert_send_sync<T: Send + Sync + 'static>() {}
        assert_send_sync::<UnitStageSnapshot>();
        let home = tempfile::tempdir().unwrap();
        let writer = Connection::open(home.path().join("cache.sqlite")).unwrap();
        prepare(&writer).unwrap();
        let unit = [7_u8; 32];
        writer.execute(&sql("INSERT INTO $stage.attempts VALUES(?1,'w',1,2,zeroblob(32),zeroblob(32),zeroblob(32))"), [unit.as_slice()]).unwrap();
        let snapshot = UnitStageSnapshot::copy_unit_from_staging(&writer, &unit).unwrap();
        let path = snapshot.path.clone();
        assert!(snapshot.bytes() > 0);
        let directory = path.parent().unwrap();
        {
            let _ownership = storage::coordinate(directory).unwrap();
            storage::reclaim_abandoned(directory).unwrap();
        }
        assert!(path.exists());
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "analyzer::store::rust_unit_summaries::staged::unit_snapshot_tests::unit_snapshot_reclaim_child", "--ignored", "--nocapture"])
            .env("BIFROST_UNIT_SNAPSHOT_RECLAIM_DIRECTORY", directory)
            .output().unwrap();
        assert!(
            output.status.success(),
            "child stdout: {} stderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(path.exists());
        let orphan = directory.join(format!("summary-stage-{}.sqlite", uuid::Uuid::new_v4()));
        let crashed = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "analyzer::store::rust_unit_summaries::staged::unit_snapshot_tests::unit_snapshot_reclaim_child", "--ignored", "--nocapture"])
            .env("BIFROST_UNIT_SNAPSHOT_ORPHAN", &orphan)
            .output().unwrap();
        assert!(
            crashed.status.success(),
            "simulated crash setup failed: {crashed:?}"
        );
        assert!(orphan.exists());
        let orphan_lock =
            std::path::PathBuf::from(format!("{}.initial-build.lock", orphan.display()));
        assert!(orphan_lock.exists());
        storage::reclaim_other_marked_siblings(&writer, &directory.join("different-sibling"))
            .unwrap();
        assert!(path.exists(), "a sibling scan must keep the live snapshot");
        assert!(!orphan.exists());
        assert!(!orphan_lock.exists());
        let worker = Connection::open_with_flags(
            "file::memory:?cache=private",
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
                | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
                | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        )
        .unwrap();
        snapshot.attach_readonly(&worker).unwrap();
        assert!(worker.is_readonly(SCHEMA).unwrap());
        assert_eq!(
            worker
                .prepare_cached(&sql("SELECT count(*) FROM $stage.attempts"))
                .unwrap()
                .query_row([], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert!(
            worker
                .execute(&sql("DELETE FROM $stage.attempts"), [])
                .is_err()
        );
        detach_readonly_stage(&worker).unwrap();
        drop(snapshot);
        assert!(!path.exists());
        assert!(
            !std::path::PathBuf::from(format!("{}.initial-build.lock", path.display())).exists()
        );
        storage::detach_and_remove(&writer).unwrap();
    }
}
