//! The runtime verify switch (#15039 S1).
//!
//! With the switch on, a sampled derivation of a Rust crate unit is derived a
//! second time on its own connection at the same pinned workspace revision.
//! The transactions have independent physical snapshots, so their source and
//! foreign publication evidence must match before the parity relation compares
//! rows. Moved inputs are counted and leave the candidate in use. On a real
//! difference the fresh result is used, `VerifyMismatch` is counted, and its
//! complete row diff is logged.
//!
//! The switch is a runtime value, not `debug_assertions`: the `measure` and
//! `release` profiles have none, and they are where a hosted process runs.
//! `BIFROST_RUST_DERIVATION_VERIFY` is read once: unset or `off` disables it,
//! `all` verifies every derivation, a positive integer `N` verifies every Nth
//! derivation of the process. With the switch off a derivation pays one
//! `OnceLock` read.
//!
//! The helper takes the candidate's connection and rows, whatever produced
//! them, so a later incremental path calls the same function.
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::num::NonZeroU64;
#[cfg(any(test, feature = "test-support"))]
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::Connection;
use rusqlite::types::Value;

use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};

use super::id_registry::{IdKind, OUTPUT_FAMILIES, id_kind};
use super::parity::{
    BlobNames, Cell, MultisetDigest, References, RelationDiff, Row, diff_rows_cancellable,
    translate_cell,
};
use crate::CancellationToken;
use crate::analyzer::store::cache_budget::StoreCacheBudget;
use crate::analyzer::store::rust_crates::derivation::{
    ExportDerivationContext, ExportRows, FrozenNativeSelection, derive_exports_native,
};
#[cfg(any(test, feature = "test-support"))]
use crate::analyzer::store::rust_crates::target_kind;
use crate::analyzer::store::rust_crates::{
    CrateKey, DedicatedCrateDerivationConnection, Gap, ItemMacroDecision, Member, PreparedCrate,
};
use crate::analyzer::store::rust_unit_summaries::staged::{StagedMemory, owned::OwnedRows};
use crate::analyzer::store::{AnalyzerStore, Result, WorkspaceSnapshots};

pub const VERIFY_ENV: &str = "BIFROST_RUST_DERIVATION_VERIFY";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyMode {
    Off,
    /// Every Nth derivation of the process; `1` is every one.
    Every(NonZeroU64),
}

/// Parse the switch. `None` is unset.
pub fn parse_mode(value: Option<&OsStr>) -> std::result::Result<VerifyMode, String> {
    let Some(value) = value else {
        return Ok(VerifyMode::Off);
    };
    match value.to_str() {
        Some("" | "off") => Ok(VerifyMode::Off),
        Some("all") => Ok(VerifyMode::Every(NonZeroU64::MIN)),
        Some(text) => text
            .parse::<NonZeroU64>()
            .map(VerifyMode::Every)
            .map_err(|_| {
                format!("{VERIFY_ENV} must be off, all or a positive integer, not {text:?}")
            }),
        None => Err(format!("{VERIFY_ENV} is not valid UTF-8")),
    }
}

/// The process's switch, from the environment.
pub fn mode() -> VerifyMode {
    static MODE: OnceLock<VerifyMode> = OnceLock::new();
    *MODE.get_or_init(|| {
        // A mistyped switch must not leave a process believing it verifies.
        parse_mode(std::env::var_os(VERIFY_ENV).as_deref())
            .unwrap_or_else(|error| panic!("{error}"))
    })
}

/// A test's switch and fault, scoped to a workspace and one consumer key.
#[cfg(any(test, feature = "test-support"))]
struct Scope {
    id: u64,
    workspace: super::super::WorkspaceId,
    consumer: CrateKey,
    mode: VerifyMode,
    fault: Option<VerifyFault>,
    fault_once: bool,
    before_fresh: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(any(test, feature = "test-support"))]
static SCOPES: std::sync::Mutex<Vec<Scope>> = std::sync::Mutex::new(Vec::new());

/// Removes its scope when dropped.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct ScopeGuard(u64);

#[cfg(any(test, feature = "test-support"))]
impl Drop for ScopeGuard {
    fn drop(&mut self) {
        SCOPES
            .lock()
            .expect("verify scopes")
            .retain(|scope| scope.id != self.0);
    }
}

/// Force the switch and optional fault for one library consumer in a workspace.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn scope_for_test(
    root: &Path,
    manifest: &Path,
    name: &str,
    target_root: &Path,
    mode: VerifyMode,
    fault: Option<VerifyFault>,
) -> ScopeGuard {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    SCOPES.lock().expect("verify scopes").push(Scope {
        id,
        workspace: super::super::WorkspaceId::for_root(root),
        consumer: super::super::crate_key_parts(manifest, "lib", name, target_root),
        mode,
        fault,
        fault_once: false,
        before_fresh: None,
    });
    ScopeGuard(id)
}

/// Consume the injected fault on the first verification attempt.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn fault_once_for_test(guard: &ScopeGuard) {
    let mut scopes = SCOPES.lock().expect("verify scopes");
    let scope = scopes
        .iter_mut()
        .find(|scope| scope.id == guard.0)
        .expect("live scope");
    assert!(
        scope.fault.is_some(),
        "one-shot fault requires an injected fault"
    );
    scope.fault_once = true;
}

/// Install a one-shot action between the candidate and fresh transactions.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn before_fresh_for_test(guard: &ScopeGuard, action: std::sync::Arc<dyn Fn() + Send + Sync>) {
    let mut scopes = SCOPES.lock().expect("verify scopes");
    scopes
        .iter_mut()
        .find(|scope| scope.id == guard.0)
        .expect("live scope")
        .before_fresh = Some(action);
}

/// The test scope for this workspace and consumer key.
#[cfg(any(test, feature = "test-support"))]
fn scope_of(
    workspace: &super::super::WorkspaceId,
    consumer: &CrateKey,
) -> Option<(VerifyMode, Option<VerifyFault>)> {
    SCOPES
        .lock()
        .expect("verify scopes")
        .iter()
        .find(|scope| &scope.workspace == workspace && &scope.consumer == consumer)
        .map(|scope| (scope.mode, scope.fault.clone()))
}

/// Whether the next derivation of this consumer is sampled.
pub fn sampled(workspace: &super::super::WorkspaceId, consumer: &CrateKey) -> bool {
    static DERIVATIONS: AtomicU64 = AtomicU64::new(0);
    #[cfg(any(test, feature = "test-support"))]
    let selected = scope_of(workspace, consumer)
        .map(|(mode, _)| mode)
        .unwrap_or_else(mode);
    #[cfg(not(any(test, feature = "test-support")))]
    let selected = mode();
    let _ = (workspace, consumer);
    match selected {
        VerifyMode::Off => false,
        VerifyMode::Every(every) => DERIVATIONS
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(every.get()),
    }
}

/// Counts of sampled derivations, mismatches and moved inputs. `checked`
/// includes attempts whose inputs moved before the row comparison.
#[derive(Default)]
pub struct VerifyCounters {
    checked: AtomicU64,
    mismatched: AtomicU64,
    inputs_moved: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerifyCounts {
    pub checked: u64,
    pub verify_mismatch: u64,
    pub inputs_moved: u64,
}

impl VerifyCounters {
    pub fn counts(&self) -> VerifyCounts {
        VerifyCounts {
            checked: self.checked.load(Ordering::Relaxed),
            verify_mismatch: self.mismatched.load(Ordering::Relaxed),
            inputs_moved: self.inputs_moved.load(Ordering::Relaxed),
        }
    }
}

impl AnalyzerStore {
    pub fn rust_derivation_verify_counts(&self) -> VerifyCounts {
        self.cache_budget.rust_derivation_verify.counts()
    }
}

/// A verified derivation that differed from its fresh derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyMismatch {
    pub crate_name: String,
    pub crate_key: CrateKey,
    pub diffs: Vec<RelationDiff>,
    /// Whether the surface digests of the two staged exports differ.
    pub surface_digest_differs: bool,
    pub enum_census_differs: bool,
    pub foreign_frontier_differs: bool,
    pub foreign_witnesses_differ: bool,
}

impl std::fmt::Display for VerifyMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "VerifyMismatch crate={} surface_digest_differs={} enum_census_differs={}",
            self.crate_name, self.surface_digest_differs, self.enum_census_differs
        )?;
        if self.foreign_frontier_differs || self.foreign_witnesses_differ {
            writeln!(
                f,
                "foreign_frontier_differs={} foreign_witnesses_differ={}",
                self.foreign_frontier_differs, self.foreign_witnesses_differ
            )?;
        }
        for diff in &self.diffs {
            write!(f, "{diff}")?;
        }
        Ok(())
    }
}

/// The result of a sampled verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifyDisposition {
    Equal,
    Mismatch,
    InputsMoved,
}

/// What one verified derivation found, kept in test builds.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct VerifyOutcome {
    pub crate_name: String,
    pub target_kind: String,
    /// Rows compared over all relations.
    pub rows: usize,
    pub mismatch: Option<VerifyMismatch>,
    pub disposition: VerifyDisposition,
    _charge: AllocationCharge,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_outcomes_for_test(store: &AnalyzerStore) -> Vec<VerifyOutcome> {
    std::mem::take(
        &mut *store
            .cache_budget
            .rust_derivation_verify_outcomes
            .lock()
            .expect("verify outcomes"),
    )
}

/// Change one cell of the candidate before it is compared, so a test can force
/// a mismatch and look at the diff. The first row of `relation`, in capture
/// order: an integer is incremented, text gets a suffix. A crate whose
/// attempt lacks the relation, the column or a row is left alone. The
/// `foreign_reads` relation instead drops the final recorded provider.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct VerifyFault {
    pub relation: &'static str,
    pub column: &'static str,
}

/// The inputs of one derivation attempt, to derive it again from scratch.
pub(in crate::analyzer::store::rust_crates) struct FreshDerivation<'a> {
    pub store: &'a AnalyzerStore,
    pub walk_evidence:
        Option<&'a super::super::super::rust_unit_summaries::walk_receipt::WalkEvidence>,
    pub snapshots: &'a WorkspaceSnapshots,
    pub item: &'a PreparedCrate,
    pub modules: &'a [Member],
    pub gaps: &'a [Gap],
    pub gate_decisions: &'a [ItemMacroDecision],
    pub cfg: &'a str,
    pub selection: &'a FrozenNativeSelection<'a>,
    pub budget: &'a StoreCacheBudget,
    pub cancellation: &'a CancellationToken,
}

/// Compare the native candidate with a fresh native derivation at the same
/// pinned inputs, returning the rows to use and the verification disposition.
/// A caller cannot replace an existing topology under the same content key and
/// must refuse a mismatch instead.
pub(in crate::analyzer::store::rust_crates) fn derive_verified(
    fresh: &FreshDerivation<'_>,
    conn: &Connection,
    candidate: ExportRows,
) -> Result<(ExportRows, VerifyDisposition)> {
    let store = fresh.store;
    // The verification is extra work, not product work: its statements stay out
    // of the request's statement counters and spool shapes, which pin the
    // product path. The caller's own reads after it count as usual.
    #[cfg(any(test, feature = "test-support"))]
    let mut verification_sql =
        Some(brokk_bifrost_core::cache_db::sql_profile::DebugOnlySqlScope::enter());
    #[cfg(any(test, feature = "test-support"))]
    let fault = {
        let (fault, action) = SCOPES
            .lock()
            .expect("verify scopes")
            .iter_mut()
            .find(|scope| {
                scope.workspace == fresh.snapshots["rust"].workspace_id
                    && scope.consumer == fresh.item.key
            })
            .map(|scope| {
                let fault = if scope.fault_once {
                    scope.fault.take()
                } else {
                    scope.fault.clone()
                };
                (fault, scope.before_fresh.take())
            })
            .unwrap_or((None, None));
        if let Some(action) = action {
            action();
        }
        fault
    };
    // A second connection: the candidate's TEMP state stays untouched, which a
    // retained state needs. It pins the same revisions and selection, but its
    // physical SQLite snapshot can contain newer publications.
    let factory = store.rust_connection_factory();
    let dedicated = DedicatedCrateDerivationConnection::open(&factory)?;
    dedicated.prepare_pass_temp(&factory)?;
    let snapshot = dedicated.begin_pinned_snapshot_and_select(&factory, fresh.snapshots)?;
    let mut provider_charge =
        RowCharges::new(store.retention_budget(), &fresh.budget.rust_staged_memory);
    // Workspace revision rows are pinned and completed source facts are sealed,
    // but missing blob/fact and surface publications can appear later. Check
    // those publication stamps before touching the fresh attempt's source rows.
    if !same_source_inputs(conn, &dedicated.conn, fresh.cancellation)? {
        let providers: BTreeSet<_> = candidate
            .foreign_reads
            .iter()
            .map(|read| read.unit_key)
            .collect();
        provider_charge.add(providers.len().saturating_mul(256));
        log_snapshot_inputs(
            conn,
            &dedicated.conn,
            &fresh.snapshots["rust"],
            &providers,
            fresh.selection,
            fresh.cancellation,
        )?;
        eprintln!(
            "InputsMoved crate={} candidate_frontier={:?} candidate_witnesses={:?}; fresh derivation skipped because source publications moved",
            fresh.item.target.name, candidate.foreign_reads, candidate.foreign_content
        );
        let counters = &fresh.budget.rust_derivation_verify;
        counters.checked.fetch_add(1, Ordering::Relaxed);
        counters.inputs_moved.fetch_add(1, Ordering::Relaxed);
        #[cfg(any(test, feature = "test-support"))]
        fresh
            .budget
            .rust_derivation_verify_outcomes
            .lock()
            .expect("verify outcomes")
            .push(VerifyOutcome {
                crate_name: fresh.item.target.name.clone(),
                target_kind: target_kind(fresh.item.target.kind).to_owned(),
                rows: 0,
                mismatch: None,
                disposition: VerifyDisposition::InputsMoved,
                _charge: AllocationCharge::default(),
            });
        #[cfg(any(test, feature = "test-support"))]
        drop(verification_sql.take());
        return Ok((candidate, VerifyDisposition::InputsMoved));
    }
    // Its own spool permits, resident counters and frontier memo, so it cannot
    // wait on the candidate's spool permit, and its events stay out of the
    // request's.
    let budget = fresh.budget.for_rust_verification(store.retention_budget());
    let rows = derive_exports_native(
        &dedicated.conn,
        fresh.item,
        fresh.modules,
        fresh.gaps,
        fresh.gate_decisions,
        fresh.cfg,
        ExportDerivationContext {
            walk_evidence: fresh.walk_evidence,
            cancellation: fresh.cancellation,
            owner: store.retention_budget(),
            request: budget.rust_verification.clone(),
            snapshot: &fresh.snapshots["rust"],
            budget: &budget,
            selection: fresh.selection,
            #[cfg(any(test, feature = "test-support"))]
            publication_events: &budget.rust_publication_events,
            #[cfg(any(test, feature = "test-support"))]
            derive_events: &budget.rust_derive_events,
            #[cfg(any(test, feature = "test-support"))]
            s1_events: &budget.rust_s1_events,
        },
    )?;
    #[cfg(any(test, feature = "test-support"))]
    super::super::super::rust_crates::derivation::assert_native_temp_clean(&dedicated.conn)?;
    // A test can perturb only the candidate's recorded read set. This acts
    // after derivation so it cannot change the publications under comparison.
    #[cfg(any(test, feature = "test-support"))]
    let candidate_reads = if fault
        .as_ref()
        .is_some_and(|fault| fault.relation == "foreign_reads")
    {
        let mut reads = candidate.foreign_reads.clone();
        reads.truncate(reads.len().saturating_sub(1));
        std::borrow::Cow::Owned(reads)
    } else {
        std::borrow::Cow::Borrowed(candidate.foreign_reads.as_slice())
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let candidate_reads = std::borrow::Cow::Borrowed(candidate.foreign_reads.as_slice());

    // Compare publication identities for the union, independent of what each
    // attempt chose to read. A differing read set is a result to verify, not
    // evidence that a publication changed.
    let providers: BTreeSet<_> = candidate_reads
        .iter()
        .chain(&rows.foreign_reads)
        .map(|read| read.unit_key)
        // The exporter leaves unavailable direct inputs to the shared
        // dependency recorder. Their publications can still move between
        // attempts even though neither exporter recorded a readable provider.
        .chain(
            fresh
                .item
                .dependencies
                .iter()
                .filter_map(|(_, _, key)| *key)
                .filter(|key| *key != fresh.item.key),
        )
        .collect();
    // Account for the ordered keys and their encoded JSON while the evidence
    // comparison and any full diagnostic use them.
    provider_charge.add(providers.len().saturating_mul(256));
    // The store stamp below is read now, after an interleaved publication can
    // already be visible to both connections. Compare the provider
    // availability each attempt actually read first, including the explicit
    // unavailable state of a selected provider without an admitted summary.
    // Content is compared by the interface digests; the raw summary id is not
    // an input, so republishing identical content does not move a consumer.
    let parameters = summary_parameters(&fresh.snapshots["rust"], &providers, fresh.selection);
    if !evidence_rows_equal(
        conn,
        &dedicated.conn,
        SUMMARY_STAMPS,
        &parameters,
        fresh.cancellation,
    )? {
        log_snapshot_inputs(
            conn,
            &dedicated.conn,
            &fresh.snapshots["rust"],
            &providers,
            fresh.selection,
            fresh.cancellation,
        )?;
        eprintln!(
            "InputsMoved crate={} candidate_frontier={:?} candidate_witnesses={:?} fresh_frontier={:?} fresh_witnesses={:?}",
            fresh.item.target.name,
            candidate_reads,
            candidate.foreign_content,
            rows.foreign_reads,
            rows.foreign_content
        );
        let counters = &fresh.budget.rust_derivation_verify;
        counters.checked.fetch_add(1, Ordering::Relaxed);
        counters.inputs_moved.fetch_add(1, Ordering::Relaxed);
        #[cfg(any(test, feature = "test-support"))]
        fresh
            .budget
            .rust_derivation_verify_outcomes
            .lock()
            .expect("verify outcomes")
            .push(VerifyOutcome {
                crate_name: fresh.item.target.name.clone(),
                target_kind: target_kind(fresh.item.target.kind).to_owned(),
                rows: 0,
                mismatch: None,
                disposition: VerifyDisposition::InputsMoved,
                _charge: AllocationCharge::default(),
            });
        #[cfg(any(test, feature = "test-support"))]
        drop(verification_sql.take());
        drop(rows);
        return Ok((candidate, VerifyDisposition::InputsMoved));
    }
    drop(parameters);
    drop(providers);
    drop(provider_charge);
    let foreign_frontier_differs = candidate_reads.as_ref() != rows.foreign_reads.as_slice();
    let foreign_witnesses_differ = candidate.foreign_content.len() != rows.foreign_content.len()
        || !candidate
            .foreign_content
            .iter()
            .zip(&rows.foreign_content)
            .all(|(left, right)| {
                left.unit_key == right.unit_key
                    && left.reader == right.reader
                    && left.digest == right.digest
                    && left.keys == right.keys
                    && left.key_digests == right.key_digests
            });
    let owner = store.retention_budget();
    let memory = fresh.budget.rust_staged_memory.as_ref();
    let mut candidate_side = Side::open(conn, &candidate, owner, memory, fresh.cancellation)?;
    #[cfg(any(test, feature = "test-support"))]
    {
        candidate_side.fault = fault;
    }
    let mut fresh_side = Side::open(&dedicated.conn, &rows, owner, memory, fresh.cancellation)?;
    // Compare each relation by an order-independent digest computed while its
    // rows stream by; only a relation whose digests differ is materialized,
    // to build its complete diff.
    let relations = candidate_side.relations()?;
    #[cfg(any(test, feature = "test-support"))]
    let mut compared = 0usize;
    let mut differing = Vec::new();
    for relation in &relations {
        let (left, right) = (
            candidate_side.digest(relation)?,
            fresh_side.digest(relation)?,
        );
        #[cfg(any(test, feature = "test-support"))]
        {
            compared += usize::try_from(left.rows).expect("row counts fit in memory");
        }
        if left != right {
            differing.push(relation);
        }
    }
    // The rows of a differing relation are held, charged, until its diff is
    // built; the diff itself is complete, and charged while it is logged.
    let mut diffs = Vec::new();
    let mut charges = RowCharges::new(owner, memory);
    for relation in differing {
        let left = candidate_side.collect(relation, &mut charges)?;
        let right = fresh_side.collect(relation, &mut charges)?;
        diffs.extend(diff_rows_cancellable(
            relation.name,
            relation.columns.clone(),
            left,
            right,
            fresh.cancellation,
        )?);
    }
    drop(candidate_side);
    drop(fresh_side);
    let surface_digest_differs = candidate.surface_digest() != rows.surface_digest();
    let enum_census_differs = candidate.enum_census != rows.enum_census;
    let counters = &fresh.budget.rust_derivation_verify;
    counters.checked.fetch_add(1, Ordering::Relaxed);
    if fresh.cancellation.is_cancelled() {
        return Err(crate::analyzer::store::StoreError::cancelled(
            "Rust derivation verification cancelled",
        ));
    }
    if foreign_frontier_differs || foreign_witnesses_differ {
        eprintln!(
            "VerifyMismatch crate={} candidate_frontier={:?} candidate_witnesses={:?} fresh_frontier={:?} fresh_witnesses={:?}",
            fresh.item.target.name,
            candidate_reads,
            candidate.foreign_content,
            rows.foreign_reads,
            rows.foreign_content
        );
    }
    drop(candidate_reads);
    let mismatch = (!diffs.is_empty()
        || surface_digest_differs
        || enum_census_differs
        || foreign_frontier_differs
        || foreign_witnesses_differ)
        .then(|| VerifyMismatch {
            crate_name: fresh.item.target.name.clone(),
            crate_key: fresh.item.key,
            diffs,
            surface_digest_differs,
            enum_census_differs,
            foreign_frontier_differs,
            foreign_witnesses_differ,
        });
    #[cfg(any(test, feature = "test-support"))]
    fresh
        .budget
        .rust_derivation_verify_outcomes
        .lock()
        .expect("verify outcomes")
        .push(VerifyOutcome {
            crate_name: fresh.item.target.name.clone(),
            target_kind: target_kind(fresh.item.target.kind).to_owned(),
            rows: compared,
            _charge: AllocationCharge::acquire_required(owner, charges.used),
            mismatch: mismatch.clone(),
            disposition: if mismatch.is_some() {
                VerifyDisposition::Mismatch
            } else {
                VerifyDisposition::Equal
            },
        });
    #[cfg(any(test, feature = "test-support"))]
    drop(verification_sql.take());
    let mismatched = mismatch.is_some();
    let kept = match mismatch {
        None => {
            drop(rows);
            candidate
        }
        Some(mismatch) => {
            counters.mismatched.fetch_add(1, Ordering::Relaxed);
            eprintln!("{mismatch}");
            drop(candidate);
            rows
        }
    };
    // Ending the second connection's read transaction and closing it are part
    // of the verification, like the rest of it.
    #[cfg(any(test, feature = "test-support"))]
    let _closing = brokk_bifrost_core::cache_db::sql_profile::DebugOnlySqlScope::enter();
    drop(charges);
    drop(snapshot);
    drop(dedicated);
    Ok((
        kept,
        if mismatched {
            VerifyDisposition::Mismatch
        } else {
            VerifyDisposition::Equal
        },
    ))
}

// Source revisions select immutable blob identities. Sealed source facts cannot
// change in place, but their manifest and per-blob surface set can be published
// after the first WAL snapshot. Compare their publication witnesses, including
// missing blobs, for every selected Rust file before comparing result rows.
const SOURCE_STAMPS: &str = "SELECT f.workspace_id,f.generation,f.rel_path,f.blob_oid,f.parse_variant,b.id,bm.publication_witness,m.publication_state FROM temp.selected_workspace_file_versions f LEFT JOIN main.blobs b ON b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.generation=f.generation AND b.parse_variant=f.parse_variant LEFT JOIN main.blob_meta bm ON bm.blob_id=b.id LEFT JOIN main.source_fact_manifests m ON m.blob_id=b.id WHERE f.lang='rust' ORDER BY f.workspace_id,f.rel_path";
const SURFACE_STAMPS: &str = "SELECT f.workspace_id,f.rel_path,s.set_id,s.list_digest,s.fingerprint,s.publication_witness FROM temp.selected_workspace_file_versions f JOIN main.blobs b ON b.blob_oid=f.blob_oid AND b.lang=f.lang AND b.generation=f.generation AND b.parse_variant=f.parse_variant JOIN main.surface_sets s ON s.blob_id=b.id WHERE f.lang='rust' ORDER BY f.workspace_id,f.rel_path,s.list_digest";
const PRODUCER_STAMPS: &str =
    "SELECT lang,producer_epoch FROM main.resolution_producer_epochs ORDER BY lang";
const SUMMARY_STAMPS: &str = concat!(
    // Both the pinned handoff slot and the latest live summary the readers can
    // observe. A publication between attempts changes the second even when the
    // copied slot still says unavailable; with no publication they agree.
    "SELECT unhex(requested.value->>0),requested.value->>1,(SELECT rust_versions.summary_id ",
    crate::analyzer::store::rust_crates::derivation::selected_summary_publication_joins!(
        prefix: "FROM", unit: "CASE WHEN requested.value->>1 IS NOT NULL THEN unhex(requested.value->>0) END", summary: "requested.value->>2",
        workspace: "?1", generation: "?2", revision: "?3", derivation_identity: "?4",
        profile_digest: "zeroblob(32)", producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    ),
    "),(SELECT latest.summary_id FROM resolution_unit_summary_versions AS latest
        JOIN resolution_unit_summaries AS latest_summaries
          ON latest_summaries.summary_id=latest.summary_id
        WHERE latest.workspace_id=?1 AND latest.lang='rust' AND latest.generation=?2
          AND latest.unit_key=CASE WHEN requested.value->>1 IS NOT NULL THEN unhex(requested.value->>0) END AND latest.profile_digest=zeroblob(32)
          AND latest.valid_from<=?3 AND (latest.valid_until IS NULL OR ?3<latest.valid_until)
          AND latest_summaries.publication_state='complete'
          AND (latest_summaries.lang<>'rust' OR EXISTS(SELECT 1 FROM rust_resolution_unit_summary_walk_state WHERE summary_id=latest.summary_id))
          AND latest_summaries.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
          AND latest_summaries.derivation_identity=?4
          AND EXISTS(SELECT 1 ",
    // A generic header/version can precede the Rust attachment. It becomes a
    // publication the reader can consume only after canonical admission.
    crate::analyzer::store::rust_crates::derivation::selected_summary_publication_joins!(
        prefix: "FROM", unit: "latest.unit_key", summary: "latest.summary_id",
        workspace: "?1", generation: "?2", revision: "?3", derivation_identity: "?4",
        profile_digest: "zeroblob(32)", producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    ),
    ") ORDER BY latest.valid_from DESC LIMIT 1)
      FROM json_each(?5) AS requested ORDER BY requested.value->>0"
);

fn evidence_rows_equal(
    left: &Connection,
    right: &Connection,
    sql: &str,
    values: &[Value],
    cancellation: &CancellationToken,
) -> Result<bool> {
    let (mut a, mut b) = (left.prepare(sql)?, right.prepare(sql)?);
    let columns = a.column_count();
    assert_eq!(columns, b.column_count());
    let (mut a, mut b) = (
        a.query(rusqlite::params_from_iter(values))?,
        b.query(rusqlite::params_from_iter(values))?,
    );
    let mut steps = 0usize;
    loop {
        if steps.is_multiple_of(256) && cancellation.is_cancelled() {
            return Err(crate::analyzer::store::StoreError::cancelled(
                "Rust derivation verification cancelled",
            ));
        }
        steps += 1;
        match (a.next()?, b.next()?) {
            (None, None) => return Ok(true),
            (Some(a), Some(b)) => {
                for i in 0..columns {
                    if a.get_ref(i)? != b.get_ref(i)? {
                        return Ok(false);
                    }
                }
            }
            _ => return Ok(false),
        }
    }
}
fn summary_parameters(
    snapshot: &super::super::super::WorkspaceSnapshotId,
    providers: &BTreeSet<CrateKey>,
    selection: &FrozenNativeSelection<'_>,
) -> Vec<Value> {
    vec![
        Value::Text(snapshot.workspace_id.as_str().to_owned()),
        Value::Integer(snapshot.generation.get()),
        Value::Integer(snapshot.revision),
        Value::Blob(
            crate::analyzer::store::rust_unit_summaries::rust_unit_summary_derivation_identity()
                .to_vec(),
        ),
        Value::Text(
            serde_json::to_string(
                &providers
                    .iter()
                    .map(|key| {
                        let slot = selection.slot(key);
                        serde_json::json!([
                            brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(key),
                            selection.unit_id(key),
                            slot.summary_id()
                        ])
                    })
                    .collect::<Vec<_>>(),
            )
            .expect("provider keys serialize"),
        ),
    ]
}
fn same_source_inputs(
    left: &Connection,
    right: &Connection,
    cancellation: &CancellationToken,
) -> Result<bool> {
    for sql in [SOURCE_STAMPS, SURFACE_STAMPS, PRODUCER_STAMPS] {
        if !evidence_rows_equal(left, right, sql, &[], cancellation)? {
            return Ok(false);
        }
    }
    Ok(true)
}
fn log_snapshot_inputs(
    left: &Connection,
    right: &Connection,
    snapshot: &super::super::super::WorkspaceSnapshotId,
    providers: &BTreeSet<CrateKey>,
    selection: &FrozenNativeSelection<'_>,
    cancellation: &CancellationToken,
) -> Result<()> {
    let parameters = summary_parameters(snapshot, providers, selection);
    for (label, conn) in [("candidate", left), ("fresh", right)] {
        for (name, sql, values) in [
            ("sources", SOURCE_STAMPS, &[][..]),
            ("surfaces", SURFACE_STAMPS, &[][..]),
            ("epochs", PRODUCER_STAMPS, &[][..]),
            ("summaries", SUMMARY_STAMPS, parameters.as_slice()),
        ] {
            eprintln!("InputsMoved {label} {name}:");
            let mut statement = conn.prepare(sql)?;
            let columns = statement.column_count();
            let mut rows = statement.query(rusqlite::params_from_iter(values))?;
            let mut count = 0usize;
            while let Some(row) = rows.next()? {
                if count.is_multiple_of(256) && cancellation.is_cancelled() {
                    return Err(crate::analyzer::store::StoreError::cancelled(
                        "Rust derivation verification cancelled",
                    ));
                }
                count += 1;
                let values: Vec<Value> = (0..columns)
                    .map(|i| row.get(i))
                    .collect::<rusqlite::Result<_>>()?;
                eprintln!("  {values:?}");
            }
        }
    }
    Ok(())
}

/// One compared relation of an attempt.
struct Relation {
    name: &'static str,
    columns: Vec<String>,
}

/// Incrementally account for rows and map nodes as they are materialized.
/// Whole chunks are charged before their rows are retained; the extra node and
/// vector space covers the maps and diff vectors that consume those rows.
struct RowCharges<'a> {
    owner: &'a RetentionBudget,
    memory: &'a StagedMemory,
    chunks: Vec<AllocationCharge>,
    used: usize,
    charged: usize,
}
impl<'a> RowCharges<'a> {
    fn new(owner: &'a RetentionBudget, memory: &'a StagedMemory) -> Self {
        Self {
            owner,
            memory,
            chunks: Vec::new(),
            used: 0,
            charged: 0,
        }
    }
    fn add(&mut self, bytes: usize) {
        self.used = self.used.saturating_add(bytes);
        if self.used > self.charged {
            let extra = (self.used - self.charged).max(64 * 1024);
            self.chunks
                .push(AllocationCharge::acquire_required(self.owner, extra));
            self.memory.charge_verification(self.owner, extra);
            self.charged = self.charged.saturating_add(extra);
        }
    }
    fn row(&mut self, row: &Row) {
        let payload: usize = row
            .iter()
            .map(|cell| match cell {
                Cell::Text(text) => text.capacity(),
                Cell::Blob(bytes) => bytes.capacity(),
                _ => 0,
            })
            .sum();
        self.add(
            payload
                + row.capacity() * std::mem::size_of::<Cell>()
                + 2 * std::mem::size_of::<Row>()
                + 128,
        );
    }
}

impl Drop for RowCharges<'_> {
    fn drop(&mut self) {
        self.memory.release_verification(self.charged);
    }
}

/// One attempt's staged and output relations, read as logical rows one at a
/// time: no relation is held whole unless a diff needs it.
struct Side<'a> {
    spool: &'a OwnedRows,
    blobs: BlobNames<'a>,
    references: References,
    cancellation: &'a CancellationToken,
    /// The natural keys that surrogates resolve to are the only state held per
    /// attempt, and they are charged.
    _charge: RowCharges<'a>,
    #[cfg(any(test, feature = "test-support"))]
    fault: Option<VerifyFault>,
}

impl<'a> Side<'a> {
    fn open(
        conn: &'a Connection,
        rows: &'a ExportRows,
        owner: &'a RetentionBudget,
        memory: &'a StagedMemory,
        cancellation: &'a CancellationToken,
    ) -> Result<Self> {
        let mut side = Self {
            spool: rows.products.spool(),
            blobs: BlobNames::new(conn),
            references: References::default(),
            cancellation,
            _charge: RowCharges::new(owner, memory),
            #[cfg(any(test, feature = "test-support"))]
            fault: None,
        };
        // The rows that surrogates point at come first.
        let mut references = References::default();
        let mut reference_charges = RowCharges::new(owner, memory);
        for relation in side.relations()? {
            match relation.name {
                "binding_inventory_decisions" => {
                    side.raw_visit(&relation, &mut |row| {
                        let before = references.retained_bytes();
                        references.note_decision(&relation.columns, &row);
                        reference_charges.row(&row);
                        reference_charges.add(references.retained_bytes() - before)
                    })?;
                }
                "binding_blockers" => {
                    side.raw_visit(&relation, &mut |row| {
                        let before = references.retained_bytes();
                        references.note_blocker(&row);
                        reference_charges.row(&row);
                        reference_charges.add(references.retained_bytes() - before);
                    })?;
                }
                _ => {}
            }
        }
        side._charge = reference_charges;
        side.references = references;
        Ok(side)
    }

    /// Compare the native solver's independently owned output families.
    fn relations(&self) -> Result<Vec<Relation>> {
        Ok(OUTPUT_FAMILIES
            .iter()
            .map(|&family| Relation {
                name: family,
                columns: self.spool.column_names(family).to_vec(),
            })
            .collect())
    }

    /// The rows of a relation as read: blob ids and JSON translated, surrogates
    /// kept.
    fn raw_visit(&mut self, relation: &Relation, f: &mut dyn FnMut(Row)) -> Result<()> {
        let Self {
            spool,
            blobs,
            cancellation,
            ..
        } = self;
        let mut each = |source: &Connection, sql: &str| -> Result<()> {
            let mut statement = source.prepare(sql)?;
            let mut cursor = statement.query([])?;
            let mut count = 0usize;
            while let Some(row) = cursor.next()? {
                if count.is_multiple_of(256) && cancellation.is_cancelled() {
                    return Err(crate::analyzer::store::StoreError::cancelled(
                        "Rust derivation verification cancelled",
                    ));
                }
                count += 1;
                let mut cells = Vec::with_capacity(relation.columns.len());
                for (at, column) in relation.columns.iter().enumerate() {
                    let value: Value = row.get(at)?;
                    cells.push(translate_cell(relation.name, column, value, blobs)?);
                }
                blobs.clear();
                f(cells);
            }
            if cancellation.is_cancelled() {
                return Err(crate::analyzer::store::StoreError::cancelled(
                    "Rust derivation verification cancelled",
                ));
            }
            Ok(())
        };
        if !spool.has_family(relation.name) {
            return Ok(());
        }
        let sql = format!(
            "SELECT {} FROM {} ORDER BY row_ordinal",
            relation.columns.join(", "),
            OwnedRows::table(relation.name)
        );
        spool.with_connection(|spool_conn| each(spool_conn, &OwnedRows::sql(&sql)))
    }

    /// The logical rows of a relation: surrogates resolved to natural keys.
    fn visit(&mut self, relation: &Relation, f: &mut dyn FnMut(Row)) -> Result<()> {
        let surrogates: Vec<(usize, &str)> = relation
            .columns
            .iter()
            .enumerate()
            .filter(|(_, column)| matches!(id_kind(relation.name, column), IdKind::Surrogate(_)))
            .map(|(at, column)| (at, column.as_str()))
            .collect();
        #[cfg(any(test, feature = "test-support"))]
        let fault = self
            .fault
            .clone()
            .filter(|fault| fault.relation == relation.name)
            .and_then(|fault| {
                relation
                    .columns
                    .iter()
                    .position(|column| *column == fault.column)
            });
        let references = std::mem::take(&mut self.references);
        #[cfg(any(test, feature = "test-support"))]
        let mut index = 0usize;
        let result = self.raw_visit(relation, &mut |mut row| {
            for (at, column) in &surrogates {
                let cell = std::mem::replace(&mut row[*at], Cell::Null);
                row[*at] = references.resolve(relation.name, column, cell);
            }
            #[cfg(any(test, feature = "test-support"))]
            if let (0, Some(at)) = (index, fault) {
                row[at] = match &row[at] {
                    Cell::Int(value) => Cell::Int(*value + 1),
                    Cell::Text(text) => Cell::Text(format!("{text}~")),
                    _ => Cell::Int(0),
                };
            }
            #[cfg(any(test, feature = "test-support"))]
            {
                index += 1;
            }
            f(row);
        });
        self.references = references;
        result
    }

    fn digest(&mut self, relation: &Relation) -> Result<MultisetDigest> {
        let mut digest = MultisetDigest::default();
        self.visit(relation, &mut |row| digest.add(&row))?;
        Ok(digest)
    }

    fn collect(&mut self, relation: &Relation, charges: &mut RowCharges<'_>) -> Result<Vec<Row>> {
        let mut rows = Vec::new();
        self.visit(relation, &mut |row| {
            charges.row(&row);
            rows.push(row);
        })?;
        Ok(rows)
    }
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;

    #[test]
    fn frozen_summary_stamps_keep_absent_and_unavailable_slots_distinct() {
        use crate::analyzer::store::{GenerationId, WorkspaceId, WorkspaceSnapshotId};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("w".into()),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 1,
        };
        let present = [1; 32];
        let unavailable = [2; 32];
        let absent = [3; 32];
        let scheduled = [present, unavailable].into_iter().collect();
        let slots = [
            (
                present,
                (
                    11,
                    crate::analyzer::store::rust_unit_summaries::LiveSummarySlot::Admitted(21),
                ),
            ),
            (
                unavailable,
                (
                    12,
                    crate::analyzer::store::rust_unit_summaries::LiveSummarySlot::Unavailable,
                ),
            ),
        ]
        .into_iter()
        .collect();
        let selection = FrozenNativeSelection::new(&slots, None, None, &scheduled);
        let providers = [present, unavailable, absent].into_iter().collect();
        let parameters = summary_parameters(&snapshot, &providers, &selection);
        let rows = conn
            .prepare_cached(SUMMARY_STAMPS)
            .unwrap()
            .query_map(rusqlite::params_from_iter(parameters), |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Option<i64>>(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                (present.to_vec(), Some(11)),
                (unavailable.to_vec(), Some(12)),
                (absent.to_vec(), None),
            ]
        );
    }

    #[test]
    fn spooled_scans_stop_after_midstream_cancellation() {
        {
            let directory = tempfile::tempdir().unwrap();
            let owner = RetentionBudget::for_tests();
            let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
            let cancellation = CancellationToken::default();
            let conn = Connection::open_in_memory().unwrap();
            let spool = OwnedRows::create_in(directory.path(), &budget, &cancellation).unwrap();
            spool
                .append(
                    "input_files",
                    (0..600).map(|index| {
                        Ok(vec![
                            Value::Text("source".into()),
                            Value::Text(index.to_string()),
                            Value::Text("digest".into()),
                            Value::Blob(vec![1]),
                        ])
                    }),
                )
                .unwrap();
            spool.seal().unwrap();
            let relation = Relation {
                name: "input_files",
                columns: spool.column_names("input_files").to_vec(),
            };
            let mut side = Side {
                spool: &spool,
                blobs: BlobNames::new(&conn),
                references: References::default(),
                cancellation: &cancellation,
                _charge: RowCharges::new(&owner, &budget.rust_staged_memory),
                fault: None,
            };
            let mut visited = 0;
            let error = side
                .raw_visit(&relation, &mut |_| {
                    visited += 1;
                    if visited == 5 {
                        cancellation.cancel();
                    }
                })
                .unwrap_err();
            assert!(error.is_cancelled(), "{error}");
            assert!(
                (5..=256).contains(&visited),
                "scan must stop no later than the next polling boundary: {visited}"
            );
        }
    }

    #[test]
    fn materialized_diff_returns_typed_cancellation() {
        // The initial and first-row polls succeed; the third check occurs
        // after 256 rows have entered the count map.
        let cancellation = CancellationToken::cancel_after_checks_for_test(3);
        let error = diff_rows_cancellable(
            "exports",
            vec![],
            vec![vec![Cell::Int(1)]; 600],
            vec![],
            &cancellation,
        )
        .unwrap_err();
        assert!(error.is_cancelled(), "{error}");
        assert!(cancellation.cancel_after_checks_tripped_for_test());
    }
}
