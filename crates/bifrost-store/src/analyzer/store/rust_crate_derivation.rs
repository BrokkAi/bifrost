//! Native Rust crate derivation and retained frontier verification.
use super::super::rust_unit_summaries::LiveSummarySlot;
use super::super::rust_unit_summaries::staged::owned::OwnedRows;
use super::*;
use brokk_bifrost_core::analyzer::rust_facts::RustVisibility;
use brokk_bifrost_core::retention_budget::{
    Accounted, AllocationCharge, BudgetRegion, RetainedBytes, RetentionBudget,
};
use rusqlite::types::Value;
use std::sync::LazyLock;

/// Absolute paths can access the extern prelude even when implicit lookup is disabled.
pub(crate) fn extern_prelude_availability(
    state: brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude,
    absolute: bool,
) -> brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude {
    if absolute {
        brokk_bifrost_core::analyzer::rust_facts::RustImplicitPrelude::Enabled
    } else {
        state
    }
}

#[path = "rust_crate_binding_authority.rs"]
pub(in crate::analyzer::store) mod binding_authority;
#[path = "rust_crate_foreign_capture.rs"]
pub(in crate::analyzer::store) mod foreign_capture;

/// A dependency read made before summary publication. Never persisted: a fresh
/// summary needs the witness from this pass, including when topology is reused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) struct TopologyRead {
    pub unit_key: CrateKey,
    /// The compatibility topology the scheduler selected. `Some` means the
    /// unit is selected/present; `summary` below says whether a publication
    /// was actually admitted for it.
    pub selected: Option<i64>,
    /// The barrier-selected summary the scheduler handed to this attempt.
    /// `None` on a selected unit is explicit unavailability: no reader may
    /// fall back to an older superseded summary for it.
    pub summary: Option<i64>,
    pub availability: TopologyAvailability,
    pub kind: super::super::unit_summaries::ReadKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::analyzer::store) enum TopologyAvailability {
    Present,
    Absent,
    Unavailable,
}

pub(in crate::analyzer::store) fn topology_content_key(
    raw_input: &[u8; 32],
    reads: &[TopologyRead],
    witnesses: &[foreign_capture::WitnessEvidence],
) -> TopologyDigest {
    topology_content_key_from_members(
        raw_input,
        reads,
        witnesses
            .iter()
            .map(|witness| (witness.unit_key, witness.reader, witness.digest))
            .collect(),
    )
}

pub(in crate::analyzer::store) fn topology_content_key_from_members(
    raw_input: &[u8; 32],
    reads: &[TopologyRead],
    mut projections: Vec<super::super::rust_frontier_evidence::ReaderMember>,
) -> TopologyDigest {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    // Crate currency certificates also key on the crate derivation identity.
    // The corresponding token prevents a same-revision old certificate from
    // certifying a topology produced before foreign content entered this key.
    let mut hash = CanonicalHasher::new(b"bifrost-rust-topology-content-input:v1");
    hash.field("raw-input", raw_input);
    let mut frontier: Vec<_> = reads.iter().collect();
    frontier.sort_unstable_by_key(|read| read.unit_key);
    assert!(
        frontier
            .windows(2)
            .all(|pair| pair[0].unit_key != pair[1].unit_key)
    );
    hash.sequence("frontier", &frontier, |hash, read| {
        hash.field("unit", &read.unit_key);
        hash.field(
            "kind",
            match read.kind {
                super::super::unit_summaries::ReadKind::ReexportHop => b"reexport_hop",
                super::super::unit_summaries::ReadKind::ModuleHop => b"module_hop",
                super::super::unit_summaries::ReadKind::Endpoint => b"endpoint",
                super::super::unit_summaries::ReadKind::Absence => b"absence",
                super::super::unit_summaries::ReadKind::ClosureBindings => b"closure_bindings",
                super::super::unit_summaries::ReadKind::TraitEndpoint => b"trait_endpoint",
            },
        );
        hash.field(
            "availability",
            match read.availability {
                TopologyAvailability::Present => b"present",
                TopologyAvailability::Absent => b"absent",
                TopologyAvailability::Unavailable => b"unavailable",
            },
        );
        // selected is an attempt-local allocation, never content identity.
    });
    projections.sort_unstable_by_key(|&(unit, reader, _)| (unit, reader));
    assert!(
        projections
            .windows(2)
            .all(|pair| (pair[0].0, pair[0].1) != (pair[1].0, pair[1].1))
    );
    hash.sequence(
        "projections",
        &projections,
        |hash, (unit, reader, digest)| {
            assert!(
                frontier
                    .binary_search_by_key(unit, |read| read.unit_key)
                    .is_ok(),
                "a projection names a frontier unit: {unit:?}"
            );
            hash.field("unit", unit);
            hash.field("reader", reader.as_str().as_bytes());
            hash.field("projection", digest);
        },
    );
    TopologyDigest(hash.finish())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ForeignVerificationKey {
    role: &'static str,
    writer_changes: Option<(brokk_bifrost_core::attribution::ConnectionTag, u64)>,
    reader: foreign_capture::Reader,
    summary_identity: Option<SummaryDigest>,
    foreign_frontier: Vec<(CrateKey, i64)>,
    selected: Option<i64>,
    availability: TopologyAvailability,
}
impl RetainedBytes for ForeignVerificationKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.foreign_frontier.retained_bytes()
            - std::mem::size_of_val(&self.foreign_frontier)
    }
}
/// Memo value: the capture beside the FULL verification key it answers.
/// The region is keyed by a 64-bit digest of that key (see `memo_id`), so two
/// keys can collide; every hit compares the full key and treats a mismatch as
/// a miss. Nothing is interned: the key lives and dies with its entry.
struct ForeignMemoEntry {
    /// None only for request-only captures that never entered the region.
    scope: Option<ForeignScopeHandle>,
    capture: foreign_capture::KeyCapture,
}
/// One charged scope allocation shared by the entries of a batch. The first
/// entry weighs it for eviction, so reclaim sees it as reclaimable while the
/// charge itself stays live until the last holder drops.
type ForeignScopeHandle = brokk_bifrost_core::retention_budget::SharedAllocation<
    brokk_bifrost_core::retention_budget::Accounted<ForeignVerificationKey>,
>;
/// The charge field, the Arc control block and the shared backing that a
/// charged scope allocates beyond its key.
const SCOPE_ALLOCATION_OVERHEAD_BYTES: usize =
    std::mem::size_of::<AllocationCharge>() + 2 * std::mem::size_of::<usize>() + 64;
impl RetainedBytes for ForeignMemoEntry {
    fn retained_bytes(&self) -> usize {
        // The scope charges itself once; an entry weighs its slot, capture and
        // scope pointer. An uncharged scope weighs usize::MAX: the entry is
        // refused and stays request-only.
        std::mem::size_of::<Self>()
            .saturating_add(
                self.scope
                    .as_ref()
                    .map_or(0, |scope| scope.retained_bytes()),
            )
            .saturating_add(self.capture.retained_bytes())
            - std::mem::size_of_val(&self.capture)
    }
    fn eviction_bytes(&self) -> usize {
        self.retained_bytes()
            .saturating_add(self.scope.as_ref().map_or(0, |scope| {
                scope
                    .eviction_bytes()
                    .saturating_sub(scope.retained_bytes())
            }))
    }
    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) -> Option<(u64, bool)> {
        self.scope.reclaimable_bytes_as_resident(
            entry_charge,
            backing,
            already_selected_shared,
            owner_accounted,
        )
    }
    fn residency_charge(&self) -> Option<&AllocationCharge> {
        self.scope.residency_charge()
    }
}
/// Stable (fixed-key SipHash) 64-bit digest of a scope, computed once per
/// batch: a frontier-dependent scope holds every selected provider.
fn scope_hash(scope: &ForeignVerificationKey) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    scope.hash(&mut hasher);
    hasher.finish()
}
/// Region key for one lookup under a scope digest.
fn memo_id(scope_hash: u64, lookup: &foreign_capture::LookupKey) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    hasher.write_u64(scope_hash);
    lookup.hash(&mut hasher);
    hasher.finish()
}
#[derive(Clone, Copy)]
struct ForeignVerificationResult {
    digest: CrateKey,
    rows: usize,
    calls: usize,
    memo_hits: usize,
}
impl RetainedBytes for ForeignVerificationResult {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

pub(in crate::analyzer::store) struct ForeignVerificationMemo {
    owner: RetentionBudget,
    results: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache<u64, ForeignMemoEntry>,
}
#[derive(Clone, Copy)]
struct ForeignVerificationContext<'a> {
    consumer: CrateKey,
    selection: &'a TopologyRead,
    summary_identity: Option<SummaryDigest>,
    reads: &'a [TopologyRead],
    summaries: &'a [(CrateKey, i64)],
    cancellation: &'a crate::CancellationToken,
}
impl ForeignVerificationMemo {
    pub(in crate::analyzer::store) fn new(owner: &RetentionBudget) -> Self {
        Self {
            owner: owner.clone(),
            results: brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache::new(
                owner.region("store.rust-foreign-verification-request", None),
            ),
        }
    }
    fn verify(
        &self,
        conn: &Connection,
        record: &super::super::cache_budget::RustForeignWitness,
        reader: foreign_capture::Reader,
        context: ForeignVerificationContext<'_>,
    ) -> Result<(ForeignVerificationResult, bool)> {
        let (captures, mut result, hit) =
            self.acquire_captures(conn, &record.keys, reader, context)?;
        let proof = if reader.uses_consumer_identity() {
            // Only inventories normalize per consumer, which needs owned rows:
            // the copy is charged while normalization holds it.
            let owned: Vec<_> = captures.iter().map(|entry| entry.capture.clone()).collect();
            let _copy = AllocationCharge::acquire_required(&self.owner, owned.retained_bytes());
            foreign_capture::normalize(reader, owned, Some(context.consumer))?
                .pop()
                .expect("one verified unit")
                .digest
        } else {
            // Other projections hash the shared charged rows; only the keys
            // are copied, charged while the evidence holds them.
            let keys: Vec<_> = captures
                .iter()
                .map(|entry| {
                    (
                        entry.capture.key.clone(),
                        foreign_capture::key_digest(reader, &entry.capture),
                    )
                })
                .collect();
            let _copy = AllocationCharge::acquire_required(&self.owner, keys.retained_bytes());
            foreign_capture::evidence(reader, keys)
                .pop()
                .expect("one verified unit")
                .digest
        };
        result.digest = proof;
        Ok((result, hit))
    }
    fn acquire_captures(
        &self,
        conn: &Connection,
        keys: &[foreign_capture::LookupKey],
        reader: foreign_capture::Reader,
        context: ForeignVerificationContext<'_>,
    ) -> Result<(
        Vec<brokk_bifrost_core::retention_budget::BudgetedValue<ForeignMemoEntry>>,
        ForeignVerificationResult,
        bool,
    )> {
        let ForeignVerificationContext {
            consumer: _,
            selection,
            summary_identity,
            reads,
            summaries,
            cancellation,
        } = context;
        assert!(keys.iter().all(|key| key.unit_key() == selection.unit_key));
        let tag = brokk_bifrost_core::cache_db::sql_profile::connection_tag(conn);
        let role = brokk_bifrost_core::cache_db::sql_profile::connection_role(conn);
        let writer_changes =
            (!conn.is_readonly("main")?).then(|| tag.map(|tag| (tag, conn.total_changes())));
        assert!(
            keys.windows(2).all(|pair| pair[0] < pair[1]),
            "acquire per-key flights in canonical order to prevent cross-consumer wait cycles"
        );
        let mut captures: Vec<_> = (0..keys.len()).map(|_| None).collect();
        let mut leaders = Vec::new();
        let mut uncached = Vec::new();
        let mut hits = 0;
        use brokk_bifrost_core::budgeted_value_cache::BudgetedValueAcquisition;
        let mut scope = role.zip(tag).map(|(role, _)| {
            let key = ForeignVerificationKey {
                role,
                writer_changes: writer_changes.flatten(),
                reader,
                summary_identity,
                selected: selection.selected,
                availability: selection.availability,
                foreign_frontier: if reader.unit_local() {
                    Vec::new()
                } else {
                    reads
                        .iter()
                        .filter_map(|read| read.selected.map(|id| (read.unit_key, id)))
                        .collect()
                },
            };
            (scope_hash(&key), key)
        });
        let mut batch_ids = std::collections::HashSet::new();
        // An equal, already charged scope found on a hit: published entries
        // share it instead of allocating another copy of the frontier.
        let mut resident_scope: Option<
            std::sync::Arc<brokk_bifrost_core::retention_budget::Accounted<ForeignVerificationKey>>,
        > = None;
        // Flights are acquired in ascending digest order, one total order for
        // every batch, so two batches whose keys collide cannot wait on each
        // other in opposite orders. Without a scope nothing is cached.
        let mut order: Vec<(u64, usize)> = keys
            .iter()
            .enumerate()
            .map(|(ordinal, lookup)| {
                (
                    scope.as_ref().map_or(0, |(hash, _)| memo_id(*hash, lookup)),
                    ordinal,
                )
            })
            .collect();
        if scope.is_some() {
            order.sort_unstable();
        }
        for (id, ordinal) in order {
            let lookup = &keys[ordinal];
            let Some((_, scope)) = scope.as_ref() else {
                uncached.push((ordinal, lookup.clone()));
                continue;
            };
            if !batch_ids.insert(id) {
                // Two distinct keys of this batch share a digest. The first
                // holds the flight until the batch finishes acquiring, so
                // waiting on it here would deadlock: compute this one
                // uncached instead.
                uncached.push((ordinal, lookup.clone()));
                continue;
            }
            match self.results.acquire(&id, cancellation).0 {
                BudgetedValueAcquisition::Cached { value } => {
                    // The full scope is compared once per distinct resident
                    // allocation; later hits on the same allocation are a
                    // pointer check. The lookup key is always compared.
                    let scope_matches = value.scope.as_ref().is_some_and(|held| {
                        resident_scope
                            .as_ref()
                            .is_some_and(|known| std::sync::Arc::ptr_eq(known, held.arc()))
                            || (&***held == scope && {
                                resident_scope.get_or_insert_with(|| held.arc().clone());
                                true
                            })
                    });
                    if scope_matches && value.capture.key == *lookup {
                        captures[ordinal] = Some(value);
                        hits += 1;
                    } else {
                        // A hash collision: the resident entry answers another
                        // key. Recompute without publishing over it.
                        uncached.push((ordinal, lookup.clone()));
                    }
                }
                BudgetedValueAcquisition::Leader { permit } => {
                    leaders.push((ordinal, lookup.clone(), permit))
                }
                BudgetedValueAcquisition::Cancelled => {
                    return Err(StoreError::cancelled("foreign verification wait cancelled"));
                }
                BudgetedValueAcquisition::Rejected => {
                    return Err(StoreError::new(format!(
                        "foreign verification rejected: request key {id}"
                    )));
                }
            }
        }
        let missing: Vec<_> = leaders
            .iter()
            .map(|(_, key, _)| key.clone())
            .chain(uncached.iter().map(|(_, key)| key.clone()))
            .collect();
        let mut rows = 0;
        let mut calls = 0;
        if !missing.is_empty() {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "foreign verification capture cancelled",
                ));
            }
            let direct = foreign_capture::capture_direct_raw(
                conn,
                reader,
                &missing,
                summaries,
                &self.owner,
                cancellation,
            )?;
            let decoded_rows = direct.decoded_rows;
            let _capture_budget = direct._budget;
            let fresh = direct.captures;
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled(
                    "foreign verification capture cancelled",
                ));
            }
            rows = decoded_rows;
            calls = 1;
            let mut fresh: BTreeMap<_, _> = fresh
                .into_iter()
                .map(|capture| (capture.key.clone(), capture))
                .collect();
            // Charge the scope only now that a miss publishes: a warm batch
            // compares against resident scopes and reserves nothing, so it
            // cannot evict the captures it is about to reuse. One charge is
            // shared by every entry published here.
            let shared = (!leaders.is_empty()).then(|| {
                if let Some(resident) = resident_scope.take() {
                    return resident;
                }
                let (_, key) = scope.take().expect("leaders imply a scope");
                let bytes = key.retained_bytes() + SCOPE_ALLOCATION_OVERHEAD_BYTES;
                std::sync::Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                        &self.owner,
                        key,
                        bytes,
                    ),
                )
            });
            for (ordinal, lookup, permit) in leaders {
                captures[ordinal] = Some(permit.publish_complete(ForeignMemoEntry {
                    scope: shared.clone().map(ForeignScopeHandle::new),
                    capture: fresh.remove(&lookup).expect("capture covers requested key"),
                }));
            }
            for (ordinal, lookup) in uncached {
                captures[ordinal] = Some(
                    brokk_bifrost_core::retention_budget::BudgetedValue::request_only(
                        ForeignMemoEntry {
                            scope: None,
                            capture: fresh
                                .remove(&lookup)
                                .expect("uncached capture covers requested key"),
                        },
                    ),
                );
            }
            assert!(fresh.is_empty());
        }
        let result = ForeignVerificationResult {
            digest: [0; 32],
            rows,
            calls,
            memo_hits: hits,
        };
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.foreign_verification_reader reader={} calls={} rows={} memo_hits={} keys={}",
                reader.as_str(),
                result.calls,
                result.rows,
                result.memo_hits,
                keys.len()
            )
        });
        Ok((
            captures
                .into_iter()
                .map(|capture| capture.expect("all requested captures acquired"))
                .collect(),
            result,
            calls == 0,
        ))
    }
}
impl Drop for ForeignVerificationMemo {
    fn drop(&mut self) {
        self.results.invalidate_all();
    }
}
fn capture_verification(
    conn: &Connection,
    reader: foreign_capture::Reader,
    keys: &[foreign_capture::LookupKey],
    consumer: CrateKey,
    summaries: &[(CrateKey, i64)],
    owner: &RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<ForeignVerificationResult> {
    let direct =
        foreign_capture::capture_direct_raw(conn, reader, keys, summaries, owner, cancellation)?;
    let decoded_rows = direct.decoded_rows;
    let _capture_budget = direct._budget;
    let actual = foreign_capture::normalize(
        reader,
        direct.captures,
        reader.uses_consumer_identity().then_some(consumer),
    )?;
    assert_eq!(actual.len(), 1);
    Ok(ForeignVerificationResult {
        digest: actual[0].digest,
        rows: decoded_rows,
        calls: 1,
        memo_hits: 0,
    })
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct ForeignVerificationEvent {
    pub consumer: CrateKey,
    pub consumed: CrateKey,
    pub reader: &'static str,
    pub key_digest: CrateKey,
    pub rows: usize,
    pub calls: usize,
    pub memo_hits: usize,
    pub cache_hit: bool,
    pub skipped_unchanged: bool,
    pub role: Option<&'static str>,
    pub writer_changes: Option<u64>,
    pub selected: Option<i64>,
    pub normalization_identity: Option<CrateKey>,
}
#[cfg(any(test, feature = "test-support"))]
fn note_verification(
    conn: &Connection,
    budget: &super::super::cache_budget::StoreCacheBudget,
    consumer: CrateKey,
    record: &super::super::cache_budget::RustForeignWitness,
    reader: foreign_capture::Reader,
    selection: &TopologyRead,
    result: Option<(ForeignVerificationResult, bool)>,
) {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    let mut hash = CanonicalHasher::new(b"bifrost-rust-verification-counter-key:v1");
    for key in &record.keys {
        hash.field(
            "key",
            &foreign_capture::key_digest(
                reader,
                &foreign_capture::KeyCapture {
                    key: key.clone(),
                    rows: Vec::new(),
                },
            ),
        );
    }
    let consumed = record
        .keys
        .first()
        .expect("retained witness has demanded keys")
        .unit_key();
    budget
        .rust_verification_events
        .lock()
        .unwrap()
        .push(ForeignVerificationEvent {
            consumer,
            consumed,
            reader: reader.as_str(),
            key_digest: hash.finish(),
            rows: result.map_or(0, |(result, hit)| if hit { 0 } else { result.rows }),
            calls: result.map_or(0, |(result, _)| result.calls),
            memo_hits: result.map_or(0, |(result, _)| result.memo_hits),
            cache_hit: result.is_some_and(|(_, hit)| hit),
            skipped_unchanged: result.is_none(),
            role: brokk_bifrost_core::cache_db::sql_profile::connection_role(conn),
            writer_changes: (!conn.is_readonly("main").expect("registered main database"))
                .then(|| conn.total_changes()),
            selected: selection.selected,
            normalization_identity: reader.uses_consumer_identity().then_some(consumer),
        });
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_foreign_verification_events_for_test(
    store: &super::super::AnalyzerStore,
) -> Vec<ForeignVerificationEvent> {
    std::mem::take(&mut *store.cache_budget.rust_verification_events.lock().unwrap())
}

// These domains are deliberately distinct: a summary publication is not its
// owning topology content key. SQL adapters preserve the existing scalar BLOB
// encoding, while Rust comparisons require the same domain on both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::analyzer::store) struct SummaryDigest(pub(in crate::analyzer::store) [u8; 32]);
impl SummaryDigest {
    pub(in crate::analyzer::store) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub(in crate::analyzer::store) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}
impl RetainedBytes for SummaryDigest {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
impl rusqlite::types::FromSql for SummaryDigest {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        <[u8; 32] as rusqlite::types::FromSql>::column_result(value).map(Self)
    }
}
impl rusqlite::types::ToSql for SummaryDigest {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(rusqlite::types::ToSqlOutput::Borrowed(
            rusqlite::types::ValueRef::Blob(self.as_bytes()),
        ))
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::analyzer::store) struct TopologyDigest(pub(in crate::analyzer::store) [u8; 32]);
impl TopologyDigest {
    pub(in crate::analyzer::store) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub(in crate::analyzer::store) fn as_slice(&self) -> &[u8] {
        &self.0
    }
}
impl RetainedBytes for TopologyDigest {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
impl rusqlite::types::FromSql for TopologyDigest {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        <[u8; 32] as rusqlite::types::FromSql>::column_result(value).map(Self)
    }
}
impl rusqlite::types::ToSql for TopologyDigest {
    fn to_sql(&self) -> rusqlite::Result<rusqlite::types::ToSqlOutput<'_>> {
        Ok(rusqlite::types::ToSqlOutput::Borrowed(
            rusqlite::types::ValueRef::Blob(self.as_bytes()),
        ))
    }
}

#[derive(Clone, Copy, Debug)]
pub(in crate::analyzer::store) struct SummaryPublication {
    pub(in crate::analyzer::store) summary_id: i64,
    pub(in crate::analyzer::store) digest: SummaryDigest,
    pub(in crate::analyzer::store) context_publication: TopologyDigest,
    pub(in crate::analyzer::store) inventory_sealed: bool,
}
impl RetainedBytes for SummaryPublication {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}
pub(in crate::analyzer::store) struct SelectedSummaryPublications {
    rows: BTreeMap<i64, SummaryPublication>,
    _charge: AllocationCharge,
}
impl std::ops::Deref for SelectedSummaryPublications {
    type Target = BTreeMap<i64, SummaryPublication>;
    fn deref(&self) -> &Self::Target {
        &self.rows
    }
}

// A summary attached to a different active unit key is conflicting, so none
// of the involved attachments may be reused or carried.
macro_rules! non_conflicted_active_attachment_sql {
    ($summary:literal, $unit:literal, $workspace:literal, $generation:literal, $revision:literal) => {
        concat!(
            "NOT EXISTS(SELECT 1 FROM main.resolution_unit_summary_versions other_version
          INDEXED BY resolution_unit_summary_versions_summary
          WHERE other_version.summary_id=",
            $summary,
            " AND other_version.workspace_id=",
            $workspace,
            " AND other_version.lang='rust' AND other_version.generation=",
            $generation,
            " AND other_version.unit_key<>",
            $unit,
            " AND other_version.valid_from<=",
            $revision,
            " AND (other_version.valid_until IS NULL OR ",
            $revision,
            "<other_version.valid_until))"
        )
    };
}
pub(in crate::analyzer::store) use non_conflicted_active_attachment_sql;

/// The rows macro also renders the integrity of a selected publication,
/// independent of input currentness: the crosswalk and the generic version row
/// name the same summary, and the header is the Rust crate unit it is selected
/// for. Derivation, request readers and the scheduler all render this one
/// predicate (`@integrity`); B4 folds it into its availability projection.
macro_rules! selected_publication_rows_sql {
    (@integrity $crosswalk:literal, $version:literal, $header:literal, $unit_key:literal) => {
        concat!($crosswalk, ".summary_id = ", $version, ".summary_id AND ", $header, ".unit_key = ", $unit_key,
            " AND ", $header, ".lang = 'rust' AND ", $header, ".unit_kind = 'rust_crate'")
    };
    ($selection:literal) => { concat!("SELECT selected.crate_key, rust_versions.summary_id
FROM ", $selection, " AS selected
JOIN main.rust_resolution_unit_summary_versions AS rust_versions
  ON rust_versions.workspace_id = ?1 AND rust_versions.lang = 'rust' AND rust_versions.generation = ?2
 AND rust_versions.unit_key = selected.crate_key AND rust_versions.summary_id = selected.summary_id
JOIN main.resolution_unit_summary_versions AS versions
  ON versions.workspace_id = rust_versions.workspace_id AND versions.lang = rust_versions.lang
 AND versions.generation = rust_versions.generation AND versions.unit_key = rust_versions.unit_key
 AND versions.profile_digest = rust_versions.profile_digest AND versions.valid_from = rust_versions.valid_from
JOIN main.resolution_unit_summaries AS summaries ON summaries.summary_id = rust_versions.summary_id
WHERE ", crate::analyzer::store::rust_crates::derivation::selected_publication_rows_sql!(@integrity "rust_versions", "versions", "summaries", "selected.crate_key"), "
  AND versions.valid_from <= ?3 AND (versions.valid_until IS NULL OR ?3 < versions.valid_until)
  AND summaries.publication_state = 'complete' AND summaries.derivation_identity = ?4
  AND summaries.producer_epoch = (SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')") };
}
pub(in crate::analyzer::store) use selected_publication_rows_sql;

/// The selected publication named by an exact summary id, for the carried
/// `(unit, pass handle, summary)` payload. This validates the summary on the
/// connection that will read it: the summary must be the current version for
/// the unit at the revision, its Rust attachment must name that summary,
/// and the header must be complete and of this derivation identity
/// and producer epoch. A `NULL` summary matches nothing, so unavailability is
/// explicit and never falls back to an older superseded summary.
macro_rules! selected_summary_publication_joins {
    (
        prefix: $prefix:literal,
        unit: $unit:literal,
        summary: $summary:literal,
        workspace: $workspace:literal,
        generation: $generation:literal,
        revision: $revision:literal,
        derivation_identity: $derivation:literal,
        profile_digest: $profile:literal,
        producer_epoch: $epoch:literal
    ) => {
        concat!(
            $prefix,
            " main.rust_resolution_unit_summary_versions AS rust_versions
JOIN main.resolution_unit_summary_versions AS versions
  ON versions.workspace_id = rust_versions.workspace_id AND versions.lang = rust_versions.lang
 AND versions.generation = rust_versions.generation AND versions.unit_key = rust_versions.unit_key
 AND versions.profile_digest = rust_versions.profile_digest AND versions.valid_from = rust_versions.valid_from
 AND versions.summary_id = rust_versions.summary_id
JOIN main.resolution_unit_summaries AS summaries ON summaries.summary_id = rust_versions.summary_id
JOIN main.rust_resolution_unit_summary_contexts AS publication_contexts
  ON publication_contexts.summary_id = rust_versions.summary_id
WHERE rust_versions.workspace_id = ",
            $workspace,
            " AND rust_versions.lang = 'rust' AND rust_versions.generation = ",
            $generation,
            " AND rust_versions.unit_key = ",
            $unit,
            " AND rust_versions.summary_id = ",
            $summary,
            " AND rust_versions.profile_digest = ",
            $profile,
            " AND versions.valid_from <= ",
            $revision,
            " AND (versions.valid_until IS NULL OR ",
            $revision,
            " < versions.valid_until)
  AND summaries.lang = 'rust' AND summaries.unit_kind = 'rust_crate'
  AND summaries.unit_key = ",
            $unit,
            " AND summaries.publication_state = 'complete' AND summaries.derivation_identity = ",
            $derivation,
            " AND summaries.producer_epoch = ",
            $epoch
        )
    };
}
pub(in crate::analyzer::store) use selected_summary_publication_joins;

/// The selected publication named by the carried `(unit, pass handle, summary)`
/// payload. Unlike [`selected_publication_rows_sql`] this seeks the exact
/// summary the scheduler handed over: a `NULL` summary is explicit
/// unavailability, never an older superseded publication. Parameters: workspace, generation,
/// revision, derivation identity, JSON payload. SQLite may index the carried
/// CTE automatically; it contains only the charged, request-local selection,
/// while persisted versions must be sought by the carried key.
pub(in crate::analyzer::store) const SELECTED_SUMMARY_IDENTITIES_SQL: &str = concat!(
    "WITH carried(crate_key,pass_unit_id,summary_id) AS MATERIALIZED (
       SELECT unhex(value->>0),value->>1,value->>2 FROM json_each(?5)
     ), selected AS (
       SELECT carried.crate_key,carried.pass_unit_id,rust_versions.summary_id
       FROM carried
       CROSS JOIN main.rust_resolution_unit_summary_versions AS rust_versions
         ON rust_versions.workspace_id=?1 AND rust_versions.lang='rust'
        AND rust_versions.generation=?2 AND rust_versions.unit_key=carried.crate_key
        AND rust_versions.summary_id=carried.summary_id
       CROSS JOIN main.resolution_unit_summary_versions AS versions
         ON versions.workspace_id=rust_versions.workspace_id AND versions.lang=rust_versions.lang
        AND versions.generation=rust_versions.generation AND versions.unit_key=rust_versions.unit_key
        AND versions.profile_digest=rust_versions.profile_digest
        AND versions.valid_from=rust_versions.valid_from
        AND versions.summary_id=rust_versions.summary_id
        AND versions.valid_from<=?3
        AND (versions.valid_until IS NULL OR ?3<versions.valid_until)
       CROSS JOIN main.resolution_unit_summaries AS summaries ON summaries.summary_id=rust_versions.summary_id
       WHERE carried.summary_id IS NOT NULL AND ",
    selected_publication_rows_sql!(@integrity "rust_versions", "versions", "summaries", "carried.crate_key"),
    "
         AND summaries.publication_state='complete' AND summaries.derivation_identity=?4
         AND summaries.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
     )
     SELECT candidate.summary_id,candidate.summary_digest,context.digest,
       EXISTS(SELECT 1 FROM main.rust_summary_inventory_seals seal WHERE seal.summary_id=candidate.summary_id)
     FROM selected
     JOIN main.resolution_unit_summaries candidate ON candidate.summary_id=selected.summary_id
     JOIN main.resolution_unit_summary_reads context ON context.summary_id=candidate.summary_id
       AND context.kind='context_publication'
     WHERE (SELECT count(*) FROM main.resolution_unit_summary_reads recorded
       WHERE recorded.summary_id=candidate.summary_id AND recorded.kind='context_publication')=1
       AND candidate.unit_key=selected.crate_key AND candidate.lang='rust'
       AND candidate.unit_kind='rust_crate' AND ",
    super::super::unit_summaries::summary_intact!(),
    " ORDER BY selected.crate_key"
);

pub(in crate::analyzer::store) fn selected_summary_publications(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    selections: impl IntoIterator<Item = (CrateKey, i64, Option<i64>)>,
    owner: &RetentionBudget,
) -> Result<SelectedSummaryPublications> {
    let selections = selections
        .into_iter()
        .map(|(unit, topology, summary)| {
            (
                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit),
                topology,
                summary,
            )
        })
        .collect::<Vec<_>>();
    let _selections_charge = AllocationCharge::acquire_required(owner, selections.retained_bytes());
    let encoded = serde_json::to_string(&selections).expect("publication selections serialize");
    let _encoded_charge = AllocationCharge::acquire_required(
        owner,
        brokk_bifrost_core::allocation_size::allocation_size(encoded.capacity()),
    );
    let rows: BTreeMap<i64, SummaryPublication> = conn
        .prepare_cached(SELECTED_SUMMARY_IDENTITIES_SQL)?
        .query_map(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                snapshot.revision,
                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity(),
                encoded
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    SummaryPublication {
                        summary_id: row.get(0)?,
                        digest: row.get(1)?,
                        context_publication: row.get(2)?,
                        inventory_sealed: row.get(3)?,
                    },
                ))
            },
        )?
        .collect::<rusqlite::Result<_>>()?;
    let mut census = crate::analyzer::store::cache_budget::RetainedHeap::allocated();
    census.btree_map(&rows);
    let charge = AllocationCharge::acquire_required(owner, census.total());
    Ok(SelectedSummaryPublications {
        rows,
        _charge: charge,
    })
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct SelectedFrontier {
    pub(in crate::analyzer::store) unit_key: CrateKey,
    pub(in crate::analyzer::store) content_key: TopologyDigest,
}

pub(in crate::analyzer::store) struct VerifiedFrontier {
    pub(in crate::analyzer::store) publication_context: Option<CrateKey>,
    pub(in crate::analyzer::store) content_key: TopologyDigest,
    pub(in crate::analyzer::store) reads: Vec<TopologyRead>,
}

pub(in crate::analyzer::store) struct FrontierSelection<'a> {
    pub(in crate::analyzer::store) identities: Option<&'a BTreeMap<i64, SummaryPublication>>,
    pub(in crate::analyzer::store) changes: Option<&'a foreign_capture::SummaryChangeMemo>,
    pub(in crate::analyzer::store) publications_verified: bool,
    pub(in crate::analyzer::store) read: &'a mut dyn FnMut(CrateKey) -> Result<TopologyRead>,
}
/// Why verifying one acquired frontier refused. The reason is produced by the
/// verification that ran; nothing re-acquires evidence to explain a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::analyzer::store) enum FrontierRefusal {
    CorruptGlobalEvidence,
    RawInputMoved,
    AvailabilityMoved {
        unit: CrateKey,
    },
    /// A selected, present provider has no exact complete summary.
    SelectedPublicationMissing {
        unit: CrateKey,
    },
    /// A staged or resolved selection left a selected unit without a publication.
    SelectionUnpublished,
    ContentKeyMoved,
    ProviderContentChanged {
        unit: CrateKey,
        reader: foreign_capture::Reader,
    },
}

/// The one outcome of acquiring and verifying a consumer's retained frontier.
/// A missing frontier proves nothing, so even with a proven-current input it
/// never admits a consumer; a failed one reports why it failed.
pub(in crate::analyzer::store) enum RetainedFrontier {
    Missing,
    AcquiredFailed(FrontierRefusal),
    Verified(VerifiedFrontier),
}
impl RetainedFrontier {
    pub(in crate::analyzer::store) fn verified(self) -> Option<VerifiedFrontier> {
        match self {
            Self::Verified(verified) => Some(verified),
            Self::Missing | Self::AcquiredFailed(_) => None,
        }
    }
}

pub(in crate::analyzer::store) fn verify_retained_frontier(
    conn: &Connection,
    budget: &super::super::cache_budget::StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    selected: SelectedFrontier,
    raw_input: Option<&CrateKey>,
    cancellation: &crate::CancellationToken,
    mut select: impl FnMut(CrateKey) -> Result<TopologyRead>,
) -> Result<Option<VerifiedFrontier>> {
    Ok(verify_retained_frontier_at(
        conn,
        budget,
        snapshot,
        selected,
        raw_input,
        cancellation,
        FrontierSelection {
            identities: None,
            changes: None,
            publications_verified: false,
            read: &mut select,
        },
    )?
    .verified())
}

pub(in crate::analyzer::store) fn verify_retained_frontier_at(
    conn: &Connection,
    budget: &super::super::cache_budget::StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    selected: SelectedFrontier,
    raw_input: Option<&CrateKey>,
    cancellation: &crate::CancellationToken,
    selection: FrontierSelection<'_>,
) -> Result<RetainedFrontier> {
    #[cfg(any(test, feature = "test-support"))]
    let _verification = cancellation.enter_phase("test: rust retained frontier verification");
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            "foreign frontier verification cancelled",
        ));
    }
    let pin = conn
        .is_autocommit()
        .then(|| {
            rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Deferred)
        })
        .transpose()?;
    let Some(acquired) = super::super::rust_frontier_evidence::acquire(
        conn,
        budget,
        snapshot,
        selected,
        raw_input,
        cancellation,
    )?
    else {
        return Ok(RetainedFrontier::Missing);
    };
    let verified = match verify_acquired_frontier_at(
        conn,
        budget,
        snapshot,
        &acquired,
        raw_input,
        cancellation,
        selection,
    )? {
        Ok(verified) => RetainedFrontier::Verified(verified),
        Err(refusal) => RetainedFrontier::AcquiredFailed(refusal),
    };
    if let Some(pin) = pin {
        pin.commit()?;
    }
    Ok(verified)
}

pub(in crate::analyzer::store) fn verify_acquired_frontier_at(
    conn: &Connection,
    budget: &super::super::cache_budget::StoreCacheBudget,
    snapshot: &WorkspaceSnapshotId,
    acquired: &super::super::rust_frontier_evidence::FrontierCandidate,
    raw_input: Option<&CrateKey>,
    cancellation: &crate::CancellationToken,
    selection: FrontierSelection<'_>,
) -> Result<std::result::Result<VerifiedFrontier, FrontierRefusal>> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled(
            "foreign frontier verification cancelled",
        ));
    }
    use super::super::rust_frontier_evidence::FrontierCandidate;
    let consumer = acquired.consumer();
    let frontier = acquired.metadata();
    if raw_input.is_some_and(|raw| raw != &frontier.raw_input) {
        return Ok(Err(FrontierRefusal::RawInputMoved));
    }
    let mut reads = Vec::with_capacity(frontier.availability.len());
    for &(unit, availability, kind) in frontier.availability {
        let read = (selection.read)(unit)?;
        assert_eq!(read.unit_key, unit);
        if read.availability != availability || read.kind != kind {
            return Ok(Err(FrontierRefusal::AvailabilityMoved { unit }));
        }
        reads.push(read);
    }
    reads.sort_unstable_by_key(|read| read.unit_key);
    let owned_publications = if selection.identities.is_none() {
        Some(selected_summary_publications(
            conn,
            snapshot,
            reads.iter().filter_map(|read| {
                read.selected
                    .map(|topology| (read.unit_key, topology, read.summary))
            }),
            &budget.owner,
        )?)
    } else {
        None
    };
    let publications = selection
        .identities
        .or(owned_publications.as_deref())
        .expect("one current-publication selection per verification");
    let mut identities = reads
        .iter()
        .map(|read| {
            (
                read.unit_key,
                read.summary
                    .and_then(|id| publications.get(&id).map(|publication| publication.digest)),
            )
        })
        .collect::<Vec<_>>();
    identities.sort_unstable_by_key(|(unit, _)| *unit);
    // A selected topology without its exact complete summary is unavailable,
    // not an absent publication with an unchanged identity.
    if let Some((_, (unit, _))) = reads
        .iter()
        .zip(&identities)
        .find(|(read, (unit, digest))| {
            debug_assert_eq!(read.unit_key, *unit);
            read.availability == TopologyAvailability::Present
                && read.selected.is_some()
                && digest.is_none()
        })
    {
        return Ok(Err(FrontierRefusal::SelectedPublicationMissing {
            unit: *unit,
        }));
    }
    // Provider metadata is looked up per member and per replayed reader, so it
    // is keyed once here instead of scanned for each of them.
    let read_index: HashMap<CrateKey, usize> = reads
        .iter()
        .enumerate()
        .map(|(index, read)| (read.unit_key, index))
        .collect();
    let identity_of = |identities: &[(CrateKey, Option<SummaryDigest>)], unit: CrateKey| {
        identities
            .binary_search_by_key(&unit, |(key, _)| *key)
            .map(|index| identities[index].1)
    };
    let previous: BTreeMap<_, _> = frontier.identities.iter().copied().collect();
    let changed: BTreeSet<_> = identities
        .iter()
        .filter_map(|(unit, identity)| (previous.get(unit) != Some(identity)).then_some(*unit))
        .collect();
    // The exact carried summary is checked against its current attachment;
    // the publication writer validates its content witness before attachment.
    // These per-provider indexes stay live through replay, while reader
    // captures are admitted against the same owner, so they are charged for
    // that long. A B-tree entry is charged with one link, as btree_map_slot_bytes.
    let _replay_index_charge = AllocationCharge::acquire_required(
        &budget.owner,
        brokk_bifrost_core::hash::allocated_table_slot_bytes::<(CrateKey, usize)>(
            read_index.capacity(),
        ) + brokk_bifrost_core::hash::btree_map_slot_bytes(&previous)
            + changed.len() * (std::mem::size_of::<CrateKey>() + std::mem::size_of::<usize>()),
    );
    let scoped;
    let (evidence, scoped) = match acquired {
        FrontierCandidate::Hot(hot) => (Some(&*hot.evidence), None),
        FrontierCandidate::Durable(durable) => {
            scoped = match durable.load_evidence(conn, budget, &changed, cancellation) {
                Ok(scope) => scope,
                Err(error)
                    if durable.global
                        && super::super::rust_frontier_evidence::is_candidate_integrity_error(
                            &error,
                        ) =>
                {
                    return Ok(Err(FrontierRefusal::CorruptGlobalEvidence));
                }
                Err(error) => return Err(error),
            };
            (scoped.as_ref().map(|scope| &scope.arena), scoped.as_ref())
        }
    };
    let mut records = Vec::new();
    for &(unit, reader, expected) in frontier.members {
        if !changed.contains(&unit) {
            #[cfg(any(test, feature = "test-support"))]
            if let FrontierCandidate::Hot(hot) = acquired {
                note_verification(
                    conn,
                    budget,
                    consumer,
                    &hot.evidence
                        .witness(unit, reader, &expected, None)
                        .expect("digest-bound member"),
                    reader,
                    &reads[*read_index.get(&unit).expect("recorded unit")],
                    None,
                );
            }
            continue;
        }
        if evidence.is_none()
            && matches!(acquired, FrontierCandidate::Durable(durable) if durable.global)
        {
            return Ok(Err(FrontierRefusal::CorruptGlobalEvidence));
        }
        let evidence = evidence.expect("changed reader has validated evidence");
        let diff = if let (Some(changes), Some(old), Some(new)) = (
            selection.changes,
            previous.get(&unit).copied().flatten(),
            identity_of(&identities, unit).ok().flatten(),
        ) {
            if old != new {
                changes.acquire(conn, old, new)?
            } else {
                None
            }
        } else {
            None
        };
        let diff = diff.as_deref().and_then(Option::as_ref);
        if let Some(diff) = diff {
            let disjoint = if let Some(scope) = scoped {
                let sql = scope.sql_disjoint(conn, budget, (unit, reader, expected), diff)?;
                #[cfg(any(test, feature = "test-support"))]
                assert_eq!(
                    sql,
                    evidence.disjoint(unit, reader, &expected, diff),
                    "SQL/Rust footprint verdict: consumer={consumer:?}, unit={unit:?}, reader={reader:?}"
                );
                sql
            } else {
                evidence.disjoint(unit, reader, &expected, diff)
            };
            if disjoint {
                continue;
            }
        }
        let Some(selected_record) = evidence.witness(unit, reader, &expected, diff) else {
            if diff.is_none()
                && matches!(acquired, FrontierCandidate::Durable(durable) if durable.global)
            {
                return Ok(Err(FrontierRefusal::CorruptGlobalEvidence));
            }
            continue;
        };
        crate::profiling::note_with(|| {
            format!(
                "rust_crates.footprint_intersection consumer={} unit={} reader={} keys={:?}",
                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&consumer),
                brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit),
                reader.as_str(),
                selected_record.keys
            )
        });
        let charge = AllocationCharge::acquire_required(
            &budget.owner,
            selected_record.retained_bytes() - std::mem::size_of_val(&selected_record),
        );
        records.push((reader, selected_record, charge));
    }
    let _records_charge = AllocationCharge::acquire_required(
        &budget.owner,
        brokk_bifrost_core::allocation_size::allocation_size(
            records.capacity()
                * std::mem::size_of::<(
                    foreign_capture::Reader,
                    super::super::cache_budget::RustForeignWitness,
                    AllocationCharge,
                )>(),
        ),
    );
    if records.is_empty() {
        if !selection.publications_verified
            && !all_selected_publications_exist(conn, snapshot, &reads, None)?
        {
            return Ok(Err(FrontierRefusal::SelectionUnpublished));
        }
        acquired.advance_identities(budget, snapshot, identities);
        #[cfg(any(test, feature = "test-support"))]
        budget.rust_frontier_counts[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        return Ok(Ok(VerifiedFrontier {
            content_key: frontier.content_key,
            publication_context: frontier.publication_context,
            reads,
        }));
    }
    if !selection.publications_verified
        && !all_selected_publications_exist(conn, snapshot, &reads, None)?
    {
        return Ok(Err(FrontierRefusal::SelectionUnpublished));
    }
    let mut summaries = Vec::new();
    for read in &reads {
        if read.selected.is_none() || read.availability != TopologyAvailability::Present {
            continue;
        }
        let Some(publication) = read.summary.and_then(|summary| publications.get(&summary)) else {
            return Ok(Err(FrontierRefusal::SelectedPublicationMissing {
                unit: read.unit_key,
            }));
        };
        summaries.push((read.unit_key, publication.summary_id));
    }
    let _summaries_charge =
        AllocationCharge::acquire_required(&budget.owner, summaries.retained_bytes());
    for (reader, record, _charge) in records {
        let unit = record
            .keys
            .first()
            .expect("retained witness has keys")
            .unit_key();
        let selection = &reads[*read_index
            .get(&unit)
            .expect("recorded reader has an admitted unit")];
        let (actual, hit) = match &budget.rust_verification {
            Some(memo) => memo.verify(
                conn,
                &record,
                reader,
                ForeignVerificationContext {
                    consumer,
                    selection,
                    summary_identity: identity_of(&identities, unit).expect("recorded identity"),
                    reads: &reads,
                    summaries: &summaries,
                    cancellation,
                },
            )?,
            None => (
                capture_verification(
                    conn,
                    reader,
                    &record.keys,
                    consumer,
                    &summaries,
                    &budget.owner,
                    cancellation,
                )?,
                false,
            ),
        };
        #[cfg(any(test, feature = "test-support"))]
        note_verification(
            conn,
            budget,
            consumer,
            &record,
            reader,
            selection,
            Some((actual, hit)),
        );
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = hit;
        if actual.digest != record.digest {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.foreign_content_changed consumer={} unit={} reader={} old={} new={} keys={:?}",
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&consumer),
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit),
                    reader.as_str(),
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&record.digest),
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&actual.digest),
                    record.keys,
                )
            });
            return Ok(Err(FrontierRefusal::ProviderContentChanged {
                unit,
                reader,
            }));
        }
    }
    acquired.advance_identities(budget, snapshot, identities);
    #[cfg(any(test, feature = "test-support"))]
    budget.rust_frontier_counts[1].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    Ok(Ok(VerifiedFrontier {
        content_key: frontier.content_key,
        publication_context: frontier.publication_context,
        reads,
    }))
}

/// Admit `key` as a foreign read. `scheduled` is the pass's scheduled Cargo
/// targets: a unit in it without a live selection is Unavailable, any other
/// unit without one is Absent.
#[cfg(test)]
pub(super) fn admit_foreign_unit(
    conn: &Connection,
    scheduled: &HashSet<CrateKey>,
    key: CrateKey,
) -> Result<TopologyRead> {
    let selected = conn
        .prepare_cached(
            "SELECT unit_id, summary_id FROM temp.rust_schedule_live WHERE crate_key=?1",
        )?
        .query_row([key.as_slice()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
        })
        .optional()?;
    let (unit_id, slot) = match selected {
        Some((unit_id, Some(summary_id))) => (Some(unit_id), LiveSummarySlot::Admitted(summary_id)),
        Some((_unit_id, None)) => (None, LiveSummarySlot::Unavailable),
        None => (None, LiveSummarySlot::Missing),
    };
    Ok(topology_read(key, unit_id, slot, scheduled))
}

fn topology_read(
    key: CrateKey,
    selected: Option<i64>,
    slot: LiveSummarySlot,
    scheduled: &HashSet<CrateKey>,
) -> TopologyRead {
    // A live row with no admitted summary is explicitly unavailable, not a
    // present provider a reader may inspect: the handoff carries the exact
    // publication, and NULL never falls back to a superseded one.
    let (selected, summary, availability) = match slot {
        LiveSummarySlot::Admitted(summary) => {
            debug_assert!(
                selected.is_some(),
                "an admitted summary belongs to a selected topology"
            );
            (selected, Some(summary), TopologyAvailability::Present)
        }
        LiveSummarySlot::Unavailable => (None, None, TopologyAvailability::Unavailable),
        LiveSummarySlot::Missing => (
            None,
            None,
            if scheduled.contains(&key) {
                TopologyAvailability::Unavailable
            } else {
                TopologyAvailability::Absent
            },
        ),
    };
    TopologyRead {
        unit_key: key,
        selected,
        summary,
        availability,
        kind: super::super::unit_summaries::ReadKind::ClosureBindings,
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static TOPOLOGY_STATEMENT: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

pub(crate) const CHECK_SELECTED_PUBLICATIONS_SQL: &str = concat!(
    "SELECT NOT EXISTS (
  SELECT 1 FROM json_each(?1) AS requested
  WHERE requested.value->>1 IS NULL OR NOT EXISTS (
    SELECT 1 ",
    selected_summary_publication_joins!(
        prefix: "FROM",
        unit: "unhex(requested.value->>0)",
        summary: "requested.value->>1",
        workspace: "?2",
        generation: "?3",
        revision: "?4",
        derivation_identity: "?5",
        profile_digest: "zeroblob(32)",
        producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    ),
    "
  )
)"
);

/// Whether every crate selected at a revision keeps the selected publication
/// that covers that revision. Parameters: workspace, generation, revision,
/// Rust unit-summary derivation identity.
pub(in crate::analyzer::store) const HISTORICAL_SUMMARIES_COVERED_SQL: &str = concat!(
    "SELECT
  ((SELECT count(*)=2 AND coalesce(min(discovery_complete),0)=1
    FROM main.rust_unit_manifest_binding_receipts
    WHERE workspace_id=?1 AND lang='rust' AND generation=?2 AND revision=?3
      AND derivation_identity=?4 AND roster IN ('cargo','detached'))
   AND NOT EXISTS(SELECT 1 FROM main.rust_package_route_active_attempts
     WHERE workspace_id=?1 AND generation=?2 AND revision=?3)
   AND NOT EXISTS(
     SELECT 1 FROM main.rust_unit_manifest_bindings AS invalid
     WHERE invalid.workspace_id=?1 AND invalid.lang='rust' AND invalid.generation=?2
       AND invalid.valid_from<=?3 AND (invalid.valid_until IS NULL OR ?3<invalid.valid_until)
       AND (invalid.eligible IS NULL OR invalid.eligible NOT IN (0,1)
         OR (invalid.manifest_file_version_id IS NULL AND invalid.eligible<>1)
         OR (invalid.manifest_file_version_id IS NOT NULL AND NOT EXISTS(
           SELECT 1 FROM main.workspace_file_versions AS f
           WHERE f.file_version_id=invalid.manifest_file_version_id
             AND f.workspace_id=?1 AND f.lang='rust' AND f.generation=?2
             AND f.input_kind='configuration' AND f.file_present=1
             AND f.valid_from<=?3 AND (f.valid_until IS NULL OR ?3<f.valid_until)))))
   AND NOT EXISTS(
     SELECT 1 FROM main.rust_unit_manifest_bindings AS duplicate
     WHERE duplicate.workspace_id=?1 AND duplicate.lang='rust'
       AND duplicate.generation=?2
       AND duplicate.valid_from<=?3
       AND (duplicate.valid_until IS NULL OR ?3<duplicate.valid_until)
     GROUP BY duplicate.unit_key HAVING count(*)<>1))
  AND NOT EXISTS (
  SELECT 1 FROM main.rust_unit_manifest_bindings AS b
  WHERE b.workspace_id = ?1 AND b.lang = 'rust' AND b.generation = ?2
    AND b.valid_from <= ?3 AND (b.valid_until IS NULL OR ?3 < b.valid_until)
    AND b.eligible = 1
    AND NOT EXISTS (
      SELECT 1 FROM main.resolution_unit_summary_versions AS v
      JOIN main.resolution_unit_summaries AS candidate ON candidate.summary_id = v.summary_id
      JOIN main.rust_resolution_unit_summary_versions AS rv
        ON rv.workspace_id = v.workspace_id AND rv.lang = v.lang
       AND rv.generation = v.generation AND rv.unit_key = v.unit_key
       AND rv.profile_digest = v.profile_digest AND rv.valid_from = v.valid_from
       AND rv.summary_id = v.summary_id
      WHERE v.workspace_id = ?1 AND v.lang = 'rust' AND v.generation = ?2
        AND v.unit_key = b.unit_key AND v.profile_digest = zeroblob(32)
        AND v.valid_from <= ?3 AND (v.valid_until IS NULL OR ?3 < v.valid_until)
        AND candidate.lang='rust' AND candidate.unit_kind='rust_crate' AND candidate.unit_key=b.unit_key
        AND candidate.publication_state='complete' AND candidate.derivation_identity=?4
        AND candidate.producer_epoch=(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang='rust')
        AND ",
    super::super::unit_summaries::summary_intact!(),
    "
    )
  )"
);

/// The requested `[unit hex, summary id]` selections that have a live complete
/// summary for that exact summary id, as unit hex. Same parameters and
/// publication joins as CHECK_SELECTED_PUBLICATIONS_SQL.
pub(in crate::analyzer::store) const PUBLISHED_SELECTIONS_SQL: &str = concat!(
    "SELECT requested.value->>0 FROM json_each(?1) AS requested
  WHERE EXISTS (
    SELECT 1 ",
    selected_summary_publication_joins!(
        prefix: "FROM",
        unit: "unhex(requested.value->>0)",
        summary: "requested.value->>1",
        workspace: "?2",
        generation: "?3",
        revision: "?4",
        derivation_identity: "?5",
        profile_digest: "zeroblob(32)",
        producer_epoch: "(SELECT producer_epoch FROM main.resolution_producer_epochs WHERE lang = 'rust')"
    ),
    "
  )"
);

/// Confirm that every selected unit in `reads` (excluding any `already_checked`
/// subset) has a live complete summary for its selected topology. One statement
/// per call; avoids `records.is_empty()` or partial-staging bypasses when the
/// caller's selection closure did not check publication itself.
fn all_selected_publications_exist(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    reads: &[TopologyRead],
    already_checked: Option<&BTreeSet<CrateKey>>,
) -> Result<bool> {
    let selected: Vec<_> = reads
        .iter()
        .filter(|read| already_checked.is_none_or(|checked| !checked.contains(&read.unit_key)))
        .filter_map(|read| {
            read.selected.map(|_| {
                serde_json::json!([
                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&read.unit_key),
                    read.summary
                ])
            })
        })
        .collect();
    if selected.is_empty() {
        return Ok(true);
    }
    Ok(conn
        .prepare_cached(CHECK_SELECTED_PUBLICATIONS_SQL)?
        .query_row(
            params![
                serde_json::to_string(&selected).expect("selected publications serialize"),
                snapshot.workspace_id.as_str(),
                snapshot.generation.get(),
                snapshot.revision,
                super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                    .as_slice()
            ],
            |row| row.get(0),
        )?)
}

/// The projection of a unit's exports that a summary row belongs to and a foreign consumer
/// reads: the `surface` key column of `rust_resolution_unit_summary_exports_surface`. Library units
/// are analyzed with cfg(test) on, so every row is `Test` today. #12409 adds a production
/// projection of the same unit; its variant goes here, and the compiler then rejects every
/// exhaustive match on `Surface` (the output digest's among them) until each decides what it
/// does with it. Do not add a wildcard arm to such a match.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::analyzer::store) enum Surface {
    Test,
}

impl Surface {
    /// The stored `surface` column value.
    pub(in crate::analyzer::store) const fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
        }
    }

    /// The value of a stored `surface` column. The column's CHECK also admits
    /// `production`, which no writer produces until #12409 adds a variant for it.
    pub(in crate::analyzer::store) fn from_column(value: &str) -> Self {
        match value {
            "test" => Self::Test,
            other => panic!("no writer produces the export surface {other:?}"),
        }
    }
}

/// The ONE mapping from the kind of the consuming unit to the surface it reads of its
/// dependencies. Every reader asks this function; none names a surface itself. Every
/// consumer reads the test surface until #12409 separates library production consumers.
pub(in crate::analyzer::store) fn consumer_surface(consumer: RustCallerTargetKind) -> Surface {
    match consumer {
        RustCallerTargetKind::Library
        | RustCallerTargetKind::Binary
        | RustCallerTargetKind::Example
        | RustCallerTargetKind::Test
        | RustCallerTargetKind::Bench
        | RustCallerTargetKind::Build
        | RustCallerTargetKind::Detached => Surface::Test,
    }
}

/// The surface a raw capture reads. A capture is shared by every consumer of a dependency
/// (its memo key and its retained witness have no consumer), so every consumer kind must
/// map to one surface. When #12409 maps kinds to different surfaces this assertion fails
/// until the surface is part of the lookup key, the memo key and the retained witness.
pub(in crate::analyzer::store) fn shared_capture_surface() -> Surface {
    use RustCallerTargetKind::{Bench, Binary, Build, Detached, Example, Library, Test};
    let surface = consumer_surface(Library);
    // A mismatch would silently share one surface's capture with every consumer kind, so it
    // must fail in release builds too; seven enum comparisons per capture cost nothing.
    assert!(
        [Binary, Example, Test, Bench, Build, Detached]
            .into_iter()
            .all(|kind| consumer_surface(kind) == surface),
        "captures are shared across consumer kinds: the surface must join their keys first"
    );
    surface
}

/// What one consumer derivation saw: for every selected dependency, the
/// scheduler's topology and the summary resolved for it (`None`: unpublished).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedPublicationEvent {
    pub consumer: CrateKey,
    pub resolved: Vec<(CrateKey, i64, Option<i64>)>,
    pub unavailable_direct: Vec<CrateKey>,
    /// Scheduled units whose live slot is explicitly unavailable but which
    /// never enter cr_foreign because they are not direct dependencies.
    pub selected_unpublished: Vec<(CrateKey, i64)>,
}

#[cfg(any(test, feature = "test-support"))]
fn note_native_selected_publications(
    selection: &FrozenNativeSelection<'_>,
    events: &std::sync::Mutex<Vec<SelectedPublicationEvent>>,
    consumer: CrateKey,
    reads: &[TopologyRead],
    selections: &NativeSummarySelections,
    unavailable_direct: &HashSet<CrateKey>,
) -> Result<()> {
    let resolved = reads
        .iter()
        .filter_map(|read| {
            read.selected.map(|topology| {
                (
                    read.unit_key,
                    topology,
                    selections.rows.get(&read.unit_key).map(|row| row.1),
                )
            })
        })
        .collect();
    let selected_unpublished = selection
        .slots
        .iter()
        .filter_map(|(key, (unit, summary))| {
            (*summary == LiveSummarySlot::Unavailable && selection.visible(key))
                .then_some((*key, *unit))
        })
        .collect();
    let mut unavailable_direct: Vec<_> = unavailable_direct.iter().copied().collect();
    unavailable_direct.sort_unstable();
    events.lock().unwrap().push(SelectedPublicationEvent {
        consumer,
        resolved,
        unavailable_direct,
        selected_unpublished,
    });
    Ok(())
}

/// Resolve test selections on the snapshot, then validate the exact summary.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn resolve_publications_for_test(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    selection: &[(CrateKey, i64)],
) -> Result<Vec<(CrateKey, Option<i64>)>> {
    let owner = RetentionBudget::retain_nothing();
    let mut carried = Vec::with_capacity(selection.len());
    for (unit, topology) in selection {
        let summary: Option<i64> = conn.prepare_cached(
            "SELECT version.summary_id FROM main.rust_resolution_unit_summary_versions AS rust_version
             JOIN main.resolution_unit_summary_versions AS version
               ON version.workspace_id=rust_version.workspace_id AND version.lang=rust_version.lang
              AND version.generation=rust_version.generation AND version.unit_key=rust_version.unit_key
              AND version.profile_digest=rust_version.profile_digest AND version.valid_from=rust_version.valid_from
              AND version.summary_id=rust_version.summary_id
             WHERE rust_version.workspace_id=?1 AND rust_version.lang='rust' AND rust_version.generation=?2
               AND rust_version.unit_key=?3 AND rust_version.summary_id=?4 AND rust_version.profile_digest=zeroblob(32)
               AND version.valid_from<=?5 AND (version.valid_until IS NULL OR ?5<version.valid_until)
             ORDER BY version.valid_from DESC LIMIT 1"
        )?.query_row(params![snapshot.workspace_id.as_str(), snapshot.generation.0, unit.as_slice(), topology, snapshot.revision], |row| row.get(0)).optional()?;
        carried.push((*unit, *topology, summary));
    }
    let publications =
        selected_summary_publications(conn, snapshot, carried.iter().copied(), &owner)?;
    Ok(carried
        .iter()
        .map(|(unit, _, summary)| {
            (
                *unit,
                summary.and_then(|id| {
                    publications
                        .get(&id)
                        .map(|publication| publication.summary_id)
                }),
            )
        })
        .collect())
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_selected_publication_events_for_test(
    store: &super::super::AnalyzerStore,
) -> Vec<SelectedPublicationEvent> {
    std::mem::take(&mut *store.cache_budget.rust_publication_events.lock().unwrap())
}

#[cfg(any(test, feature = "test-support"))]
struct TopologyStatementScope(Option<&'static str>);

#[cfg(any(test, feature = "test-support"))]
impl TopologyStatementScope {
    fn enter(name: Option<&'static str>) -> Self {
        Self(TOPOLOGY_STATEMENT.with(|current| current.replace(name)))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for TopologyStatementScope {
    fn drop(&mut self) {
        TOPOLOGY_STATEMENT.with(|current| current.set(self.0));
    }
}

// Authorization lasts only while SQLite prepares or steps this statement.
// In particular, callers' row mapping code cannot authorize a nested query.
pub(super) struct TopologyStatement<'a> {
    statement: rusqlite::CachedStatement<'a>,
    #[cfg(any(test, feature = "test-support"))]
    name: Option<&'static str>,
}
impl<'a> std::ops::Deref for TopologyStatement<'a> {
    type Target = rusqlite::CachedStatement<'a>;
    fn deref(&self) -> &Self::Target {
        &self.statement
    }
}
impl std::ops::DerefMut for TopologyStatement<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.statement
    }
}
impl TopologyStatement<'_> {
    pub(super) fn query(
        &mut self,
        params: impl rusqlite::Params,
    ) -> rusqlite::Result<TopologyRows<'_>> {
        #[cfg(any(test, feature = "test-support"))]
        let _scope = TopologyStatementScope::enter(self.name);
        Ok(TopologyRows {
            rows: self.statement.query(params)?,
            #[cfg(any(test, feature = "test-support"))]
            name: self.name,
        })
    }
}
pub(super) struct TopologyRows<'a> {
    rows: rusqlite::Rows<'a>,
    #[cfg(any(test, feature = "test-support"))]
    name: Option<&'static str>,
}
impl<'a> TopologyRows<'a> {
    pub(super) fn next(&mut self) -> rusqlite::Result<Option<&rusqlite::Row<'a>>> {
        #[cfg(any(test, feature = "test-support"))]
        let _scope = TopologyStatementScope::enter(self.name);
        self.rows.next()
    }
}
/// Prepare a direct-summary capture with the same profiling and read scope as
/// the staged capture, without creating any connection-local input tables.
pub(super) fn direct_capture_statement<'a>(
    conn: &'a Connection,
    reader: foreign_capture::Reader,
    sql: &str,
) -> rusqlite::Result<TopologyStatement<'a>> {
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = reader;
    #[cfg(any(test, feature = "test-support"))]
    let _scope = TopologyStatementScope::enter(Some(reader.capture_name()));
    Ok(TopologyStatement {
        statement: conn.prepare_cached(sql)?,
        #[cfg(any(test, feature = "test-support"))]
        name: Some(reader.capture_name()),
    })
}

pub(super) struct ExportRows {
    pub(super) enum_census: Option<
        std::result::Result<
            super::walk_evidence::EnumScopes,
            super::super::rust_unit_summaries::walk_receipt::WalkEvidenceRefusal,
        >,
    >,
    pub(super) foreign_reads: Vec<TopologyRead>,
    pub(super) foreign_content: Vec<foreign_capture::WitnessEvidence>,
    // Required charge for `foreign_content`, the outgoing proof, from the end
    // of derivation (the memo's own charges drop with it) until publication.
    pub(super) foreign_content_charge: Option<AllocationCharge>,
    surface: CrateKey,
    pub(super) products: super::super::rust_unit_summaries::staged::RustSummaryStagedProducts,
}

pub(super) struct ExportDerivationContext<'a> {
    pub(super) cancellation: &'a crate::CancellationToken,
    pub(super) walk_evidence:
        Option<&'a super::super::rust_unit_summaries::walk_receipt::WalkEvidence>,
    pub(super) owner: &'a RetentionBudget,
    pub(super) request: Option<std::sync::Arc<ForeignVerificationMemo>>,
    /// The snapshot the selected publications are resolved in.
    pub(super) snapshot: &'a WorkspaceSnapshotId,
    /// Owns the request's worker spool permits and resident charges.
    pub(super) budget: &'a super::super::cache_budget::StoreCacheBudget,
    /// The immutable scheduler selection shared by both native attempts.
    pub(super) selection: &'a FrozenNativeSelection<'a>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) publication_events: &'a std::sync::Mutex<Vec<SelectedPublicationEvent>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) derive_events: &'a std::sync::Mutex<Vec<DeriveEvent>>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) s1_events: &'a std::sync::Mutex<Vec<super::S1Event>>,
}

/// One finished `derive_exports`: how many whole-pipeline passes it took and which
/// crate forced each restart, with the demand source that named it (`demand` for the
/// consumer's own rows, `capture` for a reader's lookup, `unpublished` for a frontier
/// member without a selected publication).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub struct DeriveEvent {
    pub consumer: CrateKey,
    pub passes: usize,
    pub early_restarts: usize,
    pub restarts: Vec<(CrateKey, &'static str)>,
    pub frontier: Vec<CrateKey>,
    /// Owner accounted bytes just before the loaded attempt (solver arena and read
    /// witness) is dropped, and just before the captured-witness copy takes its
    /// first charge.
    pub owner_bytes_before_loaded_release: u64,
    pub owner_bytes_at_witness_copy: u64,
    /// How many witness evidence records that copy holds.
    pub witness_evidence_count: usize,
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn take_derive_events_for_test(store: &super::super::AnalyzerStore) -> Vec<DeriveEvent> {
    std::mem::take(&mut *store.cache_budget.rust_derive_events.lock().unwrap())
}

/// Derive the production products from pinned main facts and summaries.
pub(super) fn derive_exports_native(
    conn: &Connection,
    item: &PreparedCrate,
    modules: &[Member],
    placement_gaps: &[Gap],
    gate_decisions: &[super::ItemMacroDecision],
    cfg: &str,
    context: ExportDerivationContext<'_>,
) -> Result<ExportRows> {
    use super::super::rust_inmem_solver::{
        arena::ArenaBudget, stage1::Solver, state::KnownStrings,
    };

    #[cfg(any(test, feature = "test-support"))]
    let mut recorder = Some(super::derivation_verify::recorder::AttemptRecorder::install(conn)?);
    #[cfg(any(test, feature = "test-support"))]
    context
        .s1_events
        .lock()
        .unwrap()
        .push(super::S1Event::ExporterStarted(item.key));
    let mut memo = ForeignCaptureMemo::new(context.owner);
    memo.request = context.request;
    memo.consumer = item.key;
    memo.cancellation = context.cancellation.clone();
    let mut frontier_budget = ArenaBudget::new(context.owner);
    frontier_budget.ensure(item.dependencies.len().saturating_mul(256));
    let direct: HashSet<_> = item
        .dependencies
        .iter()
        .filter_map(|(_, _, key)| *key)
        .collect();
    // Capture lookups binary-search this map's deterministically ordered keys.
    let mut reads = BTreeMap::new();
    let mut unavailable_direct = HashSet::new();
    let mut speculative_reads = BTreeMap::new();
    let mut seed_budget = None;
    #[cfg(any(test, feature = "test-support"))]
    let mut restarts = Vec::new();
    #[cfg(any(test, feature = "test-support"))]
    let mut pass = 0;
    loop {
        #[cfg(any(test, feature = "test-support"))]
        super::super::rust_inmem_solver::note_native_attempt_for_test();
        if context.cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust export derivation cancelled"));
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            pass += 1;
        }
        let spool = OwnedRows::create(conn, context.budget, context.cancellation)?;
        let result = super::super::resolution::with_resolution_read_progress_handler(
            conn,
            context.cancellation,
            |conn| -> Result<Option<_>> {
                let foreign_selection = context.selection;
                if seed_budget.is_none() {
                    for key in direct.iter().copied().filter(|key| *key != item.key) {
                        let read = foreign_selection.admit(key)?;
                        if read.selected.is_some() {
                            reads.insert(key, read);
                        } else {
                            unavailable_direct.insert(key);
                        }
                    }
                    let (seed, budget) = native_reexport_seed(
                        conn,
                        foreign_selection,
                        &reads,
                        item.key,
                        &item.target.name,
                        context.owner,
                        context.cancellation,
                    )?;
                    speculative_reads = seed;
                    seed_budget = Some(budget);
                }
                let mut attempt_budget = ArenaBudget::new(context.owner);
                attempt_budget.ensure((reads.len() + speculative_reads.len()).saturating_mul(512));
                let selected_reads: Vec<_> = reads.values().cloned().collect();
                let selections = resolve_native_summaries(
                    conn,
                    context.snapshot,
                    &selected_reads,
                    context.owner,
                )?;
                if !selections.unpublished.is_empty() {
                    #[cfg(any(test, feature = "test-support"))]
                    note_native_selected_publications(
                        context.selection,
                        context.publication_events,
                        item.key,
                        &selected_reads,
                        &selections,
                        &unavailable_direct,
                    )?;
                    check_native_crosswalk(
                        conn,
                        context.snapshot,
                        &selections.unpublished,
                        context.owner,
                    )?;
                    for key in &selections.unpublished {
                        let read = reads.remove(key).expect("unpublished unit was selected");
                        #[cfg(any(test, feature = "test-support"))]
                        restarts.push((*key, "unpublished"));
                        if direct.contains(key) {
                            unavailable_direct.insert(*key);
                        } else {
                            reads.insert(
                                *key,
                                TopologyRead {
                                    selected: None,
                                    availability: TopologyAvailability::Unavailable,
                                    ..read
                                },
                            );
                        }
                    }
                    return Ok(None);
                }
                speculative_reads.retain(|key, _| !reads.contains_key(key));
                let mut staged_reads = reads.clone();
                staged_reads.extend(speculative_reads.clone());
                let mut staged_reads: Vec<_> = staged_reads.into_values().collect();
                let mut staged_selections = if speculative_reads.is_empty() {
                    None
                } else {
                    Some(resolve_native_summaries(
                        conn,
                        context.snapshot,
                        &staged_reads,
                        context.owner,
                    )?)
                };
                if let Some(unpublished) = staged_selections
                    .as_ref()
                    .map(|s| &s.unpublished)
                    .filter(|u| !u.is_empty())
                {
                    for key in unpublished {
                        speculative_reads.remove(key);
                    }
                    staged_reads.retain(|read| {
                        reads.contains_key(&read.unit_key)
                            || speculative_reads.contains_key(&read.unit_key)
                    });
                    staged_selections = if speculative_reads.is_empty() {
                        None
                    } else {
                        Some(resolve_native_summaries(
                            conn,
                            context.snapshot,
                            &staged_reads,
                            context.owner,
                        )?)
                    };
                }
                let active_selections = staged_selections.as_ref().unwrap_or(&selections);
                let speculative_keys: Vec<_> = speculative_reads.keys().copied().collect();
                let inputs = NativeAttemptInputs::new(
                    item,
                    placement_gaps,
                    gate_decisions,
                    &staged_reads,
                    active_selections,
                    context.owner,
                );
                let mut request = inputs.request(item, modules, context.snapshot);
                request.speculative_keys = &speculative_keys;
                let mut bridge = NativeSolverCaptureBridge {
                    conn,
                    memo: &mut memo,
                    reads: &staged_reads,
                    summaries: active_selections,
                    speculative: speculative_keys.iter().copied().collect(),
                    promoted: BTreeSet::new(),
                    dropped_speculative: BTreeSet::new(),
                    #[cfg(any(test, feature = "test-support"))]
                    dropped_conflict: BTreeSet::new(),
                };
                let attempt = (|| -> Result<_> {
                    let mut loaded = super::super::rust_inmem_solver::loader::load_attempt(
                        conn,
                        &request,
                        context
                            .walk_evidence
                            .map(|_| super::walk_evidence::ENUM_SCOPE_LIMIT),
                        context.owner,
                        context.cancellation,
                        &mut bridge,
                    )?;
                    let known = KnownStrings::intern(&mut loaded.arena);
                    let mut solver = Solver::new(
                        &mut loaded.arena,
                        known,
                        ArenaBudget::new(context.owner),
                        &mut bridge,
                    );
                    {
                        let _timing = request.timing("solver_run");
                        solver.run(edition(item.target.edition), cfg, context.owner)?;
                    }
                    #[cfg(debug_assertions)]
                    {
                        let remaining: BTreeSet<_> =
                            solver.foreign.speculative_units().into_iter().collect();
                        debug_assert!(solver.state.owners.iter().all(|owner| {
                            !remaining.contains(solver.arena.key(owner.crate_key))
                        }));
                        debug_assert!(
                            solver
                                .foreign_applied
                                .iter()
                                .all(|(_, key)| !remaining.contains(&key.unit_key()))
                        );
                    }
                    loaded.gap_blob_identities.extend(
                        conn,
                        solver
                            .state
                            .gaps
                            .iter()
                            .filter_map(|gap| gap.detail.as_deref()),
                        context.cancellation,
                    )?;
                    #[cfg(any(test, feature = "test-support"))]
                    spool.set_label(format!(
                        "{} [{}]",
                        item.target.name,
                        target_kind(item.target.kind)
                    ));
                    let surface = super::super::rust_inmem_solver::native_products::collect(
                        conn,
                        &mut solver,
                        &spool,
                        cfg,
                        context.owner,
                        &|id| {
                            loaded.gap_blob_identities.rows.get(&id).map(|blob| {
                                (
                                    blob.oid.clone(),
                                    blob.language.clone(),
                                    blob.parse_variant.clone(),
                                )
                            })
                        },
                    )?;
                    drop(solver);
                    Ok((surface, loaded))
                })();
                let attempt = match attempt {
                    Err(error)
                        if error.is_sqlite_interrupted() && context.cancellation.is_cancelled() =>
                    {
                        return Err(error);
                    }
                    other => other,
                };
                let promoted = std::mem::take(&mut bridge.promoted);
                let dropped_speculative = std::mem::take(&mut bridge.dropped_speculative);
                #[cfg(any(test, feature = "test-support"))]
                let dropped_conflict = std::mem::take(&mut bridge.dropped_conflict);
                let dropped_promoted: BTreeSet<_> = dropped_speculative
                    .intersection(&promoted)
                    .copied()
                    .collect();
                drop(bridge);
                for key in promoted {
                    if let Some(read) = speculative_reads.remove(&key) {
                        frontier_budget.ensure(256);
                        reads.insert(key, read);
                    }
                }
                let mut added = false;
                let mut demands: BTreeSet<_> = std::mem::take(&mut memo.unread_demands)
                    .into_iter()
                    .collect();
                demands.extend(dropped_promoted.iter().copied());
                for key in demands {
                    if key != item.key
                        && !unavailable_direct.contains(&key)
                        && (!reads.contains_key(&key) || dropped_promoted.contains(&key))
                    {
                        let dropped_then_promoted = dropped_promoted.contains(&key);
                        if dropped_then_promoted {
                            crate::profiling::note_with(|| {
                                format!(
                                    "rust_inmem.dropped_then_promoted name={} unit={key:02x?}",
                                    item.target.name
                                )
                            });
                        }
                        crate::profiling::note_with(|| {
                            format!(
                                "rust_inmem.frontier_restart name={} unit={key:02x?}",
                                item.target.name
                            )
                        });
                        frontier_budget.ensure(256);
                        if let std::collections::btree_map::Entry::Vacant(entry) = reads.entry(key)
                        {
                            entry.insert(foreign_selection.admit(key)?);
                        }
                        #[cfg(any(test, feature = "test-support"))]
                        restarts.push((
                            key,
                            if dropped_then_promoted && dropped_conflict.contains(&key) {
                                "dropped_conflict_then_promoted"
                            } else if dropped_then_promoted {
                                "dropped_then_promoted"
                            } else {
                                "capture"
                            },
                        ));
                        added = true;
                    }
                }
                if added {
                    return Ok(None);
                }
                let (surface, loaded) = attempt?;
                let enum_census = if let Some(evidence) = context.walk_evidence {
                    Some(if loaded.census_valid {
                        enum_scopes_from_loaded(
                            &loaded.arena,
                            &loaded.enum_census,
                            evidence,
                            context.owner,
                            context.cancellation,
                        )?
                    } else {
                        Err(super::super::rust_unit_summaries::walk_receipt::WalkEvidenceRefusal::MissingSurfaceMapping)
                    })
                } else {
                    None
                };
                #[cfg(any(test, feature = "test-support"))]
                let owner_bytes_before_loaded_release = context.owner.accounted_bytes();
                // Release the solver arena and read witness before the witness copy is charged.
                drop(loaded);
                #[cfg(any(test, feature = "test-support"))]
                let owner_bytes_at_witness_copy = context.owner.accounted_bytes();
                let witnessed = memo.witnesses(|_, _| true);
                #[cfg(any(test, feature = "test-support"))]
                let witness_evidence_count = witnessed.len();
                let foreign_content_charge = Some(AllocationCharge::acquire_required(
                    context.owner,
                    witnessed.retained_bytes(),
                ));
                let foreign_content = witnessed.into_inner();
                #[cfg(any(test, feature = "test-support"))]
                {
                    context.derive_events.lock().unwrap().push(DeriveEvent {
                        consumer: item.key,
                        passes: pass,
                        early_restarts: pass - 1,
                        restarts: std::mem::take(&mut restarts),
                        frontier: reads.keys().copied().collect(),
                        owner_bytes_before_loaded_release,
                        owner_bytes_at_witness_copy,
                        witness_evidence_count,
                    });
                    // Report the final frontier, including units promoted in place
                    // during this attempt, not only the reads selected before it.
                    // Resolve again only when a promotion grew the frontier, so the
                    // diagnostic adds no statement to an attempt without one.
                    if reads.len() == selected_reads.len() {
                        note_native_selected_publications(
                            context.selection,
                            context.publication_events,
                            item.key,
                            &selected_reads,
                            &selections,
                            &unavailable_direct,
                        )?;
                    } else {
                        let final_reads: Vec<_> = reads.values().cloned().collect();
                        let final_selections = resolve_native_summaries(
                            conn,
                            context.snapshot,
                            &final_reads,
                            context.owner,
                        )?;
                        note_native_selected_publications(
                            context.selection,
                            context.publication_events,
                            item.key,
                            &final_reads,
                            &final_selections,
                            &unavailable_direct,
                        )?;
                    }
                }
                Ok(Some((
                    surface,
                    foreign_content,
                    foreign_content_charge,
                    enum_census,
                )))
            },
        );
        let result = match result {
            Err(error) if error.is_sqlite_interrupted() && context.cancellation.is_cancelled() => {
                return Err(StoreError::cancelled("Rust export derivation cancelled"));
            }
            other => other?,
        };
        if let Some((surface, foreign_content, foreign_content_charge, enum_census)) = result {
            #[cfg(any(test, feature = "test-support"))]
            recorder
                .take()
                .expect("recorder installed")
                .finish(&context.budget.rust_derivation_reads)?;
            return Ok(ExportRows {
                enum_census,
                foreign_reads: reads.into_values().collect(),
                foreign_content,
                foreign_content_charge,
                surface,
                products:
                    super::super::rust_unit_summaries::staged::RustSummaryStagedProducts::with_spool(
                        spool,
                    ),
            });
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) fn assert_native_temp_clean(conn: &Connection) -> Result<()> {
    let staged: i64 = conn
        .prepare_cached("SELECT count(*) FROM temp.sqlite_schema WHERE type IN ('table','view') AND name GLOB 'cr_*'")?
        .query_row([], |row| row.get(0))?;
    assert_eq!(staged, 0, "native Rust worker created derivation staging");
    Ok(())
}

pub(in crate::analyzer::store) const NATIVE_CROSSWALK_SQL: &str = "SELECT EXISTS(SELECT 1 FROM json_each(?4) selected
         CROSS JOIN main.resolution_unit_summary_versions version
           ON version.workspace_id=?1 AND version.lang='rust' AND version.generation=?2
          AND version.unit_key=unhex(selected.value)
         CROSS JOIN main.rust_resolution_unit_summary_versions crosswalk
           ON crosswalk.workspace_id=version.workspace_id AND crosswalk.lang=version.lang
          AND crosswalk.generation=version.generation AND crosswalk.unit_key=version.unit_key
          AND crosswalk.profile_digest=version.profile_digest AND crosswalk.valid_from=version.valid_from
         JOIN main.resolution_unit_summaries header ON header.summary_id=crosswalk.summary_id
         WHERE version.valid_from<=?3 AND (version.valid_until IS NULL OR ?3<version.valid_until)
           AND (crosswalk.summary_id<>version.summary_id OR header.unit_key<>unhex(selected.value)
                OR header.lang<>'rust' OR header.unit_kind<>'rust_crate'))";

fn check_native_crosswalk(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    units: &[CrateKey],
    owner: &RetentionBudget,
) -> Result<()> {
    let mut budget = super::super::rust_inmem_solver::arena::ArenaBudget::new(owner);
    budget.ensure(units.len().saturating_mul(256));
    let encoded = serde_json::to_string(
        &units
            .iter()
            .map(brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string)
            .collect::<Vec<_>>(),
    )
    .expect("unit keys serialize");
    let mismatch: bool = conn.prepare_cached(NATIVE_CROSSWALK_SQL)?.query_row(
        params![
            snapshot.workspace_id.as_str(),
            snapshot.generation.get(),
            snapshot.revision,
            encoded
        ],
        |row| row.get(0),
    )?;
    if mismatch {
        return Err(StoreError::corrupt(
            "selected Rust publication crosswalk disagrees with its generic version or header",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn native_enum_scopes(
    conn: &Connection,
    item: &PreparedCrate,
    modules: &[Member],
    gaps: &[Gap],
    gates: &[super::ItemMacroDecision],
    snapshot: &WorkspaceSnapshotId,
    owner: &RetentionBudget,
    cancellation: &crate::CancellationToken,
    evidence: &super::super::rust_unit_summaries::walk_receipt::WalkEvidence,
) -> Result<
    Option<
        std::result::Result<
            super::walk_evidence::EnumScopes,
            super::super::rust_unit_summaries::walk_receipt::WalkEvidenceRefusal,
        >,
    >,
> {
    let selections = NativeSummarySelections {
        rows: BTreeMap::new(),
        unpublished: Vec::new(),
        _budget: super::super::rust_inmem_solver::arena::ArenaBudget::new(owner),
    };
    let inputs = NativeAttemptInputs::new(item, gaps, gates, &[], &selections, owner);
    let request = inputs.request(item, modules, snapshot);
    let Some(census) = super::super::rust_inmem_solver::loader::load_attempt_enum_census(
        conn,
        &request,
        Some(super::walk_evidence::ENUM_SCOPE_LIMIT),
        owner,
        cancellation,
    )?
    else {
        return Ok(None);
    };
    enum_scopes_from_loaded(
        &census.arena,
        &census.enum_census,
        evidence,
        owner,
        cancellation,
    )
    .map(Some)
}

fn enum_scopes_from_loaded(
    arena: &super::super::rust_inmem_solver::arena::SolverArena,
    census: &super::super::rust_inmem_solver::loader::LoadedEnumCensus,
    evidence: &super::super::rust_unit_summaries::walk_receipt::WalkEvidence,
    owner: &RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<
    std::result::Result<
        super::walk_evidence::EnumScopes,
        super::super::rust_unit_summaries::walk_receipt::WalkEvidenceRefusal,
    >,
> {
    use super::super::rust_inmem_solver::loader::LoadedEnumCensus;
    use super::super::rust_unit_summaries::walk_receipt::WalkEvidenceRefusal;
    match census {
        LoadedEnumCensus::Rows(rows) => {
            enum_scopes_from_census(arena, rows, evidence, owner, cancellation)
        }
        LoadedEnumCensus::ExceededLimit => Ok(Err(WalkEvidenceRefusal::EnumScopeLimit)),
        LoadedEnumCensus::MissingSurfaceMapping => {
            Ok(Err(WalkEvidenceRefusal::MissingSurfaceMapping))
        }
        LoadedEnumCensus::Skipped => unreachable!("usable walk evidence requires an enum census"),
    }
}

fn enum_scopes_from_census(
    arena: &super::super::rust_inmem_solver::arena::SolverArena,
    census: &[super::super::rust_inmem_solver::input::EnumScopeCensus],
    evidence: &super::super::rust_unit_summaries::walk_receipt::WalkEvidence,
    owner: &RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<
    std::result::Result<
        super::walk_evidence::EnumScopes,
        super::super::rust_unit_summaries::walk_receipt::WalkEvidenceRefusal,
    >,
> {
    let rows = census.iter().enumerate().map(|(index, row)| {
        if index.is_multiple_of(256) && cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust enum census cancelled"));
        }
        Ok((
            arena.string(row.container_path),
            arena.string(row.module_path),
            arena.string(row.rel_path),
            row.surface_ordinal,
        ))
    });
    super::walk_evidence::enum_scopes_from_rows(rows, evidence, owner)
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
#[derive(Debug, PartialEq)]
pub struct SelectedExportFixture {
    pub providers: Vec<CrateKey>,
    pub witness_providers: BTreeSet<CrateKey>,
    pub content_key: [u8; 32],
    pub answers: BTreeMap<&'static str, Vec<String>>,
}

/// Exercise the exporter under an explicit scheduler selection. A normal
/// reconcile can repair or drop an unpublished selection before export.
#[cfg(feature = "test-support")]
#[doc(hidden)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: test-only exporter fixture staging explicit scheduler selections"
)]
pub fn derive_exports_with_selected_units_for_test(
    store: &super::super::AnalyzerStore,
    snapshot: &WorkspaceSnapshotId,
    consumer: CrateKey,
    modules: &[Member],
    dependencies: Vec<(String, &'static str, Option<CrateKey>)>,
    selected: &[(CrateKey, i64)],
) -> Result<SelectedExportFixture> {
    let snapshots =
        super::super::WorkspaceSnapshots::from_iter([("rust".into(), snapshot.clone())]);
    let conn = store.read_conn_for_workspace(&snapshots)?;
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS rust_schedule_live(
            crate_key BLOB PRIMARY KEY, unit_id INTEGER NOT NULL, summary_id INTEGER) WITHOUT ROWID, STRICT;
         DELETE FROM temp.rust_schedule_live;",
    )?;
    let mut insert = conn.prepare_cached("INSERT INTO temp.rust_schedule_live VALUES(?1,?2,?3)")?;
    for (key, topology) in selected {
        // A selected topology with a current publication is present with that
        // summary; without one it is present and explicitly unavailable.
        let summary: Option<i64> = conn
            .prepare_cached(
                "SELECT versions.summary_id
                 FROM main.rust_resolution_unit_summary_versions AS rust_versions
                 JOIN main.resolution_unit_summary_versions AS versions
                   ON versions.workspace_id=rust_versions.workspace_id
                  AND versions.lang=rust_versions.lang
                  AND versions.generation=rust_versions.generation
                  AND versions.unit_key=rust_versions.unit_key
                  AND versions.profile_digest=rust_versions.profile_digest
                  AND versions.valid_from=rust_versions.valid_from
                  AND versions.summary_id=rust_versions.summary_id
                 JOIN main.resolution_unit_summaries AS summaries
                   ON summaries.summary_id=versions.summary_id
                  AND summaries.publication_state='complete'
                 WHERE rust_versions.workspace_id=?1 AND rust_versions.lang='rust'
                   AND rust_versions.generation=?2 AND rust_versions.unit_key=?3
                   AND rust_versions.summary_id=?4 AND rust_versions.profile_digest=zeroblob(32)
                   AND versions.valid_from<=?5
                   AND (versions.valid_until IS NULL OR ?5<versions.valid_until)
                 ORDER BY versions.valid_from DESC LIMIT 1",
            )?
            .query_row(
                params![
                    snapshot.workspace_id.as_str(),
                    snapshot.generation.0,
                    key.as_slice(),
                    topology,
                    snapshot.revision
                ],
                |row| row.get(0),
            )
            .optional()?;
        insert.execute(params![key.as_slice(), topology, summary])?;
    }
    let item = PreparedCrate {
        key: consumer,
        dependencies,
        manifest_version: None,
        inventory_error: None,
        forced: false,
        target: brokk_bifrost_rust::selected_context::RustCrateTarget {
            name: "consumer".into(),
            target_name: "consumer".into(),
            kind: super::RustCallerTargetKind::Library,
            edition: RustCargoEdition::Rust2021,
            root_path: modules[0].rel_path.clone().into(),
            manifest_path: "consumer/Cargo.toml".into(),
            configuration_directory: "consumer".into(),
            compile: brokk_bifrost_rust::cargo_config::RustCompileContext::Target(None),
            cfg_atoms: BTreeSet::new(),
            features: BTreeSet::new(),
            feature_projection: Vec::new(),
            dependencies: Vec::new(),
            dropped_dev_dependencies: Vec::new(),
            features_complete: true,
            inventory_complete: true,
            extern_prelude_open: false,
            root_unavailable: None,
            inventory_error: None,
        },
    };
    let budget = &store.cache_budget;
    let scheduled = selected.iter().map(|(key, _)| *key).collect();
    let slots = conn
        .prepare_cached("SELECT crate_key,unit_id,summary_id FROM temp.rust_schedule_live")?
        .query_map([], |row| {
            let summary_id: Option<i64> = row.get(2)?;
            let slot = match summary_id {
                Some(summary_id) => LiveSummarySlot::Admitted(summary_id),
                None => LiveSummarySlot::Unavailable,
            };
            debug_assert_ne!(slot, LiveSummarySlot::Missing);
            Ok((row.get(0)?, (row.get(1)?, slot)))
        })?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
    let selection = FrozenNativeSelection::new(&slots, None, None, &scheduled);
    let rows = derive_exports_native(
        &conn,
        &item,
        modules,
        &[],
        &[],
        "[]",
        ExportDerivationContext {
            walk_evidence: None,
            cancellation: &crate::CancellationToken::default(),
            owner: store.retention_budget(),
            request: None,
            snapshot,
            budget,
            selection: &selection,
            publication_events: &budget.rust_publication_events,
            derive_events: &budget.rust_derive_events,
            s1_events: &budget.rust_s1_events,
        },
    )?;
    assert_native_temp_clean(&conn)?;
    let spool = rows.products.spool();
    spool.seal()?;
    let mut answers = BTreeMap::new();
    for family in [
        "exports",
        "reexports",
        "imports",
        "gaps",
        "binding_names",
        "binding_alternatives",
        "binding_blockers",
        "public_module_reachability",
    ] {
        let mut values = Vec::new();
        spool.visit(family, 0, |rows, _| {
            values.extend(rows.iter().map(|row| format!("{row:?}")));
            Ok(())
        })?;
        values.sort_unstable();
        answers.insert(family, values);
    }
    Ok(SelectedExportFixture {
        content_key: topology_content_key(&[0; 32], &rows.foreign_reads, &rows.foreign_content).0,
        providers: rows
            .foreign_reads
            .iter()
            .map(|read| read.unit_key)
            .collect(),
        witness_providers: rows
            .foreign_content
            .iter()
            .map(|witness| witness.unit_key)
            .collect(),
        answers,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct ForeignSelection {
    topology: Option<i64>,
    /// The exact publication the attempt may read. A memoized capture of one
    /// summary must never answer for another, and `None` (unpublished) must
    /// never answer for a published one.
    summary: Option<i64>,
    availability: TopologyAvailability,
}
impl From<&TopologyRead> for ForeignSelection {
    fn from(read: &TopologyRead) -> Self {
        Self {
            topology: read.selected,
            summary: read.summary,
            availability: read.availability,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CaptureMemoKey {
    reader: foreign_capture::Reader,
    key: foreign_capture::LookupKey,
    selection: ForeignSelection,
}
impl RetainedBytes for CaptureMemoKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.key.retained_bytes()
            - std::mem::size_of::<foreign_capture::LookupKey>()
    }
}
/// A BTreeMap node holds 11 slots and a split leaves at least 5 occupied, so
/// the worst case reserves 11/5 slots per entry; plus an amortized header.
const PROOF_NODE_SLOT_FACTOR_NUM: usize = 11;
const PROOF_NODE_SLOT_FACTOR_DEN: usize = 5;
const PROOF_NODE_HEADER_BYTES: usize = 16;
/// The charge handle kept per proof in `_proof_charges` plus the Arc and
/// SharedBacking allocation `acquire_required` makes for it.
const PROOF_CHARGE_BOOKKEEPING_BYTES: usize = std::mem::size_of::<AllocationCharge>() + 64;
/// Bytes one retained foreign proof charges: its key heap, the BTreeMap slot
/// growth and the charge's own bookkeeping. `remember` and the same-input
/// reconstruction both use it, so a fresh memo accounts exactly what the
/// original did.
fn proof_charge_bytes(key: &foreign_capture::LookupKey) -> usize {
    let slot = std::mem::size_of::<(foreign_capture::Reader, foreign_capture::LookupKey)>()
        + std::mem::size_of::<CrateKey>();
    let heap = key.retained_bytes() - std::mem::size_of::<foreign_capture::LookupKey>();
    heap + slot * PROOF_NODE_SLOT_FACTOR_NUM / PROOF_NODE_SLOT_FACTOR_DEN
        + PROOF_NODE_HEADER_BYTES
        + PROOF_CHARGE_BOOKKEEPING_BYTES
}
struct ForeignCaptureMemo {
    request: Option<std::sync::Arc<ForeignVerificationMemo>>,
    consumer: CrateKey,
    cancellation: crate::CancellationToken,
    rows: BudgetRegion<CaptureMemoKey, foreign_capture::KeyCapture>,
    /// One compact proof per logical key: the canonical digest of what was
    /// read. Its readers need exactly the key and the digest: `witnesses()`
    /// persists both as WitnessEvidence and `remember` compares the digest on
    /// a reread. No row payload is kept. The selection is not part of the key:
    /// `selections` holds one per unit and `remember` refuses a change.
    proofs: BTreeMap<(foreign_capture::Reader, foreign_capture::LookupKey), CrateKey>,
    selections: BTreeMap<CrateKey, ForeignSelection>,
    demands: BTreeSet<CrateKey>,
    /// Units added to `demands` since the derive loop last read them. A demand
    /// the loop skipped stays skipped (its frontier only grows), so each pass
    /// reads only the new ones.
    unread_demands: Vec<CrateKey>,
    owner: RetentionBudget,
    // Compact proofs and canonical provenance are required until the attempt
    // finishes. Optional row eviction must not discard actual-read evidence.
    _proof_charges: Vec<AllocationCharge>,
    pressure_rereads: usize,
}

/// Snapshot-bound summary IDs for the native worker. Missing selected
/// publications stay explicit so the frontier can retry instead of caching an
/// empty answer.
struct NativeSummarySelections {
    // The loader and its retry diagnostics consume units in stable key order.
    rows: BTreeMap<CrateKey, (i64, i64)>,
    unpublished: Vec<CrateKey>,
    _budget: super::super::rust_inmem_solver::arena::ArenaBudget,
}

pub(in crate::analyzer::store) const NATIVE_REEXPORT_SEED_SQL: &str =
    "SELECT export.target_unit_key
     FROM main.rust_resolution_unit_summary_exports_surface AS export
       INDEXED BY rust_resolution_unit_summary_exports_surface_point
     WHERE export.summary_id = ?1 AND export.origin <> 'declaration'
       AND export.target_unit_key IS NOT NULL";

/// Admit a foreign unit before its exports can be inspected. The interface is
/// independent of the source of the selected view so the batch worker can
/// later provide its frozen selections without changing the traversal.
pub(super) trait NativeForeignSelection {
    fn admit(&self, key: CrateKey) -> Result<TopologyRead>;
}

pub(super) fn native_slot_row(row: Option<(i64, Option<i64>)>) -> Option<(i64, LiveSummarySlot)> {
    row.map(|(unit_id, summary)| {
        (
            unit_id,
            match summary {
                Some(id) => LiveSummarySlot::Admitted(id),
                None => LiveSummarySlot::Unavailable,
            },
        )
    })
}

pub(super) type NativeSlotOverrides = HashMap<CrateKey, Option<(i64, LiveSummarySlot)>>;

/// The scheduler's visible slots, captured once for both native attempts.
/// The map pairs each selected topology id with its id-only live slot; it
/// never stores `LiveSummarySlot::Missing`, so absence (or a hidden
/// component) reads as `Missing`.
pub(super) struct FrozenNativeSelection<'a> {
    slots: &'a BTreeMap<CrateKey, (i64, LiveSummarySlot)>,
    overrides: Option<&'a NativeSlotOverrides>,
    hidden_component: Option<(i64, &'a HashMap<CrateKey, i64>)>,
    scheduled: &'a HashSet<CrateKey>,
}

impl<'a> FrozenNativeSelection<'a> {
    pub(super) fn new(
        slots: &'a BTreeMap<CrateKey, (i64, LiveSummarySlot)>,
        overrides: Option<&'a NativeSlotOverrides>,
        hidden_component: Option<(i64, &'a HashMap<CrateKey, i64>)>,
        scheduled: &'a HashSet<CrateKey>,
    ) -> Self {
        Self {
            slots,
            overrides,
            hidden_component,
            scheduled,
        }
    }
    fn visible(&self, key: &CrateKey) -> bool {
        !self
            .hidden_component
            .is_some_and(|(component, components)| components.get(key) == Some(&component))
    }

    fn entry(&self, key: &CrateKey) -> (Option<i64>, LiveSummarySlot) {
        if !self.visible(key) {
            return (None, LiveSummarySlot::Missing);
        }
        if let Some(overridden) = self.overrides.and_then(|map| map.get(key)) {
            return match overridden {
                Some((unit_id, slot)) => {
                    debug_assert_ne!(*slot, LiveSummarySlot::Missing);
                    (Some(*unit_id), *slot)
                }
                None => (None, LiveSummarySlot::Missing),
            };
        }
        match self.slots.get(key) {
            Some((unit_id, slot)) => {
                debug_assert_ne!(*slot, LiveSummarySlot::Missing);
                (Some(*unit_id), *slot)
            }
            None => (None, LiveSummarySlot::Missing),
        }
    }

    pub(super) fn slot(&self, key: &CrateKey) -> LiveSummarySlot {
        self.entry(key).1
    }

    pub(super) fn unit_id(&self, key: &CrateKey) -> Option<i64> {
        self.entry(key).0
    }
}

impl NativeForeignSelection for FrozenNativeSelection<'_> {
    fn admit(&self, key: CrateKey) -> Result<TopologyRead> {
        let (unit_id, slot) = self.entry(&key);
        Ok(topology_read(key, unit_id, slot, self.scheduled))
    }
}

#[test]
fn retry_overrides_respect_hidden_component_and_shadow_base() {
    let hidden = [1; 32];
    let visible = [2; 32];
    let removed = [3; 32];
    let slots = BTreeMap::from([(removed, (3, LiveSummarySlot::Admitted(3)))]);
    let overrides = HashMap::from([
        (hidden, Some((1, LiveSummarySlot::Admitted(999)))),
        (visible, Some((2, LiveSummarySlot::Admitted(999)))),
        (removed, None),
    ]);
    let components = HashMap::from([(hidden, 7)]);
    let scheduled = HashSet::new();
    let selection =
        FrozenNativeSelection::new(&slots, Some(&overrides), Some((7, &components)), &scheduled);
    assert_eq!(selection.entry(&hidden), (None, LiveSummarySlot::Missing));
    assert_eq!(selection.slot(&hidden), LiveSummarySlot::Missing);
    assert_eq!(
        selection.entry(&visible),
        (Some(2), LiveSummarySlot::Admitted(999))
    );
    assert_eq!(selection.entry(&removed), (None, LiveSummarySlot::Missing));
}

/// Collect present re-export targets reachable from the admitted frontier.
/// Missing targets stay outside the speculative set so demand retries them.
fn native_reexport_seed(
    conn: &Connection,
    selection: &impl NativeForeignSelection,
    reads: &BTreeMap<CrateKey, TopologyRead>,
    consumer: CrateKey,
    name: &str,
    owner: &RetentionBudget,
    cancellation: &crate::CancellationToken,
) -> Result<(
    BTreeMap<CrateKey, TopologyRead>,
    super::super::rust_inmem_solver::arena::ArenaBudget,
)> {
    let _timing = crate::profiling::scope_with(|| format!("rust_inmem.reexport_seed name={name}"));
    let mut budget = super::super::rust_inmem_solver::arena::ArenaBudget::new(owner);
    let mut seed = BTreeMap::new();
    budget.ensure(reads.len().saturating_mul(256));
    let mut pending: BTreeSet<_> = reads.keys().copied().collect();
    let mut visited = BTreeSet::new();
    let mut stmt = conn.prepare_cached(NATIVE_REEXPORT_SEED_SQL)?;
    while let Some(key) = pending.pop_first() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust re-export seed cancelled"));
        }
        if key == consumer || !visited.insert(key) {
            continue;
        }
        budget.ensure(512);
        let read = selection.admit(key)?;
        if read.availability != TopologyAvailability::Present {
            continue;
        }
        let summary = read
            .summary
            .ok_or_else(|| StoreError::corrupt("present Rust re-export provider has no summary"))?;
        if !reads.contains_key(&key) {
            seed.insert(key, read);
        }
        let mut rows = stmt.query([summary])?;
        while let Some(row) = rows.next()? {
            if cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Rust re-export seed cancelled"));
            }
            let raw: Vec<u8> = row.get(0)?;
            let target: CrateKey = raw
                .try_into()
                .map_err(|_| StoreError::corrupt("invalid Rust re-export unit key"))?;
            if target != consumer && !visited.contains(&target) && !pending.contains(&target) {
                budget.ensure(128);
                pending.insert(target);
            }
        }
    }
    crate::profiling::note_with(|| {
        format!(
            "rust_inmem.reexport_seed_size name={name} units={}",
            seed.len()
        )
    });
    Ok((seed, budget))
}

fn resolve_native_summaries(
    conn: &Connection,
    snapshot: &WorkspaceSnapshotId,
    reads: &[TopologyRead],
    owner: &RetentionBudget,
) -> Result<NativeSummarySelections> {
    let mut budget = super::super::rust_inmem_solver::arena::ArenaBudget::new(owner);
    budget.ensure(reads.len().saturating_mul(256));
    let publications = selected_summary_publications(
        conn,
        snapshot,
        reads.iter().filter_map(|read| {
            read.selected
                .map(|topology| (read.unit_key, topology, read.summary))
        }),
        owner,
    )?;
    let mut rows = BTreeMap::new();
    let mut unpublished = Vec::new();
    for read in reads {
        let Some(topology) = read.selected else {
            continue;
        };
        if read.availability != TopologyAvailability::Present {
            continue;
        }
        if let Some(publication) = read.summary.and_then(|summary| publications.get(&summary))
            && publication.inventory_sealed
        {
            rows.insert(read.unit_key, (topology, publication.summary_id));
        } else {
            unpublished.push(read.unit_key);
        }
    }
    Ok(NativeSummarySelections {
        rows,
        unpublished,
        _budget: budget,
    })
}
/// The read of `unit` in a derivation frontier. Frontiers come from a map
/// keyed by unit, so they are sorted with one read per unit;
/// selection is checked before a direct capture.
fn read_of(reads: &[TopologyRead], unit: CrateKey) -> Option<&TopologyRead> {
    reads
        .binary_search_by_key(&unit, |read| read.unit_key)
        .ok()
        .map(|index| &reads[index])
}

impl ForeignCaptureMemo {
    fn new(owner: &RetentionBudget) -> Self {
        Self {
            request: None,
            consumer: [0; 32],
            cancellation: crate::CancellationToken::default(),
            rows: owner.region("store.rust-topology-capture-attempt", None),
            proofs: BTreeMap::new(),
            selections: BTreeMap::new(),
            demands: BTreeSet::new(),
            unread_demands: Vec::new(),
            owner: owner.clone(),
            _proof_charges: Vec::new(),
            pressure_rereads: 0,
        }
    }
    fn demand(&mut self, unit: CrateKey) {
        if self.demands.insert(unit) {
            self.unread_demands.push(unit);
        }
    }

    /// Record only the reads issued by the native solver, including misses.
    /// A unit not yet admitted becomes a frontier demand, never a negative proof.
    fn capture_native(
        &mut self,
        conn: &Connection,
        reader: foreign_capture::Reader,
        keys: &[foreign_capture::LookupKey],
        reads: &[TopologyRead],
        summaries: &BTreeMap<CrateKey, (i64, i64)>,
    ) -> Result<ChargedWitnesses> {
        let mut scratch = super::super::rust_inmem_solver::arena::ArenaBudget::new(&self.owner);
        for key in keys {
            scratch.ensure(key.retained_bytes().saturating_mul(4).saturating_add(512));
        }
        let mut captured = BTreeMap::new();
        let mut missing = Vec::new();
        let mut selected = BTreeMap::new();
        for (index, key) in keys.iter().enumerate() {
            if index % 1024 == 0 && self.cancellation.is_cancelled() {
                return Err(StoreError::cancelled("Rust foreign read cancelled"));
            }
            self.demand(key.unit_key());
            let Some(read) = read_of(reads, key.unit_key()) else {
                continue;
            };
            if read.availability != TopologyAvailability::Present {
                continue;
            }
            if read.selected.is_none() {
                return Err(StoreError::corrupt(
                    "Rust native summary publication lacks a pass handle",
                ));
            }
            let Some(&(topology, summary)) = summaries.get(&key.unit_key()) else {
                return Err(StoreError::corrupt(
                    "DemandsChanged: Rust selected publication is unavailable",
                ));
            };
            if read.selected != Some(topology) {
                return Err(StoreError::corrupt(
                    "Rust native summary selection changed during capture",
                ));
            }
            if read.summary != Some(summary) {
                return Err(StoreError::corrupt(
                    "Rust native summary publication changed during capture",
                ));
            }
            let selection = ForeignSelection::from(read);
            if let Some(previous) = self.selections.insert(key.unit_key(), selection)
                && previous != selection
            {
                return Err(StoreError::corrupt(
                    "Rust native foreign selection changed during capture",
                ));
            }
            let memo_key = CaptureMemoKey {
                reader,
                key: key.clone(),
                selection,
            };
            if let Some(row) = self.rows.get(&memo_key) {
                captured.insert(key.clone(), (*row).clone());
            } else {
                if self.proofs.contains_key(&(reader, key.clone())) {
                    self.pressure_rereads += 1;
                }
                selected.insert(key.unit_key(), summary);
                missing.push(key.clone());
            }
        }
        let selected: Vec<_> = selected.into_iter().collect();
        let (fresh, _capture_budget) = foreign_capture::capture_direct(
            conn,
            reader,
            &missing,
            &selected,
            self.consumer,
            &self.owner,
            &self.cancellation,
        )?
        .into_parts();
        self.remember(reads, &fresh)?;
        for witness in fresh {
            let read =
                read_of(reads, witness.unit_key).expect("native capture belongs to admitted unit");
            for row in witness.captures {
                if self.request.is_some() {
                    self.rows.insert(
                        CaptureMemoKey {
                            reader,
                            key: row.key.clone(),
                            selection: ForeignSelection::from(read),
                        },
                        row.clone(),
                    );
                }
                captured.insert(row.key.clone(), row);
            }
        }
        Ok(ChargedWitnesses::new(
            &self.owner,
            foreign_capture::witnesses(reader, captured.into_values().collect()),
        ))
    }
    fn remember(
        &mut self,
        reads: &[TopologyRead],
        witnesses: &[foreign_capture::Witness],
    ) -> Result<()> {
        for witness in witnesses {
            let read = read_of(reads, witness.unit_key)
                .expect("each foreign capture has a recorded unit selection");
            let selection = ForeignSelection::from(read);
            if let Some(previous) = self.selections.insert(read.unit_key, selection)
                && previous != selection
            {
                return Err(StoreError::corrupt(format!(
                    "Rust foreign selection changed before recording capture: {read:?}, previous={previous:?}"
                )));
            }
            for row in &witness.captures {
                assert_eq!(row.key.unit_key(), read.unit_key);
                let key = (witness.reader, row.key.clone());
                let digest = foreign_capture::key_digest(witness.reader, row);
                if let Some(previous) = self.proofs.get(&key) {
                    if previous != &digest {
                        return Err(StoreError::corrupt(format!(
                            "Rust foreign capture changed after eviction: reader={:?}, key={:?}, selection={selection:?}, old={previous:?}, new={digest:?}",
                            witness.reader, row.key
                        )));
                    }
                } else {
                    // One BTreeMap entry: the owned key, the reader tag and
                    // the digest, plus node slack (nodes are at least half
                    // full). It is not a region entry, so no region overhead.
                    let bytes = proof_charge_bytes(&row.key);
                    self._proof_charges
                        .push(AllocationCharge::acquire_required(&self.owner, bytes));
                    self.proofs.insert(key, digest);
                }
                let memo_key = CaptureMemoKey {
                    reader: witness.reader,
                    key: row.key.clone(),
                    selection,
                };
                if self.request.is_none() && self.rows.get(&memo_key).is_none() {
                    self.rows.insert(memo_key, row.clone());
                }
            }
        }
        Ok(())
    }
    fn witnesses(
        &self,
        retain: impl Fn(foreign_capture::Reader, CrateKey) -> bool,
    ) -> Accounted<Vec<foreign_capture::WitnessEvidence>> {
        let mut by_reader: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for ((reader, key), digest) in &self.proofs {
            assert!(
                self.selections.contains_key(&key.unit_key()),
                "every proof belongs to a unit with a recorded selection"
            );
            if !retain(*reader, key.unit_key()) {
                continue;
            }
            by_reader
                .entry(*reader)
                .or_default()
                .push((key.clone(), *digest));
        }
        let witnesses = by_reader
            .into_iter()
            .flat_map(|(reader, keys)| foreign_capture::evidence(reader, keys))
            .collect::<Vec<_>>();
        // Acquire the returned allocation's charge before this memo releases
        // its own proof charges. Publication moves the value and guard together.
        Accounted::charged_required(&self.owner, witnesses)
    }
}
impl Drop for ForeignCaptureMemo {
    fn drop(&mut self) {
        self.rows.invalidate_all();
        if self.pressure_rereads != 0 {
            crate::profiling::note_with(|| {
                format!(
                    "rust_crates.capture_pressure_rereads count={}",
                    self.pressure_rereads
                )
            });
        }
    }
}

/// The witnesses one capture hands to its writer or verifier. They are copies
/// of charged memo rows, or rows read fresh while the memo keeps its own
/// charged copy, so they carry a required charge for as long as they live.
struct ChargedWitnesses {
    witnesses: Vec<foreign_capture::Witness>,
    _charges: Vec<AllocationCharge>,
}
impl ChargedWitnesses {
    fn new(owner: &RetentionBudget, witnesses: Vec<foreign_capture::Witness>) -> Self {
        let mut charged = Self::empty();
        charged.extend(owner, witnesses);
        charged
    }

    fn empty() -> Self {
        Self {
            witnesses: Vec::new(),
            _charges: Vec::new(),
        }
    }

    /// Append one batch and charge it now: its retained captures and the
    /// vector's slot growth. A caller that accumulates several providers'
    /// captures keeps each batch charged while it acquires the next one, so
    /// that provider's optional memo admission sees the live clones.
    fn extend(&mut self, owner: &RetentionBudget, batch: Vec<foreign_capture::Witness>) {
        let slots = self.witnesses.capacity();
        let bytes = batch
            .iter()
            .map(|witness| witness.captures.retained_bytes())
            .sum::<usize>();
        self.witnesses.extend(batch);
        let grown =
            (self.witnesses.capacity() - slots) * std::mem::size_of::<foreign_capture::Witness>();
        self._charges
            .push(AllocationCharge::acquire_required(owner, bytes + grown));
    }
}
impl std::ops::Deref for ChargedWitnesses {
    type Target = Vec<foreign_capture::Witness>;
    fn deref(&self) -> &Self::Target {
        &self.witnesses
    }
}

/// The bridge stages speculative metadata without recording it. Promotion
/// records the normal loader witnesses, while other missing units restart.
struct NativeSolverCaptureBridge<'a> {
    conn: &'a Connection,
    memo: &'a mut ForeignCaptureMemo,
    reads: &'a [TopologyRead],
    summaries: &'a NativeSummarySelections,
    speculative: BTreeSet<CrateKey>,
    promoted: BTreeSet<CrateKey>,
    dropped_speculative: BTreeSet<CrateKey>,
    #[cfg(any(test, feature = "test-support"))]
    dropped_conflict: BTreeSet<CrateKey>,
}

impl NativeSolverCaptureBridge<'_> {
    fn capture_loader(
        &mut self,
        reader: foreign_capture::Reader,
        key: &foreign_capture::LookupKey,
    ) -> Result<ChargedWitnesses> {
        if self.speculative.contains(&key.unit_key()) {
            let mut temporary = ForeignCaptureMemo::new(&self.memo.owner);
            temporary.consumer = self.memo.consumer;
            temporary.cancellation = self.memo.cancellation.clone();
            temporary.capture_native(
                self.conn,
                reader,
                std::slice::from_ref(key),
                self.reads,
                &self.summaries.rows,
            )
        } else {
            self.memo.capture_native(
                self.conn,
                reader,
                std::slice::from_ref(key),
                self.reads,
                &self.summaries.rows,
            )
        }
    }
}

struct NativeAttemptInputs<'a> {
    cfg_atoms: BTreeSet<String>,
    gaps: Vec<super::super::rust_inmem_solver::input::PlacementGap<'a>>,
    gates: Vec<super::super::rust_inmem_solver::input::MacroGate<'a>>,
    dependencies: Vec<super::super::rust_inmem_solver::input::DependencyInput<'a>>,
    foreign: Vec<super::super::rust_inmem_solver::input::ForeignSelection>,
    _budget: super::super::rust_inmem_solver::arena::ArenaBudget,
}

impl<'a> NativeAttemptInputs<'a> {
    fn new(
        item: &'a PreparedCrate,
        gaps: &'a [Gap],
        gates: &'a [super::ItemMacroDecision],
        reads: &[TopologyRead],
        selections: &NativeSummarySelections,
        owner: &RetentionBudget,
    ) -> Self {
        use super::super::rust_inmem_solver::input::{
            DependencyAvailability, DependencyInput, ForeignSelection, MacroGate, MacroGateKind,
            PlacementGap,
        };
        let mut budget = super::super::rust_inmem_solver::arena::ArenaBudget::new(owner);
        budget.ensure(
            (gaps.len() + gates.len() + item.dependencies.len() + selections.rows.len())
                .saturating_mul(192),
        );
        // All native loader stages, including macro gates and enum census, must
        // evaluate the same target-and-feature configuration as placement.
        let cfg_bytes = item
            .target
            .cfg_atoms
            .iter()
            .map(|atom| atom.len() + 128)
            .sum::<usize>()
            + item
                .target
                .features
                .iter()
                .map(|feature| feature.len() + 160)
                .sum::<usize>();
        budget.ensure(cfg_bytes);
        let cfg_atoms = brokk_bifrost_rust::selected_context::merge_rust_configuration_atoms(
            &item.target.cfg_atoms,
            &item.target.features,
        );
        let gaps = gaps
            .iter()
            .map(|gap| PlacementGap {
                kind: gap.kind,
                subject: &gap.subject,
                detail: &gap.detail,
                inventory_owner_module: gap.inventory_owner_module.as_deref(),
            })
            .collect();
        let gates = gates
            .iter()
            .map(|gate| MacroGate {
                blob_id: gate.blob_id,
                invocation_occurrence_id: gate.invocation_occurrence_id,
                decoration_cfg: &gate.decoration_cfg,
                kind: match gate.kind {
                    super::ItemMacroDecisionKind::Passthrough => MacroGateKind::Passthrough,
                    super::ItemMacroDecisionKind::NoRoute => MacroGateKind::NoRoute,
                    super::ItemMacroDecisionKind::UnprovenActivation => {
                        MacroGateKind::UnprovenActivation
                    }
                },
            })
            .collect();
        let dependencies = item
            .dependencies
            .iter()
            .map(|(name, _, key)| {
                let read = key.and_then(|key| read_of(reads, key));
                let pass_unit_id = read.and_then(|read| read.selected);
                DependencyInput {
                    extern_name: name,
                    key: *key,
                    pass_unit_id,
                    _availability: match (key, pass_unit_id) {
                        (None, _) => DependencyAvailability::Missing,
                        (Some(_), None) => DependencyAvailability::Unpublished,
                        (Some(_), Some(_)) => DependencyAvailability::Published,
                    },
                }
            })
            .collect();
        let foreign = selections
            .rows
            .iter()
            .map(|(&key, &(pass_unit_id, summary_id))| ForeignSelection {
                key,
                pass_unit_id,
                summary_id,
            })
            .collect();
        Self {
            cfg_atoms,
            gaps,
            gates,
            dependencies,
            foreign,
            _budget: budget,
        }
    }

    fn request<'b>(
        &'b self,
        item: &'b PreparedCrate,
        members: &'b [Member],
        snapshot: &'b WorkspaceSnapshotId,
    ) -> super::super::rust_inmem_solver::input::LoaderRequest<'b> {
        super::super::rust_inmem_solver::input::LoaderRequest {
            crate_key: item.key,
            profile: (&item.target.name, target_kind(item.target.kind)),
            cfg_atoms: &self.cfg_atoms,
            _edition: edition(item.target.edition),
            members,
            placement_gaps: &self.gaps,
            gates: &self.gates,
            dependencies: &self.dependencies,
            foreign: &self.foreign,
            speculative_keys: &[],
            _snapshot: snapshot,
        }
    }
}

impl super::super::rust_inmem_solver::input::ForeignContainerReader
    for NativeSolverCaptureBridge<'_>
{
    fn visit_crate_name(
        &mut self,
        selection: &super::super::rust_inmem_solver::input::ForeignSelection,
        emit: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let key = foreign_capture::LookupKey::Unit {
            unit_key: selection.key,
        };
        let batch = self.capture_loader(foreign_capture::Reader::CrateName, &key)?;
        let mut captures = batch
            .witnesses
            .iter()
            .flat_map(|witness| &witness.captures)
            .filter(|capture| capture.key == key);
        let capture = captures
            .next()
            .ok_or_else(|| StoreError::corrupt("Rust foreign crate name read was not completed"))?;
        if captures.next().is_some() || capture.rows.len() != 1 {
            return Err(StoreError::corrupt(
                "missing or ambiguous Rust foreign crate name",
            ));
        }
        let row = &capture.rows[0].execution;
        if row.first().and_then(serde_json::Value::as_i64) != Some(selection.summary_id) {
            return Err(StoreError::corrupt(
                "Rust foreign crate name summary changed",
            ));
        }
        let name = row
            .get(1)
            .and_then(serde_json::Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| StoreError::corrupt("invalid Rust foreign crate name"))?;
        emit(name)
    }

    fn visit_containers(
        &mut self,
        selection: &super::super::rust_inmem_solver::input::ForeignSelection,
        emit: &mut dyn FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let key = foreign_capture::LookupKey::Unit {
            unit_key: selection.key,
        };
        let batch = self.capture_loader(foreign_capture::Reader::Containers, &key)?;
        let capture = batch
            .witnesses
            .iter()
            .flat_map(|witness| &witness.captures)
            .find(|capture| capture.key == key)
            .ok_or_else(|| StoreError::corrupt("Rust foreign container read was not completed"))?;
        for row in &capture.rows {
            match row.execution.get(1) {
                Some(serde_json::Value::String(path)) => emit(path)?,
                _ => return Err(StoreError::corrupt("invalid Rust foreign container path")),
            }
        }
        Ok(())
    }
}

impl super::super::rust_inmem_solver::stage1::ForeignBridge for NativeSolverCaptureBridge<'_> {
    fn speculative_units(&self) -> Vec<[u8; 32]> {
        self.speculative.iter().copied().collect()
    }
    fn capture(
        &mut self,
        reader: foreign_capture::Reader,
        keys: &[foreign_capture::LookupKey],
    ) -> Result<super::super::rust_inmem_solver::stage1::CapturedRead> {
        let mut admitted = Vec::with_capacity(keys.len());
        for key in keys {
            if self.speculative.contains(&key.unit_key()) {
                self.dropped_speculative.insert(key.unit_key());
                #[cfg(any(test, feature = "test-support"))]
                if matches!(key, foreign_capture::LookupKey::ConflictDeclaration { .. }) {
                    self.dropped_conflict.insert(key.unit_key());
                }
                self.memo.demand(key.unit_key());
            } else {
                admitted.push(key.clone());
            }
        }
        let staged = self.memo.capture_native(
            self.conn,
            reader,
            &admitted,
            self.reads,
            &self.summaries.rows,
        )?;
        Ok(
            super::super::rust_inmem_solver::stage1::CapturedRead::from_charged(
                staged.witnesses,
                staged._charges,
            ),
        )
    }
    fn promote(&mut self, unit_key: [u8; 32]) -> Result<()> {
        assert!(self.speculative.remove(&unit_key));
        let key = foreign_capture::LookupKey::Unit { unit_key };
        for reader in [
            foreign_capture::Reader::CrateName,
            foreign_capture::Reader::Containers,
        ] {
            self.memo.capture_native(
                self.conn,
                reader,
                std::slice::from_ref(&key),
                self.reads,
                &self.summaries.rows,
            )?;
        }
        self.promoted.insert(unit_key);
        Ok(())
    }
    fn cancellation(&self) -> crate::CancellationToken {
        self.memo.cancellation.clone()
    }
}

fn spool_row(
    row: rusqlite::Result<Option<&rusqlite::Row<'_>>>,
    columns: usize,
) -> Option<Result<Vec<Value>>> {
    row.transpose().map(|row| {
        let row = row?;
        (0..columns)
            .map(|index| row.get::<_, Value>(index).map_err(StoreError::from))
            .collect()
    })
}

pub(in crate::analyzer::store) fn spool_binding_name_coverage(spool: &OwnedRows) -> Result<()> {
    if !spool.has_family("binding_names") {
        return Ok(());
    }
    let names = OwnedRows::table("binding_names");
    let alternatives = if spool.has_family("binding_alternatives") {
        format!(
            "SELECT module_path,namespace,name,sum(target_occurrences) AS occurrences
             FROM {} WHERE rel_path='' AND scope_identity=X''
               AND origin IN ('declaration','named_import')
             GROUP BY module_path,namespace,name",
            OwnedRows::table("binding_alternatives")
        )
    } else {
        "SELECT '' AS module_path,'' AS namespace,'' AS name,0 AS occurrences WHERE false"
            .to_owned()
    };
    spool.with_connection(|conn| {
        let mut statement = conn.prepare_cached(&OwnedRows::sql(&format!(
            "/* binding name coverage */
             WITH explicit AS MATERIALIZED ({alternatives})
             SELECT module_path,namespace,name,n.complete,COALESCE(e.occurrences,0)
             FROM {names} n LEFT JOIN explicit e USING(module_path,namespace,name)
             WHERE n.rel_path='' AND n.scope_identity=X''
             ORDER BY n.row_ordinal"
        )))?;
        let columns = statement.column_count();
        let mut rows = statement.raw_query();
        spool.append(
            "binding_name_coverage",
            std::iter::from_fn(|| spool_row(rows.next(), columns)),
        )
    })
}

// The selected-source view and indexed crate staging use one placement rule.
fn declaration_module_scope_sql(scopes: &str) -> String {
    include_str!("rust_crate_declaration_module_scope.sql").replace("{scopes}", scopes)
}

// Shared by selected overlay inventory and per-crate derivation setup. Reader
// function registration must stay free of DDL: streaming readers are query_only.
pub(in crate::analyzer::store) fn source_declaration_scopes_schema_sql() -> &'static str {
    static SQL: LazyLock<String> = LazyLock::new(|| {
        include_str!("rust_crate_source_declaration_scopes.sql").replace(
            "{module_scope}",
            &declaration_module_scope_sql("rust_source_module_intervals"),
        )
    });
    &SQL
}

pub(crate) fn register_export_functions(conn: &Connection) -> Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    conn.create_scalar_function("cr_lookup_digest", 2, flags, |context| {
        use crate::analyzer::resolution::ResolutionLookupSemanticRecipe;
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace;
        let namespace: String = context.get(0)?;
        let name: String = context.get(1)?;
        let namespace = match namespace.as_str() {
            "type" => ResolutionNamespace::Type,
            "value" => ResolutionNamespace::Value,
            "macro" => ResolutionNamespace::Macro,
            _ => panic!("invalid crate export namespace: {namespace}"),
        };
        Ok(
            ResolutionLookupSemanticRecipe::new(Language::Rust, namespace, &name)
                .name_digest()
                .to_vec(),
        )
    })?;
    conn.create_scalar_function("cr_visibility", 1, flags, |context| {
        let visibility: String = context.get(0)?;
        Ok(
            match super::super::persisted_rust_visibility(&visibility, "visibility")
                .map_err(super::corrupt_function_input)?
            {
                RustVisibility::Public => "public",
                RustVisibility::Private => "private",
                RustVisibility::Crate => "crate",
                _ => "restricted",
            },
        )
    })?;
    conn.create_scalar_function("cr_visibility_segments", 1, flags, |context| {
        let visibility: String = context.get(0)?;
        let segments = match super::super::persisted_rust_visibility(&visibility, "visibility")
            .map_err(super::corrupt_function_input)?
        {
            RustVisibility::SelfModule => vec!["self".to_owned()],
            RustVisibility::SuperModule => vec!["super".to_owned()],
            RustVisibility::InPath(segments) => segments,
            _ => Vec::new(),
        };
        Ok(serde_json::to_string(&segments).expect("visibility segments serialize"))
    })?;
    conn.create_scalar_function("cr_restriction", 3, flags, |context| {
        let visibility: String = context.get(0)?;
        let module: String = context.get(1)?;
        let parent: Option<String> = context.get(2)?;
        Ok(
            match super::super::persisted_rust_visibility(&visibility, "visibility")
                .map_err(super::corrupt_function_input)?
            {
                RustVisibility::SelfModule => Some(module),
                RustVisibility::SuperModule => Some(parent.unwrap_or_else(|| "crate".into())),
                RustVisibility::InPath(segments) => Some(segments.join("::")),
                _ => None,
            },
        )
    })?;
    Ok(())
}

impl ExportRows {
    pub(super) fn surface_digest(&self) -> CrateKey {
        self.surface
    }
}

/// Inventory gaps carry grouped evidence or one flat producer detail.
pub(in crate::analyzer::store) fn gap_evidence(
    detail: &serde_json::Value,
) -> Result<&[serde_json::Value]> {
    match detail.get("evidence") {
        Some(evidence) => evidence.as_array().map(Vec::as_slice).ok_or_else(|| {
            StoreError::corrupt(format!("gap evidence must be an array: {detail:?}"))
        }),
        None => Ok(std::slice::from_ref(detail)),
    }
}

/// Every inventory writer must state which semantic level its subject names.
pub(in crate::analyzer::store) fn assert_gap_subject_level(kind: &str, detail: &str) {
    if !matches!(kind, "open_export_inventory" | "unknown_activation") {
        return;
    }
    let detail: serde_json::Value = serde_json::from_str(detail).expect("gap detail is JSON");
    let evidence = gap_evidence(&detail).expect("valid producer gap evidence");
    assert!(
        !evidence.is_empty(),
        "inventory gap has evidence: {detail:?}"
    );
    assert!(
        evidence.iter().all(|item| matches!(
            item["subject_level"].as_str(),
            Some("module" | "binding" | "public_surface")
        )),
        "inventory gap must carry its subject level: {detail:?}"
    );
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[expect(
    clippy::disallowed_methods,
    reason = "#12820: non-answer (writer, schema, GC or diagnostics); must not produce answers"
)]
pub fn retained_capture_units_for_test(
    store: &super::super::AnalyzerStore,
    snapshot: &WorkspaceSnapshotId,
    consumer: CrateKey,
) -> Vec<(CrateKey, &'static str)> {
    let conn = store.read_conn().unwrap();
    let content_key = conn
        .prepare_cached(super::super::rust_frontier_evidence::CURRENT_TOPOLOGY_SQL)
        .unwrap()
        .query_row(
            params![
                snapshot.workspace_id.as_str(),
                snapshot.generation.0,
                consumer.as_slice(),
                snapshot.revision
            ],
            |row| row.get::<_, TopologyDigest>(2),
        )
        .expect("test requires selected owning topology");
    let acquired = super::super::rust_frontier_evidence::acquire(
        &conn,
        &store.cache_budget,
        snapshot,
        SelectedFrontier {
            unit_key: consumer,
            content_key,
        },
        None,
        &crate::CancellationToken::default(),
    )
    .unwrap()
    .expect("test requires captured frontier");
    acquired
        .metadata()
        .members
        .iter()
        .map(|(unit, reader, _)| (*unit, reader.as_str()))
        .collect()
}

#[cfg(test)]
mod public_surface_plan_tests {
    use super::*;
    use crate::analyzer::store::AnalyzerStore;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn reexport_seed_admits_cyclic_and_missing_providers_in_key_order() {
        struct Selections(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
        impl NativeForeignSelection for Selections {
            fn admit(&self, key: CrateKey) -> Result<TopologyRead> {
                self.0.lock().unwrap().push(format!("admit{}", key[0]));
                let (selected, summary, availability) = match key[0] {
                    1 => (Some(1), Some(1), TopologyAvailability::Present),
                    2 => (Some(2), Some(2), TopologyAvailability::Present),
                    3 => (None, None, TopologyAvailability::Unavailable),
                    4 => (None, None, TopologyAvailability::Absent),
                    _ => panic!("unexpected provider: {key:?}"),
                };
                Ok(TopologyRead {
                    unit_key: key,
                    selected,
                    summary,
                    availability,
                    kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
                })
            }
        }
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE rust_resolution_unit_summary_exports_surface(
            summary_id INTEGER, origin TEXT, target_unit_key BLOB);
            CREATE INDEX rust_resolution_unit_summary_exports_surface_point
            ON rust_resolution_unit_summary_exports_surface(summary_id);",
        )
        .unwrap();
        for (summary, key) in [(1, 4), (1, 2), (1, 3), (2, 1)] {
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_exports_surface VALUES(?1,'reexport',?2)",
                rusqlite::params![summary, [key as u8; 32].as_slice()],
            )
            .unwrap();
        }
        let root = TopologyRead {
            unit_key: [1; 32],
            selected: Some(1),
            summary: Some(1),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let selection = Selections(events.clone());
        let _listener = brokk_bifrost_core::cache_db::sql_profile::attach_listener(&conn, {
            let events = events.clone();
            std::sync::Arc::new(move |event| {
                if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Statement {
                    sql: Some(sql),
                    ..
                } = event
                    && sql.starts_with("SELECT export.target_unit_key")
                {
                    events.lock().unwrap().push("query".to_owned());
                }
            })
        });
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let (seeds, _) = native_reexport_seed(
            &conn,
            &selection,
            &BTreeMap::from([([1; 32], root.clone())]),
            [9; 32],
            "cycle",
            &owner,
            &crate::CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["admit1", "query", "admit2", "query", "admit3", "admit4"]
        );
        assert_eq!(seeds.len(), 1);
        assert_eq!(seeds[&[2; 32]].availability, TopologyAvailability::Present);
        assert!(!seeds.contains_key(&[3; 32]));
        assert!(!seeds.contains_key(&[4; 32]));
        let second = TopologyRead {
            unit_key: [2; 32],
            selected: Some(2),
            summary: Some(2),
            ..root.clone()
        };
        for roots in [
            vec![root.clone(), second.clone()],
            vec![second.clone(), root.clone()],
        ] {
            events.lock().unwrap().clear();
            let reads = roots
                .into_iter()
                .map(|read| (read.unit_key, read))
                .collect();
            let (seeds, _) = native_reexport_seed(
                &conn,
                &selection,
                &reads,
                [9; 32],
                "shuffled",
                &owner,
                &crate::CancellationToken::default(),
            )
            .unwrap();
            assert!(seeds.is_empty());
            assert_eq!(
                *events.lock().unwrap(),
                vec!["admit1", "query", "admit2", "query", "admit3", "admit4"]
            );
        }
    }

    #[test]
    #[hardwon("#14192: frontier witness evidence crossed the publication handoff uncharged")]
    fn failed_frontier_publication_releases_in_flight_evidence_once() {
        use crate::analyzer::store::{GenerationId, WorkspaceId};
        use foreign_capture::{KeyCapture, LookupKey, Reader};

        let cancelled = crate::CancellationToken::default();
        cancelled.cancel();
        for cancellation in [cancelled, crate::CancellationToken::default()] {
            // No optional cache allocation can be admitted. Required evidence must
            // nevertheless remain charged while the publication owns it.
            let owner = RetentionBudget::for_test_capacity(0);
            let baseline = owner.accounted_bytes();
            let unit = [2_u8; 32];
            let reads = [TopologyRead {
                unit_key: unit,
                selected: None,
                summary: None,
                availability: TopologyAvailability::Absent,
                kind: crate::analyzer::store::unit_summaries::ReadKind::ClosureBindings,
            }];
            let witnesses = foreign_capture::witnesses(
                Reader::CrateName,
                vec![KeyCapture {
                    key: LookupKey::Unit { unit_key: unit },
                    rows: Vec::new(),
                }],
            );
            let mut memo = ForeignCaptureMemo::new(&owner);
            memo.remember(&reads, &witnesses).unwrap();
            let evidence = memo.witnesses(|_, _| true);
            assert_eq!(evidence.len(), 1);
            let bytes = evidence.retained_bytes() as u64;
            drop(memo);
            assert!(bytes > 0);
            assert_eq!(owner.accounted_bytes(), baseline + bytes);

            let was_cancelled = cancellation.is_cancelled();
            let publication = move || -> Result<()> {
                let evidence = evidence;
                let conn = Connection::open_in_memory()?;
                crate::analyzer::store::rust_frontier_evidence::persist(
                    &conn,
                    &WorkspaceSnapshotId {
                        workspace_id: WorkspaceId("a".repeat(64)),
                        lang: "rust".into(),
                        generation: GenerationId::from_persisted(0),
                        revision: 1,
                    },
                    [1; 32],
                    1,
                    &[0; 32],
                    true,
                    &crate::analyzer::store::cache_budget::RustFrontierEvidence {
                        raw_input: [3; 32],
                        content_key: TopologyDigest([4; 32]),
                        reads: &reads,
                        witnesses: &evidence,
                        identities: Vec::new(),
                    },
                    &crate::analyzer::store::cache_budget::StoreCacheBudget::new(
                        &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                            1024 * 1024,
                        ),
                    ),
                    &cancellation,
                )
                .map(|_| ())
            };
            let error = publication().unwrap_err();
            assert_eq!(error.is_cancelled(), was_cancelled);
            if !was_cancelled {
                // The uncancelled case reaches SQLite and fails inside persistence.
                assert!(
                    error
                        .to_string()
                        .contains("no such table: rust_content_frontiers")
                );
            }
            assert_eq!(owner.accounted_bytes(), baseline);
        }
    }

    #[test]
    #[hardwon("#11173: a captured summary identity must remain stable across later publications")]
    fn foreign_verification_identity_is_fixed_for_a_recorded_summary_id() {
        use rusqlite::hooks::{AuthAction, Authorization};
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::super::sealed_families::Fixture::new(&conn);
        let _restore = super::super::super::connection_authorizer::restore_guard_on_drop(&conn);
        super::super::super::connection_authorizer::compose_guard(&conn, |ctx| {
            if matches!(
                ctx.action,
                AuthAction::Update {
                    table_name: "resolution_unit_summaries",
                    column_name: "summary_digest"
                }
            ) {
                return Authorization::Deny;
            }
            Authorization::Allow
        })
        .unwrap();
        let unit = [2u8; 32];
        let publish = |digest: [u8; 32]| {
            conn.execute("INSERT INTO resolution_unit_summaries(lang,unit_kind,unit_key,summary_digest,producer_epoch,derivation_identity,complete,output_digest,publication_state) VALUES('rust','rust_crate',?1,?2,'identity-pin',zeroblob(32),1,zeroblob(32),'complete')", params![unit.as_slice(),digest.as_slice()]).unwrap();
            conn.last_insert_rowid()
        };
        let old = publish([7; 32]);
        conn.execute_batch("CREATE TEMP TABLE rust_schedule_live(crate_key BLOB PRIMARY KEY,unit_id INTEGER,summary_id INTEGER);").unwrap();
        conn.execute(
            "INSERT INTO rust_schedule_live VALUES(?1,1,?2)",
            params![unit.as_slice(), old],
        )
        .unwrap();
        let recorded = admit_foreign_unit(&conn, &HashSet::new(), unit).unwrap();
        let digest_of = |read: &TopologyRead| {
            conn.query_row(
                "SELECT summary_digest FROM resolution_unit_summaries WHERE summary_id=?1",
                [read.summary.expect("selected summary")],
                |row| row.get::<_, [u8; 32]>(0),
            )
            .unwrap()
        };
        let captured = digest_of(&recorded);
        assert_eq!(captured, [7; 32]);
        let new = publish([8; 32]);
        assert_ne!(old, new);
        conn.execute(
            "UPDATE rust_schedule_live SET summary_id=?1 WHERE crate_key=?2",
            params![new, unit.as_slice()],
        )
        .unwrap();
        let current = admit_foreign_unit(&conn, &HashSet::new(), unit).unwrap();
        assert_eq!(digest_of(&current), [8; 32]);
        assert_eq!(digest_of(&recorded), captured);
        assert!(
            conn.execute(
                "UPDATE resolution_unit_summaries SET summary_digest=?1 WHERE summary_id=?2",
                params![[9u8; 32].as_slice(), old]
            )
            .is_err()
        );
    }

    #[test]
    #[hardwon(
        "#11173: consumer-relative inventory prevented overlapping raw keys from sharing captures; #11173: identical SQL bindings did not include consumer-relative TEMP identity (4bc856c8d60c)"
    )]
    fn foreign_raw_capture_normalization_and_overlapping_key_memo_agree() {
        use foreign_capture::{LookupKey, Reader};
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("raw.sqlite");
        let writer = Connection::open(&database).unwrap();
        writer.execute_batch("CREATE TABLE rust_resolution_unit_summary_gaps(summary_id INTEGER,subject TEXT,gap_kind TEXT,detail TEXT);
            CREATE TABLE rust_resolution_unit_summary_container_attributes(summary_id INTEGER,module_path TEXT);
            INSERT INTO rust_resolution_unit_summary_container_attributes VALUES(7,'crate');
            CREATE TABLE blobs(id INTEGER,blob_oid TEXT,lang TEXT,parse_variant BLOB);
            INSERT INTO blobs VALUES(10,'blob','rust',X'');").unwrap();
        let unit = [2; 32];
        let unit_hex = brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(&unit)
            .to_ascii_uppercase();
        let detail = serde_json::json!({"evidence":[
            {"reason":"UnsupportedMacroGeneratedModule","unit_key":unit_hex,"member_blob":10,"invocation_occurrence":3},
            {"reason":"OpenBoundary","subject_level":"binding","inventory":{"kind":"macro_invocation","unit_key":unit_hex,"member_blob":10,"invocation_occurrence":3}}
        ]});
        writer
            .execute(
                "INSERT INTO rust_resolution_unit_summary_gaps VALUES(7,'crate','open_export_inventory',?1)",
                [detail.to_string()],
            )
            .unwrap();
        drop(writer);
        let conn =
            Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&conn);
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let memo = ForeignVerificationMemo::new(&owner);
        let token = crate::CancellationToken::default();
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            summary: None,
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        for reader in [Reader::Pending, Reader::GapNames] {
            let key = if reader == Reader::Pending {
                LookupKey::Module {
                    unit_key: unit,
                    module_path: "crate".into(),
                }
            } else {
                LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: "crate".into(),
                    namespace: "value".into(),
                }
            };
            let absent = if reader == Reader::Pending {
                LookupKey::Module {
                    unit_key: unit,
                    module_path: "crate::missing".into(),
                }
            } else {
                LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: "crate::missing".into(),
                    namespace: "value".into(),
                }
            };
            let mut consumer_digests = Vec::new();
            for (number, consumer) in [unit, [3; 32], [4; 32]].into_iter().enumerate() {
                let keys = if number == 0 {
                    vec![key.clone()]
                } else {
                    vec![key.clone(), absent.clone()]
                };
                let mut keys = keys;
                keys.sort();
                let (without, _direct_budget) = foreign_capture::capture_direct(
                    &conn,
                    reader,
                    &keys,
                    &[(unit, 7)],
                    consumer,
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .unwrap()
                .into_parts();
                let record = super::super::super::cache_budget::RustForeignWitness {
                    keys: keys.clone(),
                    key_digests: Vec::new(),
                    digest: without[0].digest,
                };
                let context = ForeignVerificationContext {
                    consumer,
                    selection: &read,
                    summary_identity: Some(SummaryDigest([7; 32])),
                    reads: std::slice::from_ref(&read),
                    summaries: &[(unit, 7)],
                    cancellation: &token,
                };
                let (with, _) = memo.verify(&conn, &record, reader, context).unwrap();
                let off = capture_verification(
                    &conn,
                    reader,
                    &keys,
                    consumer,
                    &[(unit, 7)],
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &token,
                )
                .unwrap();
                assert_eq!(
                    with.digest, off.digest,
                    "test-only memo-off seam has the same verdict"
                );
                let cached_raw = keys
                    .iter()
                    .map(|lookup| {
                        let cache_key = ForeignVerificationKey {
                            role: brokk_bifrost_core::cache_db::sql_profile::connection_role(&conn)
                                .unwrap(),
                            writer_changes: None,
                            reader,
                            summary_identity: Some(SummaryDigest([7; 32])),
                            foreign_frontier: Vec::new(),
                            selected: Some(7),
                            availability: TopologyAvailability::Present,
                        };
                        let id = memo_id(scope_hash(&cache_key), lookup);
                        memo.results
                            .region()
                            .get(&id)
                            .expect("raw key is resident")
                            .capture
                            .clone()
                    })
                    .collect();
                let cached =
                    foreign_capture::normalize(reader, cached_raw, Some(consumer)).unwrap();
                assert_eq!(
                    foreign_capture::execution_json(&cached),
                    foreign_capture::execution_json(&without),
                    "actual memo-on captures equal memo-off"
                );
                assert_eq!(cached[0].digest, without[0].digest);
                assert_eq!(
                    with.digest, without[0].digest,
                    "memo-off and memo-on verdicts"
                );
                assert_eq!(
                    with.memo_hits,
                    if number == 0 {
                        0
                    } else if number == 1 {
                        1
                    } else {
                        2
                    },
                    "share overlapping keys across normalization identities"
                );
                assert_eq!(with.calls, usize::from(number < 2));
                let raw = foreign_capture::capture_direct_raw(
                    &conn,
                    reader,
                    &keys,
                    &[(unit, 7)],
                    &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
                    &crate::CancellationToken::default(),
                )
                .unwrap();
                let fresh =
                    foreign_capture::normalize(reader, raw.captures, Some(consumer)).unwrap();
                assert_eq!(
                    foreign_capture::execution_json(&fresh),
                    foreign_capture::execution_json(&without),
                    "memo-off and memo-on captures"
                );
                consumer_digests.push(foreign_capture::key_digest(
                    reader,
                    without[0]
                        .captures
                        .iter()
                        .find(|capture| capture.key == key)
                        .unwrap(),
                ));
            }
            assert_ne!(
                consumer_digests[0], consumer_digests[1],
                "self inventory keeps dense coordinates"
            );
            assert_eq!(
                consumer_digests[1], consumer_digests[2],
                "foreign consumers apply identical omissions"
            );
        }
        // This reader has no consumer-relative normalization: the same raw
        // lookup must be shared and retain the same answer across consumers.
        let reader = Reader::Containers;
        let keys = vec![LookupKey::Unit { unit_key: unit }];
        let mut digests = Vec::new();
        for (number, consumer) in [unit, [3; 32]].into_iter().enumerate() {
            let (direct, _budget) = foreign_capture::capture_direct(
                &conn,
                reader,
                &keys,
                &[(unit, 7)],
                consumer,
                &owner,
                &token,
            )
            .unwrap()
            .into_parts();
            let record = super::super::super::cache_budget::RustForeignWitness {
                keys: keys.clone(),
                key_digests: Vec::new(),
                digest: direct[0].digest,
            };
            let context = ForeignVerificationContext {
                consumer,
                selection: &read,
                summary_identity: Some(SummaryDigest([7; 32])),
                reads: std::slice::from_ref(&read),
                summaries: &[(unit, 7)],
                cancellation: &token,
            };
            let (verified, _) = memo.verify(&conn, &record, reader, context).unwrap();
            assert_eq!(verified.digest, direct[0].digest);
            assert_eq!(verified.memo_hits, number);
            assert_eq!(verified.calls, usize::from(number == 0));
            assert_eq!(direct[0].captures[0].rows.len(), 1);
            digests.push(verified.digest);
        }
        assert_eq!(digests[0], digests[1]);
        // A digest collision: plant an entry for another key under the id of
        // `probe`. The full-key comparison must turn it into a miss, so the
        // verdict stays the memo-off verdict and the wrong rows are never used.
        let reader = Reader::GapNames;
        let probe = LookupKey::BindingSubject {
            unit_key: unit,
            subject: "crate::collides".into(),
            namespace: "value".into(),
        };
        let planted_key = LookupKey::BindingSubject {
            unit_key: unit,
            subject: "crate".into(),
            namespace: "value".into(),
        };
        let scope = ForeignVerificationKey {
            role: brokk_bifrost_core::cache_db::sql_profile::connection_role(&conn).unwrap(),
            writer_changes: None,
            reader,
            summary_identity: Some(SummaryDigest([7; 32])),
            foreign_frontier: Vec::new(),
            selected: Some(7),
            availability: TopologyAvailability::Present,
        };
        let planted = foreign_capture::capture_direct_raw(
            &conn,
            reader,
            &[planted_key],
            &[(unit, 7)],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .unwrap()
        .captures
        .pop()
        .unwrap();
        let held = memo.results.region().insert(
            memo_id(scope_hash(&scope), &probe),
            ForeignMemoEntry {
                scope: Some(ForeignScopeHandle::new(std::sync::Arc::new(
                    brokk_bifrost_core::retention_budget::Accounted::charged(&owner, scope),
                ))),
                capture: planted,
            },
        );
        let keys = vec![probe];
        let record = super::super::super::cache_budget::RustForeignWitness {
            keys: keys.clone(),
            key_digests: Vec::new(),
            digest: [0; 32],
        };
        let context = ForeignVerificationContext {
            consumer: unit,
            selection: &read,
            summary_identity: Some(SummaryDigest([7; 32])),
            reads: std::slice::from_ref(&read),
            summaries: &[(unit, 7)],
            cancellation: &token,
        };
        let (collided, _) = memo.verify(&conn, &record, reader, context).unwrap();
        let off = capture_verification(
            &conn,
            reader,
            &keys,
            unit,
            &[(unit, 7)],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &token,
        )
        .unwrap();
        assert_eq!(collided.digest, off.digest);
        assert_eq!(collided.memo_hits, 0, "a colliding entry is a miss");
        assert_eq!(collided.calls, 1);
        assert!(
            memo.results.region().stats().accounted_bytes > 0,
            "raw rows charge the existing fresh request budget"
        );
        drop(held);
        drop(memo);
        assert_eq!(
            owner.snapshot().accounted_bytes,
            0,
            "request Drop releases raw memo charges"
        );
    }

    #[test]
    fn entries_over_one_scope_account_the_scope_once() {
        use foreign_capture::{KeyCapture, LookupKey};
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let memo = ForeignVerificationMemo::new(&owner);
        let unit = [6; 32];
        let scope = ForeignVerificationKey {
            role: "test",
            writer_changes: None,
            reader: foreign_capture::Reader::Pending,
            summary_identity: None,
            foreign_frontier: (0..10_000).map(|n| ([n as u8; 32], n)).collect(),
            selected: Some(1),
            availability: TopologyAvailability::Present,
        };
        let scope_bytes = scope.retained_bytes() as u64;
        let scope = std::sync::Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged(
            &owner, scope,
        ));
        let held: Vec<_> = (0..20)
            .map(|n| {
                memo.results.region().insert(
                    n,
                    ForeignMemoEntry {
                        scope: Some(ForeignScopeHandle::new(scope.clone())),
                        capture: KeyCapture {
                            key: LookupKey::Module {
                                unit_key: unit,
                                module_path: format!("crate::m{n}"),
                            },
                            rows: Vec::new(),
                        },
                    },
                )
            })
            .collect();
        let accounted = owner.snapshot().accounted_bytes;
        assert!(
            accounted >= scope_bytes && accounted < scope_bytes + scope_bytes / 2,
            "twenty entries over one scope account it once: accounted={accounted} scope={scope_bytes}"
        );
        drop(held);
        drop(scope);
        drop(memo);
        assert_eq!(owner.snapshot().accounted_bytes, 0);
    }

    #[test]
    fn foreign_memo_entry_forwards_reclaim_hooks() {
        use brokk_bifrost_core::retention_budget::{Accounted, assert_wrapper_reclaim_forwarding};
        use foreign_capture::{KeyCapture, LookupKey};
        let budget = RetentionBudget::for_test_capacity(64 * 1024);
        let scope = ForeignVerificationKey {
            role: "test",
            writer_changes: None,
            reader: foreign_capture::Reader::Pending,
            summary_identity: None,
            foreign_frontier: Vec::new(),
            selected: Some(1),
            availability: TopologyAvailability::Present,
        };
        let scope = std::sync::Arc::new(Accounted::charged_with_bytes(&budget, scope, 4_096));
        let wrapped = ForeignMemoEntry {
            scope: Some(ForeignScopeHandle::new(scope.clone())),
            capture: KeyCapture {
                key: LookupKey::Module {
                    unit_key: [1; 32],
                    module_path: "crate::m".to_owned(),
                },
                rows: Vec::new(),
            },
        };
        assert_wrapper_reclaim_forwarding(&budget, wrapped, Some(scope), 4_096);
    }

    #[test]
    #[hardwon("#14219: the seed memo held unbounded route rows outside the retention budget")]
    fn wide_native_foreign_memo_rows_are_charged_and_return_to_baseline() {
        use foreign_capture::{
            CanonicalValue, CapturedRow, KeyCapture, LookupKey, Reader, Witness,
        };
        let owner = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        owner.run_pending_tasks();
        let baseline = owner.accounted_bytes();
        let mut memo = ForeignCaptureMemo::new(&owner);
        let unit = [5; 32];
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(3),
            summary: Some(3),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let capture = KeyCapture {
            key: LookupKey::Module {
                unit_key: unit,
                module_path: "crate::routes".into(),
            },
            rows: (0..256)
                .map(|_| CapturedRow {
                    canonical: vec![CanonicalValue::Null],
                    execution: vec![serde_json::json!("x".repeat(1024))],
                })
                .collect(),
        };
        let bytes = capture.retained_bytes() as u64;
        let witnesses: Vec<Witness> = foreign_capture::witnesses(Reader::Pending, vec![capture]);
        memo.remember(std::slice::from_ref(&read), &witnesses)
            .unwrap();
        owner.run_pending_tasks();
        assert!(
            memo.rows.accounted_bytes() >= bytes,
            "wide cached rows must be fully charged"
        );
        drop(memo);
        owner.run_pending_tasks();
        assert_eq!(
            owner.accounted_bytes(),
            baseline,
            "the memo releases its rows and proofs"
        );
    }

    #[test]
    fn capture_proofs_keep_only_keys_and_digests_and_reuse_agrees_with_fresh() {
        use foreign_capture::{
            CanonicalValue, CapturedRow, KeyCapture, LookupKey, Reader, Witness,
        };
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut memo = ForeignCaptureMemo::new(&owner);
        let unit = [5; 32];
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(3),
            summary: None,
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let capture = |name: &str, rows: usize| KeyCapture {
            key: LookupKey::Module {
                unit_key: unit,
                module_path: name.into(),
            },
            rows: (0..rows)
                .map(|n| CapturedRow {
                    canonical: vec![CanonicalValue::Null],
                    execution: vec![serde_json::json!("x".repeat(4096 + n))],
                })
                .collect(),
        };
        let captures = vec![capture("crate::a", 3), capture("crate::b", 0)];
        let witnesses = foreign_capture::witnesses(Reader::Pending, captures.clone());
        let witnesses: Vec<Witness> = witnesses;
        memo.remember(std::slice::from_ref(&read), &witnesses)
            .unwrap();
        let fresh = memo.witnesses(|_, _| true);
        let proof_bytes = |memo: &ForeignCaptureMemo| -> u64 {
            memo._proof_charges
                .iter()
                .map(|charge| charge.bytes())
                .sum()
        };
        let charged = proof_bytes(&memo);
        assert!(
            charged < 4096,
            "the required charge does not scale with the 3 row payloads of 4 KiB"
        );
        // A reread of the same selected input reuses the proofs: same
        // evidence, no new charge.
        memo.remember(std::slice::from_ref(&read), &witnesses)
            .unwrap();
        let reused = memo.witnesses(|_, _| true);
        assert_eq!(proof_bytes(&memo), charged);
        assert_eq!(fresh.len(), reused.len());
        for (a, b) in fresh.iter().zip(reused.iter()) {
            assert_eq!(
                (a.reader, a.unit_key, a.digest),
                (b.reader, b.unit_key, b.digest)
            );
            assert_eq!((&a.keys, &a.key_digests), (&b.keys, &b.key_digests));
        }
        assert_eq!(
            fresh[0].digest, witnesses[0].digest,
            "persisted evidence equals the witness the rows produced"
        );
    }

    /// Tables a selected publication is resolved from.
    /// Each summary has digest `[id; 32]`. The summary-integrity and
    /// context-publication relations carry only the columns the selection reads.
    fn create_publication_fixture(conn: &Connection) {
        conn.execute_batch("CREATE TABLE rust_resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_versions(workspace_id TEXT,lang TEXT,generation INTEGER,unit_key BLOB,profile_digest BLOB,valid_from INTEGER,valid_until INTEGER,summary_id INTEGER);
            CREATE TABLE resolution_unit_summaries(summary_id INTEGER PRIMARY KEY,publication_state TEXT,derivation_identity BLOB,producer_epoch TEXT,lang TEXT,unit_kind TEXT,unit_key BLOB,
              summary_digest BLOB,member_count INTEGER DEFAULT 0,export_count INTEGER DEFAULT 0,import_count INTEGER DEFAULT 0,consumed_count INTEGER DEFAULT 0);
            CREATE TABLE rust_summary_inventory_seals(summary_id INTEGER PRIMARY KEY);
            CREATE TABLE resolution_unit_summary_members(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_exports(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_imports(summary_id INTEGER);
            CREATE TABLE resolution_unit_summary_consumed_units(summary_id INTEGER);
            CREATE TABLE rust_resolution_unit_summary_walk_state(summary_id INTEGER PRIMARY KEY);
            CREATE TABLE resolution_unit_summary_reads(summary_id INTEGER,read_ordinal INTEGER,kind TEXT,key_digest BLOB,digest BLOB);
            CREATE TABLE resolution_producer_epochs(lang TEXT,producer_epoch TEXT);
            CREATE TABLE rust_resolution_unit_summary_contexts(summary_id INTEGER PRIMARY KEY,crate_name TEXT);
            INSERT INTO resolution_producer_epochs VALUES('rust','p');").unwrap();
    }

    /// Publish a complete summary whose ID and starting revision match.
    fn publish_summary(conn: &Connection, topology: i64, unit: [u8; 32], crate_name: &str) {
        conn.execute(
            "INSERT INTO resolution_unit_summaries(summary_id,publication_state,derivation_identity,producer_epoch,lang,unit_kind,unit_key,summary_digest)
             VALUES(?1,'complete',?2,'p','rust','rust_crate',?3,?4)",
            params![
                topology,
                super::super::super::rust_unit_summaries::rust_unit_summary_derivation_identity()
                    .as_slice(),
                unit.as_slice(),
                [topology as u8; 32].as_slice()
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_summary_inventory_seals VALUES(?1)",
            [topology],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1)",
            [topology],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO resolution_unit_summary_reads VALUES(?1,0,'context_publication',zeroblob(32),?2)",
            params![topology,[topology as u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_contexts VALUES(?1,?2)",
            params![topology, crate_name],
        )
        .unwrap();
        select_publication(conn, topology, topology, unit);
    }

    /// Publish the same immutable summary again at a later revision.
    fn republish_summary(conn: &Connection, topology: i64, summary: i64, unit: [u8; 32]) {
        select_publication(conn, topology, summary, unit);
    }

    fn select_publication(conn: &Connection, topology: i64, summary: i64, unit: [u8; 32]) {
        let workspace = "a".repeat(64);
        conn.execute(
            "INSERT INTO resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),?3,NULL,?4)",
            params![workspace, unit.as_slice(), topology, summary],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_versions VALUES(?1,'rust',0,?2,zeroblob(32),?3,?4)",
            params![workspace, unit.as_slice(), topology, summary],
        )
        .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13317: reloaded frontiers must validate republished provider digests"
    )]
    fn republished_provider_equal_identity_reuses_and_changed_projection_refuses() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader};
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        let unit = [11; 32];
        publish_summary(&conn, 7, unit, "dep");
        let captured = foreign_capture::capture_direct(
            &conn,
            Reader::CrateName,
            &[LookupKey::Unit { unit_key: unit }],
            &[(unit, 7)],
            [1; 32],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .map(|captured| captured.into_parts().0)
        .unwrap()
        .pop()
        .unwrap();
        let witness = foreign_capture::evidence(
            Reader::CrateName,
            captured
                .captures
                .iter()
                .map(|capture| {
                    (
                        capture.key.clone(),
                        foreign_capture::key_digest(Reader::CrateName, capture),
                    )
                })
                .collect(),
        );
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            summary: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let budget = StoreCacheBudget::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        budget
            .remember_rust_content_frontier(
                &snapshot,
                [1; 32],
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: std::slice::from_ref(&read),
                    witnesses: &witness,
                    identities: vec![(unit, Some(SummaryDigest([7; 32])))],
                },
            )
            .unwrap();
        // Reallocated provider publication with the same immutable identity.
        republish_summary(&conn, 8, 7, unit);
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(TopologyRead {
                    selected: Some(8),
                    ..read.clone()
                })
            )
            .unwrap()
            .is_some()
        );
        let events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert!(
            events.iter().all(|event| event.skipped_unchanged),
            "equal digest {events:?}"
        );
        // A changed publication also changes the reader's canonical projection.
        publish_summary(&conn, 9, unit, "changed");
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(TopologyRead {
                    selected: Some(9),
                    summary: Some(9),
                    ..read.clone()
                })
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn republished_summary_is_independent_of_pass_local_handles() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader};
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        let unit = [11; 32];
        publish_summary(&conn, 7, unit, "dep");
        let captured = foreign_capture::capture_direct(
            &conn,
            Reader::CrateName,
            &[LookupKey::Unit { unit_key: unit }],
            &[(unit, 7)],
            [1; 32],
            &RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .map(|captured| captured.into_parts().0)
        .unwrap()
        .pop()
        .unwrap();
        let witness = foreign_capture::evidence(
            Reader::CrateName,
            captured
                .captures
                .iter()
                .map(|capture| {
                    (
                        capture.key.clone(),
                        foreign_capture::key_digest(Reader::CrateName, capture),
                    )
                })
                .collect(),
        );
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            summary: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let budget = StoreCacheBudget::new(&RetentionBudget::for_test_capacity(1024 * 1024));
        budget
            .remember_rust_content_frontier(
                &snapshot,
                [1; 32],
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: std::slice::from_ref(&read),
                    witnesses: &witness,
                    identities: vec![(unit, Some(SummaryDigest([7; 32])))],
                },
            )
            .unwrap();
        // The same immutable summary 7 is republished at later revisions.
        // Pass handles are local and do not change its persisted identity.
        for topology in [8, 9] {
            republish_summary(&conn, topology, 7, unit);
        }
        let verify = |selected: i64| {
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32]),
                },
                None,
                &crate::CancellationToken::default(),
                |_| {
                    Ok(TopologyRead {
                        selected: Some(selected),
                        ..read.clone()
                    })
                },
            )
            .unwrap()
        };
        assert!(
            verify(8).is_some(),
            "the exact summary survives a different pass handle"
        );
        assert!(
            verify(9).is_some(),
            "the exact summary survives another pass handle"
        );
        assert!(
            verify(7).is_some(),
            "the original pass handle keeps the proof"
        );
        assert!(
            verify(10).is_some(),
            "a pass handle has no persisted attachment identity"
        );
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(TopologyRead {
                    summary: None,
                    ..read.clone()
                }),
            )
            .unwrap()
            .is_none(),
            "a missing summary must not fall back to a previous publication"
        );
    }

    #[test]
    fn retained_frontier_rechecks_pinned_positive_and_negative_reads_without_staging() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader, WitnessEvidence};
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        conn.execute_batch("CREATE TABLE rust_resolution_unit_summary_container_attributes(summary_id INTEGER,module_path TEXT);").unwrap();
        let unit = [11; 32];
        publish_summary(&conn, 7, unit, "dep");
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let token = crate::CancellationToken::default();
        let key = LookupKey::Unit { unit_key: unit };
        let mut evidence = Vec::new();
        for reader in [Reader::CrateName, Reader::Containers] {
            let captured = foreign_capture::capture_direct(
                &conn,
                reader,
                std::slice::from_ref(&key),
                &[(unit, 7)],
                [1; 32],
                &owner,
                &token,
            )
            .unwrap();
            if reader == Reader::Containers {
                assert!(
                    captured[0].captures[0].rows.is_empty(),
                    "empty container result is a witnessed absence"
                );
            }
            evidence.push(WitnessEvidence {
                reader,
                unit_key: unit,
                keys: vec![key.clone()],
                key_digests: Vec::new(),
                digest: captured[0].digest,
            });
        }
        let selected = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            summary: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let consumer = [1; 32];
        budget
            .remember_rust_content_frontier(
                &snapshot,
                consumer,
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: std::slice::from_ref(&selected),
                    witnesses: &evidence,
                    identities: vec![(unit, Some(SummaryDigest([77; 32])))],
                },
            )
            .unwrap();
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: consumer,
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &token,
                |_| Ok(selected.clone())
            )
            .unwrap()
            .is_some()
        );
        let staged: Vec<(String, String)> = conn
            .prepare("SELECT type,name FROM temp.sqlite_schema WHERE name GLOB 'cr_*' ORDER BY type,name")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert!(
            staged.is_empty(),
            "frontier verification created crate staging: {staged:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: frontier verification accepted a provider whose shared and Rust version rows named different summaries"
    )]
    fn an_unpublished_selection_cannot_be_verified() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader, WitnessEvidence};
        let conn = Connection::open_in_memory().unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        let unit = [11; 32];
        publish_summary(&conn, 12, unit, "dep");
        let keys = vec![LookupKey::Unit { unit_key: unit }];
        let digest = foreign_capture::capture_direct(
            &conn,
            Reader::CrateName,
            &keys,
            &[(unit, 12)],
            [1; 32],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .map(|captured| captured.into_parts().0)
        .unwrap()[0]
            .digest;
        let selected = TopologyRead {
            unit_key: unit,
            selected: Some(12),
            summary: Some(12),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let evidence = [WitnessEvidence {
            reader: Reader::CrateName,
            unit_key: unit,
            keys,
            key_digests: Vec::new(),
            digest,
        }];
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let verify = |consumer: CrateKey| {
            budget
                .remember_rust_content_frontier(
                    &snapshot,
                    consumer,
                    RustFrontierEvidence {
                        raw_input: [9; 32],
                        content_key: TopologyDigest([8; 32]),
                        reads: std::slice::from_ref(&selected),
                        witnesses: &evidence,
                        // The unit moved since the frontier was remembered, so its witness is verified.
                        identities: vec![(unit, Some(SummaryDigest([77; 32])))],
                    },
                )
                .unwrap();
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: consumer,
                    content_key: TopologyDigest([8; 32]),
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(selected.clone()),
            )
            .unwrap()
        };
        assert!(verify([1; 32]).is_some(), "a published selection verifies");
        // The shared version row names another summary than the Rust row does.
        // Request-time selection rejects that pair, so verification must too.
        conn.execute(
            "UPDATE resolution_unit_summary_versions SET summary_id = summary_id + 1000",
            [],
        )
        .unwrap();
        assert!(
            verify([4; 32]).is_none(),
            "version rows that disagree on the summary are not a publication"
        );
        conn.execute(
            "UPDATE resolution_unit_summary_versions SET summary_id = summary_id - 1000",
            [],
        )
        .unwrap();
        // Topology 12 stays selected, but the summary published from it is gone.
        conn.execute("DELETE FROM rust_resolution_unit_summary_versions", [])
            .unwrap();
        assert!(
            verify([2; 32]).is_none(),
            "a selection without a publication cannot be proven, and is not read as an empty name"
        );
        // Even when the provider's topology identity did not change (records.is_empty()),
        // an unpublished selection must not pass frontier verification as Present.
        budget
            .remember_rust_content_frontier(
                &snapshot,
                [3; 32],
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: std::slice::from_ref(&selected),
                    witnesses: &evidence,
                    identities: vec![(unit, Some(SummaryDigest([12; 32])))],
                },
            )
            .unwrap();
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [3; 32],
                    content_key: TopologyDigest([8; 32]),
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(selected.clone()),
            )
            .unwrap()
            .is_none(),
            "unchanged topology identity (records.is_empty()) must still reject an unpublished selection"
        );
        // One changed published provider and one unchanged unpublished
        // provider must still fail verification.
        let other = [13; 32];
        publish_summary(&conn, 14, other, "other");
        let other_keys = vec![LookupKey::Unit { unit_key: other }];
        let other_digest = foreign_capture::capture_direct(
            &conn,
            Reader::CrateName,
            &other_keys,
            &[(other, 14)],
            [1; 32],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .map(|captured| captured.into_parts().0)
        .unwrap()[0]
            .digest;
        let other_selected = TopologyRead {
            unit_key: other,
            selected: Some(14),
            summary: Some(14),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let mixed_evidence = [
            evidence[0].clone(),
            WitnessEvidence {
                reader: Reader::CrateName,
                unit_key: other,
                keys: other_keys,
                key_digests: Vec::new(),
                digest: other_digest,
            },
        ];
        budget
            .remember_rust_content_frontier(
                &snapshot,
                [4; 32],
                RustFrontierEvidence {
                    raw_input: [9; 32],
                    content_key: TopologyDigest([8; 32]),
                    reads: &[selected.clone(), other_selected.clone()],
                    witnesses: &mixed_evidence,
                    identities: vec![
                        (unit, Some(SummaryDigest([12; 32]))),
                        (other, Some(SummaryDigest([99; 32]))),
                    ],
                },
            )
            .unwrap();
        assert!(
            !matches!(
                verify_retained_frontier_at(
                    &conn,
                    &budget,
                    &snapshot,
                    SelectedFrontier {
                        unit_key: [4; 32],
                        content_key: TopologyDigest([8; 32]),
                    },
                    None,
                    &crate::CancellationToken::default(),
                    FrontierSelection {
                        identities: None,
                        changes: None,
                        publications_verified: false,
                        read: &mut |key| {
                            Ok(if key == unit {
                                selected.clone()
                            } else {
                                other_selected.clone()
                            })
                        },
                    },
                )
                .unwrap(),
                RetainedFrontier::Verified(_)
            ),
            "partial unit-local staging must still reject an unchanged unpublished peer"
        );
    }

    #[test]
    #[hardwon("#11173: unchanged consumed units and repeated witnesses reread millions of rows")]
    fn foreign_verification_prunes_unchanged_units_and_scopes_mutable_memos() {
        use super::super::super::cache_budget::{RustFrontierEvidence, StoreCacheBudget};
        use super::super::super::{GenerationId, WorkspaceId};
        use foreign_capture::{LookupKey, Reader, WitnessEvidence};
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("foreign.sqlite");
        let conn = Connection::open(&database).unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_durable(&conn);
        create_publication_fixture(&conn);
        let unit = [2; 32];
        publish_summary(&conn, 7, unit, "dep");
        let keys = vec![LookupKey::Unit { unit_key: unit }];
        let captured = foreign_capture::capture_direct(
            &conn,
            Reader::CrateName,
            &keys,
            &[(unit, 7)],
            [1; 32],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .map(|captured| captured.into_parts().0)
        .unwrap();
        let digest = captured[0].digest;
        let record = super::super::super::cache_budget::RustForeignWitness {
            keys: keys.clone(),
            key_digests: Vec::new(),
            digest,
        };
        let read = TopologyRead {
            unit_key: unit,
            selected: Some(7),
            summary: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        };
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let base = StoreCacheBudget::new(&owner);
        let budget = base.for_rust_request(&owner);
        let memo = budget.rust_verification.as_ref().unwrap();
        let cancellation = crate::CancellationToken::default();
        let context = ForeignVerificationContext {
            consumer: [1; 32],
            selection: &read,
            summary_identity: Some(SummaryDigest([7; 32])),
            reads: std::slice::from_ref(&read),
            summaries: &[(unit, 7)],
            cancellation: &cancellation,
        };
        let first = memo
            .verify(
                &conn,
                &record,
                Reader::CrateName,
                ForeignVerificationContext {
                    consumer: [1; 32],
                    ..context
                },
            )
            .unwrap();
        assert!(!first.1);
        assert!(
            memo.verify(
                &conn,
                &record,
                Reader::CrateName,
                ForeignVerificationContext {
                    consumer: [3; 32],
                    ..context
                }
            )
            .unwrap()
            .1,
            "a consumer-independent projection shares its exact fixed-state result"
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET crate_name='changed' WHERE summary_id=7",
            [],
        )
        .unwrap();
        let moved = memo
            .verify(
                &conn,
                &record,
                Reader::CrateName,
                ForeignVerificationContext {
                    consumer: [1; 32],
                    ..context
                },
            )
            .unwrap();
        assert!(!moved.1, "an intervening writer change must miss");
        assert_ne!(moved.0.digest, first.0.digest);
        assert!(
            memo.verify(
                &conn,
                &record,
                Reader::CrateName,
                ForeignVerificationContext {
                    consumer: [1; 32],
                    ..context
                }
            )
            .unwrap()
            .1
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_contexts SET crate_name='dep' WHERE summary_id=7",
            [],
        )
        .unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("a".repeat(64)),
            lang: "rust".into(),
            generation: GenerationId::from_persisted(0),
            revision: 100,
        };
        let evidence = [WitnessEvidence {
            reader: Reader::CrateName,
            unit_key: unit,
            keys: keys.clone(),
            key_digests: Vec::new(),
            digest,
        }];
        for consumer in [[1; 32], [3; 32], [4; 32], [5; 32]] {
            budget
                .remember_rust_content_frontier(
                    &snapshot,
                    consumer,
                    RustFrontierEvidence {
                        raw_input: [9; 32],
                        content_key: TopologyDigest([8; 32]),
                        reads: std::slice::from_ref(&read),
                        witnesses: &evidence,
                        identities: vec![(unit, Some(SummaryDigest([7; 32])))],
                    },
                )
                .unwrap();
            assert!(
                verify_retained_frontier(
                    &conn,
                    &budget,
                    &snapshot,
                    SelectedFrontier {
                        unit_key: consumer,
                        content_key: TopologyDigest([8; 32])
                    },
                    None,
                    &crate::CancellationToken::default(),
                    |_| Ok(read.clone())
                )
                .unwrap()
                .is_some()
            );
        }
        let events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert_eq!(events.len(), 4);
        assert!(
            events
                .iter()
                .all(|event| event.skipped_unchanged && event.rows == 0),
            "unchanged topology identities must execute zero foreign captures: {events:?}"
        );
        // A changed identity with the same actual projection is verified once,
        // then advanced. A second barrier attempt cannot reread that projection.
        // The changed topology is published with an unchanged projection: same name.
        publish_summary(&conn, 8, unit, "dep");
        let changed_read = TopologyRead {
            selected: Some(8),
            summary: Some(8),
            ..read.clone()
        };
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(changed_read.clone())
            )
            .unwrap()
            .is_some()
        );
        let first_events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert_eq!(first_events.len(), 1);
        assert!(!first_events[0].skipped_unchanged && !first_events[0].cache_hit);
        assert_eq!(first_events[0].rows, 1);
        assert!(
            verify_retained_frontier(
                &conn,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [1; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |_| Ok(changed_read.clone())
            )
            .unwrap()
            .is_some()
        );
        let second_events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert_eq!(second_events.len(), 1);
        assert!(
            second_events[0].skipped_unchanged && second_events[0].rows == 0,
            "verified hot identities must skip the repeated capture: {second_events:?}"
        );
        publish_summary(&conn, 9, [9; 32], "unchanged");
        let session =
            Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&session);
        let pinned = session.unchecked_transaction().unwrap();
        let unchanged = TopologyRead {
            unit_key: [9; 32],
            selected: Some(9),
            summary: Some(9),
            availability: TopologyAvailability::Present,
            kind: read.kind,
        };
        let unchanged_keys = vec![LookupKey::Unit { unit_key: [9; 32] }];
        let unchanged_digest = foreign_capture::capture_direct(
            &conn,
            Reader::CrateName,
            &unchanged_keys,
            &[([9; 32], 9)],
            [1; 32],
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
            &crate::CancellationToken::default(),
        )
        .map(|captured| captured.into_parts().0)
        .unwrap()[0]
            .digest;
        let many_evidence = [
            evidence[0].clone(),
            WitnessEvidence {
                reader: Reader::CrateName,
                unit_key: [9; 32],
                keys: unchanged_keys,
                key_digests: Vec::new(),
                digest: unchanged_digest,
            },
        ];
        for number in 16..24 {
            let consumer = [number; 32];
            budget
                .remember_rust_content_frontier(
                    &snapshot,
                    consumer,
                    RustFrontierEvidence {
                        raw_input: [9; 32],
                        content_key: TopologyDigest([8; 32]),
                        reads: &[read.clone(), unchanged.clone()],
                        witnesses: &many_evidence,
                        identities: vec![
                            (unit, Some(SummaryDigest([7; 32]))),
                            ([9; 32], Some(SummaryDigest([9; 32]))),
                        ],
                    },
                )
                .unwrap();
            assert!(
                verify_retained_frontier(
                    &pinned,
                    &budget,
                    &snapshot,
                    SelectedFrontier {
                        unit_key: consumer,
                        content_key: TopologyDigest([8; 32])
                    },
                    None,
                    &crate::CancellationToken::default(),
                    |key| Ok(if key == unit {
                        changed_read.clone()
                    } else {
                        unchanged.clone()
                    })
                )
                .unwrap()
                .is_some()
            );
        }
        let events = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        let captures: Vec<_> = events
            .iter()
            .filter(|event| !event.skipped_unchanged)
            .collect();
        assert_eq!(captures.len(), 8);
        assert_eq!(
            captures.iter().filter(|event| !event.cache_hit).count(),
            1,
            "one fixed-state capture, shared across eight affected consumers: {events:?}"
        );
        assert!(
            events
                .iter()
                .filter(|event| event.consumed == [9; 32])
                .all(|event| event.skipped_unchanged && event.rows == 0),
            "unchanged foreign units must not be recaptured: {events:?}"
        );
        assert!(
            verify_retained_frontier(
                &pinned,
                &budget,
                &snapshot,
                SelectedFrontier {
                    unit_key: [16; 32],
                    content_key: TopologyDigest([8; 32])
                },
                None,
                &crate::CancellationToken::default(),
                |key| Ok(if key == unit {
                    changed_read.clone()
                } else {
                    unchanged.clone()
                })
            )
            .unwrap()
            .is_some()
        );
        let noop = std::mem::take(&mut *budget.rust_verification_events.lock().unwrap());
        assert!(
            noop.iter()
                .all(|event| (event.skipped_unchanged || event.cache_hit) && event.rows == 0)
        );
        // A fresh request cannot rely on the serial cohort's ready entry.
        // Parallel read-only connections must coalesce the same SQL capture.
        let parallel_budget = base.for_rust_request(&owner);
        for number in 32..40 {
            parallel_budget
                .remember_rust_content_frontier(
                    &snapshot,
                    [number; 32],
                    RustFrontierEvidence {
                        raw_input: [9; 32],
                        content_key: TopologyDigest([8; 32]),
                        reads: &[read.clone(), unchanged.clone()],
                        witnesses: &many_evidence,
                        identities: vec![
                            (unit, Some(SummaryDigest([7; 32]))),
                            ([9; 32], Some(SummaryDigest([9; 32]))),
                        ],
                    },
                )
                .unwrap();
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let sql_rows = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            for number in 32..40 {
                let budget = &parallel_budget;
                let database = &database;
                let snapshot = &snapshot;
                let changed = &changed_read;
                let unchanged = &unchanged;
                let barrier = barrier.clone();
                let sql_rows = sql_rows.clone();
                workers.push(scope.spawn(move || {
                    let connection = Connection::open_with_flags(
                        database,
                        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                    )
                    .unwrap();
                    brokk_bifrost_core::cache_db::sql_profile::install_catalog_session(&connection);
                    // Direct captures wrap the reader in a pinned-summary CTE,
                    // so identify the native statement rather than its retired TEMP query.
                    let _listener = brokk_bifrost_core::cache_db::sql_profile::attach_listener(
                        &connection,
                        std::sync::Arc::new(move |event| {
                            if let brokk_bifrost_core::cache_db::sql_profile::ListenerEvent::Row {
                                sql: Some(sql),
                                ..
                            } = event
                                && sql.contains("native_selected AS MATERIALIZED")
                                && sql.contains("rust_resolution_unit_summary_contexts")
                            {
                                sql_rows.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                // Keep the leader live while same-key followers join.
                                std::thread::sleep(std::time::Duration::from_millis(20));
                            }
                        }),
                    );
                    let pinned = connection.unchecked_transaction().unwrap();
                    let token = crate::CancellationToken::default();
                    barrier.wait();
                    verify_retained_frontier(
                        &pinned,
                        budget,
                        snapshot,
                        SelectedFrontier {
                            unit_key: [number; 32],
                            content_key: TopologyDigest([8; 32]),
                        },
                        None,
                        &token,
                        |key| {
                            Ok(if key == unit {
                                changed.clone()
                            } else {
                                unchanged.clone()
                            })
                        },
                    )
                    .unwrap()
                    .is_some()
                }));
            }
            for worker in workers {
                assert!(worker.join().expect("parallel capture worker"));
            }
        });
        assert_eq!(
            sql_rows.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "eight concurrent consumers execute exactly one fixed-state capture"
        );
        let parallel_events =
            std::mem::take(&mut *parallel_budget.rust_verification_events.lock().unwrap());
        assert_eq!(
            parallel_events
                .iter()
                .filter(|event| !event.skipped_unchanged && !event.cache_hit)
                .count(),
            1
        );
        let parallel_region = parallel_budget
            .rust_verification
            .as_ref()
            .unwrap()
            .results
            .region()
            .clone();
        drop(parallel_budget);
        parallel_region.run_pending_tasks();
        assert_eq!(parallel_region.stats().accounted_bytes, 0);
        let region = memo.results.region().clone();
        drop(budget);
        region.run_pending_tasks();
        assert_eq!(
            region.stats().accounted_bytes,
            0,
            "request Drop releases verification proofs and keys"
        );
    }

    #[test]
    fn foreign_topology_diff_requires_both_complete_content_identities() {
        let store = AnalyzerStore::open_ephemeral().unwrap();
        let conn = store.conn.lock().unwrap();
        let _fixture = super::super::super::sealed_families::Fixture::new(&conn);
        conn.execute(
            "INSERT OR REPLACE INTO resolution_producer_epochs VALUES('rust','test')",
            [],
        )
        .unwrap();
        for (id, digest, state) in [
            (7, [7u8; 32], "complete"),
            (9, [9u8; 32], "complete"),
            (11, [11u8; 32], "building"),
        ] {
            conn.execute(
                "INSERT INTO resolution_unit_summaries(summary_id,lang,unit_kind,unit_key,summary_digest,
                producer_epoch,derivation_identity,complete,output_digest,publication_state,interface_digest,consumed_count)
                VALUES(?1,'rust','rust_crate',zeroblob(32),?2,'test',?4,?3='complete',
                CASE WHEN ?3='complete' THEN zeroblob(32) END,?3,zeroblob(32),0)",
                params![
                    id,
                    digest.as_slice(),
                    state,
                    super::super::derivation_identity().as_slice()
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO rust_resolution_unit_summary_walk_state VALUES(?1,0,0,0)",
                [id],
            )
            .unwrap();
            conn.execute("INSERT INTO rust_resolution_unit_summary_contexts(summary_id,target_kind,crate_name,edition,prelude,cfg_atoms,inventory_complete,development_capable,broad_complete) VALUES(?1,'lib','dep','2021','std',jsonb('[]'),1,0,?2='complete')", params![id, state]).unwrap();
            conn.execute("INSERT INTO rust_summary_inventory_seals VALUES(?1)", [id])
                .unwrap();
        }
        let key = foreign_capture::LookupKey::Unit { unit_key: [0; 32] };
        let footprint = foreign_capture::Reader::Containers.footprint(&key).unwrap();
        let equal =
            foreign_capture::summary_changes(&conn, SummaryDigest([7; 32]), SummaryDigest([9; 32]))
                .unwrap()
                .unwrap();
        assert!(!equal.intersects(Some(&footprint)));
        for (old, new) in [([8; 32], [9; 32]), ([11; 32], [9; 32]), ([9; 32], [11; 32])] {
            assert!(
                foreign_capture::summary_changes(&conn, SummaryDigest(old), SummaryDigest(new))
                    .unwrap()
                    .is_none(),
                "missing or partial rows never prove an empty change set"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: a request's accumulated provider captures were charged only after the provider loop, so each later provider's memo admission saw the budget without them"
    )]
    fn accumulated_captures_are_charged_as_each_provider_joins() {
        use foreign_capture::{CapturedRow, KeyCapture, LookupKey, Reader, Witness};
        let owner = RetentionBudget::for_test_capacity(1 << 30);
        let batch = |unit: u8| {
            vec![Witness {
                reader: Reader::CrateName,
                unit_key: [unit; 32],
                captures: vec![KeyCapture {
                    key: LookupKey::Unit {
                        unit_key: [unit; 32],
                    },
                    rows: vec![CapturedRow {
                        canonical: Vec::new(),
                        execution: vec![serde_json::json!("x".repeat(4096))],
                    }],
                }],
                digest: [0; 32],
            }]
        };
        owner.run_pending_tasks();
        let baseline = owner.occupied_bytes();
        let mut witnesses = ChargedWitnesses::empty();
        witnesses.extend(&owner, batch(1));
        let first = owner.occupied_bytes();
        assert!(
            first >= baseline + 4096,
            "the first provider's captures are charged before the next provider is acquired: {first} < {baseline} + 4096"
        );
        witnesses.extend(&owner, batch(2));
        let both = owner.occupied_bytes();
        assert!(
            both >= first + 4096,
            "each joining batch adds its charge: {both} < {first} + 4096"
        );
        assert_eq!(witnesses.len(), 2);
        drop(witnesses);
        owner.run_pending_tasks();
        assert_eq!(
            owner.occupied_bytes(),
            baseline,
            "the charges end with the witnesses"
        );
    }

    #[test]
    #[hardwon(
        "#11173+#14219: captures must bind the selected summary and charge retained route rows"
    )]
    fn wide_native_capture_is_charged_and_released_under_pressure() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE blobs(id INTEGER PRIMARY KEY,blob_oid TEXT,lang TEXT,parse_variant BLOB);
            WITH RECURSIVE numbers(id) AS(SELECT 1 UNION ALL SELECT id+1 FROM numbers WHERE id<4000)
            INSERT INTO blobs SELECT id,printf('%040x',id),'rust',zeroblob(0) FROM numbers;
            CREATE TABLE rust_resolution_unit_summary_exports_surface(summary_id INTEGER,module_path TEXT,namespace TEXT,name TEXT,origin TEXT,visibility TEXT,restricted_module_path TEXT,declaration_member_ordinal INTEGER,declaration_site_surface_ordinal INTEGER,surface TEXT,target_unit_key BLOB,target_module_path TEXT,target_name TEXT,occurrences INTEGER DEFAULT 1);
            INSERT INTO rust_resolution_unit_summary_exports_surface(summary_id,module_path,namespace,name,origin,visibility,declaration_member_ordinal,declaration_site_surface_ordinal,surface)
              SELECT 7,'crate','value','item'||id,'declaration','public',id,id,'test' FROM blobs;
            CREATE TABLE resolution_unit_summary_members(summary_id INTEGER,member_ordinal INTEGER,blob_id INTEGER);
            INSERT INTO resolution_unit_summary_members SELECT 7,id,id FROM blobs;").unwrap();
        let unit = [0; 32];
        let reads = [TopologyRead {
            unit_key: unit,
            selected: Some(7),
            summary: Some(7),
            availability: TopologyAvailability::Present,
            kind: super::super::super::unit_summaries::ReadKind::ClosureBindings,
        }];
        let selections = BTreeMap::from([(unit, (7, 7))]);
        let keys = [foreign_capture::LookupKey::Module {
            unit_key: unit,
            module_path: "crate".into(),
        }];
        for summary in [None, Some(8)] {
            let owner = RetentionBudget::for_test_capacity(64 * 1024);
            let mut memo = ForeignCaptureMemo::new(&owner);
            let mismatched = [TopologyRead {
                summary,
                ..reads[0].clone()
            }];
            assert!(
                memo.capture_native(
                    &conn,
                    foreign_capture::Reader::DependencyExports,
                    &keys,
                    &mismatched,
                    &selections
                )
                .is_err(),
                "capture must require the selected summary"
            );
        }
        let owner = RetentionBudget::for_test_capacity(64 * 1024);
        let mut memo = ForeignCaptureMemo::new(&owner);
        let no_handle = [TopologyRead {
            selected: None,
            ..reads[0].clone()
        }];
        assert!(
            memo.capture_native(
                &conn,
                foreign_capture::Reader::DependencyExports,
                &keys,
                &no_handle,
                &selections
            )
            .is_err(),
            "a present provider must carry its pass handle"
        );
        let mut digests = Vec::new();
        for (capacity, pressure) in [(64 * 1024 * 1024, false), (1, true)] {
            let owner = RetentionBudget::for_test_capacity(capacity);
            let mut memo = ForeignCaptureMemo::new(&owner);
            let first = memo
                .capture_native(
                    &conn,
                    foreign_capture::Reader::DependencyExports,
                    &keys,
                    &reads,
                    &selections,
                )
                .unwrap();
            assert_eq!(
                first[0].captures[0].rows.len(),
                4000,
                "one key returns all symbolic declarations"
            );
            // Handed-out witnesses carry their own charge while they live;
            // compare the memo's charges with none of them alive.
            let first_digest = first[0].digest;
            drop(first);
            owner.run_pending_tasks();
            let charged = owner.accounted_bytes();
            assert!(charged > 0, "compact capture proofs must be charged");
            let second = memo
                .capture_native(
                    &conn,
                    foreign_capture::Reader::DependencyExports,
                    &keys,
                    &reads,
                    &selections,
                )
                .unwrap();
            assert_eq!(first_digest, second[0].digest);
            drop(second);
            owner.run_pending_tasks();
            assert_eq!(
                owner.accounted_bytes(),
                charged,
                "rereads do not charge a captured proof twice"
            );
            assert_eq!(
                memo.pressure_rereads > 0,
                pressure,
                "only owner pressure may force the same capture SELECT to rerun"
            );
            if !pressure {
                assert!(charged > 4000 * 8, "the wide retained rows must be charged");
                assert_eq!(memo.rows.keys_for_test().len(), 1);
                memo.rows.invalidate_all();
                owner.run_pending_tasks();
                assert!(memo.rows.keys_for_test().is_empty());
                assert!(
                    owner.accounted_bytes() < charged,
                    "eviction releases the wide value"
                );
            }
            digests.push(first_digest);
            if pressure {
                conn.execute(
                    "UPDATE rust_resolution_unit_summary_exports_surface SET name='changed-'||name WHERE module_path='crate'",
                    [],
                )
                .unwrap();
                assert!(
                    memo.capture_native(
                        &conn,
                        foreign_capture::Reader::DependencyExports,
                        &keys,
                        &reads,
                        &selections
                    )
                    .is_err(),
                    "a changed projection under the same selected id must fail closed"
                );
            }
            drop(memo);
            owner.run_pending_tasks();
            assert_eq!(
                owner.accounted_bytes(),
                0,
                "request-private memo and compact proof charges end on every exit"
            );
        }
        assert_eq!(
            digests[0], digests[1],
            "tiny and roomy owners compute identical captured answers"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: witnesses handed to a writer were uncharged copies of memo rows"
    )]
    fn handed_out_witnesses_are_charged_while_they_live() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use foreign_capture::{CapturedRow, KeyCapture, LookupKey, Reader, Witness};

        let owner = RetentionBudget::for_test_capacity(1);
        let unit = [7_u8; 32];
        let captures: Vec<KeyCapture> = (0..300)
            .map(|item| KeyCapture {
                key: LookupKey::BindingSubject {
                    unit_key: unit,
                    subject: format!("crate::module::n{item}"),
                    namespace: "type".into(),
                },
                rows: vec![CapturedRow {
                    canonical: Vec::new(),
                    execution: vec![serde_json::json!("09".repeat(32))],
                }],
            })
            .collect();
        let copied = captures.retained_bytes() as u64;
        let witnesses = ChargedWitnesses::new(
            &owner,
            vec![Witness {
                reader: Reader::Uncertain,
                unit_key: unit,
                captures,
                digest: [0; 32],
            }],
        );
        let held = owner.snapshot().accounted_bytes;
        assert!(
            held >= copied,
            "{held} accounted bytes for {copied} copied bytes"
        );
        assert_eq!(witnesses.len(), 1);
        drop(witnesses);
        assert_eq!(owner.snapshot().accounted_bytes, 0);
    }
}

#[cfg(test)]
mod same_input_differential_tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    fn native_loader_activates_feature_gated_module_and_trait() {
        use crate::analyzer::store::rust_inmem_solver::{
            arena::{ArenaBudget, MemberRow, ScopeRow, SolverArena},
            input::MainReadTracker,
            loader::load_source_declarations,
        };
        use crate::analyzer::store::{GenerationId, WorkspaceId};

        let owner = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let selections = NativeSummarySelections {
            rows: BTreeMap::new(),
            unpublished: Vec::new(),
            _budget: ArenaBudget::new(&owner),
        };
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(r#"
            CREATE TABLE source_declarations(blob_id INTEGER,declaration_id INTEGER,start_byte INTEGER,end_byte INTEGER);
            CREATE TABLE source_declaration_visibilities(blob_id INTEGER,declaration_id INTEGER);
            CREATE TABLE source_rust_declaration_properties(blob_id INTEGER,declaration_id INTEGER,visibility TEXT,cfg_condition TEXT,declaration_kind INTEGER,macro_exported INTEGER,nearest_declaration_boundary INTEGER);
            CREATE TABLE source_declaration_units(blob_id INTEGER,declaration_id INTEGER,unit_key INTEGER);
            CREATE TABLE code_units(blob_id INTEGER,unit_key INTEGER,identifier TEXT);
            INSERT INTO source_declarations VALUES(1,1,10,20),(1,2,30,40);
            INSERT INTO source_declaration_visibilities VALUES(1,1),(1,2);
            INSERT INTO source_rust_declaration_properties VALUES
                (1,1,'pub','atom feature = "extra"',4,0,0),
                (1,2,'pub','atom feature = "extra"',3,0,0);
            INSERT INTO source_declaration_units VALUES(1,1,1),(1,2,2);
            INSERT INTO code_units VALUES(1,1,'feature_module'),(1,2,'FeatureTrait');
        "#).unwrap();
        let snapshot = WorkspaceSnapshotId {
            workspace_id: WorkspaceId("workspace".into()),
            lang: "rust".into(),
            generation: GenerationId(1),
            revision: 0,
        };
        let mut item = PreparedCrate {
            key: [1; 32],
            dependencies: Vec::new(),
            manifest_version: None,
            inventory_error: None,
            forced: false,
            target: brokk_bifrost_rust::selected_context::RustCrateTarget {
                name: "consumer".into(),
                target_name: "consumer".into(),
                kind: super::super::RustCallerTargetKind::Library,
                edition: RustCargoEdition::Rust2021,
                root_path: "src/lib.rs".into(),
                manifest_path: "Cargo.toml".into(),
                configuration_directory: ".".into(),
                compile: brokk_bifrost_rust::cargo_config::RustCompileContext::Target(None),
                cfg_atoms: BTreeSet::from(["unix".into()]),
                features: BTreeSet::new(),
                feature_projection: Vec::new(),
                dependencies: Vec::new(),
                dropped_dev_dependencies: Vec::new(),
                features_complete: true,
                inventory_complete: true,
                extern_prelude_open: false,
                root_unavailable: None,
                inventory_error: None,
            },
        };
        for enabled in [false, true] {
            if enabled {
                item.target.features.insert("extra".into());
            }
            let inputs = NativeAttemptInputs::new(&item, &[], &[], &[], &selections, &owner);
            let request = inputs.request(&item, &[], &snapshot);
            assert!(request.cfg_atoms.contains("unix"));
            let mut arena = SolverArena::new(&owner);
            let blob_id = arena.intern_blob(1);
            let module_path = arena.intern_str("crate");
            let rel_path = arena.intern_str("src/lib.rs");
            let placement = arena.intern_str("root");
            arena.members.push(MemberRow {
                module_path,
                blob_id,
                scope_ordinal: 0,
                rel_path,
                placement,
                parent_module_path: None,
                start_byte: 0,
                end_byte: 100,
            });
            arena.scopes.push(ScopeRow {
                blob_id,
                scope_ordinal: 0,
                start_byte: 0,
                end_byte: 100,
            });
            let mut tracker = MainReadTracker::new(&owner);
            load_source_declarations(
                &conn,
                request.cfg_atoms,
                &mut arena,
                &mut tracker,
                &crate::CancellationToken::default(),
            )
            .unwrap();
            let actual: BTreeMap<_, _> = arena
                .source_declarations
                .iter()
                .map(|row| (arena.string(row.identifier), row.activation))
                .collect();
            assert_eq!(
                actual,
                BTreeMap::from([
                    ("feature_module", i64::from(enabled)),
                    ("FeatureTrait", i64::from(enabled))
                ])
            );
        }
    }

    #[test]
    fn foreign_binding_late_consumers_survive_real_capture_eviction() {
        use crate::analyzer::store::rust_inmem_solver::{
            arena::{ArenaBudget, SolverArena},
            stage1::{PassWork, Solver},
            state::{BindingImport, ImportKey, KnownStrings},
        };
        use crate::analyzer::store::unit_summaries::ReadKind;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE rust_resolution_unit_summary_generated_names(summary_id INTEGER, module_path TEXT, namespace TEXT, name TEXT, visibility TEXT, restricted_module_path TEXT, name_occurrences INTEGER); INSERT INTO rust_resolution_unit_summary_generated_names VALUES(42,'crate::provider','type','Generated','public',NULL,1)").unwrap();
        let unit = [2; 32];
        let reads = vec![TopologyRead {
            unit_key: unit,
            selected: Some(10),
            summary: Some(42),
            availability: TopologyAvailability::Present,
            kind: ReadKind::ClosureBindings,
        }];
        let mut results = Vec::new();
        for (capacity, expect_eviction) in [(4 * 1024 * 1024, false), (1, true)] {
            let owner = RetentionBudget::for_test_capacity(capacity);
            let mut memo = ForeignCaptureMemo::new(&owner);
            memo.request = Some(std::sync::Arc::new(ForeignVerificationMemo::new(&owner)));
            memo.consumer = [1; 32];
            let selections = NativeSummarySelections {
                rows: BTreeMap::from([(unit, (10, 42))]),
                unpublished: Vec::new(),
                _budget: ArenaBudget::new(&owner),
            };
            let key = foreign_capture::LookupKey::Name {
                unit_key: unit,
                module_path: "crate::provider".into(),
                namespace: "type".into(),
                name: "Generated".into(),
            };
            let (products, reread_digest) = {
                let mut arena = SolverArena::new(&owner);
                let own = arena.intern_key(&[1; 32]);
                let foreign = arena.intern_key(&unit);
                arena.identity = Some(own);
                let module = arena.intern_str("crate::provider");
                let name = arena.intern_str("Generated");
                let known = KnownStrings::intern(&mut arena);
                let mut bridge = NativeSolverCaptureBridge {
                    conn: &conn,
                    memo: &mut memo,
                    reads: &reads,
                    summaries: &selections,
                    speculative: BTreeSet::new(),
                    promoted: BTreeSet::new(),
                    dropped_speculative: BTreeSet::new(),
                    #[cfg(any(test, feature = "test-support"))]
                    dropped_conflict: BTreeSet::new(),
                };
                let mut solver =
                    Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
                let provider = solver.state.insert_owner(foreign, module, 0, 0, None);
                solver
                    .state
                    .names
                    .insert((provider, solver.known.type_, name));
                let work = PassWork {
                    delta: BTreeSet::new(),
                    path_delta: Vec::new(),
                    name_delta: BTreeSet::new(),
                    lookup_new: BTreeSet::new(),
                };
                assert_eq!(solver.test_foreign_macros(&work).unwrap(), 1);
                let mut seen = Vec::new();
                let mut digest = None;
                for ordinal in 0..2 {
                    if ordinal == 1 {
                        owner.run_pending_tasks();
                        let reread = solver
                            .foreign
                            .capture(
                                foreign_capture::Reader::BindingMacro,
                                std::slice::from_ref(&key),
                            )
                            .unwrap();
                        assert_eq!(reread[0].captures[0].rows.len(), 1);
                        digest = Some(reread[0].digest);
                    }
                    let local = solver
                        .arena
                        .intern_str(&format!("crate::consumer{ordinal}"));
                    let consumer = solver.state.insert_owner(own, local, 0, 0, None);
                    let import = ImportKey {
                        blob_id: 17,
                        import_ordinal: ordinal,
                        module_path: local,
                    };
                    solver.state.imports.insert(
                        import,
                        BindingImport {
                            blob_id: 17,
                            import_ordinal: ordinal,
                            module_path: local,
                            owner: consumer,
                            is_glob: false,
                            bound_name: Some(name),
                            imported_name: Some(name),
                            visibility: solver.known.public,
                            restricted_module_path: None,
                            segments: 1,
                            is_extern_crate: false,
                        },
                    );
                    solver.destinations_by_import.insert(import, vec![consumer]);
                    solver
                        .lookup_positions_by_name
                        .entry((provider, solver.known.type_, name))
                        .or_default()
                        .push((import, 1));
                    solver.pending_targets.clear();
                    solver.queue_targets_at(provider, solver.known.type_, name);
                    let later = PassWork {
                        delta: std::mem::take(&mut solver.pending_targets),
                        path_delta: Vec::new(),
                        name_delta: BTreeSet::new(),
                        lookup_new: BTreeSet::new(),
                    };
                    assert_eq!(solver.test_foreign_macros(&later).unwrap(), 0);
                    solver.admit(&later).unwrap();
                    let target = solver
                        .state
                        .targets
                        .iter()
                        .find(|(key, _)| key.owner == consumer && key.name == name)
                        .expect("late consumer target");
                    seen.push((
                        solver
                            .arena
                            .string(solver.state.owner(consumer).module_path)
                            .to_owned(),
                        solver.arena.string(target.1.origin).to_owned(),
                        solver.arena.string(target.0.target_name).to_owned(),
                    ));
                }
                (seen, digest.unwrap())
            };
            assert_eq!(
                memo.pressure_rereads > 0,
                expect_eviction,
                "reread must establish actual budget-region eviction"
            );
            results.push((products, reread_digest, memo.proofs.clone()));
        }
        assert_eq!(
            results[0], results[1],
            "products, witness and provenance survive eviction"
        );
    }

    #[test]
    fn native_foreign_memo_records_empty_reads_and_demands_unadmitted_units() {
        use crate::analyzer::store::rust_inmem_solver::{
            arena::{ArenaBudget, SolverArena},
            stage1::Solver,
            state::KnownStrings,
        };
        use crate::analyzer::store::unit_summaries::ReadKind;
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE rust_resolution_unit_summary_container_attributes(summary_id INTEGER,module_path TEXT)").unwrap();
        let owner = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut memo = ForeignCaptureMemo::new(&owner);
        memo.request = Some(std::sync::Arc::new(ForeignVerificationMemo::new(&owner)));
        memo.consumer = [1; 32];
        let unit = [2; 32];
        let missing = [3; 32];
        let reads = vec![TopologyRead {
            unit_key: unit,
            selected: Some(10),
            summary: Some(42),
            availability: TopologyAvailability::Present,
            kind: ReadKind::ClosureBindings,
        }];
        let selections = NativeSummarySelections {
            rows: BTreeMap::from([(unit, (10, 42))]),
            unpublished: Vec::new(),
            _budget: super::super::super::rust_inmem_solver::arena::ArenaBudget::new(&owner),
        };
        let keys = vec![
            foreign_capture::LookupKey::Unit { unit_key: unit },
            foreign_capture::LookupKey::Unit { unit_key: missing },
        ];
        let captured = {
            let mut arena = SolverArena::new(&owner);
            let known = KnownStrings::intern(&mut arena);
            let mut bridge = NativeSolverCaptureBridge {
                conn: &conn,
                memo: &mut memo,
                reads: &reads,
                summaries: &selections,
                speculative: BTreeSet::new(),
                promoted: BTreeSet::new(),
                dropped_speculative: BTreeSet::new(),
                #[cfg(any(test, feature = "test-support"))]
                dropped_conflict: BTreeSet::new(),
            };
            let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
            solver
                .capture(foreign_capture::Reader::Containers, keys.clone())
                .unwrap()
        };
        assert_eq!(captured.len(), 1);
        assert!(captured[0].captures[0].rows.is_empty());
        assert!(memo.demands.contains(&unit) && memo.demands.contains(&missing));
        assert_eq!(memo.proofs.len(), 1);
        assert!(
            memo.proofs
                .contains_key(&(foreign_capture::Reader::Containers, keys[0].clone()))
        );
        assert!(
            !memo
                .proofs
                .contains_key(&(foreign_capture::Reader::Containers, keys[1].clone()))
        );
        drop(captured);
        memo.rows.invalidate_all();
        conn.execute(
            "INSERT INTO rust_resolution_unit_summary_container_attributes VALUES(42,'crate::new')",
            [],
        )
        .unwrap();
        let error = memo
            .capture_native(
                &conn,
                foreign_capture::Reader::Containers,
                &keys,
                &reads,
                &selections.rows,
            )
            .err()
            .unwrap();
        assert!(error.to_string().contains("changed after eviction"));
        let count: i64 = conn
            .query_row(
                "SELECT count(*) FROM temp.sqlite_schema WHERE type='table'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 0);
    }
}

#[cfg(test)]
#[path = "interwave_summary_handoff_tests.rs"]
mod interwave_summary_handoff_tests;
