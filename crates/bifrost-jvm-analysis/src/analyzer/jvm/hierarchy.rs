//! Local adapter for persisted engine hierarchy rows.

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::HierarchyDeclarationFacts;
use brokk_bifrost_core::analyzer::model::{CodeUnit, ImportInfo, Range};

#[repr(transparent)]
#[derive(Clone)]
pub(crate) struct JvmHierarchyFact(pub(crate) HierarchyDeclarationFacts);

impl AsRef<HierarchyDeclarationFacts> for JvmHierarchyFact {
    fn as_ref(&self) -> &HierarchyDeclarationFacts {
        &self.0
    }
}

impl AsMut<HierarchyDeclarationFacts> for JvmHierarchyFact {
    fn as_mut(&mut self) -> &mut HierarchyDeclarationFacts {
        &mut self.0
    }
}

impl brokk_bifrost_jvm::java::hierarchy::JavaHierarchyFact for JvmHierarchyFact {
    fn declaration(&self) -> &CodeUnit {
        &self.0.declaration
    }

    fn primary_range(&self) -> Option<&Range> {
        self.0.primary_range()
    }

    fn imports(&self) -> &[ImportInfo] {
        &self.0.imports
    }

    fn raw_supertypes(&self) -> &[String] {
        &self.0.raw_supertypes
    }
}

impl brokk_bifrost_jvm::kotlin::hierarchy::KotlinHierarchyFact for JvmHierarchyFact {
    fn declaration(&self) -> &CodeUnit {
        &self.0.declaration
    }

    fn primary_range(&self) -> Option<Range> {
        self.0.primary_range().copied()
    }

    fn imports(&self) -> &[ImportInfo] {
        &self.0.imports
    }

    fn raw_supertypes(&self) -> &[String] {
        &self.0.raw_supertypes
    }
}

// Each generation-lived ancestor entry owns its build receipt, including fills
// performed before any policy unit starts capturing reads.
use brokk_bifrost_analysis::analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::common::{BudgetedKey, allocated_read_key_bytes};
use brokk_bifrost_analysis::analyzer::common::{
    ReplayableQueryCacheValue, replayable_query_cache_value,
};
use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
use brokk_bifrost_analysis::analyzer::store::cache_budget::{RetainedHeap, retained_read_key};
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    ReplayingMemo, ReplayingMemoEntry, memo_attribution,
};
use brokk_bifrost_core::retention_budget::{
    BudgetRegion, RetentionBudget, SelfCharged, SharedAllocation,
};
use std::sync::Arc;

pub(crate) fn retained_referencing_file_bytes(
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
) -> usize {
    let (inner, root, rel_capacity) = file.retained_parts();
    std::mem::size_of::<brokk_bifrost_core::analyzer::model::ProjectFile>()
        .saturating_add(std::mem::size_of_val(inner.as_ref()))
        .saturating_add(4 * std::mem::size_of::<usize>())
        .saturating_add(root.as_os_str().len())
        .saturating_add(rel_capacity)
}

pub(crate) fn retained_referencing_file_set_bytes(
    files: &brokk_bifrost_core::hash::HashSet<brokk_bifrost_core::analyzer::model::ProjectFile>,
) -> usize {
    files
        .capacity()
        .saturating_mul(2)
        .saturating_mul(std::mem::size_of::<brokk_bifrost_core::analyzer::model::ProjectFile>() + 1)
        .saturating_add(
            files
                .iter()
                .map(retained_referencing_file_bytes)
                .fold(0usize, usize::saturating_add),
        )
}

pub(crate) fn retained_referencing_file_map_bytes(
    files: &brokk_bifrost_core::hash::HashMap<
        brokk_bifrost_core::analyzer::model::ProjectFile,
        Arc<brokk_bifrost_core::hash::HashSet<brokk_bifrost_core::analyzer::model::ProjectFile>>,
    >,
) -> usize {
    files
        .capacity()
        .saturating_mul(2)
        .saturating_mul(
            std::mem::size_of::<brokk_bifrost_core::analyzer::model::ProjectFile>()
                + std::mem::size_of::<usize>()
                + 1,
        )
        .saturating_add(
            files
                .iter()
                .map(|(file, values)| {
                    retained_referencing_file_bytes(file)
                        .saturating_add(2 * std::mem::size_of::<usize>())
                        .saturating_add(retained_referencing_file_set_bytes(values))
                })
                .fold(0usize, usize::saturating_add),
        )
}

pub(crate) fn retained_code_unit_set_bytes(
    values: &brokk_bifrost_core::hash::HashSet<CodeUnit>,
) -> usize {
    values
        .capacity()
        .saturating_mul(2)
        .saturating_mul(std::mem::size_of::<CodeUnit>() + 1)
        .saturating_add(
            values
                .iter()
                .map(CodeUnit::allocated_bytes)
                .fold(0usize, usize::saturating_add),
        )
}

pub(crate) fn retained_hierarchy_answer_bytes(
    answer: &brokk_bifrost_core::analyzer::capabilities::HierarchyAnswer,
) -> usize {
    use brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason;
    std::mem::size_of_val(answer)
        + answer.edges.capacity() * std::mem::size_of::<CodeUnit>()
        + answer.ambiguous.capacity() * std::mem::size_of::<Vec<CodeUnit>>()
        + answer
            .ambiguous
            .iter()
            .map(|v| v.capacity() * std::mem::size_of::<CodeUnit>())
            .sum::<usize>()
        + answer
            .edges
            .iter()
            .chain(answer.ambiguous.iter().flatten())
            .map(CodeUnit::allocated_bytes)
            .sum::<usize>()
        + answer.open.capacity() * std::mem::size_of::<HierarchyOpenReason>()
        + answer
            .open
            .iter()
            .map(|reason| match reason {
                HierarchyOpenReason::UnreadAncestor(ancestor) => ancestor.name.capacity(),
                HierarchyOpenReason::OpenAncestorCandidates(units) => {
                    units.capacity() * std::mem::size_of::<CodeUnit>()
                        + units.iter().map(CodeUnit::allocated_bytes).sum::<usize>()
                }
                HierarchyOpenReason::ExternalUnindexedAncestor {
                    name, declared_by, ..
                } => name.capacity() + declared_by.allocated_bytes(),
                HierarchyOpenReason::SupertypesUnread { declared_by } => {
                    declared_by.allocated_bytes()
                }
                _ => 0,
            })
            .sum::<usize>()
}

pub type JvmSourceFactsKey = (
    brokk_bifrost_analysis::analyzer::store::GenerationId,
    brokk_bifrost_core::gitblob::BlobKey,
    brokk_bifrost_core::analyzer::model::ProjectFile,
);

pub struct JvmSourceFactsCache<V: SelfCharged> {
    budget: RetentionBudget,
    region: BudgetRegion<BudgetedKey<JvmSourceFactsKey>, SharedAllocation<V>>,
}
impl<V: SelfCharged> Clone for JvmSourceFactsCache<V> {
    fn clone(&self) -> Self {
        Self {
            budget: self.budget.clone(),
            region: self.region.clone(),
        }
    }
}
impl<V: SelfCharged + Send + Sync + 'static> JvmSourceFactsCache<V> {
    #[doc(hidden)]
    pub fn new(budget: &RetentionBudget, name: &'static str, cap: u64) -> Self {
        Self {
            budget: budget.clone(),
            region: budget.region_with_byte_cap(name, cap),
        }
    }
    pub(crate) fn budget(&self) -> &RetentionBudget {
        &self.budget
    }
    pub(crate) fn get(&self, key: &JvmSourceFactsKey) -> Option<Arc<V>> {
        let key = BudgetedKey::lookup(key.clone());
        self.region
            .get(&key)
            .or_else(|| self.region.revive(&key))
            .map(|value| Arc::clone(value.arc()))
    }
    pub(crate) fn insert(&self, key: JvmSourceFactsKey, value: Arc<V>) {
        if value.allocation_charge().is_charged() {
            let bytes = std::mem::size_of::<JvmSourceFactsKey>()
                .saturating_add(key.1.lang.capacity())
                .saturating_add(retained_referencing_file_bytes(&key.2));
            drop(
                self.region
                    .insert_shared(BudgetedKey::new(key, bytes), SharedAllocation::new(value)),
            );
        }
    }
}

pub(crate) type AncestorMemo = DerivedMemo<CodeUnit, Vec<CodeUnit>>;

pub(crate) fn ancestor_memo(
    budget: &RetentionBudget,
    name: &'static str,
    byte_cap: u64,
) -> AncestorMemo {
    derived_memo(budget, name, byte_cap)
}

pub(crate) fn memoized_ancestors(
    memo: &AncestorMemo,
    analyzer: &dyn JvmDerivedAnalyzer,
    owner: &CodeUnit,
    build: impl FnOnce() -> Vec<CodeUnit>,
) -> Vec<CodeUnit> {
    let ancestors = derived_read(memo, analyzer, owner, || {
        // Hydrated builders received their owner facts before this capture.
        // Name their source again inside the entry's receipt.
        analyzer.get_declarations(owner.source());
        let ancestors = build();
        let bytes = ancestors
            .capacity()
            .saturating_mul(std::mem::size_of::<CodeUnit>())
            .saturating_add(owner.allocated_bytes())
            .saturating_add(
                ancestors
                    .iter()
                    .map(CodeUnit::allocated_bytes)
                    .fold(0usize, usize::saturating_add),
            );
        (ancestors, bytes)
    });
    (**ancestors).clone()
}

pub(crate) struct DerivedEntries<K, V> {
    budget: RetentionBudget,
    region: BudgetRegion<BudgetedKey<K>, SharedAllocation<ReplayingMemoEntry<V, ReadKey>>>,
}

impl<K, V> Clone for DerivedEntries<K, V> {
    fn clone(&self) -> Self {
        Self {
            budget: self.budget.clone(),
            region: self.region.clone(),
        }
    }
}

impl<K, V> DerivedEntries<K, V>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    pub(crate) fn get(&self, key: &K) -> Option<Arc<ReplayingMemoEntry<V, ReadKey>>> {
        let key = BudgetedKey::lookup(key.clone());
        self.region
            .get(&key)
            .or_else(|| self.region.revive(&key))
            .map(|entry| Arc::clone(entry.arc()))
    }
    pub(crate) fn insert(
        &self,
        key: K,
        mut entry: ReplayingMemoEntry<V, ReadKey>,
    ) -> Arc<ReplayingMemoEntry<V, ReadKey>> {
        if !entry
            .retainable_in(brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Process)
        {
            brokk_bifrost_core::profile_count!("memo.not_retained.process", 1);
            return Arc::new(entry);
        }
        entry.charge_allocated(&self.budget, allocated_read_key_bytes);
        let entry = Arc::new(entry);
        if entry.allocation_charge().is_charged() {
            drop(self.region.insert_shared(
                BudgetedKey::new(key, std::mem::size_of::<K>()),
                SharedAllocation::new(Arc::clone(&entry)),
            ));
        }
        entry
    }
    #[cfg(test)]
    pub(crate) fn invalidate_all(&self) {
        self.region.invalidate_all();
    }
    #[cfg(test)]
    pub(crate) fn run_pending_tasks(&self) {
        self.budget.run_pending_tasks();
    }
    #[cfg(test)]
    pub(crate) fn insert_shared_for_test(
        &self,
        key: K,
        entry: Arc<ReplayingMemoEntry<V, ReadKey>>,
    ) {
        if entry.allocation_charge().is_charged() {
            drop(self.region.insert_shared(
                BudgetedKey::new(key, std::mem::size_of::<K>()),
                SharedAllocation::new(entry),
            ));
        }
    }
}

type WeightedDerivedMemo<K, V> = ReplayingMemo<DerivedEntries<K, V>>;

pub(crate) type RawDerivedMemo<K, V> = WeightedDerivedMemo<K, Arc<V>>;

pub(crate) fn raw_derived_memo<K, V>(
    budget: &RetentionBudget,
    name: &'static str,
    byte_cap: u64,
) -> RawDerivedMemo<K, V>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    ReplayingMemo::new(derived_entries(budget, name, byte_cap))
}

/// A bounded derived projection carries the reads of the entry it returns.
pub(crate) type DerivedMemo<K, V> = ReplayingMemo<DerivedCells<K, V>>;

/// The entries of one derived memo that any later request may replay, and the
/// memo's identity among the request-local entries.
///
/// An entry whose inputs a later request cannot verify, such as one read
/// through an explicitly configured jar, refuses reuse across requests, but it
/// is still the answer for the request that built it. Without a request-local
/// home every later call in that request rebuilt it: an external root's
/// descendant walk visits every workspace type, so a policy run did that walk
/// once per call (#14322). Those entries live in the active request's memo
/// registry, a region charged to the analyzer's own budget and retired with
/// the request. `identity` keeps memos of the same key and value types apart
/// there.
type AccountedDerivedEntry<V> = ReplayingMemoEntry<
    ReplayableQueryCacheValue<Arc<brokk_bifrost_core::retention_budget::Accounted<V>>>,
    ReadKey,
>;

struct DerivedSlot<V> {
    shared: SharedAllocation<AccountedDerivedEntry<V>>,
    payload_bytes: usize,
}

impl<V> DerivedSlot<V> {
    fn new(entry: Arc<AccountedDerivedEntry<V>>) -> Self {
        let payload_bytes = usize::try_from(entry.value().value().allocation_charge().bytes())
            .unwrap_or(usize::MAX);
        Self {
            shared: SharedAllocation::new(entry),
            payload_bytes,
        }
    }
}
impl<V> brokk_bifrost_core::retention_budget::RetainedBytes for DerivedSlot<V> {
    fn retained_bytes(&self) -> usize {
        self.shared.retained_bytes()
    }
    fn eviction_bytes(&self) -> usize {
        self.shared
            .eviction_bytes()
            .saturating_add(self.payload_bytes)
    }
    fn reclaimable_bytes_as_resident(
        &self,
        entry_charge: u64,
        backing: u64,
        already_selected_shared: usize,
        owner_accounted: &Arc<std::sync::atomic::AtomicU64>,
    ) -> Option<(u64, bool)> {
        self.shared.reclaimable_bytes_as_resident(
            entry_charge,
            backing,
            already_selected_shared,
            owner_accounted,
        )
    }
    fn residency_charge(&self) -> Option<&brokk_bifrost_core::retention_budget::AllocationCharge> {
        self.shared.residency_charge()
    }
}
impl<V: Send + Sync + 'static> brokk_bifrost_core::retention_budget::SharedValue
    for DerivedSlot<V>
{
    type Shared = AccountedDerivedEntry<V>;
    fn shared(&self) -> &Arc<Self::Shared> {
        self.shared.arc()
    }
    fn rewrap(shared: Arc<Self::Shared>) -> Self {
        Self::new(shared)
    }
}

pub(crate) struct DerivedCells<K, V> {
    identity: u64,
    budget: RetentionBudget,
    shared: BudgetRegion<BudgetedKey<K>, DerivedSlot<V>>,
}
impl<K, V> Clone for DerivedCells<K, V> {
    fn clone(&self) -> Self {
        Self {
            identity: self.identity,
            budget: self.budget.clone(),
            shared: self.shared.clone(),
        }
    }
}
impl<K, V> DerivedCells<K, V>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    fn entry(&self, key: &K) -> Option<Arc<AccountedDerivedEntry<V>>> {
        let key = BudgetedKey::lookup(key.clone());
        self.shared
            .get(&key)
            .or_else(|| self.shared.revive(&key))
            .map(|slot| Arc::clone(slot.shared.arc()))
    }
}

/// A JVM analyzer whose derived memos can keep request-local entries.
pub(crate) trait JvmDerivedAnalyzer: IAnalyzer {
    /// The active request's memo registry, or none outside a request.
    fn request_memos(&self) -> Option<Arc<brokk_bifrost_core::domain_memo::DomainMemoRegistry>>;
}

/// A request-local entry's key: the outer request that pinned its inputs, the
/// memo, the analysis generation it was built under, and the memo's own key.
/// Overlapping requests on one analyzer share the query's memo registry, so
/// the request identity keeps one request's pinned answer from another, which
/// pins its own selection.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RequestDerivedKey<K> {
    request: u64,
    memo: u64,
    generation: u64,
    key: K,
}

impl<K> brokk_bifrost_core::retention_budget::RetainedBytes for RequestDerivedKey<K> {
    // The entry's build bytes already count the key's heap, as in `shared`.
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

struct RequestDerivedEntry<V>(Arc<ReplayingMemoEntry<V, ReadKey>>);

// The derived memo replays the entry's reads on every hit.
impl<V> brokk_bifrost_core::domain_memo::ReplayEntry for RequestDerivedEntry<V> {}

impl<V> brokk_bifrost_core::retention_budget::RetainedBytes for RequestDerivedEntry<V> {
    fn retained_bytes(&self) -> usize {
        self.0.retained_bytes(|key| {
            let mut heap = RetainedHeap::default();
            retained_read_key(&mut heap, key);
            heap.total()
        })
    }
}

type RequestDerivedRegion<K, V> =
    brokk_bifrost_core::domain_memo::ReplayingRegion<RequestDerivedKey<K>, RequestDerivedEntry<V>>;

pub(crate) fn derived_memo<K, V>(
    budget: &RetentionBudget,
    name: &'static str,
    byte_cap: u64,
) -> DerivedMemo<K, V>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    static NEXT_IDENTITY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    ReplayingMemo::new(DerivedCells {
        identity: NEXT_IDENTITY.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        budget: budget.clone(),
        shared: budget.region_with_byte_cap(name, byte_cap),
    })
}

fn derived_entries<K, V>(
    budget: &RetentionBudget,
    name: &'static str,
    byte_cap: u64,
) -> DerivedEntries<K, V>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Clone + Send + Sync + 'static,
{
    DerivedEntries {
        budget: budget.clone(),
        region: budget.region_with_byte_cap(name, byte_cap),
    }
}

pub(crate) fn derived_read<K, V>(
    memo: &DerivedMemo<K, V>,
    analyzer: &dyn JvmDerivedAnalyzer,
    key: &K,
    build: impl FnOnce() -> (V, usize),
) -> Arc<brokk_bifrost_core::retention_budget::Accounted<V>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    derived_read_retaining(memo, analyzer, key, || {
        let (value, bytes) = build();
        (value, bytes, true)
    })
}

/// [`derived_read`] for a build that can decline retention, such as a walk
/// that stopped on its caller's cancellation: the answer serves its own caller
/// and the next caller builds again.
pub(crate) fn derived_read_retaining<K, V>(
    memo: &DerivedMemo<K, V>,
    analyzer: &dyn JvmDerivedAnalyzer,
    key: &K,
    build: impl FnOnce() -> (V, usize, bool),
) -> Arc<brokk_bifrost_core::retention_budget::Accounted<V>>
where
    K: Clone + Eq + std::hash::Hash + Send + Sync + 'static,
    V: Send + Sync + 'static,
{
    let request_memos = analyzer.request_memos();
    let analyzer: &dyn IAnalyzer = analyzer;
    let result = memo
        .read(&memo_attribution(analyzer), |cells, capture| {
            if let Some(entry) = cells.entry(key) {
                return Ok::<_, std::convert::Infallible>(entry);
            }
            let request = request_memos.as_ref().and_then(|registry| {
                Some((
                    registry.memo::<RequestDerivedRegion<
                        K,
                        ReplayableQueryCacheValue<
                            Arc<brokk_bifrost_core::retention_budget::Accounted<V>>,
                        >,
                    >>()?,
                    RequestDerivedKey {
                        request:
                            brokk_bifrost_analysis::analyzer::i_analyzer::current_outer_request()?
                                .id(),
                        memo: cells.identity,
                        generation: analyzer.project().analysis_generation(),
                        key: key.clone(),
                    },
                ))
            });
            // The memo replays the entry's reads, so the region only looks up.
            if let Some(entry) = request.as_ref().and_then(|(region, key)| region.peek(key)) {
                return Ok(Arc::clone(&entry.0));
            }
            let mut publish = false;
            let mut retain = false;
            let mut request_pinned = false;
            // The outer replay entry retains ledger channels too. Isolate
            // before its capture so caller store failures cannot mark it.
            let _fill =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_retained_fill(analyzer);
            let entry = capture.build_weighted(|| {
                let mut bytes = 0;
                let attempt = replayable_query_cache_value(analyzer, || {
                    let built = build();
                    bytes = built.1;
                    retain = built.2;
                    Arc::new(
                        brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                            &cells.budget,
                            built.0,
                            bytes
                                .saturating_add(std::mem::size_of::<
                                    brokk_bifrost_core::retention_budget::Accounted<V>,
                                >())
                                .saturating_add(2 * std::mem::size_of::<usize>()),
                        ),
                    )
                });
                publish = attempt.is_ok() && retain;
                request_pinned = retain
                    && attempt
                        .as_ref()
                        .is_err_and(|value| value.request_pinned_memo_admissible());
                let value = attempt.unwrap_or_else(|value| value);
                let bytes = value
                    .allocated_receipt_bytes()
                    .saturating_add(std::mem::size_of_val(&value));
                (value, bytes)
            });
            let mut entry = entry;
            if publish
                && !entry.retainable_in(
                    brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Process,
                )
            {
                brokk_bifrost_core::profile_count!("memo.not_retained.process", 1);
                publish = false;
            }
            if publish && entry.value().value().allocation_charge().is_charged() {
                entry.charge_allocated(&cells.budget, allocated_read_key_bytes);
            }
            let entry = Arc::new(entry);
            if entry.allocation_charge().is_charged()
                && entry.value().value().allocation_charge().is_charged()
            {
                drop(cells.shared.insert_shared(
                    BudgetedKey::new(key.clone(), std::mem::size_of::<K>()),
                    DerivedSlot::new(Arc::clone(&entry)),
                ));
            }
            if !publish
                && request_pinned
                && entry.retainable_in(
                    brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
                )
                && entry.value().value().allocation_charge().is_charged()
                && let Some((region, key)) = request
            {
                // Every hit replays the entry's reads, the request-pinned
                // dependence among them, so no consumer can retain the value
                // as a product. A refused admission leaves it request-only.
                drop(region.insert(key, RequestDerivedEntry(Arc::clone(&entry))));
            }
            Ok(entry)
        })
        .expect("derived memo build is infallible");
    Arc::clone(result.replay())
}

#[cfg(test)]
mod memo_tests {
    use super::*;
    use brokk_bifrost_analysis::CodeUnitIndex;
    use brokk_bifrost_analysis::analyzer::{capture_query_reads, store::StoreError};

    /// An immutable revision view over `root` with exactly `files` visible.
    /// The view answers from its own tree, so the disk bytes under `root`
    /// stay unchanged while an analyzer reads the selected content.
    fn revision_project(
        root: &std::path::Path,
        files: &[(&str, &str)],
    ) -> Arc<dyn brokk_bifrost_core::analyzer::project::Project> {
        use brokk_bifrost_analysis::revision_input::image::{
            RevisionImageProject, RevisionObjectDatabase,
        };
        use brokk_bifrost_analysis::revision_input::tree_builder::{
            SyntheticTreeBuilder, TreeChange,
        };
        use brokk_bifrost_core::analyzer::tree_identity::{HostExternalContext, TreeScope};
        let objects =
            Arc::new(RevisionObjectDatabase::new_ephemeral(&[]).expect("revision object database"));
        let changes = files
            .iter()
            .map(|(rel_path, source)| TreeChange::UpsertBytes {
                rel_path: std::path::PathBuf::from(rel_path),
                bytes: source.as_bytes().to_vec(),
                mode: 0o100644,
            })
            .collect::<Vec<_>>();
        let tree = SyntheticTreeBuilder::build(&objects, None, &changes).expect("revision tree");
        Arc::new(
            RevisionImageProject::from_tree(
                objects,
                tree,
                root.to_path_buf(),
                TreeScope::Whole,
                HostExternalContext {
                    host_root: Some(root.to_path_buf()),
                    host_config_dir: None,
                    ..Default::default()
                },
                Vec::new(),
                None,
            )
            .expect("revision project"),
        )
    }

    #[test]
    fn jvm_project_views_isolate_content_and_placement() {
        use brokk_bifrost_core::analyzer::model::Language;
        use std::path::Path;
        macro_rules! check {
            ($language:expr, $analyzer:path, $old:literal, $moved:literal) => {{
                let original = crate::inline_project::InlineTestProject::with_language($language)
                    .file($old, "class Original {}\n")
                    .build();
                let analyzer = <$analyzer>::new(original.project_arc());
                assert!(
                    analyzer
                        .all_declarations()
                        .any(|unit| unit.short_name() == "Original")
                );
                let changed_view = analyzer
                    .clone_with_project(revision_project(
                        original.root(),
                        &[($old, "class Changed {}\n")],
                    ))
                    .update(&std::collections::BTreeSet::from([original.file($old)]));
                assert!(
                    changed_view
                        .all_declarations()
                        .any(|unit| unit.short_name() == "Changed")
                );
                assert!(
                    !changed_view
                        .all_declarations()
                        .any(|unit| unit.short_name() == "Original")
                );
                let moved = crate::inline_project::InlineTestProject::with_language($language)
                    .file($moved, "class Original {}\n")
                    .build();
                let moved_view = <$analyzer>::new(moved.project_arc());
                let declaration = moved_view
                    .all_declarations()
                    .find(|unit| unit.short_name() == "Original")
                    .expect("moved declaration");
                assert_eq!(declaration.source().rel_path(), Path::new($moved));
            }};
        }
        check!(
            Language::Java,
            crate::analyzer::java::JavaAnalyzer,
            "Example.java",
            "other/Example.java"
        );
        check!(
            Language::Kotlin,
            crate::analyzer::kotlin::KotlinAnalyzer,
            "Example.kt",
            "other/Example.kt"
        );
        check!(
            Language::Scala,
            crate::analyzer::scala::ScalaAnalyzer,
            "Example.scala",
            "other/Example.scala"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18181: derived entries retained execution-dependent builds"
    )]
    fn derived_entries_rebuild_execution_dependent_values() {
        let project = crate::inline_project::InlineTestProject::with_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
        )
        .file("Example.java", "class Example {}\n")
        .build();
        let analyzer = crate::analyzer::java::JavaAnalyzer::new(project.project_arc());
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let memo = raw_derived_memo::<&str, usize>(&budget, "jvm-dependent-test", 64 * 1024);
        let builds = std::cell::Cell::new(0);
        for expected in 1..=2 {
            let (value, receipt) = capture_query_reads(&analyzer, || {
                memo.read(&memo_attribution(&analyzer), |entries, capture| {
                    if let Some(entry) = entries.get(&"key") {
                        return Ok::<_, ()>(entry);
                    }
                    let entry = capture.build(|| {
                        builds.set(builds.get() + 1);
                        analyzer.record_query_failure(StoreError::new("test failure"));
                        Arc::new(builds.get())
                    });
                    Ok(entries.insert("key", entry))
                })
                .unwrap()
            });
            assert!(receipt.execution_dependences() > 0);
            assert_eq!(**value, expected);
        }
        assert_eq!(builds.get(), 2);
    }

    #[test]
    fn derived_value_keeps_its_charge_after_eviction() {
        let project = crate::inline_project::InlineTestProject::with_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
        )
        .file("Example.java", "class Example {}\n")
        .build();
        let analyzer = crate::analyzer::java::JavaAnalyzer::new(project.project_arc());
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let baseline = budget.accounted_bytes();
        let memo = derived_memo(&budget, "jvm-derived-retention-test", 64 * 1024);
        let value = derived_read(&memo, &analyzer, &"key", || (vec![1u8; 512], 512));
        assert!(budget.accounted_bytes() > baseline);
        memo.read(&memo_attribution(&analyzer), |cells, capture| {
            cells.shared.invalidate_all();
            Ok::<_, ()>(Arc::new(capture.build(|| ())))
        })
        .unwrap();
        drop(memo);
        assert!(budget.accounted_bytes() > baseline);
        assert_eq!(value.len(), 512);
        drop(value);
        assert_eq!(budget.accounted_bytes(), baseline);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8184: the outer JVM replay entry retained an unrelated caller store failure"
    )]
    fn retained_derived_entry_excludes_enclosing_execution_failure() {
        let project = crate::inline_project::InlineTestProject::with_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
        )
        .file("Example.java", "class Example {}\n")
        .build();
        let analyzer = crate::analyzer::java::JavaAnalyzer::new(project.project_arc());
        let memo = derived_memo(&RetentionBudget::for_tests(), "jvm-derived-test", 64 * 1024);
        {
            let _outer = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&analyzer);
            analyzer.record_query_failure(StoreError::new("unrelated"));
            assert_eq!(
                **derived_read(&memo, &analyzer, &"complete", || (17, 4)),
                17
            );
        }
        let (_, warm) = capture_query_reads(&analyzer, || {
            assert_eq!(
                **derived_read(&memo, &analyzer, &"complete", || panic!("must hit")),
                17
            );
        });
        assert_eq!(warm.execution_dependences(), 0, "{warm:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#7496: an incomplete memo build must remain unpublishable on warm hits"
    )]
    fn incomplete_builds_are_recomputed_for_successive_captures() {
        let project = crate::inline_project::InlineTestProject::with_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
        )
        .file("Example.java", "class Example {}\n")
        .build();
        let analyzer = crate::analyzer::java::JavaAnalyzer::new(project.project_arc());
        let memo = derived_memo(&RetentionBudget::for_tests(), "jvm-derived-test", 64 * 1024);
        let builds = std::cell::Cell::new(0);
        let read = || {
            let value = derived_read(&memo, &analyzer, &"incomplete", || {
                builds.set(builds.get() + 1);
                analyzer.record_query_failure(StoreError::new("injected memo build failure"));
                (17, std::mem::size_of::<i32>())
            });
            assert_eq!(**value, 17);
        };
        let (_, first) = capture_query_reads(&analyzer, read);
        let (_, next) = capture_query_reads(&analyzer, read);
        assert_eq!(builds.get(), 2, "an incomplete default is never retained");
        assert!(first.execution_dependences() > 0, "{first:?}");
        assert!(next.execution_dependences() > 0, "{next:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14322: a fill that read a request-pinned JVM selection was rebuilt on every call in its own request"
    )]
    fn a_request_pinned_fill_serves_its_own_request_only() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            record_request_pinned_input, refuse_request_row_read_reuse,
        };
        let project = crate::inline_project::InlineTestProject::with_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
        )
        .file("Example.java", "class Example {}\n")
        .build();
        let analyzer = crate::analyzer::java::JavaAnalyzer::new(project.project_arc());
        let memo = derived_memo(&RetentionBudget::for_tests(), "jvm-derived-test", 64 * 1024);
        let builds = std::cell::Cell::new(0);
        let read = |key: &'static str, build: &dyn Fn()| {
            capture_query_reads(&analyzer, || {
                **derived_read(&memo, &analyzer, &key, || {
                    builds.set(builds.get() + 1);
                    build();
                    (17, 4)
                })
            })
        };
        let pinned = || record_request_pinned_input();
        let refused = || refuse_request_row_read_reuse();
        let failed =
            || analyzer.record_query_failure(StoreError::new("injected memo build failure"));
        {
            let _request = AnalyzerQueryScope::new(&analyzer);
            for _ in 0..3 {
                let (value, reads) = read("pinned", &pinned);
                assert_eq!(value, 17);
                assert!(
                    !reads.is_bounded(),
                    "a hit must replay the pinned input: {reads:?}"
                );
                assert_eq!(
                    reads.request_pinned_dependences(),
                    reads.execution_dependences()
                );
                assert_eq!(
                    reads.ambient_verdict(),
                    brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                        brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::RequestPinned
                    ),
                    "a hit keeps the pinned cause"
                );
            }
            assert_eq!(builds.get(), 1, "the request replays its own pinned fill");
            read("refused", &refused);
            read("refused", &refused);
            assert_eq!(
                builds.get(),
                3,
                "an unexplained reuse refusal is never kept"
            );
            read("failed", &failed);
            read("failed", &failed);
            assert_eq!(
                builds.get(),
                5,
                "a fill bound to its execution is never kept"
            );
        }
        let _next = AnalyzerQueryScope::new(&analyzer);
        read("pinned", &pinned);
        assert_eq!(
            builds.get(),
            6,
            "another request cannot reuse a pinned fill"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14711: a JVM selection gap the request pinned counted as a transient failure, so no fill that read it was kept even within that request"
    )]
    fn a_fill_with_a_reason_its_request_pinned_serves_that_request_only() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::common::capture_query_cache_build;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            QueryReadIncomplete, current_outer_request, record_current_query_incomplete,
        };
        let project = crate::inline_project::InlineTestProject::with_language(
            brokk_bifrost_core::analyzer::model::Language::Java,
        )
        .file("Example.java", "class Example {}\n")
        .build();
        let analyzer = crate::analyzer::java::JavaAnalyzer::new(project.project_arc());
        let memo = derived_memo(&RetentionBudget::for_tests(), "jvm-derived-test", 64 * 1024);
        let builds = std::cell::Cell::new(0);
        let unavailable =
            |text: &'static str| QueryReadIncomplete::SemanticEvidenceUnavailable(text.into());
        let read = |key: &'static str, text: &'static str| {
            capture_query_cache_build(&analyzer, || {
                **derived_read(&memo, &analyzer, &key, || {
                    builds.set(builds.get() + 1);
                    record_current_query_incomplete(unavailable(text));
                    (17, 4)
                })
            })
        };
        {
            let _request = AnalyzerQueryScope::new(&analyzer);
            current_outer_request()
                .unwrap()
                .pin_read_incompleteness(unavailable("listing omitted"));
            for _ in 0..3 {
                let (value, receipt) = read("pinned", "listing omitted");
                assert_eq!(value, 17);
                assert!(
                    receipt.request_memo_admissible(),
                    "the request keeps what read its own pinned input: {receipt:?}"
                );
                assert!(
                    receipt.has_execution_dependences(),
                    "no later request may reuse the answer: {receipt:?}"
                );
                assert_eq!(
                    receipt.stable_reasons(),
                    [unavailable("listing omitted")],
                    "every read, a hit included, reports the pinned reason"
                );
            }
            assert_eq!(builds.get(), 1, "the request replays its own pinned fill");
            let (_, receipt) = read("transient", "provider busy");
            assert!(
                !receipt.request_memo_admissible(),
                "a reason nobody pinned stays a transient failure: {receipt:?}"
            );
            read("transient", "provider busy");
            assert_eq!(builds.get(), 3, "a transient failure is never kept");
        }
        let _next = AnalyzerQueryScope::new(&analyzer);
        let (_, receipt) = read("pinned", "listing omitted");
        assert_eq!(builds.get(), 4, "another request rebuilds the fill");
        assert!(
            !receipt.request_memo_admissible(),
            "another request did not pin the input: {receipt:?}"
        );
    }
}

/// A provider refusal cannot mask cancellation that arrived during acquisition.
pub(crate) fn provider_stop_family_status(
    cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
) -> brokk_bifrost_analysis::analyzer::usages::member_family::ExternalMemberFamilyStatus {
    use brokk_bifrost_analysis::analyzer::usages::member_family::{
        ExternalMemberFamilyIncompleteReason, ExternalMemberFamilyStatus,
    };
    if cancellation.is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled) {
        ExternalMemberFamilyStatus::Cancelled
    } else {
        ExternalMemberFamilyStatus::Incomplete(
            ExternalMemberFamilyIncompleteReason::HierarchyFactsUnavailable,
        )
    }
}

/// Whether a back-edge to a type on the current path opens the lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberTypeCyclePolicy {
    /// Only for callers that already exclude cycles, such as the producer-guarded
    /// source graph: a visited set alone cannot prove absence on a cycle.
    Ignore,
    /// A hierarchy with a cycle cannot prove absence or uniqueness.
    Open,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberTypeWalkOpen {
    Cycle,
    Limit,
    Cancelled,
    Incomplete,
}

/// A declaration stops this branch even when access rules exclude the member.
pub(crate) enum DirectMemberType<T> {
    Declared(Option<T>),
    Absent,
}

/// Language and graph rules for a bounded inherited member-type search.
/// Implementations supply complete direct supertypes, perform access and hiding
/// checks, and may record the query gaps appropriate to their source.
pub(crate) trait MemberTypeGraph {
    type Node;
    type VisitKey: Eq + std::hash::Hash;
    type ActiveKey: Eq + std::hash::Hash + Clone;
    type Member;

    fn visit_key(&self, node: &Self::Node) -> Self::VisitKey;
    fn active_key(&self, node: &Self::Node) -> Self::ActiveKey;
    fn direct_member(&self, node: &Self::Node) -> Result<DirectMemberType<Self::Member>, ()>;
    /// Push supertypes in their original order; the walker visits them LIFO.
    fn push_direct_supertypes(
        &self,
        node: &Self::Node,
        push: &mut dyn FnMut(Self::Node),
    ) -> Result<(), ()>;
    /// Edges keyed only by declaration identity, independent of path state.
    /// A declaration that hides all ancestors may terminate this branch.
    /// The Open policy requires this proof; unsupported adapters fail closed.
    fn push_cycle_supertypes(
        &self,
        _declaration: &Self::ActiveKey,
        _push: &mut dyn FnMut(Self::ActiveKey),
    ) -> Result<(), ()> {
        Err(())
    }
    /// Charge one attempted visit against the source adapter's global work budget.
    fn charge_open_visit(&self) -> bool {
        true
    }
    fn open_depth_limit(&self) -> usize {
        usize::MAX
    }
    fn same_member(&self, left: &Self::Member, right: &Self::Member) -> bool;
    fn cancelled(&self) -> bool {
        false
    }
    fn record_open(&self, _reason: MemberTypeWalkOpen) {}
}

/// Depth-first search in the supplied root and edge order (last item first).
/// Visit keys may include path-dependent access state; active keys identify a
/// declaration independently of that state, so a cycle is not a diamond.
pub(crate) fn inherited_member_types<G: MemberTypeGraph>(
    graph: &G,
    roots: Vec<G::Node>,
    limit: usize,
    cycle_policy: MemberTypeCyclePolicy,
) -> Result<Vec<G::Member>, ()> {
    use brokk_bifrost_core::hash::HashSet;
    let mut work = 0usize;
    if cycle_policy == MemberTypeCyclePolicy::Open {
        enum CycleFrame<K> {
            Enter(K, usize),
            Exit(K),
        }
        let mut pending = roots
            .iter()
            .map(|node| CycleFrame::Enter(graph.active_key(node), 0))
            .collect::<Vec<_>>();
        let mut active = HashSet::default();
        let mut finished = HashSet::default();
        while let Some(frame) = pending.pop() {
            if graph.cancelled() {
                graph.record_open(MemberTypeWalkOpen::Cancelled);
                return Err(());
            }
            let (key, depth) = match frame {
                CycleFrame::Exit(key) => {
                    assert!(active.remove(&key), "active cycle frame");
                    finished.insert(key);
                    continue;
                }
                CycleFrame::Enter(key, depth) => (key, depth),
            };
            if depth > graph.open_depth_limit() || work >= limit || !graph.charge_open_visit() {
                graph.record_open(MemberTypeWalkOpen::Limit);
                return Err(());
            }
            work += 1;
            if active.contains(&key) {
                graph.record_open(MemberTypeWalkOpen::Cycle);
                return Err(());
            }
            if finished.contains(&key) {
                continue;
            }
            active.insert(key.clone());
            pending.push(CycleFrame::Exit(key.clone()));
            graph
                .push_cycle_supertypes(&key, &mut |parent| {
                    pending.push(CycleFrame::Enter(parent, depth.saturating_add(1)));
                })
                .map_err(|()| graph.record_open(MemberTypeWalkOpen::Incomplete))?;
        }
    }
    let mut pending = roots
        .into_iter()
        .map(|node| (node, 0usize))
        .collect::<Vec<_>>();
    let mut visited = HashSet::<G::VisitKey>::default();
    let mut found = Vec::new();
    while let Some((node, depth)) = pending.pop() {
        if graph.cancelled() {
            graph.record_open(MemberTypeWalkOpen::Cancelled);
            return Err(());
        }
        if cycle_policy == MemberTypeCyclePolicy::Open {
            if depth > graph.open_depth_limit() || work >= limit || !graph.charge_open_visit() {
                graph.record_open(MemberTypeWalkOpen::Limit);
                return Err(());
            }
            work += 1;
        }
        if !visited.insert(graph.visit_key(&node)) {
            continue;
        }
        if cycle_policy == MemberTypeCyclePolicy::Ignore && visited.len() > limit {
            graph.record_open(MemberTypeWalkOpen::Limit);
            return Err(());
        }
        match graph.direct_member(&node) {
            Ok(DirectMemberType::Declared(member)) => {
                if let Some(member) = member
                    && !found.iter().any(|prior| graph.same_member(prior, &member))
                {
                    found.push(member);
                }
            }
            Ok(DirectMemberType::Absent) => {
                graph
                    .push_direct_supertypes(&node, &mut |parent| {
                        pending.push((parent, depth.saturating_add(1)))
                    })
                    .map_err(|()| graph.record_open(MemberTypeWalkOpen::Incomplete))?;
            }
            Err(()) => {
                graph.record_open(MemberTypeWalkOpen::Incomplete);
                return Err(());
            }
        }
    }
    if graph.cancelled() {
        graph.record_open(MemberTypeWalkOpen::Cancelled);
        return Err(());
    }
    Ok(found)
}

#[cfg(test)]
mod member_type_walk_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    struct Graph {
        edges: HashMap<u8, Vec<u8>>,
        open: RefCell<Vec<MemberTypeWalkOpen>>,
        cancelled: bool,
        active_key_calls: Cell<usize>,
        open_visits: Cell<usize>,
        global_limit: usize,
        depth_limit: usize,
    }
    impl MemberTypeGraph for Graph {
        type Node = u8;
        type VisitKey = u8;
        type ActiveKey = u8;
        type Member = u8;
        fn visit_key(&self, node: &u8) -> u8 {
            *node
        }
        fn active_key(&self, node: &u8) -> u8 {
            self.active_key_calls.set(self.active_key_calls.get() + 1);
            *node
        }
        fn direct_member(&self, _: &u8) -> Result<DirectMemberType<u8>, ()> {
            Ok(DirectMemberType::Absent)
        }
        fn push_direct_supertypes(&self, node: &u8, push: &mut dyn FnMut(u8)) -> Result<(), ()> {
            for &parent in self.edges.get(node).ok_or(())? {
                push(parent);
            }
            Ok(())
        }
        fn push_cycle_supertypes(&self, node: &u8, push: &mut dyn FnMut(u8)) -> Result<(), ()> {
            self.push_direct_supertypes(node, push)
        }
        fn same_member(&self, left: &u8, right: &u8) -> bool {
            left == right
        }
        fn cancelled(&self) -> bool {
            self.cancelled
        }
        fn charge_open_visit(&self) -> bool {
            let visits = self.open_visits.get();
            if visits >= self.global_limit {
                return false;
            }
            self.open_visits.set(visits + 1);
            true
        }
        fn open_depth_limit(&self) -> usize {
            self.depth_limit
        }
        fn record_open(&self, reason: MemberTypeWalkOpen) {
            self.open.borrow_mut().push(reason);
        }
    }
    fn graph(edges: &[(u8, &[u8])]) -> Graph {
        Graph {
            edges: edges
                .iter()
                .map(|(node, edges)| (*node, edges.to_vec()))
                .collect(),
            open: RefCell::new(Vec::new()),
            cancelled: false,
            active_key_calls: Cell::new(0),
            open_visits: Cell::new(0),
            global_limit: usize::MAX,
            depth_limit: usize::MAX,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17669: a visited set must not certify a source hierarchy cycle as empty"
    )]
    fn source_cycle_policy_distinguishes_back_edges_from_finished_diamonds() {
        let diamond = graph(&[(0, &[1, 2]), (1, &[3]), (2, &[3]), (3, &[])]);
        assert_eq!(
            inherited_member_types(&diamond, vec![0], 256, MemberTypeCyclePolicy::Open),
            Ok(vec![])
        );
        assert!(diamond.open.borrow().is_empty());
        let cycle = graph(&[(0, &[1]), (1, &[0])]);
        assert_eq!(
            inherited_member_types(&cycle, vec![0], 256, MemberTypeCyclePolicy::Ignore),
            Ok(vec![])
        );
        assert_eq!(
            cycle.active_key_calls.get(),
            0,
            "legacy cycle policy needs no active keys"
        );
        assert_eq!(
            inherited_member_types(&cycle, vec![0], 256, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(*cycle.open.borrow(), vec![MemberTypeWalkOpen::Cycle]);
        let self_cycle = graph(&[(0, &[0])]);
        assert_eq!(
            inherited_member_types(&self_cycle, vec![0], 256, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(*self_cycle.open.borrow(), vec![MemberTypeWalkOpen::Cycle]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17669: cycle detection must not depend on package-path visit state"
    )]
    fn source_cycle_detection_uses_declaration_identity_not_visit_state() {
        struct StateGraph;
        impl MemberTypeGraph for StateGraph {
            type Node = (u8, bool);
            type VisitKey = (u8, bool);
            type ActiveKey = u8;
            type Member = ();
            fn visit_key(&self, node: &Self::Node) -> Self::VisitKey {
                *node
            }
            fn active_key(&self, node: &Self::Node) -> Self::ActiveKey {
                node.0
            }
            fn direct_member(&self, _: &Self::Node) -> Result<DirectMemberType<()>, ()> {
                Ok(DirectMemberType::Absent)
            }
            fn push_direct_supertypes(
                &self,
                node: &Self::Node,
                push: &mut dyn FnMut(Self::Node),
            ) -> Result<(), ()> {
                match node {
                    (0, true) => push((1, true)),
                    (1, true) => push((0, false)),
                    _ => {}
                }
                Ok(())
            }
            fn push_cycle_supertypes(&self, node: &u8, push: &mut dyn FnMut(u8)) -> Result<(), ()> {
                match node {
                    0 => push(1),
                    1 => push(0),
                    _ => {}
                }
                Ok(())
            }
            fn same_member(&self, _: &(), _: &()) -> bool {
                true
            }
        }
        assert_eq!(
            inherited_member_types(
                &StateGraph,
                vec![(0, true)],
                256,
                MemberTypeCyclePolicy::Open
            ),
            Err(())
        );
        assert_eq!(
            inherited_member_types(
                &StateGraph,
                vec![(0, true)],
                256,
                MemberTypeCyclePolicy::Ignore
            ),
            Ok(vec![])
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17669: a completed stateful visit must not hide a declaration cycle"
    )]
    fn source_cycle_is_open_in_both_root_orders_after_stateful_revisit() {
        struct StateGraph(RefCell<Vec<MemberTypeWalkOpen>>);
        impl MemberTypeGraph for StateGraph {
            type Node = (u8, bool);
            type VisitKey = (u8, bool);
            type ActiveKey = u8;
            type Member = ();
            fn visit_key(&self, node: &Self::Node) -> Self::VisitKey {
                *node
            }
            fn active_key(&self, node: &Self::Node) -> Self::ActiveKey {
                node.0
            }
            fn direct_member(&self, _: &Self::Node) -> Result<DirectMemberType<()>, ()> {
                Ok(DirectMemberType::Absent)
            }
            fn push_direct_supertypes(
                &self,
                node: &Self::Node,
                push: &mut dyn FnMut(Self::Node),
            ) -> Result<(), ()> {
                match node {
                    (0, true) => push((1, false)),
                    (1, false) => push((0, false)),
                    _ => {}
                }
                Ok(())
            }
            fn push_cycle_supertypes(&self, node: &u8, push: &mut dyn FnMut(u8)) -> Result<(), ()> {
                match node {
                    0 => push(1),
                    1 => push(0),
                    _ => {}
                }
                Ok(())
            }
            fn same_member(&self, _: &(), _: &()) -> bool {
                true
            }
            fn record_open(&self, reason: MemberTypeWalkOpen) {
                self.0.borrow_mut().push(reason);
            }
        }
        for roots in [vec![(0, true), (1, false)], vec![(1, false), (0, true)]] {
            let graph = StateGraph(RefCell::new(Vec::new()));
            assert_eq!(
                inherited_member_types(&graph, roots, 256, MemberTypeCyclePolicy::Open),
                Err(())
            );
            assert_eq!(*graph.0.borrow(), vec![MemberTypeWalkOpen::Cycle]);
        }
    }

    #[test]
    fn source_member_walk_reports_cancel_limit_and_incomplete() {
        let mut cancelled = graph(&[(0, &[])]);
        cancelled.cancelled = true;
        assert_eq!(
            inherited_member_types(&cancelled, vec![0], 256, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(
            inherited_member_types(&cancelled, vec![], 256, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(
            *cancelled.open.borrow(),
            vec![MemberTypeWalkOpen::Cancelled, MemberTypeWalkOpen::Cancelled]
        );
        let limited = graph(&[(0, &[1]), (1, &[])]);
        assert_eq!(
            inherited_member_types(&limited, vec![0], 1, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(*limited.open.borrow(), vec![MemberTypeWalkOpen::Limit]);
        let incomplete = graph(&[]);
        assert_eq!(
            inherited_member_types(&incomplete, vec![0], 256, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(
            *incomplete.open.borrow(),
            vec![MemberTypeWalkOpen::Incomplete]
        );
    }

    #[test]
    fn source_cycle_check_shares_work_and_depth_limits_with_the_walk() {
        let limited = graph(&[(0, &[1]), (1, &[])]);
        assert_eq!(
            inherited_member_types(&limited, vec![0], 3, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(limited.open_visits.get(), 3);
        assert_eq!(*limited.open.borrow(), vec![MemberTypeWalkOpen::Limit]);
        let mut global = graph(&[(0, &[1]), (1, &[])]);
        global.global_limit = 3;
        assert_eq!(
            inherited_member_types(&global, vec![0], 256, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(global.open_visits.get(), 3);
        assert_eq!(*global.open.borrow(), vec![MemberTypeWalkOpen::Limit]);
        let mut depth = graph(&[(0, &[1]), (1, &[])]);
        depth.depth_limit = 0;
        assert_eq!(
            inherited_member_types(&depth, vec![0], 256, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(*depth.open.borrow(), vec![MemberTypeWalkOpen::Limit]);
        // A finished diamond node reached again on a deeper path must not
        // bypass the depth cap just because its declaration is already black.
        let mut diamond = graph(&[(0, &[1, 2]), (1, &[3]), (2, &[4]), (3, &[4]), (4, &[])]);
        diamond.depth_limit = 2;
        assert_eq!(
            inherited_member_types(&diamond, vec![0], 256, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(*diamond.open.borrow(), vec![MemberTypeWalkOpen::Limit]);
        let duplicates = graph(&[(0, &[1, 1, 1]), (1, &[])]);
        assert_eq!(
            inherited_member_types(&duplicates, vec![0], 3, MemberTypeCyclePolicy::Open),
            Err(())
        );
        assert_eq!(duplicates.open_visits.get(), 3);
        assert_eq!(*duplicates.open.borrow(), vec![MemberTypeWalkOpen::Limit]);
    }
}
