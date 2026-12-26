//! Class-owned field values and receiver-scoped workspace store evidence.

use crate::analyzer::semantic::read_ledger::{FactSubject, WorkspaceFactFamily};
use brokk_bifrost_analysis::analyzer::semantic::SemanticIrVersionCurrent;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use std::path::Path;
use std::sync::Arc;

use super::{class_seed_has_open_bound, mapping_span};
use brokk_bifrost_core::complete_value_cache::{CompleteValueAcquisition, CompleteValueCache};

use crate::analyzer::semantic::{
    ClassAtom, ClassBodyMemberBinding, ClassHierarchy, ClassIdentity, ClassSeed,
    DynamicFieldNameSet, DynamicFieldWrite, IcfgProviderBehaviorIdentity, LengthDelimitedDigest,
    MemberAccessQuery, MemoryLocationKind, ProcedureHandle, SemanticBudget, SemanticBudgetExceeded,
    SemanticEffect, SemanticIrVersion, SemanticProcedureReference, SemanticRequest,
    SemanticValueKind, SourcePosition, SourceSpan, StableDigest, TypeFlowAdapter, UnknownReason,
    ValueFlowKind, WorkspaceMountId, WorkspaceRelativePath,
};
#[cfg(test)]
use crate::analyzer::semantic::{MemberAccessKind, MemberReceiverQuery};
use crate::analyzer::store::StoreError;
use crate::analyzer::store::class_set_field_slots::{
    CLASS_SET_FIELD_SLOT_SOURCE_KINDS, CLASS_SET_FIELD_SLOT_UNKNOWN_REASONS,
    ClassSetFieldSlotArtifactRow, ClassSetFieldSlotAtomRow, ClassSetFieldSlotAtomValueRow,
    ClassSetFieldSlotClassRow, ClassSetFieldSlotIndexKey, ClassSetFieldSlotIndexRow,
    ClassSetFieldSlotRow, ClassSetFieldSlotSourceRow, ClassSetFieldStoreRow,
    ClassSetFieldStoreSurveyRow,
};
use crate::analyzer::{AnalyzerQueryScope, IAnalyzer, Language, ProjectFile, WorkspaceAnalyzer};
use crate::hash::{HashMap, HashSet};
use crate::value_flow::ValueFlowCache;
use brokk_bifrost_analysis::analyzer::semantic::type_flow::file_for_locator;

use super::dynamic_stores::{DynamicWriteEvidence, PendingDynamicWrite, ScopedDynamicWrite};
use super::plan::TypeFlowPlanError;
use crate::analyzer::semantic::{SourceSite, SourceSiteKind};

#[cfg(test)]
type ReceiptHook = Box<dyn FnOnce(&mut SemanticBudget)>;
#[cfg(test)]
thread_local! {
    static SURVEY_RECEIPT_HOOK: std::cell::RefCell<Option<ReceiptHook>> = std::cell::RefCell::new(None);
    static WINNER_RECEIPT_HOOK: std::cell::RefCell<Option<ReceiptHook>> = std::cell::RefCell::new(None);
}

type FieldSlotKey = (ClassIdentity, Box<str>);
type FieldSlotAtom = (ClassAtom, SourceSite, bool);
// These answers depend on workspace inputs, not the fixed-point effects. The
// cache lives within one build and its surrounding query-read capture.
#[derive(Default)]
struct FinishCache {
    descriptors: HashMap<FieldSlotKey, bool>,
    hierarchies: HashMap<ClassIdentity, ClassHierarchy>,
}

impl FinishCache {
    fn descriptor(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<bool, TypeFlowPlanError> {
        let key = (class.clone(), member.into());
        if let Some(value) = self.descriptors.get(&key) {
            return Ok(*value);
        }
        let value = adapter.field_access_may_use_descriptor(workspace, class, member);
        if cancellation.is_cancelled() {
            return Err(TypeFlowPlanError::Cancelled);
        }
        self.descriptors.insert(key, value);
        Ok(value)
    }

    fn hierarchy(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<&ClassHierarchy, TypeFlowPlanError> {
        if !self.hierarchies.contains_key(class) {
            let value = adapter.class_hierarchy(workspace, class);
            if cancellation.is_cancelled() {
                return Err(TypeFlowPlanError::Cancelled);
            }
            self.hierarchies.insert(class.clone(), value);
        }
        Ok(&self.hierarchies[class])
    }
}

const FIELD_SLOT_CACHE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FieldSlotIndexCacheKey {
    semantic: ClassSetFieldSlotIndexKey,
    mount: WorkspaceMountId,
}

#[derive(Clone)]
pub struct FieldSlotIndexCache {
    complete: CompleteValueCache<FieldSlotIndexCacheKey, CachedFieldSlotIndex>,
}

/// One admitted index owns its concrete data and its stable public handle.
#[derive(Debug)]
pub struct CachedFieldSlotIndex {
    index: Arc<FieldSlotIndex>,
    pub(crate) handle: Arc<brokk_bifrost_flow_lib::engine::FieldSlotIndex>,
}

impl CachedFieldSlotIndex {
    fn new(index: FieldSlotIndex) -> Self {
        let index = Arc::new(index);
        let handle = Arc::new(
            brokk_bifrost_flow_lib::engine::FieldSlotIndex::from_backend(Arc::clone(&index)),
        );
        Self { index, handle }
    }

    fn retained_bytes(&self) -> usize {
        self.index
            .retained_bytes()
            .saturating_add(std::mem::size_of::<Self>())
            .saturating_add(std::mem::size_of::<
                brokk_bifrost_flow_lib::engine::FieldSlotIndex,
            >())
    }
}

impl std::ops::Deref for CachedFieldSlotIndex {
    type Target = FieldSlotIndex;

    fn deref(&self) -> &Self::Target {
        &self.index
    }
}

impl Default for FieldSlotIndexCache {
    fn default() -> Self {
        Self {
            complete: CompleteValueCache::<FieldSlotIndexCacheKey, CachedFieldSlotIndex>::new(
                FIELD_SLOT_CACHE_BYTES,
                |_, index| {
                    u32::try_from(
                        index
                            .retained_bytes()
                            .saturating_add(std::mem::size_of::<FieldSlotIndexCacheKey>()),
                    )
                    .unwrap_or(u32::MAX)
                },
            ),
        }
    }
}

impl std::fmt::Debug for FieldSlotIndexCache {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FieldSlotIndexCache")
            .finish_non_exhaustive()
    }
}

impl FieldSlotIndexCache {
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn retention_census_for_test(
        &self,
        census: &mut brokk_bifrost_core::retention_census::RetentionCensus<'_>,
        family: &'static str,
    ) {
        use brokk_bifrost_core::retention_census::{
            AllocationAccounting, FamilyLifetime, ResidentWeightUnit, UnknownKind,
        };

        const LIFETIME: FamilyLifetime = FamilyLifetime::Persistent;
        let (count, weight) = self.complete.visit_ready_passively_for_test(|key, index| {
            let estimated = index
                .index
                .retained_bytes()
                .saturating_add(std::mem::size_of::<FieldSlotIndexCacheKey>());
            census.record_arc_allocation(
                Arc::clone(&index.index),
                family,
                LIFETIME,
                "field-slot-index-estimate",
                estimated as u64,
                AllocationAccounting::OutsideBudget,
            );
            census.record_arc_allocation(
                Arc::clone(&index.handle),
                family,
                LIFETIME,
                "field-slot-index-handle",
                std::mem::size_of::<brokk_bifrost_flow_lib::engine::FieldSlotIndex>() as u64,
                AllocationAccounting::OutsideBudget,
            );
            census.record_arc_allocation(
                Arc::clone(index),
                family,
                LIFETIME,
                "field-slot-cache-entry",
                std::mem::size_of::<CachedFieldSlotIndex>() as u64,
                AllocationAccounting::OutsideBudget,
            );
            // Persistent artifact references are represented as replay
            // rows here; the backing itself remains in the semantic
            // artifact owner's accounting and is not part of this value.
            let _ = key;
        });
        census.record_resident_reading(
            family,
            LIFETIME,
            count,
            weight,
            ResidentWeightUnit::BytesEstimate,
        );
        census.record_unknown(
            family,
            LIFETIME,
            UnknownKind::NativeBytes,
            "moka_table_key_and_container_capacity_unavailable",
        );
        census.record_unknown(
            family,
            LIFETIME,
            UnknownKind::Coverage,
            "field_slot_retained_estimate_omits_some_diagnostic_and_key_payloads",
        );
        census.record_unknown(
            family,
            LIFETIME,
            UnknownKind::ActivePins,
            "evicted_live_value_or_external_index_pins_not_enumerated",
        );
    }
}

pub use brokk_bifrost_flow_lib::engine::FieldSlot;

#[derive(Debug, Clone)]
pub struct FieldSlotIndex {
    slots: Vec<FieldSlot>,
    lookup: HashMap<ClassIdentity, HashMap<Box<str>, usize>>,
    open_bound_class_sources: HashSet<(usize, usize)>,
    digest: StableDigest,
    store_survey: FieldStoreSurvey,
    semantic_budget_exhaustion: Option<SemanticBudgetExceeded>,
    transient_resolver_budget: bool,
    persistent_artifacts: Vec<ClassSetFieldSlotArtifactRow>,
    mounted_artifacts: Vec<MountedArtifactReplay>,
    construction_receipt:
        Arc<brokk_bifrost_core::execution_memory_budget::ArtifactConstructionReceipt>,
    /// Content eligibility restricted by this construction's owned completion.
    admission: FieldSlotAdmission,
    source_refusals: Vec<crate::analyzer::semantic::SemanticProviderError>,
}

/// A positive construction observation is required for either reuse lifetime.
/// Failure provenance remains in request completion, never in the shared index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldSlotAdmission {
    RequestOnly,
    MemoryOnly,
    Durable,
}

pub use brokk_bifrost_flow_api::type_flow::result::{
    FieldSlotIndexAcquisitionKind, FieldSlotIndexMissReason,
};

#[derive(Debug)]
pub struct FieldSlotIndexAcquisition {
    pub index: Arc<CachedFieldSlotIndex>,
    pub kind: FieldSlotIndexAcquisitionKind,
    pub miss_reason: Option<FieldSlotIndexMissReason>,
    pub published: bool,
}

#[derive(Debug, Clone)]
struct MountedArtifactReplay {
    construction_peak: u64,
    construction_peak_key: StableDigest,
    fingerprint: StableDigest,
    work: crate::analyzer::semantic::SemanticWork,
}

struct PersistedArtifactReplay {
    mounted: Vec<MountedArtifactReplay>,
    source_lengths: HashMap<String, usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PersistedHydrationRejection {
    ReplayBudget,
    Hydration,
    Cancelled,
}

#[derive(Default, Clone)]
struct CollectedSlots {
    stores: HashMap<FieldSlotKey, Vec<FieldSlotAtom>>,
    loads: HashMap<FieldSlotKey, SourceSite>,
    foreign_members: HashSet<Box<str>>,
    dynamic_members: HashSet<Box<str>>,
    dynamic_writes: Vec<PendingDynamicWrite>,
    dynamic_effects: Vec<ScopedDynamicWrite>,
    globally_incomplete: bool,
    source_refusals: Vec<crate::analyzer::semantic::SemanticProviderError>,
    transient_resolver_budget: bool,
    has_open_bound: bool,
    semantic_budget_exhaustion: Option<SemanticBudgetExceeded>,
    persistent_artifacts: HashSet<(
        String,
        StableDigest,
        StableDigest,
        crate::analyzer::semantic::SemanticWork,
        u64,
    )>,
}

/// Store evidence is separate from a callable declaration or a field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MemberStoreEvidence {
    Stored,
    NoStore,
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FieldStoreSurvey {
    stores: HashMap<ClassIdentity, HashSet<Box<str>>>,
    unowned_members: HashSet<Box<str>>,
    unknown_members: bool,
    dynamic_effects: Vec<ScopedDynamicWrite>,
}

impl FieldStoreSurvey {
    fn from_collected(collected: &CollectedSlots) -> Self {
        let mut stores: HashMap<ClassIdentity, HashSet<Box<str>>> = HashMap::default();
        for (class, member) in collected.stores.keys() {
            stores
                .entry(class.clone())
                .or_default()
                .insert(member.clone());
        }
        Self {
            stores,
            unowned_members: collected
                .foreign_members
                .union(&collected.dynamic_members)
                .cloned()
                .collect(),
            unknown_members: collected.globally_incomplete,
            dynamic_effects: collected.dynamic_effects.clone(),
        }
    }

    fn ordered_stores(&self) -> Vec<(Option<&ClassIdentity>, &str)> {
        let mut rows = self
            .unowned_members
            .iter()
            .map(|member| (None, member.as_ref()))
            .collect::<Vec<_>>();
        rows.extend(self.stores.iter().flat_map(|(class, members)| {
            members
                .iter()
                .map(move |member| (Some(class), member.as_ref()))
        }));
        rows.sort_unstable_by(|(left, left_member), (right, right_member)| {
            match (left, right) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Less,
                (Some(_), None) => std::cmp::Ordering::Greater,
                (Some(left), Some(right)) => class_order(left, right),
            }
            .then_with(|| left_member.cmp(right_member))
        });
        rows
    }

    fn to_persisted(&self) -> Option<ClassSetFieldStoreSurveyRow> {
        Some(ClassSetFieldStoreSurveyRow {
            stores: self
                .ordered_stores()
                .into_iter()
                .map(|(owner, member)| {
                    Some(ClassSetFieldStoreRow {
                        owner: match owner {
                            Some(owner) => Some(persist_class(owner)?),
                            None => None,
                        },
                        member: member.to_owned(),
                    })
                })
                .collect::<Option<Vec<_>>>()?,
            unknown_members: self.unknown_members,
        })
    }

    fn retained_bytes(&self) -> usize {
        let member_bytes = |members: &HashSet<Box<str>>| {
            members
                .capacity()
                .saturating_mul(std::mem::size_of::<Box<str>>())
                .saturating_add(members.iter().map(|member| member.len()).sum::<usize>())
        };
        self.stores
            .iter()
            .fold(
                self.stores
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(ClassIdentity, HashSet<Box<str>>)>()),
                |bytes, (class, members)| {
                    bytes
                        .saturating_add(class_identity_heap_bytes(class))
                        .saturating_add(member_bytes(members))
                },
            )
            .saturating_add(member_bytes(&self.unowned_members))
            .saturating_add(
                self.dynamic_effects.iter().fold(
                    self.dynamic_effects
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ScopedDynamicWrite>()),
                    |bytes, effect| {
                        bytes
                            .saturating_add(project_file_path_bytes(&effect.evidence.site.file))
                            .saturating_add(dynamic_field_names_heap_bytes(&effect.names))
                            .saturating_add(
                                effect
                                    .classes
                                    .capacity()
                                    .saturating_mul(std::mem::size_of::<ClassIdentity>()),
                            )
                            .saturating_add(
                                effect
                                    .bounds
                                    .capacity()
                                    .saturating_mul(std::mem::size_of::<ClassIdentity>()),
                            )
                            .saturating_add(
                                effect
                                    .classes
                                    .iter()
                                    .map(class_identity_heap_bytes)
                                    .sum::<usize>(),
                            )
                            .saturating_add(
                                effect
                                    .bounds
                                    .iter()
                                    .map(class_identity_heap_bytes)
                                    .sum::<usize>(),
                            )
                    },
                ),
            )
    }
}

/// Reader accepted at the concrete solver boundary.
#[doc(hidden)]
pub trait FieldSlotIndexInput {
    fn field_slot_index(&self) -> &crate::type_flow::field_slots::FieldSlotIndex;
}

impl FieldSlotIndex {
    // Bump when the language-neutral field-slot algorithm changes.
    // #8385: semantic read digests omit source positions; old stored checksums miss.
    // #10539: the dynamic-store survey's value-flow solve joins one event's
    // alternatives instead of killing them.
    // #14085: retire durable indexes published from failed hierarchy reads.
    // #14120: retire indexes without owned construction-health authority.
    const ALGORITHM_VERSION: u32 = 34;
    // Bump only when the persisted row encoding changes.
    const REPRESENTATION_VERSION: u32 = 3;

    /// Load one exact complete index when possible, otherwise build it.
    ///
    /// Dynamic writes and open bounds can be shared in memory when they are
    /// determined by the key; budget-dependent gaps cannot. Persistence still
    /// requires an index without dynamic writes or open bounds.
    /// Store failures and malformed/stale payloads are ordinary cache misses.
    /// Operational store failures suppress memory publication for both
    /// persistable indexes and indexes that are only memory-shareable.
    /// A persisted hit first reserves the semantic work recorded by the cold
    /// build; a caller whose budget cannot pay it receives a fresh bounded
    /// build instead of a free answer.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire(
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        provider_behavior: IcfgProviderBehaviorIdentity,
        semantic_model_input: SemanticModelInput,
        cache: &FieldSlotIndexCache,
        value_flow_cache: ValueFlowCache,
        semantic_budget: &mut SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<FieldSlotIndexAcquisition, TypeFlowPlanError> {
        let completion = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        // Bind every adapter lookup in this acquisition to the exact immutable
        // model publication named by the persistence key.
        let _snapshot_scope = AnalyzerQueryScope::with_semantic_model_input(
            workspace.analyzer(),
            semantic_model_input.clone(),
        );
        let _cancellation_scope =
            AnalyzerQueryScope::with_cancellation(workspace.analyzer(), cancellation);
        let Some(semantic_key) = field_slot_persistence_key(
            workspace,
            adapter,
            provider_behavior,
            &semantic_model_input,
        ) else {
            return Ok(FieldSlotIndexAcquisition {
                index: Arc::new(CachedFieldSlotIndex::new(Self::build_checked(
                    workspace,
                    &completion,
                    adapter,
                    value_flow_cache,
                    semantic_budget,
                    cancellation,
                )?)),
                kind: FieldSlotIndexAcquisitionKind::Built,
                miss_reason: Some(FieldSlotIndexMissReason::NoSemanticKey),
                published: false,
            });
        };
        let memory_key = FieldSlotIndexCacheKey {
            semantic: semantic_key.clone(),
            mount: WorkspaceMountId::from_root(workspace.analyzer().project().root()),
        };
        let (acquisition, _) = cache.complete.acquire(&memory_key, cancellation);
        match acquisition {
            CompleteValueAcquisition::Cached { value } => {
                debug_assert!(
                    !AnalyzerQueryScope::is_taint_output_receipt_capture_active(),
                    "#7262/#8880: FieldSlotIndex memory hit during taint Output receipt capture"
                );
                let mut staged_budget = semantic_budget.clone();
                if value.replay_mounted_artifacts(&mut staged_budget, cancellation) {
                    *semantic_budget = staged_budget;
                    return Ok(FieldSlotIndexAcquisition {
                        index: value,
                        kind: FieldSlotIndexAcquisitionKind::MemoryHit,
                        miss_reason: None,
                        published: false,
                    });
                }
                if cancellation.is_cancelled() {
                    return Err(TypeFlowPlanError::Cancelled);
                }
                Ok(FieldSlotIndexAcquisition {
                    index: Arc::new(CachedFieldSlotIndex::new(Self::build_checked(
                        workspace,
                        &completion,
                        adapter,
                        value_flow_cache,
                        semantic_budget,
                        cancellation,
                    )?)),
                    kind: FieldSlotIndexAcquisitionKind::Built,
                    miss_reason: Some(FieldSlotIndexMissReason::MemoryReplayBudget),
                    published: false,
                })
            }
            CompleteValueAcquisition::Cancelled => Err(TypeFlowPlanError::Cancelled),
            CompleteValueAcquisition::Rejected => Ok(FieldSlotIndexAcquisition {
                index: Arc::new(CachedFieldSlotIndex::new(Self::build_checked(
                    workspace,
                    &completion,
                    adapter,
                    value_flow_cache,
                    semantic_budget,
                    cancellation,
                )?)),
                kind: FieldSlotIndexAcquisitionKind::Built,
                miss_reason: Some(FieldSlotIndexMissReason::StoreFailure),
                published: false,
            }),
            CompleteValueAcquisition::Leader { permit } => {
                let persistent = workspace.persisted_store_path().is_some();
                let mut initial_key_miss = false;
                let mut miss_reason = if persistent {
                    FieldSlotIndexMissReason::KeyMiss
                } else {
                    FieldSlotIndexMissReason::NoPersistentStore
                };
                if persistent && let Some(store) = workspace.store() {
                    match store.class_set_field_slot_index(&semantic_key, cancellation) {
                        Ok(Some(row)) => {
                            let mut staged_budget = semantic_budget.clone();
                            match Self::from_persisted(
                                workspace,
                                &completion,
                                row,
                                &mut staged_budget,
                                cancellation,
                            ) {
                                Ok(index) => {
                                    if cancellation.is_cancelled() {
                                        return Err(TypeFlowPlanError::Cancelled);
                                    }
                                    let receipt = Arc::clone(index.construction_receipt());
                                    let index = Arc::new(CachedFieldSlotIndex::new(index));
                                    *semantic_budget = staged_budget;
                                    semantic_budget.record_construction_receipt(&receipt);
                                    if index.is_shareable() {
                                        permit.publish_complete(Arc::clone(&index));
                                    }
                                    return Ok(FieldSlotIndexAcquisition {
                                        index,
                                        kind: FieldSlotIndexAcquisitionKind::PersistentHit,
                                        miss_reason: None,
                                        published: false,
                                    });
                                }
                                Err(PersistedHydrationRejection::Cancelled) => {
                                    return Err(TypeFlowPlanError::Cancelled);
                                }
                                Err(PersistedHydrationRejection::ReplayBudget) => {
                                    miss_reason = FieldSlotIndexMissReason::PersistenceReplayBudget;
                                }
                                Err(PersistedHydrationRejection::Hydration) => {
                                    miss_reason = FieldSlotIndexMissReason::PersistenceValidation;
                                }
                            }
                        }
                        Ok(None) => initial_key_miss = true,
                        Err(error) => {
                            if cancellation.is_cancelled() {
                                return Err(TypeFlowPlanError::Cancelled);
                            }
                            if error.is_corrupt() || error.is_resource_bound() {
                                // A rejected derived row is a cache miss. Only an
                                // operational read failure stops the request.
                                miss_reason = FieldSlotIndexMissReason::PersistenceValidation;
                            } else {
                                workspace.analyzer().record_query_failure(
                                    error.context("loading persisted class-set field slots"),
                                );
                                miss_reason = FieldSlotIndexMissReason::StoreFailure;
                            }
                        }
                    }
                }

                let mut index = Self::build_checked(
                    workspace,
                    &completion,
                    adapter,
                    value_flow_cache,
                    semantic_budget,
                    cancellation,
                )?;
                // Stage from the post-build ledger: the losing work was
                // performed and remains charged. Its paid-artifact set turns
                // winner hydration into repeat charges instead of charging
                // each retained census a second time.
                if !index.is_persistable()
                    && initial_key_miss
                    && let Some(store) = workspace.store()
                    && let Some((winner, winner_budget)) = Self::recover_persisted_winner(
                        workspace,
                        &completion,
                        store.as_ref(),
                        &semantic_key,
                        semantic_budget.clone(),
                        cancellation,
                    )?
                {
                    if cancellation.is_cancelled() {
                        return Err(TypeFlowPlanError::Cancelled);
                    }
                    *semantic_budget = winner_budget;
                    #[cfg(test)]
                    WINNER_RECEIPT_HOOK.with(|hook| {
                        if let Some(hook) = hook.borrow_mut().take() {
                            hook(semantic_budget);
                        }
                    });
                    semantic_budget.record_construction_receipt(winner.construction_receipt());
                    let winner = Arc::new(CachedFieldSlotIndex::new(winner));
                    if winner.is_shareable() {
                        permit.publish_complete(Arc::clone(&winner));
                    }
                    return Ok(FieldSlotIndexAcquisition {
                        index: winner,
                        // This caller performed a build after an exact miss.
                        // Keep those counters exclusive even though a raced
                        // persistent winner supplied the returned value.
                        kind: FieldSlotIndexAcquisitionKind::Built,
                        miss_reason: Some(FieldSlotIndexMissReason::KeyMiss),
                        published: false,
                    });
                }
                index.restrict_admission(workspace, &completion);
                let mut published = false;
                if index.is_persistable() && !cancellation.is_cancelled() {
                    if persistent && let Some(store) = workspace.store() {
                        match index.to_persisted(semantic_key) {
                            Ok(Some(row)) => {
                                match store.publish_class_set_field_slot_index(row, cancellation) {
                                    Ok(inserted) => published = inserted,
                                    Err(error) => {
                                        if cancellation.is_cancelled() {
                                            return Err(TypeFlowPlanError::Cancelled);
                                        }
                                        workspace.analyzer().record_query_failure(
                                            StoreError::new(format!(
                                                "publishing persisted class-set field slots: {error}"
                                            )),
                                        );
                                        index.admission = FieldSlotAdmission::RequestOnly;
                                    }
                                }
                            }
                            Ok(None) => {
                                index.admission = FieldSlotAdmission::RequestOnly;
                            }
                            Err(error) => {
                                workspace.analyzer().record_query_failure(StoreError::new(
                                    format!(
                                        "encoding complete class-set field slots for persistence: {error}"
                                    ),
                                ));
                                index.admission = FieldSlotAdmission::RequestOnly;
                            }
                        }
                    }
                    if cancellation.is_cancelled() {
                        return Err(TypeFlowPlanError::Cancelled);
                    }
                }
                index.restrict_admission(workspace, &completion);
                let index = Arc::new(CachedFieldSlotIndex::new(index));
                if index.is_shareable() && !cancellation.is_cancelled() {
                    permit.publish_complete(Arc::clone(&index));
                }
                Ok(FieldSlotIndexAcquisition {
                    index,
                    kind: FieldSlotIndexAcquisitionKind::Built,
                    miss_reason: Some(miss_reason),
                    published,
                })
            }
        }
    }

    /// Restrict this owned value after construction or a later acquisition read.
    /// An absent caller ledger is neither a failure nor a health certificate.
    fn restrict_admission(
        &mut self,
        workspace: &WorkspaceAnalyzer,
        completion: &AnalyzerQueryScope<'_>,
    ) {
        if completion.request_store_error().is_some()
            || completion
                .captured_read_incompleteness()
                .iter()
                .any(|reason| reason.is_execution_dependent())
            || workspace
                .analyzer()
                .current_thread_read_ledger()
                .is_some_and(|ledger| ledger.store_failed())
        {
            self.admission = FieldSlotAdmission::RequestOnly;
        }
    }

    fn is_persistable(&self) -> bool {
        self.admission == FieldSlotAdmission::Durable
    }

    fn recover_persisted_winner(
        workspace: &WorkspaceAnalyzer,
        completion: &AnalyzerQueryScope<'_>,
        store: &crate::analyzer::store::AnalyzerStore,
        semantic_key: &ClassSetFieldSlotIndexKey,
        mut budget_after_build: SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<Option<(Self, SemanticBudget)>, TypeFlowPlanError> {
        let row = match store.class_set_field_slot_index(semantic_key, cancellation) {
            Ok(row) => row,
            Err(error) => {
                if cancellation.is_cancelled() {
                    return Err(TypeFlowPlanError::Cancelled);
                }
                workspace
                    .analyzer()
                    .record_query_failure(StoreError::new(format!(
                        "reloading concurrently published class-set field slots: {error}"
                    )));
                return Ok(None);
            }
        };
        let Some(row) = row else {
            return Ok(None);
        };
        match Self::from_persisted(
            workspace,
            completion,
            row,
            &mut budget_after_build,
            cancellation,
        ) {
            Ok(index) => {
                if cancellation.is_cancelled() {
                    return Err(TypeFlowPlanError::Cancelled);
                }
                Ok(Some((index, budget_after_build)))
            }
            Err(PersistedHydrationRejection::Cancelled) => Err(TypeFlowPlanError::Cancelled),
            Err(
                PersistedHydrationRejection::ReplayBudget | PersistedHydrationRejection::Hydration,
            ) => Ok(None),
        }
    }

    pub fn build(
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        semantic_budget: &mut SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<Self, TypeFlowPlanError> {
        let completion = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        Self::build_with_value_flow_cache(
            workspace,
            &completion,
            adapter,
            ValueFlowCache::default(),
            semantic_budget,
            cancellation,
        )
    }

    fn build_with_value_flow_cache(
        workspace: &WorkspaceAnalyzer,
        completion: &AnalyzerQueryScope<'_>,
        adapter: &dyn TypeFlowAdapter,
        value_flow_cache: ValueFlowCache,
        semantic_budget: &mut SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<Self, TypeFlowPlanError> {
        let files = workspace
            .analyzer()
            .project()
            .analyzable_files(adapter.language())
            .map_err(TypeFlowPlanError::WorkspaceEnumeration)?;
        let _timing = brokk_bifrost_core::profiling::scope("type_flow.field_slot_build");
        let mut collected = CollectedSlots::default();
        // Cross-file dynamic effects need identities, not live artifacts. Both
        // procedure references and pending receiver facts survive file release.
        let mut procedures = Vec::new();
        for file in files {
            semantic_budget.release_transient_residency();
            if cancellation.is_cancelled() {
                return Err(TypeFlowPlanError::Cancelled);
            }
            let _file_timing = brokk_bifrost_core::profiling::scope_with(|| {
                format!("type_flow.field_slot_file[{}]", file.rel_path().display())
            });
            let outcome = match workspace.materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(semantic_budget, cancellation),
            ) {
                Ok(outcome) => outcome,
                Err(error) if error.is_intrinsic_source_rejection() => {
                    // Follow publication: omit this file from the inventory,
                    // rather than opening every admitted class's field slots.
                    collected.source_refusals.push(error);
                    continue;
                }
                Err(error) => return Err(TypeFlowPlanError::Discovery(error)),
            };
            if cancellation.is_cancelled()
                || matches!(
                    &outcome,
                    crate::analyzer::semantic::SemanticOutcome::Cancelled { .. }
                )
            {
                return Err(TypeFlowPlanError::Cancelled);
            }
            collected.globally_incomplete |= !outcome.is_complete();
            if collected.semantic_budget_exhaustion.is_none() {
                collected.semantic_budget_exhaustion = outcome.budget_exceeded();
            }
            let Some(artifact) = outcome.available_value() else {
                continue;
            };
            let fingerprint = artifact.key().fingerprint();
            debug_assert!(semantic_budget.has_charged_artifact(fingerprint));
            collected.persistent_artifacts.insert((
                artifact.key().path().as_str().to_string(),
                artifact.construction_peak_key(),
                fingerprint,
                artifact.work(),
                artifact.construction_peak(),
            ));
            for procedure in artifact.procedures() {
                if cancellation.is_cancelled() {
                    return Err(TypeFlowPlanError::Cancelled);
                }
                let procedure = artifact
                    .procedure_handle(procedure.id())
                    .expect("a retained artifact owns each procedure");
                collect_procedure(workspace, adapter, &procedure, &mut collected, cancellation)?;
                procedures.push(SemanticProcedureReference::of(&procedure));
            }
        }
        let mut finish_cache = FinishCache::default();
        let mut descriptor_stores = Vec::new();
        for (class, member) in collected.stores.keys() {
            if finish_cache.descriptor(workspace, adapter, class, member, cancellation)? {
                descriptor_stores.push((class.clone(), member.clone()));
            }
        }
        for key in descriptor_stores {
            collected.stores.remove(&key);
        }
        if !collected.dynamic_writes.is_empty() {
            let mut solver_budget = crate::dataflow::SolverBudget::default();
            let mut provisional = Self::finish(
                workspace,
                completion,
                adapter,
                collected.clone(),
                &mut finish_cache,
                cancellation,
            )?;
            loop {
                // Start with the syntactic slot values, then monotonically
                // add effects until receiver scopes stop changing. Guards
                // remain open throughout: absence cannot justify its own
                // survey. Slot values only open for affected receiver classes.
                let saved_effects = std::mem::replace(
                    &mut provisional.store_survey.dynamic_effects,
                    collected
                        .dynamic_writes
                        .iter()
                        .map(|write| {
                            ScopedDynamicWrite::open(
                                write.site.clone(),
                                write.names.clone(),
                                UnknownReason::UnmodeledLoad,
                            )
                        })
                        .collect(),
                );
                #[cfg(test)]
                SURVEY_RECEIPT_HOOK.with(|hook| {
                    if let Some(hook) = hook.borrow_mut().take() {
                        hook(semantic_budget);
                    }
                });
                let mut effects = super::dynamic_stores::survey_references(
                    workspace,
                    adapter,
                    &provisional,
                    &procedures,
                    &collected.dynamic_writes,
                    value_flow_cache.clone(),
                    semantic_budget,
                    &mut solver_budget,
                    cancellation,
                )?;
                for (next, previous) in effects.iter_mut().zip(&collected.dynamic_effects) {
                    for class in &previous.classes {
                        if !next.classes.contains(class) {
                            next.classes.push(class.clone());
                        }
                    }
                    for bound in &previous.bounds {
                        if !next.bounds.contains(bound) {
                            next.bounds.push(bound.clone());
                        }
                    }
                    next.classes.sort_by(class_order);
                    next.bounds.sort_by(class_order);
                    next.global |= previous.global;
                    if previous.evidence.reason.is_some() {
                        next.evidence.reason = previous.evidence.reason.clone();
                    }
                }
                if effects == collected.dynamic_effects {
                    // `provisional` was finished from this exact `collected`,
                    // so it is the final index. The survey above ran after its
                    // cancellation and admission checks: repeat both, as a
                    // fresh finish would.
                    if cancellation.is_cancelled() {
                        return Err(TypeFlowPlanError::Cancelled);
                    }
                    provisional.store_survey.dynamic_effects = saved_effects;
                    provisional.restrict_admission(workspace, completion);
                    return Ok(provisional);
                }
                let exhausted = effects.iter().any(|effect| {
                    matches!(
                        effect.evidence.reason,
                        Some(
                            UnknownReason::SemanticBudget
                                | UnknownReason::SolverBudget
                                | UnknownReason::IncompleteRoot
                                | UnknownReason::Truncated
                        )
                    )
                });
                collected.dynamic_effects = effects;
                if exhausted {
                    break;
                }
                let next = Self::finish(
                    workspace,
                    completion,
                    adapter,
                    collected.clone(),
                    &mut finish_cache,
                    cancellation,
                )?;
                if next.slots == provisional.slots {
                    return Ok(next);
                }
                provisional = next;
            }
        }
        Self::finish(
            workspace,
            completion,
            adapter,
            collected,
            &mut finish_cache,
            cancellation,
        )
    }

    fn build_checked(
        workspace: &WorkspaceAnalyzer,
        completion: &AnalyzerQueryScope<'_>,
        adapter: &dyn TypeFlowAdapter,
        value_flow_cache: ValueFlowCache,
        semantic_budget: &mut SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<Self, TypeFlowPlanError> {
        let receipt = semantic_budget.replay_snapshot();
        let (index, reads) = crate::analyzer::capture_query_reads(workspace.analyzer(), || {
            Self::build_with_value_flow_cache(
                workspace,
                completion,
                adapter,
                value_flow_cache,
                semantic_budget,
                cancellation,
            )
        });
        let mut index = index?;
        let captured = semantic_budget.construction_receipt_since(&receipt);
        let mut builder = brokk_bifrost_core::execution_memory_budget::ArtifactConstructionReceiptBuilder::default();
        builder.merge(&captured, 0);
        builder.merge(
            &Self::receipt_for_mounted(&index.mounted_artifacts, false),
            0,
        );
        index.construction_receipt = builder.finish();
        if reads.channels().has_execution_evidence() || index.construction_receipt.unproven {
            index.admission = FieldSlotAdmission::RequestOnly;
        } else if index.admission == FieldSlotAdmission::Durable
            && !Self::receipt_matches_mounted(&index.construction_receipt, &index.mounted_artifacts)
        {
            index.admission = FieldSlotAdmission::MemoryOnly;
        }
        if cancellation.is_cancelled() {
            return Err(TypeFlowPlanError::Cancelled);
        }
        Ok(index)
    }

    fn finish(
        workspace: &WorkspaceAnalyzer,
        completion: &AnalyzerQueryScope<'_>,
        adapter: &dyn TypeFlowAdapter,
        collected: CollectedSlots,
        finish_cache: &mut FinishCache,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<Self, TypeFlowPlanError> {
        let store_survey = FieldStoreSurvey::from_collected(&collected);
        // Every way the caller's budget can change this value leaves one of
        // the flags below, so an index without them is a complete value of
        // its memory key. `UnknownReason::Truncated` from an unenumerated
        // workspace hierarchy is content-stable and is admitted. Its only
        // budget-dependent producer, a refused execution-traversal
        // charge during dispatch, cannot fire here: the build's requests
        // carry no execution budget. If one is ever attached, `Truncated`
        // joins the excluded reasons.
        let memory_shareable = collected.source_refusals.is_empty()
            && !collected.globally_incomplete
            && !collected.transient_resolver_budget
            && collected.semantic_budget_exhaustion.is_none()
            && !collected.dynamic_effects.iter().any(|effect| {
                matches!(
                    effect.evidence.reason,
                    Some(
                        UnknownReason::SemanticBudget
                            | UnknownReason::SolverBudget
                            | UnknownReason::IncompleteRoot
                    )
                )
            });
        let mut artifacts = collected
            .persistent_artifacts
            .into_iter()
            .map(
                |(rel_path, public_digest, fingerprint, work, construction_peak)| {
                    (
                        ClassSetFieldSlotArtifactRow {
                            rel_path,
                            public_digest: *public_digest.as_bytes(),
                            work,
                            construction_peak,
                        },
                        MountedArtifactReplay {
                            fingerprint,
                            construction_peak_key: public_digest,
                            work,
                            construction_peak,
                        },
                    )
                },
            )
            .collect::<Vec<_>>();
        artifacts.sort_unstable_by(|(left, _), (right, _)| left.rel_path.cmp(&right.rel_path));
        let (persistent_artifacts, mounted_artifacts): (Vec<_>, Vec<_>) =
            artifacts.into_iter().unzip();
        let construction_receipt = Self::receipt_for_mounted(&mounted_artifacts, false);
        let mut requested = collected.loads.keys().cloned().collect::<Vec<_>>();
        requested.sort_by(|(left_class, left_member), (right_class, right_member)| {
            class_order(left_class, right_class).then_with(|| left_member.cmp(right_member))
        });
        let mut slots = Vec::new();
        let mut open_bound_class_sources = HashSet::default();
        for (class, member) in requested {
            if cancellation.is_cancelled() {
                return Err(TypeFlowPlanError::Cancelled);
            }
            let descriptor =
                finish_cache.descriptor(workspace, adapter, &class, &member, cancellation)?;
            if descriptor {
                let site = collected
                    .loads
                    .get(&(class.clone(), member.clone()))
                    .expect("a requested slot retains a load site")
                    .clone();
                slots.push(FieldSlot {
                    class,
                    member,
                    atoms: vec![(
                        ClassAtom::Unknown(UnknownReason::UnmodeledLoad),
                        SourceSite {
                            kind: SourceSiteKind::Unknown,
                            ..site
                        },
                    )],
                });
                continue;
            }
            let hierarchy = finish_cache.hierarchy(workspace, adapter, &class, cancellation)?;
            let hierarchy_incomplete = !hierarchy.descendants.is_complete()
                || hierarchy.unresolved_base
                || hierarchy.dynamic_attributes;
            let mut related = vec![class.clone()];
            related.extend(hierarchy.ancestors.iter().cloned());
            related.extend(hierarchy.descendants.edges.iter().cloned());
            related.sort_by(class_order);
            related.dedup();
            let has_related_store = collected.stores.keys().any(|(owner, stored_member)| {
                related.contains(owner) && stored_member.as_ref() == member.as_ref()
            });

            let mut has_related_dynamic_effect = false;
            for related_class in &related {
                let related_hierarchy =
                    finish_cache.hierarchy(workspace, adapter, related_class, cancellation)?;
                if collected.dynamic_effects.iter().any(|write| {
                    (has_related_store || !matches!(&write.names, DynamicFieldNameSet::None))
                        && write.may_change_slot_contents(related_class, related_hierarchy, &member)
                }) {
                    has_related_dynamic_effect = true;
                    break;
                }
            }

            let mut atoms = Vec::new();
            let mut incomplete = collected.globally_incomplete
                || hierarchy_incomplete
                || has_related_dynamic_effect
                || collected.foreign_members.contains(member.as_ref())
                || collected.dynamic_members.contains(member.as_ref());
            let mut declared_procedure = false;
            for owner in &related {
                if cancellation.is_cancelled() {
                    return Err(TypeFlowPlanError::Cancelled);
                }
                let owner_hierarchy =
                    finish_cache.hierarchy(workspace, adapter, owner, cancellation)?;
                if matches!(owner, ClassIdentity::External { .. })
                    || !owner_hierarchy.descendants.is_complete()
                    || owner_hierarchy.unresolved_base
                    || owner_hierarchy.dynamic_attributes
                {
                    incomplete = true;
                }
                match adapter.class_body_member_binding(workspace, owner, &member) {
                    ClassBodyMemberBinding::Unbound => {}
                    ClassBodyMemberBinding::Procedure => declared_procedure = true,
                    ClassBodyMemberBinding::Unclassified => incomplete = true,
                }
                if let Some(stored) = collected.stores.get(&(owner.clone(), member.clone())) {
                    atoms.extend(stored.iter().cloned());
                }
            }
            dedup_atoms(&mut atoms);
            // A declared method is not an instance-attribute value: reading it
            // yields that method, and `member_lookup` already names the
            // declaration. Only a store that can shadow it puts a second,
            // unclassified alternative in the same slot. With no such store
            // there is no instance-attribute slot to summarize, and inventing
            // an open one publishes a remainder on every receiver that reads
            // one of its own methods.
            if declared_procedure && !atoms.is_empty() {
                incomplete = true;
            }
            if incomplete {
                let site = collected
                    .loads
                    .get(&(class.clone(), member.clone()))
                    .expect("a requested slot retains a load site")
                    .clone();
                atoms.push((
                    ClassAtom::Unknown(UnknownReason::FieldSlotIncomplete),
                    SourceSite {
                        kind: SourceSiteKind::Unknown,
                        ..site
                    },
                    false,
                ));
                dedup_atoms(&mut atoms);
            }
            if atoms.is_empty() {
                continue;
            }
            let slot_index = slots.len();
            let mut field_atoms = Vec::with_capacity(atoms.len());
            for (atom_index, (atom, site, open_bound)) in atoms.into_iter().enumerate() {
                assert!(
                    !open_bound || matches!(atom, ClassAtom::Class(_)),
                    "only class atoms carry open class bounds"
                );
                if open_bound {
                    open_bound_class_sources.insert((slot_index, atom_index));
                }
                field_atoms.push((atom, site));
            }
            slots.push(FieldSlot {
                class,
                member,
                atoms: field_atoms,
            });
        }
        // Hierarchy reads above can fail after source collection completed.
        // Keep their incomplete atoms for this caller, but do not make that
        // unavailable hierarchy a durable answer for a healthy later request.
        let persistable = memory_shareable
            && collected.dynamic_writes.is_empty()
            && !collected.has_open_bound
            && finish_cache
                .hierarchies
                .values()
                .all(|hierarchy| hierarchy.descendants.is_complete());
        let digest = digest_index(
            &slots,
            &open_bound_class_sources,
            &store_survey,
            field_slot_semantics_digest(adapter),
        );
        let mut lookup: HashMap<ClassIdentity, HashMap<Box<str>, usize>> = HashMap::default();
        for (index, slot) in slots.iter().enumerate() {
            lookup
                .entry(slot.class.clone())
                .or_default()
                .insert(slot.member.clone(), index);
        }
        let mut index = Self {
            slots,
            lookup,
            open_bound_class_sources,
            digest,
            store_survey,
            semantic_budget_exhaustion: collected.semantic_budget_exhaustion,
            transient_resolver_budget: collected.transient_resolver_budget,
            persistent_artifacts,
            mounted_artifacts,
            construction_receipt,
            admission: if persistable {
                FieldSlotAdmission::Durable
            } else if memory_shareable {
                FieldSlotAdmission::MemoryOnly
            } else {
                FieldSlotAdmission::RequestOnly
            },
            source_refusals: collected.source_refusals,
        };
        if index.retained_bytes() > FIELD_SLOT_CACHE_BYTES as usize {
            index.admission = FieldSlotAdmission::RequestOnly;
        }
        index.restrict_admission(workspace, completion);
        Ok(index)
    }

    fn to_persisted(
        &self,
        key: ClassSetFieldSlotIndexKey,
    ) -> Result<Option<ClassSetFieldSlotIndexRow>, StoreError> {
        if !self.is_persistable() {
            return Ok(None);
        }
        assert!(
            self.open_bound_class_sources.is_empty(),
            "open-bound field slots are not persisted"
        );
        let Some(slots) = self
            .slots
            .iter()
            .map(|slot| {
                Some(ClassSetFieldSlotRow {
                    owner: persist_class(&slot.class)?,
                    member: slot.member.to_string(),
                    atoms: slot
                        .atoms
                        .iter()
                        .map(|(atom, source)| {
                            Some(ClassSetFieldSlotAtomRow {
                                value: match atom {
                                    ClassAtom::Class(class) => {
                                        ClassSetFieldSlotAtomValueRow::Class(persist_class(class)?)
                                    }
                                    ClassAtom::Unknown(reason) => {
                                        let label = reason.to_string();
                                        debug_assert!(
                                            CLASS_SET_FIELD_SLOT_UNKNOWN_REASONS
                                                .contains(&label.as_str()),
                                            "unsupported field-slot unknown reason: {reason:?}"
                                        );
                                        ClassSetFieldSlotAtomValueRow::Unknown(label)
                                    }
                                },
                                source: persist_source(source)?,
                            })
                        })
                        .collect::<Option<Vec<_>>>()?,
                })
            })
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(None);
        };
        let Some(store_survey) = self.store_survey.to_persisted() else {
            return Ok(None);
        };
        ClassSetFieldSlotIndexRow::try_new(
            key,
            slots,
            self.persistent_artifacts.clone(),
            store_survey,
        )
        .map(Some)
    }

    fn from_persisted(
        workspace: &WorkspaceAnalyzer,
        completion: &AnalyzerQueryScope<'_>,
        row: ClassSetFieldSlotIndexRow,
        semantic_budget: &mut SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<Self, PersistedHydrationRejection> {
        let semantics_digest = StableDigest::from_array(row.key.adapter_semantics_digest);
        let persistent_artifacts = row.artifacts.clone();
        let replay = replay_artifact_charges(
            workspace,
            &persistent_artifacts,
            semantic_budget,
            cancellation,
        )?;
        let mut workspace_class_names = HashSet::default();
        for slot in &row.slots {
            if cancellation.is_cancelled() {
                return Err(PersistedHydrationRejection::Cancelled);
            }
            if let ClassSetFieldSlotClassRow::Workspace { fq_name, .. } = &slot.owner {
                workspace_class_names.insert(fq_name.clone());
            }
            for atom in &slot.atoms {
                if let ClassSetFieldSlotAtomValueRow::Class(
                    ClassSetFieldSlotClassRow::Workspace { fq_name, .. },
                ) = &atom.value
                {
                    workspace_class_names.insert(fq_name.clone());
                }
            }
        }
        for store in &row.store_survey.stores {
            if let Some(ClassSetFieldSlotClassRow::Workspace { fq_name, .. }) = &store.owner {
                workspace_class_names.insert(fq_name.clone());
            }
        }
        let mut workspace_class_names = workspace_class_names.into_iter().collect::<Vec<_>>();
        workspace_class_names.sort_unstable();
        for names in workspace_class_names.chunks(256) {
            if cancellation.is_cancelled() {
                return Err(PersistedHydrationRejection::Cancelled);
            }
            IAnalyzer::prefetch_definitions(workspace.analyzer(), names);
        }

        let mut workspace_classes = HashMap::default();
        let mut source_files = HashMap::default();
        let mut store_survey = FieldStoreSurvey {
            unknown_members: row.store_survey.unknown_members,
            ..FieldStoreSurvey::default()
        };
        for store in row.store_survey.stores {
            if cancellation.is_cancelled() {
                return Err(PersistedHydrationRejection::Cancelled);
            }
            match store.owner {
                Some(owner) => {
                    let owner = rehydrate_class(workspace, owner, &mut workspace_classes)
                        .ok_or(PersistedHydrationRejection::Hydration)?;
                    store_survey
                        .stores
                        .entry(owner)
                        .or_default()
                        .insert(store.member.into_boxed_str());
                }
                None => {
                    store_survey
                        .unowned_members
                        .insert(store.member.into_boxed_str());
                }
            }
        }
        let slots = row
            .slots
            .into_iter()
            .map(|slot| {
                if cancellation.is_cancelled() {
                    return None;
                }
                Some(FieldSlot {
                    class: rehydrate_class(workspace, slot.owner, &mut workspace_classes)?,
                    member: slot.member.into_boxed_str(),
                    atoms: slot
                        .atoms
                        .into_iter()
                        .map(|atom| {
                            if cancellation.is_cancelled() {
                                return None;
                            }
                            Some((
                                match atom.value {
                                    ClassSetFieldSlotAtomValueRow::Class(class) => {
                                        ClassAtom::Class(rehydrate_class(
                                            workspace,
                                            class,
                                            &mut workspace_classes,
                                        )?)
                                    }
                                    ClassSetFieldSlotAtomValueRow::Unknown(reason) => {
                                        ClassAtom::Unknown(UnknownReason::from_label(&reason)?)
                                    }
                                },
                                rehydrate_source(
                                    workspace,
                                    atom.source,
                                    &replay.source_lengths,
                                    &mut source_files,
                                )?,
                            ))
                        })
                        .collect::<Option<Vec<_>>>()?,
                })
            })
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                if cancellation.is_cancelled() {
                    PersistedHydrationRejection::Cancelled
                } else {
                    PersistedHydrationRejection::Hydration
                }
            })?;
        if slots.windows(2).any(|rows| {
            class_order(&rows[0].class, &rows[1].class)
                .then_with(|| rows[0].member.cmp(&rows[1].member))
                .is_ge()
        }) || slots.iter().any(|slot| {
            slot.atoms
                .windows(2)
                .any(|atoms| atom_order(&atoms[0], &atoms[1]).is_ge())
        }) {
            return Err(PersistedHydrationRejection::Hydration);
        }
        let open_bound_class_sources = HashSet::default();
        let digest = digest_index(
            &slots,
            &open_bound_class_sources,
            &store_survey,
            semantics_digest,
        );
        let mut lookup: HashMap<ClassIdentity, HashMap<Box<str>, usize>> = HashMap::default();
        for (index, slot) in slots.iter().enumerate() {
            if lookup
                .entry(slot.class.clone())
                .or_default()
                .insert(slot.member.clone(), index)
                .is_some()
            {
                return Err(PersistedHydrationRejection::Hydration);
            }
        }
        let construction_receipt = Self::receipt_for_mounted(&replay.mounted, false);
        let mut index = Self {
            slots,
            lookup,
            open_bound_class_sources,
            digest,
            store_survey,
            semantic_budget_exhaustion: None,
            transient_resolver_budget: false,
            persistent_artifacts,
            mounted_artifacts: replay.mounted,
            construction_receipt,
            admission: FieldSlotAdmission::Durable,
            source_refusals: Vec::new(),
        };
        if index.retained_bytes() > FIELD_SLOT_CACHE_BYTES as usize {
            return Err(PersistedHydrationRejection::Hydration);
        }
        index.restrict_admission(workspace, completion);
        Ok(index)
    }

    /// An exact receiver class can inherit stores from ancestors, never from
    /// descendants. Named writes without an owner keep only that name open.
    pub(super) fn member_store_evidence(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
    ) -> MemberStoreEvidence {
        self.record_class_read(workspace, adapter.language(), class);
        if adapter.member_surface_is_closed(workspace, class) {
            return MemberStoreEvidence::NoStore;
        }
        let has_store = |owner: &ClassIdentity| {
            self.store_survey
                .stores
                .get(owner)
                .is_some_and(|members| members.contains(member))
        };
        if has_store(class) {
            return MemberStoreEvidence::Stored;
        }
        let hierarchy = adapter.class_hierarchy(workspace, class);
        for ancestor in &hierarchy.ancestors {
            self.record_class_read(workspace, adapter.language(), ancestor);
        }
        if hierarchy.ancestors.iter().any(has_store) {
            return MemberStoreEvidence::Stored;
        }
        if self
            .store_survey
            .dynamic_effects
            .iter()
            .any(|write| write.affects(class, &hierarchy, member))
            || self.store_survey.unknown_members
            || self.store_survey.unowned_members.contains(member)
            || hierarchy.unresolved_base
            || hierarchy.dynamic_attributes
        {
            MemberStoreEvidence::Unknown
        } else {
            MemberStoreEvidence::NoStore
        }
    }

    /// Dynamic effects are a safe conditional remainder only when every
    /// effect against this member has both an unbounded receiver and an Any
    /// name set.
    pub(super) fn unbounded_any_dynamic_write_evidence(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
    ) -> Option<Vec<DynamicWriteEvidence>> {
        self.record_class_read(workspace, adapter.language(), class);
        let closed = adapter.member_surface_is_closed(workspace, class);
        let hierarchy = adapter.class_hierarchy(workspace, class);
        let mut evidence = Vec::new();
        for write in self
            .store_survey
            .dynamic_effects
            .iter()
            .filter(|write| !closed && write.affects(class, &hierarchy, member))
        {
            if !write.global || !matches!(&write.names, DynamicFieldNameSet::Any) {
                return None;
            }
            crate::analyzer::record_position_read(workspace.analyzer(), &write.evidence.site.file);
            evidence.push(write.evidence.clone());
        }
        if evidence.is_empty() {
            return None;
        }
        evidence.sort_unstable_by_key(DynamicWriteEvidence::origin);
        evidence.dedup();
        Some(evidence)
    }

    /// `Unknown` member-store evidence can be attributed to global dynamic
    /// writes only when no separate survey or hierarchy gap also keeps the
    /// slot open.
    pub(super) fn member_store_unknown_only_from_unbounded_any_writes(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
    ) -> Option<Vec<DynamicWriteEvidence>> {
        self.record_class_read(workspace, adapter.language(), class);
        let evidence =
            self.unbounded_any_dynamic_write_evidence(workspace, adapter, class, member)?;
        let hierarchy = adapter.class_hierarchy(workspace, class);
        if self.store_survey.unknown_members
            || self.store_survey.unowned_members.contains(member)
            || hierarchy.unresolved_base
            || hierarchy.dynamic_attributes
        {
            return None;
        }
        Some(evidence)
    }

    pub(super) fn dynamic_write_evidence(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
    ) -> impl Iterator<Item = &DynamicWriteEvidence> {
        self.record_class_read(workspace, adapter.language(), class);
        let closed = adapter.member_surface_is_closed(workspace, class);
        let hierarchy = adapter.class_hierarchy(workspace, class);
        self.store_survey
            .dynamic_effects
            .iter()
            .filter(move |write| !closed && write.affects(class, &hierarchy, member))
            .map(move |write| {
                crate::analyzer::record_position_read(
                    workspace.analyzer(),
                    &write.evidence.site.file,
                );
                &write.evidence
            })
    }

    pub fn slot(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        class: &ClassIdentity,
        member: &str,
    ) -> Option<&FieldSlot> {
        self.record_class_read(workspace, adapter.language(), class);
        self.lookup
            .get(class)?
            .get(member)
            .map(|index| &self.slots[*index])
            .inspect(|slot| {
                for (_, site) in &slot.atoms {
                    crate::analyzer::record_position_read(workspace.analyzer(), &site.file);
                }
            })
    }

    pub(super) fn atom_is_open_bound(
        &self,
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        slot: &FieldSlot,
        atom_index: usize,
    ) -> bool {
        self.record_class_read(workspace, adapter.language(), &slot.class);
        let slot_index = *self
            .lookup
            .get(&slot.class)
            .and_then(|members| members.get(&slot.member))
            .expect("a field-slot reference belongs to this index");
        assert!(
            std::ptr::eq(&self.slots[slot_index], slot),
            "a field-slot reference belongs to this index"
        );
        self.open_bound_class_sources
            .contains(&(slot_index, atom_index))
    }

    fn record_class_read(
        &self,
        workspace: &WorkspaceAnalyzer,
        language: Language,
        class: &ClassIdentity,
    ) {
        let identity = field_slot_class_identity(class);
        crate::analyzer::workspace_authority::record_workspace_authority_read(
            workspace.analyzer(),
            WorkspaceFactFamily::FieldSlots,
            crate::analyzer::workspace_authority::AuthorityInputs::Fact {
                language,
                subject: FactSubject::Class { class: identity },
                answer: self.content_for_class(class),
            },
        );
    }

    /// Answer a mount-free per-class read from this bounded snapshot's index.
    /// Absence is recorded too, so a later first slot invalidates the read.
    pub fn class_content(&self, identity: StableDigest) -> StableDigest {
        let class = self
            .lookup
            .keys()
            .chain(self.store_survey.stores.keys())
            .find(|class| field_slot_class_identity(class) == identity);
        self.project_class_content(class)
    }

    fn content_for_class(&self, class: &ClassIdentity) -> StableDigest {
        self.project_class_content(Some(class))
    }

    fn project_class_content(&self, class: Option<&ClassIdentity>) -> StableDigest {
        let slots = class.and_then(|class| self.lookup.get(class));
        let stores = class.and_then(|class| self.store_survey.stores.get(class));
        if slots.is_none()
            && stores.is_none()
            && self.store_survey.unowned_members.is_empty()
            && !self.store_survey.unknown_members
            && self.store_survey.dynamic_effects.is_empty()
        {
            return crate::analyzer::read_ledger::absent_summary_digest();
        }
        let mut digest = LengthDelimitedDigest::new(b"bifrost-field-slot-class-content-v2");
        if let Some(slots) = slots {
            let mut indices = slots.values().copied().collect::<Vec<_>>();
            indices.sort_unstable();
            for index in indices {
                push_slot(
                    &mut digest,
                    &self.slots[index],
                    index,
                    &self.open_bound_class_sources,
                );
            }
        }
        // Global unknown names and bounded effects can affect a class with no
        // slots at all. Include every effect: applicability also depends on the
        // separately recorded hierarchy, which this mount-free question lacks.
        push_survey_effects(&mut digest, &self.store_survey);
        for (label, members) in [
            (b"owned".as_slice(), stores),
            (
                b"unowned".as_slice(),
                Some(&self.store_survey.unowned_members),
            ),
        ] {
            if let Some(members) = members {
                let mut names = members.iter().collect::<Vec<_>>();
                names.sort_unstable();
                for name in names {
                    digest.push(label);
                    digest.push(name.as_bytes());
                }
            }
        }
        digest.finish()
    }

    /// Whether this complete snapshot can answer reads outside its build.
    /// Budget-dependent gaps and source refusals must never verify a unit.
    pub const fn is_shareable(&self) -> bool {
        matches!(
            self.admission,
            FieldSlotAdmission::MemoryOnly | FieldSlotAdmission::Durable
        )
    }

    pub const fn digest(&self) -> StableDigest {
        self.digest
    }

    /// Intrinsically rejected files omitted from this request's inventory.
    pub fn source_refusals(&self) -> &[crate::analyzer::semantic::SemanticProviderError] {
        &self.source_refusals
    }

    pub const fn semantic_budget_exhausted(&self) -> bool {
        self.semantic_budget_exhaustion.is_some() || self.transient_resolver_budget
    }

    pub const fn semantic_budget_exhaustion(&self) -> Option<SemanticBudgetExceeded> {
        self.semantic_budget_exhaustion
    }

    pub fn slots(&self) -> &[FieldSlot] {
        &self.slots
    }

    fn receipt_for_mounted(
        mounted: &[MountedArtifactReplay],
        unproven: bool,
    ) -> Arc<brokk_bifrost_core::execution_memory_budget::ArtifactConstructionReceipt> {
        use brokk_bifrost_core::execution_memory_budget::{
            ArtifactConstructionReceiptBuilder, ArtifactReceiptEntry,
        };
        let mut builder = ArtifactConstructionReceiptBuilder::default();
        builder.unproven = unproven;
        for artifact in mounted {
            builder.record(ArtifactReceiptEntry {
                key_fingerprint: *artifact.construction_peak_key.as_bytes(),
                construction_peak: artifact.construction_peak,
                live_offset_bytes: 0,
            });
        }
        builder.finish()
    }

    fn receipt_matches_mounted(
        receipt: &brokk_bifrost_core::execution_memory_budget::ArtifactConstructionReceipt,
        mounted: &[MountedArtifactReplay],
    ) -> bool {
        if receipt.unproven
            || !receipt.self_entries.is_empty()
            || receipt
                .entries
                .iter()
                .any(|entry| entry.live_offset_bytes != 0)
        {
            return false;
        }
        let expected: HashSet<_> = mounted
            .iter()
            .map(|artifact| {
                (
                    *artifact.construction_peak_key.as_bytes(),
                    artifact.construction_peak,
                )
            })
            .collect();
        let actual: HashSet<_> = receipt
            .entries
            .iter()
            .map(|entry| (entry.key_fingerprint, entry.construction_peak))
            .collect();
        actual == expected
    }

    pub fn construction_receipt(
        &self,
    ) -> &Arc<brokk_bifrost_core::execution_memory_budget::ArtifactConstructionReceipt> {
        &self.construction_receipt
    }

    fn replay_mounted_artifacts(
        &self,
        semantic_budget: &mut SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> bool {
        let mut staged = semantic_budget.clone();
        for artifact in &self.mounted_artifacts {
            if cancellation.is_cancelled()
                || staged
                    .replay_released_artifact_census(artifact.fingerprint, artifact.work)
                    .is_err()
            {
                return false;
            }
        }
        if cancellation.is_cancelled() {
            return false;
        }
        *semantic_budget = staged;
        semantic_budget.record_construction_receipt(self.construction_receipt());
        true
    }

    fn retained_bytes(&self) -> usize {
        let slot_bytes = self
            .slots
            .iter()
            .fold(
                self.slots
                    .capacity()
                    .saturating_mul(std::mem::size_of::<FieldSlot>()),
                |total, slot| {
                    total
                        .saturating_add(slot.member.len())
                        .saturating_add(slot.atoms.capacity().saturating_mul(std::mem::size_of::<(
                            ClassAtom,
                            SourceSite,
                        )>(
                        )))
                        .saturating_add(class_identity_heap_bytes(&slot.class))
                        .saturating_add(slot.atoms.iter().fold(0usize, |total, (atom, source)| {
                            total
                                .saturating_add(match atom {
                                    ClassAtom::Class(class) => class_identity_heap_bytes(class),
                                    ClassAtom::Unknown(reason) => unknown_reason_heap_bytes(reason),
                                })
                                .saturating_add(project_file_path_bytes(&source.file))
                        }))
                },
            )
            .saturating_add(
                self.open_bound_class_sources
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(usize, usize)>()),
            );
        let lookup_bytes = self.lookup.iter().fold(
            self.lookup
                .capacity()
                .saturating_mul(std::mem::size_of::<(ClassIdentity, HashMap<Box<str>, usize>)>()),
            |total, (class, members)| {
                total
                    .saturating_add(class_identity_heap_bytes(class))
                    .saturating_add(
                        members
                            .capacity()
                            .saturating_mul(std::mem::size_of::<(Box<str>, usize)>()),
                    )
                    .saturating_add(
                        members
                            .keys()
                            .fold(0usize, |bytes, member| bytes.saturating_add(member.len())),
                    )
            },
        );
        let artifact_bytes = self.persistent_artifacts.iter().fold(
            self.persistent_artifacts
                .capacity()
                .saturating_mul(std::mem::size_of::<ClassSetFieldSlotArtifactRow>()),
            |total, artifact| total.saturating_add(artifact.rel_path.len()),
        );
        std::mem::size_of::<Self>()
            .saturating_add(self.construction_receipt.heap_bytes())
            .saturating_add(self.store_survey.retained_bytes())
            .saturating_add(slot_bytes)
            .saturating_add(lookup_bytes)
            .saturating_add(artifact_bytes)
            .saturating_add(
                self.mounted_artifacts
                    .capacity()
                    .saturating_mul(std::mem::size_of::<MountedArtifactReplay>()),
            )
    }
}

fn class_identity_heap_bytes(class: &ClassIdentity) -> usize {
    match class {
        ClassIdentity::Workspace(unit) => unit
            .fq_name_str()
            .len()
            .saturating_add(unit.declaration_id().as_str().len())
            .saturating_add(project_file_path_bytes(unit.source())),
        ClassIdentity::External {
            qualified_name,
            symbol_id,
        } => qualified_name.len().saturating_add(symbol_id.len()),
        ClassIdentity::Intrinsic { qualified_name } => qualified_name.len(),
    }
}

fn unknown_reason_heap_bytes(reason: &UnknownReason) -> usize {
    match reason {
        UnknownReason::UnmodeledGuard { class } => class.len(),
        _ => 0,
    }
}

fn project_file_path_bytes(file: &ProjectFile) -> usize {
    file.root()
        .as_os_str()
        .to_string_lossy()
        .len()
        .saturating_add(file.rel_path().as_os_str().to_string_lossy().len())
}

fn field_slot_persistence_key(
    workspace: &WorkspaceAnalyzer,
    adapter: &dyn TypeFlowAdapter,
    provider_behavior: IcfgProviderBehaviorIdentity,
    semantic_model_input: &SemanticModelInput,
) -> Option<ClassSetFieldSlotIndexKey> {
    let workspace_content = workspace
        .analyzer()
        .workspace_content_identities()?
        .language(adapter.language())?;
    let active_pack_digest = active_semantic_model_pack_digest(semantic_model_input);
    let adapter_semantics = field_slot_semantics_digest(adapter);
    Some(field_slot_persistence_key_from_components(
        adapter.language(),
        StableDigest::from_array(*workspace_content.as_bytes()),
        provider_behavior.digest()?,
        active_pack_digest,
        adapter_semantics,
        FieldSlotIndex::REPRESENTATION_VERSION,
    ))
}

/// Digest every semantic-model activation input that can affect class-set behavior.
pub fn active_semantic_model_pack_digest(input: &SemanticModelInput) -> StableDigest {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        PendingSemanticPackAcquisition, SemanticModelOverlayBudgetExceeded,
        SemanticModelOverlayStatus, SemanticModelWarmStage,
    };

    let mut digest = LengthDelimitedDigest::new(b"bifrost-class-set-semantic-model-input:v2");
    match input {
        SemanticModelInput::ModelFree => digest.push(b"model_free"),
        SemanticModelInput::Activation(read) => {
            digest.push(b"activation");
            match read.snapshot() {
                None => digest.push(b"none"),
                Some(snapshot) => {
                    digest.push(b"some");
                    digest.push(snapshot.active_models().active_model_set_hash().as_bytes());
                    digest.push(&[u8::from(snapshot.semantic_model_overlay().is_some())]);
                }
            }
            match read.status() {
                SemanticModelOverlayStatus::Ready => digest.push(b"ready"),
                SemanticModelOverlayStatus::NoModels => digest.push(b"no_models"),
                SemanticModelOverlayStatus::Pending {
                    stage,
                    pending_acquisitions,
                    shipped_pack_acquisition,
                } => {
                    digest.push(b"pending");
                    digest.push(match stage {
                        SemanticModelWarmStage::ActivatingInstalledPacks => {
                            b"activating_installed_packs"
                        }
                        SemanticModelWarmStage::ActivatingConfiguredPacks => {
                            b"activating_configured_packs"
                        }
                        SemanticModelWarmStage::AcquisitionPending => b"acquisition_pending",
                        SemanticModelWarmStage::SelectedNotPublished => b"selected_not_published",
                    });
                    digest.push(&(pending_acquisitions.len() as u64).to_le_bytes());
                    for PendingSemanticPackAcquisition {
                        ecosystem,
                        dependency_id,
                    } in pending_acquisitions
                    {
                        digest.push(ecosystem.as_bytes());
                        digest.push(dependency_id.as_bytes());
                    }
                    match shipped_pack_acquisition {
                        None => digest.push(&[0]),
                        Some(value) => {
                            digest.push(&[1]);
                            digest.push(value.as_bytes());
                        }
                    }
                }
                SemanticModelOverlayStatus::Partial { reasons } => {
                    digest.push(b"partial");
                    digest.push(&(reasons.len() as u64).to_le_bytes());
                    for reason in reasons {
                        digest.push(reason.as_bytes());
                    }
                }
                SemanticModelOverlayStatus::Unavailable { reason, budget } => {
                    digest.push(b"unavailable");
                    digest.push(reason.as_bytes());
                    match budget {
                        None => digest.push(&[0]),
                        Some(SemanticModelOverlayBudgetExceeded {
                            loaded_records,
                            models_retained_bytes,
                            overlay_working_bytes,
                            combined_budget_bytes,
                        }) => {
                            digest.push(&[1]);
                            digest.push(&(*loaded_records as u64).to_le_bytes());
                            digest.push(&models_retained_bytes.to_le_bytes());
                            digest.push(&overlay_working_bytes.to_le_bytes());
                            digest.push(&combined_budget_bytes.to_le_bytes());
                        }
                    }
                }
            }
        }
    }
    digest.finish()
}

fn field_slot_persistence_key_from_components(
    language: crate::analyzer::Language,
    workspace_content: StableDigest,
    provider_behavior: StableDigest,
    active_pack: StableDigest,
    adapter_semantics: StableDigest,
    representation_version: u32,
) -> ClassSetFieldSlotIndexKey {
    ClassSetFieldSlotIndexKey {
        language,
        workspace_content_digest: *workspace_content.as_bytes(),
        provider_behavior_digest: *provider_behavior.as_bytes(),
        active_pack_digest: *active_pack.as_bytes(),
        adapter_semantics_digest: *adapter_semantics.as_bytes(),
        representation_version,
    }
}

fn field_slot_semantics_digest(adapter: &dyn TypeFlowAdapter) -> StableDigest {
    let mut digest = LengthDelimitedDigest::new(b"bifrost-class-set-field-slot-semantics-v1");
    let adapter_version = adapter.semantics_version();
    digest.push(adapter_version.name().as_bytes());
    digest.push(adapter_version.fingerprint().as_bytes());
    digest.push(SemanticIrVersion::current().as_bytes());
    digest.push(&FieldSlotIndex::ALGORITHM_VERSION.to_le_bytes());
    digest.finish()
}

fn replay_artifact_charges(
    workspace: &WorkspaceAnalyzer,
    artifacts: &[ClassSetFieldSlotArtifactRow],
    semantic_budget: &mut SemanticBudget,
    cancellation: &crate::analyzer::semantic::CancellationToken,
) -> Result<PersistedArtifactReplay, PersistedHydrationRejection> {
    let project = workspace.analyzer().project();
    let maximum_source_bytes = semantic_budget.limits().source_bytes;
    let mut mounted = Vec::with_capacity(artifacts.len());
    let mut source_lengths = HashMap::default();
    for artifact in artifacts {
        if cancellation.is_cancelled() {
            return Err(PersistedHydrationRejection::Cancelled);
        }
        let file = project
            .file_by_rel_path(Path::new(&artifact.rel_path))
            .ok_or(PersistedHydrationRejection::Hydration)?;
        let provider = workspace
            .program_semantics_provider_for_file(&file)
            .ok_or(PersistedHydrationRejection::Hydration)?;
        let snapshot = match provider.current_artifact_source(&file, maximum_source_bytes) {
            Ok(crate::analyzer::semantic::SemanticArtifactSourceOutcome::Held(snapshot)) => {
                snapshot
            }
            Ok(crate::analyzer::semantic::SemanticArtifactSourceOutcome::Refused(_)) => {
                return Err(PersistedHydrationRejection::ReplayBudget);
            }
            Ok(crate::analyzer::semantic::SemanticArtifactSourceOutcome::Unavailable) => {
                return Err(PersistedHydrationRejection::Hydration);
            }
            Err(error) => {
                workspace
                    .analyzer()
                    .record_query_failure(StoreError::new(format!(
                        "validating persisted class-set field-slot artifact source: {error}"
                    )));
                return Err(PersistedHydrationRejection::Hydration);
            }
        };
        let key = snapshot.key();
        if key.public_fingerprint().as_bytes() != &artifact.public_digest {
            return Err(PersistedHydrationRejection::Hydration);
        }
        let fingerprint = key.fingerprint();
        if source_lengths
            .insert(artifact.rel_path.clone(), snapshot.source().len())
            .is_some()
        {
            return Err(PersistedHydrationRejection::Hydration);
        }
        semantic_budget.charge_work(crate::analyzer::semantic::SemanticWork {
            source_bytes: snapshot.source().len(),
            ..crate::analyzer::semantic::SemanticWork::default()
        });
        semantic_budget
            .replay_released_artifact_census(fingerprint, artifact.work)
            .map_err(|_| PersistedHydrationRejection::ReplayBudget)?;
        mounted.push(MountedArtifactReplay {
            construction_peak: artifact.construction_peak,
            construction_peak_key: StableDigest::from_array(artifact.public_digest),
            fingerprint,
            work: artifact.work,
        });
    }
    Ok(PersistedArtifactReplay {
        mounted,
        source_lengths,
    })
}

fn persist_class(class: &ClassIdentity) -> Option<ClassSetFieldSlotClassRow> {
    match class {
        ClassIdentity::Workspace(unit) => Some(ClassSetFieldSlotClassRow::Workspace {
            declaration_id: unit.declaration_id().to_string(),
            fq_name: unit.fq_name(),
            rel_path: portable_path(unit.source())?,
        }),
        ClassIdentity::External {
            qualified_name,
            symbol_id,
        } => Some(ClassSetFieldSlotClassRow::External {
            fq_name: qualified_name.to_string(),
            symbol_id: symbol_id.to_string(),
        }),
        ClassIdentity::Intrinsic { .. } => None,
    }
}

fn rehydrate_class(
    workspace: &WorkspaceAnalyzer,
    class: ClassSetFieldSlotClassRow,
    workspace_classes: &mut HashMap<String, (String, String, crate::analyzer::CodeUnit)>,
) -> Option<ClassIdentity> {
    match class {
        ClassSetFieldSlotClassRow::Workspace {
            declaration_id,
            fq_name,
            rel_path,
        } => {
            if let Some((cached_fq_name, cached_rel_path, unit)) =
                workspace_classes.get(&declaration_id)
            {
                return (cached_fq_name == &fq_name && cached_rel_path == &rel_path)
                    .then(|| ClassIdentity::Workspace(unit.clone()));
            }
            let mut matches = workspace
                .analyzer()
                .get_definitions(&fq_name)
                .into_iter()
                .filter(|unit| {
                    unit.declaration_id().as_str() == declaration_id.as_str()
                        && portable_path(unit.source()).as_deref() == Some(rel_path.as_str())
                });
            let unit = matches.next()?;
            if matches.next().is_some() {
                return None;
            }
            workspace_classes.insert(declaration_id, (fq_name, rel_path, unit.clone()));
            Some(ClassIdentity::Workspace(unit))
        }
        ClassSetFieldSlotClassRow::External { fq_name, symbol_id } => {
            Some(ClassIdentity::External {
                qualified_name: fq_name.into_boxed_str(),
                symbol_id: symbol_id.into_boxed_str(),
            })
        }
    }
}

fn persist_source(source: &SourceSite) -> Option<ClassSetFieldSlotSourceRow> {
    let start = source.span.start();
    let end = source.span.end();
    Some(ClassSetFieldSlotSourceRow {
        rel_path: portable_path(&source.file)?,
        start_byte: start.byte_offset(),
        start_line: start.line(),
        start_byte_column: start.byte_column(),
        end_byte: end.byte_offset(),
        end_line: end.line(),
        end_byte_column: end.byte_column(),
        kind: source_kind_label(source.kind).to_string(),
    })
}

fn rehydrate_source(
    workspace: &WorkspaceAnalyzer,
    source: ClassSetFieldSlotSourceRow,
    source_lengths: &HashMap<String, usize>,
    source_files: &mut HashMap<String, ProjectFile>,
) -> Option<SourceSite> {
    let source_len = *source_lengths.get(&source.rel_path)?;
    if usize::try_from(source.end_byte).ok()? > source_len {
        return None;
    }
    let file = match source_files.get(&source.rel_path) {
        Some(file) => file.clone(),
        None => {
            let file = workspace
                .analyzer()
                .project()
                .file_by_rel_path(Path::new(&source.rel_path))?;
            source_files.insert(source.rel_path.clone(), file.clone());
            file
        }
    };
    let span = SourceSpan::new(
        SourcePosition::new(
            source.start_byte,
            source.start_line,
            source.start_byte_column,
        ),
        SourcePosition::new(source.end_byte, source.end_line, source.end_byte_column),
    )
    .ok()?;
    Some(SourceSite {
        file,
        span,
        kind: source_kind(&source.kind)?,
    })
}

fn portable_path(file: &ProjectFile) -> Option<String> {
    WorkspaceRelativePath::try_from_path(file.rel_path())
        .ok()
        .map(|path| path.as_str().to_string())
}

fn source_kind(label: &str) -> Option<SourceSiteKind> {
    Some(match label {
        "constructor_call" => SourceSiteKind::ConstructorCall,
        "exact_access_result" => SourceSiteKind::ExactAccessResult,
        "exact_call_result" => SourceSiteKind::ExactCallResult,
        "literal" => SourceSiteKind::Literal,
        "container_literal" => SourceSiteKind::ContainerLiteral,
        "declared_parameter" => SourceSiteKind::DeclaredParameter,
        "root_receiver" => SourceSiteKind::RootReceiver,
        "unknown" => SourceSiteKind::Unknown,
        _ => return None,
    })
}

fn collect_procedure(
    workspace: &WorkspaceAnalyzer,
    adapter: &dyn TypeFlowAdapter,
    procedure: &ProcedureHandle,
    collected: &mut CollectedSlots,
    cancellation: &crate::analyzer::semantic::CancellationToken,
) -> Result<(), TypeFlowPlanError> {
    for write in adapter.dynamic_field_writes(workspace, procedure) {
        if cancellation.is_cancelled() {
            return Err(TypeFlowPlanError::Cancelled);
        }
        match write {
            DynamicFieldWrite::Member(member) => {
                collected.dynamic_members.insert(member);
            }
            DynamicFieldWrite::Scoped {
                names,
                receiver,
                span,
            } => {
                if let Some(file) = file_for_procedure(workspace, procedure) {
                    collected.dynamic_writes.push(PendingDynamicWrite::new(
                        workspace,
                        adapter,
                        procedure,
                        receiver,
                        names,
                        SourceSite {
                            file,
                            span,
                            kind: SourceSiteKind::Unknown,
                        },
                    ));
                } else if match &names {
                    DynamicFieldNameSet::Exact(names) => !names.is_empty(),
                    DynamicFieldNameSet::Prefix(_) | DynamicFieldNameSet::Any => true,
                    DynamicFieldNameSet::None => false,
                } {
                    collected.globally_incomplete = true;
                }
            }
        }
    }
    let semantics = procedure.semantics();
    let receiver_values = receiver_values(procedure);
    let enclosing_class = adapter.enclosing_class(workspace, procedure);
    let (predecessors, computed_targets) = value_predecessors(semantics.points());
    for point in semantics.points() {
        if cancellation.is_cancelled() {
            return Err(TypeFlowPlanError::Cancelled);
        }
        for event in &point.events {
            match event.effect {
                SemanticEffect::MemoryStore {
                    location, value, ..
                } => {
                    let location = semantics
                        .memory_location(location)
                        .expect("a memory-store location is retained");
                    let base = match location.kind {
                        MemoryLocationKind::Field { base, .. } => base,
                        // Property locations have a stable key but no
                        // declaration-backed class slot. Keep them out of
                        // this index rather than manufacturing a field
                        // locator from the key.
                        MemoryLocationKind::Property { .. } => continue,
                        _ => continue,
                    };
                    let Some(member) = adapter.accessed_member(
                        workspace,
                        procedure,
                        MemberAccessQuery::Load(location),
                    ) else {
                        if let Some(file) = file_for_procedure(workspace, procedure) {
                            collected.dynamic_writes.push(PendingDynamicWrite::new(
                                workspace,
                                adapter,
                                procedure,
                                Some(base),
                                DynamicFieldNameSet::Any,
                                SourceSite {
                                    file,
                                    span: mapping_span(procedure, event.source),
                                    kind: SourceSiteKind::Unknown,
                                },
                            ));
                        } else {
                            collected.globally_incomplete = true;
                        }
                        continue;
                    };
                    let Some(class) = enclosing_class
                        .clone()
                        .filter(|_| receiver_values.contains(&base))
                    else {
                        collected.foreign_members.insert(member);
                        continue;
                    };
                    let span = mapping_span(
                        procedure,
                        semantics
                            .value(value)
                            .expect("a stored value is retained")
                            .source,
                    );
                    let Some(file) = file_for_procedure(workspace, procedure) else {
                        collected.globally_incomplete = true;
                        continue;
                    };
                    let classified = classify_stored_value(
                        workspace,
                        adapter,
                        procedure,
                        value,
                        &predecessors,
                        &computed_targets,
                        file,
                        span,
                    );
                    collected.transient_resolver_budget |= classified.transient_resolver_budget;
                    collected.has_open_bound |= classified.has_open_bound;
                    collected
                        .stores
                        .entry((class, member))
                        .or_default()
                        .extend(classified.atoms);
                }
                SemanticEffect::MemoryLoad {
                    location, result, ..
                } => {
                    let location = semantics
                        .memory_location(location)
                        .expect("a memory-load location is retained");
                    let base = match location.kind {
                        MemoryLocationKind::Field { base, .. } => base,
                        // See the store path above: keyed properties are
                        // handled by their own runtime/value-flow carrier.
                        MemoryLocationKind::Property { .. } => continue,
                        _ => continue,
                    };
                    let Some(class) = enclosing_class
                        .clone()
                        .filter(|_| receiver_values.contains(&base))
                    else {
                        continue;
                    };
                    let Some(member) = adapter.accessed_member(
                        workspace,
                        procedure,
                        MemberAccessQuery::Load(location),
                    ) else {
                        continue;
                    };
                    let Some(file) = file_for_procedure(workspace, procedure) else {
                        collected.globally_incomplete = true;
                        continue;
                    };
                    let result = semantics.value(result).expect("a load result is retained");
                    let key = (class, member);
                    let site = SourceSite {
                        file,
                        span: mapping_span(procedure, result.source),
                        kind: SourceSiteKind::Unknown,
                    };
                    if collected
                        .loads
                        .get(&key)
                        .is_none_or(|existing| source_site_order(&site, existing).is_lt())
                    {
                        collected.loads.insert(key, site);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

pub(super) fn receiver_values(
    procedure: &ProcedureHandle,
) -> HashSet<crate::analyzer::semantic::ValueId> {
    let semantics = procedure.semantics();
    // This inventory helper has no program-point state. A mutable receiver
    // binding cannot certify that every read still names the entry object.
    // The local field refinement pass recovers proofs at individual accesses.
    let rebound = semantics
        .points()
        .iter()
        .flat_map(|point| &point.events)
        .filter_map(|event| match event.effect {
            SemanticEffect::Assignment { target, value } if target != value => Some(target),
            _ => None,
        })
        .collect::<HashSet<_>>();
    let mut values = semantics
        .values()
        .iter()
        .filter_map(|value| {
            (matches!(value.kind, SemanticValueKind::Receiver { .. })
                && !rebound.contains(&value.id))
            .then_some(value.id)
        })
        .collect::<HashSet<_>>();
    loop {
        let before = values.len();
        for point in semantics.points() {
            for event in &point.events {
                if let SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Receiver,
                    source,
                    target,
                } = event.effect
                    && values.contains(&source)
                {
                    values.insert(target);
                }
            }
        }
        if values.len() == before {
            return values;
        }
    }
}

fn value_predecessors(
    points: &[crate::analyzer::semantic::ProgramPoint],
) -> (
    HashMap<crate::analyzer::semantic::ValueId, Vec<crate::analyzer::semantic::ValueId>>,
    HashSet<crate::analyzer::semantic::ValueId>,
) {
    let mut predecessors: HashMap<_, Vec<_>> = HashMap::default();
    let mut computed_targets = HashSet::default();
    for point in points {
        for (index, event) in point.events.iter().enumerate() {
            if let SemanticEffect::ValueFlow { kind, target, .. } = event.effect
                && !kind.preserves_runtime_class()
            {
                computed_targets.insert(target);
            }
            let pair = match event.effect {
                SemanticEffect::Assignment { target, value }
                    if !point.assignment_has_transfer_marker(index) =>
                {
                    Some((target, value))
                }
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                } if kind.preserves_runtime_class() => Some((target, source)),
                _ => None,
            };
            if let Some((target, source)) = pair {
                let entries = predecessors.entry(target).or_default();
                if !entries.contains(&source) {
                    entries.push(source);
                }
            }
        }
    }
    (predecessors, computed_targets)
}

#[derive(Default)]
struct StoredValueClassification {
    atoms: Vec<FieldSlotAtom>,
    incomplete: bool,
    transient_resolver_budget: bool,
    has_open_bound: bool,
}

impl StoredValueClassification {
    fn observe_seed(
        &mut self,
        seed: ClassSeed,
        file: &ProjectFile,
        span: SourceSpan,
        kind: SourceSiteKind,
    ) {
        if matches!(seed, ClassSeed::NotApplicable) {
            self.incomplete = true;
            return;
        }
        let has_open_bound = class_seed_has_open_bound(&seed);
        self.has_open_bound |= has_open_bound;
        for atom in seed.into_atoms() {
            match atom {
                ClassAtom::Class(_) => self.atoms.push((
                    atom,
                    SourceSite {
                        file: file.clone(),
                        span,
                        kind,
                    },
                    has_open_bound,
                )),
                ClassAtom::Unknown(UnknownReason::OpenTypeBound) => self.atoms.push((
                    atom,
                    SourceSite {
                        file: file.clone(),
                        span,
                        kind: SourceSiteKind::Unknown,
                    },
                    false,
                )),
                ClassAtom::Unknown(reason) => {
                    self.incomplete = true;
                    self.transient_resolver_budget |=
                        matches!(reason, UnknownReason::SemanticBudget);
                }
            }
        }
    }

    fn finish(mut self, file: ProjectFile, span: SourceSpan) -> Self {
        if self.incomplete || self.atoms.is_empty() {
            self.atoms.push((
                ClassAtom::Unknown(UnknownReason::FieldSlotIncomplete),
                SourceSite {
                    file,
                    span,
                    kind: SourceSiteKind::Unknown,
                },
                false,
            ));
        }
        dedup_atoms(&mut self.atoms);
        self
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_stored_value(
    workspace: &WorkspaceAnalyzer,
    adapter: &dyn TypeFlowAdapter,
    procedure: &ProcedureHandle,
    value: crate::analyzer::semantic::ValueId,
    predecessors: &HashMap<
        crate::analyzer::semantic::ValueId,
        Vec<crate::analyzer::semantic::ValueId>,
    >,
    computed_targets: &HashSet<crate::analyzer::semantic::ValueId>,
    file: ProjectFile,
    span: SourceSpan,
) -> StoredValueClassification {
    let semantics = procedure.semantics();
    let mut pending = vec![value];
    let mut seen = HashSet::default();
    let mut classified = StoredValueClassification::default();
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            classified.incomplete = true;
            continue;
        }
        let row = semantics
            .value(value)
            .expect("a predecessor value is retained");
        if computed_targets.contains(&value) {
            classified.observe_seed(
                adapter.computed_class(workspace, procedure, row),
                &file,
                span,
                SourceSiteKind::Unknown,
            );
            // Values are stable binding identities, not SSA definitions.
            // Retain ordinary alternate definitions as well as this result.
            if let Some(alternatives) = predecessors.get(&value) {
                pending.extend(alternatives.iter().copied());
            }
            continue;
        }
        if let Some(call) = semantics
            .call_sites()
            .iter()
            .find(|call| call.result == Some(value) || call.normal_results.contains(&value))
        {
            let (seed, kind) = adapter
                .exact_call_result_class(workspace, procedure, call)
                .map_or_else(
                    || {
                        (
                            adapter.constructed_class(workspace, procedure, call),
                            SourceSiteKind::ConstructorCall,
                        )
                    },
                    |classes| (ClassSeed::Classes(classes), SourceSiteKind::ExactCallResult),
                );
            classified.observe_seed(seed, &file, span, kind);
            continue;
        }
        if let Some(allocation) = semantics
            .allocations()
            .iter()
            .find(|allocation| allocation.result == value)
        {
            classified.observe_seed(
                adapter.allocation_class(workspace, procedure, allocation),
                &file,
                span,
                SourceSiteKind::ContainerLiteral,
            );
            continue;
        }
        match &row.kind {
            SemanticValueKind::Constant
            | SemanticValueKind::ConstantString(_)
            | SemanticValueKind::Boolean(_) => {
                classified.observe_seed(
                    adapter.constant_class(workspace, procedure, row),
                    &file,
                    span,
                    SourceSiteKind::Literal,
                );
                continue;
            }
            SemanticValueKind::Parameter {
                ordinal,
                multiplicity,
                ..
            } => {
                if multiplicity.is_rest() {
                    classified.incomplete = true;
                } else {
                    classified.observe_seed(
                        adapter.declared_parameter_class(workspace, procedure, *ordinal),
                        &file,
                        span,
                        SourceSiteKind::DeclaredParameter,
                    );
                }
                continue;
            }
            SemanticValueKind::Local
            | SemanticValueKind::DefaultArgument { .. }
            | SemanticValueKind::Return
            | SemanticValueKind::Temporary
            | SemanticValueKind::Address
            | SemanticValueKind::Null
            | SemanticValueKind::UnsignedInteger(_)
            | SemanticValueKind::SignedInteger(_)
            | SemanticValueKind::FloatingPoint { .. }
            | SemanticValueKind::Exception
            | SemanticValueKind::Callable
            | SemanticValueKind::AwaitResult
            | SemanticValueKind::Receiver { .. }
            | SemanticValueKind::LanguageDefined(_) => {
                let seed = adapter.retained_value_class(workspace, procedure, row);
                if !matches!(seed, ClassSeed::NotApplicable) {
                    classified.observe_seed(seed, &file, span, SourceSiteKind::Unknown);
                    continue;
                }
            }
        }
        match predecessors.get(&value) {
            Some(sources) if !sources.is_empty() => pending.extend(sources.iter().copied()),
            _ => classified.incomplete = true,
        }
    }
    classified.finish(file, span)
}

fn file_for_procedure(
    workspace: &WorkspaceAnalyzer,
    procedure: &ProcedureHandle,
) -> Option<ProjectFile> {
    file_for_locator(workspace, procedure.semantics().locator())
}

pub(super) fn class_order(left: &ClassIdentity, right: &ClassIdentity) -> std::cmp::Ordering {
    match (left, right) {
        (ClassIdentity::Workspace(left), ClassIdentity::Workspace(right)) => left
            .fq_name_str()
            .cmp(right.fq_name_str())
            .then_with(|| left.source().rel_path().cmp(right.source().rel_path()))
            .then_with(|| left.declaration_id().cmp(&right.declaration_id())),
        (
            ClassIdentity::Workspace(_),
            ClassIdentity::External { .. } | ClassIdentity::Intrinsic { .. },
        ) => std::cmp::Ordering::Less,
        (
            ClassIdentity::External { .. } | ClassIdentity::Intrinsic { .. },
            ClassIdentity::Workspace(_),
        ) => std::cmp::Ordering::Greater,
        (ClassIdentity::External { .. }, ClassIdentity::Intrinsic { .. }) => {
            std::cmp::Ordering::Less
        }
        (ClassIdentity::Intrinsic { .. }, ClassIdentity::External { .. }) => {
            std::cmp::Ordering::Greater
        }
        (
            ClassIdentity::Intrinsic {
                qualified_name: left_name,
            },
            ClassIdentity::Intrinsic {
                qualified_name: right_name,
            },
        ) => left_name.cmp(right_name),
        (
            ClassIdentity::External {
                qualified_name: left_name,
                symbol_id: left_id,
            },
            ClassIdentity::External {
                qualified_name: right_name,
                symbol_id: right_id,
            },
        ) => left_name
            .cmp(right_name)
            .then_with(|| left_id.cmp(right_id)),
    }
}

fn classified_atom_order(
    (left, left_site, left_open_bound): &FieldSlotAtom,
    (right, right_site, right_open_bound): &FieldSlotAtom,
) -> std::cmp::Ordering {
    let atom_order = match (left, right) {
        (ClassAtom::Class(left), ClassAtom::Class(right)) => class_order(left, right),
        (ClassAtom::Class(_), ClassAtom::Unknown(_)) => std::cmp::Ordering::Less,
        (ClassAtom::Unknown(_), ClassAtom::Class(_)) => std::cmp::Ordering::Greater,
        (ClassAtom::Unknown(left), ClassAtom::Unknown(right)) => left
            .label()
            .cmp(right.label())
            .then_with(|| left.cmp(right)),
    };
    atom_order
        .then_with(|| source_site_order(left_site, right_site))
        .then_with(|| left_open_bound.cmp(right_open_bound))
}

fn atom_order(
    (left, left_site): &(ClassAtom, SourceSite),
    (right, right_site): &(ClassAtom, SourceSite),
) -> std::cmp::Ordering {
    let class_order = match (left, right) {
        (ClassAtom::Class(left), ClassAtom::Class(right)) => class_order(left, right),
        (ClassAtom::Class(_), ClassAtom::Unknown(_)) => std::cmp::Ordering::Less,
        (ClassAtom::Unknown(_), ClassAtom::Class(_)) => std::cmp::Ordering::Greater,
        (ClassAtom::Unknown(left), ClassAtom::Unknown(right)) => left
            .label()
            .cmp(right.label())
            .then_with(|| left.cmp(right)),
    };
    class_order.then_with(|| source_site_order(left_site, right_site))
}

fn source_site_order(left: &SourceSite, right: &SourceSite) -> std::cmp::Ordering {
    left.file
        .cmp(&right.file)
        .then_with(|| left.span.start_byte().cmp(&right.span.start_byte()))
        .then_with(|| left.span.end_byte().cmp(&right.span.end_byte()))
        .then_with(|| source_kind_label(left.kind).cmp(source_kind_label(right.kind)))
}

fn dedup_atoms(atoms: &mut Vec<FieldSlotAtom>) {
    atoms.sort_by(classified_atom_order);
    atoms.dedup();
}

fn dynamic_field_names_heap_bytes(names: &DynamicFieldNameSet) -> usize {
    match names {
        DynamicFieldNameSet::Exact(names) => names
            .capacity()
            .saturating_mul(std::mem::size_of::<Box<str>>())
            .saturating_add(names.iter().map(|name| name.len()).sum::<usize>()),
        DynamicFieldNameSet::Prefix(prefix) => prefix.len(),
        DynamicFieldNameSet::Any | DynamicFieldNameSet::None => 0,
    }
}

fn digest_dynamic_field_names(digest: &mut LengthDelimitedDigest, names: &DynamicFieldNameSet) {
    match names {
        DynamicFieldNameSet::Exact(names) => {
            digest.push(b"exact");
            for name in names {
                digest.push(name.as_bytes());
            }
        }
        DynamicFieldNameSet::Prefix(prefix) => {
            digest.push(b"prefix");
            digest.push(prefix.as_bytes());
        }
        DynamicFieldNameSet::Any => digest.push(b"any"),
        DynamicFieldNameSet::None => digest.push(b"none"),
    }
}

fn push_survey_effects(digest: &mut LengthDelimitedDigest, survey: &FieldStoreSurvey) {
    digest.push(&[u8::from(survey.unknown_members)]);
    for (rank, write) in survey.dynamic_effects.iter().enumerate() {
        digest.push(crate::path_utils::rel_path_string(&write.evidence.site.file).as_bytes());
        digest.push(&rank.to_le_bytes());
        digest.push(
            write
                .evidence
                .reason
                .as_ref()
                .map(ToString::to_string)
                .as_deref()
                .unwrap_or("bounded")
                .as_bytes(),
        );
        digest.push(source_kind_label(write.evidence.site.kind).as_bytes());
        digest.push(&[u8::from(write.evidence.reason.is_some())]);
        digest.push(&[u8::from(write.global)]);
        digest_dynamic_field_names(digest, &write.names);
        for class in &write.classes {
            digest.push(b"exact");
            push_class(digest, class);
        }
        for bound in &write.bounds {
            digest.push(b"bound");
            push_class(digest, bound);
        }
    }
}

fn digest_index(
    slots: &[FieldSlot],
    open_bound_class_sources: &HashSet<(usize, usize)>,
    survey: &FieldStoreSurvey,
    semantics: StableDigest,
) -> StableDigest {
    let mut digest = LengthDelimitedDigest::new(b"bifrost-type-flow-field-index-v2");
    digest.push(digest_slots(slots, open_bound_class_sources, semantics).as_bytes());
    push_survey_effects(&mut digest, survey);
    for (owner, member) in survey.ordered_stores() {
        match owner {
            Some(owner) => {
                digest.push(b"owned");
                push_class(&mut digest, owner);
            }
            None => digest.push(b"unowned"),
        }
        digest.push(member.as_bytes());
    }
    digest.finish()
}

fn digest_slots(
    slots: &[FieldSlot],
    open_bound_class_sources: &HashSet<(usize, usize)>,
    semantics: StableDigest,
) -> StableDigest {
    let mut digest = LengthDelimitedDigest::new(b"bifrost-type-flow-field-slots-v1");
    digest.push(semantics.as_bytes());
    for (slot_index, slot) in slots.iter().enumerate() {
        push_slot(&mut digest, slot, slot_index, open_bound_class_sources);
    }
    digest.finish()
}

fn push_slot(
    digest: &mut LengthDelimitedDigest,
    slot: &FieldSlot,
    slot_index: usize,
    open_bound_class_sources: &HashSet<(usize, usize)>,
) {
    push_class(digest, &slot.class);
    digest.push(slot.member.as_bytes());
    for (atom_index, (atom, site)) in slot.atoms.iter().enumerate() {
        match atom {
            ClassAtom::Class(class) => {
                digest.push(b"class");
                push_class(digest, class);
            }
            ClassAtom::Unknown(reason) => {
                digest.push(b"unknown");
                digest.push(reason.to_string().as_bytes());
            }
        }
        digest.push(site.file.rel_path().to_string_lossy().as_bytes());
        digest.push(&atom_index.to_le_bytes());
        digest.push(source_kind_label(site.kind).as_bytes());
        digest.push(&[u8::from(
            open_bound_class_sources.contains(&(slot_index, atom_index)),
        )]);
    }
}

/// Stable identity used by per-class field-slot reads and their replay.
pub fn field_slot_class_identity(class: &ClassIdentity) -> StableDigest {
    let mut digest = LengthDelimitedDigest::new(b"bifrost-field-slot-class-identity-v1");
    push_class(&mut digest, class);
    digest.finish()
}

fn push_class(digest: &mut LengthDelimitedDigest, class: &ClassIdentity) {
    match class {
        ClassIdentity::Workspace(unit) => {
            digest.push(b"workspace");
            digest.push(unit.fq_name_str().as_bytes());
            digest.push(unit.source().rel_path().to_string_lossy().as_bytes());
            digest.push(unit.declaration_id().as_str().as_bytes());
        }
        ClassIdentity::External {
            qualified_name,
            symbol_id,
        } => {
            digest.push(b"external");
            digest.push(qualified_name.as_bytes());
            digest.push(symbol_id.as_bytes());
        }
        ClassIdentity::Intrinsic { qualified_name } => {
            digest.push(b"intrinsic");
            digest.push(qualified_name.as_bytes());
        }
    }
}

/// A field slot's sources are the class-producing sites this index collects
/// from declarations and stores. A guard arm proves a class inside one root's
/// plan and never seeds a slot, which is why the persisted vocabulary does not
/// name it.
fn source_kind_label(kind: SourceSiteKind) -> &'static str {
    let label = match kind {
        SourceSiteKind::ConstructorCall => "constructor_call",
        SourceSiteKind::ExactAccessResult => "exact_access_result",
        SourceSiteKind::ExactCallResult => "exact_call_result",
        SourceSiteKind::Literal => "literal",
        SourceSiteKind::ContainerLiteral => "container_literal",
        SourceSiteKind::DeclaredParameter => "declared_parameter",
        SourceSiteKind::RootReceiver => "root_receiver",
        SourceSiteKind::Unknown => "unknown",
        SourceSiteKind::NarrowingGuard | SourceSiteKind::ConditionalNarrowingGuard => {
            panic!("a field-slot source is never a guard-proved class")
        }
    };
    debug_assert!(CLASS_SET_FIELD_SLOT_SOURCE_KINDS.contains(&label));
    label
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::{
        AllocationSite, ClassHierarchy, ClassSeed, DynamicFieldWrite, IcfgProvider,
        MemberAccessQuery, MemberLookup, SemanticCallSite, SemanticValue, TypeFlowAdapter,
        WorkspaceIcfgProvider, type_flow_adapter,
    };
    use crate::analyzer::{AnalyzerConfig, CodeUnit, CodeUnitType, Language};
    use crate::dataflow::SolverBudget;
    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use crate::type_flow::solve_type_flow_workspace;
    use crate::value_flow::ClosureLimits;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;

    #[test]
    #[hardwon(
        "5cbb54cd15c9: computed writes must retain independent identity predecessors without inheriting operand definitions"
    )]
    fn computed_definition_keeps_only_its_independent_identity_predecessors() {
        use crate::analyzer::semantic::{
            ProgramPoint, SemanticEvent, TransferKind, TransferOperation, ValueId,
            ValuePreservation, ValueTransfer,
        };
        let target = ValueId::new(0);
        let ordinary = ValueId::new(1);
        let operand = ValueId::new(2);
        let event = |effect| SemanticEvent::new(effect, Default::default(), Default::default());
        let point = ProgramPoint {
            id: Default::default(),
            block: Default::default(),
            source: Default::default(),
            evidence: Default::default(),
            events: vec![
                event(SemanticEffect::Assignment {
                    target,
                    value: ordinary,
                }),
                event(SemanticEffect::Assignment {
                    target,
                    value: operand,
                }),
                event(SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Transfer(ValueTransfer {
                        kind: TransferKind::Conversion {
                            preservation: ValuePreservation::Changing,
                        },
                        operation: TransferOperation::None,
                    }),
                    source: operand,
                    target,
                }),
            ]
            .into_boxed_slice(),
        };
        let (predecessors, computed) = value_predecessors(&[point]);
        assert_eq!(predecessors[&target], vec![ordinary]);
        assert_eq!(computed, HashSet::from_iter([target]));
    }

    #[test]
    fn field_slot_digest_includes_the_exact_workspace_declaration() {
        let root = if cfg!(windows) {
            std::path::PathBuf::from(r"C:\field-slot-digest")
        } else {
            std::path::PathBuf::from("/field-slot-digest")
        };
        let file = ProjectFile::new(root, "app.py");
        let first = CodeUnit::with_signature(
            file.clone(),
            CodeUnitType::Class,
            "app",
            "Same",
            None,
            false,
        );
        let second = CodeUnit::with_signature(
            file,
            CodeUnitType::Class,
            "app",
            "Same",
            Some("distinct structured declaration".to_string()),
            false,
        );
        assert_eq!(first.fq_name(), second.fq_name());
        assert_ne!(first.declaration_id(), second.declaration_id());

        let digest = |unit| {
            let mut digest = LengthDelimitedDigest::new(b"field-slot-class-digest-test");
            push_class(&mut digest, &ClassIdentity::Workspace(unit));
            digest.finish()
        };
        assert_ne!(digest(first), digest(second));
    }

    #[test]
    fn open_bound_field_seed_retains_class_and_typed_remainder() {
        let root = if cfg!(windows) {
            std::path::PathBuf::from(r"C:\field-slot-open-bound")
        } else {
            std::path::PathBuf::from("/field-slot-open-bound")
        };
        let file = ProjectFile::new(root, "app.py");
        let class = ClassIdentity::External {
            qualified_name: "pkg.Widget".into(),
            symbol_id: "class-widget".into(),
        };
        let span = SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1))
            .expect("fixture span is valid");
        let mut classification = StoredValueClassification::default();

        classification.observe_seed(
            ClassSeed::ClassWithOpenBound(class.clone()),
            &file,
            span,
            SourceSiteKind::ConstructorCall,
        );
        let classification = classification.finish(file, span);

        assert!(
            classification
                .atoms
                .iter()
                .any(|(atom, _, _)| { atom == &ClassAtom::Class(class.clone()) })
        );
        assert!(classification.atoms.iter().any(|(atom, site, _)| {
            atom == &ClassAtom::Unknown(UnknownReason::OpenTypeBound)
                && site.kind == SourceSiteKind::Unknown
        }));
        assert!(!classification.atoms.iter().any(|(atom, _, _)| {
            atom == &ClassAtom::Unknown(UnknownReason::FieldSlotIncomplete)
        }));
    }

    #[test]
    #[hardwon("#21304: activation states and status payloads shared field-slot identities")]
    fn semantic_model_input_digest_separates_activation_states() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            ActiveSemanticModelSnapshot, PendingSemanticPackAcquisition,
            ResolvedActiveSemanticModels, SemanticModelActivationRead,
            SemanticModelOverlayBudgetExceeded, SemanticModelOverlayStatus as Status,
            SemanticModelWarmStage as Stage,
        };
        let snapshot = ActiveSemanticModelSnapshot::for_test_with_active_models_only(Arc::new(
            ResolvedActiveSemanticModels::default(),
        ));
        let with_overlay = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::new(
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::overlay(
                vec![],
                vec![],
            ),
        ));
        let activation = |snapshot, status| {
            SemanticModelInput::Activation(SemanticModelActivationRead::for_test(snapshot, status))
        };
        let pending = |stage| Status::Pending {
            stage,
            pending_acquisitions: vec![],
            shipped_pack_acquisition: None,
        };
        let unavailable = |reason: &str| Status::Unavailable {
            reason: reason.into(),
            budget: None,
        };
        let inputs = vec![
            SemanticModelInput::ModelFree,
            activation(None, Status::NoModels),
            activation(Some(snapshot.clone()), Status::NoModels),
            activation(Some(snapshot.clone()), Status::Ready),
            activation(Some(with_overlay), Status::Ready),
            activation(None, pending(Stage::AcquisitionPending)),
            activation(Some(snapshot.clone()), pending(Stage::AcquisitionPending)),
            activation(
                None,
                Status::Partial {
                    reasons: vec!["one".into()],
                },
            ),
            activation(
                Some(snapshot.clone()),
                Status::Partial {
                    reasons: vec!["one".into()],
                },
            ),
            activation(None, unavailable("one")),
            activation(Some(snapshot.clone()), unavailable("one")),
            activation(None, unavailable("two")),
            activation(None, pending(Stage::SelectedNotPublished)),
            activation(
                None,
                Status::Pending {
                    stage: Stage::AcquisitionPending,
                    pending_acquisitions: vec![PendingSemanticPackAcquisition {
                        ecosystem: "python".into(),
                        dependency_id: "a".into(),
                    }],
                    shipped_pack_acquisition: None,
                },
            ),
            activation(
                None,
                Status::Partial {
                    reasons: vec!["two".into()],
                },
            ),
            activation(
                None,
                Status::Unavailable {
                    reason: "one".into(),
                    budget: Some(SemanticModelOverlayBudgetExceeded {
                        loaded_records: 1,
                        models_retained_bytes: 2,
                        overlay_working_bytes: 3,
                        combined_budget_bytes: 4,
                    }),
                },
            ),
        ];
        let digests: Vec<_> = inputs
            .iter()
            .map(active_semantic_model_pack_digest)
            .collect();
        for (i, input) in inputs.iter().enumerate() {
            assert_eq!(digests[i], active_semantic_model_pack_digest(input));
            assert_ne!(
                digests[i],
                StableDigest::sha256(b"bifrost-class-set-field-slots:no-active-packs:v1")
            );
            assert_ne!(
                digests[i],
                StableDigest::sha256(snapshot.active_models().active_model_set_hash().as_bytes())
            );
            for other in &digests[..i] {
                assert_ne!(&digests[i], other);
            }
        }
    }

    #[test]
    #[hardwon(
        "#21304: field-slot memory and durable keys reused a model-free index for incomplete activation"
    )]
    fn field_slot_acquisition_isolates_activation_inputs() {
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            ActiveSemanticModelSnapshot, SemanticModelActivationRead,
            SemanticModelOverlayStatus as Status, SemanticModelWarmStage as Stage,
        };
        let project = field_slot_project();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let cache = FieldSlotIndexCache::default();
        let acquire_input = |workspace: &WorkspaceAnalyzer,
                             cache: &FieldSlotIndexCache,
                             input: SemanticModelInput| {
            FieldSlotIndex::acquire(
                workspace,
                adapter,
                WorkspaceIcfgProvider::new(workspace).behavior_identity(),
                input,
                cache,
                ValueFlowCache::default(),
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap()
        };
        let base = acquire_input(&workspace, &cache, SemanticModelInput::ModelFree);
        assert_eq!(base.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(base.published);
        assert_eq!(base.index.admission, FieldSlotAdmission::Durable);
        assert!(base.index.slots().iter().any(
            |slot| slot.class.qualified_name() == "app.Box" && slot.member.as_ref() == "value"
        ));
        assert_eq!(
            acquire_input(&workspace, &cache, SemanticModelInput::ModelFree).kind,
            FieldSlotIndexAcquisitionKind::MemoryHit
        );
        let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::new(
            brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::overlay(
                vec![],
                vec![],
            ),
        ));
        let ready = SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
            Some(snapshot),
            Status::Ready,
        ));
        let ready_first = acquire_input(&workspace, &cache, ready.clone());
        assert_eq!(ready_first.kind, FieldSlotIndexAcquisitionKind::Built);
        assert_eq!(
            acquire_input(&workspace, &cache, ready).kind,
            FieldSlotIndexAcquisitionKind::MemoryHit
        );
        let inputs = [
            SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
                None,
                Status::Pending {
                    stage: Stage::SelectedNotPublished,
                    pending_acquisitions: vec![],
                    shipped_pack_acquisition: None,
                },
            )),
            SemanticModelInput::Activation(SemanticModelActivationRead::for_test(
                None,
                Status::Unavailable {
                    reason: "failed".into(),
                    budget: None,
                },
            )),
        ];
        for input in &inputs {
            let (observed, observed_receipt) =
                crate::analyzer::i_analyzer::QueryReadReceipt::capture(
                    workspace.analyzer(),
                    || acquire_input(&workspace, &cache, input.clone()),
                );
            let (cold, cold_receipt) = crate::analyzer::i_analyzer::QueryReadReceipt::capture(
                workspace.analyzer(),
                || acquire_input(&workspace, &FieldSlotIndexCache::default(), input.clone()),
            );
            assert_eq!(observed_receipt.channels(), cold_receipt.channels());
            assert!(!observed_receipt.incomplete_reasons().is_empty());
            assert_eq!(
                observed_receipt.incomplete_reasons(),
                cold_receipt.incomplete_reasons()
            );
            assert_eq!(observed.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(cold.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(observed.index.digest(), cold.index.digest());
            assert_eq!(observed.index.slots(), cold.index.slots());
            assert_eq!(observed.index.admission, FieldSlotAdmission::RequestOnly);
            assert_eq!(observed.index.admission, cold.index.admission);
            let slot = observed
                .index
                .slots()
                .iter()
                .find(|slot| {
                    slot.class.qualified_name() == "app.Box" && slot.member.as_ref() == "value"
                })
                .expect("Box.value was surveyed");
            assert!(
                slot.atoms.iter().any(
                    |(atom, _)| *atom == ClassAtom::Unknown(UnknownReason::FieldSlotIncomplete)
                )
            );
        }
        drop(workspace);
        let reopened =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        crate::test_support::ensure_test_semantic_ir(&reopened);
        assert_eq!(
            acquire_input(
                &reopened,
                &FieldSlotIndexCache::default(),
                SemanticModelInput::ModelFree
            )
            .kind,
            FieldSlotIndexAcquisitionKind::PersistentHit
        );
        for input in inputs {
            let (observed, observed_receipt) =
                crate::analyzer::i_analyzer::QueryReadReceipt::capture(reopened.analyzer(), || {
                    acquire_input(&reopened, &FieldSlotIndexCache::default(), input.clone())
                });
            let (cold, cold_receipt) =
                crate::analyzer::i_analyzer::QueryReadReceipt::capture(reopened.analyzer(), || {
                    acquire_input(&reopened, &FieldSlotIndexCache::default(), input.clone())
                });
            assert_eq!(observed.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(cold.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(observed.index.digest(), cold.index.digest());
            assert_eq!(observed.index.slots(), cold.index.slots());
            assert_eq!(observed.index.admission, FieldSlotAdmission::RequestOnly);
            assert_eq!(observed.index.admission, cold.index.admission);
            assert_eq!(observed_receipt.channels(), cold_receipt.channels());
            assert!(!observed_receipt.incomplete_reasons().is_empty());
            assert_eq!(
                observed_receipt.incomplete_reasons(),
                cold_receipt.incomplete_reasons()
            );
            let slot = observed
                .index
                .slots()
                .iter()
                .find(|slot| {
                    slot.class.qualified_name() == "app.Box" && slot.member.as_ref() == "value"
                })
                .expect("reopened Box.value was surveyed");
            assert!(
                slot.atoms.iter().any(
                    |(atom, _)| *atom == ClassAtom::Unknown(UnknownReason::FieldSlotIncomplete)
                )
            );
        }
    }

    #[test]
    #[hardwon(
        "#21304: model-view memoization lost incomplete activation across field-slot acquisitions"
    )]
    fn field_slot_model_view_transitions_match_fresh_analyzers() {
        use crate::analyzer::QueryReadIncomplete;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            ActiveSemanticModelSnapshot, SemanticModelActivationRead,
            SemanticModelOverlayStatus as Status, SemanticModelWarmStage as Stage,
        };
        use brokk_bifrost_core::analyzer::memo_attribution::ReadChannels;

        struct Observation {
            acquired: FieldSlotIndexAcquisition,
            incomplete: Vec<QueryReadIncomplete>,
            channels: ReadChannels,
        }
        fn observe(
            workspace: &WorkspaceAnalyzer,
            cache: &FieldSlotIndexCache,
            input: SemanticModelInput,
        ) -> Observation {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
            let (acquired, receipt) = crate::analyzer::i_analyzer::QueryReadReceipt::capture(
                workspace.analyzer(),
                || {
                    FieldSlotIndex::acquire(
                        workspace,
                        type_flow_adapter(Language::Python).unwrap(),
                        WorkspaceIcfgProvider::new(workspace).behavior_identity(),
                        input,
                        cache,
                        ValueFlowCache::default(),
                        &mut SemanticBudget::default(),
                        &crate::analyzer::semantic::CancellationToken::new(),
                    )
                    .unwrap()
                },
            );
            Observation {
                acquired,
                incomplete: scope.captured_read_incompleteness(),
                channels: receipt.channels(),
            }
        }
        fn box_value(observation: &Observation) -> &FieldSlot {
            observation
                .acquired
                .index
                .slots()
                .iter()
                .find(|slot| {
                    slot.class.qualified_name() == "app.Box" && slot.member.as_ref() == "value"
                })
                .expect("Box.value was actually surveyed")
        }
        #[derive(Debug, PartialEq, Eq)]
        enum ComparableAtom {
            Class(StableDigest),
            Unknown(UnknownReason),
        }
        fn box_atoms(
            observation: &Observation,
        ) -> Vec<(
            ComparableAtom,
            SourceSpan,
            SourceSiteKind,
            std::path::PathBuf,
        )> {
            box_value(observation)
                .atoms
                .iter()
                .map(|(atom, site)| {
                    let atom = match atom {
                        ClassAtom::Class(class) => {
                            ComparableAtom::Class(field_slot_class_identity(class))
                        }
                        ClassAtom::Unknown(reason) => ComparableAtom::Unknown(reason.clone()),
                    };
                    (
                        atom,
                        site.span,
                        site.kind,
                        site.file.rel_path().to_path_buf(),
                    )
                })
                .collect()
        }
        fn assert_same_incomplete(actual: &Observation, expected: &Observation) {
            assert_eq!(actual.acquired.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(expected.acquired.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(
                actual.acquired.index.admission,
                FieldSlotAdmission::RequestOnly
            );
            assert_eq!(
                actual.acquired.index.admission,
                expected.acquired.index.admission
            );
            assert_eq!(
                actual.acquired.index.digest(),
                expected.acquired.index.digest()
            );
            assert_eq!(box_atoms(actual), box_atoms(expected));
            assert!(
                box_value(actual).atoms.iter().any(
                    |(atom, _)| *atom == ClassAtom::Unknown(UnknownReason::FieldSlotIncomplete)
                )
            );
            assert!(!actual.incomplete.is_empty());
            assert_eq!(actual.incomplete, expected.incomplete);
            assert_eq!(actual.channels, expected.channels);
        }
        fn activation(
            snapshot: Option<Arc<ActiveSemanticModelSnapshot>>,
            status: Status,
        ) -> SemanticModelInput {
            SemanticModelInput::Activation(SemanticModelActivationRead::for_test(snapshot, status))
        }
        fn pending(snapshot: Option<Arc<ActiveSemanticModelSnapshot>>) -> SemanticModelInput {
            activation(
                snapshot,
                Status::Pending {
                    stage: Stage::SelectedNotPublished,
                    pending_acquisitions: vec![],
                    shipped_pack_acquisition: None,
                },
            )
        }
        fn failed(snapshot: Option<Arc<ActiveSemanticModelSnapshot>>) -> SemanticModelInput {
            activation(
                snapshot,
                Status::Unavailable {
                    reason: "failed".into(),
                    budget: None,
                },
            )
        }
        let project = field_slot_project();
        let workspace = |project: &BuiltInlineTestProject| {
            let workspace = WorkspaceAnalyzer::build_persisted(
                project.project_dyn(),
                AnalyzerConfig::default(),
            )
            .unwrap();
            crate::test_support::ensure_test_semantic_ir(&workspace);
            workspace
        };
        let fresh_project = field_slot_project();
        let fresh_workspace = workspace(&fresh_project);
        let fresh_failed = observe(
            &fresh_workspace,
            &FieldSlotIndexCache::default(),
            failed(None),
        );
        let sequential = workspace(&project);
        let model_free = observe(
            &sequential,
            &FieldSlotIndexCache::default(),
            SemanticModelInput::ModelFree,
        );
        assert_eq!(
            model_free.acquired.index.admission,
            FieldSlotAdmission::Durable
        );
        let _pending = observe(&sequential, &FieldSlotIndexCache::default(), pending(None));
        let after_pending = observe(&sequential, &FieldSlotIndexCache::default(), failed(None));
        assert_same_incomplete(&after_pending, &fresh_failed);

        let isolated_project = field_slot_project();
        let isolated = workspace(&isolated_project);
        let _pending = observe(&isolated, &FieldSlotIndexCache::default(), pending(None));
        let failed_after_pending =
            observe(&isolated, &FieldSlotIndexCache::default(), failed(None));
        assert_same_incomplete(&failed_after_pending, &fresh_failed);

        for incomplete in [
            pending as fn(Option<Arc<ActiveSemanticModelSnapshot>>) -> SemanticModelInput,
            failed as fn(Option<Arc<ActiveSemanticModelSnapshot>>) -> SemanticModelInput,
        ] {
            let primed_project = field_slot_project();
            let primed = workspace(&primed_project);
            let snapshot = ActiveSemanticModelSnapshot::for_test_with_overlay(Arc::new(
                brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::overlay(
                    vec![],
                    vec![],
                ),
            ));
            let ready = activation(Some(snapshot.clone()), Status::Ready);
            let cache = FieldSlotIndexCache::default();
            let first = observe(&primed, &cache, ready.clone());
            assert_eq!(first.acquired.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(first.acquired.index.admission, FieldSlotAdmission::Durable);
            let repeated = observe(&primed, &cache, ready);
            assert_eq!(
                repeated.acquired.kind,
                FieldSlotIndexAcquisitionKind::MemoryHit
            );
            let input = incomplete(Some(snapshot));
            let shared = observe(&primed, &cache, input.clone());
            let cold_project = field_slot_project();
            let cold_workspace = workspace(&cold_project);
            let cold = observe(&cold_workspace, &FieldSlotIndexCache::default(), input);
            assert_eq!(shared.acquired.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(cold.acquired.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(shared.acquired.index.digest(), cold.acquired.index.digest());
            assert_eq!(box_atoms(&shared), box_atoms(&cold));
            assert_eq!(
                shared.acquired.index.admission,
                cold.acquired.index.admission
            );
            assert_eq!(shared.incomplete, cold.incomplete);
            assert_eq!(shared.channels, cold.channels);
            assert!(!Arc::ptr_eq(&shared.acquired.index, &first.acquired.index));
            let no_overlay = ActiveSemanticModelSnapshot::for_test_with_active_models_only(
                Arc::new(crate::analyzer::semantic_model::ResolvedActiveSemanticModels::default()),
            );
            let input = incomplete(Some(no_overlay));
            let shared = observe(&primed, &cache, input.clone());
            let cold_project = field_slot_project();
            let cold_workspace = workspace(&cold_project);
            let cold = observe(&cold_workspace, &FieldSlotIndexCache::default(), input);
            assert_same_incomplete(&shared, &cold);
        }
    }

    fn field_slot_project() -> BuiltInlineTestProject {
        InlineTestProject::with_language(Language::Python)
            .with_git()
            .file(
                "app.py",
                concat!(
                    "class Stored:\n",
                    "    pass\n",
                    "\n",
                    "class Box:\n",
                    "    def update(self):\n",
                    "        self.value = Stored()\n",
                    "        return self.value\n",
                ),
            )
            .build()
    }

    fn acquire(
        workspace: &WorkspaceAnalyzer,
        adapter: &dyn TypeFlowAdapter,
        cache: &FieldSlotIndexCache,
        budget: &mut SemanticBudget,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<FieldSlotIndexAcquisition, TypeFlowPlanError> {
        crate::test_support::ensure_test_semantic_ir(workspace);
        FieldSlotIndex::acquire(
            workspace,
            adapter,
            WorkspaceIcfgProvider::new(workspace).behavior_identity(),
            SemanticModelInput::ModelFree,
            cache,
            ValueFlowCache::default(),
            budget,
            cancellation,
        )
    }

    fn artifact_census(index: &FieldSlotIndex) -> crate::analyzer::semantic::SemanticWork {
        index.persistent_artifacts.iter().fold(
            crate::analyzer::semantic::SemanticWork::default(),
            |work, artifact| work.conservative_add(artifact.work),
        )
    }

    fn cache_file_with_suffix(path: &Path, suffix: &str) -> std::path::PathBuf {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        name.into()
    }

    fn copy_persisted_store(source_root: &Path, destination_root: &Path) {
        let source = brokk_bifrost_core::gitblob::cache_db_path(source_root);
        let destination = brokk_bifrost_core::gitblob::cache_db_path(destination_root);
        std::fs::create_dir_all(
            destination
                .parent()
                .expect("a cache database has a parent directory"),
        )
        .expect("create destination cache directory");
        for suffix in ["", "-wal", "-shm"] {
            let from = cache_file_with_suffix(&source, suffix);
            if !from.exists() {
                continue;
            }
            std::fs::copy(&from, cache_file_with_suffix(&destination, suffix))
                .expect("copy exact persisted store component");
        }
    }

    fn wait_for_field_slot_follower(cache: &FieldSlotIndexCache) {
        brokk_bifrost_core::test_support::wait_for_nonzero_count(
            || cache.complete.waiting_count_for_test(),
            "same-key field-slot follower never entered the flight",
        );
    }

    struct BlockingTypeFlowAdapter {
        inner: &'static dyn TypeFlowAdapter,
        semantics: crate::analyzer::semantic::AdapterSemanticsVersion,
        constructed_seed: Option<ClassSeed>,
        constructed_queries: AtomicUsize,
        mark_execution_dependent: AtomicBool,
        block_hierarchy: bool,
        entered: Barrier,
        release: Barrier,
        blocked: AtomicBool,
        descriptor_calls: std::sync::Mutex<HashMap<FieldSlotKey, usize>>,
        hierarchy_calls: std::sync::Mutex<HashMap<ClassIdentity, usize>>,
        body_calls: std::sync::Mutex<HashMap<FieldSlotKey, usize>>,
    }

    impl BlockingTypeFlowAdapter {
        fn python() -> Self {
            let inner =
                type_flow_adapter(Language::Python).expect("Python has a type-flow adapter");
            Self {
                inner,
                semantics: inner.semantics_version(),
                constructed_seed: None,
                constructed_queries: AtomicUsize::new(0),
                mark_execution_dependent: AtomicBool::new(false),
                block_hierarchy: true,
                entered: Barrier::new(2),
                release: Barrier::new(2),
                blocked: AtomicBool::new(false),
                descriptor_calls: Default::default(),
                hierarchy_calls: Default::default(),
                body_calls: Default::default(),
            }
        }

        fn wait_until_blocked(&self) {
            self.entered.wait();
        }

        fn release(&self) {
            self.release.wait();
        }

        fn with_semantics(
            mut self,
            semantics: crate::analyzer::semantic::AdapterSemanticsVersion,
        ) -> Self {
            self.semantics = semantics;
            self
        }

        fn with_constructed_seed(mut self, seed: ClassSeed) -> Self {
            self.constructed_seed = Some(seed);
            self
        }

        fn without_hierarchy_block(mut self) -> Self {
            self.block_hierarchy = false;
            self
        }
    }

    impl TypeFlowAdapter for BlockingTypeFlowAdapter {
        fn language(&self) -> Language {
            self.inner.language()
        }

        fn semantics_version(&self) -> crate::analyzer::semantic::AdapterSemanticsVersion {
            self.semantics.clone()
        }

        fn constructed_class(
            &self,
            workspace: &WorkspaceAnalyzer,
            procedure: &ProcedureHandle,
            call: &SemanticCallSite,
        ) -> ClassSeed {
            self.constructed_queries.fetch_add(1, Ordering::Relaxed);
            if self.mark_execution_dependent.load(Ordering::Relaxed) {
                brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(
                    workspace.analyzer(),
                );
            }
            self.constructed_seed
                .clone()
                .unwrap_or_else(|| self.inner.constructed_class(workspace, procedure, call))
        }

        fn constant_class(
            &self,
            workspace: &WorkspaceAnalyzer,
            procedure: &ProcedureHandle,
            value: &SemanticValue,
        ) -> ClassSeed {
            self.inner.constant_class(workspace, procedure, value)
        }

        fn allocation_class(
            &self,
            workspace: &WorkspaceAnalyzer,
            procedure: &ProcedureHandle,
            allocation: &AllocationSite,
        ) -> ClassSeed {
            self.inner
                .allocation_class(workspace, procedure, allocation)
        }

        fn declared_parameter_class(
            &self,
            workspace: &WorkspaceAnalyzer,
            procedure: &ProcedureHandle,
            ordinal: u32,
        ) -> ClassSeed {
            self.inner
                .declared_parameter_class(workspace, procedure, ordinal)
        }

        fn accessed_member(
            &self,
            workspace: &WorkspaceAnalyzer,
            procedure: &ProcedureHandle,
            site: MemberAccessQuery<'_>,
        ) -> Option<Box<str>> {
            self.inner.accessed_member(workspace, procedure, site)
        }

        fn member_lookup(
            &self,
            workspace: &WorkspaceAnalyzer,
            kind: MemberAccessKind,
            class: &ClassIdentity,
            member: &str,
        ) -> MemberLookup {
            self.inner.member_lookup(workspace, kind, class, member)
        }

        fn member_lookup_for_receiver(
            &self,
            workspace: &WorkspaceAnalyzer,
            query: MemberReceiverQuery<'_>,
        ) -> MemberLookup {
            self.inner.member_lookup_for_receiver(workspace, query)
        }

        fn enclosing_class(
            &self,
            workspace: &WorkspaceAnalyzer,
            procedure: &ProcedureHandle,
        ) -> Option<ClassIdentity> {
            self.inner.enclosing_class(workspace, procedure)
        }

        fn class_hierarchy(
            &self,
            workspace: &WorkspaceAnalyzer,
            class: &ClassIdentity,
        ) -> ClassHierarchy {
            *self
                .hierarchy_calls
                .lock()
                .unwrap()
                .entry(class.clone())
                .or_default() += 1;
            if self.block_hierarchy && !self.blocked.swap(true, Ordering::AcqRel) {
                self.entered.wait();
                self.release.wait();
            }
            self.inner.class_hierarchy(workspace, class)
        }

        fn class_body_member_binding(
            &self,
            workspace: &WorkspaceAnalyzer,
            class: &ClassIdentity,
            member: &str,
        ) -> ClassBodyMemberBinding {
            *self
                .body_calls
                .lock()
                .unwrap()
                .entry((class.clone(), member.into()))
                .or_default() += 1;
            self.inner
                .class_body_member_binding(workspace, class, member)
        }

        fn field_access_may_use_descriptor(
            &self,
            workspace: &WorkspaceAnalyzer,
            class: &ClassIdentity,
            member: &str,
        ) -> bool {
            *self
                .descriptor_calls
                .lock()
                .unwrap()
                .entry((class.clone(), member.into()))
                .or_default() += 1;
            self.inner
                .field_access_may_use_descriptor(workspace, class, member)
        }

        fn dynamic_field_writes(
            &self,
            workspace: &WorkspaceAnalyzer,
            procedure: &ProcedureHandle,
        ) -> Vec<DynamicFieldWrite> {
            self.inner.dynamic_field_writes(workspace, procedure)
        }
    }

    #[test]
    #[hardwon(
        "#5113: field-slot prepass retained every file artifact through dynamic-write handles"
    )]
    fn field_slot_collection_does_not_pin_artifacts() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "first.py",
                "class First:\n    def write(self, name):\n        setattr(self, name, 1)\n",
            )
            .file(
                "second.py",
                "class Second:\n    def write(self, name):\n        setattr(self, name, 2)\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(0),
            ..AnalyzerConfig::default()
        });
        let adapter = BlockingTypeFlowAdapter::python().without_hierarchy_block();
        let cancellation = crate::analyzer::semantic::CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut collected = CollectedSlots::default();
        let mut allocations = Vec::new();
        for name in ["first.py", "second.py"] {
            let outcome = workspace
                .materialize_program_semantics(
                    &project.file(name),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let artifact = outcome.available_value().unwrap();
            allocations.push(Arc::downgrade(artifact));
            for procedure in artifact.procedures() {
                collect_procedure(
                    &workspace,
                    &adapter,
                    &artifact.procedure_handle(procedure.id()).unwrap(),
                    &mut collected,
                    &cancellation,
                )
                .unwrap();
            }
        }
        assert_eq!(collected.dynamic_writes.len(), 2);
        // Drop the shared cache owner, leaving the prepass result alive. Neither
        // its cross-file write identities nor its field facts may pin an artifact.
        drop(workspace);
        assert!(
            allocations
                .iter()
                .all(|artifact| artifact.upgrade().is_none())
        );
        assert_ne!(
            collected.dynamic_writes[0].procedure,
            collected.dynamic_writes[1].procedure
        );
    }

    #[test]
    fn dynamic_write_survey_keeps_truncated_callers_open_without_seeding_them() {
        let mut source = String::from(
            "class Value:\n    pass\ndef write(target, name):\n    setattr(target, name, 1)\ndef caller():\n    write(Value(), 'extra')\n",
        );
        // Exceed the production survey's 128-procedure closure limit. Each
        // distinct reachable callee is necessary to exercise that boundary.
        for index in 0..130 {
            source.push_str(&format!("    leaf{index}()\n"));
        }
        for index in 0..130 {
            source.push_str(&format!("def leaf{index}():\n    pass\n"));
        }
        // A refused reverse depth opens only that write without surveying roots.
        let mut chain = String::from(
            "class Value:\n    pass\ndef write(target, name):\n    setattr(target, name, 1)\ndef caller():\n    link0(Value(), 'extra')\n",
        );
        for index in 0..130 {
            chain.push_str(&format!(
                "def link{index}(target, name):\n    link{}(target, name)\n",
                index + 1,
            ));
        }
        chain.push_str("def link130(target, name):\n    write(target, name)\n");
        for (case, source) in [source, chain].into_iter().enumerate() {
            let project = InlineTestProject::with_language(Language::Python)
                .file("app.py", &source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            crate::test_support::ensure_test_semantic_ir(&workspace);
            let adapter = BlockingTypeFlowAdapter::python().without_hierarchy_block();
            let cancellation = crate::analyzer::semantic::CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("app.py"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let procedures = artifact
                .procedures()
                .iter()
                .map(|procedure| artifact.procedure_handle(procedure.id()).unwrap())
                .collect::<Vec<_>>();
            let mut collected = CollectedSlots::default();
            for procedure in &procedures {
                collect_procedure(
                    &workspace,
                    &adapter,
                    procedure,
                    &mut collected,
                    &cancellation,
                )
                .unwrap();
            }
            assert_eq!(collected.dynamic_writes.len(), 1);
            let mut slots = FieldSlotIndex::finish(
                &workspace,
                &AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer()),
                &adapter,
                collected.clone(),
                &mut FinishCache::default(),
                &cancellation,
            )
            .unwrap();
            slots.store_survey.dynamic_effects = collected
                .dynamic_writes
                .iter()
                .map(|write| {
                    ScopedDynamicWrite::open(
                        write.site.clone(),
                        write.names.clone(),
                        UnknownReason::UnmodeledLoad,
                    )
                })
                .collect();
            let caller = procedures
                .iter()
                .find(|procedure| {
                    procedure
                        .semantics()
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("caller")
                })
                .unwrap();
            adapter.constructed_queries.store(0, Ordering::Relaxed);
            let effects = super::super::dynamic_stores::survey(
                &workspace,
                &adapter,
                &slots,
                std::slice::from_ref(caller),
                &collected.dynamic_writes,
                ValueFlowCache::default(),
                &mut budget,
                &mut SolverBudget::default(),
                &cancellation,
            )
            .unwrap();
            assert_eq!(
                effects[0].evidence.reason,
                Some(if case == 0 {
                    UnknownReason::Truncated
                } else {
                    UnknownReason::UnmodeledLoad
                }),
                "{effects:?}"
            );
            assert!(
                effects[0].classes.is_empty(),
                "a truncated caller cannot bound the write: {effects:?}"
            );
            assert_eq!(
                adapter.constructed_queries.load(Ordering::Relaxed),
                0,
                "class seeding cannot repair a discovery the survey already rejects"
            );
        }
    }

    #[test]
    fn member_store_survey_survives_memory_and_persistent_replay() {
        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file(
                "app.py",
                concat!(
                    "class Base:\n",
                    "    def assign(self):\n",
                    "        self.item = 1\n",
                    "class Child(Base):\n",
                    "    def assign_child(self):\n",
                    "        self.child_item = 1\n",
                    "def attach(target):\n",
                    "    target.extra = 1\n",
                    "    target.item = 1\n",
                ),
            )
            .build();
        let adapter = type_flow_adapter(Language::Python).expect("Python adapter");
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace");
        let class = |name: &str| {
            ClassIdentity::Workspace(
                workspace
                    .analyzer()
                    .get_definitions(name)
                    .into_iter()
                    .next()
                    .expect("fixture class"),
            )
        };
        let base = class("app.Base");
        let child = class("app.Child");
        let cache = FieldSlotIndexCache::default();
        let cold = acquire(
            &workspace,
            adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("cold survey");
        assert_eq!(cold.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(cold.published);
        let memory = acquire(
            &workspace,
            adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("memory survey");
        assert_eq!(memory.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        let persisted = acquire(
            &workspace,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("persistent survey");
        assert_eq!(persisted.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        for index in [&cold.index, &memory.index, &persisted.index] {
            assert_eq!(index.digest(), cold.index.digest());
            assert_eq!(index.store_survey, cold.index.store_survey);
            assert_eq!(
                index.member_store_evidence(&workspace, adapter, &base, "item"),
                MemberStoreEvidence::Stored
            );
            assert_eq!(
                index.member_store_evidence(&workspace, adapter, &child, "item"),
                MemberStoreEvidence::Stored
            );
            assert_eq!(
                index.member_store_evidence(&workspace, adapter, &base, "child_item"),
                MemberStoreEvidence::NoStore
            );
            assert_eq!(
                index.member_store_evidence(&workspace, adapter, &child, "extra"),
                MemberStoreEvidence::Unknown
            );
            assert_eq!(
                index.member_store_evidence(&workspace, adapter, &child, "missing"),
                MemberStoreEvidence::NoStore
            );
        }
        let mut starved = SemanticBudget::new(crate::analyzer::semantic::SemanticWork::uniform(1))
            .expect("positive budget");
        let incomplete = FieldSlotIndex::build(&workspace, adapter, &mut starved, &cancellation)
            .expect("bounded survey");
        assert_eq!(
            incomplete.member_store_evidence(&workspace, adapter, &child, "missing"),
            MemberStoreEvidence::Unknown
        );
        assert!(!incomplete.is_persistable());
    }

    #[test]
    fn field_slot_semantic_key_rotates_each_independent_input() {
        let project = field_slot_project();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let adapter = type_flow_adapter(Language::Python).expect("Python type-flow adapter");
        let provider = IcfgProviderBehaviorIdentity::hash_bytes(b"provider-v1");
        let baseline = field_slot_persistence_key(
            &workspace,
            adapter,
            provider,
            &SemanticModelInput::ModelFree,
        )
        .expect("a git-backed workspace has a semantic key");
        assert_eq!(
            baseline.active_pack_digest,
            *active_semantic_model_pack_digest(&SemanticModelInput::ModelFree).as_bytes(),
            "the field-slot key and shared class-set pack identity are identical"
        );

        let changed_provider = field_slot_persistence_key(
            &workspace,
            adapter,
            IcfgProviderBehaviorIdentity::hash_bytes(b"provider-v2"),
            &SemanticModelInput::ModelFree,
        )
        .expect("provider change retains a key");
        assert_ne!(baseline, changed_provider);

        let changed_adapter = BlockingTypeFlowAdapter::python().with_semantics(
            crate::analyzer::semantic::AdapterSemanticsVersion::hash_bytes(
                "python-test",
                b"adapter-v2",
            )
            .expect("adapter identity is named"),
        );
        let changed_adapter = field_slot_persistence_key(
            &workspace,
            &changed_adapter,
            provider,
            &SemanticModelInput::ModelFree,
        )
        .expect("adapter change retains a key");
        assert_ne!(baseline, changed_adapter);

        let changed_pack = field_slot_persistence_key_from_components(
            baseline.language,
            StableDigest::from_array(baseline.workspace_content_digest),
            StableDigest::from_array(baseline.provider_behavior_digest),
            StableDigest::sha256(b"different-active-pack-set"),
            StableDigest::from_array(baseline.adapter_semantics_digest),
            baseline.representation_version,
        );
        assert_ne!(baseline, changed_pack);

        let changed_representation = field_slot_persistence_key_from_components(
            baseline.language,
            StableDigest::from_array(baseline.workspace_content_digest),
            StableDigest::from_array(baseline.provider_behavior_digest),
            StableDigest::from_array(baseline.active_pack_digest),
            StableDigest::from_array(baseline.adapter_semantics_digest),
            baseline
                .representation_version
                .checked_add(1)
                .expect("test representation version increments"),
        );
        assert_ne!(baseline, changed_representation);

        project
            .file("extra.py")
            .write("class Added:\n    pass\n")
            .expect("write changed workspace content");
        let changed_workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let changed_content = field_slot_persistence_key(
            &changed_workspace,
            adapter,
            provider,
            &SemanticModelInput::ModelFree,
        )
        .expect("changed workspace retains a key");
        assert_ne!(baseline, changed_content);
    }

    #[test]
    fn complete_field_slots_single_flight_builds_once_and_replays_each_callers_budget() {
        let project = field_slot_project();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace builds");
        let adapter = BlockingTypeFlowAdapter::python();
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();

        thread::scope(|scope| {
            let leader = scope.spawn(|| {
                let mut budget = SemanticBudget::default();
                let acquired = acquire(&workspace, &adapter, &cache, &mut budget, &cancellation)
                    .expect("leader builds field slots");
                (acquired, budget)
            });
            adapter.wait_until_blocked();
            let follower = scope.spawn(|| {
                let mut budget = SemanticBudget::default();
                let acquired = acquire(&workspace, &adapter, &cache, &mut budget, &cancellation)
                    .expect("follower receives field slots");
                (acquired, budget)
            });
            wait_for_field_slot_follower(&cache);
            adapter.release();

            let (leader, leader_budget) = leader.join().expect("leader thread");
            let (follower, follower_budget) = follower.join().expect("follower thread");
            assert_eq!(leader.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(follower.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
            assert!(Arc::ptr_eq(&leader.index, &follower.index));
            assert!(leader_budget.used().source_bytes > 0);
            assert_eq!(follower_budget.used().source_bytes, 0);
            let metadata_visits = follower.index.mounted_artifacts.len();
            let mut replayed = artifact_census(&follower.index);
            replayed.nested_entries += metadata_visits;
            assert_eq!(follower_budget.used(), replayed);
            assert_eq!(
                follower_budget.root_work_peak().nested_entries,
                metadata_visits
            );
        });
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#19487: repeated field-slot finishes reissued descriptor and hierarchy queries"
    )]
    fn dynamic_write_finish_reuses_queries() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", "class Value: pass\nclass A:\n    def f(self, name):\n        self.x = Value()\n        setattr(self, name, Value())\n        return self.x\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let adapter = BlockingTypeFlowAdapter::python().without_hierarchy_block();
        let acquired = acquire(
            &workspace,
            &adapter,
            &FieldSlotIndexCache::default(),
            &mut SemanticBudget::default(),
            &crate::analyzer::semantic::CancellationToken::default(),
        )
        .unwrap();
        assert!(!acquired.index.store_survey.dynamic_effects.is_empty());
        let descriptors = adapter.descriptor_calls.lock().unwrap();
        let hierarchies = adapter.hierarchy_calls.lock().unwrap();
        let bodies = adapter.body_calls.lock().unwrap();
        assert_eq!(descriptors.len(), 1);
        assert!(descriptors.values().all(|count| *count == 1));
        // The dynamic survey performs six hierarchy queries; both finishes
        // together must add only one. Body bindings count the finish passes.
        assert_eq!(hierarchies.len(), 1);
        assert_eq!(hierarchies.values().copied().sum::<usize>(), 7);
        assert_eq!(bodies.values().copied().sum::<usize>(), 2);
    }

    #[test]
    #[hardwon(
        "#2445: a dynamic attribute write made every policy query rebuild the field-slot index"
    )]
    fn dynamic_write_field_slots_are_shared_in_memory() {
        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file(
                "app.py",
                concat!(
                    "class Base:\n",
                    "    @classmethod\n",
                    "    def attach(cls, name, value):\n",
                    "        setattr(cls, name, value)\n",
                ),
            )
            .build();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace builds");
        let adapter = type_flow_adapter(Language::Python).expect("Python type-flow adapter");
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let first = acquire(
            &workspace,
            adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("dynamic field slots build");
        assert_eq!(first.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(!first.index.is_persistable());
        assert!(first.index.is_shareable());
        let second = acquire(
            &workspace,
            adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("dynamic field slots replay");
        assert_eq!(second.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert!(Arc::ptr_eq(&first.index, &second.index));
    }

    #[test]
    fn field_slot_follower_cancellation_does_not_poison_leader() {
        let project = field_slot_project();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace builds");
        let adapter = BlockingTypeFlowAdapter::python();
        let cache = FieldSlotIndexCache::default();
        let leader_cancellation = crate::analyzer::semantic::CancellationToken::new();
        let follower_cancellation = crate::analyzer::semantic::CancellationToken::new();

        thread::scope(|scope| {
            let leader = scope.spawn(|| {
                let mut budget = SemanticBudget::default();
                acquire(
                    &workspace,
                    &adapter,
                    &cache,
                    &mut budget,
                    &leader_cancellation,
                )
            });
            adapter.wait_until_blocked();
            let follower = scope.spawn(|| {
                let mut budget = SemanticBudget::default();
                acquire(
                    &workspace,
                    &adapter,
                    &cache,
                    &mut budget,
                    &follower_cancellation,
                )
            });
            wait_for_field_slot_follower(&cache);
            follower_cancellation.cancel();
            let follower = follower.join().expect("follower thread");
            assert!(matches!(follower, Err(TypeFlowPlanError::Cancelled)));
            adapter.release();
            let leader = leader
                .join()
                .expect("leader thread")
                .expect("leader completes");
            assert_eq!(leader.kind, FieldSlotIndexAcquisitionKind::Built);

            let mut budget = SemanticBudget::default();
            let after = acquire(
                &workspace,
                &adapter,
                &cache,
                &mut budget,
                &leader_cancellation,
            )
            .expect("completed leader remains reusable");
            assert_eq!(after.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
            assert!(Arc::ptr_eq(&leader.index, &after.index));
        });
    }

    #[test]
    fn cancelled_field_slot_leader_drops_permit_and_next_caller_rebuilds() {
        let project = field_slot_project();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace builds");
        let adapter = BlockingTypeFlowAdapter::python();
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();

        thread::scope(|scope| {
            let leader = scope.spawn(|| {
                let mut budget = SemanticBudget::default();
                acquire(&workspace, &adapter, &cache, &mut budget, &cancellation)
            });
            adapter.wait_until_blocked();
            cancellation.cancel();
            adapter.release();
            assert!(matches!(
                leader.join().expect("leader thread"),
                Err(TypeFlowPlanError::Cancelled)
            ));
        });

        let uncancelled = crate::analyzer::semantic::CancellationToken::new();
        let mut rebuilt_budget = SemanticBudget::default();
        let rebuilt = acquire(
            &workspace,
            &adapter,
            &cache,
            &mut rebuilt_budget,
            &uncancelled,
        )
        .expect("next caller rebuilds");
        assert_eq!(rebuilt.kind, FieldSlotIndexAcquisitionKind::Built);
        let mut replay_budget = SemanticBudget::default();
        let replayed = acquire(
            &workspace,
            &adapter,
            &cache,
            &mut replay_budget,
            &uncancelled,
        )
        .expect("rebuilt index is reusable");
        assert_eq!(replayed.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert!(Arc::ptr_eq(&rebuilt.index, &replayed.index));
    }

    #[test]
    #[hardwon("#18681: field-slot admission ignored execution-dependent builds")]
    fn execution_dependent_field_slot_build_is_not_retained_or_published() {
        let project = field_slot_project();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace builds");
        let adapter = BlockingTypeFlowAdapter::python().without_hierarchy_block();
        adapter
            .mark_execution_dependent
            .store(true, Ordering::Relaxed);
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        assert!(workspace.analyzer().current_thread_read_ledger().is_none());
        let standalone = acquire(
            &workspace,
            &adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("standalone execution-dependent build returns");
        assert_eq!(standalone.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(!standalone.published);

        let (first, caller_reads) =
            crate::analyzer::capture_query_reads(workspace.analyzer(), || {
                acquire(
                    &workspace,
                    &adapter,
                    &cache,
                    &mut SemanticBudget::default(),
                    &cancellation,
                )
                .expect("execution-dependent build returns")
            });
        assert!(adapter.constructed_queries.load(Ordering::Relaxed) > 0);
        assert_eq!(first.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(!first.published);
        assert!(caller_reads.channels().has_execution_evidence());

        adapter
            .mark_execution_dependent
            .store(false, Ordering::Relaxed);
        let second = acquire(
            &workspace,
            &adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("content build returns");
        assert_eq!(second.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(second.published);
        let third = acquire(
            &workspace,
            &adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("content build is retained");
        assert_eq!(third.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
    }

    #[test]
    fn budget_incomplete_field_slot_build_is_never_cached_or_persisted() {
        let project = field_slot_project();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace builds");
        let adapter = type_flow_adapter(Language::Python).expect("Python type-flow adapter");
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let limits = crate::analyzer::semantic::SemanticWork::uniform(1);
        let mut starved_budget = SemanticBudget::new(limits).expect("positive semantic limits");
        let incomplete = acquire(
            &workspace,
            adapter,
            &cache,
            &mut starved_budget,
            &cancellation,
        )
        .expect("bounded build returns an honest incomplete index");
        assert_eq!(incomplete.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(incomplete.index.semantic_budget_exhausted());
        assert!(!incomplete.published);

        let mut complete_budget = SemanticBudget::default();
        let complete = acquire(
            &workspace,
            adapter,
            &cache,
            &mut complete_budget,
            &cancellation,
        )
        .expect("adequate caller rebuilds");
        assert_eq!(complete.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(complete.published);

        let mut replay_budget = SemanticBudget::default();
        let replayed = acquire(
            &workspace,
            adapter,
            &cache,
            &mut replay_budget,
            &cancellation,
        )
        .expect("complete rebuild is reusable");
        assert_eq!(replayed.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
    }

    #[test]
    #[hardwon("#21670: concurrent persisted field-slot winners lost their construction peak")]
    fn field_slot_winner_published_during_incomplete_acquisition_is_recovered() {
        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("app.py", "class Stored:\n    pass\nclass Box:\n    def update(self):\n        self.value = Stored()\n        return self.value\n")
            .file(
                "other.py",
                "class Second:\n    def set(self):\n        self.y = 2\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace builds");
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let adapter = type_flow_adapter(Language::Python).expect("Python has a type-flow adapter");
        let provider = WorkspaceIcfgProvider::new(&workspace).behavior_identity();
        let key = field_slot_persistence_key(
            &workspace,
            adapter,
            provider,
            &SemanticModelInput::ModelFree,
        )
        .expect("a git-backed workspace has a semantic key");
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let mut winner_build_budget = SemanticBudget::default();
        let winner =
            FieldSlotIndex::build(&workspace, adapter, &mut winner_build_budget, &cancellation)
                .expect("complete winner builds");
        let mut winner_row = winner
            .to_persisted(key.clone())
            .expect("winner encodes")
            .expect("winner is persistable");
        winner_row
            .artifacts
            .sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        assert_eq!(winner_row.artifacts.len(), 2);
        winner_row.artifacts[0].construction_peak = 100;
        winner_row.artifacts[1].construction_peak = 90;
        let first = winner_row.artifacts[0].public_digest;
        let winner_row = ClassSetFieldSlotIndexRow::try_new(
            winner_row.key,
            winner_row.slots,
            winner_row.artifacts,
            winner_row.store_survey,
        )
        .unwrap();
        let store = workspace.store().expect("persisted workspace has a store");
        assert!(
            store
                .class_set_field_slot_index(&key, &cancellation)
                .expect("initial lookup succeeds")
                .is_none(),
            "the recovery window starts with an exact key miss"
        );

        let local_oracle = BlockingTypeFlowAdapter::python()
            .with_constructed_seed(ClassSeed::Unknown(UnknownReason::SemanticBudget))
            .without_hierarchy_block();
        let mut local_oracle_budget = SemanticBudget::default();
        let local_oracle_index = FieldSlotIndex::build(
            &workspace,
            &local_oracle,
            &mut local_oracle_budget,
            &cancellation,
        )
        .expect("nonblocking incomplete oracle builds");
        assert!(!local_oracle_index.is_persistable());

        let blocking = BlockingTypeFlowAdapter::python()
            .with_constructed_seed(ClassSeed::Unknown(UnknownReason::SemanticBudget));
        let cache = FieldSlotIndexCache::default();
        thread::scope(|scope| {
            let builder = scope.spawn(|| {
                let memory =
                    brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
                let peak = std::rc::Rc::new(std::cell::RefCell::new(None));
                let capture = std::rc::Rc::clone(&peak);
                let live = std::rc::Rc::new(std::cell::RefCell::new(None));
                let live_capture = std::rc::Rc::clone(&live);
                WINNER_RECEIPT_HOOK.with(|hook| {
                    *hook.borrow_mut() = Some(Box::new(move |budget| {
                        let memory = budget.execution_memory().unwrap();
                        *capture.borrow_mut() = Some(memory.begin_scope_peak());
                        memory.record_scoped_artifact_peak(first, 100);
                        *live_capture.borrow_mut() = Some(memory.try_reserve(20).unwrap());
                    }));
                });
                let mut local_budget = SemanticBudget::default().with_execution_memory(memory);
                let recovered = FieldSlotIndex::acquire(
                    &workspace,
                    &blocking,
                    provider,
                    SemanticModelInput::ModelFree,
                    &cache,
                    ValueFlowCache::default(),
                    &mut local_budget,
                    &cancellation,
                )
                .expect("post-build recovery succeeds");
                let recovered_peak = peak
                    .borrow_mut()
                    .take()
                    .expect("winner recovery must run")
                    .additional_bytes();
                (recovered, local_budget, recovered_peak)
            });

            blocking.wait_until_blocked();
            assert!(
                store
                    .publish_class_set_field_slot_index(winner_row, &cancellation)
                    .expect("concurrent winner publishes")
            );
            blocking.release();

            let (recovered, recovered_budget, recovered_peak) =
                builder.join().expect("local builder thread");
            assert_eq!(recovered_peak, 110);
            assert_eq!(recovered.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(
                recovered.miss_reason,
                Some(FieldSlotIndexMissReason::KeyMiss)
            );
            assert!(!recovered.published);
            assert_eq!(recovered.index.slots(), winner.slots());
            assert!(recovered.index.is_persistable());
            assert_eq!(
                recovered_budget
                    .used()
                    .component_max(local_oracle_budget.used()),
                recovered_budget.used(),
                "recovery retains the local build and hydration charges"
            );
            assert_eq!(
                recovered_budget.used().procedures,
                local_oracle_budget.used().procedures,
                "already-paid artifact censuses are not charged twice"
            );
            assert_eq!(
                recovered_budget.used().nested_entries,
                local_oracle_budget
                    .used()
                    .nested_entries
                    .saturating_add(recovered.index.persistent_artifacts.len()),
                "winner hydration charges one repeat hit per paid artifact"
            );

            let mut replay_budget = SemanticBudget::default();
            let replayed = acquire(
                &workspace,
                &blocking,
                &cache,
                &mut replay_budget,
                &cancellation,
            )
            .expect("recovered winner is reusable in memory");
            assert_eq!(replayed.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
            assert!(Arc::ptr_eq(&recovered.index, &replayed.index));
        });
    }

    #[test]
    #[hardwon(
        "#21670: field-slot memory and SQLite hits flattened overlapping construction receipts"
    )]
    fn field_slot_partial_overlap_survives_persistent_and_memory_hits() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;

        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file(
                "app.py",
                "class First:\n    def set(self):\n        self.x = 1\n",
            )
            .file(
                "other.py",
                "class Second:\n    def set(self):\n        self.y = 2\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("workspace builds");
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let behavior = WorkspaceIcfgProvider::new(&workspace).behavior_identity();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let key = field_slot_persistence_key(
            &workspace,
            adapter,
            behavior,
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        let index = FieldSlotIndex::build(
            &workspace,
            adapter,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        let mut row = index.to_persisted(key).unwrap().unwrap();
        row.artifacts.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        assert_eq!(row.artifacts.len(), 2);
        row.artifacts[0].construction_peak = 100;
        row.artifacts[1].construction_peak = 90;
        let first = row.artifacts[0].public_digest;
        let second = row.artifacts[1].public_digest;
        let row =
            ClassSetFieldSlotIndexRow::try_new(row.key, row.slots, row.artifacts, row.store_survey)
                .unwrap();
        assert!(
            workspace
                .store()
                .unwrap()
                .publish_class_set_field_slot_index(row, &cancellation)
                .unwrap()
        );

        let cold = ExecutionMemoryBudget::unlimited();
        let cold_peak = cold.begin_scope_peak();
        cold.record_scoped_artifact_peak(first, 100);
        let _cold_live = cold.try_reserve(20).unwrap();
        cold.record_scoped_artifact_peak(second, 90);
        assert_eq!(cold_peak.additional_bytes(), 110);

        let cache = FieldSlotIndexCache::default();
        for expected in [
            FieldSlotIndexAcquisitionKind::PersistentHit,
            FieldSlotIndexAcquisitionKind::MemoryHit,
        ] {
            let memory = ExecutionMemoryBudget::unlimited();
            let peak = memory.begin_scope_peak();
            memory.record_scoped_artifact_peak(first, 100);
            let _live = memory.try_reserve(20).unwrap();
            let mut budget = SemanticBudget::default().with_execution_memory(memory);
            let hit = acquire(&workspace, adapter, &cache, &mut budget, &cancellation).unwrap();
            assert_eq!(hit.kind, expected);
            assert_eq!(peak.additional_bytes(), cold_peak.additional_bytes());
        }
    }

    #[test]
    #[hardwon("#21670: persisted field-slot hydration zeroed artifact construction peaks")]
    fn complete_field_slots_reuse_across_persisted_workspace_instances() {
        let project = field_slot_project();
        let adapter = type_flow_adapter(Language::Python).expect("Python has a type-flow adapter");
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let cache = FieldSlotIndexCache::default();

        let cold_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("cold persisted workspace builds");
        crate::test_support::ensure_test_semantic_ir(&cold_workspace);
        let cold_behavior = WorkspaceIcfgProvider::new(&cold_workspace).behavior_identity();
        let cold_memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let cold_peak = cold_memory.begin_scope_peak();
        let mut cold_budget = SemanticBudget::default().with_execution_memory(cold_memory);
        let cold = FieldSlotIndex::acquire(
            &cold_workspace,
            adapter,
            cold_behavior,
            SemanticModelInput::ModelFree,
            &cache,
            ValueFlowCache::default(),
            &mut cold_budget,
            &cancellation,
        )
        .expect("cold field-slot index builds");
        assert_eq!(cold.kind, FieldSlotIndexAcquisitionKind::Built);
        assert_eq!(cold.miss_reason, Some(FieldSlotIndexMissReason::KeyMiss));
        assert!(cold.published);
        assert!(!cold.index.slots().is_empty());
        let mounted = &cold.index.mounted_artifacts;
        let matching = FieldSlotIndex::receipt_for_mounted(mounted, false);
        assert!(FieldSlotIndex::receipt_matches_mounted(&matching, mounted));
        let mut conflicting = mounted.clone();
        let mut duplicate = conflicting[0].clone();
        duplicate.construction_peak += 1;
        conflicting.push(duplicate);
        assert!(!FieldSlotIndex::receipt_matches_mounted(
            &matching,
            &conflicting
        ));
        drop(cold_workspace);

        let warm_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("warm persisted workspace builds");
        crate::test_support::ensure_test_semantic_ir(&warm_workspace);
        let warm_behavior = WorkspaceIcfgProvider::new(&warm_workspace).behavior_identity();
        assert_eq!(cold_behavior, warm_behavior);
        let warm_memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let warm_peak = warm_memory.begin_scope_peak();
        let mut warm_budget = SemanticBudget::default().with_execution_memory(warm_memory);
        let warm_cache = FieldSlotIndexCache::default();
        let warm = FieldSlotIndex::acquire(
            &warm_workspace,
            adapter,
            warm_behavior,
            SemanticModelInput::ModelFree,
            &warm_cache,
            ValueFlowCache::default(),
            &mut warm_budget,
            &cancellation,
        )
        .expect("warm field-slot index loads");
        assert_eq!(warm.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        assert_eq!(warm.miss_reason, None);
        assert!(!warm.published);
        assert_eq!(warm.index.slots(), cold.index.slots());
        assert_eq!(warm.index.digest(), cold.index.digest());
        assert!(cold_peak.additional_bytes() > 0);
        assert_eq!(warm_peak.additional_bytes(), cold_peak.additional_bytes());
        let hit_memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let hit_peak = hit_memory.begin_scope_peak();
        let mut hit_budget = SemanticBudget::default().with_execution_memory(hit_memory);
        let hit = FieldSlotIndex::acquire(
            &warm_workspace,
            adapter,
            warm_behavior,
            SemanticModelInput::ModelFree,
            &warm_cache,
            ValueFlowCache::default(),
            &mut hit_budget,
            &cancellation,
        )
        .expect("the persisted index reuses memory");
        assert_eq!(hit.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert_eq!(hit_peak.additional_bytes(), cold_peak.additional_bytes());
        let mut replayed = artifact_census(&cold.index);
        replayed.nested_entries += warm.index.mounted_artifacts.len();
        assert_eq!(
            crate::analyzer::semantic::SemanticWork {
                source_bytes: 0,
                ..warm_budget.used()
            },
            replayed
        );
        assert_eq!(
            warm_budget.used().source_bytes,
            cold_budget.used().source_bytes
        );
    }

    #[test]
    fn independent_prewarm_states_build_and_publish_one_identical_field_slot_dto() {
        fn prewarm(workspace: &WorkspaceAnalyzer, project: &BuiltInlineTestProject) {
            crate::test_support::ensure_test_semantic_ir(workspace);
            let mut budget = SemanticBudget::default();
            let cancellation = crate::analyzer::semantic::CancellationToken::new();
            let outcome = workspace
                .materialize_program_semantics(
                    &project.file("app.py"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("prewarming program semantics succeeds");
            assert!(outcome.is_complete(), "{outcome:#?}");
        }

        fn build_row(workspace: &WorkspaceAnalyzer) -> ClassSetFieldSlotIndexRow {
            crate::test_support::ensure_test_semantic_ir(workspace);
            let adapter =
                type_flow_adapter(Language::Python).expect("Python has a type-flow adapter");
            let provider_behavior = WorkspaceIcfgProvider::new(workspace).behavior_identity();
            let key = field_slot_persistence_key(
                workspace,
                adapter,
                provider_behavior,
                &SemanticModelInput::ModelFree,
            )
            .expect("a persisted workspace has an exact field-slot key");
            let cancellation = crate::analyzer::semantic::CancellationToken::new();
            let mut budget = SemanticBudget::default();
            let index = FieldSlotIndex::build(workspace, adapter, &mut budget, &cancellation)
                .expect("complete field slots build");
            assert!(index.is_persistable());
            index
                .to_persisted(key)
                .expect("field-slot DTO encoding succeeds")
                .expect("the complete portable index has a DTO")
        }

        let project = field_slot_project();
        let cold_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("cold persisted workspace builds");
        let once_prewarmed_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("once-prewarmed persisted workspace builds");
        prewarm(&once_prewarmed_workspace, &project);
        let hit_prewarmed_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("hit-prewarmed persisted workspace builds");
        prewarm(&hit_prewarmed_workspace, &project);
        prewarm(&hit_prewarmed_workspace, &project);

        let rows = [
            build_row(&cold_workspace),
            build_row(&once_prewarmed_workspace),
            build_row(&hit_prewarmed_workspace),
        ];
        assert_eq!(rows[0], rows[1], "one prewarm must not change the DTO");
        assert_eq!(rows[0], rows[2], "a cache hit must not change the DTO");

        let path = brokk_bifrost_core::gitblob::cache_db_path(project.root());
        let stores = [
            crate::analyzer::store::store_backend()
                .open_persistent_with_config(
                    &path,
                    &AnalyzerConfig::default(),
                    &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
                )
                .expect("first independent store opens"),
            crate::analyzer::store::store_backend()
                .open_persistent_with_config(
                    &path,
                    &AnalyzerConfig::default(),
                    &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
                )
                .expect("second independent store opens"),
            crate::analyzer::store::store_backend()
                .open_persistent_with_config(
                    &path,
                    &AnalyzerConfig::default(),
                    &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
                )
                .expect("third independent store opens"),
        ];
        let barrier = Arc::new(Barrier::new(stores.len()));
        let mut publications = thread::scope(|scope| {
            stores
                .into_iter()
                .zip(rows.iter().cloned())
                .map(|(store, row)| {
                    let barrier = Arc::clone(&barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        store
                            .publish_class_set_field_slot_index(
                                row,
                                &crate::analyzer::semantic::CancellationToken::new(),
                            )
                            .expect("identical concurrent publication succeeds")
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|handle| handle.join().expect("publication thread completes"))
                .collect::<Vec<_>>()
        });
        publications.sort_unstable();
        assert_eq!(publications, [false, false, true]);

        let store = crate::analyzer::store::store_backend()
            .open_persistent_with_config(
                &path,
                &AnalyzerConfig::default(),
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_tests(),
            )
            .expect("verification store opens");
        assert_eq!(
            store
                .class_set_field_slot_index(
                    &rows[0].key,
                    &crate::analyzer::semantic::CancellationToken::new(),
                )
                .expect("published DTO loads"),
            Some(rows[0].clone())
        );
    }

    #[test]
    fn persisted_field_slots_remount_into_an_equivalent_checkout_root() {
        let cold_project = field_slot_project();
        let warm_project = field_slot_project();
        assert_ne!(cold_project.root(), warm_project.root());
        let adapter = type_flow_adapter(Language::Python).expect("Python type-flow adapter");
        let cancellation = crate::analyzer::semantic::CancellationToken::new();

        let cold_workspace = WorkspaceAnalyzer::build_persisted(
            cold_project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("cold persisted workspace builds");
        let mut cold_budget = SemanticBudget::default();
        let cold = acquire(
            &cold_workspace,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut cold_budget,
            &cancellation,
        )
        .expect("cold field-slot index builds");
        assert_eq!(cold.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(cold.published);
        drop(cold_workspace);

        copy_persisted_store(cold_project.root(), warm_project.root());
        let warm_workspace = WorkspaceAnalyzer::build_persisted(
            warm_project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("equivalent checkout opens the copied store");
        let mut warm_budget = SemanticBudget::default();
        let warm = acquire(
            &warm_workspace,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut warm_budget,
            &cancellation,
        )
        .expect("equivalent checkout hydrates field slots");
        assert_eq!(warm.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        assert_eq!(warm.index.digest(), cold.index.digest());
        assert_eq!(warm.index.slots().len(), cold.index.slots().len());

        let mut mounted_workspace_classes = 0usize;
        let mut mounted_sources = 0usize;
        for slot in warm.index.slots() {
            if let ClassIdentity::Workspace(class) = &slot.class {
                mounted_workspace_classes = mounted_workspace_classes.saturating_add(1);
                assert_eq!(class.source().root(), warm_project.root());
            }
            for (atom, source) in &slot.atoms {
                mounted_sources = mounted_sources.saturating_add(1);
                assert_eq!(source.file.root(), warm_project.root());
                if let ClassAtom::Class(ClassIdentity::Workspace(class)) = atom {
                    mounted_workspace_classes = mounted_workspace_classes.saturating_add(1);
                    assert_eq!(class.source().root(), warm_project.root());
                }
            }
        }
        assert!(mounted_workspace_classes > 0);
        assert!(mounted_sources > 0);
    }

    #[test]
    fn persisted_replay_budget_refusal_is_atomic_and_does_not_fill_the_ready_cache() {
        let project = field_slot_project();
        let adapter = type_flow_adapter(Language::Python).expect("Python type-flow adapter");
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let cold_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("cold persisted workspace builds");
        let mut cold_budget = SemanticBudget::default();
        let cold = acquire(
            &cold_workspace,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut cold_budget,
            &cancellation,
        )
        .expect("cold field-slot index builds");
        assert!(cold.published);
        drop(cold_workspace);

        let warm_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("warm persisted workspace builds");
        let cache = FieldSlotIndexCache::default();
        let limits = crate::analyzer::semantic::SemanticWork::uniform(1);
        let mut refused_budget = SemanticBudget::new(limits).expect("positive semantic limits");
        let refused = acquire(
            &warm_workspace,
            adapter,
            &cache,
            &mut refused_budget,
            &cancellation,
        )
        .expect("replay refusal falls back to an honest bounded build");
        assert_eq!(refused.kind, FieldSlotIndexAcquisitionKind::Built);
        assert_eq!(
            refused.miss_reason,
            Some(FieldSlotIndexMissReason::PersistenceReplayBudget)
        );
        assert!(refused.index.semantic_budget_exhausted());
        assert!(!refused.published);

        let direct_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("comparison workspace builds");
        crate::test_support::ensure_test_semantic_ir(&direct_workspace);
        let mut direct_budget = SemanticBudget::new(limits).expect("positive semantic limits");
        let direct = FieldSlotIndex::build(
            &direct_workspace,
            adapter,
            &mut direct_budget,
            &cancellation,
        )
        .expect("direct bounded build completes honestly");
        assert!(direct.semantic_budget_exhausted());
        assert_eq!(
            refused_budget.used(),
            direct_budget.used(),
            "failed replay charges stay staged; only fallback work reaches the caller"
        );

        let mut adequate_budget = SemanticBudget::default();
        let adequate = acquire(
            &warm_workspace,
            adapter,
            &cache,
            &mut adequate_budget,
            &cancellation,
        )
        .expect("an adequate caller can still hydrate the durable row");
        assert_eq!(adequate.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        assert_eq!(adequate.miss_reason, None);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14085: failed updates persisted incomplete field slots for healthy same-key reopen"
    )]
    fn failed_opaque_noop_update_does_not_publish_field_slots() {
        use crate::analyzer::read_ledger::ReadLedger;
        use crate::analyzer::{AnalyzerQueryScope, ProjectFile};
        use brokk_bifrost_core::analyzer::project::Project;
        use brokk_bifrost_core::analyzer::project_reads::{ProjectReadSlot, ReadCapability};
        use std::collections::BTreeSet;
        use std::{io, path::Path};

        struct OpaqueProject(Arc<dyn Project>);
        impl Project for OpaqueProject {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(&self, language: Language) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn analyzable_files_from(
                &self,
                files: &BTreeSet<ProjectFile>,
                language: Language,
            ) -> io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files_from(files, language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn project_read_slot(&self) -> Option<&ProjectReadSlot> {
                self.0.project_read_slot()
            }
            fn install_read_recorder(&self, capability: ReadCapability) -> bool {
                self.0.install_read_recorder(capability)
            }
            // Keep the real default unsupported digest. #14093 separates
            // successful selection from unavailable proof, making this
            // unchanged-file update healthy without fabricating reuse evidence.
        }
        fn opaque(project: &BuiltInlineTestProject) -> Arc<dyn Project> {
            Arc::new(OpaqueProject(project.project_dyn()))
        }
        fn unknowns(index: &FieldSlotIndex) -> usize {
            index
                .slots()
                .iter()
                .flat_map(|slot| &slot.atoms)
                .filter(|(atom, _)| matches!(atom, ClassAtom::Unknown(_)))
                .count()
        }
        fn assert_no_reusable_field_slots(
            workspace: &WorkspaceAnalyzer,
            key: &ClassSetFieldSlotIndexKey,
            cancellation: &crate::analyzer::semantic::CancellationToken,
        ) {
            // Only this complete key can answer acquisition. Unrelated or
            // orphan rows do not make a reusable entry for these inputs.
            assert!(
                workspace
                    .store()
                    .unwrap()
                    .class_set_field_slot_index(key, cancellation)
                    .unwrap()
                    .is_none()
            );
        }
        fn assert_retained_source_facts(workspace: &WorkspaceAnalyzer) {
            for name in ["app.Box", "app.Stored"] {
                assert!(
                    !workspace.analyzer().get_definitions(name).is_empty(),
                    "fixture source facts must remain available: {name}"
                );
            }
        }
        fn configuration(workspace: &WorkspaceAnalyzer) -> String {
            let selected = workspace
                .analyzer()
                .workspace_fact_indexes()
                .iter()
                .map(|index| {
                    (
                        index.fact_index_language(),
                        index.selected_configuration_input_blobs(),
                    )
                })
                .collect::<Vec<_>>();
            format!(
                "config={:?}; selected={selected:?}; lowering={:?}",
                workspace.config(),
                workspace.policy_lowering_identity(None)
            )
        }
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        // Independent healthy opaque control: neither store may contain a
        // reusable row for the tested full key. Keep source facts intact.
        let control_project = field_slot_project();
        let control =
            WorkspaceAnalyzer::build_persisted(opaque(&control_project), AnalyzerConfig::default())
                .unwrap();
        let control_key = field_slot_persistence_key(
            &control,
            adapter,
            WorkspaceIcfgProvider::new(&control).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        assert_no_reusable_field_slots(&control, &control_key, &cancellation);
        let control_content = control.analyzer().workspace_content_identity().unwrap();
        let control_configuration = configuration(&control);
        let healthy_cache = FieldSlotIndexCache::default();
        let healthy = {
            let ledger = Arc::new(ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(control.analyzer(), ledger.clone());
            assert!(scope.store_error().is_none());
            let value = acquire(
                &control,
                adapter,
                &healthy_cache,
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap();
            assert!(!ledger.store_failed());
            value
        };
        assert!(
            healthy.published,
            "healthy opaque control must really publish a cold SQL row"
        );
        let healthy_unknowns = unknowns(&healthy.index);
        assert_eq!(
            healthy_unknowns, 0,
            "fixture must begin with definite healthy slots"
        );
        assert!(!healthy.index.slots().is_empty());
        let warm_control = acquire(
            &control,
            adapter,
            &healthy_cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(warm_control.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert!(Arc::ptr_eq(&healthy.index, &warm_control.index));
        assert_retained_source_facts(&control);

        let project = field_slot_project();
        let owner = opaque(&project);
        assert!(owner.ignore_rules_digest().is_err());
        let base =
            WorkspaceAnalyzer::build_persisted(owner.clone(), AnalyzerConfig::default()).unwrap();
        assert_ne!(base.persisted_store_path(), control.persisted_store_path());
        let base_content = base.analyzer().workspace_content_identity().unwrap();
        let base_configuration = configuration(&base);
        let base_key = field_slot_persistence_key(
            &base,
            adapter,
            WorkspaceIcfgProvider::new(&base).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        assert_eq!(base_content, control_content);
        assert_eq!(base_configuration, control_configuration);
        assert_eq!(base_key, control_key);
        assert_no_reusable_field_slots(&base, &base_key, &cancellation);
        let source = project.file("app.py");
        let before_bytes = std::fs::read(source.abs_path()).unwrap();
        // Real reported no-op update. Do not write bytes, inject a failure,
        // delete SQL, or alter the original unsupported Project operation.
        let updated = base.update(&BTreeSet::from([source.clone()]));
        assert_eq!(std::fs::read(source.abs_path()).unwrap(), before_bytes);
        let updated_content = updated.analyzer().workspace_content_identity().unwrap();
        let updated_configuration = configuration(&updated);
        let updated_key = field_slot_persistence_key(
            &updated,
            adapter,
            WorkspaceIcfgProvider::new(&updated).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        assert_eq!(updated_content, base_content);
        assert_eq!(updated_configuration, base_configuration);
        assert_eq!(updated_key, base_key);
        assert_no_reusable_field_slots(&updated, &updated_key, &cancellation);
        let ledger = Arc::new(ReadLedger::new());
        let updated_cache = FieldSlotIndexCache::default();
        let built = {
            let scope = AnalyzerQueryScope::with_read_ledger(updated.analyzer(), ledger.clone());
            assert!(scope.store_error().is_none());
            assert!(!ledger.store_failed());
            let built = acquire(
                &updated,
                adapter,
                &updated_cache,
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .expect("healthy opaque no-op update builds complete field slots");
            assert_eq!(built.kind, FieldSlotIndexAcquisitionKind::Built);
            assert!(built.published, "healthy update must publish reusable SQL");
            assert!(built.index.is_persistable());
            assert!(!built.index.slots().is_empty());
            assert_eq!(unknowns(&built.index), 0);
            assert!(
                built
                    .index
                    .to_persisted(updated_key.clone())
                    .unwrap()
                    .is_some()
            );
            let repeat = acquire(
                &updated,
                adapter,
                &updated_cache,
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .expect("healthy update reuses its complete field slots");
            assert_eq!(repeat.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
            assert!(Arc::ptr_eq(&built.index, &repeat.index));
            assert!(scope.store_error().is_none());
            assert!(!ledger.store_failed());
            built
        };
        assert!(
            updated
                .store()
                .unwrap()
                .class_set_field_slot_index(&updated_key, &cancellation)
                .unwrap()
                .is_some(),
            "healthy update must leave its durable index"
        );
        // Read the already-built healthy base only after the measured
        // acquisitions, so this source-fact witness cannot prewarm their reads.
        assert_retained_source_facts(&base);
        drop(built);
        drop(updated);
        drop(base);
        drop(owner);
        let reopened =
            WorkspaceAnalyzer::build_persisted(opaque(&project), AnalyzerConfig::default())
                .unwrap();
        let reopen_key = field_slot_persistence_key(
            &reopened,
            adapter,
            WorkspaceIcfgProvider::new(&reopened).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        let reopen_content = reopened.analyzer().workspace_content_identity().unwrap();
        let reopen_configuration = configuration(&reopened);
        assert_eq!(reopen_key, updated_key);
        assert_eq!(reopen_content, base_content);
        assert_eq!(reopen_configuration, base_configuration);
        let replayed = {
            let ledger = Arc::new(ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(reopened.analyzer(), ledger.clone());
            assert!(scope.store_error().is_none());
            assert!(!ledger.store_failed());
            let replayed = acquire(
                &reopened,
                adapter,
                &FieldSlotIndexCache::default(),
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap();
            assert!(scope.store_error().is_none());
            assert!(!ledger.store_failed());
            replayed
        };
        let reopened_unknowns = unknowns(&replayed.index);
        assert_eq!(
            reopened_unknowns, healthy_unknowns,
            "healthy same-key SQL reopen must retain the healthy control's definite slots"
        );
        assert_eq!(reopened_unknowns, 0);
        assert_eq!(replayed.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        assert!(
            !replayed.published,
            "reopen must read the existing healthy row"
        );
        let healthy_hit = acquire(
            &reopened,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(
            healthy_hit.kind,
            FieldSlotIndexAcquisitionKind::PersistentHit
        );
        assert_eq!(unknowns(&healthy_hit.index), 0);
    }

    fn field_slot_incomplete_count(index: &FieldSlotIndex) -> usize {
        index
            .slots()
            .iter()
            .flat_map(|slot| &slot.atoms)
            .filter(|(atom, _)| {
                matches!(atom, ClassAtom::Unknown(UnknownReason::FieldSlotIncomplete))
            })
            .count()
    }

    #[test]
    #[hardwon(
        "#14120: ledger-free construction reported reusable admission despite owned store failure"
    )]
    fn ledger_free_failed_construction_does_not_advertise_shared_admission() {
        let project = field_slot_project();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let config = AnalyzerConfig::default();
        let control_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), config.clone()).unwrap();
        crate::test_support::ensure_test_semantic_ir(&control_workspace);
        let key = field_slot_persistence_key(
            &control_workspace,
            adapter,
            WorkspaceIcfgProvider::new(&control_workspace).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        let control = FieldSlotIndex::build(
            &control_workspace,
            adapter,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(field_slot_incomplete_count(&control), 0);
        assert!(!control.slots().is_empty());
        drop(control_workspace);

        let failed_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), config.clone()).unwrap();
        assert!(
            failed_workspace
                .analyzer()
                .current_thread_read_ledger()
                .is_none()
        );
        let cache = FieldSlotIndexCache::default();
        let store = failed_workspace.store().unwrap();
        assert!(
            store
                .class_set_field_slot_index(&key, &cancellation)
                .unwrap()
                .is_none()
        );
        let failed = {
            let scope =
                AnalyzerQueryScope::capturing_read_incompleteness(failed_workspace.analyzer());
            assert!(
                failed_workspace
                    .analyzer()
                    .current_thread_read_ledger()
                    .is_none()
            );
            // Reuse the existing operational store seam with the registered
            // Python adapter. The SQL loader can also fail: this pins owned
            // index admission independently of that loader's publication guard.
            crate::analyzer::store::concrete_store_for_test(store.as_ref())
                .set_class_set_field_slot_operational_failure_for_test(true);
            let failed = acquire(
                &failed_workspace,
                adapter,
                &cache,
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap();
            eprintln!(
                "failed acquisition: kind={:?} miss={:?} shareable={} persistable={} published={} slots={:#?} reasons={:#?} store_error={:#?}",
                failed.kind,
                failed.miss_reason,
                failed.index.is_shareable(),
                failed.index.is_persistable(),
                failed.published,
                failed.index.slots(),
                scope.captured_read_incompleteness(),
                scope.store_error(),
            );
            assert!(scope.store_error().is_some());
            assert!(
                failed_workspace
                    .analyzer()
                    .current_thread_read_ledger()
                    .is_none()
            );
            assert_eq!(failed.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(
                failed.miss_reason,
                Some(FieldSlotIndexMissReason::StoreFailure)
            );
            assert!(!failed.published);
            failed
        };
        crate::analyzer::store::concrete_store_for_test(store.as_ref())
            .set_class_set_field_slot_operational_failure_for_test(false);
        assert!(
            store
                .class_set_field_slot_index(&key, &cancellation)
                .unwrap()
                .is_none()
        );
        drop(failed_workspace);

        let healthy_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), config).unwrap();
        assert_eq!(
            field_slot_persistence_key(
                &healthy_workspace,
                adapter,
                WorkspaceIcfgProvider::new(&healthy_workspace).behavior_identity(),
                &SemanticModelInput::ModelFree,
            )
            .unwrap(),
            key
        );
        // A separate memory cache first proves that the same SQL/source inputs
        // remain healthy before examining the original failed cache.
        let healthy = acquire(
            &healthy_workspace,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        assert!(healthy.published);
        assert_eq!(healthy.index.slots(), control.slots());
        assert_eq!(field_slot_incomplete_count(&healthy.index), 0);
        let same_cache = acquire(
            &healthy_workspace,
            adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        eprintln!(
            "healthy acquisitions: independent kind={:?} shareable={} persistable={} slots={:#?}; same-cache kind={:?} miss={:?} shareable={} persistable={} slots={:#?}",
            healthy.kind,
            healthy.index.is_shareable(),
            healthy.index.is_persistable(),
            healthy.index.slots(),
            same_cache.kind,
            same_cache.miss_reason,
            same_cache.index.is_shareable(),
            same_cache.index.is_persistable(),
            same_cache.index.slots(),
        );
        assert_eq!(
            field_slot_incomplete_count(&same_cache.index),
            field_slot_incomplete_count(&healthy.index),
            "healthy same-cache consumer: {:?}, failed shareable: {}",
            same_cache.kind,
            failed.index.is_shareable(),
        );
        assert_eq!(same_cache.index.slots(), control.slots());
        assert!(
            healthy_workspace
                .analyzer()
                .current_thread_read_ledger()
                .is_none()
        );
        assert!(same_cache.index.is_shareable());
        let memory = acquire(
            &healthy_workspace,
            adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(memory.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert!(Arc::ptr_eq(&memory.index, &same_cache.index));
        assert_eq!(memory.index.slots(), control.slots());
        // The loader's explicit publication guard can protect this cache even
        // while the returned index wrongly advertises reusable admission.
        // This assertion checks that independent owned-authority boundary.
        assert!(failed.index.to_persisted(key.clone()).unwrap().is_none());
        assert!(
            !failed.index.is_shareable(),
            "failed owned construction remained shareable after its scope closed"
        );
    }

    #[test]
    #[hardwon("#14120: a first content reason hid later operational field-slot admission failure")]
    fn ledger_free_content_then_operational_completion_restricts_only_owned_indexes() {
        use crate::analyzer::QueryReadIncomplete;

        let project = field_slot_project();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        assert!(workspace.analyzer().current_thread_read_ledger().is_none());
        let mut owned = FieldSlotIndex::build_with_value_flow_cache(
            &workspace,
            &scope,
            adapter,
            ValueFlowCache::default(),
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        let key = field_slot_persistence_key(
            &workspace,
            adapter,
            WorkspaceIcfgProvider::new(&workspace).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        assert_eq!(owned.admission, FieldSlotAdmission::Durable);
        assert!(owned.to_persisted(key.clone()).unwrap().is_some());
        let healthy_shared = Arc::new(owned.clone());
        let content =
            QueryReadIncomplete::SemanticEvidenceGap("field-slot content boundary witness".into());
        workspace
            .analyzer()
            .record_query_incomplete(content.clone());
        assert_eq!(scope.read_completion(), Err(content.clone()));
        owned.restrict_admission(&workspace, &scope);
        assert_eq!(owned.admission, FieldSlotAdmission::Durable);
        let operational = QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::AnalyzerUnavailable),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        workspace
            .analyzer()
            .record_query_incomplete(operational.clone());
        assert_eq!(scope.read_completion(), Err(operational.clone()));
        assert!(scope.request_store_error().is_none());
        assert_eq!(
            scope.captured_read_incompleteness(),
            vec![operational, content]
        );
        owned.restrict_admission(&workspace, &scope);
        assert_eq!(owned.admission, FieldSlotAdmission::RequestOnly);
        assert!(owned.to_persisted(key).unwrap().is_none());
        assert_eq!(owned.slots(), healthy_shared.slots());
        assert!(healthy_shared.is_shareable());
        assert_eq!(field_slot_incomplete_count(&owned), 0);
    }

    #[test]
    #[hardwon("#14085: a failed capture published an otherwise persistable field-slot index")]
    fn store_failed_ledger_does_not_publish_an_otherwise_persistable_field_slot_index() {
        use crate::analyzer::AnalyzerQueryScope;
        use crate::analyzer::read_ledger::ReadLedger;

        let project = field_slot_project();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let key = field_slot_persistence_key(
            &workspace,
            adapter,
            WorkspaceIcfgProvider::new(&workspace).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        let cache = FieldSlotIndexCache::default();
        let store = workspace.store().unwrap();
        assert!(
            store
                .class_set_field_slot_index(&key, &cancellation)
                .unwrap()
                .is_none()
        );
        {
            let ledger = Arc::new(ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
            // Transition only capture admission state. Do not install a
            // StoreError: the data shape remains healthy, but admission must
            // record the legacy channel's negative authority.
            ledger.record_store_failure();
            assert!(ledger.store_failed());
            assert!(scope.store_error().is_none());
            let failed = acquire(
                &workspace,
                adapter,
                &cache,
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap();
            assert_eq!(failed.kind, FieldSlotIndexAcquisitionKind::Built);
            assert!(ledger.store_failed());
            assert!(scope.store_error().is_none());
            assert!(!cancellation.is_cancelled());
            assert_eq!(failed.index.admission, FieldSlotAdmission::RequestOnly);
            assert!(!failed.index.is_persistable());
            assert!(!failed.index.is_shareable());
            assert!(!failed.index.slots().is_empty());
            assert_eq!(field_slot_incomplete_count(&failed.index), 0);
            assert!(
                failed
                    .index
                    .slots()
                    .iter()
                    .flat_map(|slot| &slot.atoms)
                    .all(|(atom, _)| !matches!(atom, ClassAtom::Unknown(_)))
            );
            assert!(failed.index.to_persisted(key.clone()).unwrap().is_none());
            assert!(!failed.published, "failed capture published reusable SQL");
            assert!(
                store
                    .class_set_field_slot_index(&key, &cancellation)
                    .unwrap()
                    .is_none()
            );
        }
        let failed_slots = {
            // A direct healthy build proves the shape, independently of the
            // denied capture and without a publication permit.
            let control = FieldSlotIndex::build(
                &workspace,
                adapter,
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap();
            assert!(control.to_persisted(key.clone()).unwrap().is_some());
            control.slots().to_vec()
        };
        let healthy = acquire(
            &workspace,
            adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(healthy.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(healthy.published);
        assert_eq!(healthy.index.slots(), failed_slots);
        assert_eq!(field_slot_incomplete_count(&healthy.index), 0);
        drop(healthy);
        drop(workspace);
        let reopened =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        let reopened_key = field_slot_persistence_key(
            &reopened,
            adapter,
            WorkspaceIcfgProvider::new(&reopened).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        assert_eq!(reopened_key, key);
        let replayed = acquire(
            &reopened,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(replayed.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        assert_eq!(field_slot_incomplete_count(&replayed.index), 0);
    }

    #[test]
    #[hardwon("#14085: failure-incomplete field slots passed reusable serialization admission")]
    fn operationally_incomplete_field_slots_cannot_be_serialized_for_reuse() {
        use crate::analyzer::AnalyzerQueryScope;
        use crate::analyzer::read_ledger::ReadLedger;

        let project = field_slot_project();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let key = field_slot_persistence_key(
            &workspace,
            adapter,
            WorkspaceIcfgProvider::new(&workspace).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        let store = workspace.store().unwrap();
        assert!(
            store
                .class_set_field_slot_index(&key, &cancellation)
                .unwrap()
                .is_none()
        );
        let failed = {
            let ledger = Arc::new(ReadLedger::new());
            let scope = AnalyzerQueryScope::with_read_ledger(workspace.analyzer(), ledger.clone());
            crate::analyzer::store::concrete_store_for_test(store.as_ref())
                .set_class_set_field_slot_operational_failure_for_test(true);
            let failed = acquire(
                &workspace,
                adapter,
                &FieldSlotIndexCache::default(),
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap();
            assert!(scope.store_error().is_some());
            assert!(ledger.store_failed());
            assert_eq!(failed.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(
                failed.miss_reason,
                Some(FieldSlotIndexMissReason::StoreFailure)
            );
            assert!(!failed.published);
            assert!(field_slot_incomplete_count(&failed.index) > 0);
            assert!(!failed.index.is_persistable());
            // Owned failure now restricts both reuse lifetimes. Preserve the
            // independent source/DTO-shape witnesses below.
            assert_eq!(failed.index.admission, FieldSlotAdmission::RequestOnly);
            assert!(!failed.index.is_shareable());
            assert!(failed.index.open_bound_class_sources.is_empty());
            assert!(failed.index.store_survey.to_persisted().is_some());
            for slot in failed.index.slots() {
                assert!(persist_class(&slot.class).is_some());
                for (atom, source) in &slot.atoms {
                    assert!(persist_source(source).is_some());
                    match atom {
                        ClassAtom::Class(class) => assert!(persist_class(class).is_some()),
                        ClassAtom::Unknown(reason) => {
                            assert!(
                                CLASS_SET_FIELD_SLOT_UNKNOWN_REASONS
                                    .contains(&reason.to_string().as_str())
                            );
                        }
                    }
                }
            }
            crate::analyzer::store::concrete_store_for_test(store.as_ref())
                .set_class_set_field_slot_operational_failure_for_test(false);
            failed
        };
        // The capture has ended and the store seam is disabled. Admission of
        // this same returned value must reject it without a current failure.
        assert!(failed.index.to_persisted(key.clone()).unwrap().is_none());
        assert!(
            store
                .class_set_field_slot_index(&key, &cancellation)
                .unwrap()
                .is_none()
        );
        drop(failed);
        drop(workspace);
        let reopened =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        let reopened_key = field_slot_persistence_key(
            &reopened,
            adapter,
            WorkspaceIcfgProvider::new(&reopened).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        assert_eq!(reopened_key, key);
        let healthy = {
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(reopened.analyzer());
            assert!(scope.store_error().is_none());
            acquire(
                &reopened,
                adapter,
                &FieldSlotIndexCache::default(),
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap()
        };
        assert_eq!(healthy.kind, FieldSlotIndexAcquisitionKind::Built);
        assert!(healthy.published);
        assert_eq!(field_slot_incomplete_count(&healthy.index), 0);
        let replayed = acquire(
            &reopened,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .unwrap();
        assert_eq!(replayed.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        assert_eq!(field_slot_incomplete_count(&replayed.index), 0);
    }

    #[test]
    fn operational_store_failure_is_typed_and_does_not_fill_the_ready_cache() {
        let project = field_slot_project();
        let adapter = type_flow_adapter(Language::Python).expect("Python type-flow adapter");
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let cold_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("cold persisted workspace builds");
        let mut cold_budget = SemanticBudget::default();
        let cold = acquire(
            &cold_workspace,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut cold_budget,
            &cancellation,
        )
        .expect("cold field-slot index builds");
        assert!(cold.published);
        drop(cold_workspace);

        let warm_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("warm persisted workspace builds");
        let store = warm_workspace
            .store()
            .expect("persisted workspace has a store");
        crate::analyzer::store::concrete_store_for_test(store.as_ref())
            .set_class_set_field_slot_operational_failure_for_test(true);
        let cache = FieldSlotIndexCache::default();
        let mut failed_budget = SemanticBudget::default();
        let failed = acquire(
            &warm_workspace,
            adapter,
            &cache,
            &mut failed_budget,
            &cancellation,
        )
        .expect("an operational store failure falls back to a fresh index");
        assert_eq!(failed.kind, FieldSlotIndexAcquisitionKind::Built);
        assert_eq!(
            failed.miss_reason,
            Some(FieldSlotIndexMissReason::StoreFailure)
        );
        assert!(!failed.published);

        crate::analyzer::store::concrete_store_for_test(store.as_ref())
            .set_class_set_field_slot_operational_failure_for_test(false);
        let mut recovered_budget = SemanticBudget::default();
        let recovered = acquire(
            &warm_workspace,
            adapter,
            &cache,
            &mut recovered_budget,
            &cancellation,
        )
        .expect("the durable index remains available after the operational failure");
        assert_eq!(recovered.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        assert_eq!(recovered.miss_reason, None);
        // The fallback caller still carries StoreError. Isolated descendant
        // fills can be retained, but complete_descendant_query refuses to
        // certify this caller, leaving FieldSlotIncomplete in its index.
        // Recovery reads the durable index under a clean query instead.
        assert_eq!(recovered.index.digest(), cold.index.digest());
    }

    #[hardwon(
        "5b11f64c8ae7+#5113: disjoint or unavailable roots must not prevent connected dynamic-write evidence"
    )]
    #[test]
    fn dynamic_write_survey_does_not_seed_disjoint_roots() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                concat!(
                    "class Value:\n    pass\n",
                    "def unrelated():\n    return Value()\n",
                    "def unrelated_indexed():\n    return [Value()][0]\n",
                    "def unrelated_opaque():\n    class Hidden:\n        pass\n    return Value()\n",
                    "def write(target, name):\n    setattr(target, name, 1)\n",
                    "def caller():\n    write(Value(), 'extra')\n",
                ),
            )
            .file("other.py", "def other():
    pass
")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let adapter = BlockingTypeFlowAdapter::python().without_hierarchy_block();
        let cancellation = crate::analyzer::semantic::CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.py"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedures = artifact
            .procedures()
            .iter()
            .map(|procedure| artifact.procedure_handle(procedure.id()).unwrap())
            .collect::<Vec<_>>();
        let mut collected = CollectedSlots::default();
        for procedure in &procedures {
            collect_procedure(
                &workspace,
                &adapter,
                procedure,
                &mut collected,
                &cancellation,
            )
            .unwrap();
        }
        assert_eq!(collected.dynamic_writes.len(), 1);
        let mut slots = FieldSlotIndex::finish(
            &workspace,
            &AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer()),
            &adapter,
            collected.clone(),
            &mut FinishCache::default(),
            &cancellation,
        )
        .unwrap();
        slots.store_survey.dynamic_effects = collected
            .dynamic_writes
            .iter()
            .map(|write| {
                ScopedDynamicWrite::open(
                    write.site.clone(),
                    write.names.clone(),
                    UnknownReason::UnmodeledLoad,
                )
            })
            .collect();
        for name in [
            "unrelated",
            "unrelated_indexed",
            "unrelated_opaque",
            "caller",
        ] {
            let root = procedures
                .iter()
                .find(|procedure| {
                    procedure
                        .semantics()
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap();
            adapter.constructed_queries.store(0, Ordering::Relaxed);
            let effects = super::super::dynamic_stores::survey(
                &workspace,
                &adapter,
                &slots,
                std::slice::from_ref(root),
                &collected.dynamic_writes,
                ValueFlowCache::default(),
                &mut budget,
                &mut SolverBudget::default(),
                &cancellation,
            )
            .unwrap();
            if name != "caller" {
                assert_eq!(
                    adapter.constructed_queries.load(Ordering::Relaxed),
                    0,
                    "the reverse caller walk proves this root cannot reach the surveyed write"
                );
                assert!(effects[0].classes.is_empty());
                assert!(!effects[0].global);
                assert_eq!(effects[0].evidence.reason, None);
            } else {
                assert!(
                    effects[0]
                        .classes
                        .iter()
                        .any(|class| class.qualified_name() == "app.Value"),
                    "the connected caller must contribute its actual receiver: {effects:?}"
                );
                assert!(adapter.constructed_queries.load(Ordering::Relaxed) > 0);
                // A reference that cannot mount its recorded artifact must not
                // prevent the next connected root from supplying its evidence.
                let other = workspace
                    .materialize_program_semantics(
                        &project.file("other.py"),
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .unwrap();
                let valid = crate::analyzer::semantic::SemanticProcedureReference::of(root);
                let mut unavailable = valid.clone();
                unavailable.key = other.available_value().unwrap().key().clone();
                let recovered = super::super::dynamic_stores::survey_references(
                    &workspace,
                    &adapter,
                    &slots,
                    &[unavailable, valid],
                    &collected.dynamic_writes,
                    ValueFlowCache::default(),
                    &mut budget,
                    &mut SolverBudget::default(),
                    &cancellation,
                )
                .expect("an unavailable root must not abort the dynamic survey");
                assert!(
                    recovered[0]
                        .classes
                        .iter()
                        .any(|class| class.qualified_name() == "app.Value")
                );
                let provider = crate::value_flow::WorkspaceValueFlowProvider::new(
                    &workspace,
                    crate::value_flow::ValueFlowCache::default(),
                );
                let stopped = super::super::plan::TypeFlowDiscovery::new(
                    root,
                    &provider,
                    ClosureLimits { max_procedures: 1 },
                    &mut budget,
                    &cancellation,
                )
                .unwrap();
                assert!(
                    !stopped.excludes_procedures(
                        collected
                            .dynamic_writes
                            .iter()
                            .map(|write| &write.procedure)
                    ),
                    "a procedure cap must not hide the connected write"
                );
            }
        }
    }

    #[hardwon("94038d26179f: an already-open dynamic write still scheduled field-slot survey work")]
    #[test]
    fn dynamic_write_survey_skips_roots_that_only_reach_open_writes() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "app.py",
                concat!(
                    "class Value:\n    pass\n",
                    "def open_write(name):\n    setattr([Value()][0], name, 1)\n",
                    "def redundant(name):\n    value = Value()\n    open_write(name)\n",
                    "def pending_write(name):\n    setattr(Value(), name, 1)\n",
                ),
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let adapter = BlockingTypeFlowAdapter::python().without_hierarchy_block();
        let cancellation = crate::analyzer::semantic::CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("app.py"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedures = artifact
            .procedures()
            .iter()
            .map(|procedure| artifact.procedure_handle(procedure.id()).unwrap())
            .collect::<Vec<_>>();
        let mut collected = CollectedSlots::default();
        for procedure in &procedures {
            collect_procedure(
                &workspace,
                &adapter,
                procedure,
                &mut collected,
                &cancellation,
            )
            .unwrap();
        }
        assert_eq!(collected.dynamic_writes.len(), 2);
        let slots = FieldSlotIndex::finish(
            &workspace,
            &AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer()),
            &adapter,
            collected.clone(),
            &mut FinishCache::default(),
            &cancellation,
        )
        .unwrap();
        let root = |name| {
            procedures
                .iter()
                .find(|procedure| {
                    procedure
                        .semantics()
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some(name)
                })
                .unwrap()
                .clone()
        };
        let mut outcomes = Vec::new();
        for roots in [
            vec![root("open_write"), root("pending_write")],
            vec![root("open_write"), root("redundant"), root("pending_write")],
        ] {
            adapter.constructed_queries.store(0, Ordering::Relaxed);
            let effects = super::super::dynamic_stores::survey(
                &workspace,
                &adapter,
                &slots,
                &roots,
                &collected.dynamic_writes,
                ValueFlowCache::default(),
                &mut SemanticBudget::default(),
                &mut SolverBudget::default(),
                &cancellation,
            )
            .unwrap();
            let open = effects
                .iter()
                .find(|effect| effect.evidence.reason.is_some())
                .unwrap();
            assert_eq!(open.evidence.reason, Some(UnknownReason::UnmodeledLoad));
            let pending = effects
                .iter()
                .find(|effect| effect.evidence.reason.is_none())
                .unwrap();
            assert!(
                pending
                    .classes
                    .iter()
                    .any(|class| class.qualified_name() == "app.Value"),
                "the pending write must still receive its actual class: {effects:?}"
            );
            outcomes.push((effects, adapter.constructed_queries.load(Ordering::Relaxed)));
        }
        assert_eq!(
            outcomes[0].0, outcomes[1].0,
            "adding the redundant root cannot change effects"
        );
        assert_eq!(
            outcomes[0].1, outcomes[1].1,
            "a root that reaches only an already-open write must not seed another plan"
        );
    }

    #[hardwon("5b1cf9d35082: resolver-budget incomplete field slots were reused or persisted")]
    #[test]
    fn resolver_budget_incomplete_field_slots_are_never_cached_or_persisted() {
        let project = field_slot_project();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace builds");
        let adapter = BlockingTypeFlowAdapter::python()
            .with_constructed_seed(ClassSeed::Unknown(UnknownReason::SemanticBudget))
            .without_hierarchy_block()
            .with_semantics(
                crate::analyzer::semantic::AdapterSemanticsVersion::hash_bytes(
                    "python-semantic-budget-seed-test",
                    b"v1",
                )
                .expect("test adapter identity is named"),
            );
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();

        for _ in 0..2 {
            let mut budget = SemanticBudget::default();
            let acquired = acquire(&workspace, &adapter, &cache, &mut budget, &cancellation)
                .expect("resolver-budget classification returns an honest incomplete index");
            assert_eq!(acquired.kind, FieldSlotIndexAcquisitionKind::Built);
            assert!(!acquired.published);
            assert!(!acquired.index.is_persistable());
            assert!(acquired.index.semantic_budget_exhausted());
            assert_eq!(acquired.index.semantic_budget_exhaustion(), None);
            assert!(acquired.index.slots().iter().any(|slot| {
                slot.atoms.iter().any(|(atom, _)| {
                    matches!(atom, ClassAtom::Unknown(UnknownReason::FieldSlotIncomplete))
                })
            }));
        }

        let key = field_slot_persistence_key(
            &workspace,
            &adapter,
            WorkspaceIcfgProvider::new(&workspace).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .expect("persisted workspace has a field-slot key");
        assert!(
            workspace
                .store()
                .expect("persisted workspace has a store")
                .class_set_field_slot_index(&key, &cancellation)
                .expect("field-slot lookup succeeds")
                .is_none()
        );
    }

    #[test]
    #[hardwon("#21670: field-slot indexes built under resident refusal were shared")]
    fn field_slots_retention_refusal_is_request_only() {
        let project = field_slot_project();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            project.project_dyn(),
            AnalyzerConfig::default(),
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1),
        )
        .unwrap();
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        for _ in 0..2 {
            let memory =
                brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
            let peak = memory.begin_scope_peak();
            let mut budget = SemanticBudget::default().with_execution_memory(memory);
            let acquired =
                acquire(&workspace, adapter, &cache, &mut budget, &cancellation).unwrap();
            assert_eq!(acquired.kind, FieldSlotIndexAcquisitionKind::Built);
            assert_eq!(acquired.index.admission, FieldSlotAdmission::RequestOnly);
            assert!(!acquired.published);
            assert!(peak.replay_unproven());
        }
    }

    #[test]
    #[hardwon("#21670: dynamic survey construction peaks disappeared from field-slot cache hits")]
    fn field_slots_dynamic_survey_receipt_is_memory_only_and_replayed() {
        use brokk_bifrost_core::execution_memory_budget::{
            ArtifactConstructionReceiptBuilder, ArtifactReceiptEntry, ExecutionMemoryBudget,
        };
        let project = InlineTestProject::with_language(Language::Python).with_git().file(
            "app.py", "class Value:\n    pass\ndef write(target, name):\n    setattr(target, name, 1)\ndef caller():\n    write(Value(), 'extra')\n",
        ).build();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .unwrap();
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let cache = FieldSlotIndexCache::default();
        let memory = ExecutionMemoryBudget::unlimited();
        let cold_peak = memory.begin_scope_peak();
        let mut budget = SemanticBudget::default().with_execution_memory(memory.clone());
        SURVEY_RECEIPT_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(|budget| {
                let mut builder = ArtifactConstructionReceiptBuilder::default();
                builder.record(ArtifactReceiptEntry {
                    key_fingerprint: [42; 32],
                    construction_peak: 1_000_000_000,
                    live_offset_bytes: 17,
                });
                builder.record_self(
                    brokk_bifrost_core::execution_memory_budget::SelfPeakReceiptEntry {
                        origin_id: 999,
                        construction_peak: 10,
                        live_offset_bytes: 0,
                    },
                );
                budget.record_construction_receipt(&builder.finish());
            }));
        });
        let cold = acquire(&workspace, adapter, &cache, &mut budget, &cancellation).unwrap();
        assert_eq!(cold.index.admission, FieldSlotAdmission::MemoryOnly);
        let entry = cold
            .index
            .construction_receipt
            .entries
            .iter()
            .find(|entry| entry.key_fingerprint == [42; 32])
            .expect("survey entry is preserved");
        assert_eq!(entry.construction_peak, 1_000_000_000);
        assert!(entry.live_offset_bytes >= 17);
        assert!(
            cold.index
                .construction_receipt
                .self_entries
                .iter()
                .any(|entry| entry.construction_peak >= 10)
        );
        let peak_before_replay = cold_peak.additional_bytes();
        let _intervening = memory.try_reserve(40).unwrap();
        assert!(
            cold.index
                .replay_mounted_artifacts(&mut budget, &cancellation)
        );
        assert_eq!(cold_peak.additional_bytes(), peak_before_replay);
        let key = field_slot_persistence_key(
            &workspace,
            adapter,
            WorkspaceIcfgProvider::new(&workspace).behavior_identity(),
            &SemanticModelInput::ModelFree,
        )
        .unwrap();
        assert!(
            workspace
                .store()
                .unwrap()
                .class_set_field_slot_index(&key, &cancellation)
                .unwrap()
                .is_none()
        );
        let memory = ExecutionMemoryBudget::unlimited();
        let warm_peak = memory.begin_scope_peak();
        let mut warm_budget = SemanticBudget::default().with_execution_memory(memory);
        let warm = acquire(&workspace, adapter, &cache, &mut warm_budget, &cancellation).unwrap();
        assert_eq!(warm.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert_eq!(warm_peak.additional_bytes(), cold_peak.additional_bytes());
    }

    #[test]
    #[hardwon("#21670: field-slot dynamic survey refusal escaped the build receipt")]
    fn field_slots_dynamic_survey_retention_refusal_is_request_only() {
        use std::{cell::RefCell, rc::Rc};
        let project = InlineTestProject::with_language(Language::Python).with_git().file(
            "app.py", "class Value:\n    pass\ndef write(target, name):\n    setattr(target, name, 1)\ndef caller():\n    write(Value(), 'extra')\n",
        ).build();
        let workspace = WorkspaceAnalyzer::build_persisted_with_budget(
            project.project_dyn(),
            AnalyzerConfig::default(),
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1),
        )
        .unwrap();
        let adapter = type_flow_adapter(Language::Python).unwrap();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let peak = memory.begin_scope_peak();
        let mut budget = SemanticBudget::default().with_execution_memory(memory);
        let survey_receipt = Rc::new(RefCell::new(None));
        let capture = Rc::clone(&survey_receipt);
        SURVEY_RECEIPT_HOOK.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |budget| {
                *capture.borrow_mut() = Some(budget.replay_snapshot());
            }))
        });
        let index = acquire(
            &workspace,
            adapter,
            &FieldSlotIndexCache::default(),
            &mut budget,
            &cancellation,
        )
        .unwrap();
        let snapshot = survey_receipt
            .borrow_mut()
            .take()
            .expect("dynamic survey must run");
        assert!(
            budget.construction_receipt_since(&snapshot).unproven,
            "the survey itself must consume an H3 artifact"
        );
        assert_eq!(index.index.admission, FieldSlotAdmission::RequestOnly);
        assert!(!index.published);
        assert!(peak.replay_unproven());
    }

    #[test]
    #[hardwon("#21670: field-slot memory hits omitted artifact construction peaks")]
    fn ephemeral_field_slots_reuse_memory_without_durable_store() {
        let project = field_slot_project();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            project.project_dyn(),
            AnalyzerConfig::default(),
        )
        .expect("ephemeral workspace builds");
        let adapter = type_flow_adapter(Language::Python).expect("Python type-flow adapter");
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();

        let cold_memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let cold_peak = cold_memory.begin_scope_peak();
        let mut cold_budget = SemanticBudget::default().with_execution_memory(cold_memory);
        let cold = acquire(&workspace, adapter, &cache, &mut cold_budget, &cancellation)
            .expect("ephemeral index builds");
        assert_eq!(cold.kind, FieldSlotIndexAcquisitionKind::Built);
        assert_eq!(
            cold.miss_reason,
            Some(FieldSlotIndexMissReason::NoPersistentStore)
        );
        assert!(!cold.published);

        let warm_memory =
            brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget::unlimited();
        let warm_peak = warm_memory.begin_scope_peak();
        let mut warm_budget = SemanticBudget::default().with_execution_memory(warm_memory);
        let warm = acquire(&workspace, adapter, &cache, &mut warm_budget, &cancellation)
            .expect("ephemeral index reuses memory");
        assert_eq!(warm.kind, FieldSlotIndexAcquisitionKind::MemoryHit);
        assert_eq!(warm.miss_reason, None);
        assert!(!warm.published);
        assert!(Arc::ptr_eq(&cold.index, &warm.index));
        assert_eq!(cold.index.digest(), warm.index.digest());
        let construction_peak = warm
            .index
            .mounted_artifacts
            .iter()
            .map(|artifact| artifact.construction_peak)
            .max()
            .unwrap();
        assert!(construction_peak > 0);
        assert_eq!(warm_peak.additional_bytes(), construction_peak as usize);
        assert_eq!(cold_peak.additional_bytes(), warm_peak.additional_bytes());
        let mut replayed = artifact_census(&warm.index);
        replayed.nested_entries += warm.index.mounted_artifacts.len();
        assert_eq!(warm_budget.used(), replayed);
    }

    /// The tripwire is a `debug_assert!`, so builds without debug assertions
    /// (`--profile measure`, `--release`) never panic here.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(
        expected = "#7262/#8880: FieldSlotIndex memory hit during taint Output receipt capture"
    )]
    fn taint_output_receipt_rejects_field_slot_memory_hit() {
        let project = field_slot_project();
        let workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("persisted workspace builds");
        let adapter = type_flow_adapter(Language::Python).expect("Python type-flow adapter");
        let cache = FieldSlotIndexCache::default();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let cold = acquire(
            &workspace,
            adapter,
            &cache,
            &mut SemanticBudget::default(),
            &cancellation,
        )
        .expect("cold index builds");
        assert_eq!(cold.kind, FieldSlotIndexAcquisitionKind::Built);
        let _capture = AnalyzerQueryScope::capturing_taint_output_receipt(workspace.analyzer());
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
            workspace.analyzer(),
            || {
                acquire(
                    &workspace,
                    adapter,
                    &cache,
                    &mut SemanticBudget::default(),
                    &cancellation,
                )
                .expect("warm index lookup");
            },
        );
    }

    #[test]
    fn public_workspace_solve_publishes_the_field_slot_index() {
        let project = InlineTestProject::with_language(Language::Python)
            .with_git()
            .file(
                "app.py",
                concat!(
                    "class Stored:\n",
                    "    pass\n",
                    "\n",
                    "class Box:\n",
                    "    def __init__(self):\n",
                    "        self.value = Stored()\n",
                    "\n",
                    "    def read(self):\n",
                    "        return self.value\n",
                ),
            )
            .build();
        let cancellation = crate::analyzer::semantic::CancellationToken::new();
        let cold_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("cold persisted workspace builds");
        crate::test_support::ensure_test_semantic_ir(&cold_workspace);
        assert!(
            cold_workspace
                .analyzer()
                .current_thread_read_ledger()
                .is_none()
        );
        let semantic_model_input = SemanticModelInput::capture(cold_workspace.analyzer());
        solve_type_flow_workspace(
            &cold_workspace,
            ClosureLimits { max_procedures: 64 },
            SolverBudget::default(),
            &cancellation,
        )
        .expect("the public workspace solve completes");
        drop(cold_workspace);

        let warm_workspace =
            WorkspaceAnalyzer::build_persisted(project.project_dyn(), AnalyzerConfig::default())
                .expect("warm persisted workspace builds");
        let adapter = type_flow_adapter(Language::Python).expect("Python has a type-flow adapter");
        let provider = WorkspaceIcfgProvider::with_semantic_model_input(
            &warm_workspace,
            semantic_model_input.clone(),
        );
        let mut warm_budget = SemanticBudget::default();
        let warm = FieldSlotIndex::acquire(
            &warm_workspace,
            adapter,
            provider.behavior_identity(),
            semantic_model_input,
            &FieldSlotIndexCache::default(),
            ValueFlowCache::default(),
            &mut warm_budget,
            &cancellation,
        )
        .expect("the public workspace solve published its field-slot index");
        assert_eq!(warm.kind, FieldSlotIndexAcquisitionKind::PersistentHit);
        assert!(warm.index.is_shareable());
        assert!(
            warm_workspace
                .analyzer()
                .current_thread_read_ledger()
                .is_none()
        );
    }
}
