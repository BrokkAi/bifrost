//! Stable reusable procedure-summary contracts above query-local tabulation.
//!
//! The summary data (ports, transfers, effects, evidence, procedure summaries,
//! external summary sets and boundary composition) lives in
//! `brokk-bifrost-flow-api`. This module keeps complete-only in-memory
//! publication, dependency indexes and recursive-batch validation.

use std::mem::{size_of, size_of_val};
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::{cmp::Reverse, collections::BinaryHeap};

use crate::analyzer::invalidation::{
    ArtifactVerdict, DerivedArtifactId, InvalidationReason, RetentionReason,
};
use crate::analyzer::semantic::StableDigest;
use crate::hash::{HashMap, HashSet};

pub use brokk_bifrost_flow_api::dataflow::reusable_summary::*;
pub use brokk_bifrost_flow_api::dataflow::summary_key::*;

pub use brokk_bifrost_flow_lib::engine::{SummaryPublicationOutcome, SummaryRepositoryLimits};

/// The inverted retained-dependency closure of every published summary (#2449).
///
/// A [`SemanticProcedureSummary`] names the summaries it consumed, so the
/// forward direction ("what did this need?") is already exact. The reverse
/// direction ("who needed this?") is the one an incremental run asks after an
/// edit, and nothing recorded it. This index records it at publication time,
/// which is the only moment both ends of every edge are known to be valid --
/// `validate_dependencies` has just proved that each `Complete` dependency is
/// present and each `Recursive` dependency is in the same atomic batch.
///
/// Edges are keyed by [`ProcedureSummaryIdentity`] rather than by
/// [`ProcedureSummaryKey`]. That is the whole point: a dependent's edge names
/// the callee it called, and the callee's own dependency closure is not
/// something the dependent chose or can observe. Keying on the full key would
/// make the index unusable for the question it exists to answer, because a
/// callee whose own dependency moved would no longer be findable under the key
/// its callers recorded.
///
/// Bounds: one entry per published summary plus one edge per retained
/// dependency, so the index is bounded by the repository's own
/// `max_entries` times `MAX_SUMMARY_DEPENDENCIES` and needs no separate limit.
#[derive(Debug, Default)]
pub struct SummaryReverseDependencyIndex {
    /// Callee identity -> the keys of every published summary that retained it.
    ///
    /// The dependent lists are kept sorted by `ProcedureSummaryKey` order
    /// rather than collected into a `HashSet` and sorted per query. Two
    /// reasons: iteration order then depends on the keys alone, so two
    /// repositories that published the same summaries in different orders
    /// answer identically (publication order is deterministic today, but that
    /// is a property of one producer, not of this index); and a dependent list
    /// is short and read once per invalidation query, so paying an ordered
    /// insert once beats sorting on every read.
    ///
    /// Every published summary gets an entry even when nothing depends on it,
    /// so an empty answer means "proved empty" and a missing entry means "no
    /// evidence". Collapsing those two is how an incremental run publishes a
    /// stale clean verdict.
    dependents: HashMap<ProcedureSummaryIdentity, Vec<ProcedureSummaryKey>>,
}

impl SummaryReverseDependencyIndex {
    /// Every published summary that retained `callee`, in key order.
    ///
    /// An unrecorded callee yields an empty iterator. A caller that must not
    /// confuse "nothing depends on it" with "nothing is known about it" asks
    /// [`Self::records`] first.
    pub fn dependents_of(
        &self,
        callee: &ProcedureSummaryIdentity,
    ) -> impl Iterator<Item = &ProcedureSummaryKey> {
        self.dependents
            .get(callee)
            .map_or(&[][..], Vec::as_slice)
            .iter()
    }

    /// Whether this index holds reverse-dependency evidence for `callee`.
    pub fn records(&self, callee: &ProcedureSummaryIdentity) -> bool {
        self.dependents.contains_key(callee)
    }

    /// The number of callee identities this index holds evidence for.
    pub fn recorded_callees(&self) -> usize {
        self.dependents.len()
    }

    /// The total number of retained reverse edges.
    pub fn edges(&self) -> usize {
        self.dependents.values().map(Vec::len).sum()
    }

    /// Conservative retained size of the index and its cloned keys.
    pub fn retained_bytes(&self) -> usize {
        self.dependents
            .iter()
            .map(|(identity, dependents)| {
                size_of::<ProcedureSummaryIdentity>()
                    .saturating_add(identity_heap_bytes(identity))
                    .saturating_add(size_of_val(dependents.as_slice()))
                    .saturating_add(
                        dependents
                            .iter()
                            .map(procedure_key_heap_bytes)
                            .fold(0_usize, usize::saturating_add),
                    )
            })
            .fold(0_usize, usize::saturating_add)
    }

    /// Record one newly published summary's outgoing edges in reverse.
    fn record(&mut self, summary: &SemanticProcedureSummary) {
        self.dependents
            .entry(summary.key().identity().clone())
            .or_default();
        for dependency in summary.dependencies() {
            let dependents = self
                .dependents
                .entry(dependency.identity().clone())
                .or_default();
            if let Err(position) = dependents.binary_search(summary.key()) {
                dependents.insert(position, summary.key().clone());
            }
        }
    }

    fn clear(&mut self) {
        self.dependents.clear();
    }
}

/// One published dependent's reuse verdict against a recomputed dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependentVerdict {
    dependent: ProcedureSummaryKey,
    verdict: ArtifactVerdict,
}

impl DependentVerdict {
    /// The key the dependent was published under, before any recomputation.
    pub const fn dependent(&self) -> &ProcedureSummaryKey {
        &self.dependent
    }

    pub const fn verdict(&self) -> &ArtifactVerdict {
        &self.verdict
    }
}

fn record_retained_summary(
    attribution: &crate::analyzer::workspace_authority::OwnedMemoCapability,
    key: &ProcedureSummaryKey,
    summary: Option<&SemanticProcedureSummary>,
) {
    SummaryReadRecorder::new(attribution.analyzer()).summary_read(
        key.identity(),
        summary.map_or_else(
            crate::analyzer::read_ledger::absent_summary_digest,
            SemanticProcedureSummary::public_content_digest,
        ),
        summary.map_or(&[], SemanticProcedureSummary::dependencies),
    );
}

/// Query-owned reader and publisher of a bounded standalone repository.
#[derive(Debug)]
pub struct CompleteSummaryRepository {
    storage: CompleteSummaryStorage,
    attribution: crate::analyzer::workspace_authority::OwnedMemoCapability,
}

impl CompleteSummaryRepository {
    pub fn new(attribution: crate::analyzer::workspace_authority::OwnedMemoCapability) -> Self {
        Self::with_limits(SummaryRepositoryLimits::default(), attribution)
    }
    pub fn with_limits(
        limits: SummaryRepositoryLimits,
        attribution: crate::analyzer::workspace_authority::OwnedMemoCapability,
    ) -> Self {
        Self {
            storage: CompleteSummaryStorage::with_limits(limits),
            attribution,
        }
    }
    pub fn get(&self, key: &ProcedureSummaryKey) -> Option<&SemanticProcedureSummary> {
        let answer = self.storage.get(key);
        if answer.is_some() {
            record_retained_summary(&self.attribution, key, answer);
        }
        answer
    }
    pub fn get_observed(
        &self,
        key: &ProcedureSummaryKey,
        observer: &dyn SummaryReadObserver,
    ) -> Option<&SemanticProcedureSummary> {
        let answer = self.get(key);
        observer.summary_read(
            key.identity(),
            answer.map_or_else(
                crate::analyzer::read_ledger::absent_summary_digest,
                SemanticProcedureSummary::public_content_digest,
            ),
            answer.map_or(&[], SemanticProcedureSummary::dependencies),
        );
        answer
    }
    pub fn publish(
        &mut self,
        summary: SemanticProcedureSummary,
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError> {
        self.storage.publish(summary)
    }
    pub fn publish_scc(
        &mut self,
        summaries: Vec<SemanticProcedureSummary>,
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError> {
        self.storage.publish_scc(summaries)
    }
    pub fn len(&self) -> usize {
        self.storage.len()
    }
    pub fn is_empty(&self) -> bool {
        self.storage.is_empty()
    }
    pub const fn retained_bytes(&self) -> usize {
        self.storage.retained_bytes()
    }
    pub const fn limits(&self) -> SummaryRepositoryLimits {
        self.storage.limits()
    }
    pub fn clear(&mut self) {
        self.storage.clear();
    }
    pub fn reverse_dependencies(&self) -> &SummaryReverseDependencyIndex {
        self.record_index();
        self.storage.reverse_dependencies()
    }
    pub fn dependents_of(
        &self,
        callee: &ProcedureSummaryIdentity,
    ) -> impl Iterator<Item = &ProcedureSummaryKey> {
        self.record_index();
        self.storage.dependents_of(callee)
    }
    pub fn dependent_verdicts(
        &self,
        before: &SemanticProcedureSummary,
        after: &SemanticProcedureSummary,
    ) -> Result<Vec<DependentVerdict>, InvalidationReason> {
        self.record_index();
        self.storage.dependent_verdicts(before, after)
    }
    pub fn public_content_for_identity(&self, identity: StableDigest) -> Option<StableDigest> {
        self.record_index();
        self.storage.public_content_for_identity(identity)
    }
    fn record_index(&self) {
        for summary in self.storage.entries.values() {
            record_retained_summary(&self.attribution, summary.key(), Some(summary));
        }
        // Reverse lookup includes negative membership in this complete index.
        self.attribution.analyzer().record_read(
            self.attribution
                .analyzer()
                .workspace_scope_read_key(&crate::analyzer::Language::ALL),
        );
    }
}

/// Complete in-memory summaries with preflighted atomic SCC publication.
#[derive(Debug)]
struct CompleteSummaryStorage {
    entries: HashMap<ProcedureSummaryKey, SemanticProcedureSummary>,
    reverse_dependencies: SummaryReverseDependencyIndex,
    retained_bytes: usize,
    limits: SummaryRepositoryLimits,
}

/// Workspace-owned synchronization around complete semantic summaries.
///
/// The inner repository deliberately remains the validator for dependency
/// closure and atomic recursive-component publication. This wrapper changes
/// only ownership: typestate, concurrency, and later flow clients can share
/// the same content-keyed rows without exposing a lock guard or duplicating a
/// cache per analysis family.
#[derive(Debug)]
pub(crate) struct ProductionSemanticSummaryStorage {
    state: Mutex<CompleteSummaryStorage>,
}

#[derive(Debug)]
pub struct ProductionSemanticSummaryRepository {
    storage: Arc<ProductionSemanticSummaryStorage>,
    attribution: crate::analyzer::workspace_authority::OwnedMemoCapability,
}

/// One exact dependency closure recovered from retained complete summaries.
///
/// Rows and component ranges use the same dependency-first order required by
/// [`ProductionSemanticSummaryRepository::publish_components`]. Stable summary
/// rows are owned clones; no repository lock or generation-local handle escapes
/// the lookup.
pub use brokk_bifrost_flow_lib::engine::RetainedSemanticSummaryClosure;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum RetainedSummaryComponent {
    Procedure(Box<ProcedureSummaryKey>),
    Recursive(SummaryRecursiveGroupKey),
}

impl Default for ProductionSemanticSummaryStorage {
    fn default() -> Self {
        Self::with_limits(SummaryRepositoryLimits::default())
    }
}

impl ProductionSemanticSummaryStorage {
    pub(crate) fn with_limits(limits: SummaryRepositoryLimits) -> Self {
        Self {
            state: Mutex::new(CompleteSummaryStorage::with_limits(limits)),
        }
    }

    pub(crate) fn reader(
        self: &Arc<Self>,
        attribution: crate::analyzer::workspace_authority::OwnedMemoCapability,
    ) -> ProductionSemanticSummaryRepository {
        ProductionSemanticSummaryRepository {
            storage: Arc::clone(self),
            attribution,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn retention_census_for_test(
        self: &Arc<Self>,
        census: &mut brokk_bifrost_core::retention_census::RetentionCensus,
        family: &'static str,
    ) {
        use brokk_bifrost_core::retention_census::{
            AllocationAccounting, FamilyLifetime, ResidentWeightUnit, UnknownKind,
        };

        const LIFETIME: FamilyLifetime = FamilyLifetime::Persistent;
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        census.record_arc_allocation(
            Arc::clone(self),
            family,
            LIFETIME,
            "semantic-summary-storage-owner",
            std::mem::size_of::<Self>() as u64,
            AllocationAccounting::OutsideBudget,
        );
        census.record_resident_reading(
            family,
            LIFETIME,
            state.len() as u64,
            state.retained_bytes() as u64,
            ResidentWeightUnit::BytesEstimate,
        );
        census.record_unknown(
            family,
            LIFETIME,
            UnknownKind::NativeBytes,
            "semantic-entry-map-reverse-index-and-nested-summary-capacity",
        );
        census.record_unknown(
            family,
            LIFETIME,
            UnknownKind::ActivePins,
            "semantic_summary_reader_arc_pins_not_enumerated",
        );
    }
}

impl ProductionSemanticSummaryRepository {
    pub fn with_limits(
        limits: SummaryRepositoryLimits,
        attribution: crate::analyzer::workspace_authority::OwnedMemoCapability,
    ) -> Self {
        Arc::new(ProductionSemanticSummaryStorage::with_limits(limits)).reader(attribution)
    }

    fn record_summary(
        &self,
        key: &ProcedureSummaryKey,
        summary: Option<&SemanticProcedureSummary>,
    ) {
        record_retained_summary(&self.attribution, key, summary);
    }

    pub fn get(&self, key: &ProcedureSummaryKey) -> Option<SemanticProcedureSummary> {
        let state = self.state();
        let answer = state.get(key);
        if answer.is_some() {
            self.record_summary(key, answer);
        }
        answer.cloned()
    }

    /// [`Self::get`], announced to `observer` through the shared repository.
    pub fn get_observed(
        &self,
        key: &ProcedureSummaryKey,
        observer: &dyn SummaryReadObserver,
    ) -> Option<SemanticProcedureSummary> {
        let state = self.state();
        let answer = state.get_observed(key, observer);
        self.record_summary(key, answer);
        answer.cloned()
    }

    /// Recover the complete retained dependency closure for exact root
    /// identities.
    ///
    /// A root identity deliberately omits its dependency fingerprint. The
    /// repository can supply that missing part only when exactly one base
    /// summary is retained for the identity. Historical ambiguity, a missing
    /// exact dependency, or an incomplete recursive component rejects the
    /// whole lookup; no arbitrary retained revision is selected.
    pub fn complete_closure(
        &self,
        roots: &[ProcedureSummaryIdentity],
    ) -> Option<RetainedSemanticSummaryClosure> {
        let closure = self.state().complete_closure(roots)?;
        closure.observe(&SummaryReadRecorder::new(self.attribution.analyzer()));
        Some(closure)
    }

    /// The public content retained for one recorded summary identity.
    pub fn public_content_for_identity(
        &self,
        identity: crate::analyzer::semantic::ids::StableDigest,
    ) -> Option<crate::analyzer::semantic::ids::StableDigest> {
        self.state().public_content_for_identity(identity)
    }

    pub fn contains_all(&self, summaries: &[SemanticProcedureSummary]) -> bool {
        let state = self.state();
        summaries.iter().all(|summary| {
            let retained = state.get(summary.key());
            self.record_summary(summary.key(), retained);
            retained == Some(summary)
        })
    }

    /// Publish bottom-up summary components, keeping every recursive group
    /// atomic. Component ranges must partition `summaries` in publication
    /// order; malformed producer output is an internal contract violation.
    pub fn publish_components(
        &self,
        summaries: &[SemanticProcedureSummary],
        components: &[Range<usize>],
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError> {
        let mut expected_start = 0usize;
        let mut inserted = false;
        let mut state = self.state();
        for component in components {
            assert_eq!(
                component.start, expected_start,
                "summary component ranges form one ordered partition"
            );
            assert!(
                component.start < component.end && component.end <= summaries.len(),
                "summary component range is non-empty and in bounds"
            );
            let rows = summaries[component.clone()].to_vec();
            let outcome = if rows.len() == 1 && rows[0].recursive_group().is_none() {
                state.publish(
                    rows.into_iter()
                        .next()
                        .expect("one-row component retains one summary"),
                )
            } else {
                state.publish_scc(rows)
            }?;
            inserted |= outcome == SummaryPublicationOutcome::Inserted;
            expected_start = component.end;
        }
        assert_eq!(
            expected_start,
            summaries.len(),
            "summary component ranges cover every summary"
        );
        Ok(if inserted {
            SummaryPublicationOutcome::Inserted
        } else {
            SummaryPublicationOutcome::AlreadyPresent
        })
    }

    pub fn len(&self) -> usize {
        self.state().len()
    }

    pub fn is_empty(&self) -> bool {
        self.state().is_empty()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, CompleteSummaryStorage> {
        self.storage
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Default for CompleteSummaryStorage {
    fn default() -> Self {
        Self::with_limits(SummaryRepositoryLimits::default())
    }
}

impl CompleteSummaryStorage {
    pub fn with_limits(limits: SummaryRepositoryLimits) -> Self {
        Self {
            entries: HashMap::default(),
            reverse_dependencies: SummaryReverseDependencyIndex::default(),
            retained_bytes: 0,
            limits,
        }
    }

    pub fn get(&self, key: &ProcedureSummaryKey) -> Option<&SemanticProcedureSummary> {
        self.entries.get(key)
    }

    /// [`Self::get`], announced to `observer`.
    ///
    /// Every lookup that answers is announced, hit or miss, because both are
    /// answers a caller acted on: a hit is the summary it consumed, a miss is
    /// the absence it recomputed from. Absence is announced with the read
    /// ledger's own fixed absent digest so a recording and the verification
    /// that replays it cannot disagree about what "nothing" hashes to.
    pub fn get_observed(
        &self,
        key: &ProcedureSummaryKey,
        observer: &dyn SummaryReadObserver,
    ) -> Option<&SemanticProcedureSummary> {
        let retained = self.entries.get(key);
        observer.summary_read(
            key.identity(),
            retained.map_or_else(
                crate::analyzer::read_ledger::absent_summary_digest,
                SemanticProcedureSummary::public_content_digest,
            ),
            retained.map_or(&[], |summary| summary.dependencies()),
        );
        retained
    }

    fn complete_closure(
        &self,
        roots: &[ProcedureSummaryIdentity],
    ) -> Option<RetainedSemanticSummaryClosure> {
        let mut root_identities = roots.to_vec();
        root_identities.sort_unstable();
        root_identities.dedup();
        if root_identities.is_empty() {
            return Some(RetainedSemanticSummaryClosure {
                summaries: Vec::new(),
                components: Vec::new(),
            });
        }

        let base_key_for_identity =
            |identity: &ProcedureSummaryIdentity,
             recursive_group: Option<SummaryRecursiveGroupKey>| {
                let mut matching = self.entries.keys().filter(|key| {
                    key.identity() == identity
                        && key.composition_root().is_none()
                        && recursive_group.is_none_or(|group| key.recursive_group() == Some(group))
                });
                let key = matching.next()?.clone();
                matching.next().is_none().then_some(key)
            };

        let mut pending = Vec::with_capacity(root_identities.len());
        for identity in &root_identities {
            pending.push(base_key_for_identity(identity, None)?);
        }
        let mut selected = HashMap::<ProcedureSummaryKey, SemanticProcedureSummary>::default();
        while let Some(key) = pending.pop() {
            if selected.contains_key(&key) {
                continue;
            }
            let summary = self.entries.get(&key)?.clone();
            for dependency in summary.dependencies() {
                let dependency = match dependency {
                    SummaryDependencyKey::Complete(key) => key.as_ref().clone(),
                    SummaryDependencyKey::Recursive(identity) => {
                        base_key_for_identity(identity, Some(summary.recursive_group()?))?
                    }
                };
                pending.push(dependency);
            }
            selected.insert(key, summary);
        }

        let component_for = |key: &ProcedureSummaryKey| match key.recursive_group() {
            Some(group) => RetainedSummaryComponent::Recursive(group),
            None => RetainedSummaryComponent::Procedure(Box::new(key.clone())),
        };
        let mut members = HashMap::<RetainedSummaryComponent, Vec<ProcedureSummaryKey>>::default();
        for key in selected.keys() {
            members
                .entry(component_for(key))
                .or_default()
                .push(key.clone());
        }
        for (component, keys) in &mut members {
            keys.sort_unstable();
            if let RetainedSummaryComponent::Recursive(group) = component
                && keys.len() != group.member_count() as usize
            {
                return None;
            }
        }

        let mut dependencies =
            HashMap::<RetainedSummaryComponent, HashSet<RetainedSummaryComponent>>::default();
        let mut dependents =
            HashMap::<RetainedSummaryComponent, HashSet<RetainedSummaryComponent>>::default();
        for (key, summary) in &selected {
            let component = component_for(key);
            dependencies.entry(component.clone()).or_default();
            dependents.entry(component.clone()).or_default();
            for dependency in summary.dependencies() {
                let dependency_key = match dependency {
                    SummaryDependencyKey::Complete(key) => key.as_ref(),
                    SummaryDependencyKey::Recursive(identity) => {
                        let group = summary.recursive_group()?;
                        selected.keys().find(|key| {
                            key.identity() == identity.as_ref()
                                && key.recursive_group() == Some(group)
                        })?
                    }
                };
                let dependency_component = component_for(dependency_key);
                if dependency_component == component {
                    continue;
                }
                dependencies
                    .entry(component.clone())
                    .or_default()
                    .insert(dependency_component.clone());
                dependents
                    .entry(dependency_component)
                    .or_default()
                    .insert(component.clone());
            }
        }

        let mut remaining = dependencies
            .iter()
            .map(|(component, dependencies)| (component.clone(), dependencies.len()))
            .collect::<HashMap<_, _>>();
        let mut ready = remaining
            .iter()
            .filter_map(|(component, &count)| (count == 0).then_some(Reverse(component.clone())))
            .collect::<BinaryHeap<_>>();
        let mut summaries = Vec::with_capacity(selected.len());
        let mut components = Vec::with_capacity(members.len());
        while let Some(Reverse(component)) = ready.pop() {
            let started = summaries.len();
            for key in members.get(&component)? {
                summaries.push(selected.get(key)?.clone());
            }
            components.push(started..summaries.len());
            for dependent in dependents.get(&component).into_iter().flatten() {
                let count = remaining.get_mut(dependent)?;
                *count = count.checked_sub(1)?;
                if *count == 0 {
                    ready.push(Reverse(dependent.clone()));
                }
            }
        }
        (summaries.len() == selected.len()).then_some(RetainedSemanticSummaryClosure {
            summaries,
            components,
        })
    }

    /// The content digest retained under `identity`'s public fingerprint, for
    /// verifying a recorded summary read against another workspace.
    ///
    /// This is the same lookup [`Self::get_observed`] announces, asked the
    /// other way round: a recording named a summary by its identity's read
    /// fingerprint, and verification has only that fingerprint to ask with,
    /// because a read fingerprint folds an identity into 32 bytes and nothing
    /// can be read back out. Absence answers the ledger's absent digest, which
    /// is what the recording used for the same case.
    ///
    /// `None` means the question cannot be answered here: more than one
    /// summary is retained under one identity with different content, so no
    /// single digest describes what this repository would have served.
    pub fn public_content_for_identity(
        &self,
        identity: crate::analyzer::semantic::ids::StableDigest,
    ) -> Option<crate::analyzer::semantic::ids::StableDigest> {
        let mut answer = None;
        for (key, summary) in &self.entries {
            if key.identity().read_fingerprint() != identity {
                continue;
            }
            let content = summary.public_content_digest();
            match answer {
                None => answer = Some(content),
                Some(retained) if retained == content => {}
                Some(_) => return None,
            }
        }
        Some(answer.unwrap_or_else(crate::analyzer::read_ledger::absent_summary_digest))
    }

    /// The inverted dependency closure of everything published here (#2449).
    pub const fn reverse_dependencies(&self) -> &SummaryReverseDependencyIndex {
        &self.reverse_dependencies
    }

    /// Every published summary that retained `callee`, in key order.
    pub fn dependents_of(
        &self,
        callee: &ProcedureSummaryIdentity,
    ) -> impl Iterator<Item = &ProcedureSummaryKey> {
        self.reverse_dependencies.dependents_of(callee)
    }

    /// The reuse verdict for every published dependent of one procedure whose
    /// summary was recomputed from `before` to `after` (#2449).
    ///
    /// The two arguments are two revisions of the same procedure: `before` is
    /// what this repository published and the dependents consumed, `after` is
    /// what recomputing at the edited state produced. When the two publish the
    /// same output, every dependent is
    /// [`RetentionReason::DependencyOutputUnchanged`] no matter how far the
    /// callee's key moved; when the output differs, every dependent is
    /// [`InvalidationReason::DependencyArtifactChanged`].
    ///
    /// The error is not a failure. It is the typed answer for a callee this
    /// repository holds no reverse evidence about, and a caller that receives
    /// it must widen to recomputation rather than read the empty dependent set
    /// as a proof.
    pub fn dependent_verdicts(
        &self,
        before: &SemanticProcedureSummary,
        after: &SemanticProcedureSummary,
    ) -> Result<Vec<DependentVerdict>, InvalidationReason> {
        let callee = before.key().identity();
        let recomputed = DerivedArtifactId::procedure_summary(after.key().fingerprint());
        if !self.reverse_dependencies.records(callee) {
            return Err(InvalidationReason::ReverseDependencyEvidenceMissing {
                artifact: recomputed,
            });
        }
        let consumed = DerivedArtifactId::procedure_summary(before.key().fingerprint());
        let output_unchanged = before.output_equivalent(after);
        Ok(self
            .reverse_dependencies
            .dependents_of(callee)
            .map(|dependent| {
                let artifact = DerivedArtifactId::procedure_summary(dependent.fingerprint());
                let verdict = if output_unchanged {
                    ArtifactVerdict::Retained(RetentionReason::DependencyOutputUnchanged {
                        artifact,
                        dependency: consumed,
                    })
                } else {
                    ArtifactVerdict::Invalidated(InvalidationReason::DependencyArtifactChanged {
                        artifact,
                        dependency: consumed,
                        recomputed,
                    })
                };
                DependentVerdict {
                    dependent: dependent.clone(),
                    verdict,
                }
            })
            .collect())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    pub const fn limits(&self) -> SummaryRepositoryLimits {
        self.limits
    }

    /// Drop every retained revision so an owner can rotate repository generations.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.reverse_dependencies.clear();
        self.retained_bytes = 0;
    }

    pub fn publish(
        &mut self,
        summary: SemanticProcedureSummary,
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError> {
        validate_publishable(&summary)?;
        if summary.recursive_group().is_some() {
            return Err(SummaryPublicationError::RequiresAtomicScc);
        }
        self.validate_dependencies(&summary, &[])?;
        self.publish_preflighted(summary)
    }

    pub fn publish_scc(
        &mut self,
        summaries: Vec<SemanticProcedureSummary>,
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError> {
        let summary_refs = summaries.iter().collect::<Vec<_>>();
        let validated = validate_recursive_summary_batch(&summary_refs)?;
        for summary in &summaries {
            self.validate_dependencies(summary, &validated.identities)?;
        }

        let mut inserted = false;
        let mut added_entries = 0_usize;
        let mut added_bytes = 0_usize;
        for summary in &summaries {
            if let Some(existing) = self.entries.get(summary.key()) {
                if existing != summary {
                    return Err(SummaryPublicationError::ConflictingEntry);
                }
            } else {
                inserted = true;
                added_entries = added_entries.saturating_add(1);
                added_bytes = added_bytes.saturating_add(summary.retained_bytes());
            }
        }
        self.preflight_capacity(added_entries, added_bytes)?;
        for summary in summaries {
            if !self.entries.contains_key(summary.key()) {
                self.insert_preflighted(summary);
            }
        }
        Ok(if inserted {
            SummaryPublicationOutcome::Inserted
        } else {
            SummaryPublicationOutcome::AlreadyPresent
        })
    }

    fn publish_preflighted(
        &mut self,
        summary: SemanticProcedureSummary,
    ) -> Result<SummaryPublicationOutcome, SummaryPublicationError> {
        match self.entries.get(summary.key()) {
            Some(existing) if existing == &summary => Ok(SummaryPublicationOutcome::AlreadyPresent),
            Some(_) => Err(SummaryPublicationError::ConflictingEntry),
            None => {
                self.preflight_capacity(1, summary.retained_bytes())?;
                self.insert_preflighted(summary);
                Ok(SummaryPublicationOutcome::Inserted)
            }
        }
    }

    fn insert_preflighted(&mut self, summary: SemanticProcedureSummary) {
        self.retained_bytes = self.retained_bytes.saturating_add(summary.retained_bytes());
        self.reverse_dependencies.record(&summary);
        self.entries.insert(summary.key().clone(), summary);
    }

    fn validate_dependencies(
        &self,
        summary: &SemanticProcedureSummary,
        batch_identities: &[ProcedureSummaryIdentity],
    ) -> Result<(), SummaryPublicationError> {
        for dependency in summary.dependencies() {
            match dependency {
                SummaryDependencyKey::Complete(key) => {
                    if complete_dependency_is_internal(key, batch_identities) {
                        return Err(SummaryPublicationError::InternalDependencyMustBeRecursive);
                    }
                    if self.entries.contains_key(key) {
                        continue;
                    }
                    return Err(SummaryPublicationError::MissingDependency);
                }
                SummaryDependencyKey::Recursive(identity) => {
                    if batch_identities.binary_search(identity).is_err() {
                        return Err(SummaryPublicationError::MissingRecursiveDependency);
                    }
                }
            }
        }
        Ok(())
    }

    fn preflight_capacity(
        &self,
        added_entries: usize,
        added_bytes: usize,
    ) -> Result<(), SummaryPublicationError> {
        let (entries, bytes) = super::summary_capacity_totals(
            self.entries.len(),
            self.retained_bytes,
            added_entries,
            added_bytes,
        );
        if entries > self.limits.max_entries || bytes > self.limits.max_bytes {
            return Err(SummaryPublicationError::CapacityExceeded {
                entries,
                entry_limit: self.limits.max_entries,
                bytes,
                byte_limit: self.limits.max_bytes,
            });
        }
        Ok(())
    }
}

pub(crate) struct ValidatedRecursiveSummaryBatch {
    pub(crate) group: SummaryRecursiveGroupKey,
    identities: Vec<ProcedureSummaryIdentity>,
}

pub(crate) fn validate_recursive_summary_batch(
    summaries: &[&SemanticProcedureSummary],
) -> Result<ValidatedRecursiveSummaryBatch, SummaryPublicationError> {
    if summaries.is_empty() {
        return Err(SummaryPublicationError::EmptyScc);
    }
    if summaries.len() > MAX_SUMMARY_RECURSIVE_MEMBERS {
        return Err(SummaryPublicationError::TooManySccMembers {
            actual: summaries.len(),
            limit: MAX_SUMMARY_RECURSIVE_MEMBERS,
        });
    }
    for summary in summaries {
        validate_publishable(summary)?;
    }
    let batch_dependencies = summaries.iter().fold(0_usize, |total, summary| {
        total.saturating_add(summary.dependencies().len())
    });
    if batch_dependencies > MAX_SUMMARY_DEPENDENCIES {
        return Err(SummaryPublicationError::TooManySccDependencies {
            actual: batch_dependencies,
            limit: MAX_SUMMARY_DEPENDENCIES,
        });
    }

    let mut batch_keys = summaries
        .iter()
        .map(|summary| summary.key().clone())
        .collect::<Vec<_>>();
    batch_keys.sort_unstable();
    let original_len = batch_keys.len();
    batch_keys.dedup();
    if batch_keys.len() != original_len {
        return Err(SummaryPublicationError::DuplicateSccMember);
    }
    let mut identities = summaries
        .iter()
        .map(|summary| summary.key().identity().clone())
        .collect::<Vec<_>>();
    identities.sort_unstable();
    identities.dedup();
    if identities.len() != summaries.len() {
        return Err(SummaryPublicationError::DuplicateSccIdentity);
    }
    let mut external_dependencies = Vec::new();
    let mut recursive_edges = Vec::new();
    for summary in summaries {
        recursive_edges.extend_from_slice(summary.recursive_topology());
        for dependency in summary.dependencies() {
            match dependency {
                SummaryDependencyKey::Complete(key) => {
                    if complete_dependency_is_internal(key, &identities) {
                        return Err(SummaryPublicationError::InternalDependencyMustBeRecursive);
                    }
                    external_dependencies.push((**key).clone());
                }
                SummaryDependencyKey::Recursive(_) => {}
            }
        }
    }
    external_dependencies.sort_unstable();
    external_dependencies.dedup();
    recursive_edges.sort_unstable();
    recursive_edges.dedup();
    let group = SummaryRecursiveGroupKey::from_closure(
        &identities,
        &recursive_edges,
        &external_dependencies,
    )
    .map_err(SummaryPublicationError::InvalidSummary)?;
    if summaries
        .iter()
        .any(|summary| summary.recursive_group() != Some(group))
    {
        return Err(SummaryPublicationError::SccMembershipMismatch);
    }
    validate_recursive_topology(summaries, &identities, &recursive_edges)?;
    Ok(ValidatedRecursiveSummaryBatch { group, identities })
}

fn validate_recursive_topology(
    summaries: &[&SemanticProcedureSummary],
    identities: &[ProcedureSummaryIdentity],
    recursive_edges: &[SummaryRecursiveEdge],
) -> Result<(), SummaryPublicationError> {
    let mut forward = vec![Vec::new(); identities.len()];
    let mut reverse = vec![Vec::new(); identities.len()];
    let mut declared = vec![HashSet::default(); identities.len()];
    for summary in summaries {
        let source = identities
            .binary_search(summary.key().identity())
            .expect("batch identities are derived from the summaries");
        for dependency in summary.dependencies() {
            let SummaryDependencyKey::Recursive(target) = dependency else {
                continue;
            };
            let target = identities
                .binary_search(target)
                .map_err(|_| SummaryPublicationError::MissingRecursiveDependency)?;
            declared[source].insert(target);
        }
    }
    for edge in recursive_edges {
        let source = identities
            .binary_search(edge.caller())
            .map_err(|_| SummaryPublicationError::MissingRecursiveDependency)?;
        let target = identities
            .binary_search(edge.callee())
            .map_err(|_| SummaryPublicationError::MissingRecursiveDependency)?;
        if !declared[source].contains(&target) {
            return Err(SummaryPublicationError::MissingDeclaredRecursiveEdge);
        }
        forward[source].push(target);
        reverse[target].push(source);
    }
    if identities.len() == 1 && !forward[0].contains(&0) {
        return Err(SummaryPublicationError::SccNotStronglyConnected);
    }
    if !iterative_reaches_every_member(&forward) || !iterative_reaches_every_member(&reverse) {
        return Err(SummaryPublicationError::SccNotStronglyConnected);
    }
    Ok(())
}

fn iterative_reaches_every_member(edges: &[Vec<usize>]) -> bool {
    let mut visited = vec![false; edges.len()];
    let mut stack = vec![0_usize];
    while let Some(node) = stack.pop() {
        if visited[node] {
            continue;
        }
        visited[node] = true;
        stack.extend(edges[node].iter().copied().filter(|next| !visited[*next]));
    }
    visited.into_iter().all(|reached| reached)
}

fn validate_publishable(summary: &SemanticProcedureSummary) -> Result<(), SummaryPublicationError> {
    if !summary.completeness().is_complete() {
        return Err(SummaryPublicationError::IncompleteSummary);
    }
    Ok(())
}

#[cfg(test)]
mod attribution_tests {
    use super::*;
    use crate::analyzer::{ReadKey, capture_query_reads};

    #[test]
    fn summary_readers_retain_storage_but_follow_the_current_query_owner() {
        crate::test_support::with_leaf_semantic_summary(|workspace, summary| {
            let flow = crate::FlowWorkspaceState::default();
            let reader = flow.semantic_summaries(workspace);
            let (_, reads) = capture_query_reads(workspace.analyzer(), || {
                reader
                    .publish_components(
                        std::slice::from_ref(&summary),
                        std::slice::from_ref(&(0..1)),
                    )
                    .expect("publish");
                assert_eq!(reader.get(summary.key()).as_ref(), Some(&summary));
            });
            let key = ReadKey::semantic_artifact(summary.key().artifact());
            assert!(reads.keys().contains(&key));
            drop(reader);
            // Ordinary snapshot cloning deliberately creates a different query
            // registry. The reader must bind to that registry, not the old one.
            let next = workspace.clone();
            let reader = flow.semantic_summaries(&next);
            let (_, reads) = capture_query_reads(next.analyzer(), || {
                std::thread::scope(|threads| {
                    threads
                        .spawn(|| assert_eq!(reader.get(summary.key()).as_ref(), Some(&summary)))
                        .join()
                        .expect("summary helper panicked");
                });
            });
            assert!(reads.keys().contains(&key));
            assert_eq!(
                reader.len(),
                1,
                "backing storage survives the reader change"
            );
            let mut standalone = CompleteSummaryRepository::new(
                crate::analyzer::workspace_authority::workspace_memo_attribution(&next),
            );
            standalone
                .publish(summary.clone())
                .expect("standalone publication");
            let (_, reads) = capture_query_reads(next.analyzer(), || {
                assert_eq!(standalone.get(summary.key()), Some(&summary));
            });
            assert!(reads.keys().contains(&key));
        });
    }
}

#[cfg(test)]
#[path = "summary_input_contracts.rs"]
mod summary_input_contracts;

#[cfg(test)]
mod evidence_set_contracts;
