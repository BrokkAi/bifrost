//! Hierarchy-dependent Python negative proofs must use the validated typed reader.
//! Bare hierarchy accessors must not support negative proofs outside the adapter.

use crate::analyzer::python::native_request::{
    PythonNativeOpen, PythonNativeRequest, open_python_native_request,
};
use crate::analyzer::python::*;
use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
use brokk_bifrost_analysis::analyzer::resolution::{
    HierarchyEdgeProjection, ResolutionCompletion, SemanticId,
};
use brokk_bifrost_analysis::analyzer::semantic_model::python_runtime_bases::{
    MAX_PYTHON_HIERARCHY_VISITS, PythonRuntimeClaimBudget, runtime_bases,
};
use brokk_bifrost_analysis::analyzer::store::resolution_operation::PythonSelectedOperation;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::PythonSelectedOperationExt;
use brokk_bifrost_analysis::analyzer::store::resolution_operation::{
    LocatedSemantic, PythonClassHierarchy, PythonHierarchyOwner, PythonHierarchyRead,
    SelectedResolutionOperationOutcome,
};
use brokk_bifrost_core::analyzer::capabilities::{
    HierarchyAnswer, HierarchyOpenReason, UnreadMemberFamilyAncestor,
};
use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ClassIdentity;

use brokk_bifrost_semantic::analyzer::semantic::type_flow::ExternalClassCache;

use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ActiveSemanticModelShard;

use brokk_bifrost_analysis::analyzer::semantic_model::TypeFact;

use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;

use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbol;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay;
use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::{
    PythonModelBasesAnswer, PythonModelBasesBudget, PythonModelBasesGap,
    python_member_surface_exact, python_model_direct_bases_with_budget,
};
use brokk_bifrost_analysis::analyzer::semantic_model::runtime::ResolvedActiveSemanticModels;
use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonAncestryBasis;
use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonModelAncestor;
use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonModelAncestryAnswer;
use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonModelAncestryProvider;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonBaseFact;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonBaseOrigin;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonBaseResolution;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonClassHierarchyAnswer;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonClassHierarchyProvider;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonHierarchyOutcome;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonHierarchyReason;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonMroMember;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonMroMembersAnswer;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonOverrideAnswer;

use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonOverrideOutcome;

use brokk_bifrost_core::analyzer::usages::receiver_analysis::INTERACTIVE_TYPE_LOOKUP_BUDGET;

use brokk_bifrost_core::analyzer::capabilities::DescendantIndexScope;

use brokk_bifrost_core::analyzer::capabilities::build_direct_descendant_index_in_query;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;
use std::sync::Arc;

pub(crate) const MAX_PYTHON_C3_WORK: usize = 65_536;
const MAX_PYTHON_MEMBER_VISITS: usize = 32_768;

/// Charge one MRO level's declarations against the member-visit budget.
/// Shared by the single-parent override walk and the full-MRO override walk.
pub(crate) fn charge_python_member_visits(visits: &mut usize, declarations: usize) -> bool {
    *visits = visits.saturating_add(declarations);
    brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
        *visits,
        python_member_visit_limit(),
    )
    .try_allow(0)
    .is_ok()
}

fn python_member_visit_limit() -> usize {
    #[cfg(test)]
    if let Some(limit) = PYTHON_MEMBER_VISIT_LIMIT.with(|limit| limit.get()) {
        return limit;
    }
    MAX_PYTHON_MEMBER_VISITS
}

#[cfg(test)]
thread_local! {
    static PYTHON_MEMBER_VISIT_LIMIT: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_python_member_visit_limit_for_test(limit: Option<usize>) {
    PYTHON_MEMBER_VISIT_LIMIT.with(|slot| slot.set(limit));
}
const PYTHON_OBJECT_ROOT: &str = "builtins.object";

/// Accounting for the model claim reads of one hierarchy request. Everything
/// retained belongs to this invocation, not the analyzer.
struct ClaimBudget<'a> {
    visits: usize,
    session: &'a ResolutionSession,
    retained_claims: HashMap<(*const ActiveSemanticModelShard, *const TypeFact), usize>,
}

impl PythonRuntimeClaimBudget for ClaimBudget<'_> {
    fn cancellation(&self) -> Option<&CancellationToken> {
        self.session.cancellation()
    }
    fn charge(&mut self, visits: usize, work: usize) -> Result<(), PythonHierarchyReason> {
        ClaimBudget::charge(self, visits, work)
    }
    fn claim_index(
        &self,
        key: (*const ActiveSemanticModelShard, *const TypeFact),
    ) -> Option<usize> {
        self.retained_claims.get(&key).copied()
    }
    fn mark_claim(
        &mut self,
        key: (*const ActiveSemanticModelShard, *const TypeFact),
        index: usize,
    ) {
        self.retained_claims.insert(key, index);
    }
}

impl ClaimBudget<'_> {
    fn charge(&mut self, visits: usize, work: usize) -> Result<(), PythonHierarchyReason> {
        brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            self.visits,
            MAX_PYTHON_HIERARCHY_VISITS,
        )
        .try_allow(visits)
        .map_err(|_| PythonHierarchyReason::VisitLimit)?;
        if !self.session.scope_steps(work.max(visits)) {
            return Err(session_reason(self.session));
        }
        self.visits += visits;
        Ok(())
    }
}

fn session_reason(session: &ResolutionSession) -> PythonHierarchyReason {
    match session.finish(()) {
        BoundedResolution::Cancelled { .. } => PythonHierarchyReason::Cancelled,
        BoundedResolution::Exceeded { .. } => PythonHierarchyReason::VisitLimit,
        BoundedResolution::Unavailable { .. } => PythonHierarchyReason::UnknownMemberSurface,
        BoundedResolution::Complete { .. } => unreachable!("failed charge has a sticky stop"),
    }
}

/// Why the selected native hierarchy request produced no hierarchy.
fn operational_hierarchy_stop() -> QueryReadIncomplete {
    QueryReadIncomplete::ProofStopped {
        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::PythonHierarchyRequestStopped),
        scope: QueryReadIncomplete::GLOBAL_STOP,
    }
}

/// The selection the walk read is no longer the request's current one.
fn stale_hierarchy_stop() -> QueryReadIncomplete {
    QueryReadIncomplete::ProofStopped {
        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Snapshot(
            "python_hierarchy_request_stopped",
        ),
        scope: QueryReadIncomplete::GLOBAL_STOP,
    }
}

/// What a walk with no selected request to read from answers for every class.
fn stopped_hierarchy_read(cancellation: &CancellationToken) -> PythonHierarchyRead {
    use brokk_bifrost_analysis::analyzer::resolution::{HierarchyStop, cancelled_completion};
    PythonHierarchyRead::Stopped {
        stop: if cancellation.is_cancelled() {
            HierarchyStop::Cancelled(cancelled_completion())
        } else {
            HierarchyStop::Provider(ResolutionCompletion::Complete)
        },
        hierarchy: None,
    }
}

fn hierarchy_stop_reason(
    stop: &brokk_bifrost_analysis::analyzer::resolution::HierarchyStop,
) -> QueryReadIncomplete {
    use brokk_bifrost_analysis::analyzer::resolution::HierarchyStop;
    match stop {
        HierarchyStop::Unavailable { .. } | HierarchyStop::Provider(_) => {
            operational_hierarchy_stop()
        }
        HierarchyStop::Cancelled(_) => QueryReadIncomplete::Cancelled,
        HierarchyStop::Cyclic(_) => QueryReadIncomplete::ProofStopped {
            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                "resolution_cyclic_expansion",
            ),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        },
        HierarchyStop::Deterministic(reason) => {
            assert!(
                brokk_bifrost_analysis::analyzer::i_analyzer::DETERMINISTIC_PROOF_STOP_LABELS
                    .contains(reason)
            );
            QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Content(
                    reason,
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            }
        }
    }
}

/// Classify only the producer's stop enum, never a diagnostic label.
fn deterministic_hierarchy_stop(
    stop: &brokk_bifrost_analysis::analyzer::resolution::HierarchyStop,
) -> bool {
    use brokk_bifrost_analysis::analyzer::resolution::HierarchyStop;
    match stop {
        HierarchyStop::Cyclic(_) | HierarchyStop::Deterministic(_) => true,
        HierarchyStop::Unavailable { .. }
        | HierarchyStop::Provider(_)
        | HierarchyStop::Cancelled(_) => false,
    }
}

// Only this producer stop has been established to describe a local endpoint.
// Every other operational stop aborts the entire provisional index.
fn local_index_stop(stop: &brokk_bifrost_analysis::analyzer::resolution::HierarchyStop) -> bool {
    use brokk_bifrost_analysis::analyzer::resolution::HierarchyStop;
    use brokk_bifrost_resolution::resolution::RootUnavailableReason;
    match stop {
        HierarchyStop::Unavailable { reason, .. } => match reason {
            RootUnavailableReason::MissingSourceProvenance => true,
            RootUnavailableReason::IncompletePreparation => false,
        },
        HierarchyStop::Cancelled(_)
        | HierarchyStop::Cyclic(_)
        | HierarchyStop::Provider(_)
        | HierarchyStop::Deterministic(_) => false,
    }
}

enum NativeHierarchy {
    Ready(Box<PythonClassHierarchy>),
    /// The class has no identity in the selected crosswalk. A PEP 695 alias
    /// is the known deterministic case; consumers gate on a proven alias.
    Unavailable(PythonHierarchyReason),
    Stopped(PythonHierarchyReason),
}

impl PythonAnalyzer {
    /// The single analyzer-local hierarchy-reader injection. Clearing it does
    /// not clear caches: the recovery regression proves operational refusal
    /// was not retained by the preceding request.
    #[cfg(any(test, feature = "test-support"))]
    pub fn set_hierarchy_stop_for_test(&mut self, stop: Option<(String, Option<&'static str>)>) {
        if let Some((_, Some(label))) = &stop {
            assert!(
                brokk_bifrost_analysis::analyzer::i_analyzer::DETERMINISTIC_PROOF_STOP_LABELS
                    .contains(label)
            );
        }
        self.hierarchy_stop_for_test = stop;
    }

    /// Entries in this epoch's direct-ancestor memo, across model views.
    #[cfg(any(test, feature = "test-support"))]
    pub fn direct_ancestor_memo_entries_for_test(&self) -> u64 {
        self.memos().direct_ancestors.region().stats().entries as u64
    }

    #[cfg(test)]
    fn ancestor_walk_memo_entries_for_test(&self) -> u64 {
        self.memos().ancestor_walks.region().stats().entries as u64
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn descendant_memo_entries_for_test(&self) -> u64 {
        self.memos().direct_descendant_index.read(
            &memo_attribution(self),
            |(memo, _)| {
                memo.region().run_pending_tasks();
                memo.region().stats().entries as u64
            },
            |_| super::AuthorityInputs::Unnamed,
        )
    }

    /// One selected native request, opened for one hierarchy query or walk.
    fn open_hierarchy_request<'a>(
        &'a self,
        cancellation: &CancellationToken,
    ) -> Result<PythonNativeRequest<'a>, PythonHierarchyReason> {
        match open_python_native_request(self, cancellation) {
            Ok(PythonNativeOpen::Ready(request)) => Ok(request),
            Ok(PythonNativeOpen::Cancelled) => Err(PythonHierarchyReason::Cancelled),
            Ok(PythonNativeOpen::Unavailable { .. }) => Err(PythonHierarchyReason::UnresolvedBase),
            Err(error) => {
                self.record_query_failure(error);
                Err(PythonHierarchyReason::UnresolvedBase)
            }
        }
    }

    /// The full hierarchy (bases, order) on a held request.
    fn native_class_hierarchy(
        &self,
        class: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> NativeHierarchy {
        match self.open_hierarchy_request(cancellation) {
            Ok(mut request) => self.hierarchy_in(
                &mut request,
                class,
                cancellation,
                session,
                |operation, environment, definition, session| {
                    operation.python_class_hierarchy(environment, definition, session)
                },
            ),
            Err(PythonHierarchyReason::UnresolvedBase) => {
                NativeHierarchy::Stopped(PythonHierarchyReason::UnresolvedBase)
            }
            Err(reason) => NativeHierarchy::Stopped(reason),
        }
    }

    /// One demand on a held request: locate the class in the selected crosswalk,
    /// run `demand`, and classify how it stopped.
    fn hierarchy_in(
        &self,
        request: &mut PythonNativeRequest<'_>,
        class: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        demand: impl FnOnce(
            &mut dyn PythonSelectedOperation<'_>,
            &brokk_bifrost_analysis::analyzer::store::python_unit_summaries::PythonSelectedEnvironment,
            brokk_bifrost_analysis::analyzer::resolution::SemanticId,
            &ResolutionSession,
        ) -> brokk_bifrost_analysis::analyzer::store::Result<
            BoundedResolution<SelectedResolutionOperationOutcome<PythonClassHierarchy>>,
        >,
    ) -> NativeHierarchy {
        let definition = match (&*request.operation as &dyn PythonSelectedOperation<'_>)
            .selected_hierarchy_definition(class, cancellation, session)
        {
            Ok(LocatedSemantic::Found(definition)) => definition,
            Ok(LocatedSemantic::Missing) => {
                return NativeHierarchy::Unavailable(PythonHierarchyReason::UnresolvedBase);
            }
            // The crosswalk also answers Cancelled for a stopped session whose
            // token is live, such as one stopped by a request store failure.
            Ok(LocatedSemantic::Cancelled) if cancellation.is_cancelled() => {
                return NativeHierarchy::Stopped(PythonHierarchyReason::Cancelled);
            }
            Ok(LocatedSemantic::Cancelled) => {
                return NativeHierarchy::Stopped(match session.finish(()) {
                    BoundedResolution::Cancelled { .. } => PythonHierarchyReason::Cancelled,
                    BoundedResolution::Exceeded { .. } => PythonHierarchyReason::VisitLimit,
                    BoundedResolution::Unavailable { .. } => {
                        PythonHierarchyReason::UnknownMemberSurface
                    }
                    BoundedResolution::Complete { .. } => PythonHierarchyReason::UnresolvedBase,
                });
            }
            Err(error) => {
                self.record_query_failure(error);
                return NativeHierarchy::Stopped(PythonHierarchyReason::UnresolvedBase);
            }
        };
        match demand(
            &mut *request.operation as &mut dyn PythonSelectedOperation<'_>,
            &request.environment,
            definition,
            session,
        ) {
            Ok(BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Native(hierarchy),
                ..
            }) => {
                if let Some(stop) = &hierarchy.projection.stop {
                    self.record_hierarchy_stop(hierarchy_stop_reason(stop));
                }
                NativeHierarchy::Ready(Box::new(hierarchy))
            }
            Ok(BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Cancelled(_),
                ..
            })
            | Ok(BoundedResolution::Cancelled { .. }) => {
                NativeHierarchy::Stopped(PythonHierarchyReason::Cancelled)
            }
            Ok(BoundedResolution::Exceeded { .. }) => {
                NativeHierarchy::Stopped(PythonHierarchyReason::VisitLimit)
            }
            Ok(BoundedResolution::Unavailable { .. }) => {
                NativeHierarchy::Stopped(PythonHierarchyReason::UnknownMemberSurface)
            }
            Ok(BoundedResolution::Complete {
                value: SelectedResolutionOperationOutcome::Unavailable(_),
                ..
            }) => NativeHierarchy::Stopped(PythonHierarchyReason::UnresolvedBase),
            Ok(BoundedResolution::Complete { .. }) => {
                NativeHierarchy::Stopped(PythonHierarchyReason::UnresolvedBase)
            }
            Err(error) => {
                self.record_query_failure(error);
                NativeHierarchy::Stopped(PythonHierarchyReason::UnresolvedBase)
            }
        }
    }

    fn hierarchy_session(cancellation: &CancellationToken) -> ResolutionSession {
        ResolutionSession::bounded_with_total_work(
            INTERACTIVE_TYPE_LOOKUP_BUDGET,
            MAX_PYTHON_C3_WORK,
            Some(cancellation),
        )
    }
}

/// The class identity of each projected owner. The language-fixed
/// `builtins.object` takes the selected model's identity when a model declares
/// it. Any other language-fixed class has no declared bases in the language
/// table, so its ancestry is unknown without a model and it names no identity.
struct Identities {
    of: HashMap<SemanticId, Option<ClassIdentity>>,
    /// Language-fixed owners that a selected model claims but that no model
    /// identity can bind (#5738): their bases are missing, not unresolved.
    claimed_unbound: HashSet<SemanticId>,
    /// Language-fixed owners no selected model declares at all: their bases
    /// are missing. A declaration that is not admitted (ambiguous owners) is
    /// an unresolved base instead.
    undeclared: HashSet<SemanticId>,
    external_failures: HashMap<(SemanticId, u32), PythonHierarchyReason>,
}

impl Identities {
    fn of(&self, id: SemanticId) -> Option<&ClassIdentity> {
        self.of.get(&id).and_then(Option::as_ref)
    }
}

/// What one projected edge says about its base.
struct EdgeVerdict {
    target: Option<ClassIdentity>,
    resolution: PythonBaseResolution,
    failure: PythonHierarchyReason,
}

impl EdgeVerdict {
    fn resolved(&self) -> bool {
        self.target.is_some()
    }
}

/// A base is definite only with exactly one target and no open evidence.
fn edge_verdict(
    hierarchy: &PythonClassHierarchy,
    identities: &Identities,
    owner: SemanticId,
    edge: &HierarchyEdgeProjection,
) -> EdgeVerdict {
    let unresolved = EdgeVerdict {
        target: None,
        resolution: PythonBaseResolution::Unresolved,
        failure: PythonHierarchyReason::UnresolvedBase,
    };
    if edge.implicit_undecided && !edge.implicit_external {
        return EdgeVerdict {
            failure: PythonHierarchyReason::ImplicitGenericUndecidedFactory,
            ..unresolved
        };
    }
    // An import that left the workspace for a selected provider is an external
    // base, not an inference failure of a workspace class.
    if edge.targets.is_empty() && hierarchy.provider_open.contains(&(owner, edge.ordinal)) {
        return EdgeVerdict {
            target: None,
            resolution: PythonBaseResolution::External,
            failure: if edge.implicit_undecided {
                PythonHierarchyReason::ImplicitGenericUndecidedSourceBase
            } else {
                identities
                    .external_failures
                    .get(&(owner, edge.ordinal))
                    .copied()
                    .unwrap_or(PythonHierarchyReason::ExternalBase)
            },
        };
    }
    // The shared member walk reads a bound edge's binding evidence only when
    // its type transfer is open; the same rule decides a definite base here.
    let ([target], true) = (
        edge.targets.as_slice(),
        edge.transfer == ResolutionCompletion::Complete
            && edge.residual == ResolutionCompletion::Complete,
    ) else {
        return unresolved;
    };
    match (hierarchy.owner(*target), identities.of(*target)) {
        // A non-class declaration reaching a class header does not prove the
        // value that header reads (#5668), so the base stays unresolved.
        (PythonHierarchyOwner::Source(unit), _) if !unit.is_class() => unresolved,
        (_, Some(identity)) => EdgeVerdict {
            target: Some(identity.clone()),
            resolution: PythonBaseResolution::Resolved,
            failure: PythonHierarchyReason::UnresolvedBase,
        },
        (_, None)
            if identities.undeclared.contains(target)
                || (identities.claimed_unbound.contains(target)
                    && matches!(hierarchy.owner(*target), PythonHierarchyOwner::Intrinsic { canonical_name } if canonical_name == PYTHON_OBJECT_ROOT)) =>
        {
            EdgeVerdict {
                failure: PythonHierarchyReason::MissingRuntimeBases,
                ..unresolved
            }
        }
        (_, None) => unresolved,
    }
}

#[derive(Clone, Copy)]
enum DecoratorPolicy {
    Strict,
    DeclarationBases,
    DeclarationOverride,
}

impl PythonClassHierarchyProvider for PythonAnalyzer {
    fn class_hierarchy(
        &self,
        class: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> PythonClassHierarchyAnswer {
        class_hierarchy_with_ownership(self, class, cancellation).0
    }

    fn declaration_base_hierarchy(
        &self,
        class: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> PythonClassHierarchyAnswer {
        class_hierarchy_with_policy(self, class, cancellation, DecoratorPolicy::DeclarationBases).0
    }

    fn declaration_method_override(
        &self,
        method: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> PythonOverrideAnswer {
        self.method_override_with_policy(method, cancellation, DecoratorPolicy::DeclarationOverride)
    }

    fn mro_members(
        &self,
        class: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> PythonMroMembersAnswer {
        self.mro_members_from_hierarchy(self.class_hierarchy(class, cancellation), cancellation)
    }

    fn method_override(
        &self,
        method: &CodeUnit,
        cancellation: Option<&CancellationToken>,
    ) -> PythonOverrideAnswer {
        self.method_override_with_policy(method, cancellation, DecoratorPolicy::Strict)
    }
}

impl PythonAnalyzer {
    fn method_override_with_policy(
        &self,
        method: &CodeUnit,
        cancellation: Option<&CancellationToken>,
        policy: DecoratorPolicy,
    ) -> PythonOverrideAnswer {
        let owner = self.parent_of(method).filter(CodeUnit::is_class);
        if !method.is_function() || owner.is_none() {
            return PythonOverrideAnswer::stopped(
                PythonOverrideOutcome::Unsupported,
                Some(PythonHierarchyReason::NotClass),
                owner,
                PythonAncestryBasis::default(),
            );
        }
        let owner = owner.expect("class owner checked");
        let hierarchy = class_hierarchy_with_policy(self, &owner, cancellation, policy).0;
        let stopped = |outcome, reason| {
            PythonOverrideAnswer::stopped(
                outcome,
                reason,
                Some(owner.clone()),
                hierarchy.ancestry_basis.clone(),
            )
        };
        if hierarchy.outcome != PythonHierarchyOutcome::Complete {
            return stopped(
                if hierarchy.outcome == PythonHierarchyOutcome::Unsupported {
                    PythonOverrideOutcome::Unsupported
                } else {
                    PythonOverrideOutcome::Incomplete
                },
                hierarchy.reason,
            );
        }
        let mut visits = 0usize;
        for (rank, identity) in hierarchy.mro.iter().enumerate() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return stopped(
                    PythonOverrideOutcome::Incomplete,
                    Some(PythonHierarchyReason::Cancelled),
                );
            }
            let ClassIdentity::Workspace(mro_owner) = identity else {
                if matches!(identity, ClassIdentity::Intrinsic { .. }) {
                    // The language-supplied object root declares no source
                    // member that could override the selected method.
                    continue;
                }
                // A complete ancestry claim is not a complete member inventory.
                return stopped(
                    PythonOverrideOutcome::Incomplete,
                    Some(PythonHierarchyReason::UnknownMemberSurface),
                );
            };
            let declarations = self.direct_children_in_source_order(mro_owner);
            if !charge_python_member_visits(&mut visits, declarations.len()) {
                return stopped(
                    PythonOverrideOutcome::Incomplete,
                    Some(PythonHierarchyReason::VisitLimit),
                );
            }
            let selected = declarations
                .into_iter()
                .rev()
                .find(|declaration| declaration.terminal_name() == method.terminal_name());
            if rank == 0 {
                if selected.as_ref() != Some(method) {
                    return stopped(
                        PythonOverrideOutcome::Unsupported,
                        Some(PythonHierarchyReason::NotEffectiveMember),
                    );
                }
                continue;
            }
            if let Some(target) = selected {
                if !target.is_function() {
                    return stopped(PythonOverrideOutcome::NoOverride, None);
                }
                return PythonOverrideAnswer {
                    outcome: PythonOverrideOutcome::Overrides,
                    reason: None,
                    source_owner: Some(owner.clone()),
                    target: Some(target),
                    target_owner: Some(mro_owner.clone()),
                    mro_rank: Some(rank),
                    ancestry_basis: hierarchy.ancestry_basis.clone(),
                };
            }
        }
        stopped(PythonOverrideOutcome::NoOverride, None)
    }
}

impl PythonAnalyzer {
    /// The written spelling of each positional base of `class`, by the same
    /// ordinal the producer assigns its base operands.
    fn written_base_spellings(
        &self,
        class: &CodeUnit,
        session: &ResolutionSession,
    ) -> Result<Vec<String>, QueryReadIncomplete> {
        let spellings = (|| {
            let prepared = session
                .query(|| {
                    crate::analyzer::python::type_flow::current_indexed_prepared(
                        self,
                        class.source(),
                    )
                })
                .flatten()?;
            let node = crate::analyzer::python::type_flow::class_node_for_unit_in_session(
                self, &prepared, class, session,
            )?;
            let mut spellings = Vec::new();
            if let Some(arguments) = node.child_by_field_name("superclasses") {
                for operand in
                    brokk_bifrost_core::analyzer::tree_walk::named_children_iter(arguments)
                {
                    if !session.scope_step() {
                        return None;
                    }
                    if matches!(operand.kind(), "keyword_argument" | "dictionary_splat") {
                        continue;
                    }
                    spellings.push(
                        operand
                            .utf8_text(prepared.source().as_bytes())
                            .ok()?
                            .to_owned(),
                    );
                }
            }
            self.indexed_source_matches(class.source(), prepared.source())
                .then_some(spellings)
        })();
        if spellings.is_none() {
            use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
            let cause = match session.finish(()) {
                BoundedResolution::Exceeded { .. } => DerivationExecutionCause::Budget,
                BoundedResolution::Cancelled { .. } => DerivationExecutionCause::Cancelled,
                BoundedResolution::Complete { .. } | BoundedResolution::Unavailable { .. } => {
                    DerivationExecutionCause::Provider
                }
            };
            // A stable projection stop does not certify a failed source read.
            // Record this failure here so direct bases and full MRO agree.
            let reason = QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::PythonHierarchyBaseFactsUnavailable, cause),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            };
            self.record_hierarchy_stop(reason.clone());
            return Err(reason);
        }
        Ok(spellings.expect("the source read produced spellings"))
    }

    // Only decorator forms that cannot pass a replacement class positionally
    // are eligible for the declaration-only root waiver.
    fn declaration_decorators_safe(
        &self,
        class: &CodeUnit,
        session: &ResolutionSession,
    ) -> Option<bool> {
        let prepared = session
            .query(|| {
                crate::analyzer::python::type_flow::current_indexed_prepared(self, class.source())
            })
            .flatten()?;
        let node = crate::analyzer::python::type_flow::class_node_for_unit_in_session(
            self, &prepared, class, session,
        )?;
        let Some(decorated) = node.parent().filter(|n| n.kind() == "decorated_definition") else {
            return Some(true);
        };
        for decorator in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(decorated)
            .filter(|n| n.kind() == "decorator")
        {
            if !session.scope_step() {
                return None;
            }
            if decorator.has_error() || decorator.is_missing() {
                return Some(false);
            }
            let mut expressions =
                brokk_bifrost_core::analyzer::tree_walk::named_children_iter(decorator)
                    .filter(|n| !n.is_extra());
            let expression = expressions.next()?;
            if expressions.next().is_some() {
                return Some(false);
            }
            if matches!(expression.kind(), "identifier" | "attribute") {
                continue;
            }
            if expression.kind() != "call" {
                return Some(false);
            }
            let function = expression.child_by_field_name("function")?;
            if !matches!(function.kind(), "identifier" | "attribute") {
                return Some(false);
            }
            let arguments = expression.child_by_field_name("arguments")?;
            if arguments.kind() != "argument_list" {
                return Some(false);
            }
            for argument in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(arguments)
                .filter(|n| !n.is_extra())
            {
                if !session.scope_step() {
                    return None;
                }
                if argument.kind() != "keyword_argument" {
                    return Some(false);
                }
                // Reject cls even though dataclass makes it positional-only.
                let name = argument.child_by_field_name("name")?;
                if name.utf8_text(prepared.source().as_bytes()).ok()? == "cls" {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    /// Whether the class statement declares PEP 695 type parameters. Such a class
    /// gets `typing.Generic` among its bases, which no written base names.
    /// `None` when the source cannot be read.
    fn class_has_type_parameters(
        &self,
        class: &CodeUnit,
        session: &ResolutionSession,
    ) -> Option<bool> {
        let prepared = session
            .query(|| {
                crate::analyzer::python::type_flow::current_indexed_prepared(self, class.source())
            })
            .flatten()?;
        let node = crate::analyzer::python::type_flow::class_node_for_unit_in_session(
            self, &prepared, class, session,
        )?;
        self.indexed_source_matches(class.source(), prepared.source())
            .then(|| node.child_by_field_name("type_parameters").is_some())
    }

    /// Project the selected native hierarchy into the public answer. A base is
    /// definite only with its native proof; every other base stays open.
    fn answer_from_native(
        &self,
        class: &CodeUnit,
        hierarchy: &PythonClassHierarchy,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        policy: DecoratorPolicy,
    ) -> PythonClassHierarchyAnswer {
        let projection = &hierarchy.projection;
        let mut basis = PythonAncestryBasis::default();
        let open = |outcome, reason, bases, basis| {
            PythonClassHierarchyAnswer::stopped(outcome, reason, bases, basis)
        };
        let Some(root) = projection.nodes.first() else {
            return open(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::UnresolvedBase,
                Vec::new(),
                basis,
            );
        };
        debug_assert_eq!(root.owner, projection.root);
        let spellings = match self.written_base_spellings(class, session) {
            Ok(spellings) => spellings,
            Err(reason) => {
                let reason = if reason.belongs_to_leader_request() || cancellation.is_cancelled() {
                    PythonHierarchyReason::Cancelled
                } else {
                    PythonHierarchyReason::UnresolvedBase
                };
                return open(
                    PythonHierarchyOutcome::Incomplete,
                    reason,
                    Vec::new(),
                    basis,
                );
            }
        };

        // Selected models name the language-fixed `object` and supply the
        // claims every model class in the answer rests on.
        let snapshot = self.active_semantic_model_snapshot();
        let active = snapshot
            .as_ref()
            .map(|snapshot| snapshot.active_models().as_ref());
        let overlay = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.semantic_model_overlay().map(Arc::as_ref));
        let mut cache = ExternalClassCache::default();
        let mut budget = ClaimBudget {
            visits: 0,
            session,
            retained_claims: HashMap::default(),
        };
        let mut failure = None;
        let mut identities = HashMap::default();
        let mut claimed_unbound = HashSet::default();
        let mut undeclared = HashSet::default();
        let mut fixed = std::collections::HashMap::<String, (Option<ClassIdentity>, bool)>::new();
        for (id, owner) in &hierarchy.owners {
            let identity = match owner {
                PythonHierarchyOwner::Source(unit) => Some(ClassIdentity::Workspace(unit.clone())),
                PythonHierarchyOwner::Model(symbol) => Some(ClassIdentity::External {
                    qualified_name: symbol.qualified_name.as_str().into(),
                    symbol_id: symbol.id.as_str().into(),
                }),
                PythonHierarchyOwner::Intrinsic { canonical_name } => {
                    if !fixed.contains_key(canonical_name) {
                        let resolved = match self.fixed_class_identity(
                            canonical_name,
                            active,
                            overlay,
                            &mut cache,
                            &mut basis,
                            &mut budget,
                        ) {
                            Ok(resolved) => resolved,
                            Err(reason) => {
                                failure.get_or_insert((PythonHierarchyOutcome::Incomplete, reason));
                                (None, false)
                            }
                        };
                        fixed.insert(canonical_name.clone(), resolved);
                    }
                    let (identity, unbound) = fixed[canonical_name].clone();
                    if unbound {
                        claimed_unbound.insert(*id);
                    } else if identity.is_none()
                        && !overlay.is_some_and(|overlay| {
                            !overlay
                                .symbols_named_for(canonical_name, "python")
                                .records
                                .is_empty()
                        })
                    {
                        undeclared.insert(*id);
                    }
                    identity
                }
                PythonHierarchyOwner::Unprojected => None,
            };
            identities.insert(*id, identity);
        }
        let mut external_failures = HashMap::default();
        let mut external_claim_names = HashMap::default();
        if let (Some(active), Some(overlay)) = (active, overlay) {
            for (owner, ordinal, name) in &hierarchy.provider_names {
                let records = overlay.symbols_named_for(name, "python");
                let Some(first) = records.records.first() else {
                    continue;
                };
                // This only diagnoses an open import. It admits no declaration
                // or member from one of the conflicting providers.
                if records.records.iter().all(|record| {
                    record.kind == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Class
                        && record.id == first.id && record.qualified_name == first.qualified_name

                }) {
                    let identity = ClassIdentity::External {
                        qualified_name: first.qualified_name.as_str().into(),
                        symbol_id: first.id.as_str().into(),
                    };
                    if let Err(reason) = runtime_bases(active, Some(overlay), &identity,
                        &mut basis, &mut cache, &mut budget) {
                        external_failures.insert((*owner, *ordinal), reason);
                        external_claim_names.insert((*owner, *ordinal), first.qualified_name.to_string());
                    }
                }
            }
        }
        let identities = Identities {
            of: identities,
            claimed_unbound,
            undeclared,
            external_failures,
        };

        let mut facts = Vec::with_capacity(root.edges.len());
        for edge in &root.edges {
            let verdict = edge_verdict(hierarchy, &identities, root.owner, edge);
            let (origin, spelling) = if edge.implicit {
                if edge.implicit_undecided && !edge.implicit_external {
                    (
                        PythonBaseOrigin::ImplicitGenericUndecidedFactory,
                        "typing._GenericAlias".to_owned(),
                    )
                } else if edge.implicit_undecided {
                    (
                        PythonBaseOrigin::ImplicitGenericUndecided,
                        "typing.Generic".to_owned(),
                    )
                } else if self.class_has_type_parameters(class, session) == Some(true) {
                    (
                        PythonBaseOrigin::ImplicitGeneric,
                        "typing.Generic".to_owned(),
                    )
                } else {
                    (
                        PythonBaseOrigin::ImplicitObject,
                        PYTHON_OBJECT_ROOT.to_owned(),
                    )
                }
            } else {
                (
                    PythonBaseOrigin::Source,
                    spellings
                        .get(edge.ordinal as usize)
                        .cloned()
                        .unwrap_or_default(),
                )
            };
            facts.push(PythonBaseFact {
                origin,
                ordinal: edge.ordinal as usize,
                spelling,
                resolution: verdict.resolution,
                target: verdict.target,
            });
        }
        // The first failure in walk order decides the outcome, as one walk of
        // the class graph would meet it. The owners that walk met before it
        // stopped are the only ones whose model claims the answer rests on.
        let failed_before_walk = failure.is_some();
        let mut met = Vec::new();
        let mut met_external_names = HashSet::default();
        'nodes: for node in &projection.nodes {
            if failure.is_some() {
                break;
            }
            met.push(node.owner);
            if !node.expanded {
                failure = Some((
                    PythonHierarchyOutcome::Incomplete,
                    PythonHierarchyReason::UnresolvedBase,
                ));
                break;
            }
            // A decorator may return any object, whether or not it is known to
            // preserve members; the class header then names no class.
            // Unsupported hierarchy traversal (a call, subscript or splat base)
            // is evidence on the node; it has no edge to carry it.
            // Decorator admission is resolved lexically by the store's member
            // pass against MEMBER_PRESERVING_CLASS_DECORATORS; an unadmitted
            // decorator already leaves this node's completion incomplete.
            // The source tree is read only for a decorated root, never for an
            // undecorated class or in Strict mode.
            let replaced_decorator = hierarchy.decorated.contains(&node.owner)
                && !hierarchy.base_preserving.contains(&node.owner)
                && match policy {
                    DecoratorPolicy::Strict => true,
                    DecoratorPolicy::DeclarationBases | DecoratorPolicy::DeclarationOverride => {
                        node.owner != projection.root
                            || match self.declaration_decorators_safe(class, session) {
                                Some(safe) => !safe,
                                // A stopped session reports its own stop, not an
                                // unsupported decorator.
                                None if session.is_stopped() => {
                                    failure = Some((
                                        PythonHierarchyOutcome::Incomplete,
                                        session_reason(session),
                                    ));
                                    break;
                                }
                                None => true,
                            }
                    }
                };
            if replaced_decorator
                || !node.inventory_complete
                || node.completion != ResolutionCompletion::Complete
            {
                failure = Some(match hierarchy.owner(node.owner) {
                    PythonHierarchyOwner::Source(_)
                        if node
                            .edges
                            .iter()
                            .any(|edge| edge.implicit_undecided && !edge.implicit_external) =>
                    {
                        (
                            PythonHierarchyOutcome::Incomplete,
                            PythonHierarchyReason::ImplicitGenericUndecidedFactory,
                        )
                    }
                    PythonHierarchyOwner::Source(_) => (
                        PythonHierarchyOutcome::Unsupported,
                        PythonHierarchyReason::UnsupportedBaseExpression,
                    ),
                    // The runtime-base authority names why a model class has no
                    // agreed bases (conflicting or ambiguous claims, a cycle);
                    // its claims stay on the answer as the evidence.
                    _ => (
                        PythonHierarchyOutcome::Incomplete,
                        match (active, identities.of(node.owner)) {
                            (Some(active), Some(identity @ ClassIdentity::External { .. })) => {
                                runtime_bases(
                                    active,
                                    overlay,
                                    identity,
                                    &mut basis,
                                    &mut cache,
                                    &mut budget,
                                )
                                .err()
                                .unwrap_or(PythonHierarchyReason::MissingRuntimeBases)
                            }
                            // A fixed class the model declares but no unique owner
                            // admits is an unresolved base, not a missing claim.
                            (_, None)
                                if matches!(
                                    hierarchy.owner(node.owner),
                                    PythonHierarchyOwner::Intrinsic { canonical_name }
                                        if overlay.is_some_and(|overlay| !overlay
                                            .symbols_named_for(canonical_name, "python")
                                            .records
                                            .is_empty())
                                ) =>
                            {
                                PythonHierarchyReason::UnresolvedBase
                            }
                            _ => PythonHierarchyReason::MissingRuntimeBases,
                        },
                    ),
                });
                break;
            }
            let mut seen = HashSet::default();
            for edge in &node.edges {
                let verdict = edge_verdict(hierarchy, &identities, node.owner, edge);
                if !verdict.resolved() {
                    if let Some(name) = external_claim_names.get(&(node.owner, edge.ordinal)) {
                        met_external_names.insert(name.clone());
                    }
                    // A class a model claims but no identity binds keeps its
                    // claims: they are the evidence of this failure.
                    met.extend(
                        edge.targets
                            .iter()
                            .copied()
                            .filter(|target| identities.claimed_unbound.contains(target)),
                    );
                    failure = Some((PythonHierarchyOutcome::Incomplete, verdict.failure));
                    break 'nodes;
                }
                met.extend(edge.targets.iter().copied());
                // Two spellings of one class (IOError and OSError) are one base.
                if !seen.insert(verdict.target) {
                    failure = Some((
                        PythonHierarchyOutcome::Inconsistent,
                        PythonHierarchyReason::DuplicateBase,
                    ));
                    break 'nodes;
                }
            }
            if node.cyclic {
                failure = Some((
                    PythonHierarchyOutcome::Inconsistent,
                    PythonHierarchyReason::CyclicBases,
                ));
                break;
            }
        }
        if failure.is_none() && !projection.order_complete {
            failure = Some(match &projection.order_completion {
                ResolutionCompletion::Complete => (
                    PythonHierarchyOutcome::Inconsistent,
                    PythonHierarchyReason::InconsistentLinearization,
                ),
                _ => (
                    PythonHierarchyOutcome::Incomplete,
                    PythonHierarchyReason::VisitLimit,
                ),
            });
        }
        let mro = projection
            .order
            .iter()
            .map(|id| identities.of(*id).cloned())
            .collect::<Option<Vec<_>>>();
        // One class has one place in an MRO. A builtin reached both through a
        // model declaration and through the fixed table has two owners here
        // (a model class below it keeps the model identity), so the shared
        // linearization can list it twice. Publish no ordering rather than a
        // complete but repeated one.
        if failure.is_none()
            && let Some(mro) = &mro
        {
            let mut distinct = HashSet::default();
            if !mro.iter().all(|identity| distinct.insert(identity)) {
                failure = Some((
                    PythonHierarchyOutcome::Incomplete,
                    PythonHierarchyReason::AmbiguousRuntimeBase,
                ));
            }
        }
        // Model claims are premises of every ordering that crosses a model class.
        if let (Some(active), Some(mro)) = (active, &mro) {
            for identity in mro {
                if matches!(identity, ClassIdentity::External { .. })
                    && let Err(reason) = runtime_bases(
                        active,
                        overlay,
                        identity,
                        &mut basis,
                        &mut cache,
                        &mut budget,
                    )
                {
                    failure.get_or_insert((PythonHierarchyOutcome::Incomplete, reason));
                    break;
                }
            }
        }
        // A class a model claims but no identity can bind keeps every raw
        // claim: they are the evidence of the failure itself.
        let met_unbound = met.iter().any(|id| identities.claimed_unbound.contains(id));
        if failure.is_some() && !failed_before_walk && !met_unbound {
            // Identities are resolved for the whole projection up front, so a
            // claim about a class the walk never reached (the `object` below
            // an unread base) must not appear on a stopped answer.
            let mut met_names = met
                .iter()
                .filter_map(|id| match identities.of(*id) {
                    Some(
                        ClassIdentity::External { qualified_name, .. }
                        | ClassIdentity::Intrinsic { qualified_name },
                    ) => Some(qualified_name.to_string()),
                    _ => None,
                })
                .collect::<HashSet<_>>();
            let met_model_ids = met
                .iter()
                .filter_map(|id| match identities.of(*id) {
                    Some(ClassIdentity::External { symbol_id, .. }) => Some(symbol_id.as_ref()),
                    _ => None,
                })
                .collect::<HashSet<_>>();
            met_names.extend(met_external_names);
            basis.claims.retain(|claim| {
                claim
                    .class
                    .as_ref()
                    .is_some_and(|class| met_names.contains(class.qualified_name.as_str()))
                    || met_model_ids.contains(claim.declared_class.symbol_id.as_str())
            });
        }
        // `object` is the root of every MRO, so a claim that it has a base
        // closes a cycle through that base's own MRO.
        if failure.is_none()
            && basis.claims.iter().any(|claim| {
                claim
                    .class
                    .as_ref()
                    .is_some_and(|class| class.qualified_name == PYTHON_OBJECT_ROOT)
                    && !claim.bases.is_empty()
            })
        {
            failure = Some((
                PythonHierarchyOutcome::Inconsistent,
                PythonHierarchyReason::CyclicBases,
            ));
        }
        if cancellation.is_cancelled() {
            failure = Some((
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::Cancelled,
            ));
        }
        match (failure, mro) {
            (None, Some(mro)) => PythonClassHierarchyAnswer::complete(facts, mro, basis),
            (Some((outcome, reason)), _) => open(outcome, reason, facts, basis),
            (None, None) => open(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::UnresolvedBase,
                facts,
                basis,
            ),
        }
    }

    /// The identity of a language-fixed class. A model that declares the class
    /// names it; the language names only `builtins.object`, and only when no
    /// model declares it. Any other fixed class is open without a model, since
    /// the language table gives no bases for it. `None` also while a model
    /// claims the class that no model identity can yet bind (#5738).
    fn fixed_class_identity(
        &self,
        canonical_name: &str,
        active: Option<&brokk_bifrost_analysis::analyzer::semantic_model::runtime::ResolvedActiveSemanticModels>,
        overlay: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay,
        >,
        cache: &mut ExternalClassCache,
        basis: &mut PythonAncestryBasis,
        budget: &mut ClaimBudget<'_>,
    ) -> Result<(Option<ClassIdentity>, bool), PythonHierarchyReason> {
        use brokk_bifrost_analysis::analyzer::semantic_model::python_runtime_bases::{
            retain_open_claims, runtime_base_claim_declared,
        };
        let language_fixed =
            (canonical_name == PYTHON_OBJECT_ROOT).then(|| ClassIdentity::Intrinsic {
                qualified_name: PYTHON_OBJECT_ROOT.into(),
            });
        let Some(active) = active else {
            return Ok((language_fixed, false));
        };
        let target = crate::analyzer::python::type_flow::exact_external_class_name_with_visits(
            overlay,
            canonical_name,
            cache,
            &mut || budget.charge(1, 1),
        )?;
        Ok(match target {
            Some(target)
                if canonical_name != PYTHON_OBJECT_ROOT
                    || runtime_base_claim_declared(active, &target, budget)? =>
            {
                (Some(target), false)
            }
            None if retain_open_claims(active, canonical_name, overlay, basis, budget)? => {
                (None, true)
            }
            _ => (language_fixed, false),
        })
    }

    fn mro_members_from_hierarchy(
        &self,
        hierarchy: PythonClassHierarchyAnswer,
        cancellation: Option<&CancellationToken>,
    ) -> PythonMroMembersAnswer {
        let mut answer = PythonMroMembersAnswer {
            outcome: hierarchy.outcome,
            reason: hierarchy.reason,
            hierarchy,
            members: Vec::new(),
        };
        if answer.outcome != PythonHierarchyOutcome::Complete {
            return answer;
        }
        let mut selected = HashSet::<String>::default();
        let mut visits = 0usize;
        for (rank, identity) in answer.hierarchy.mro.iter().enumerate() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                answer.outcome = PythonHierarchyOutcome::Incomplete;
                answer.reason = Some(PythonHierarchyReason::Cancelled);
                break;
            }
            let ClassIdentity::Workspace(owner) = identity else {
                // The implicit object root is a language-supplied terminal;
                // it contributes no source declarations. Any other external
                // class leaves the member surface unknown.
                if matches!(identity, ClassIdentity::Intrinsic { .. }) {
                    continue;
                }
                answer.outcome = PythonHierarchyOutcome::Incomplete;
                answer.reason = Some(PythonHierarchyReason::UnknownMemberSurface);
                break;
            };
            let declarations = self.direct_children_in_source_order(owner);
            if !charge_python_member_visits(&mut visits, declarations.len()) {
                answer.outcome = PythonHierarchyOutcome::Incomplete;
                answer.reason = Some(PythonHierarchyReason::VisitLimit);
                break;
            }
            for member in declarations.into_iter().rev() {
                let name = member.terminal_name().to_owned();
                if selected.insert(name.clone()) {
                    answer.members.push(PythonMroMember {
                        name,
                        member,
                        owner: owner.clone(),
                        rank,
                    });
                }
            }
        }
        answer
            .members
            .sort_by(|left, right| (left.rank, &left.name).cmp(&(right.rank, &right.name)));
        answer
    }

    fn direct_children_in_source_order(&self, owner: &CodeUnit) -> Vec<CodeUnit> {
        let mut declarations = self.direct_children(owner);
        declarations.sort_by_key(|member| {
            self.ranges(member)
                .iter()
                .map(|range| range.start_byte)
                .max()
                .unwrap_or(usize::MAX)
        });
        declarations
    }
}

/// The memoized direct-ancestor answer: definite workspace edges and every
/// uncertainty the native hierarchy request reported, in a cloneable form.
#[derive(Debug, Clone, Default)]
pub(crate) struct DirectAncestors {
    pub(crate) edges: Vec<CodeUnit>,
    ambiguous: Vec<Vec<CodeUnit>>,
    open: Vec<HierarchyOpenReason>,
}

#[derive(Debug, Clone)]
pub(crate) enum DirectRead {
    Ready(DirectAncestors),
    Partial(PartialAncestors),
    Truncated(QueryReadIncomplete),
}

#[derive(Debug, Clone)]
pub(crate) struct PartialAncestors {
    answer: DirectAncestors,
    stop: QueryReadIncomplete,
}

impl PartialAncestors {
    fn positive_answer(&self) -> HierarchyAnswer {
        let mut answer = self.answer.ready_answer();
        let reason = HierarchyOpenReason::MemberFamily(MemberFamilyReason::HierarchyTruncated);
        if !answer.open.contains(&reason) {
            answer.open.push(reason);
        }
        answer
    }
}

impl DirectAncestors {
    fn ready_answer(&self) -> HierarchyAnswer {
        HierarchyAnswer {
            edges: self.edges.clone(),
            ambiguous: self.ambiguous.clone(),
            open: self.open.clone(),
        }
    }
}

impl DirectRead {
    fn trait_answer(&self) -> HierarchyAnswer {
        match self {
            Self::Ready(answer) => answer.ready_answer(),
            Self::Partial(answer) => answer.positive_answer(),
            Self::Truncated(_) => HierarchyAnswer::incomplete(HierarchyOpenReason::MemberFamily(
                MemberFamilyReason::HierarchyTruncated,
            )),
        }
    }
}

/// One selected forward operation held for a whole hierarchy walk or index
/// build, as the JVM languages hold theirs. Ancestors are read from it; other
/// questions use the provider's own memoized paths.
struct PythonHierarchyQuery<'a, 'r> {
    python: &'a PythonAnalyzer,
    read: &'r mut dyn FnMut(
        &CodeUnit,
    )
        -> brokk_bifrost_analysis::analyzer::store::Result<PythonHierarchyRead>,
}

impl brokk_bifrost_core::analyzer::capabilities::HierarchyQuery for PythonHierarchyQuery<'_, '_> {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.python
            .direct_ancestors_through(unit, self.read)
            .trait_answer()
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.python.get_direct_descendants(unit)
    }
    fn member_family_ancestors(
        &mut self,
        unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::MemberFamilyAncestors {
        self.python.member_family_ancestors(unit)
    }
    fn direct_descendants_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        self.python.get_direct_descendants_within(unit, scope)
    }
}

/// A walk retains direct answers only after the selected operation validates.
pub(crate) enum WalkRead {
    Ready {
        answer: HierarchyAnswer,
        direct_by_owner: HashMap<CodeUnit, DirectAncestors>,
    },
    Partial(PartialWalk),
    Truncated(QueryReadIncomplete),
}

pub(crate) struct PartialWalk {
    answer: HierarchyAnswer,
}

impl PartialWalk {
    pub(crate) fn positive_edges(&self) -> &[CodeUnit] {
        &self.answer.edges
    }
}

/// One whole ancestor walk: the answer it reached and how it got there. The
/// memo retains only a walk that recorded no incomplete read, so every retained
/// walk is ready.
#[derive(Debug)]
pub(crate) struct AncestorWalk {
    answer: HierarchyAnswer,
    capture: WalkCapture,
}

// Any operational stop truncates the walk. Otherwise any partial owner makes
// the walk partial; only a walk of exclusively ready owners is ready.
#[derive(Debug, Default)]
struct WalkCapture {
    direct_by_owner: HashMap<CodeUnit, DirectAncestors>,
    partial: bool,
    stop: Option<QueryReadIncomplete>,
}

struct CapturingHierarchyQuery<'a, 'r, 's> {
    inner: PythonHierarchyQuery<'a, 'r>,
    capture: &'s mut WalkCapture,
    index_stopped: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl brokk_bifrost_core::analyzer::capabilities::HierarchyQuery
    for CapturingHierarchyQuery<'_, '_, '_>
{
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        let read = if self.index_stopped.is_some() && self.capture.stop.is_none() {
            let reader_scope = AnalyzerQueryScope::capturing_read_incompleteness(self.inner.python);
            let result = (self.inner.read)(unit);
            let reader_failed = reader_scope.store_error().is_some();
            let reader_causes = reader_scope.captured_read_incompleteness();
            drop(reader_scope);
            #[cfg(any(test, feature = "test-support"))]
            let result = self.inner.python.inject_hierarchy_stop(unit, result);
            let independent_stop = reader_causes
                .iter()
                .find(|reason| reason.belongs_to_leader_request())
                .or_else(|| {
                    reader_causes
                        .iter()
                        .find(|reason| reason.is_execution_dependent())
                })
                .cloned()
                .or_else(|| reader_failed.then(operational_hierarchy_stop));
            if let Some(stop) = independent_stop {
                if let Some(stopped) = &self.index_stopped {
                    stopped.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                self.capture.stop = Some(stop.clone());
                self.inner.python.record_query_incomplete(stop);
                return HierarchyAnswer::incomplete(HierarchyOpenReason::MemberFamily(
                    MemberFamilyReason::HierarchyTruncated,
                ));
            }
            if matches!(result, Ok(PythonHierarchyRead::Unavailable))
                && self.inner.python.proven_index_type_alias(unit)
            {
                return HierarchyAnswer::incomplete(HierarchyOpenReason::UnreadAncestor(
                    UnreadMemberFamilyAncestor {
                        name: unit.fq_name(),
                        inventory: None,
                    },
                ));
            }
            if let Ok(PythonHierarchyRead::Stopped {
                stop,
                hierarchy: Some(hierarchy),
            }) = &result
                && local_index_stop(stop)
            {
                #[cfg(test)]
                WALK_TEST_DIRECT_READS.with(|count| count.set(count.get() + 1));
                match self.inner.python.local_index_projection(unit, hierarchy) {
                    Ok(answer) => {
                        #[cfg(test)]
                        WALK_TEST_LOCAL_INDEX_HITS.with(|hits| hits.set(hits.get() + 1));
                        // This reason belongs to one owner, not the selected
                        // operation. Its reason-backed execution dependence
                        // forbids retention, while a later abort still vetoes
                        // the entire provisional index.
                        self.inner
                            .python
                            .record_query_incomplete(operational_hierarchy_stop());
                        return answer;
                    }
                    Err(stop) => {
                        if let Some(stopped) = &self.index_stopped {
                            stopped.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                        self.capture.stop = Some(stop.clone());
                        self.inner.python.record_query_incomplete(stop);
                        return HierarchyAnswer::incomplete(HierarchyOpenReason::MemberFamily(
                            MemberFamilyReason::HierarchyTruncated,
                        ));
                    }
                }
            }
            let mut result = Some(result);
            self.inner.python.direct_ancestors_through(unit, &mut |_| {
                result.take().expect("direct read is used once")
            })
        } else {
            self.inner
                .python
                .direct_ancestors_through(unit, self.inner.read)
        };
        let answer = read.trait_answer();
        match read {
            DirectRead::Ready(direct) => {
                if self.index_stopped.is_none() {
                    self.capture.direct_by_owner.insert(unit.clone(), direct);
                }
            }
            DirectRead::Partial(_) => {
                self.capture.partial = true;
            }
            DirectRead::Truncated(stop) => {
                if let Some(stopped) = &self.index_stopped {
                    stopped.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                if matches!(stop, QueryReadIncomplete::Cancelled) {
                    self.capture.stop = Some(stop);
                } else {
                    self.capture.stop.get_or_insert(stop);
                }
            }
        }
        answer
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.inner.python.get_direct_descendants(unit)
    }
    fn member_family_ancestors(
        &mut self,
        unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::MemberFamilyAncestors {
        self.inner.python.member_family_ancestors(unit)
    }
}

// The stopped sentinel is private to the index builder: its `.ok()` turns it
// into an early return while the capture retains the actual stop receipt.
struct IndexHierarchyQuery<'a> {
    inner: &'a mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery,
    stopped: &'a std::sync::atomic::AtomicBool,
}

impl brokk_bifrost_core::analyzer::capabilities::HierarchyQuery for IndexHierarchyQuery<'_> {
    fn direct_ancestors(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.inner.direct_ancestors(unit)
    }
    fn direct_descendants(&mut self, unit: &CodeUnit) -> HierarchyAnswer {
        self.inner.direct_descendants(unit)
    }
    fn member_family_ancestors(
        &mut self,
        unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::capabilities::MemberFamilyAncestors {
        self.inner.member_family_ancestors(unit)
    }
    fn direct_ancestors_within(
        &mut self,
        unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        use std::sync::atomic::Ordering;
        if self.stopped.load(Ordering::Relaxed) {
            return Err(brokk_bifrost_core::analyzer::capabilities::Cancelled);
        }
        let answer = self.inner.direct_ancestors_within(unit, scope)?;
        if self.stopped.load(Ordering::Relaxed) {
            Err(brokk_bifrost_core::analyzer::capabilities::Cancelled)
        } else {
            Ok(answer)
        }
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static WALK_TEST_MODE: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    pub(super) static WALK_TEST_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static WALK_TEST_DIRECT_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static WALK_TEST_LOCAL_INDEX_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct CapturingHierarchyProvider<'a> {
    python: &'a PythonAnalyzer,
    capture: std::sync::Mutex<WalkCapture>,
    index_stopped: Option<Arc<std::sync::atomic::AtomicBool>>,
}

impl TypeHierarchyProvider for CapturingHierarchyProvider<'_> {
    fn get_direct_ancestors(&self, unit: &CodeUnit) -> HierarchyAnswer {
        self.python.get_direct_ancestors(unit)
    }
    fn get_direct_descendants(&self, unit: &CodeUnit) -> HierarchyAnswer {
        self.python.get_direct_descendants(unit)
    }
    fn with_hierarchy_query(
        &self,
        run: &mut dyn FnMut(&mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery),
    ) {
        let cancellation = self
            .python
            .inner
            .active_query_cancellation()
            .unwrap_or_default();
        let mut capture = self.capture.lock().expect("walk capture lock");
        let opened = self.python.open_hierarchy_request(&cancellation);
        match opened {
            Ok(mut request) => {
                let mut ran = false;
                #[cfg(test)]
                let injected = WALK_TEST_MODE.with(|mode| match mode.get() {
                    Some("pre-cancel") => {
                        WALK_TEST_HITS.with(|hits| hits.set(hits.get() + 1));
                        Some(Ok(SelectedResolutionOperationOutcome::Cancelled(
                            brokk_bifrost_analysis::analyzer::resolution::cancelled_completion(),
                        )))
                    }
                    Some("fail-third") => {
                        let count = WALK_TEST_HITS.with(|hits| {
                            let next = hits.get() + 1;
                            hits.set(next);
                            next
                        });
                        (count == 3).then(|| {
                            Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                                "injected third selection refusal",
                            ))
                        })
                    }
                    Some("pre-error") => {
                        WALK_TEST_HITS.with(|hits| hits.set(hits.get() + 1));
                        Some(Err(
                            brokk_bifrost_analysis::analyzer::store::StoreError::new(
                                "injected selection refusal",
                            ),
                        ))
                    }
                    _ => None,
                });
                #[cfg(not(test))]
                let injected = None;
                let result = if let Some(result) = injected {
                    result
                } else {
                    (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
                        .with_python_direct_bases(&request.environment, &cancellation, |read| {
                            ran = true;
                            run(&mut CapturingHierarchyQuery {
                                inner: PythonHierarchyQuery {
                                    python: self.python,
                                    read,
                                },
                                capture: &mut capture,
                                index_stopped: self.index_stopped.clone(),
                            });
                        })
                };
                #[cfg(test)]
                let result = if ran {
                    use brokk_bifrost_analysis::analyzer::store::resolution_selection::{
                        SelectedResolutionStale, SelectedResolutionUnavailable,
                    };
                    WALK_TEST_MODE.with(|mode| match mode.get() {
                        Some("post-stale") => Ok(SelectedResolutionOperationOutcome::Stale(
                            SelectedResolutionStale::MountInventoryChanged,
                        )),
                        Some("post-unavailable") => {
                            Ok(SelectedResolutionOperationOutcome::Unavailable(
                                SelectedResolutionUnavailable::MissingWorkspaceSnapshot {
                                    storage_language: "python".into(),
                                },
                            ))
                        }
                        Some("post-error") => {
                            Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
                                "injected post-callback store failure",
                            ))
                        }
                        Some("post-cancel") => Ok(SelectedResolutionOperationOutcome::Cancelled(
                            brokk_bifrost_analysis::analyzer::resolution::cancelled_completion(),
                        )),
                        _ => result,
                    })
                } else {
                    result
                };
                match result {
                    Ok(SelectedResolutionOperationOutcome::Native(())) => {
                        assert!(ran, "a successful selected operation must run its callback");
                    }
                    Ok(SelectedResolutionOperationOutcome::Cancelled(_)) => {
                        capture.stop = Some(QueryReadIncomplete::Cancelled)
                    }
                    // The operation's own stop is evidence even after an
                    // owner's read already stopped the walk.
                    Ok(SelectedResolutionOperationOutcome::Unavailable(_)) => {
                        self.python
                            .record_query_incomplete(operational_hierarchy_stop());
                        capture.stop.get_or_insert_with(operational_hierarchy_stop);
                    }
                    Ok(SelectedResolutionOperationOutcome::Stale(_)) => {
                        self.python.record_query_incomplete(stale_hierarchy_stop());
                        capture.stop.get_or_insert_with(stale_hierarchy_stop);
                    }
                    Err(error) => {
                        self.python.record_query_failure(error);
                        capture.stop.get_or_insert_with(operational_hierarchy_stop);
                    }
                }
                if !ran {
                    // The shared traversal requires exactly one callback even
                    // when the selected operation refuses before entry.
                    capture.stop.get_or_insert_with(operational_hierarchy_stop);
                    if let Some(stopped) = &self.index_stopped {
                        stopped.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    run(&mut CapturingHierarchyQuery {
                        inner: PythonHierarchyQuery {
                            python: self.python,
                            read: &mut |_| Ok(stopped_hierarchy_read(&cancellation)),
                        },
                        capture: &mut capture,
                        index_stopped: self.index_stopped.clone(),
                    });
                }
            }
            Err(reason) => {
                capture.stop = Some(if matches!(reason, PythonHierarchyReason::Cancelled) {
                    QueryReadIncomplete::Cancelled
                } else {
                    operational_hierarchy_stop()
                });
                if let Some(stopped) = &self.index_stopped {
                    stopped.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                run(&mut CapturingHierarchyQuery {
                    inner: PythonHierarchyQuery {
                        python: self.python,
                        read: &mut |_| Ok(stopped_hierarchy_read(&cancellation)),
                    },
                    capture: &mut capture,
                    index_stopped: self.index_stopped.clone(),
                });
            }
        }
        if cancellation.is_cancelled() {
            capture.stop = Some(QueryReadIncomplete::Cancelled);
        }
        if let Some(reason) = &capture.stop {
            self.python.record_query_incomplete(reason.clone());
        }
    }
}

/// A class, the identity of the models its ancestors were resolved with, and
/// the project generation they were read at (a live overlay advances it on an
/// edit without a new analyzer or epoch).
pub(crate) type AncestorKey = (
    CodeUnit,
    Option<brokk_bifrost_analysis::analyzer::semantic::StableDigest>,
    u64,
);

pub(crate) fn weight_direct_ancestors(_key: &AncestorKey, value: &Arc<DirectRead>) -> u32 {
    let value = match value.as_ref() {
        DirectRead::Ready(value) => value,
        DirectRead::Partial(value) => &value.answer,
        DirectRead::Truncated(_) => return size_of::<DirectRead>() as u32,
    };
    let size = ancestor_answer_bytes(&value.edges, &value.ambiguous, &value.open);
    size.min(u32::MAX as usize) as u32
}

fn weight_ancestor_walk(_key: &AncestorKey, walk: &Arc<AncestorWalk>) -> u32 {
    let answer = &walk.answer;
    let size = ancestor_answer_bytes(&answer.edges, &answer.ambiguous, &answer.open)
        + walk
            .capture
            .direct_by_owner
            .iter()
            .map(|(owner, direct)| {
                unit_bytes(owner)
                    + ancestor_answer_bytes(&direct.edges, &direct.ambiguous, &direct.open)
            })
            .sum::<usize>()
        + size_of::<WalkCapture>();
    size.min(u32::MAX as usize) as u32
}

fn unit_bytes(unit: &CodeUnit) -> usize {
    unit.fq_name().len() + size_of::<CodeUnit>()
}

fn ancestor_answer_bytes(
    edges: &[CodeUnit],
    ambiguous: &[Vec<CodeUnit>],
    open: &[HierarchyOpenReason],
) -> usize {
    edges
        .iter()
        .chain(ambiguous.iter().flatten())
        .map(unit_bytes)
        .sum::<usize>()
        + open.iter().map(open_reason_bytes).sum::<usize>()
        + size_of::<DirectAncestors>()
}

fn open_reason_bytes(reason: &HierarchyOpenReason) -> usize {
    let owned = match reason {
        HierarchyOpenReason::MemberFamily(_)
        | HierarchyOpenReason::DescendantIndexUnavailable
        | HierarchyOpenReason::ForwardSatisfactionIncomplete => 0,
        HierarchyOpenReason::UnreadAncestor(ancestor) => ancestor.name.len(),
        HierarchyOpenReason::OpenAncestorCandidates(units) => units.iter().map(unit_bytes).sum(),
        HierarchyOpenReason::ExternalUnindexedAncestor {
            name, declared_by, ..
        } => name.len() + unit_bytes(declared_by),
        HierarchyOpenReason::SupertypesUnread { declared_by } => unit_bytes(declared_by),
    };
    size_of::<HierarchyOpenReason>() + owned
}

impl PythonAnalyzer {
    fn proven_index_type_alias(&self, unit: &CodeUnit) -> bool {
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(self);
        let proven = (|| {
            let prepared =
                crate::analyzer::python::type_flow::current_indexed_prepared(self, unit.source())?;
            let ranges = self.ranges(unit);
            if ranges.len() != 1 {
                return None;
            }
            let range = &ranges[0];
            let node = prepared
                .tree()
                .root_node()
                .named_descendant_for_byte_range(range.start_byte, range.end_byte)?;
            if node.kind() != "type_alias_statement"
                || node.start_byte() != range.start_byte
                || node.end_byte() != range.end_byte
            {
                return None;
            }
            let mut left = node.child_by_field_name("left")?;
            while left.kind() == "type" {
                left = left.named_child(0)?;
            }
            if left.kind() == "generic_type" {
                left = left.named_child(0)?;
            }
            if left.kind() != "identifier"
                || left.utf8_text(prepared.source().as_bytes()).ok()? != unit.terminal_name()
            {
                return None;
            }
            self.indexed_source_matches(unit.source(), prepared.source())
                .then_some(())
        })()
        .is_some();
        proven && scope.captured_read_incompleteness().is_empty()
    }

    pub(crate) fn validated_ancestors(&self, unit: &CodeUnit) -> WalkRead {
        self.with_ancestor_walk(unit, |walk| match &walk.capture.stop {
            Some(stop) => WalkRead::Truncated(stop.clone()),
            None if walk.capture.partial => WalkRead::Partial(PartialWalk {
                answer: walk.answer.clone(),
            }),
            None => WalkRead::Ready {
                answer: walk.answer.clone(),
                direct_by_owner: walk.capture.direct_by_owner.clone(),
            },
        })
    }

    /// Read the class's whole ancestor walk, from the memo when one completed.
    /// A request that is already cancelled, or that has no nameable model view,
    /// walks without the memo.
    fn with_ancestor_walk<T>(&self, unit: &CodeUnit, read: impl FnOnce(&AncestorWalk) -> T) -> T {
        // The epoch first, then the models, pinned for the fill (#14951).
        let memos = self.memos();
        let cancelled = self
            .inner
            .active_query_cancellation()
            .is_some_and(|token| token.is_cancelled());
        let view = brokk_bifrost_analysis::analyzer::i_analyzer::pin_request_model_view(self);
        // An injected stop replaces a read below the memo, so the walk must run.
        #[cfg(test)]
        if WALK_TEST_MODE.with(|mode| mode.get()).is_some() {
            memos.ancestor_walks.invalidate_all();
        }
        match view {
            Ok(view) if !cancelled => read(&super::cache::read_budgeted_memo(
                self,
                &memos.ancestor_walks,
                self.ancestor_key(unit, &view),
                || Arc::new(self.walk_ancestors(unit)),
                weight_ancestor_walk,
            )),
            _ => read(&self.walk_ancestors(unit)),
        }
    }

    fn ancestor_key(
        &self,
        unit: &CodeUnit,
        view: &brokk_bifrost_analysis::analyzer::i_analyzer::RequestModelView<'_>,
    ) -> AncestorKey {
        (
            unit.clone(),
            view.identity(),
            self.inner.project().analysis_generation(),
        )
    }

    fn walk_ancestors(&self, unit: &CodeUnit) -> AncestorWalk {
        let provider = CapturingHierarchyProvider {
            python: self,
            capture: std::sync::Mutex::new(WalkCapture::default()),
            index_stopped: None,
        };
        let answer = provider.get_ancestors(unit);
        AncestorWalk {
            answer,
            capture: provider.capture.into_inner().expect("walk capture lock"),
        }
    }

    pub(super) fn validated_descendant_index(
        &self,
        scope: &DescendantIndexScope<'_>,
    ) -> Option<brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex> {
        let stopped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let provider = CapturingHierarchyProvider {
            python: self,
            capture: std::sync::Mutex::new(WalkCapture::default()),
            index_stopped: Some(Arc::clone(&stopped)),
        };
        let mut index = None;
        provider.with_hierarchy_query(&mut |query| {
            if !stopped.load(std::sync::atomic::Ordering::Relaxed) {
                let mut adapter = IndexHierarchyQuery {
                    inner: query,
                    stopped: &stopped,
                };
                index = build_direct_descendant_index_in_query(self, &mut adapter, scope);
            }
        });
        let capture = provider.capture.into_inner().expect("index capture lock");
        if capture.stop.is_some() {
            // A deterministic stop also vetoes the provisional index, and its
            // receipt carries no execution dependence, so join the verdict
            // beside the ambient channel.
            let verdict = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
            // dual-write: verdict
            brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
            self.join_reuse_verdict(verdict);
            None
        } else {
            index
        }
    }

    // Only the index consumes these edges, and only after the enclosing
    // selected operation validates. They never form a DirectRead payload.
    fn local_index_projection(
        &self,
        unit: &CodeUnit,
        hierarchy: &PythonClassHierarchy,
    ) -> Result<HierarchyAnswer, QueryReadIncomplete> {
        let cancellation = self.inner.active_query_cancellation().unwrap_or_default();
        let scope = AnalyzerQueryScope::capturing_read_incompleteness(self);
        let session = ResolutionSession::unbounded();
        let read = session.with_call_cancellation(&cancellation, || {
            self.ancestors_of(unit, hierarchy, &session)
        });
        let failed = scope.store_error().is_some();
        let causes = scope.captured_read_incompleteness();
        drop(scope);
        if cancellation.is_cancelled()
            || causes
                .iter()
                .any(QueryReadIncomplete::belongs_to_leader_request)
        {
            return Err(QueryReadIncomplete::Cancelled);
        }
        if let Some(reason) = causes
            .into_iter()
            .find(QueryReadIncomplete::is_execution_dependent)
        {
            return Err(reason);
        }
        if failed {
            return Err(operational_hierarchy_stop());
        }
        let answer = match read {
            Ok(DirectRead::Ready(answer)) => answer,
            Ok(DirectRead::Truncated(reason)) => return Err(reason),
            Ok(DirectRead::Partial(_)) => return Err(operational_hierarchy_stop()),
            Err(_) => return Err(QueryReadIncomplete::Cancelled),
        };
        let mut answer = answer.ready_answer();
        answer.open.push(HierarchyOpenReason::MemberFamily(
            MemberFamilyReason::HierarchyTruncated,
        ));
        Ok(answer)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn inject_hierarchy_stop(
        &self,
        unit: &CodeUnit,
        result: brokk_bifrost_analysis::analyzer::store::Result<PythonHierarchyRead>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<PythonHierarchyRead> {
        match (&self.hierarchy_stop_for_test, result) {
            (Some((name, label)), Ok(PythonHierarchyRead::Ready(hierarchy)))
                if unit.short_name() == *name =>
            {
                use brokk_bifrost_analysis::analyzer::resolution::HierarchyStop;
                let stop = label.map(HierarchyStop::Deterministic).unwrap_or_else(|| {
                    HierarchyStop::missing_provenance_for_test(hierarchy.projection.root)
                });
                Ok(PythonHierarchyRead::Stopped {
                    stop,
                    hierarchy: Some(hierarchy),
                })
            }
            (_, result) => result,
        }
    }

    /// A class's own bases read through `read`, which answers from a native
    /// operation the caller already holds (see `with_python_direct_bases`). A
    /// read that stops records why and leaves the answer open.
    pub(crate) fn direct_ancestors_through(
        &self,
        unit: &CodeUnit,
        read: &mut dyn FnMut(
            &CodeUnit,
        ) -> brokk_bifrost_analysis::analyzer::store::Result<
            PythonHierarchyRead,
        >,
    ) -> DirectRead {
        if !unit.is_class() {
            return DirectRead::Ready(DirectAncestors::default());
        }
        #[cfg(test)]
        WALK_TEST_DIRECT_READS.with(|count| count.set(count.get() + 1));
        let result = read(unit);
        #[cfg(test)]
        if let Some(reason) = WALK_TEST_MODE.with(|mode| match mode.get() {
            Some("boundary-budget") => Some(QueryReadIncomplete::BudgetRefusal),
            Some("boundary-unavailable") => Some(operational_hierarchy_stop()),
            Some("boundary-cancel") => Some(QueryReadIncomplete::Cancelled),
            Some("index-stop-second") if WALK_TEST_DIRECT_READS.with(|count| count.get()) == 2 => {
                Some(QueryReadIncomplete::BudgetRefusal)
            }
            Some("index-stop-third") if WALK_TEST_DIRECT_READS.with(|count| count.get()) == 3 => {
                Some(QueryReadIncomplete::BudgetRefusal)
            }
            _ => None,
        }) {
            WALK_TEST_HITS.with(|hits| hits.set(hits.get() + 1));
            self.record_query_incomplete(reason.clone());
            return DirectRead::Truncated(reason);
        }
        #[cfg(any(test, feature = "test-support"))]
        let result = self.inject_hierarchy_stop(unit, result);
        let cancellation = self.inner.active_query_cancellation().unwrap_or_default();
        let session = ResolutionSession::unbounded();
        let answer = match result {
            Ok(PythonHierarchyRead::Ready(hierarchy)) => session
                .with_call_cancellation(&cancellation, || {
                    self.ancestors_of(unit, &hierarchy, &session)
                })
                .unwrap_or(DirectRead::Truncated(QueryReadIncomplete::Cancelled)),
            Ok(PythonHierarchyRead::Unavailable) => {
                if self.proven_index_type_alias(unit) {
                    DirectRead::Ready(Self::unavailable_alias_ancestors(unit))
                } else {
                    DirectRead::Truncated(operational_hierarchy_stop())
                }
            }
            Ok(PythonHierarchyRead::Stopped { stop, hierarchy }) => {
                if deterministic_hierarchy_stop(&stop) {
                    match hierarchy {
                        Some(hierarchy) => match self.ancestors_of(unit, &hierarchy, &session) {
                            DirectRead::Ready(answer) => DirectRead::Partial(PartialAncestors {
                                answer,
                                stop: hierarchy_stop_reason(&stop),
                            }),
                            other => other,
                        },
                        None => DirectRead::Truncated(hierarchy_stop_reason(&stop)),
                    }
                } else {
                    DirectRead::Truncated(hierarchy_stop_reason(&stop))
                }
            }
            Err(error) => {
                self.record_query_failure(error);
                DirectRead::Truncated(operational_hierarchy_stop())
            }
        };
        brokk_bifrost_analysis::analyzer::i_analyzer::join_session_verdict(self, &session);
        let answer = if cancellation.is_cancelled() {
            DirectRead::Truncated(QueryReadIncomplete::Cancelled)
        } else {
            answer
        };
        match &answer {
            DirectRead::Partial(partial) => self.record_query_incomplete(partial.stop.clone()),
            DirectRead::Truncated(reason) => self.record_query_incomplete(reason.clone()),
            DirectRead::Ready(_) => {}
        }
        answer
    }

    /// Direct workspace ancestors, projected from the same native request as
    /// the MRO. A base that is not definitely bound keeps the answer open.
    fn native_direct_ancestors(&self, code_unit: &CodeUnit) -> DirectRead {
        let cancellation = self.inner.active_query_cancellation().unwrap_or_default();
        if !code_unit.is_class() && !cancellation.is_cancelled() {
            return DirectRead::Ready(DirectAncestors::default());
        }
        let answer = match self.open_hierarchy_request(&cancellation) {
            Ok(mut request) => self.direct_ancestors_in(&mut request, code_unit, &cancellation),
            Err(PythonHierarchyReason::Cancelled) => {
                DirectRead::Truncated(QueryReadIncomplete::Cancelled)
            }
            Err(_) => self.stopped_ancestors(operational_hierarchy_stop()),
        };
        let answer = if cancellation.is_cancelled() {
            DirectRead::Truncated(QueryReadIncomplete::Cancelled)
        } else {
            answer
        };
        if let DirectRead::Truncated(reason) = &answer {
            // A stopped direct read must never become a reusable memo entry,
            // even if an earlier deterministic reason is also in its receipt.
            let verdict = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
            // dual-write: verdict
            brokk_bifrost_core::analyzer::carried_context::mark_execution_dependent();
            self.join_reuse_verdict(verdict);
            self.record_query_incomplete(reason.clone());
        }
        answer
    }

    /// Preserve the producer classification so receipts retain only stable stops.
    fn record_hierarchy_stop(&self, reason: QueryReadIncomplete) {
        debug_assert!(
            match reason.base_cause() {
                QueryReadIncomplete::ProofStopped { stop, .. } =>
                    stop.cause().is_some() || reason.stable_replay_reason().is_some(),
                _ => false,
            },
            "hierarchy stop must have a classified cause: {reason:?}"
        );
        self.record_query_incomplete(reason);
    }

    fn stopped_ancestors(&self, reason: QueryReadIncomplete) -> DirectRead {
        self.record_hierarchy_stop(reason.clone());
        DirectRead::Truncated(reason)
    }

    /// A PEP 695 type alias is a class-shaped CodeUnit with no nominal class
    /// crosswalk. Its missing hierarchy is deterministic content, so keep the
    /// answer open instead of reporting an operational provider stop.
    fn unavailable_alias_ancestors(unit: &CodeUnit) -> DirectAncestors {
        DirectAncestors {
            open: vec![HierarchyOpenReason::UnreadAncestor(
                UnreadMemberFamilyAncestor {
                    name: unit.fq_name().to_owned(),
                    inventory: None,
                },
            )],
            ..Default::default()
        }
    }

    /// The class's own bases on a held request: no base is expanded.
    fn direct_ancestors_in(
        &self,
        request: &mut PythonNativeRequest<'_>,
        code_unit: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> DirectRead {
        if !code_unit.is_class() {
            return DirectRead::Ready(DirectAncestors::default());
        }
        let session = Self::hierarchy_session(cancellation);
        let answer = self.direct_ancestors_in_session(request, code_unit, cancellation, &session);
        // The session's stops mark the ambient capture; its verdict joins the
        // same capture explicitly.
        brokk_bifrost_analysis::analyzer::i_analyzer::join_session_verdict(self, &session);
        if cancellation.is_cancelled() {
            DirectRead::Truncated(QueryReadIncomplete::Cancelled)
        } else {
            match session.finish(()) {
                BoundedResolution::Cancelled { .. } => {
                    DirectRead::Truncated(QueryReadIncomplete::Cancelled)
                }
                BoundedResolution::Exceeded { .. } => {
                    DirectRead::Truncated(QueryReadIncomplete::BudgetRefusal)
                }
                BoundedResolution::Unavailable { .. } => {
                    DirectRead::Truncated(operational_hierarchy_stop())
                }
                BoundedResolution::Complete { .. } => answer,
            }
        }
    }

    /// Whether creating `class` is proven to bind its declared name to a class
    /// with the declared members (#10484). `@dataclass(slots=True)` returns a
    /// new class, but one built from this declaration. A header the store does
    /// not decide, such as one with a metaclass, is unproven.
    pub(crate) fn class_creation_proven_in(
        &self,
        request: &mut PythonNativeRequest<'_>,
        class: &CodeUnit,
        cancellation: &CancellationToken,
    ) -> bool {
        let session = Self::hierarchy_session(cancellation);
        let hierarchy = self.hierarchy_in(
            request,
            class,
            cancellation,
            &session,
            |operation, environment, definition, session| {
                operation.python_direct_bases(environment, definition, session)
            },
        );
        brokk_bifrost_analysis::analyzer::i_analyzer::join_session_verdict(self, &session);
        match hierarchy {
            NativeHierarchy::Ready(hierarchy) => hierarchy.root_creation_proven,
            NativeHierarchy::Unavailable(_) if self.proven_index_type_alias(class) => false,
            NativeHierarchy::Unavailable(_) | NativeHierarchy::Stopped(_) => {
                self.record_hierarchy_stop(operational_hierarchy_stop());
                false
            }
        }
    }

    fn direct_ancestors_in_session(
        &self,
        request: &mut PythonNativeRequest<'_>,
        code_unit: &CodeUnit,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> DirectRead {
        let hierarchy = match self.hierarchy_in(
            request,
            code_unit,
            cancellation,
            session,
            |operation, environment, definition, session| {
                operation.python_direct_bases(environment, definition, session)
            },
        ) {
            NativeHierarchy::Ready(hierarchy) => hierarchy,
            NativeHierarchy::Unavailable(_) => {
                if self.proven_index_type_alias(code_unit) {
                    return DirectRead::Ready(Self::unavailable_alias_ancestors(code_unit));
                }
                return self.stopped_ancestors(operational_hierarchy_stop());
            }
            NativeHierarchy::Stopped(PythonHierarchyReason::Cancelled) => {
                return DirectRead::Truncated(QueryReadIncomplete::Cancelled);
            }
            NativeHierarchy::Stopped(PythonHierarchyReason::VisitLimit) => {
                self.record_query_incomplete(QueryReadIncomplete::BudgetRefusal);
                return DirectRead::Truncated(QueryReadIncomplete::BudgetRefusal);
            }
            NativeHierarchy::Stopped(_) => {
                return self.stopped_ancestors(operational_hierarchy_stop());
            }
        };
        self.ancestors_of(code_unit, &hierarchy, session)
    }

    /// The class's own bases from a direct-bases hierarchy. Unavailable source
    /// facts keep the answer open and record their operational cause.
    fn ancestors_of(
        &self,
        code_unit: &CodeUnit,
        hierarchy: &PythonClassHierarchy,
        session: &ResolutionSession,
    ) -> DirectRead {
        // Native handoff records projection stops; the held reader takes the
        // stop out of the projection and records it alongside this answer.
        let mut stop = hierarchy.projection.stop.as_ref().map(|stop| {
            (
                deterministic_hierarchy_stop(stop),
                hierarchy_stop_reason(stop),
            )
        });
        let spellings = match self.written_base_spellings(code_unit, session) {
            Ok(spellings) => spellings,
            Err(reason) => {
                // A stable projection stop cannot certify an unavailable
                // source read. Preserve its typed operational cause.
                stop = Some((false, reason));
                Vec::new()
            }
        };
        let mut answer = DirectAncestors::default();
        let root = hierarchy
            .projection
            .nodes
            .first()
            .expect("a projected class hierarchy has its root node");
        for edge in &root.edges {
            let unread = |answer: &mut DirectAncestors| {
                answer.open.push(HierarchyOpenReason::UnreadAncestor(
                    UnreadMemberFamilyAncestor {
                        name: if edge.implicit_undecided && !edge.implicit_external {
                            "typing._GenericAlias".to_owned()
                        } else {
                            spellings
                                .get(edge.ordinal as usize)
                                .cloned()
                                .unwrap_or_else(|| PYTHON_OBJECT_ROOT.to_owned())
                        },
                        inventory: None,
                    },
                ));
            };
            match edge.targets.as_slice() {
                // An import that left the workspace names an external class,
                // and nothing behind it can be a workspace ancestor.
                [] if hierarchy
                    .provider_open
                    .contains(&(root.owner, edge.ordinal)) => {}
                [] => unread(&mut answer),
                // A decorated base may have been replaced by the decorator.
                [target]
                    if hierarchy.decorated.contains(target)
                        && !hierarchy.base_preserving.contains(target) =>
                {
                    unread(&mut answer)
                }
                [target]
                    if edge.transfer == ResolutionCompletion::Complete
                        && edge.residual == ResolutionCompletion::Complete =>
                {
                    match hierarchy.owner(*target) {
                        PythonHierarchyOwner::Source(unit) if unit.is_class() => {
                            answer.edges.push(unit.clone());
                        }
                        // A non-class declaration does not prove the value
                        // the header reads (#5668).
                        PythonHierarchyOwner::Source(_) | PythonHierarchyOwner::Unprojected => {
                            unread(&mut answer)
                        }
                        // A resolved class outside the workspace is not a
                        // workspace ancestor, and nothing behind it can be one.
                        PythonHierarchyOwner::Intrinsic { .. } | PythonHierarchyOwner::Model(_) => {
                        }
                    }
                }
                [_] => unread(&mut answer),
                targets => {
                    answer.ambiguous.push(
                        targets
                            .iter()
                            .filter_map(|target| match hierarchy.owner(*target) {
                                PythonHierarchyOwner::Source(unit) => Some(unit.clone()),
                                _ => None,
                            })
                            .collect(),
                    );
                    answer.open.push(HierarchyOpenReason::MemberFamily(
                        MemberFamilyReason::HierarchyAmbiguous,
                    ));
                }
            }
        }
        // Unsupported hierarchy traversal (a call, subscript or splat base) is
        // evidence on the node and produces no edge: a written base operand
        // without an edge is an unread ancestor. They are not a stopped walk,
        // so the descendant index keeps this class as an open candidate
        // instead of publishing nothing for the workspace.
        //
        // A decorator marks the node open for member lookup, but the class
        // statement's own bases are readable whatever the decorator returns.
        // For a decorated class the node evidence therefore opens this answer
        // only when some written operand has no edge; a use of the decorated
        // NAME as a base is checked on the edge above. Parent writes are
        // independent of decoration and can open a node without any edge.
        let covered = root
            .edges
            .iter()
            .filter(|edge| !edge.implicit)
            .map(|edge| edge.ordinal as usize)
            .collect::<HashSet<_>>();
        let mut names = spellings
            .iter()
            .enumerate()
            .filter(|(ordinal, _)| !covered.contains(ordinal))
            .map(|(_, spelling)| spelling.clone())
            .collect::<Vec<_>>();
        let node_open = hierarchy.projection.stop.is_some()
            || !root.inventory_complete
            || root.completion != ResolutionCompletion::Complete;
        if node_open
            && names.is_empty()
            && (!hierarchy.decorated.contains(&root.owner)
                || hierarchy.parent_write_open.contains(&root.owner))
            && !root
                .edges
                .iter()
                .any(|edge| edge.implicit_undecided && !edge.implicit_external)
        {
            names.push(
                spellings
                    .first()
                    .cloned()
                    .unwrap_or_else(|| PYTHON_OBJECT_ROOT.to_owned()),
            );
        }
        if node_open || !names.is_empty() {
            answer.open.extend(names.into_iter().map(|name| {
                HierarchyOpenReason::UnreadAncestor(UnreadMemberFamilyAncestor {
                    name,
                    inventory: None,
                })
            }));
        }
        let session_stop = match session.finish(()) {
            BoundedResolution::Cancelled { .. } => Some(QueryReadIncomplete::Cancelled),
            BoundedResolution::Exceeded { .. } => Some(QueryReadIncomplete::BudgetRefusal),
            BoundedResolution::Unavailable { .. } => Some(operational_hierarchy_stop()),
            BoundedResolution::Complete { .. } => None,
        };
        if session
            .cancellation()
            .is_some_and(|token| token.is_cancelled())
            || matches!(session_stop, Some(QueryReadIncomplete::Cancelled))
        {
            stop = Some((false, QueryReadIncomplete::Cancelled));
        } else if let Some(session_stop) = session_stop
            && stop
                .as_ref()
                .is_none_or(|(deterministic, _)| *deterministic)
        {
            stop = Some((false, session_stop));
        }
        match stop {
            Some((true, reason)) => DirectRead::Partial(PartialAncestors {
                answer,
                stop: reason,
            }),
            Some((false, reason)) => DirectRead::Truncated(reason),
            None => DirectRead::Ready(answer),
        }
    }
}

impl TypeHierarchyProvider for PythonAnalyzer {
    fn with_hierarchy_query(
        &self,
        run: &mut dyn FnMut(&mut dyn brokk_bifrost_core::analyzer::capabilities::HierarchyQuery),
    ) {
        let cancellation = self.inner.active_query_cancellation().unwrap_or_default();
        let Ok(mut request) = self.open_hierarchy_request(&cancellation) else {
            // No selected request: every ancestor read is a stopped read.
            return run(&mut PythonHierarchyQuery {
                python: self,
                read: &mut |_| Ok(stopped_hierarchy_read(&cancellation)),
            });
        };
        match (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
            .with_python_direct_bases(&request.environment, &cancellation, |read| {
                run(&mut PythonHierarchyQuery { python: self, read })
            }) {
            Ok(SelectedResolutionOperationOutcome::Native(())) => {}
            // The walk's reads were taken against a selection that is no
            // longer current, or the request was cancelled: nothing it
            // returned is retainable.
            Ok(SelectedResolutionOperationOutcome::Cancelled(_)) => {
                self.record_query_incomplete(QueryReadIncomplete::Cancelled)
            }
            Ok(
                SelectedResolutionOperationOutcome::Stale(_)
                | SelectedResolutionOperationOutcome::Unavailable(_),
            ) => {
                self.record_query_incomplete(stale_hierarchy_stop());
            }
            Err(error) => self.record_query_failure(error),
        }
    }

    /// The definite edges a stopped walk already read stay in the answer; its
    /// stop is recorded.
    fn get_ancestors(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        self.with_ancestor_walk(code_unit, |walk| walk.answer.clone())
    }

    fn get_direct_ancestors(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        // The epoch first, then the models, pinned for the fill (#14951). A
        // request with no nameable model view computes without the memo.
        let memos = self.memos();
        let Ok(view) = brokk_bifrost_analysis::analyzer::i_analyzer::pin_request_model_view(self)
        else {
            return self.native_direct_ancestors(code_unit).trait_answer();
        };
        let ancestors = super::cache::read_budgeted_memo(
            self,
            &memos.direct_ancestors,
            self.ancestor_key(code_unit, &view),
            || Arc::new(self.native_direct_ancestors(code_unit)),
            weight_direct_ancestors,
        );
        ancestors.trait_answer()
    }

    fn get_direct_descendants(&self, code_unit: &CodeUnit) -> HierarchyAnswer {
        let uncancelled = CancellationToken::default();
        self.get_direct_descendants_within(
            code_unit,
            &DescendantIndexScope::whole_workspace(&uncancelled),
        )
        .expect("a whole-workspace descendant query cannot be cancelled")
    }
    fn get_direct_descendants_within(
        &self,
        code_unit: &CodeUnit,
        scope: &DescendantIndexScope<'_>,
    ) -> Result<HierarchyAnswer, brokk_bifrost_core::analyzer::capabilities::Cancelled> {
        // Certify the answer with the digest of the same bundle's index
        // (#14817) for the same model view (#14951): the epoch first, then
        // the models, read once.
        // A cancelled request is not served from the memo: the native build it
        // would run reports the cancellation, and a warm covered index would
        // hide it (#14951). A cancelled scope keeps the shared query's
        // `Err(Cancelled)`, which callers tell apart from unavailability.
        if !scope.cancellation().is_cancelled()
            && self
                .active_query_cancellation()
                .is_some_and(|cancellation| cancellation.is_cancelled())
        {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
            );
            brokk_bifrost_analysis::analyzer::record_descendant_query_failure(self);
            return Ok(HierarchyAnswer {
                open: vec![
                    brokk_bifrost_core::analyzer::capabilities::HierarchyOpenReason::DescendantIndexUnavailable,
                ],
                ..HierarchyAnswer::complete(Vec::new())
            });
        }
        // The view stays pinned for the fill; a request with no nameable
        // model view computes without the memo.
        let memos = self.memos();
        let Ok(view) = brokk_bifrost_analysis::analyzer::i_analyzer::pin_request_model_view(self)
        else {
            return brokk_bifrost_analysis::analyzer::common::complete_descendant_query(
                self,
                scope,
                code_unit,
                &brokk_bifrost_analysis::analyzer::common::new_replayable_descendant_memo(
                    self.inner.analyzer_store().retention_budget(),
                    "python.direct_descendant_index.unpinned",
                ),
                || self.validated_descendant_index(scope),
                |_| {},
            );
        };
        let descendant_view = (view.identity(), self.inner.project().analysis_generation());
        memos.direct_descendant_index.read(
            &super::memo_attribution(self),
            |(memo, _)| {
                brokk_bifrost_analysis::analyzer::common::complete_covered_descendant_query(
                    self,
                    scope,
                    code_unit,
                    memo,
                    (scope.variant(), descendant_view),
                    || self.validated_descendant_index(scope),
                    |_| {},
                    Some(|index: &brokk_bifrost_core::analyzer::capabilities::DirectDescendantIndex| {
                        self.descendants_covering_read(index, scope.cancellation())
                    }),
                )
            },
            |answer| {
                if answer.as_ref().is_ok_and(|answer| answer.is_complete()) {
                    self.descendants_authority_digest_in(&memos, descendant_view)
                        .map_or(super::AuthorityInputs::Unnamed, super::whole_fact)
                } else {
                    // A stopped build has no answer to certify. Do not start
                    // an unbounded build after the request has stopped.
                    super::AuthorityInputs::Unnamed
                }
            },
        )
    }
}

impl PythonModelAncestryProvider for PythonAnalyzer {
    fn model_ancestry(
        &self,
        class: &SemanticModelSymbol,
        cancellation: Option<&CancellationToken>,
        snapshot: &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
    ) -> PythonModelAncestryAnswer {
        let uncancelled = CancellationToken::default();
        let cancellation = cancellation.unwrap_or(&uncancelled);
        // A stopped request is Cancelled whether or not a model snapshot is
        // available; snapshot availability must not change the outcome.
        if cancellation.is_cancelled() {
            return PythonModelAncestryAnswer::stopped(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::Cancelled,
            );
        }
        // The caller passes the workspace-selected, query-pinned snapshot. A
        // composite analyzer publishes the workspace models itself, so a
        // delegate must never fall back to its own private publication.
        let Some(overlay) = snapshot.semantic_model_overlay() else {
            return PythonModelAncestryAnswer::unsupported();
        };
        let active = snapshot.active_models();
        python_model_ancestry(overlay.as_ref(), active.as_ref(), class, cancellation)
    }
}

/// The owner lookup's answer about the caller's class identity.
#[derive(Debug)]
enum AdmittedOwner {
    /// The snapshot admits the same class under the caller's id and name.
    Admitted(Box<SemanticModelSymbol>),
    /// A resolved lookup that names a different class.
    Stale,
    /// The lookup names competing classes for the same id.
    Ambiguous,
    /// The lookup names no comparable class at all.
    Unresolved,
    /// The lookup itself was cancelled.
    Cancelled,
    /// The lookup's catalog is open for a non-cancellation reason.
    Open(brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen),
}

/// The class the acquired overlay admits under the caller symbol's id and
/// qualified name, preserving why the lookup could not decide.
fn admitted_model_class(
    overlay: &SemanticModelOverlay,
    class: &SemanticModelSymbol,
) -> AdmittedOwner {
    admit_owner(
        class,
        overlay.symbols_with_id_in_family(&class.id, "python"),
    )
}

fn admit_owner(
    class: &SemanticModelSymbol,
    matched: brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayMatch<
        SemanticModelSymbol,
    >,
) -> AdmittedOwner {
    use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
    match matched.disposition {
        SemanticModelOverlayDisposition::Open(open) => {
            if open.is_cancellation() {
                AdmittedOwner::Cancelled
            } else {
                AdmittedOwner::Open(open)
            }
        }
        SemanticModelOverlayDisposition::Unique => {
            let had_class = matched.records.iter().any(|record| {
                record.language == "python"
                    && record.kind
                        == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Class
            });
            let mut candidates = matched
                .records
                .into_iter()
                .filter(|record| {
                    record.language == "python"
                        && record.kind
                            == brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelSymbolKind::Class
                        && !record.provenance.ambiguous
                        && record.qualified_name == class.qualified_name
                })
                .collect::<Vec<_>>();
            candidates.sort_by(|left, right| left.id.cmp(&right.id));
            candidates.dedup_by(|left, right| left.id == right.id);
            let [record] = candidates.as_slice() else {
                return if had_class {
                    AdmittedOwner::Stale
                } else {
                    AdmittedOwner::Unresolved
                };
            };
            AdmittedOwner::Admitted(Box::new(record.as_ref().clone()))
        }
        SemanticModelOverlayDisposition::Conflict => AdmittedOwner::Ambiguous,
        SemanticModelOverlayDisposition::Empty => AdmittedOwner::Unresolved,
    }
}

/// The one model ancestry walk: `python_model_direct_bases` supplies every
/// owner's complete ordered direct bases and the shared `PYTHON_C3` cursor
/// linearizes them. Nothing here re-reads model facts or invents an order.
fn python_model_ancestry(
    overlay: &SemanticModelOverlay,
    active: &ResolvedActiveSemanticModels,
    class: &SemanticModelSymbol,
    cancellation: &CancellationToken,
) -> PythonModelAncestryAnswer {
    // Every fact this walk reads must come from the one acquired snapshot. The
    // caller's symbol may predate it (a pack refresh, or a locator that read an
    // older overlay), so seed the walk with the class the snapshot admits
    // under the same id and qualified name; anything else is a stale owner.
    let resolved = match admitted_model_class(overlay, class) {
        AdmittedOwner::Admitted(resolved) => resolved,
        AdmittedOwner::Stale => {
            return PythonModelAncestryAnswer::stopped(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::StaleOwner,
            );
        }
        AdmittedOwner::Ambiguous => {
            return PythonModelAncestryAnswer::stopped(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::AmbiguousOwner,
            );
        }
        AdmittedOwner::Unresolved => {
            return PythonModelAncestryAnswer::stopped(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::UnresolvedBase,
            );
        }
        AdmittedOwner::Cancelled => {
            return PythonModelAncestryAnswer::stopped(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::Cancelled,
            );
        }
        AdmittedOwner::Open(open) => {
            return PythonModelAncestryAnswer::stopped(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::ModelCatalogOpen(open),
            );
        }
    };
    let class: &SemanticModelSymbol = &resolved;

    use std::collections::HashMap;

    struct Source<'a> {
        overlay: &'a SemanticModelOverlay,
        active: &'a ResolvedActiveSemanticModels,
        cancellation: &'a CancellationToken,
        budget: PythonModelBasesBudget<'a>,
        symbols: HashMap<String, SemanticModelSymbol>,
        bases: HashMap<String, Option<Vec<String>>>,
        gap: Option<PythonHierarchyReason>,
        cancelled: bool,
    }

    impl brokk_bifrost_resolution::resolution::SupertypeSource<String> for Source<'_> {
        fn bases(&mut self, id: &String) -> Option<Vec<String>> {
            if let Some(cached) = self.bases.get(id) {
                return cached.clone();
            }
            if self.cancelled || self.cancellation.is_cancelled() {
                self.cancelled = true;
                return None;
            }
            let Some(symbol) = self.symbols.get(id).cloned() else {
                self.gap = Some(PythonHierarchyReason::UnresolvedBase);
                self.bases.insert(id.clone(), None);
                return None;
            };
            // Every class read shares one evidence budget, so the ancestry
            // visit limit covers the whole MRO and not one class at a time.
            match python_model_direct_bases_with_budget(
                self.overlay,
                self.active,
                &symbol,
                &mut self.budget,
            ) {
                PythonModelBasesAnswer::Agreed(bases) => {
                    let ids = bases.iter().map(|base| base.id.clone()).collect::<Vec<_>>();
                    for base in bases {
                        self.symbols.entry(base.id.clone()).or_insert(base);
                    }
                    self.bases.insert(id.clone(), Some(ids.clone()));
                    Some(ids)
                }
                PythonModelBasesAnswer::Unproven(gap) => {
                    self.gap = Some(gap_from_model_bases(gap));
                    self.bases.insert(id.clone(), None);
                    None
                }
                PythonModelBasesAnswer::Cancelled => {
                    self.cancelled = true;
                    None
                }
            }
        }
    }

    let mut symbols = HashMap::new();
    symbols.insert(class.id.clone(), class.clone());
    let mut source = Source {
        overlay,
        active,
        cancellation,
        budget: PythonModelBasesBudget::new(cancellation),
        symbols,
        bases: HashMap::new(),
        gap: None,
        cancelled: false,
    };
    let order = match brokk_bifrost_resolution::solver_operation::python_model_c3(
        &class.id,
        &mut source,
        MAX_PYTHON_C3_WORK,
    ) {
        Ok(order) => {
            // The shared cursor can finish its merge after the last base read,
            // so a cancellation that arrived during the reads would otherwise
            // publish a Complete ancestry for a cancelled request.
            if source.cancelled || cancellation.is_cancelled() {
                return PythonModelAncestryAnswer::stopped(
                    PythonHierarchyOutcome::Incomplete,
                    PythonHierarchyReason::Cancelled,
                );
            }
            order
        }
        Err(failure) => {
            if source.cancelled || cancellation.is_cancelled() {
                return PythonModelAncestryAnswer::stopped(
                    PythonHierarchyOutcome::Incomplete,
                    PythonHierarchyReason::Cancelled,
                );
            }
            use brokk_bifrost_resolution::resolution::LinearizationFailure;
            let reason = match failure {
                LinearizationFailure::UnknownBases => {
                    source.gap.unwrap_or(PythonHierarchyReason::UnresolvedBase)
                }
                LinearizationFailure::Cyclic => PythonHierarchyReason::CyclicBases,
                LinearizationFailure::Inconsistent => {
                    PythonHierarchyReason::InconsistentLinearization
                }
                LinearizationFailure::Exhausted => PythonHierarchyReason::VisitLimit,
            };
            return PythonModelAncestryAnswer::stopped(PythonHierarchyOutcome::Incomplete, reason);
        }
    };
    let mut ancestors = Vec::with_capacity(order.len());
    for id in order {
        let Some(symbol) = source.symbols.get(&id) else {
            return PythonModelAncestryAnswer::stopped(
                PythonHierarchyOutcome::Incomplete,
                PythonHierarchyReason::UnresolvedBase,
            );
        };
        let member_surface_exact =
            python_member_surface_exact(symbol) && overlay.joined_member_inventory_complete(symbol);
        ancestors.push(PythonModelAncestor {
            member_surface_exact,
            symbol: symbol.clone(),
        });
    }
    if cancellation.is_cancelled() {
        return PythonModelAncestryAnswer::stopped(
            PythonHierarchyOutcome::Incomplete,
            PythonHierarchyReason::Cancelled,
        );
    }
    PythonModelAncestryAnswer::complete(ancestors)
}

fn gap_from_model_bases(gap: PythonModelBasesGap) -> PythonHierarchyReason {
    use PythonModelBasesGap as Gap;
    match gap {
        Gap::NoSelectedOwner => PythonHierarchyReason::MissingRuntimeBases,
        Gap::OwnerNotClass => PythonHierarchyReason::NotClass,
        Gap::AmbiguousOwner => PythonHierarchyReason::AmbiguousOwner,
        Gap::ModelCatalogOpen(open) => PythonHierarchyReason::ModelCatalogOpen(open),
        Gap::ConflictingBases => PythonHierarchyReason::ConflictingRuntimeBases,
        Gap::UnresolvedBase => PythonHierarchyReason::UnresolvedBase,
        Gap::NonClassBase => PythonHierarchyReason::NonClassBase,
        Gap::UnsupportedBaseExpression => PythonHierarchyReason::UnsupportedBaseExpression,
        Gap::DuplicateBase => PythonHierarchyReason::DuplicateBase,
        Gap::MissingBaseOrdinal | Gap::DuplicateBaseOrdinal => {
            PythonHierarchyReason::InconsistentLinearization
        }
        Gap::MissingRootClaim | Gap::MissingBaseInventory => {
            PythonHierarchyReason::MissingRuntimeBases
        }
        Gap::VisitLimit => PythonHierarchyReason::VisitLimit,
        Gap::Cancelled => PythonHierarchyReason::Cancelled,
    }
}

#[cfg(test)]
mod secondary_stop_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::common::{
        read_replayable_query_cache, replayable_descendant_fill,
    };
    use brokk_bifrost_analysis::analyzer::resolution::HierarchyStop;
    use brokk_bifrost_core::analyzer::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::capabilities::build_direct_descendant_index_from_candidates;
    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn later_index_abort_discards_earlier_local_projection() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class ABase: pass\nclass BChild(ABase): pass\nclass CStop: pass\nclass DAfter: pass\n",
        )
        .unwrap();
        let mut python =
            PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        let cancellation = CancellationToken::new();
        python
            .prepare_native_environment_for_test(&cancellation)
            .unwrap();
        let units = python.get_all_declarations();
        let unit = |name: &str| units.iter().find(|unit| unit.short_name() == name).unwrap();
        let scope = DescendantIndexScope::whole_workspace(&cancellation);
        for mode in ["pre-error", "pre-cancel"] {
            WALK_TEST_MODE.with(|value| value.set(Some(mode)));
            WALK_TEST_DIRECT_READS.with(|count| count.set(0));
            let receipt = AnalyzerQueryScope::capturing_read_incompleteness(&python);
            assert!(python.validated_descendant_index(&scope).is_none());
            assert_eq!(WALK_TEST_DIRECT_READS.with(|count| count.get()), 0);
            if mode == "pre-cancel" {
                assert!(
                    receipt
                        .captured_read_incompleteness()
                        .contains(&QueryReadIncomplete::Cancelled)
                );
            } else {
                assert!(receipt.store_error().is_some());
            }
            WALK_TEST_MODE.with(|value| value.set(None));
        }
        python.set_hierarchy_stop_for_test(Some(("BChild".into(), None)));
        WALK_TEST_LOCAL_INDEX_HITS.with(|hits| hits.set(0));
        let control = python
            .validated_descendant_index(&scope)
            .expect("local stop retains available index");
        let answer = control.answer(unit("ABase"));
        assert!(answer.edges.contains(unit("BChild")), "{answer:?}");
        assert!(!answer.is_complete());
        assert_eq!(WALK_TEST_LOCAL_INDEX_HITS.with(|hits| hits.get()), 1);
        let receipt = AnalyzerQueryScope::capturing_read_incompleteness(&python);
        WALK_TEST_LOCAL_INDEX_HITS.with(|hits| hits.set(0));
        WALK_TEST_DIRECT_READS.with(|count| count.set(0));
        WALK_TEST_MODE.with(|mode| mode.set(Some("index-stop-third")));
        let stopped = python.validated_descendant_index(&scope);
        WALK_TEST_MODE.with(|mode| mode.set(None));
        assert!(
            stopped.is_none(),
            "later abort must discard the whole index"
        );
        assert_eq!(WALK_TEST_LOCAL_INDEX_HITS.with(|hits| hits.get()), 1);
        assert_eq!(WALK_TEST_DIRECT_READS.with(|count| count.get()), 3);
        assert!(
            receipt
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::BudgetRefusal)
        );
        drop(receipt);
        for mode in [
            "post-stale",
            "post-unavailable",
            "post-error",
            "post-cancel",
        ] {
            WALK_TEST_LOCAL_INDEX_HITS.with(|hits| hits.set(0));
            WALK_TEST_MODE.with(|value| value.set(Some(mode)));
            let receipt = AnalyzerQueryScope::capturing_read_incompleteness(&python);
            assert!(
                python.validated_descendant_index(&scope).is_none(),
                "{mode} must veto every provisional edge"
            );
            assert_eq!(
                WALK_TEST_LOCAL_INDEX_HITS.with(|hits| hits.get()),
                1,
                "{mode} must follow the local projection"
            );
            if mode == "post-error" {
                assert!(receipt.store_error().is_some());
            }
            if mode == "post-cancel" {
                assert!(
                    receipt
                        .captured_read_incompleteness()
                        .contains(&QueryReadIncomplete::Cancelled)
                );
            }
            WALK_TEST_MODE.with(|value| value.set(None));
        }
    }

    #[test]
    fn full_native_adapter_keeps_session_cancellation_with_live_outer_token() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("model.py"), "class Child: pass\n").unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        let outer = CancellationToken::new();
        python.prepare_native_environment_for_test(&outer).unwrap();
        let units = python.get_all_declarations();
        let child = units
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        let NativeHierarchy::Ready(hierarchy) =
            python.native_class_hierarchy(child, &outer, &ResolutionSession::unbounded())
        else {
            panic!("prepared hierarchy");
        };
        let inner = CancellationToken::new();
        inner.cancel();
        let session = ResolutionSession::bounded_with_total_work(
            INTERACTIVE_TYPE_LOOKUP_BUDGET,
            MAX_PYTHON_C3_WORK,
            Some(&inner),
        );
        let answer =
            python.answer_from_native(child, &hierarchy, &outer, &session, DecoratorPolicy::Strict);
        assert!(!outer.is_cancelled());
        assert_eq!(answer.reason, Some(PythonHierarchyReason::Cancelled));
    }

    #[test]
    fn alias_open_candidate_survives_query_and_certificate_first() {
        for certificate_first in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            std::fs::write(
                temp.path().join("model.py"),
                "class Base: pass\nclass Child(Base): pass\ntype Alias[T] = list[T]\n",
            )
            .unwrap();
            let python =
                PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
            python
                .prepare_native_environment_for_test(&CancellationToken::new())
                .unwrap();
            let units = python.get_all_declarations();
            let unit = |name: &str| units.iter().find(|unit| unit.short_name() == name).unwrap();
            if certificate_first {
                assert!(
                    python
                        .descendants_authority_digest_in(
                            &python.memos(),
                            (None, python.inner.project().analysis_generation())
                        )
                        .is_some()
                );
            }
            let answer = python.get_direct_descendants(unit("Base"));
            assert!(answer.edges.contains(unit("Child")), "{answer:?}");
            assert!(answer.open.iter().any(|reason| matches!(reason, HierarchyOpenReason::OpenAncestorCandidates(candidates) if candidates.contains(unit("Alias")))), "{answer:?}");
        }
    }

    #[test]
    #[hardwon(
        "#5658: PEP 695 aliases have no class crosswalk; that content gap must not become an error or an operational hierarchy stop"
    )]
    fn pep695_alias_ancestors_stay_open_without_stop() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Bound: pass\ntype Alias[V: Bound] = list[V]\nclass Owner:\n    type Nested = int\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let units = python.get_all_declarations();
        for name in ["Alias", "Nested"] {
            let alias = units
                .iter()
                .find(|unit| unit.identifier() == name)
                .unwrap_or_else(|| panic!("{name} in {units:?}"));
            for direct in [true, false] {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(&python);
                let answer = if direct {
                    python.get_direct_ancestors(alias)
                } else {
                    python.get_ancestors(alias)
                };
                let captured = scope.captured_read_incompleteness();
                drop(scope);
                assert!(answer.edges.is_empty(), "{name} direct={direct} {answer:?}");
                assert!(
                    !answer.keeps_indexed_edges_exact(),
                    "{name} direct={direct} {answer:?}"
                );
                let names_alias = |reason: &HierarchyOpenReason| {
                    matches!(
                        reason,
                        HierarchyOpenReason::UnreadAncestor(unread)
                            if unread.name == alias.fq_name() && unread.inventory.is_none()
                    )
                };
                assert!(
                    answer.open.iter().any(names_alias),
                    "{name} direct={direct} {answer:?}"
                );
                assert!(captured.is_empty(), "{name} direct={direct} {captured:?}");
            }
        }
    }

    #[test]
    fn stopped_index_aborts_remaining_reads_with_original_cause() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class A: pass\nclass B: pass\nclass C: pass\nclass D: pass\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let cancellation = CancellationToken::new();
        let scope = DescendantIndexScope::whole_workspace(&cancellation);
        let receipt = AnalyzerQueryScope::capturing_read_incompleteness(&python);
        WALK_TEST_MODE.with(|mode| mode.set(Some("index-stop-second")));
        WALK_TEST_DIRECT_READS.with(|count| count.set(0));
        assert!(python.validated_descendant_index(&scope).is_none());
        WALK_TEST_MODE.with(|mode| mode.set(None));
        assert_eq!(WALK_TEST_DIRECT_READS.with(|count| count.get()), 2);
        assert!(
            receipt
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::BudgetRefusal)
        );
        assert!(
            !receipt
                .captured_read_incompleteness()
                .contains(&QueryReadIncomplete::Cancelled)
        );
    }

    #[test]
    fn typed_direct_projection_and_session_stops_discard_edges() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Base: pass\nclass Child(Base): pass\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        let cancellation = CancellationToken::new();
        python
            .prepare_native_environment_for_test(&cancellation)
            .unwrap();
        let declarations = python.get_all_declarations();
        let child = declarations
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        let NativeHierarchy::Ready(mut hierarchy) =
            python.native_class_hierarchy(child, &cancellation, &ResolutionSession::unbounded())
        else {
            panic!("fixture must resolve the hierarchy");
        };
        let DirectRead::Ready(control) =
            python.ancestors_of(child, &hierarchy, &ResolutionSession::unbounded())
        else {
            panic!("complete fixture must be ready");
        };
        assert_eq!(control.edges.len(), 1);
        let exhausted =
            ResolutionSession::bounded_with_total_work(INTERACTIVE_TYPE_LOOKUP_BUDGET, 0, None);
        assert!(matches!(
            python.ancestors_of(child, &hierarchy, &exhausted),
            DirectRead::Truncated(_)
        ));
        hierarchy.projection.stop =
            Some(HierarchyStop::Deterministic("resolution_cyclic_expansion"));
        assert!(matches!(
            python.ancestors_of(child, &hierarchy, &ResolutionSession::unbounded()),
            DirectRead::Partial(_)
        ));
        cancellation.cancel();
        let session = PythonAnalyzer::hierarchy_session(&cancellation);
        assert!(matches!(
            python.ancestors_of(child, &hierarchy, &session),
            DirectRead::Truncated(QueryReadIncomplete::Cancelled)
        ));
    }

    #[test]
    fn selected_refusal_before_callback_is_not_a_walk() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Base: pass\nclass Child(Base): pass\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let units = python.get_all_declarations();
        let child = units
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        for (mode, cancelled) in [("pre-cancel", true), ("pre-error", false)] {
            WALK_TEST_MODE.with(|slot| slot.set(Some(mode)));
            WALK_TEST_HITS.with(|slot| slot.set(0));
            let answer = python.validated_ancestors(child);
            WALK_TEST_MODE.with(|slot| slot.set(None));
            assert_eq!(WALK_TEST_HITS.with(|slot| slot.get()), 1);
            match answer {
                WalkRead::Truncated(QueryReadIncomplete::Cancelled) if cancelled => {}
                WalkRead::Truncated(_) if !cancelled => {}
                _ => panic!("refusal must discard the walk"),
            }
        }
        let WalkRead::Ready { answer, .. } = python.validated_ancestors(child) else {
            panic!("control must be ready");
        };
        assert_eq!(answer.edges.len(), 1);
    }

    #[test]
    fn stopped_second_owner_discards_the_clean_first_owner() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Root: pass\nclass Base(Root): pass\nclass Child(Base): pass\n",
        )
        .unwrap();
        let mut python =
            PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let units = python.get_all_declarations();
        let child = units
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        python.set_hierarchy_stop_for_test(Some(("Base".into(), None)));
        WALK_TEST_DIRECT_READS.with(|count| count.set(0));
        assert!(matches!(
            python.validated_ancestors(child),
            WalkRead::Truncated(_)
        ));
        assert_eq!(
            WALK_TEST_DIRECT_READS.with(|count| count.get()),
            2,
            "first and second owners must be read"
        );
        python.set_hierarchy_stop_for_test(None);
        assert!(matches!(
            python.validated_ancestors(child),
            WalkRead::Ready { .. }
        ));
    }

    #[test]
    fn cancellation_at_open_and_after_unavailable_wins() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("model.py"), "class Child: pass\n").unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let units = python.get_all_declarations();
        let child = units
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        assert!(matches!(
            python.validated_ancestors(child),
            WalkRead::Ready { .. }
        ));
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        {
            let _scope = AnalyzerQueryScope::with_cancellation(&python, &cancellation);
            assert!(matches!(
                python.validated_ancestors(child),
                WalkRead::Truncated(QueryReadIncomplete::Cancelled)
            ));
        }
        let later = CancellationToken::new();
        let _scope = AnalyzerQueryScope::with_cancellation(&python, &later);
        let mut called = false;
        let answer = python.direct_ancestors_through(child, &mut |_| {
            called = true;
            later.cancel();
            Ok(PythonHierarchyRead::Unavailable)
        });
        assert!(called);
        assert!(matches!(
            answer,
            DirectRead::Truncated(QueryReadIncomplete::Cancelled)
        ));
    }

    #[test]
    fn a_completed_walk_reads_each_owner_once_for_every_entry_point() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Root: pass\nclass Base(Root): pass\nclass Child(Base): pass\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        python.isolate_input_epoch_for_test();
        let units = python.get_all_declarations();
        let child = units
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        WALK_TEST_DIRECT_READS.with(|count| count.set(0));
        for _ in 0..2 {
            let WalkRead::Ready {
                answer,
                direct_by_owner,
            } = python.validated_ancestors(child)
            else {
                panic!("control must be ready");
            };
            assert_eq!(answer.edges.len(), 2);
            for owner in std::iter::once(child).chain(answer.edges.iter()) {
                assert!(direct_by_owner.contains_key(owner));
            }
            assert_eq!(python.get_ancestors(child), answer);
            assert_eq!(WALK_TEST_DIRECT_READS.with(|count| count.get()), 3);
        }
    }

    /// Both entry points share one walk. A walk that stopped after it read its
    /// owners keeps its edges for `get_ancestors`, reports every stop, and is
    /// never served to a later request.
    #[test]
    fn a_stopped_walk_reports_every_stop_and_is_never_retained() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Root: pass\nclass Base(Root): pass\nclass Child(Base): pass\n",
        )
        .unwrap();
        let mut python =
            PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        python.isolate_input_epoch_for_test();
        let units = python.get_all_declarations();
        let child = units
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        // Run one stopped walk through each entry point; return the edges
        // `get_ancestors` answered and the reasons both recorded.
        let stopped = |python: &PythonAnalyzer, mode: &'static str| {
            WALK_TEST_MODE.with(|slot| slot.set(Some(mode)));
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(python);
            assert!(
                matches!(python.validated_ancestors(child), WalkRead::Truncated(_)),
                "{mode}"
            );
            let validated = scope.captured_read_incompleteness();
            drop(scope);
            let scope = AnalyzerQueryScope::capturing_read_incompleteness(python);
            let edges = python.get_ancestors(child).edges.len();
            let plain = scope.captured_read_incompleteness();
            drop(scope);
            WALK_TEST_MODE.with(|slot| slot.set(None));
            assert_eq!(validated, plain, "{mode}");
            assert_eq!(python.ancestor_walk_memo_entries_for_test(), 0, "{mode}");
            (edges, plain)
        };
        for (mode, edges, reason) in [
            ("pre-error", 0, operational_hierarchy_stop()),
            ("post-error", 2, operational_hierarchy_stop()),
            ("post-unavailable", 2, operational_hierarchy_stop()),
            ("post-stale", 2, stale_hierarchy_stop()),
            ("post-cancel", 2, QueryReadIncomplete::Cancelled),
        ] {
            let (read, reasons) = stopped(&python, mode);
            assert_eq!(read, edges, "{mode}");
            assert!(reasons.contains(&reason), "{mode}: {reasons:?}");
        }
        // The owner's stop does not hide the operation's later one.
        python.set_hierarchy_stop_for_test(Some(("Base".into(), None)));
        let (read, reasons) = stopped(&python, "post-stale");
        python.set_hierarchy_stop_for_test(None);
        assert_eq!(read, 1);
        assert!(
            reasons.contains(&operational_hierarchy_stop())
                && reasons.contains(&stale_hierarchy_stop()),
            "{reasons:?}"
        );
        assert_eq!(python.get_ancestors(child).edges.len(), 2);
        assert_eq!(python.ancestor_walk_memo_entries_for_test(), 1);
        assert!(matches!(
            python.validated_ancestors(child),
            WalkRead::Ready { .. }
        ));
    }

    #[test]
    fn ready_native_hierarchy_with_unavailable_written_source_is_truncated() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Base: pass\nclass Child(Base): pass\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        let cancellation = CancellationToken::new();
        python
            .prepare_native_environment_for_test(&cancellation)
            .unwrap();
        let units = python.get_all_declarations();
        let child = units
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        let NativeHierarchy::Ready(hierarchy) =
            python.native_class_hierarchy(child, &cancellation, &ResolutionSession::unbounded())
        else {
            panic!("control native read");
        };
        assert!(matches!(
            python.ancestors_of(child, &hierarchy, &ResolutionSession::unbounded()),
            DirectRead::Ready(_)
        ));
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("other.py"), "class Other: pass\n").unwrap();
        let foreign =
            PythonAnalyzer::from_project(TestProject::new(other.path(), Language::Python));
        let foreign_units = foreign.get_all_declarations();
        let missing = foreign_units
            .iter()
            .find(|unit| unit.short_name() == "Other")
            .unwrap();
        assert!(matches!(
            python.ancestors_of(missing, &hierarchy, &ResolutionSession::unbounded()),
            DirectRead::Truncated(_)
        ));
        assert!(python.local_index_projection(missing, &hierarchy).is_err());
    }

    #[test]
    #[hardwon(
        "#12288: a deterministic stop plus an operational ancestor-read failure retained an empty stable answer"
    )]
    fn deterministic_projection_keeps_operational_base_read_failure() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Base:\n    pass\n\nclass Child(Base):\n    pass\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        let cancellation = CancellationToken::new();
        python
            .prepare_native_environment_for_test(&cancellation)
            .unwrap();
        let declarations = python.get_all_declarations();
        let base = declarations
            .iter()
            .find(|unit| unit.short_name() == "Base")
            .unwrap();
        let child = declarations
            .iter()
            .find(|unit| unit.short_name() == "Child")
            .unwrap();
        let NativeHierarchy::Ready(mut hierarchy) =
            python.native_class_hierarchy(child, &cancellation, &ResolutionSession::unbounded())
        else {
            panic!("fixture must project a real class hierarchy");
        };
        // Keep the real root and positive edge, with a deterministic stop on
        // the remaining projection. No analyzer hook or additional memo is needed.
        hierarchy.projection.stop =
            Some(HierarchyStop::Deterministic("resolution_cyclic_expansion"));
        let scope = DescendantIndexScope::whole_workspace(&cancellation);
        #[allow(clippy::result_large_err)]
        let read = |session: &ResolutionSession| {
            let _request = AnalyzerQueryScope::capturing_read_incompleteness(&python);
            let _model_free = AnalyzerQueryScope::with_semantic_model_input(
                &python,
                brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
            );
            let view =
                brokk_bifrost_analysis::analyzer::i_analyzer::pin_request_model_view(&python)
                    .expect("model-free view is memoizable");
            let models = view.identity();
            python.memos().direct_descendant_index.read(
                &super::super::memo_attribution(&python),
                |(memo, _)| {
                    let entry = read_replayable_query_cache(
                        memo,
                        &(
                            scope.variant(),
                            (models, python.inner.project().analysis_generation()),
                        ),
                        || {
                            replayable_descendant_fill(&python, &scope, || {
                                python.record_hierarchy_stop(hierarchy_stop_reason(
                                    hierarchy.projection.stop.as_ref().unwrap(),
                                ));
                                build_direct_descendant_index_from_candidates(
                                    vec![base.clone(), child.clone()],
                                    |unit| {
                                        Some(if unit == child {
                                            python
                                                .ancestors_of(unit, &hierarchy, session)
                                                .trait_answer()
                                        } else {
                                            HierarchyAnswer::complete(Vec::new())
                                        })
                                    },
                                    &|| true,
                                )
                            })
                        },
                    );
                    let answer = entry
                        .replay()
                        .as_ref()
                        .expect("stopped index stays available")
                        .answer(base);
                    let reasons = entry.incomplete_reasons().to_vec();
                    memo.region().run_pending_tasks();
                    (answer, reasons, memo.region().stats().entries)
                },
                |_| super::super::AuthorityInputs::Unnamed,
            )
        };
        let exhausted =
            ResolutionSession::bounded_with_total_work(INTERACTIVE_TYPE_LOOKUP_BUDGET, 0, None);
        let (stopped, reasons, retained) = read(&exhausted);
        assert!(stopped.edges.is_empty());
        assert!(!stopped.is_complete());
        assert_eq!(retained, 0);
        assert!(
            reasons.iter().any(|reason| matches!(
                reason.base_cause(),
                QueryReadIncomplete::ProofStopped {
                    stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                        "python_hierarchy_base_facts_unavailable"
                    ),
                    ..
                }
            )),
            "{reasons:?}"
        );
        assert!(
            reasons
                .iter()
                .any(|reason| reason.stable_replay_reason().is_some()),
            "{reasons:?}"
        );

        let (recovered, reasons, retained) = read(&ResolutionSession::unbounded());
        assert_eq!(recovered.edges, vec![child.clone()]);
        assert_eq!(retained, 1);
        assert!(
            reasons
                .iter()
                .all(|reason| !reason.is_execution_dependent()),
            "{reasons:?}"
        );
    }
}

#[cfg(test)]
mod memo_generation_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::project::{TestProject, advance_analyzer_input_epoch};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21302: the unpinned descendant fallback re-registered python.direct_descendant_index with a different key type and panicked"
    )]
    fn pending_descendants_do_not_collide_with_pinned_region() {
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        use brokk_bifrost_analysis::analyzer::i_analyzer::pin_request_model_view;
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            SemanticModelActivationInput, SemanticModelActivationRead, SemanticModelWarmStage,
        };

        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Base:\n    pass\n\nclass Child(Base):\n    pass\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let base = python
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.short_name() == "Base")
            .unwrap();
        assert!(pin_request_model_view(&python).is_ok());
        assert!(format!("{:?}", python.get_direct_descendants(&base)).contains("Child"));
        let budget = python.inner.analyzer_store().retention_budget();
        let pending = SemanticModelActivationRead::reduce(SemanticModelActivationInput::Pending {
            analyzer: &python,
            stage: SemanticModelWarmStage::AcquisitionPending,
            pending_acquisitions: &[],
            shipped_pack_acquisition: None,
        });
        let _scope = AnalyzerQueryScope::with_semantic_model_activation_read(&python, pending);
        assert!(pin_request_model_view(&python).is_err());
        for _ in 0..3 {
            let _answer = python.get_direct_descendants(&base);
            assert!(
                budget
                    .snapshot()
                    .regions
                    .iter()
                    .all(|region| region.name != "python.direct_descendant_index.unpinned")
            );
        }
    }

    #[test]
    fn an_in_place_input_change_rebuilds_the_descendant_memo_once() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(
            temp.path().join("model.py"),
            "class Base:\n    pass\n\nclass Child(Base):\n    pass\n",
        )
        .unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        python
            .prepare_native_environment_for_test(&CancellationToken::new())
            .unwrap();
        let base = python
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.short_name() == "Base")
            .unwrap();

        // A live analyzer keys its memos on the process-wide epoch. Other
        // tests may advance it too, so whether this read's entry is still
        // held cannot be counted; but after this advance the bundle must be
        // a newer one, and empty, since nothing else fills this analyzer.
        let first = format!("{:?}", python.get_direct_descendants(&base));
        assert!(first.contains("Child"), "{first}");
        let filled = python.memos().generation;
        advance_analyzer_input_epoch();
        assert!(
            python.memos().generation > filled,
            "an in-place input change retires the live analyzer's bundle"
        );
        assert_eq!(python.descendant_memo_entries_for_test(), 0);

        // Exact counts need an epoch no other test moves (#17437).
        python.isolate_input_epoch_for_test();
        assert_eq!(format!("{:?}", python.get_direct_descendants(&base)), first);
        assert_eq!(python.descendant_memo_entries_for_test(), 1);
        let _ = python.get_direct_descendants(&base);
        assert_eq!(
            python.descendant_memo_entries_for_test(),
            1,
            "a warm read reuses it"
        );

        // What a runtime provider install, a model publication or a withdrawn
        // source does on a live analyzer (#14817).
        python.advance_isolated_input_epoch_for_test();
        assert_eq!(
            python.descendant_memo_entries_for_test(),
            0,
            "the advanced generation starts from an empty memo bundle"
        );
        assert_eq!(format!("{:?}", python.get_direct_descendants(&base)), first);
        assert_eq!(python.descendant_memo_entries_for_test(), 1);
    }
}

#[cfg(test)]
mod crosswalk_reuse_tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::store_context_from_store;
    use brokk_bifrost_analysis::analyzer::{
        AnalyzerQueryScope, WorkspaceAnalyzer, capture_query_reads,
    };
    use brokk_bifrost_store::analyzer::store::AnalyzerStore;
    use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::hierarchy_crosswalk_builds_for_test;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#21150: a failed request was reported as hierarchy cancellation")]
    fn crosswalk_distinguishes_request_failure_from_cancellation() {
        use brokk_bifrost_analysis::analyzer::resolution::HierarchyStop;
        use brokk_bifrost_analysis::analyzer::store::StoreError;

        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "src/models.py",
                "class Base:\n    pass\n\nclass Child(Base):\n    pass\n",
            )
            .build();
        let directory = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&directory.path().join("workspace.db")).unwrap();
        let context = store_context_from_store(
            fixture.project_dyn().as_ref(),
            std::sync::Arc::new(store),
            false,
        );
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            fixture.project_dyn(),
            Default::default(),
            context,
        )
        .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let class = python
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_class() && unit.fq_name().to_string().ends_with("Child"))
            .expect("child class");

        for warm in [false, true] {
            let scope = AnalyzerQueryScope::new(python);
            let cancellation = CancellationToken::new();
            let mut request = python.open_hierarchy_request(&cancellation).unwrap();
            if warm {
                let outcome = (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
                    .with_python_direct_bases(&request.environment, &cancellation, |read| {
                        assert!(matches!(
                            read(&class).unwrap(),
                            PythonHierarchyRead::Ready(_)
                        ));
                    })
                    .unwrap();
                assert!(matches!(
                    outcome,
                    SelectedResolutionOperationOutcome::Native(())
                ));
            }
            python.record_query_failure(StoreError::new("original crosswalk failure"));
            let mut visited = false;
            let outcome = (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
                .with_python_direct_bases(&request.environment, &cancellation, |read| {
                    visited = true;
                    match read(&class).unwrap() {
                        PythonHierarchyRead::Stopped {
                            stop: HierarchyStop::Provider(ResolutionCompletion::Complete),
                            ..
                        } => {}
                        PythonHierarchyRead::Stopped { stop, .. } => {
                            panic!("warm={warm}: {stop:?}")
                        }
                        PythonHierarchyRead::Ready(_) => panic!("warm={warm}: ready"),
                        PythonHierarchyRead::Unavailable => panic!("warm={warm}: unavailable"),
                    }
                })
                .unwrap();
            assert!(visited && !cancellation.is_cancelled());
            assert!(matches!(
                outcome,
                SelectedResolutionOperationOutcome::Native(())
            ));
            assert!(
                scope
                    .request_store_error()
                    .expect("original request receipt")
                    .to_string()
                    .contains("original crosswalk failure")
            );
        }

        let _scope = AnalyzerQueryScope::new(python);
        let cancellation = CancellationToken::new();
        let mut request = python.open_hierarchy_request(&cancellation).unwrap();
        let mut visited = false;
        let outcome = (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
            .with_python_direct_bases(&request.environment, &cancellation, |read| {
                cancellation.cancel();
                visited = true;
                assert!(matches!(
                    read(&class).unwrap(),
                    PythonHierarchyRead::Stopped {
                        stop: HierarchyStop::Cancelled(_),
                        ..
                    }
                ));
            })
            .unwrap();
        assert!(visited);
        assert!(matches!(
            outcome,
            SelectedResolutionOperationOutcome::Cancelled(_)
        ));
    }

    #[test]
    #[hardwon("#21369: store failure recorded mid-session reported as hierarchy cancellation")]
    fn mid_session_request_failure_is_a_provider_stop() {
        use brokk_bifrost_analysis::analyzer::resolution::{
            HierarchyStop, ResolutionIncompleteReason,
        };
        use brokk_bifrost_analysis::analyzer::store::StoreError;

        let fixture = InlineTestProject::with_language(Language::Python)
            .file(
                "src/models.py",
                "class Base:\n    pass\n\nclass Child(Base):\n    pass\n",
            )
            .build();
        let directory = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&directory.path().join("workspace.db")).unwrap();
        let context = store_context_from_store(
            fixture.project_dyn().as_ref(),
            std::sync::Arc::new(store),
            false,
        );
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            fixture.project_dyn(),
            Default::default(),
            context,
        )
        .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let class = python
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.is_class() && unit.fq_name().to_string().ends_with("Child"))
            .expect("child class");

        // The failure arrives after the session exists, so the crosswalk still
        // locates the class and the hierarchy walk is the first to observe it.
        for through_consumer in [false, true] {
            for warm in [false, true] {
                let scope = AnalyzerQueryScope::new(python);
                let cancellation = CancellationToken::new();
                let mut request = python.open_hierarchy_request(&cancellation).unwrap();
                if warm {
                    (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
                        .with_python_direct_bases(&request.environment, &cancellation, |read| {
                            assert!(matches!(
                                read(&class).unwrap(),
                                PythonHierarchyRead::Ready(_)
                            ));
                        })
                        .unwrap();
                }
                let case = format!("warm={warm} consumer={through_consumer}");
                let outcome = (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
                    .with_python_direct_bases(&request.environment, &cancellation, |read| {
                        python.record_query_failure(StoreError::new("mid-session failure"));
                        if through_consumer {
                            match python.direct_ancestors_through(&class, read) {
                                DirectRead::Truncated(reason) => {
                                    assert!(
                                        reason == operational_hierarchy_stop(),
                                        "{case}: {reason:?}"
                                    )
                                }
                                other => panic!("{case}: {other:?}"),
                            }
                        } else {
                            match read(&class).unwrap() {
                                // The walk ran: a provider stop keeps the
                                // walk's evidence without a cancellation.
                                PythonHierarchyRead::Stopped {
                                    stop: HierarchyStop::Provider(evidence),
                                    hierarchy: Some(hierarchy),
                                } => {
                                    let cancelled = ResolutionIncompleteReason::Cancelled;
                                    assert!(!evidence.contains_reason(cancelled), "{case}");
                                    assert!(
                                        !hierarchy.projection.completion.contains_reason(cancelled),
                                        "{case}: {:?}",
                                        hierarchy.projection.completion
                                    );
                                }
                                PythonHierarchyRead::Stopped { stop, .. } => {
                                    panic!("{case}: {stop:?}")
                                }
                                PythonHierarchyRead::Ready(_) => panic!("{case}: ready"),
                                PythonHierarchyRead::Unavailable => panic!("{case}: unavailable"),
                            }
                        }
                    })
                    .unwrap();
                assert!(!cancellation.is_cancelled());
                assert!(matches!(
                    outcome,
                    SelectedResolutionOperationOutcome::Native(())
                ));
                assert!(
                    scope
                        .request_store_error()
                        .expect("original request receipt")
                        .to_string()
                        .contains("mid-session failure")
                );
                assert!(
                    scope.read_completion() != Err(QueryReadIncomplete::Cancelled),
                    "{case}: {:?}",
                    scope.read_completion()
                );
            }
        }

        // Real cancellation during the walk is still cancellation.
        for warm in [false, true] {
            let _scope = AnalyzerQueryScope::new(python);
            let cancellation = CancellationToken::new();
            let mut request = python.open_hierarchy_request(&cancellation).unwrap();
            if warm {
                (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
                    .with_python_direct_bases(&request.environment, &cancellation, |read| {
                        assert!(matches!(
                            read(&class).unwrap(),
                            PythonHierarchyRead::Ready(_)
                        ));
                    })
                    .unwrap();
            }
            let outcome = (&mut *request.operation as &mut dyn PythonSelectedOperation<'_>)
                .with_python_direct_bases(&request.environment, &cancellation, |read| {
                    cancellation.cancel();
                    match read(&class).unwrap() {
                        PythonHierarchyRead::Stopped {
                            stop: HierarchyStop::Cancelled(completion),
                            ..
                        } => assert!(
                            completion.contains_reason(ResolutionIncompleteReason::Cancelled)
                        ),
                        _ => panic!("warm={warm}: not cancelled"),
                    }
                })
                .unwrap();
            assert!(matches!(
                outcome,
                SelectedResolutionOperationOutcome::Cancelled(_)
            ));
        }

        // A full hierarchy on a request that already failed locates its class
        // on a stopped session; with a live token that is not cancellation.
        {
            let scope = AnalyzerQueryScope::new(python);
            let live = CancellationToken::new();
            python.record_query_failure(StoreError::new("failed request"));
            let answer = PythonClassHierarchyProvider::class_hierarchy(python, &class, Some(&live));
            assert_eq!(answer.outcome, PythonHierarchyOutcome::Incomplete);
            assert_eq!(
                answer.reason,
                Some(PythonHierarchyReason::UnknownMemberSurface)
            );
            assert!(scope.request_store_error().is_some());
        }
        {
            let _scope = AnalyzerQueryScope::new(python);
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let answer =
                PythonClassHierarchyProvider::class_hierarchy(python, &class, Some(&cancelled));
            assert_eq!(answer.reason, Some(PythonHierarchyReason::Cancelled));
        }
    }

    #[test]
    #[hardwon("#14616: every class question re-projected its file's whole hierarchy crosswalk")]
    fn one_crosswalk_build_per_mount_per_request() {
        let mut models = String::from("class Base:\n    pass\n\n");
        for index in 0..12 {
            models.push_str(&format!("class Child{index}(Base):\n    pass\n\n"));
        }
        let fixture = InlineTestProject::with_language(Language::Python)
            .file("src/pkg/__init__.py", "")
            .file("src/pkg/models.py", &models)
            .file(
                "src/pkg/other.py",
                "from pkg.models import Base\n\nclass Left(Base):\n    pass\n\nclass Right(Left):\n    pass\n",
            )
            .build();
        let directory = tempfile::tempdir().unwrap();
        let store = AnalyzerStore::open_persistent(&directory.path().join("workspace.db")).unwrap();
        let context = store_context_from_store(
            fixture.project_dyn().as_ref(),
            std::sync::Arc::new(store),
            false,
        );
        let workspace = WorkspaceAnalyzer::build_with_store_context_for_test(
            fixture.project_dyn(),
            Default::default(),
            context,
        )
        .unwrap();
        crate::prepare_python_workspace_for_test(&workspace);
        let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
        let mut classes = python
            .get_all_declarations()
            .into_iter()
            .filter(CodeUnit::is_class)
            .collect::<Vec<_>>();
        classes.sort_by_key(CodeUnit::fq_name);
        assert_eq!(classes.len(), 15, "{classes:?}");
        let ask = |class: &CodeUnit| {
            capture_query_reads(python, || {
                format!("{:?}", python.class_hierarchy(class, None))
            })
        };

        // Each question outside a request builds its own operation's crosswalk.
        let isolated = classes.iter().map(&ask).collect::<Vec<_>>();
        for (answer, _) in &isolated {
            assert!(answer.contains("outcome: Complete"), "{answer}");
        }

        let before = hierarchy_crosswalk_builds_for_test();
        let shared = {
            let _request = AnalyzerQueryScope::new(python);
            classes.iter().map(&ask).collect::<Vec<_>>()
        };
        // One build per mount however many classes the request asks about.
        assert_eq!(hierarchy_crosswalk_builds_for_test() - before, 2);
        for ((isolated, isolated_reads), (shared, shared_reads)) in isolated.iter().zip(&shared) {
            assert_eq!(isolated, shared);
            // A restored crosswalk replays the reads of the build that made it.
            assert_eq!(isolated_reads.keys(), shared_reads.keys(), "{shared}");
        }
    }
}

/// The hierarchy answer plus the decorated workspace classes that are not
/// base-preserving. Native graph builders must not walk through those bases.
pub(crate) fn class_hierarchy_with_ownership(
    python: &PythonAnalyzer,
    class: &CodeUnit,
    cancellation: Option<&CancellationToken>,
) -> (
    PythonClassHierarchyAnswer,
    std::collections::HashSet<CodeUnit>,
) {
    class_hierarchy_with_policy(python, class, cancellation, DecoratorPolicy::Strict)
}

fn class_hierarchy_with_policy(
    python: &PythonAnalyzer,
    class: &CodeUnit,
    cancellation: Option<&CancellationToken>,
    policy: DecoratorPolicy,
) -> (
    PythonClassHierarchyAnswer,
    std::collections::HashSet<CodeUnit>,
) {
    let uncancelled = CancellationToken::default();
    let cancellation = cancellation.unwrap_or(&uncancelled);
    let stopped = |outcome: PythonHierarchyOutcome, reason: PythonHierarchyReason| {
        (
            PythonClassHierarchyAnswer::stopped(
                outcome,
                reason,
                Vec::new(),
                PythonAncestryBasis::default(),
            ),
            std::collections::HashSet::default(),
        )
    };
    if !class.is_class() {
        return stopped(
            PythonHierarchyOutcome::Unsupported,
            PythonHierarchyReason::NotClass,
        );
    }
    if class.is_synthetic() {
        return stopped(
            PythonHierarchyOutcome::Incomplete,
            PythonHierarchyReason::ExternalBase,
        );
    }
    let session = PythonAnalyzer::hierarchy_session(cancellation);
    let hierarchy = python.native_class_hierarchy(class, cancellation, &session);
    let answer = match hierarchy {
        NativeHierarchy::Ready(hierarchy) => {
            let replaced = hierarchy
                .decorated
                .iter()
                .filter(|owner| !hierarchy.base_preserving.contains(*owner))
                .filter_map(|owner| match hierarchy.owner(*owner) {
                    PythonHierarchyOwner::Source(unit) => Some(unit.clone()),
                    _ => None,
                })
                .collect();
            (
                python.answer_from_native(class, &hierarchy, cancellation, &session, policy),
                replaced,
            )
        }
        NativeHierarchy::Unavailable(reason) | NativeHierarchy::Stopped(reason) => {
            stopped(PythonHierarchyOutcome::Incomplete, reason)
        }
    };
    // The session's stops mark the ambient capture; its verdict joins the same
    // capture explicitly.
    brokk_bifrost_analysis::analyzer::i_analyzer::join_session_verdict(python, &session);
    answer
}

#[cfg(test)]
mod decorated_class_scale_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::project::TestProject;
    use brokk_bifrost_test_macros::hardwon;
    use std::fmt::Write as _;

    /// Whole-file binding-row reads made while building the descendant index
    /// of a module with `classes` decorated classes.
    fn binding_row_reads_for_decorated_module(classes: usize) -> usize {
        let mut source =
            String::from("from dataclasses import dataclass\n\n\nclass Base:\n    pass\n\n");
        for index in 0..classes {
            write!(
                source,
                "\n@dataclass(frozen=True)\nclass Derived{index}(Base):\n    value: int = {index}\n\n"
            )
            .expect("write to a String");
        }
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(temp.path().join("model.py"), source).unwrap();
        let python = PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
        let cancellation = CancellationToken::new();
        python
            .prepare_native_environment_for_test(&cancellation)
            .unwrap();
        let base = python
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.short_name() == "Base")
            .expect("fixture declares Base");
        use brokk_bifrost_store::analyzer::store::python_binding_rows::full_reads_on_this_thread_for_test;
        let before = full_reads_on_this_thread_for_test();
        let answer = python.get_direct_descendants(&base);
        let reads = full_reads_on_this_thread_for_test() - before;
        assert_eq!(
            answer.edges.len(),
            classes,
            "every decorated subclass is a direct descendant: {answer:?}"
        );
        reads
    }

    #[test]
    #[hardwon(
        "#14615: every decorated class re-read its whole file's binding rows, so a file's decorated classes cost time quadratic in its size"
    )]
    fn decorated_classes_read_binding_rows_once_per_file() {
        let small = binding_row_reads_for_decorated_module(8);
        let large = binding_row_reads_for_decorated_module(16);
        assert!(small >= 1, "the decorator proof reads binding rows");
        assert_eq!(
            small, large,
            "binding-row reads do not grow with the number of decorated classes: {small} for 8, {large} for 16"
        );
    }
}

#[cfg(test)]
mod edited_source_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer;
    use brokk_bifrost_analysis::analyzer::resolve_analyzer;
    use brokk_bifrost_core::analyzer::CodeUnitIndex;
    use std::collections::BTreeSet;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14951: a live edit kept the descendant index of the previous generation"
    )]
    fn a_live_edit_does_not_reuse_the_previous_hierarchy() {
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file(
                "model.py",
                "class Base:\n    pass\n\n\nclass Other:\n    pass\n\n\nclass Child(Base):\n    pass\n",
            )
            .build();
        let workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        let answer = |workspace: &WorkspaceAnalyzer| {
            crate::prepare_python_workspace_for_test(workspace);
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            let class = |name: &str| {
                python
                    .get_all_declarations()
                    .into_iter()
                    .find(|unit| unit.short_name() == name)
                    .unwrap()
            };
            let names = |answer: HierarchyAnswer| -> Vec<_> {
                assert!(answer.is_complete());
                answer
                    .edges
                    .iter()
                    .map(|unit| unit.short_name().to_owned())
                    .collect()
            };
            (
                names(python.get_direct_descendants(&class("Base"))),
                names(python.get_ancestors(&class("Child"))),
            )
        };
        let before = (vec!["Child".to_owned()], vec!["Base".to_owned()]);
        assert_eq!(answer(&workspace), before);
        let file = fixture.file("model.py");
        file.write("class Base:\n    pass\n\n\nclass Other:\n    pass\n\n\nclass Child(Other):\n    pass\n")
            .unwrap();
        let updated = workspace.update(&BTreeSet::from([file]));
        assert_eq!(
            answer(&updated),
            (Vec::new(), vec!["Other".to_owned()]),
            "the edited analyzer answered the previous generation's edge"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15717: declaration hierarchy must track decorator and base edits"
    )]
    fn declaration_scope_incremental_matches_fresh() {
        let initial =
            "from dataclasses import dataclass\nclass Base: pass\nclass Acme(Base): pass\n";
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .file("model.py", initial)
            .build();
        let mut workspace =
            WorkspaceAnalyzer::build_ephemeral_footgun(fixture.project_dyn(), Default::default())
                .unwrap();
        let answer = |workspace: &WorkspaceAnalyzer| {
            crate::prepare_python_workspace_for_test(workspace);
            let python = resolve_analyzer::<PythonAnalyzer>(workspace.analyzer()).unwrap();
            let class = python.definitions("model.Acme").next().unwrap();
            let hierarchy = python.declaration_base_hierarchy(&class, None);
            (hierarchy.outcome, hierarchy.reason, hierarchy.mro)
        };
        let _ = answer(&workspace);
        for source in [
            "from dataclasses import dataclass\nclass Base: pass\n@dataclass\nclass Acme(Base): pass\n",
            "from dataclasses import dataclass\nclass Other: pass\n@dataclass\nclass Acme(Other): pass\n",
            initial,
        ] {
            let file = fixture.file("model.py");
            file.write(source).unwrap();
            workspace = workspace.update(&BTreeSet::from([file]));
            let fresh = WorkspaceAnalyzer::build_ephemeral_footgun(
                fixture.project_dyn(),
                Default::default(),
            )
            .unwrap();
            assert_eq!(answer(&workspace), answer(&fresh), "{source}");
        }
    }

    #[cfg(test)]
    mod final_decorator_tests {
        use super::*;
        use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonHierarchyOutcome;
        use brokk_bifrost_core::analyzer::project::TestProject;
        use brokk_bifrost_test_macros::hardwon;

        fn hierarchy_outcome(source: &str) -> PythonHierarchyOutcome {
            let temp = tempfile::tempdir().unwrap();
            std::fs::write(temp.path().join("model.py"), source).unwrap();
            let python =
                PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
            let cancellation = CancellationToken::new();
            let _ = python.prepare_native_environment_for_test(&cancellation);
            let class = python
                .definitions("model.Acme")
                .next()
                .expect("model.Acme is indexed");
            python.class_hierarchy(&class, Some(&cancellation)).outcome
        }

        #[test]
        #[hardwon("#15717: admitted decorators left declaration hierarchy and override open")]
        fn declaration_hierarchy_distinguishes_runtime_and_decorated_ancestors() {
            use brokk_bifrost_analysis::analyzer::usages::python_class_hierarchy::PythonOverrideOutcome;
            for (source, expected) in [
                (
                    "from dataclasses import dataclass\n@dataclass\nclass Acme:\n    def f(self): pass\n",
                    PythonHierarchyOutcome::Complete,
                ),
                (
                    "from dataclasses import dataclass\n@dataclass()\nclass Acme:\n    def f(self): pass\n",
                    PythonHierarchyOutcome::Complete,
                ),
                (
                    "from dataclasses import dataclass\n@dataclass(slots=True)\nclass Acme:\n    def f(self): pass\n",
                    PythonHierarchyOutcome::Complete,
                ),
                (
                    "from dataclasses import dataclass\ndef dataclass(c): return c\n@dataclass\nclass Acme:\n    def f(self): pass\n",
                    PythonHierarchyOutcome::Unsupported,
                ),
                (
                    "@wrap\nclass Acme:\n    def f(self): pass\n",
                    PythonHierarchyOutcome::Unsupported,
                ),
                (
                    "@custom_dec\nclass Acme:\n    def f(self): pass\n",
                    PythonHierarchyOutcome::Unsupported,
                ),
                (
                    "from dataclasses import dataclass\n@dataclass\nclass Acme(metaclass=Meta):\n    def f(self): pass\n",
                    PythonHierarchyOutcome::Unsupported,
                ),
                (
                    "from dataclasses import dataclass\n@dataclass\nclass Acme:\n    def f(self): pass\nAcme.__bases__ = (object,)\n",
                    PythonHierarchyOutcome::Unsupported,
                ),
            ] {
                let temp = tempfile::tempdir().unwrap();
                std::fs::write(temp.path().join("model.py"), source).unwrap();
                let python =
                    PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
                let cancellation = CancellationToken::new();
                let _ = python.prepare_native_environment_for_test(&cancellation);
                let class = python.definitions("model.Acme").next().unwrap();
                let answer = python.declaration_base_hierarchy(&class, None);
                assert_eq!(answer.outcome, expected, "{source}: {answer:?}");
                if expected == PythonHierarchyOutcome::Complete {
                    assert_ne!(
                        python.class_hierarchy(&class, None).outcome,
                        PythonHierarchyOutcome::Complete
                    );
                    assert_ne!(
                        python.mro_members(&class, None).outcome,
                        PythonHierarchyOutcome::Complete
                    );
                    let method = python
                        .direct_children_in_source_order(&class)
                        .into_iter()
                        .find(CodeUnit::is_function)
                        .unwrap();
                    assert_eq!(
                        python.declaration_method_override(&method, None).outcome,
                        PythonOverrideOutcome::NoOverride
                    );
                    assert_ne!(
                        python.method_override(&method, None).outcome,
                        PythonOverrideOutcome::NoOverride
                    );
                }
            }
        }

        #[test]
        #[hardwon("#16647: @final from typing was treated as an unsupported decorator")]
        fn typing_final_keeps_the_class_hierarchy() {
            let outcome = hierarchy_outcome(
                "from typing import final\n\n@final\nclass Acme:\n    def put(self, value):\n        pass\n",
            );
            assert_eq!(outcome, PythonHierarchyOutcome::Complete);
        }

        #[test]
        #[hardwon("#16647: @final from typing_extensions was treated as an unsupported decorator")]
        fn typing_extensions_final_keeps_the_class_hierarchy() {
            let outcome = hierarchy_outcome(
                "import typing_extensions\n\n@typing_extensions.final\nclass Acme:\n    def put(self, value):\n        pass\n",
            );
            assert_eq!(outcome, PythonHierarchyOutcome::Complete);
        }

        #[test]
        #[hardwon("#16647: an aliased @final import was treated as an unsupported decorator")]
        fn aliased_final_keeps_the_class_hierarchy() {
            let outcome = hierarchy_outcome(
                "from typing import final as f\n\n@f\nclass Acme:\n    def put(self, value):\n        pass\n",
            );
            assert_eq!(outcome, PythonHierarchyOutcome::Complete);
        }

        #[test]
        #[hardwon("#16647: expectedFailure is a bare class decorator, not a factory")]
        fn expected_failure_bare_preserves_bases_and_call_does_not() {
            let bare = hierarchy_outcome(
                "import unittest\n\n\nclass Base:\n    pass\n\n\n@unittest.expectedFailure\nclass Acme(Base):\n    pass\n",
            );
            assert_eq!(bare, PythonHierarchyOutcome::Unsupported);
            let called = hierarchy_outcome(
                "import unittest\n\n\nclass Base:\n    pass\n\n\n@unittest.expectedFailure()\nclass Acme(Base):\n    pass\n",
            );
            assert_eq!(called, PythonHierarchyOutcome::Unsupported);
        }

        #[test]
        #[hardwon(
            "#15717: a budget stop inside the declaration decorator check was reported as an unsupported base"
        )]
        fn declaration_decorator_check_reports_budget_stop() {
            let source = "from dataclasses import dataclass\n\n\nclass Base:\n    pass\n\n\n@dataclass(frozen=True, slots=True)\nclass Acme(Base):\n    pass\n";
            let temp = tempfile::tempdir().unwrap();
            std::fs::write(temp.path().join("model.py"), source).unwrap();
            let python =
                PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
            let cancellation = CancellationToken::new();
            let _ = python.prepare_native_environment_for_test(&cancellation);
            let class = python
                .definitions("model.Acme")
                .next()
                .expect("model.Acme is indexed");
            // Every budget that lets the native hierarchy finish must either
            // complete the declaration answer or stop with the session's reason.
            let mut answered = 0usize;
            for work in 0..4096 {
                let session = ResolutionSession::bounded_with_total_work(
                    INTERACTIVE_TYPE_LOOKUP_BUDGET,
                    work,
                    None,
                );
                let NativeHierarchy::Ready(hierarchy) =
                    python.native_class_hierarchy(&class, &cancellation, &session)
                else {
                    continue;
                };
                answered += 1;
                let answer = python.answer_from_native(
                    &class,
                    &hierarchy,
                    &cancellation,
                    &session,
                    DecoratorPolicy::DeclarationBases,
                );
                if answer.outcome == PythonHierarchyOutcome::Complete {
                    assert!(answered > 1, "no budget stopped the projection");
                    return;
                }
                assert_ne!(
                    answer.outcome,
                    PythonHierarchyOutcome::Unsupported,
                    "budget {work}: {:?}",
                    answer.reason
                );
            }
            panic!("no budget completed the declaration hierarchy");
        }

        #[test]
        #[hardwon("#16647: a tiny hierarchy budget must stay incomplete, not complete")]
        fn tiny_hierarchy_budget_stays_incomplete() {
            let source = "from dataclasses import dataclass\n\n\nclass Base:\n    pass\n\n\n@dataclass\nclass Acme(Base):\n    pass\n";
            let temp = tempfile::tempdir().unwrap();
            std::fs::write(temp.path().join("model.py"), source).unwrap();
            let python =
                PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
            let cancellation = CancellationToken::new();
            let _ = python.prepare_native_environment_for_test(&cancellation);
            let class = python
                .definitions("model.Acme")
                .next()
                .expect("model.Acme is indexed");
            let session = ResolutionSession::bounded_with_total_work(
                INTERACTIVE_TYPE_LOOKUP_BUDGET,
                100,
                None,
            );
            match python.native_class_hierarchy(&class, &cancellation, &session) {
                NativeHierarchy::Stopped(PythonHierarchyReason::VisitLimit) => {}
                other => panic!(
                    "tiny budget must stop the decorated hierarchy with a visit limit, got {}",
                    match other {
                        NativeHierarchy::Ready(_) => "ready",
                        NativeHierarchy::Unavailable(_) => "unavailable",
                        NativeHierarchy::Stopped(_) => "a different stop",
                    }
                ),
            }
        }

        #[test]
        #[hardwon("#16647: one mutation query per hierarchy request, not one per decorated class")]
        fn hierarchy_reuses_one_mutation_query_for_decorated_classes() {
            use brokk_bifrost_store::analyzer::store::resolution_operation::take_python_mutation_query_count_for_test;
            let source = "from typing import final\n\n\n@final\nclass Base:\n    pass\n\n\n@final\nclass Acme(Base):\n    pass\n";
            let temp = tempfile::tempdir().unwrap();
            std::fs::write(temp.path().join("model.py"), source).unwrap();
            let python =
                PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
            let cancellation = CancellationToken::new();
            let _ = python.prepare_native_environment_for_test(&cancellation);
            let class = python
                .definitions("model.Acme")
                .next()
                .expect("model.Acme is indexed");
            let _ = take_python_mutation_query_count_for_test();
            let _ = python.class_hierarchy(&class, Some(&cancellation));
            assert_eq!(
                take_python_mutation_query_count_for_test(),
                1,
                "two decorated classes in one hierarchy must share one mutation query"
            );
        }

        #[test]
        #[hardwon("#16882: direct ancestors admit proven base-preserving decorators")]
        fn direct_ancestors_resolve_decorator_identities() {
            use brokk_bifrost_store::analyzer::store::resolution_operation::take_decorator_identity_count_for_test;
            let source = "from typing import final\n\nclass Plain: pass\n\n@final\nclass Base:\n    pass\n\n\n@final\nclass Acme(Base):\n    pass\n";
            let temp = tempfile::tempdir().unwrap();
            std::fs::write(temp.path().join("model.py"), source).unwrap();
            let python =
                PythonAnalyzer::from_project(TestProject::new(temp.path(), Language::Python));
            let cancellation = CancellationToken::new();
            let _ = python.prepare_native_environment_for_test(&cancellation);
            let class = python
                .definitions("model.Acme")
                .next()
                .expect("model.Acme is indexed");
            let plain = python
                .definitions("model.Plain")
                .next()
                .expect("Plain is indexed");
            let base = python
                .definitions("model.Base")
                .next()
                .expect("Base is indexed");
            let _ = take_decorator_identity_count_for_test();
            let _ = python.get_direct_ancestors(&plain);
            assert_eq!(take_decorator_identity_count_for_test(), 0);
            // The root's own decorators cannot change the bases its header
            // names, so a direct read proves only decorated base targets.
            let _ = python.get_direct_ancestors(&base);
            assert_eq!(take_decorator_identity_count_for_test(), 0);
            let _ = python.get_direct_ancestors(&class);
            assert!(
                take_decorator_identity_count_for_test() > 0,
                "decorated classes require an identity proof"
            );
            let _ = take_decorator_identity_count_for_test();
            let answer = python.class_hierarchy(&class, Some(&cancellation));
            assert!(
                take_decorator_identity_count_for_test() > 0,
                "the full hierarchy path must compute base_preserving"
            );
            assert_eq!(answer.outcome, PythonHierarchyOutcome::Complete);
        }

        #[test]
        fn applied_forms_follow_the_shared_list() {
            use brokk_bifrost_python::intrinsics::MEMBER_PRESERVING_CLASS_DECORATORS;
            for entry in MEMBER_PRESERVING_CLASS_DECORATORS {
                for call_form in [false, true] {
                    let arguments = match entry.member {
                        "skipIf" | "skipUnless" => "(True, \"r\")",
                        "skip" | "expectedFailure" => "(\"r\")",
                        _ => "()",
                    };
                    let decorator = if call_form {
                        format!("@{}.{}{arguments}", entry.module, entry.member)
                    } else {
                        format!("@{}.{}", entry.module, entry.member)
                    };
                    let source = format!(
                        "import {module}\n\n\nclass Base:\n    pass\n\n\n{decorator}\nclass Acme(Base):\n    pass\n",
                        module = entry.module,
                    );
                    let expected =
                        (if call_form { entry.call } else { entry.bare }) && entry.preserves_bases;
                    let outcome = hierarchy_outcome(&source);
                    assert_eq!(
                        outcome,
                        if expected {
                            PythonHierarchyOutcome::Complete
                        } else {
                            PythonHierarchyOutcome::Unsupported
                        },
                        "{}.{} call={call_form}",
                        entry.module,
                        entry.member
                    );
                }
            }
        }

        #[test]
        #[hardwon("#16647: a dataclass with a workspace base keeps its base chain")]
        fn dataclass_stays_unsupported_in_the_hierarchy() {
            let outcome = hierarchy_outcome(
                "from dataclasses import dataclass\n\n\nclass Base:\n    pass\n\n\n@dataclass\nclass Acme(Base):\n    value: int\n",
            );
            assert_eq!(outcome, PythonHierarchyOutcome::Unsupported);
        }

        #[test]
        #[hardwon("#16647: dataclass slots returns a new class with the same bases")]
        fn dataclass_slots_stays_unsupported_in_the_hierarchy() {
            let outcome = hierarchy_outcome(
                "from dataclasses import dataclass\n\n\nclass Base:\n    pass\n\n\n@dataclass(slots=True)\nclass Acme(Base):\n    value: int\n",
            );
            assert_eq!(outcome, PythonHierarchyOutcome::Unsupported);
        }

        #[test]
        #[hardwon("#16647: a local function named dataclass must not be admitted")]
        fn local_dataclass_stays_unsupported() {
            let outcome = hierarchy_outcome(
                "def dataclass(value):\n    return value\n\n\nclass Base:\n    pass\n\n\n@dataclass\nclass Acme(Base):\n    pass\n",
            );
            assert_eq!(outcome, PythonHierarchyOutcome::Unsupported);
        }

        #[test]
        #[hardwon("#16647: a local final must shadow an earlier typing.final import")]
        fn shadowed_final_stays_unsupported() {
            let outcome = hierarchy_outcome(
                "from typing import final\n\n\ndef final(value):\n    return object\n\n\n@final\nclass Acme:\n    def put(self, value):\n        pass\n",
            );
            assert_eq!(outcome, PythonHierarchyOutcome::Unsupported);
        }

        #[test]
        #[hardwon("#16647: a local function named final must not be treated as typing.final")]
        fn local_final_stays_unsupported() {
            let outcome = hierarchy_outcome(
                "def final(value):\n    return value\n\n\n@final\nclass Acme:\n    def put(self, value):\n        pass\n",
            );
            assert_eq!(outcome, PythonHierarchyOutcome::Unsupported);
        }
    }
}

#[cfg(test)]
mod python_model_ancestry_tests {
    use super::*;

    /// Every shared ancestry gap has a stable Python analysis reason; a new gap
    /// must be classified here rather than silently becoming a generic open.
    #[test]
    fn model_base_gaps_map_to_python_hierarchy_reasons() {
        use PythonModelBasesGap as Gap;
        let open = brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen::jvm("test");
        let cases = [
            (
                Gap::ModelCatalogOpen(open),
                PythonHierarchyReason::ModelCatalogOpen(open),
            ),
            (
                Gap::NoSelectedOwner,
                PythonHierarchyReason::MissingRuntimeBases,
            ),
            (Gap::OwnerNotClass, PythonHierarchyReason::NotClass),
            (Gap::AmbiguousOwner, PythonHierarchyReason::AmbiguousOwner),
            (
                Gap::ConflictingBases,
                PythonHierarchyReason::ConflictingRuntimeBases,
            ),
            (Gap::UnresolvedBase, PythonHierarchyReason::UnresolvedBase),
            (Gap::NonClassBase, PythonHierarchyReason::NonClassBase),
            (
                Gap::UnsupportedBaseExpression,
                PythonHierarchyReason::UnsupportedBaseExpression,
            ),
            (Gap::DuplicateBase, PythonHierarchyReason::DuplicateBase),
            (
                Gap::MissingBaseOrdinal,
                PythonHierarchyReason::InconsistentLinearization,
            ),
            (
                Gap::DuplicateBaseOrdinal,
                PythonHierarchyReason::InconsistentLinearization,
            ),
            (
                Gap::MissingRootClaim,
                PythonHierarchyReason::MissingRuntimeBases,
            ),
            (Gap::VisitLimit, PythonHierarchyReason::VisitLimit),
        ];
        for (gap, expected) in cases {
            assert_eq!(gap_from_model_bases(gap), expected, "{}", gap.label());
        }
    }

    /// A cancellation that arrives after the last base read must not publish a
    /// Complete ancestry. The check count is calibrated to the last read-phase
    /// check: without the success-arm check, this token never trips and the
    /// cursor reports Complete.
    #[test]
    fn a_cancelled_request_never_publishes_complete_ancestry() {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack, python_declared_ref, python_extends,
            python_model_hierarchy_fixture,
        };
        use serde_json::json;
        let object_id = "type.object";
        let pack = python_declaration_pack(
            "fixture.python.cancel-boundary",
            "partial",
            vec![
                python_class(
                    "pkg.A",
                    "type.a",
                    json!([python_extends(python_declared_ref("type.b"), Some(0))]),
                    true,
                ),
                python_class(
                    "pkg.B",
                    "type.b",
                    json!([python_extends(python_declared_ref(object_id), Some(0))]),
                    true,
                ),
                python_class("builtins.object", object_id, json!([]), false),
            ],
            None,
        );
        let (active, overlay, _directory) = python_model_hierarchy_fixture(vec![pack]);
        let matched = overlay.symbols_with_id_in_family("type.a", "python");
        let a = matched.records[0].as_ref().clone();
        let token = CancellationToken::cancel_after_checks_for_test(25);
        let answer = python_model_ancestry(&overlay, &active, &a, &token);
        assert!(
            token.cancel_after_checks_tripped_for_test(),
            "the calibrated token must trip at the success-arm check"
        );
        assert_eq!(answer.outcome, PythonHierarchyOutcome::Incomplete);
        assert_eq!(answer.reason, Some(PythonHierarchyReason::Cancelled));
    }

    #[test]
    fn a_class_and_an_unproven_function_under_one_name_stay_open() {
        use brokk_bifrost_analysis::analyzer::languages::neutral_fixture::language_rules_fixture;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::PythonModelBasesAnswer;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::PythonModelBasesGap;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::python_model_direct_bases;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack_with_members, python_extends,
            python_function_member, python_model_hierarchy_fixture, python_module,
        };
        use serde_json::json;
        let _support = language_rules_fixture(&PythonSupport);
        let module = python_module("pkg", "type.pkg");
        let function = python_function_member(&module, "Base", None);
        let pack = python_declaration_pack_with_members(
            "fixture.python.conflicting-base",
            "partial",
            vec![
                module,
                python_class("pkg.Base", "type.b", json!([]), false),
                python_class(
                    "pkg.Child",
                    "type.a",
                    json!([python_extends(
                        json!({"kind": "named", "name": "pkg.Base", "arguments": [], "nullable": false}),
                        Some(0)
                    )]),
                    true,
                ),
                python_class("builtins.object", "type.object", json!([]), false),
            ],
            vec![function],
            None,
        );
        let (active, overlay, _directory) = python_model_hierarchy_fixture(vec![pack]);
        let matched = overlay.symbols_with_id_in_family("type.a", "python");
        let owner = matched.records[0].as_ref().clone();
        match python_model_direct_bases(&overlay, &active, &owner, &CancellationToken::new()) {
            PythonModelBasesAnswer::Unproven(PythonModelBasesGap::UnresolvedBase) => {}
            other => panic!("a named base without binding evidence must stay open: {other:?}"),
        }
    }

    #[test]
    fn a_paired_construction_function_is_still_a_named_spelling() {
        use brokk_bifrost_analysis::analyzer::languages::neutral_fixture::language_rules_fixture;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::PythonModelBasesAnswer;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::python_model_direct_bases;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack_with_members,
            python_declared_ref, python_extends, python_function_member,
            python_model_hierarchy_fixture, python_module,
        };
        use serde_json::json;
        let _support = language_rules_fixture(&PythonSupport);
        let module = python_module("pkg", "type.pkg");
        let function = python_function_member(&module, "Base", Some(python_declared_ref("type.b")));
        let pack = python_declaration_pack_with_members(
            "fixture.python.paired-base",
            "partial",
            vec![
                module,
                python_class("pkg.Base", "type.b", json!([]), false),
                python_class(
                    "pkg.Child",
                    "type.a",
                    json!([python_extends(
                        json!({"kind": "named", "name": "pkg.Base", "arguments": [], "nullable": false}),
                        Some(0)
                    )]),
                    true,
                ),
                python_class("builtins.object", "type.object", json!([]), false),
            ],
            vec![function],
            None,
        );
        let (active, overlay, _directory) = python_model_hierarchy_fixture(vec![pack]);
        let matched = overlay.symbols_with_id_in_family("type.a", "python");
        let owner = matched.records[0].as_ref().clone();
        // Even a proven class/function pairing does not resolve a named base:
        // only a Declared identity does, so the dotted spelling stays open.
        match python_model_direct_bases(&overlay, &active, &owner, &CancellationToken::new()) {
            PythonModelBasesAnswer::Unproven(PythonModelBasesGap::UnresolvedBase) => {}
            other => panic!("a named base stays open without a Declared identity: {other:?}"),
        }
    }

    /// A bare base spelling cannot be proven by qualifying it in the declaring
    /// module: an imported name can resolve elsewhere. The whole ancestry stays
    /// open, and the valid sibling base is not dropped to certify an MRO.
    #[test]
    fn a_bare_base_name_leaves_the_ancestry_open() {
        use brokk_bifrost_analysis::analyzer::languages::neutral_fixture::language_rules_fixture;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::PythonModelBasesAnswer;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::PythonModelBasesGap;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::python_model_direct_bases;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack, python_declared_ref, python_extends,
            python_model_hierarchy_fixture,
        };
        use serde_json::json;
        let _support = language_rules_fixture(&PythonSupport);
        let mut child = python_class(
            "pkg.Child",
            "type.a",
            json!([
                python_extends(python_declared_ref("type.b"), Some(0)),
                python_extends(
                    json!({"kind": "named", "name": "Base", "arguments": [], "nullable": false}),
                    Some(1)
                ),
            ]),
            true,
        );
        // The hook would otherwise qualify the bare name in this module.
        child["locator"]["path"] = json!("pkg.pyi");
        let pack = python_declaration_pack(
            "fixture.python.bare-open",
            "partial",
            vec![
                child,
                python_class("pkg.B", "type.b", json!([]), false),
                python_class("pkg.Base", "type.c", json!([]), false),
                python_class("builtins.object", "type.object", json!([]), false),
            ],
            None,
        );
        let (active, overlay, _directory) = python_model_hierarchy_fixture(vec![pack]);
        let matched = overlay.symbols_with_id_in_family("type.a", "python");
        let owner = matched.records[0].as_ref().clone();
        match python_model_direct_bases(&overlay, &active, &owner, &CancellationToken::new()) {
            PythonModelBasesAnswer::Unproven(PythonModelBasesGap::UnresolvedBase) => {}
            other => panic!("the bare base must keep the whole ancestry open: {other:?}"),
        }
    }

    /// A nearer class can carry `callable_surface_complete` and still declare
    /// a field named like the inherited method. With no non-callable attribute
    /// claim, its member surface is not exact, so the walk must not publish it
    /// as a proven shadowing boundary.
    #[test]
    fn a_nearer_class_with_an_unknown_field_surface_keeps_the_ancestor_open() {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack_with_members, python_extends,
            python_function_member, python_model_hierarchy_fixture,
        };
        use serde_json::json;
        let base = python_class("pkg.Base", "type.b", json!([]), true);
        let child = python_class(
            "pkg.Child",
            "type.a",
            json!([python_extends(
                json!({"kind": "declared", "id": "type.b", "arguments": [], "nullable": false}),
                Some(0)
            )]),
            true,
        );
        let mut field = python_function_member(&child, "bind", None);
        field["member_kind"] = json!("field");
        let mut method = python_function_member(&base, "bind", None);
        method["member_kind"] = json!("method");
        let pack = python_declaration_pack_with_members(
            "fixture.python.field-shadow",
            "partial",
            vec![
                child,
                base,
                python_class("builtins.object", "type.object", json!([]), false),
            ],
            vec![field, method],
            None,
        );
        let (active, overlay, _directory) = python_model_hierarchy_fixture(vec![pack]);
        let matched = overlay.symbols_with_id_in_family("type.a", "python");
        let owner = matched.records[0].as_ref().clone();
        let answer = python_model_ancestry(&overlay, &active, &owner, &CancellationToken::new());
        assert_eq!(answer.outcome, PythonHierarchyOutcome::Complete);
        let ancestor = answer
            .order
            .iter()
            .find(|ancestor| ancestor.symbol.id == "type.a")
            .expect("the owner is first in its own MRO");
        assert!(
            !ancestor.member_surface_exact,
            "a callable claim does not cover the field inventory"
        );
    }

    /// The walk must seed itself from the snapshot it acquired, never from the
    /// caller's older symbol, even when the class id survives a pack refresh.
    #[test]
    fn a_stale_owner_symbol_never_completes() {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack, python_extends, python_model_hierarchy_fixture,
        };
        use serde_json::json;
        let (active_old, overlay_old, _directory_old) = python_model_hierarchy_fixture(vec![
            python_declaration_pack(
                "fixture.python.stale-old",
                "complete",
                vec![
                    python_class(
                        "pkg.A",
                        "type.a",
                        json!([python_extends(
                            json!({"kind": "declared", "id": "type.b", "arguments": [], "nullable": false}),
                            Some(0)
                        )]),
                        false,
                    ),
                    python_class("pkg.B", "type.b", json!([]), false),
                    python_class("builtins.object", "type.object", json!([]), false),
                ],
                None,
            ),
        ]);
        let old = overlay_old
            .symbols_with_id_in_family("type.a", "python")
            .records[0]
            .as_ref()
            .clone();
        // The refresh keeps the id but the admitted class is a different type.
        let (active_new, overlay_new, _directory_new) =
            python_model_hierarchy_fixture(vec![python_declaration_pack(
                "fixture.python.stale-new",
                "complete",
                vec![
                    python_class("pkg.A2", "type.a", json!([]), false),
                    python_class("builtins.object", "type.object", json!([]), false),
                ],
                None,
            )]);
        let answer =
            python_model_ancestry(&overlay_new, &active_new, &old, &CancellationToken::new());
        assert_eq!(answer.outcome, PythonHierarchyOutcome::Incomplete);
        assert_eq!(answer.reason, Some(PythonHierarchyReason::StaleOwner));
        // Keep both fixtures alive through the walk.
        let _ = (&active_old, &active_new);
    }

    /// Snapshot availability must not decide whether a stopped request reports
    /// Cancelled.
    #[test]
    fn a_pre_cancelled_request_reports_cancelled() {
        use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack, python_model_hierarchy_fixture,
        };
        use brokk_bifrost_core::analyzer::project::TestProject;
        use serde_json::json;
        use std::sync::Arc;
        let (active, overlay, _directory) =
            python_model_hierarchy_fixture(vec![python_declaration_pack(
                "fixture.python.precancelled",
                "complete",
                vec![
                    python_class("pkg.A", "type.a", json!([]), false),
                    python_class("builtins.object", "type.object", json!([]), false),
                ],
                None,
            )]);
        let snapshot =
            ActiveSemanticModelSnapshot::for_test_with_active_models(active, Arc::new(overlay));
        let owner = snapshot
            .semantic_model_overlay()
            .expect("the fixture publishes an overlay")
            .symbols_with_id_in_family("type.a", "python")
            .records[0]
            .as_ref()
            .clone();
        let root = tempfile::tempdir().expect("temporary project root");
        let analyzer = PythonAnalyzer::new(Arc::new(TestProject::new(
            root.path().to_path_buf(),
            Language::Python,
        )));
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let answer = analyzer.model_ancestry(&owner, Some(&cancellation), snapshot.as_ref());
        assert_eq!(answer.outcome, PythonHierarchyOutcome::Incomplete);
        assert_eq!(answer.reason, Some(PythonHierarchyReason::Cancelled));
    }

    #[test]
    fn a_cancelled_owner_lookup_stays_cancelled() {
        use brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayMatch;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::class;
        let owner = class("pkg.A", "python");
        let matched = SemanticModelOverlayMatch {
            disposition: SemanticModelOverlayDisposition::Open(FamilyOpen::jvm_cancelled()),
            records: Vec::new(),
        };
        assert!(matches!(
            admit_owner(&owner, matched),
            AdmittedOwner::Cancelled
        ));
    }

    #[test]
    fn an_open_owner_lookup_keeps_its_catalog_cause() {
        use brokk_bifrost_analysis::analyzer::semantic_model::FamilyOpen;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayMatch;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::class;
        let owner = class("pkg.A", "python");
        let open = FamilyOpen::jvm("catalog read failed");
        let matched = SemanticModelOverlayMatch {
            disposition: SemanticModelOverlayDisposition::Open(open),
            records: Vec::new(),
        };
        match admit_owner(&owner, matched) {
            AdmittedOwner::Open(open) => assert!(!open.is_cancellation()),
            other => panic!("an open owner lookup must keep its cause: {other:?}"),
        }
    }

    #[test]
    fn a_conflicting_owner_lookup_is_ambiguous() {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayMatch;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::class;
        use std::sync::Arc;
        let owner = class("pkg.A", "python");
        let mut first = owner.clone();
        first.id = "type.a1".to_owned();
        let mut second = owner.clone();
        second.id = "type.a2".to_owned();
        let matched = SemanticModelOverlayMatch {
            disposition: SemanticModelOverlayDisposition::Conflict,
            records: vec![Arc::new(first), Arc::new(second)],
        };
        assert!(matches!(
            admit_owner(&owner, matched),
            AdmittedOwner::Ambiguous
        ));
    }

    #[test]
    fn an_empty_owner_lookup_is_unresolved_not_stale() {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayMatch;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::class;
        let owner = class("pkg.A", "python");
        let matched = SemanticModelOverlayMatch {
            disposition: SemanticModelOverlayDisposition::Empty,
            records: Vec::new(),
        };
        assert!(matches!(
            admit_owner(&owner, matched),
            AdmittedOwner::Unresolved
        ));
    }

    #[test]
    fn a_different_admitted_class_is_stale() {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayDisposition;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlayMatch;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::test_support::class;
        use std::sync::Arc;
        let owner = class("pkg.A", "python");
        let mut other = class("pkg.B", "python");
        other.id = owner.id.clone();
        let matched = SemanticModelOverlayMatch {
            disposition: SemanticModelOverlayDisposition::Unique,
            records: vec![Arc::new(other)],
        };
        assert!(matches!(admit_owner(&owner, matched), AdmittedOwner::Stale));
    }

    /// The #16490 socket-shaped fixture is a Partial pack: the per-owner
    /// callable claim proves its declared bases, but no claim covers the nearer
    /// class's attribute (field and instance attribute) inventory, so no
    /// ancestor can prove a member absent or shadowed. The locator reports
    /// Partial; the single network-bind acceptance moves to #16711.
    #[test]
    fn the_socket_shaped_fixture_has_no_exact_member_surface_yet() {
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack, python_declared_ref, python_extends,
            python_model_hierarchy_fixture,
        };
        use serde_json::json;
        let socket = python_class(
            "socket.socket",
            "type.socket",
            json!([python_extends(
                python_declared_ref("type.raw-socket"),
                Some(0)
            )]),
            true,
        );
        let raw = python_class(
            "_socket.socket",
            "type.raw-socket",
            json!([python_extends(python_declared_ref("type.object"), Some(0))]),
            true,
        );
        let pack = python_declaration_pack(
            "fixture.python.socket-shape-partial",
            "partial",
            vec![
                socket,
                raw,
                python_class("builtins.object", "type.object", json!([]), false),
            ],
            None,
        );
        let (active, overlay, _directory) = python_model_hierarchy_fixture(vec![pack]);
        let matched = overlay.symbols_with_id_in_family("type.socket", "python");
        let owner = matched.records[0].as_ref().clone();
        let answer = python_model_ancestry(&overlay, &active, &owner, &CancellationToken::new());
        assert_eq!(answer.outcome, PythonHierarchyOutcome::Complete);
        assert_eq!(
            answer
                .order
                .iter()
                .map(|ancestor| ancestor.symbol.id.as_str())
                .collect::<Vec<_>>(),
            vec!["type.socket", "type.raw-socket", "type.object"]
        );
        assert!(
            answer
                .order
                .iter()
                .all(|ancestor| !ancestor.member_surface_exact),
            "a Partial pack has no exact attribute inventory"
        );
    }

    /// The production host publishes packs on the composite analyzer, not on
    /// the language delegate. The provider must resolve the owner and bases
    /// against the workspace-selected snapshot the caller passes, never the
    /// delegate's private one.
    #[test]
    fn a_composite_published_snapshot_reaches_the_language_provider() {
        use brokk_bifrost_analysis::analyzer::MultiAnalyzer;
        use brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate;
        use brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot;
        use brokk_bifrost_analysis::analyzer::semantic_model::overlay::python_model_hierarchy::test_support::{
            python_class, python_declaration_pack, python_extends, python_model_hierarchy_fixture,
        };
        use brokk_bifrost_core::analyzer::project::TestProject;
        use serde_json::json;
        use std::collections::BTreeMap;
        use std::sync::Arc;
        let (active, overlay, _directory) = python_model_hierarchy_fixture(vec![
            python_declaration_pack(
                "fixture.python.composite-snapshot",
                "complete",
                vec![
                    python_class(
                        "pkg.A",
                        "type.a",
                        json!([python_extends(
                            json!({"kind": "declared", "id": "type.b", "arguments": [], "nullable": false}),
                            Some(0)
                        )]),
                        false,
                    ),
                    python_class("pkg.B", "type.b", json!([]), false),
                    python_class("builtins.object", "type.object", json!([]), false),
                ],
                None,
            ),
        ]);
        let owner = overlay
            .symbols_with_id_in_family("type.a", "python")
            .records[0]
            .as_ref()
            .clone();
        let root = tempfile::tempdir().expect("temporary project root");
        let delegate = PythonAnalyzer::new(Arc::new(TestProject::new(
            root.path().to_path_buf(),
            Language::Python,
        )));
        let multi = MultiAnalyzer::new(BTreeMap::from([(
            Language::Python,
            AnalyzerDelegate::new(delegate),
        )]));
        // The host publishes on the composite only; the delegate owns none.
        let snapshot =
            ActiveSemanticModelSnapshot::for_test_with_active_models(active, Arc::new(overlay));
        multi
            .snapshot_caches
            .publish_semantic_model_snapshot_for_test(&snapshot);
        let workspace = multi
            .active_semantic_model_snapshot()
            .expect("the composite publication");
        let provider = multi
            .python_model_ancestry_provider()
            .expect("the Python delegate supplies ancestry");
        let answer = provider.model_ancestry(&owner, None, workspace.as_ref());
        assert_eq!(answer.outcome, PythonHierarchyOutcome::Complete);
    }

    #[test]
    fn incomplete_ancestry_answers_carry_their_reason() {
        let answer = PythonModelAncestryAnswer::stopped(
            PythonHierarchyOutcome::Incomplete,
            PythonHierarchyReason::CyclicBases,
        );
        assert_eq!(answer.outcome, PythonHierarchyOutcome::Incomplete);
        assert_eq!(answer.reason, Some(PythonHierarchyReason::CyclicBases));
        assert!(answer.order.is_empty());
        assert!(matches!(
            PythonModelAncestryAnswer::unsupported().outcome,
            PythonHierarchyOutcome::Unsupported
        ));
    }
}
