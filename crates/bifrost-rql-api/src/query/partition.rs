//! Whether a plan's rows can be produced one seed file at a time.
//!
//! An incremental policy evaluation executes a sliceable plan once per seed
//! file. Ordinary plans and file-local excepts merge in seed order; eligible
//! unions restore authored branch order before first-writer deduplication.
//! Eligibility is a property of the plan structure, never of the policy that authored it.
//! The caller must also prove cumulative budget headroom before using a merge.

use super::ir::{
    CallArgumentSelector, CodeQueryPlan, CodeQueryPlanSource, CodeQuerySeed, OccurrenceFilter,
    QueryRowProjectionColumn, QueryStep, QueryValueKind, SetOperator, plan_code_languages,
};
use super::schema::{QueryStepOp, QueryStepShape};

use crate::structural::DiagnosticLanguageFamily;
use crate::structural::capabilities::{QueryFeatures, spec_unsupported_features};
use brokk_bifrost_analysis::analyzer::structural_spec_for;
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::structural::occurrences::{OccurrenceClass, OccurrenceRole};
use brokk_bifrost_core::analyzer::structural::resolution::EnvironmentAxis;
use std::collections::BTreeSet;

/// Language families covered by the plan's code leaves. An unbounded code
/// leaf can select any family.
pub fn plan_covered_language_families(
    plan: &CodeQueryPlan,
) -> Option<BTreeSet<DiagnosticLanguageFamily>> {
    let mut families = BTreeSet::new();
    let mut pending = vec![plan];
    while let Some(node) = pending.pop() {
        let languages = match &node.source {
            CodeQueryPlanSource::Seed(seed) => &seed.languages,
            CodeQueryPlanSource::Occurrences(seed) => &seed.languages,
            CodeQueryPlanSource::Scopes(seed) => &seed.languages,
            CodeQueryPlanSource::Bindings(seed) => &seed.languages,
            CodeQueryPlanSource::Paths(seed) => &seed.languages,
            CodeQueryPlanSource::GenerationSites(seed) => &seed.languages,
            CodeQueryPlanSource::Exports(seed) => &seed.languages,
            source => {
                pending.extend(source.child_plans());
                continue;
            }
        };
        if languages.is_empty() {
            return None;
        }
        families.extend(
            languages
                .iter()
                .copied()
                .filter_map(DiagnosticLanguageFamily::of_language),
        );
    }
    Some(families)
}

#[derive(Clone, Copy)]
pub struct SelectedRootsPresenceStepRule {
    pub required_prev: Option<fn(&CodeQueryPlan, usize) -> bool>,
    pub allows_batched: bool,
    pub audited_families: &'static [DiagnosticLanguageFamily],
}

fn control_relation_has_procedure_input(plan: &CodeQueryPlan, index: usize) -> bool {
    if let Some(prev) = index.checked_sub(1) {
        return matches!(plan.steps[prev], QueryStep::ProcedureOf);
    }
    let mut pending = vec![plan];
    while let Some(node) = pending.pop() {
        if !node.steps.is_empty() && !std::ptr::eq(node, plan) {
            if !matches!(node.steps.last(), Some(QueryStep::ProcedureOf)) {
                return false;
            }
            continue;
        }
        match &node.source {
            CodeQueryPlanSource::Set {
                op: SetOperator::Union | SetOperator::Intersect,
                branches,
            } if !branches.is_empty() => pending.extend(branches),
            _ => return false,
        }
    }
    true
}

pub fn selected_roots_presence_step_rule(
    step: &QueryStep,
) -> Option<SelectedRootsPresenceStepRule> {
    type StepRuleParts = (
        Option<fn(&CodeQueryPlan, usize) -> bool>,
        bool,
        &'static [DiagnosticLanguageFamily],
    );
    let (required_prev, allows_batched, audited_families): StepRuleParts = match step {
        QueryStep::StatementReachability => (None, false, &[DiagnosticLanguageFamily::Rust]),
        QueryStep::CallResultObligations => (
            Some(|plan, index| {
                index
                    .checked_sub(1)
                    .is_some_and(|i| matches!(plan.steps[i], QueryStep::CallShape))
            }),
            true,
            &[DiagnosticLanguageFamily::Rust],
        ),
        QueryStep::NilnessOperations => (
            Some(|plan, index| {
                index
                    .checked_sub(1)
                    .is_some_and(|i| matches!(plan.steps[i], QueryStep::ProcedureOf))
            }),
            false,
            &[DiagnosticLanguageFamily::Go],
        ),
        QueryStep::ResultContractCalls => (
            Some(|plan, index| {
                index
                    .checked_sub(1)
                    .is_some_and(|i| matches!(plan.steps[i], QueryStep::CallShape))
            }),
            true,
            &[DiagnosticLanguageFamily::Go],
        ),
        QueryStep::CallResultContracts => (
            Some(|plan, index| {
                index
                    .checked_sub(1)
                    .is_some_and(|i| matches!(plan.steps[i], QueryStep::ResultContractCalls))
            }),
            true,
            &[DiagnosticLanguageFamily::Go],
        ),
        QueryStep::ResultContractFailureUses(_) => (
            Some(|plan, index| {
                index
                    .checked_sub(1)
                    .is_some_and(|i| matches!(plan.steps[i], QueryStep::CallResultContracts))
            }),
            true,
            &[DiagnosticLanguageFamily::Go],
        ),
        QueryStep::ControlRelations(_) => (
            Some(control_relation_has_procedure_input),
            false,
            &[DiagnosticLanguageFamily::JsTs],
        ),
        QueryStep::IdenticalCaptures { .. }
        | QueryStep::ContractCases { .. }
        | QueryStep::ValueTransfers { .. }
        | QueryStep::GuardedPaths { .. }
        | QueryStep::ProgramPointById { .. }
        | QueryStep::SiblingArgument { .. }
        | QueryStep::Filter(_)
        | QueryStep::Project(_)
        | QueryStep::LeftOf
        | QueryStep::RightOf
        | QueryStep::CaptureAnchor(_)
        | QueryStep::ConfigurationAbsence(_)
        | QueryStep::StatementFacts(_)
        | QueryStep::CppFacts(_)
        | QueryStep::EnclosingDecl
        | QueryStep::ProcedureOf
        | QueryStep::ProgramPointOf
        | QueryStep::CfgEntry
        | QueryStep::CfgExits
        | QueryStep::CfgSuccessorEdges
        | QueryStep::CfgPredecessorEdges
        | QueryStep::CfgEdgeSource
        | QueryStep::CfgEdgeTarget
        | QueryStep::Typestate(_)
        | QueryStep::ValueFlow(_)
        | QueryStep::ClassSet
        | QueryStep::AbsentMember(_)
        | QueryStep::Taint(_)
        | QueryStep::Witness(_)
        | QueryStep::FileOf
        | QueryStep::ImportsOf
        | QueryStep::ImportersOf
        | QueryStep::PythonImportSite
        | QueryStep::PythonImportCycles
        | QueryStep::PythonCommentedOutCode
        | QueryStep::Supertypes(_)
        | QueryStep::Subtypes(_)
        | QueryStep::ClassHierarchy
        | QueryStep::ClassBases
        | QueryStep::ClassMro
        | QueryStep::MroMembers
        | QueryStep::PythonOverrides
        | QueryStep::PythonCallRelations
        | QueryStep::PythonOverrideSignatures
        | QueryStep::Members
        | QueryStep::Owner
        | QueryStep::ReferencesOf(_)
        | QueryStep::UsedBy(_)
        | QueryStep::Uses(_)
        | QueryStep::Callers(_)
        | QueryStep::Callees(_)
        | QueryStep::CallSitesTo(_)
        | QueryStep::CallSitesFrom(_)
        | QueryStep::CallInput(_)
        | QueryStep::JsxAttributeValue(_)
        | QueryStep::ReceiverTargets(_)
        | QueryStep::PointsTo(_)
        | QueryStep::MemberTargets(_)
        | QueryStep::KeyedReadValue(_)
        | QueryStep::FieldWriteValue(_)
        | QueryStep::ReceiverOutcome
        | QueryStep::ReceiverEvidence
        | QueryStep::PointsToCandidates
        | QueryStep::CallShape
        | QueryStep::ExactExternalCallee(_)
        | QueryStep::CallResults
        | QueryStep::ResultSubjectUses
        | QueryStep::CallArgumentGroups
        | QueryStep::CallArguments
        | QueryStep::CallBindings
        | QueryStep::ResolvedCall(_)
        | QueryStep::ResolvedValue(_)
        | QueryStep::CallArgument(_)
        | QueryStep::CppBadStrncpySize
        | QueryStep::CppNetworkToHostFunctionAsArrayBound
        | QueryStep::CppNonConstantFormat
        | QueryStep::CppWrongNumberFormatArguments
        | QueryStep::CppTooManyFormatArguments
        | QueryStep::CppWrongTypeFormatArgument
        | QueryStep::CppNonPortablePrintf
        | QueryStep::CppOverflowingSnprintf
        | QueryStep::CallEffects
        | QueryStep::ProcedureReturnProfile
        | QueryStep::PythonIteratorReturnProtocol
        | QueryStep::PythonBuiltinIdentity
        | QueryStep::PythonUninitializedVariable
        | QueryStep::PythonRaiseNotImplemented
        | QueryStep::PythonUnsafeCyclicImport
        | QueryStep::PythonDocumentation
        | QueryStep::PythonUselessClass
        | QueryStep::PythonAttributeShadowsMethod
        | QueryStep::PythonModificationOfDefaultValue
        | QueryStep::PythonOverlyComplexDelete
        | QueryStep::CallResultUse
        | QueryStep::PythonAssertionContext
        | QueryStep::TupleReturnAssignment
        | QueryStep::PythonImplicitStringConcatenation
        | QueryStep::TupleReturnGroups
        | QueryStep::LambdaForwarding
        | QueryStep::PythonFormatIssues
        | QueryStep::PythonUrlConstruction
        | QueryStep::PythonRaiseLegality
        | QueryStep::PythonSpecialMethodRaise
        | QueryStep::ResultContractUses
        | QueryStep::ResultContractOperationUses
        | QueryStep::SwitchCoverage
        | QueryStep::AssignmentRelations(_)
        | QueryStep::DetachedTaskTransfers
        | QueryStep::ProcedureEffects
        | QueryStep::CallableSignature
        | QueryStep::LiteralOccurrences
        | QueryStep::CallableMetrics
        | QueryStep::SignatureParameters
        | QueryStep::DecoratorBindings(_)
        | QueryStep::CallableApplicability
        | QueryStep::OverloadSelection
        | QueryStep::MemberSelection
        | QueryStep::DispatchOutcome
        | QueryStep::DispatchTargets
        | QueryStep::MemberFamily
        | QueryStep::FamilyEdges
        | QueryStep::OccurrencesOf(_)
        | QueryStep::OccurrencesIn(_)
        | QueryStep::OccurrenceTarget
        | QueryStep::ScopeOf
        | QueryStep::ScopeAncestors
        | QueryStep::BindingsIn(_)
        | QueryStep::BindingOf(_)
        | QueryStep::PythonComparisonConstants
        | QueryStep::PythonComparisonUsingIs
        | QueryStep::PythonComparisonUsingIsNonPortable
        | QueryStep::BindingOccurrence
        | QueryStep::BindingUses
        | QueryStep::PythonVariableOf
        | QueryStep::PythonVariableDefinitions
        | QueryStep::PythonVariableUses
        | QueryStep::PythonVariablePeers
        | QueryStep::PythonVariableNestedLoops
        | QueryStep::IdenticalOperands
        | QueryStep::PythonMissingSelf
        | QueryStep::CandidatesOf(_)
        | QueryStep::CandidateHierarchy
        | QueryStep::CandidateTarget
        | QueryStep::EdgesOf(_)
        | QueryStep::EdgesFrom(_)
        | QueryStep::EdgeTarget
        | QueryStep::StateEventsOf(_)
        | QueryStep::BindingInitializerCallsOf
        | QueryStep::SelectedPropertyRelationsOf
        | QueryStep::FieldWritesOf
        | QueryStep::FieldReadsOf
        | QueryStep::FlowRelationsOf(_)
        | QueryStep::FlowSource
        | QueryStep::FlowTarget
        | QueryStep::BranchRelations(_)
        | QueryStep::DirectivesOf
        | QueryStep::CppExpressions
        | QueryStep::CppInconsistentLoopDirection
        | QueryStep::CppUnsafeArrayForDaysOfTheYear
        | QueryStep::CppProvenance(_)
        | QueryStep::LoopRelations
        | QueryStep::FailureHandlerState
        | QueryStep::PendingCleanupFlows
        | QueryStep::RustMarkerImplsOf
        | QueryStep::RustPointerFindings
        | QueryStep::GuardsOf
        | QueryStep::LocksHeldAt
        | QueryStep::TargetOf
        | QueryStep::FileTargetOwnershipOf
        | QueryStep::SourceSetOf
        | QueryStep::TopologyEdgesOf
        | QueryStep::BuildConfigurationOf
        | QueryStep::RewritePathsOf(_)
        | QueryStep::SegmentsOf(_)
        | QueryStep::SegmentTarget
        | QueryStep::Generates
        | QueryStep::GeneratedBy
        | QueryStep::DeclarationStateOf(_)
        | QueryStep::ImplementationOf
        | QueryStep::StubsOf
        | QueryStep::ExportTarget => return None,
    };
    Some(SelectedRootsPresenceStepRule {
        required_prev,
        allows_batched,
        audited_families,
    })
}

pub fn strict_plan_code_language_families(
    plan: &CodeQueryPlan,
) -> Option<BTreeSet<DiagnosticLanguageFamily>> {
    let mut families = BTreeSet::new();
    let mut pending = vec![plan];
    while let Some(node) = pending.pop() {
        let languages = match &node.source {
            CodeQueryPlanSource::Seed(seed) => &seed.languages,
            CodeQueryPlanSource::Occurrences(seed) => &seed.languages,
            CodeQueryPlanSource::Scopes(seed) => &seed.languages,
            CodeQueryPlanSource::Bindings(seed) => &seed.languages,
            CodeQueryPlanSource::Paths(seed) => &seed.languages,
            CodeQueryPlanSource::GenerationSites(seed) => &seed.languages,
            CodeQueryPlanSource::Exports(seed) => &seed.languages,
            source => {
                let children = source.child_plans();
                if children.is_empty() {
                    return None;
                }
                pending.extend(children);
                continue;
            }
        };
        if languages.is_empty() {
            return None;
        }
        for &language in languages {
            families.insert(DiagnosticLanguageFamily::of_language(language)?);
        }
    }
    (!families.is_empty()).then_some(families)
}

fn supports_lexical_bindings(language: Language) -> bool {
    structural_spec_for(language).is_some_and(|spec| {
        let support = spec.lexical_environment_support();
        support.is_supported(EnvironmentAxis::Scopes)
            && support.is_supported(EnvironmentAxis::BindingIntervals)
    })
}

fn seed_features_have_adapter_support(seed: &CodeQuerySeed) -> bool {
    let features = QueryFeatures::for_query(seed);
    let languages = if seed.languages.is_empty() {
        Language::ANALYZABLE.as_slice()
    } else {
        seed.languages.as_slice()
    };
    languages.iter().all(|&language| {
        structural_spec_for(language)
            .is_some_and(|spec| spec_unsupported_features(spec, &features).is_empty())
    })
}

fn exclusion_steps_have_adapter_support(node: &CodeQueryPlan) -> bool {
    let languages = std::cell::OnceCell::new();
    // Compute the authored language domain only for steps that can emit
    // adapter-wide diagnostics. An unbounded leaf expands to all analyzable languages.
    let covered_languages = || languages.get_or_init(|| plan_code_languages(node));
    let supports = |roles: &[OccurrenceRole], needs_bindings: bool| {
        covered_languages().iter().all(|&language| {
            (!needs_bindings || supports_lexical_bindings(language))
                && (roles.is_empty()
                    || structural_spec_for(language).is_some_and(|spec| {
                        let support = spec.occurrence_role_support();
                        roles.iter().all(|&role| support.is_supported(role))
                    }))
        })
    };
    node.steps.iter().all(|step| match step {
        QueryStep::OccurrencesIn(filter) => supports(&filter.required_roles(), false),
        QueryStep::BindingOf(_) => supports(&[], true),
        QueryStep::BindingOccurrence => supports(
            &OccurrenceFilter {
                classes: vec![OccurrenceClass::Binding],
                ..Default::default()
            }
            .required_roles(),
            false,
        ),
        QueryStep::BindingUses => supports(
            &[
                OccurrenceRole::TypeOperand,
                OccurrenceRole::PathSegment,
                OccurrenceRole::ReceiverPosition,
                OccurrenceRole::ValueReference,
            ],
            true,
        ),
        QueryStep::IdenticalOperands | QueryStep::PythonMissingSelf => {
            let languages = covered_languages();
            !languages.is_empty()
                && languages
                    .iter()
                    .all(|&language| language == Language::Python)
        }
        _ => true,
    })
}

// The validated plan depth is bounded. A plain leaf takes no allocation and
// every composite checks all children, including reachability sinks.
fn plan_contains_join(plan: &CodeQueryPlan) -> bool {
    plan.contains_join()
}

impl CodeQueryPlan {
    /// Nonlocal sink dependencies must be shared by a whole binding query,
    /// rather than repeated in independent per-source continuation units.
    /// This is a deterministic plan classification, never a policy-name gate.
    pub fn requires_shared_reachability_dependencies(&self) -> bool {
        let mut plans = vec![self];
        while let Some(plan) = plans.pop() {
            if let CodeQueryPlanSource::CallReachability(relation) = &plan.source {
                let mut sinks = vec![&relation.sinks];
                while let Some(sink) = sinks.pop() {
                    if sink.steps.iter().any(|step| {
                        !matches!(
                            step,
                            super::QueryStep::Filter(_)
                                | super::QueryStep::Project(_)
                                | super::QueryStep::IdenticalCaptures { .. }
                                | super::QueryStep::DispatchTargets
                        )
                    }) {
                        return true;
                    }
                    match &sink.source {
                        CodeQueryPlanSource::Seed(_) => {}
                        CodeQueryPlanSource::Set {
                            op: SetOperator::Union,
                            branches,
                        } => {
                            sinks.extend(branches);
                        }
                        CodeQueryPlanSource::Set { .. }
                        | CodeQueryPlanSource::Occurrences(_)
                        | CodeQueryPlanSource::Scopes(_)
                        | CodeQueryPlanSource::Bindings(_)
                        | CodeQueryPlanSource::Paths(_)
                        | CodeQueryPlanSource::GenerationSites(_)
                        | CodeQueryPlanSource::Exports(_)
                        | CodeQueryPlanSource::ConfigurationFacts(_)
                        | CodeQueryPlanSource::DependencyEvidence(_)
                        | CodeQueryPlanSource::CallReachability(_)
                        | CodeQueryPlanSource::Correlate(_)
                        | CodeQueryPlanSource::RequireBoth(_)
                        | CodeQueryPlanSource::Join(_) => return true,
                    }
                }
            }
            plans.extend(plan.source.child_plans());
        }
        false
    }

    /// Classify the forward form of an incoming call-site frontier. Targets
    /// are evaluated over the workspace; only the resulting sites are local.
    /// Set and cross-domain sources remain conservative until their executor
    /// can preserve an independent scope for each operand.
    pub fn is_reverse_in_file(
        &self,
        supports: impl Fn(brokk_bifrost_core::analyzer::Language) -> bool,
    ) -> bool {
        let CodeQueryPlanSource::Seed(seed) = &self.source else {
            return false;
        };
        if seed.languages.is_empty() || !seed.languages.iter().copied().all(supports) {
            return false;
        }
        let Some(cut) = self
            .steps
            .iter()
            .position(|step| step.op() == QueryStepOp::CallSitesTo)
        else {
            return false;
        };
        self.steps[..cut]
            .iter()
            .all(|step| !step.op().rows_may_leave_seed_file())
            && self.steps[cut + 1..]
                .iter()
                .all(|step| matches!(step.op(), QueryStepOp::Filter | QueryStepOp::Project))
            && PlanPartitioning::classify(self).is_by_seed()
    }

    /// Whether execution needs the class-set workspace field-index prepass.
    ///
    /// This is an execution requirement, separate from whether result rows
    /// distribute over seeds. Until that prepass can be shared with complete
    /// dependency and budget replay, running each seed independently repeats
    /// the whole workspace preparation.
    pub fn requires_workspace_field_index(&self) -> Option<PlanWidenDetail> {
        let mut pending = vec![self];
        while let Some(plan) = pending.pop() {
            if plan
                .steps
                .iter()
                .any(|step| step.op() == QueryStepOp::ClassSet)
            {
                return Some(PlanWidenDetail::ClassSetWorkspacePreparation);
            }
            if plan
                .steps
                .iter()
                .any(|step| step.op() == QueryStepOp::AbsentMember)
            {
                return Some(PlanWidenDetail::AbsentMemberWorkspacePreparation);
            }
            pending.extend(plan.source.child_plans());
        }
        None
    }

    /// Resolve the effective `(source, name)` row projection applied along
    /// `branch`, composing nested `QueryStep::Project` steps identically to
    /// pipeline execution.
    #[doc(hidden)]
    pub fn effective_row_projection(&self, branch: &[usize]) -> Vec<QueryRowProjectionColumn> {
        let prior = match (&self.source, branch.split_first()) {
            (CodeQueryPlanSource::Set { branches, .. }, Some((&index, rest))) => branches
                .get(index)
                .map(|child| child.effective_row_projection(rest))
                .unwrap_or_default(),
            _ => Vec::new(),
        };
        compose_row_projection(prior, &self.steps)
    }

    /// Whether every `CallSite` leaf (and separately every `ExpressionSite`
    /// leaf) in a union tree carries the same effective `(source, name)` row
    /// projection. When two branches project different source columns under a
    /// shared schema alias (e.g. `target_id` as `id` on `call-sites-to` vs
    /// `site_id` as `id` on `call-sites-from`), per-seed units do not retain
    /// the unprojected fields needed to reproduce whole execution's
    /// pre-projection evidence merge, so the union must widen to `Whole`
    /// (#15124).
    pub(crate) fn call_site_union_leaf_projections_agree(&self) -> bool {
        fn collect(
            plan: &CodeQueryPlan,
            kind: QueryValueKind,
            out: &mut Vec<Vec<QueryRowProjectionColumn>>,
        ) {
            let start = out.len();
            match &plan.source {
                CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    branches,
                } => {
                    for branch in branches {
                        collect(branch, kind, out);
                    }
                }
                _ => {
                    if plan.value_kind() == kind {
                        out.push(Vec::new());
                    }
                }
            }
            for projection in &mut out[start..] {
                *projection = compose_row_projection(std::mem::take(projection), &plan.steps);
            }
        }

        for kind in [QueryValueKind::CallSite, QueryValueKind::ExpressionSite] {
            let mut projections = Vec::new();
            collect(self, kind, &mut projections);
            if !projections.windows(2).all(|pair| pair[0] == pair[1]) {
                return false;
            }
        }
        true
    }
}

fn compose_row_projection(
    mut projection: Vec<QueryRowProjectionColumn>,
    steps: &[QueryStep],
) -> Vec<QueryRowProjectionColumn> {
    for step in steps {
        if let QueryStep::Project(columns) = step {
            let prior = std::mem::take(&mut projection);
            projection = columns
                .iter()
                .map(|column| QueryRowProjectionColumn {
                    source: prior
                        .iter()
                        .find(|prior| prior.name == column.source)
                        .map_or_else(|| column.source.clone(), |prior| prior.source.clone()),
                    name: column.name.clone(),
                })
                .collect();
        }
    }
    projection
}

/// How one plan's execution may be partitioned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanPartitioning {
    /// The plan's rows are the concatenation, in seed order, of the rows of one
    /// execution per seed file, deduplicated first-writer-wins.
    BySeed,
    /// The plan is an all-union composition whose leaves may be executed per
    /// seed file and merged in branch order before first-writer deduplication.
    BySeedUnion,
    /// A file-local set tree with a root union, executed as authored in each
    /// file before branch-ordered merging.
    BySeedSetUnion,
    /// The plan is `A except B...` over rows whose set-difference key names
    /// their file. A union minuend runs in full in each seed file. The merge
    /// follows one deterministic seed order, with the fair-share proof a set
    /// source needs; cross-file result order is not a contract.
    BySeedExcept,
    /// A root set operator whose operand plans can be evaluated per seed, with the
    /// set operation and its suffix evaluated once after operand merging.
    /// `classify_for_prefix` is the opt-in entry point; ordinary policy
    /// admission continues to treat this plan as whole until it has a
    /// continuation executor.
    Prefix { cut: IntersectCut },
    /// The plan must be executed once over the whole workspace.
    Whole(PlanWidenDetail),
}

/// A stable logical cut within the query plan. The initial continuation
/// supports a set operator at the root of the source tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntersectCut {
    Root,
    /// Per-seed continuation over validated source and shared sink operands.
    CallReachability,
}

impl IntersectCut {
    pub fn operator(self, plan: &CodeQueryPlan) -> SetOperator {
        let CodeQueryPlanSource::Set { op, .. } = &plan.source else {
            panic!("prefix cut requires a set source");
        };
        *op
    }

    /// Operand plans in whole-run branch order. The caller must preserve this
    /// order when it assembles the continuation's typed operand products.
    pub fn operands(self, plan: &CodeQueryPlan) -> &[CodeQueryPlan] {
        match (self, &plan.source) {
            (
                Self::Root,
                CodeQueryPlanSource::Set {
                    op: SetOperator::Intersect | SetOperator::Union | SetOperator::Except,
                    branches,
                },
            ) => branches,
            _ => panic!("prefix cut must name a set source"),
        }
    }
}

/// Why query-unit slicing widened: plan eligibility, typestate selector
/// eligibility, or a merged execution limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanWidenDetail {
    Intersect,
    JoinSource,
    CrossDomainSource,
    DecoratorBindings,
    RegistrationDependentStep,
    FilePublicationSource,
    UnionNonProjectSuffix,
    UnionMixedComparatorFamilies,
    UnionAbsentMemberLeaf,
    UnionNestedSet,
    ExceptNonLeafMinuend,
    ExceptNonSeedBranch,
    ExceptRowsLeaveSeedFile,
    ExceptNonFileKeyedRows,
    ExceptNonLocalSuffix,
    DivisorOverflow,
    ClassSetWorkspacePreparation,
    AbsentMemberWorkspacePreparation,
    TypestateSetSource,
    MergedLimit(crate::structural::search::MergedLimit),
}

impl PlanWidenDetail {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::Intersect => "intersect",
            Self::JoinSource => "join_source",
            Self::CrossDomainSource => "cross_domain_source",
            Self::DecoratorBindings => "decorator_bindings",
            Self::RegistrationDependentStep => "registration_dependent_step",
            Self::FilePublicationSource => "file_publication_source",
            Self::UnionNonProjectSuffix => "union_non_project_suffix",
            Self::UnionMixedComparatorFamilies => "union_mixed_comparator_families",
            Self::UnionAbsentMemberLeaf => "union_absent_member_leaf",
            Self::UnionNestedSet => "union_nested_set",
            Self::ExceptNonLeafMinuend => "except_non_leaf_minuend",
            Self::ExceptNonSeedBranch => "except_non_seed_branch",
            Self::ExceptRowsLeaveSeedFile => "except_rows_leave_seed_file",
            Self::ExceptNonFileKeyedRows => "except_non_file_keyed_rows",
            Self::ExceptNonLocalSuffix => "except_non_local_suffix",
            Self::DivisorOverflow => "divisor_overflow",
            Self::ClassSetWorkspacePreparation => "class_set_workspace_preparation",
            Self::AbsentMemberWorkspacePreparation => "absent_member_workspace_preparation",
            Self::TypestateSetSource => "typestate_set_source",
            Self::MergedLimit(limit) => limit.stable_label(),
        }
    }
}

impl serde::Serialize for PlanWidenDetail {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.stable_label())
    }
}

/// Whether a difference key identifies the row's own file. Keep in sync
/// with the file extraction in structural::search::except_key_file.
pub fn except_key_names_its_file(kind: QueryValueKind) -> bool {
    matches!(
        kind,
        QueryValueKind::StructuralMatch
            | QueryValueKind::Declaration
            | QueryValueKind::Occurrence
            | QueryValueKind::Binding
            | QueryValueKind::CallSite
            | QueryValueKind::File
            | QueryValueKind::PythonRuleFact
            | QueryValueKind::BranchRelation
            | QueryValueKind::FailureHandlerState
            | QueryValueKind::AssignmentRelation
            | QueryValueKind::LoopRelation
            | QueryValueKind::CallShape
            | QueryValueKind::CallArgumentGroup
            | QueryValueKind::CallArgument
            | QueryValueKind::CallBinding
            | QueryValueKind::CallEffect
            | QueryValueKind::LiteralOccurrence
    )
}

impl PlanPartitioning {
    /// Identify the first supported cross-seed cut without admitting the
    /// query to the existing per-seed row merge. Each operand must itself
    /// be seed partitionable; a registration-dependent or nested cross-seed
    /// operand still requires whole execution.
    pub fn classify_for_prefix(plan: &CodeQueryPlan) -> Self {
        if plan_contains_join(plan) {
            return Self::Whole(PlanWidenDetail::JoinSource);
        }
        if let CodeQueryPlanSource::Set {
            op: op @ (SetOperator::Intersect | SetOperator::Union | SetOperator::Except),
            branches,
        } = &plan.source
            && branches
                .iter()
                .all(|branch| Self::classify(branch).is_by_seed())
            && branches.iter().all(Self::supports_intersect_prefix)
            && (matches!(op, SetOperator::Intersect)
                || branches.iter().all(|branch| {
                    matches!(
                        branch.value_kind(),
                        QueryValueKind::Declaration | QueryValueKind::Occurrence
                    )
                }))
            && plan.steps.iter().all(|step| {
                step.op() != QueryStepOp::DecoratorBindings
                    && !step.op().is_registration_dependent()
            })
        {
            return Self::Prefix {
                cut: IntersectCut::Root,
            };
        }
        Self::classify(plan)
    }

    fn supports_intersect_prefix(plan: &CodeQueryPlan) -> bool {
        let mut pending = vec![plan];
        while let Some(current) = pending.pop() {
            if !current.steps.iter().all(|step| {
                matches!(
                    step.op(),
                    QueryStepOp::Filter
                        | QueryStepOp::EnclosingDecl
                        | QueryStepOp::DispatchTargets
                        | QueryStepOp::Callers
                        | QueryStepOp::OccurrencesIn
                        | QueryStepOp::BindingOf
                        | QueryStepOp::BindingOccurrence
                )
            }) {
                return false;
            }
            match &current.source {
                CodeQueryPlanSource::Seed(seed)
                    if seed.positive_capture_names().is_empty()
                        && seed.inside.is_none()
                        && seed.inside_decl.is_none()
                        && seed.inside_iteration.is_none()
                        && seed.not_inside.is_none() => {}
                CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    branches,
                } => pending.extend(branches),
                _ => return false,
            }
        }
        matches!(
            plan.value_kind(),
            QueryValueKind::StructuralMatch
                | QueryValueKind::Declaration
                | QueryValueKind::Occurrence
        )
    }

    /// Classify `plan` from its source kind and its steps.
    ///
    /// Set plans are `Whole` unless they are eligible unions or file-local
    /// excepts. Their leaves must be seed-partitionable with one comparator
    /// family. A suffix that observes
    /// merged rows runs through the shared set executor in each seed file, so
    /// filters see the first representative after evidence merging. Every row
    /// in that shape must stay in its seed file, preventing cross-unit keys.
    /// The remaining shapes are `Whole`:
    ///
    /// - An intersect source, an except that [`Self::classify_except`] does not
    ///   accept, or a union with a non-distributive suffix. Those operators
    ///   consume cross-seed membership or a deduplicated set of branch rows, so
    ///   their result cannot be reconstructed from independent seed rows.
    ///   A union with an `absent_member` step is also whole because its root
    ///   evidence payload is merged by representative selection rather than by
    ///   traces alone. Eligible unions handle their fair-budget retry boundary
    ///   in the merged unit cap proof below.
    /// - A `decorator_bindings` step. Its rows carry
    ///   `DetailedCodeQueryDecoratedParameterEvidence`, runtime-only semantic
    ///   identity that is deliberately outside the serializable row model, so a
    ///   unit product cannot carry it.
    /// - A cross-domain source (`correlate`, `require_both`). A correlation
    ///   pairs rows from different files and a satisfaction check reads both
    ///   whole inputs, so neither result is a concatenation of per-seed rows.
    /// - A registration-dependent step ([`QueryStepOp::is_registration_dependent`]).
    ///   Those steps read the interprocedural graph and the summary repository
    ///   through funnels that record no read key today, so a per-seed unit over
    ///   one would carry a read set that names none of what decided its rows and
    ///   would be reused whenever the files it did name held still.
    ///
    /// Everything else is `BySeed`, including derived-value steps (whose answer
    /// is a whole-workspace relation the unit's read set records) and batched
    /// steps (whose only reordering is a stable sort by artifact file over
    /// seed-major input).
    pub fn classify(plan: &CodeQueryPlan) -> Self {
        if plan_contains_join(plan) {
            return Self::Whole(PlanWidenDetail::JoinSource);
        }
        match &plan.source {
            CodeQueryPlanSource::Set {
                op: SetOperator::Intersect,
                ..
            } => Self::Whole(PlanWidenDetail::Intersect),
            CodeQueryPlanSource::Set {
                op: SetOperator::Except,
                ..
            } => match Self::classify_except_with_detail(plan) {
                Ok(_) => Self::BySeedExcept,
                Err(detail) => Self::Whole(detail),
            },
            CodeQueryPlanSource::Set { .. } => match Self::classify_union_with_detail(plan) {
                Ok(_) => Self::BySeedUnion,
                Err(PlanWidenDetail::UnionNestedSet) => {
                    match Self::classify_file_local_set_tree(plan) {
                        Ok(_) => Self::BySeedSetUnion,
                        Err(detail) => Self::Whole(detail),
                    }
                }
                Err(detail) => Self::Whole(detail),
            },
            _ => Self::classify_leaf(plan),
        }
    }

    /// Whether one file's rows of `plan` are the rows of `plan` executed with
    /// its seed enumeration narrowed to that file, for a consumer that reads
    /// one file's rows at a time and merges nothing across files: the taint
    /// composition's frontier, which binds the endpoints of one blob.
    ///
    /// This differs from [`Self::classify`] on purpose. A unit's per-seed
    /// rows must preserve each key's representative, evidence and cross-seed
    /// membership, while a per-file consumer only needs that file's rows. A
    /// consumer of one file needs only that file's rows. A set-difference key
    /// that names the row's file (structural matches, occurrences, bindings,
    /// files: `PipelineKey` in `structural/search/mod.rs`; Python rule facts,
    /// whose ids fold the row file's path) makes `A except B`
    /// restricted to one file the difference of `A` and `B` restricted to that
    /// file, so the narrowed execution answers it when both branches do.
    /// Every other plan answers it exactly when [`Self::classify`] slices it.
    /// The reading that a by-seed plan's rows of one file are the rows of
    /// that file's seeds is the one the frontier already takes for a plan
    /// without sets.
    /// It holds only while each row lies in the file of the seed that
    /// produced it, so a plan with a step that can move its rows out
    /// of the seed file ([`QueryStepOp::rows_may_leave_seed_file`]) in any branch is not
    /// restricted: the consumer evaluates it once over the workspace and
    /// indexes the rows by where they lie.
    pub fn restricts_to_seed_file(plan: &CodeQueryPlan) -> bool {
        let mut pending = vec![plan];
        while let Some(current) = pending.pop() {
            // A step whose rows can lie in another file than their seed's
            // makes file F's rows not the rows of F's seeds, so the narrowed
            // execution of F answers a different question.
            if current
                .steps
                .iter()
                .any(|step| step.op().rows_may_leave_seed_file())
            {
                return false;
            }
            match &current.source {
                CodeQueryPlanSource::Set {
                    op: SetOperator::Except,
                    branches,
                } => {
                    let row_local_suffix = current.steps.iter().all(|step| {
                        matches!(step.op(), QueryStepOp::Filter | QueryStepOp::Project)
                    });
                    let file_keyed = matches!(
                        branches
                            .first()
                            .expect("a set operation has branches")
                            .value_kind(),
                        QueryValueKind::StructuralMatch
                            | QueryValueKind::Declaration
                            | QueryValueKind::Occurrence
                            | QueryValueKind::Binding
                            | QueryValueKind::File
                            | QueryValueKind::PythonRuleFact
                    );
                    if !(row_local_suffix && file_keyed) {
                        return false;
                    }
                    pending.extend(branches);
                }
                _ => {
                    if !Self::classify(current).is_by_seed() {
                        return false;
                    }
                    pending.extend(current.source.child_plans());
                }
            }
        }
        true
    }

    /// Whether this plan may be executed one seed file at a time.
    pub const fn is_by_seed(self) -> bool {
        matches!(
            self,
            Self::BySeed | Self::BySeedUnion | Self::BySeedSetUnion | Self::BySeedExcept
        )
    }

    /// Whether this plan is an eligible all-union composition.
    pub const fn is_seed_union(self) -> bool {
        matches!(self, Self::BySeedUnion)
    }

    /// A suffix that observes the union's merged representative must execute
    /// after the set operation in each seed's shared executor.
    pub fn union_has_post_merge_suffix(plan: &CodeQueryPlan) -> bool {
        let mut pending = vec![plan];
        while let Some(current) = pending.pop() {
            if let CodeQueryPlanSource::Set { branches, .. } = &current.source {
                if current
                    .steps
                    .iter()
                    .any(|step| step.op() != QueryStepOp::Project)
                {
                    return true;
                }
                pending.extend(branches);
            }
        }
        false
    }

    fn classify_leaf(plan: &CodeQueryPlan) -> Self {
        if plan
            .steps
            .iter()
            .any(|step| matches!(step, QueryStep::FileTargetOwnershipOf))
        {
            return Self::Whole(PlanWidenDetail::CrossDomainSource);
        }
        if plan_contains_join(plan) {
            return Self::Whole(PlanWidenDetail::JoinSource);
        }
        if let CodeQueryPlanSource::CallReachability(relation) = &plan.source {
            if plan.steps.iter().any(|step| {
                step.op() == QueryStepOp::DecoratorBindings || step.op().is_registration_dependent()
            }) {
                return Self::Whole(PlanWidenDetail::RegistrationDependentStep);
            }
            return match Self::classify(&relation.sources) {
                Self::Whole(detail) => Self::Whole(detail),
                _ => Self::BySeed,
            };
        }
        if plan.source.uses_only_file_facts()
            || matches!(
                &plan.source,
                CodeQueryPlanSource::Correlate(_) | CodeQueryPlanSource::RequireBoth(_)
            )
            || plan.steps.iter().any(|step| {
                step.op() == QueryStepOp::DecoratorBindings || step.op().is_registration_dependent()
            })
        {
            Self::Whole(if plan.source.uses_only_file_facts() {
                PlanWidenDetail::FilePublicationSource
            } else if matches!(
                &plan.source,
                CodeQueryPlanSource::Correlate(_) | CodeQueryPlanSource::RequireBoth(_)
            ) {
                PlanWidenDetail::CrossDomainSource
            } else if plan
                .steps
                .iter()
                .any(|step| step.op() == QueryStepOp::DecoratorBindings)
            {
                PlanWidenDetail::DecoratorBindings
            } else {
                PlanWidenDetail::RegistrationDependentStep
            })
        } else {
            Self::BySeed
        }
    }

    /// Whether rows of `kind`, entering a union merge or produced by its
    /// post-merge suffix, can be computed one seed file at a time.
    ///
    /// A seed-union unit runs the whole set plan, merge and suffix included,
    /// under its seed file's scope, so within one file it merges the branches
    /// in the whole run's branch order and every first-writer field the
    /// suffix reads has the same writer. That restriction answers the whole
    /// run's question only when each suffix row lies in its seed's file (the
    /// caller rejects steps that may move rows) and its pipeline key names
    /// that file, so no two seed units can produce one key. These keys do:
    ///
    /// - StructuralMatch: `ProjectFile` and node; BranchRelation and
    ///   FailureHandlerState: ids prefixed with the seed's path.
    /// - Declaration: the `CodeUnit` (with its source file) and range.
    /// - Occurrence: `OccurrenceKey::file`; Binding: `BindingKey::file`.
    /// - CallSite: the `CallSite`, whose `file` is part of its equality.
    /// - PythonRuleFact: the row id, a digest that folds the row file's
    ///   relative path (`python_rule_facts.rs`, the one row constructor).
    ///
    /// File-keyed call facts are listed below: their `PipelineKey` includes
    /// `ProjectFile`, even when the fact id itself is content-derived.
    fn post_merge_key_names_its_file(kind: QueryValueKind) -> bool {
        matches!(
            kind,
            QueryValueKind::StructuralMatch
                | QueryValueKind::BranchRelation
                | QueryValueKind::FailureHandlerState
                | QueryValueKind::Declaration
                | QueryValueKind::Occurrence
                | QueryValueKind::Binding
                | QueryValueKind::CallSite
                | QueryValueKind::CallShape
                | QueryValueKind::CallArgumentGroup
                | QueryValueKind::CallArgument
                | QueryValueKind::CallBinding
                | QueryValueKind::CallEffect
                | QueryValueKind::LiteralOccurrence
                | QueryValueKind::PythonRuleFact
        )
    }

    /// Validate the restricted union shape and return its checked fair-share
    /// divisor. A set suffix that observes merged rows must be row-local, and
    /// every row must stay in its seed file so identities cannot cross units.
    pub fn classify_union(plan: &CodeQueryPlan) -> Option<usize> {
        Self::classify_union_with_detail(plan).ok()
    }

    fn classify_union_with_detail(plan: &CodeQueryPlan) -> Result<usize, PlanWidenDetail> {
        Self::classify_union_with_options(plan, true)
    }

    /// Resident selected-root execution runs the complete union once over
    /// `CodeQueryExecutionScope::for_seed_files(S, U)`. It does not serialize
    /// and merge per-seed units, so traceless `Bindings` and `Occurrences`
    /// leaves retain branch order and file-keyed row isolation. This relaxed
    /// trace requirement is sound only for that single-shot execution; normal
    /// per-seed unit classification must keep requiring traced seed leaves.
    pub fn is_resident_selected_roots_union(plan: &CodeQueryPlan) -> bool {
        !plan_contains_join(plan)
            && matches!(
                &plan.source,
                CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    ..
                }
            )
            && Self::classify_union_with_options(plan, false).is_ok()
    }

    /// Prove that a prepared relational binding enumerates positive rows and
    /// that their presence and values depend only on their own source file.
    /// Check the final plan, including any appended field projections.
    pub fn is_strictly_value_local_binding(plan: &CodeQueryPlan) -> bool {
        use crate::structural::search::{seed_is_value_local, step_is_value_local};

        let mut pending = vec![plan];
        while let Some(node) = pending.pop() {
            match &node.source {
                CodeQueryPlanSource::Seed(seed)
                    if !matches!(Self::classify_leaf(node), Self::Whole(_))
                        && seed_is_value_local(seed)
                        && !seed.constrains_body_state()
                        && seed_features_have_adapter_support(seed) => {}
                CodeQueryPlanSource::Bindings(filter)
                    if !matches!(Self::classify_leaf(node), Self::Whole(_))
                        && !filter.languages.is_empty()
                        && filter
                            .languages
                            .iter()
                            .copied()
                            .all(supports_lexical_bindings) => {}
                CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    branches,
                } if !branches.is_empty() => pending.extend(branches),
                _ => return false,
            }

            if !node.steps.iter().all(|step| {
                let op = step.op();
                op.shape() == QueryStepShape::RowLocal
                    && !op.rows_may_leave_seed_file()
                    && !op.is_registration_dependent()
                    && op != QueryStepOp::DecoratorBindings
                    && op != QueryStepOp::AbsentMember
                    && step_is_value_local(step, || plan_code_languages(node))
            }) || !exclusion_steps_have_adapter_support(node)
            {
                return false;
            }
        }
        true
    }

    /// Admit positive binding rows whose findings stay in their seed file.
    /// Their proof may read workspace data, so this is a separate admission
    /// path from strict value locality. Each row must stay local to its file,
    /// no step may move rows across files, and every diagnostic must either
    /// name the affected row/file or be independent of the seeded row set.
    /// Plan-wide invalid-plan guards are excluded at admission using the same
    /// loaded identity state as execution.
    pub fn is_presence_only_row_local_binding(plan: &CodeQueryPlan) -> bool {
        Self::presence_only_row_local_binding_with(plan, |_, _| false, |_| false)
    }

    /// Selected roots retain the whole workspace for dependency reads.
    pub fn is_selected_roots_presence_only_row_local_binding(plan: &CodeQueryPlan) -> bool {
        Self::presence_only_row_local_binding_with(
            plan,
            |node, index| {
                selected_roots_presence_step_rule(&node.steps[index])
                    .is_some_and(|rule| rule.required_prev.is_none_or(|check| check(node, index)))
            },
            |op| matches!(op, SetOperator::Intersect),
        )
    }

    fn presence_only_row_local_binding_with(
        plan: &CodeQueryPlan,
        additional_step: impl Fn(&CodeQueryPlan, usize) -> bool,
        additional_set: impl Fn(&SetOperator) -> bool,
    ) -> bool {
        use crate::structural::search::{seed_is_value_local, step_is_value_local};

        let mut pending = vec![plan];
        while let Some(node) = pending.pop() {
            match &node.source {
                CodeQueryPlanSource::Seed(seed)
                    if seed_is_value_local(seed)
                        && !seed.constrains_body_state()
                        && seed_features_have_adapter_support(seed) => {}
                CodeQueryPlanSource::Bindings(seed)
                    if !seed.languages.is_empty()
                        && seed
                            .languages
                            .iter()
                            .copied()
                            .all(supports_lexical_bindings) => {}
                CodeQueryPlanSource::Set { op, branches }
                    if !branches.is_empty()
                        && (*op == SetOperator::Union || additional_set(op)) =>
                {
                    pending.extend(branches)
                }
                _ => return false,
            }

            if !node.steps.iter().enumerate().all(|(index, step)| {
                let op = step.op();
                let selected_batched = selected_roots_presence_step_rule(step)
                    .is_some_and(|rule| rule.allows_batched)
                    && additional_step(node, index);
                (op.shape() == QueryStepShape::RowLocal || selected_batched)
                    && !op.rows_may_leave_seed_file()
                    && !op.is_registration_dependent()
                    && !matches!(
                        step,
                        QueryStep::CallArgument(CallArgumentSelector::FormalAnnotationType(_))
                    )
                    && !matches!(step, QueryStep::ResolvedCall(filter) if !filter.identities_are_resolved())
                    && (matches!(
                        step,
                        QueryStep::ProcedureOf
                            | QueryStep::LoopRelations
                            | QueryStep::BranchRelations(_)
                            | QueryStep::AssignmentRelations(_)
                            | QueryStep::FailureHandlerState
                            | QueryStep::CallShape
                            | QueryStep::CallBindings
                            | QueryStep::ResolvedCall(_)
                            | QueryStep::CallArgument(
                                CallArgumentSelector::FormalName(_)
                                    | CallArgumentSelector::FormalIndex(_)
                            )
                    ) || additional_step(node, index) || step_is_value_local(step, || plan_code_languages(node)))
            }) || !exclusion_steps_have_adapter_support(node)
            {
                return false;
            }
        }
        true
    }

    /// A single-shot selected-root set tree whose rows and withheld gaps stay
    /// isolated to the source file throughout evaluation.
    pub fn is_resident_selected_roots_file_local(plan: &CodeQueryPlan) -> bool {
        if plan_contains_join(plan) {
            return false;
        }
        fn visit(
            node: &CodeQueryPlan,
            in_exclusion: bool,
            parent_can_host_per_file_except: bool,
        ) -> bool {
            let all_steps_preserve_withheld =
                crate::structural::search::plan_steps_preserve_file(node);
            let all_steps_row_local = node.steps.iter().all(|step| {
                let op = step.op();
                op.shape() == QueryStepShape::RowLocal
                    && !op.rows_may_leave_seed_file()
                    && !op.is_registration_dependent()
                    && op != QueryStepOp::DecoratorBindings
                    && op != QueryStepOp::AbsentMember
            });
            if !all_steps_row_local
                || (in_exclusion
                    && (!all_steps_preserve_withheld
                        || !exclusion_steps_have_adapter_support(node)))
            {
                return false;
            }

            // Match plan_refused_source_gaps: local_suffix stays true through
            // file-preserving steps across Union, Intersect, and Except
            // minuends; nested Except/Intersect inside an exclusion is rejected.
            let node_row_local_for_except =
                parent_can_host_per_file_except && all_steps_preserve_withheld;
            match &node.source {
                CodeQueryPlanSource::Set { op, branches } => {
                    if (in_exclusion && *op != SetOperator::Union)
                        || (*op == SetOperator::Except && !node_row_local_for_except)
                        || branches.iter().any(|branch| {
                            !branch
                                .value_kinds()
                                .into_iter()
                                .all(except_key_names_its_file)
                        })
                    {
                        return false;
                    }

                    // A mixed union only permits Filter and Project, which
                    // keep every branch's kind. The first kind is the typed
                    // input to each step, as it is during query validation.
                    let mut kind = branches[0].value_kind();
                    for step in &node.steps {
                        kind = step.output_kind(kind).expect("validated set step");
                        if !except_key_names_its_file(kind) {
                            return false;
                        }
                    }

                    branches.iter().enumerate().all(|(index, branch)| {
                        let child_in_exclusion =
                            in_exclusion || (*op == SetOperator::Except && index > 0);
                        visit(branch, child_in_exclusion, node_row_local_for_except)
                    })
                }
                CodeQueryPlanSource::Seed(seed) => {
                    !matches!(
                        PlanPartitioning::classify_leaf(node),
                        PlanPartitioning::Whole(_)
                    ) && (!in_exclusion
                        || (!seed.constrains_body_state()
                            && crate::structural::search::seed_is_value_local(seed)
                            && seed_features_have_adapter_support(seed)
                            && node
                                .value_kinds()
                                .into_iter()
                                .all(except_key_names_its_file)))
                }
                CodeQueryPlanSource::Bindings(filter) => {
                    !matches!(
                        PlanPartitioning::classify_leaf(node),
                        PlanPartitioning::Whole(_)
                    ) && (!in_exclusion
                        || (!filter.languages.is_empty()
                            && filter
                                .languages
                                .iter()
                                .copied()
                                .all(supports_lexical_bindings)
                            && node
                                .value_kinds()
                                .into_iter()
                                .all(except_key_names_its_file)))
                }
                CodeQueryPlanSource::Occurrences(_)
                | CodeQueryPlanSource::Scopes(_)
                | CodeQueryPlanSource::Paths(_)
                | CodeQueryPlanSource::GenerationSites(_)
                | CodeQueryPlanSource::Exports(_) => {
                    !in_exclusion
                        && !matches!(
                            PlanPartitioning::classify_leaf(node),
                            PlanPartitioning::Whole(_)
                        )
                }
                _ => false,
            }
        }

        visit(plan, false, true)
    }

    fn classify_union_with_options(
        plan: &CodeQueryPlan,
        require_traced_seed_leaves: bool,
    ) -> Result<usize, PlanWidenDetail> {
        let CodeQueryPlanSource::Set { .. } = &plan.source else {
            unreachable!("union classifier requires a set source");
        };

        let mut pending = vec![(plan, true)];
        let mut leaves = 0usize;
        let mut comparator = None;
        let post_merge_suffix = Self::union_has_post_merge_suffix(plan);
        // Reasons a post-merge suffix cannot slice that are checked only
        // after the walk, so a nested non-union set still reaches the
        // file-local set-tree classifier through `UnionNestedSet` first.
        let mut unsliceable_post_merge = false;
        while let Some((current, root)) = pending.pop() {
            match &current.source {
                CodeQueryPlanSource::Set { op, branches } => {
                    if *op != SetOperator::Union {
                        return Err(if root {
                            PlanWidenDetail::Intersect
                        } else {
                            PlanWidenDetail::UnionNestedSet
                        });
                    }
                    // The merge itself deduplicates the rows entering it, so
                    // their keys need the same file proof as the suffix's.
                    if post_merge_suffix
                        && branches
                            .iter()
                            .any(|branch| !Self::post_merge_key_names_its_file(branch.value_kind()))
                    {
                        unsliceable_post_merge = true;
                    }
                    let mut kind = branches
                        .first()
                        .expect("a set operation has branches")
                        .value_kind();
                    if current.steps.iter().any(|step| {
                        let op = step.op();
                        let Some(output) = step.output_kind(kind) else {
                            return true;
                        };
                        kind = output;
                        op.shape() != QueryStepShape::RowLocal
                            || (post_merge_suffix
                                && (op.rows_may_leave_seed_file()
                                    || op == QueryStepOp::AbsentMember
                                    || op == QueryStepOp::DecoratorBindings
                                    || op.is_registration_dependent()
                                    || !Self::post_merge_key_names_its_file(kind)))
                    }) {
                        return Err(PlanWidenDetail::UnionNonProjectSuffix);
                    }
                    pending.extend(branches.iter().rev().map(|branch| (branch, false)));
                }
                _ => {
                    if !require_traced_seed_leaves
                        && !matches!(
                            &current.source,
                            CodeQueryPlanSource::Seed(_)
                                | CodeQueryPlanSource::Occurrences(_)
                                | CodeQueryPlanSource::Scopes(_)
                                | CodeQueryPlanSource::Bindings(_)
                                | CodeQueryPlanSource::Paths(_)
                                | CodeQueryPlanSource::GenerationSites(_)
                                | CodeQueryPlanSource::Exports(_)
                        )
                    {
                        return Err(PlanWidenDetail::UnionNonProjectSuffix);
                    }
                    if current
                        .steps
                        .iter()
                        .any(|step| step.op() == QueryStepOp::AbsentMember)
                    {
                        return Err(PlanWidenDetail::UnionAbsentMemberLeaf);
                    }
                    if let Self::Whole(detail) = Self::classify_leaf(current) {
                        return Err(detail);
                    }
                    if post_merge_suffix
                        && current.steps.iter().any(|step| {
                            // Keep projected branch payloads on the original
                            // path until their native-field collision contract
                            // is covered by the new unit codec (#5310).
                            step.op().rows_may_leave_seed_file()
                                || step.op() == QueryStepOp::Project
                        })
                    {
                        return Err(PlanWidenDetail::UnionNonProjectSuffix);
                    }
                    // A post-merge unit orders its rows by each row's first
                    // provenance trace, and traces start only at structural
                    // seeds: a bindings or occurrences leaf yields traceless
                    // rows that the unit merge cannot place.
                    if post_merge_suffix
                        && require_traced_seed_leaves
                        && !matches!(&current.source, CodeQueryPlanSource::Seed(_))
                    {
                        unsliceable_post_merge = true;
                    }
                    let leaf_comparator = matches!(&current.source, CodeQueryPlanSource::Seed(_));
                    if comparator.is_some_and(|known| known != leaf_comparator) {
                        return Err(PlanWidenDetail::UnionMixedComparatorFamilies);
                    }
                    comparator = Some(leaf_comparator);
                    leaves = leaves
                        .checked_add(1)
                        .ok_or(PlanWidenDetail::DivisorOverflow)?;
                }
            }
        }
        assert_ne!(leaves, 0, "a parsed set source has at least one leaf");
        if unsliceable_post_merge || !plan.call_site_union_leaf_projections_agree() {
            return Err(PlanWidenDetail::UnionNonProjectSuffix);
        }
        Self::fair_share_divisor(plan).ok_or(PlanWidenDetail::DivisorOverflow)
    }

    fn classify_except_with_detail(plan: &CodeQueryPlan) -> Result<usize, PlanWidenDetail> {
        let Some(minuend) = Self::except_minuend_leaf(plan) else {
            unreachable!("except classifier requires an except source");
        };
        if matches!(&minuend.source, CodeQueryPlanSource::Set { .. }) {
            if !matches!(
                &minuend.source,
                CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    ..
                }
            ) {
                return Err(PlanWidenDetail::ExceptNonLeafMinuend);
            }
            return Self::classify_file_local_set_tree(plan);
        }
        if let Self::Whole(detail) = Self::classify_leaf(minuend) {
            return Err(detail);
        }
        let mut pending = vec![plan];
        while let Some(current) = pending.pop() {
            if current
                .steps
                .iter()
                .any(|step| step.op().rows_may_leave_seed_file())
            {
                return Err(PlanWidenDetail::ExceptRowsLeaveSeedFile);
            }
            if let CodeQueryPlanSource::Set {
                op: SetOperator::Except,
                branches,
            } = &current.source
            {
                if current
                    .steps
                    .iter()
                    .any(|step| !matches!(step.op(), QueryStepOp::Filter | QueryStepOp::Project))
                {
                    return Err(PlanWidenDetail::ExceptNonLocalSuffix);
                }
                let file_keyed = matches!(
                    branches
                        .first()
                        .expect("a set operation has branches")
                        .value_kind(),
                    QueryValueKind::StructuralMatch
                        | QueryValueKind::Declaration
                        | QueryValueKind::Occurrence
                        | QueryValueKind::Binding
                        | QueryValueKind::File
                        | QueryValueKind::PythonRuleFact
                );
                if !file_keyed {
                    return Err(PlanWidenDetail::ExceptNonFileKeyedRows);
                }
                pending.extend(branches);
            } else {
                if !Self::classify(current).is_by_seed() {
                    return Err(PlanWidenDetail::ExceptNonSeedBranch);
                }
                pending.extend(current.source.child_plans());
            }
        }
        Self::fair_share_divisor(plan).ok_or(PlanWidenDetail::DivisorOverflow)
    }

    /// A union minuend is distributive over seed files only when every value
    /// retained or tested by a set operation carries its producing file. An
    /// intersect minuend stays Whole: its complete empty operand can skip
    /// later branches in one seed while the whole run evaluates them. Run
    /// the original tree in each file: moving a suffix to a branch would
    /// change which duplicate supplies the payload (#5310).
    fn classify_file_local_set_tree(plan: &CodeQueryPlan) -> Result<usize, PlanWidenDetail> {
        let file_keyed = |kind| {
            matches!(
                kind,
                QueryValueKind::StructuralMatch
                    | QueryValueKind::Declaration
                    | QueryValueKind::Occurrence
                    | QueryValueKind::Binding
                    | QueryValueKind::File
                    | QueryValueKind::PythonRuleFact
            )
        };
        let root_is_union = matches!(
            plan.source,
            CodeQueryPlanSource::Set {
                op: SetOperator::Union,
                ..
            }
        );
        let mut pending = vec![plan];
        let mut comparator = None;
        while let Some(current) = pending.pop() {
            if current
                .steps
                .iter()
                .any(|step| step.op().rows_may_leave_seed_file())
            {
                return Err(PlanWidenDetail::ExceptRowsLeaveSeedFile);
            }
            match &current.source {
                CodeQueryPlanSource::Set {
                    op: SetOperator::Intersect,
                    ..
                } => return Err(PlanWidenDetail::ExceptNonLeafMinuend),
                CodeQueryPlanSource::Set { op, branches } => {
                    let kind = branches[0].value_kind();
                    // This is the actual set-difference key family, including
                    // Binding's separate difference key. The unit codec's
                    // corresponding keys also contain the file (or a
                    // file-derived id for declarations and Python facts).
                    if !file_keyed(kind)
                        || branches.iter().any(|branch| branch.value_kind() != kind)
                    {
                        return Err(PlanWidenDetail::ExceptNonFileKeyedRows);
                    }
                    // These suffixes retain both set and row identities.
                    // ResolvedValue retains the selected structural row and
                    // is admitted only for a mixed root union; the 3a root
                    // except keeps its narrower suffix contract.
                    if current.steps.iter().any(|step| match op {
                        SetOperator::Union => {
                            if root_is_union {
                                step.op() != QueryStepOp::Project
                            } else {
                                step.op() != QueryStepOp::Filter
                            }
                        }
                        SetOperator::Except => {
                            step.op() != QueryStepOp::Filter
                                && !(root_is_union && step.op() == QueryStepOp::ResolvedValue)
                        }
                        SetOperator::Intersect => unreachable!(),
                    }) {
                        return Err(PlanWidenDetail::ExceptNonLocalSuffix);
                    }
                    let mut output = kind;
                    for step in &current.steps {
                        output = step.output_kind(output).expect("validated set step");
                        if !file_keyed(output) {
                            return Err(PlanWidenDetail::ExceptNonFileKeyedRows);
                        }
                    }
                    pending.extend(branches.iter().rev());
                }
                _ => {
                    if let Self::Whole(detail) = Self::classify_leaf(current) {
                        return Err(detail);
                    }
                    // No intermediate step may create a cross-file key, even
                    // if a later step returns to a file-keyed output.
                    let mut source = current.clone();
                    source.steps.clear();
                    let mut kind = source.value_kind();
                    if !file_keyed(kind) {
                        return Err(PlanWidenDetail::ExceptNonFileKeyedRows);
                    }
                    for step in &current.steps {
                        kind = step
                            .output_kind(kind)
                            .expect("a validated query has typed steps");
                        if !file_keyed(kind) {
                            return Err(PlanWidenDetail::ExceptNonFileKeyedRows);
                        }
                    }
                    if current.steps.iter().any(|step| {
                        step.op() == QueryStepOp::AbsentMember
                            || step.op() == QueryStepOp::DecoratorBindings
                            || step.op().is_registration_dependent()
                    }) {
                        return Err(PlanWidenDetail::ExceptNonSeedBranch);
                    }
                    let leaf_comparator = matches!(&current.source, CodeQueryPlanSource::Seed(_));
                    if comparator.is_some_and(|known| known != leaf_comparator) {
                        return Err(PlanWidenDetail::UnionMixedComparatorFamilies);
                    }
                    comparator = Some(leaf_comparator);
                }
            }
        }
        Self::fair_share_divisor(plan).ok_or(PlanWidenDetail::DivisorOverflow)
    }

    /// The plan whose rows an `except` keeps, following nested excepts through
    /// their minuends, or `None` when `plan` is not an except. Every except
    /// keeps its minuend's rows in its minuend's order, so this plan's seed
    /// family orders the whole difference.
    pub fn except_minuend_leaf(plan: &CodeQueryPlan) -> Option<&CodeQueryPlan> {
        let CodeQueryPlanSource::Set {
            op: SetOperator::Except,
            ..
        } = &plan.source
        else {
            return None;
        };
        let mut minuend = plan;
        while let CodeQueryPlanSource::Set {
            op: SetOperator::Except,
            branches,
        } = &minuend.source
        {
            minuend = branches.first().expect("a set operation has branches");
        }
        Some(minuend)
    }

    /// The largest product of branch counts along any path from `plan` to a
    /// non-set leaf.
    ///
    /// The executor gives each set branch a fair share of the cumulative
    /// limits left when it starts, so a branch nested under these sets can be
    /// cut at a `1/divisor` share of a lane. Merged units below that share
    /// prove no branch of the whole execution reached its own.
    pub fn fair_share_divisor(plan: &CodeQueryPlan) -> Option<usize> {
        let mut pending = vec![(plan, 1usize)];
        let mut maximum_divisor = 1usize;
        while let Some((current, divisor)) = pending.pop() {
            if let CodeQueryPlanSource::Set { branches, .. } = &current.source {
                let next_divisor = divisor.checked_mul(branches.len())?;
                maximum_divisor = maximum_divisor.max(next_divisor);
                pending.extend(branches.iter().map(|branch| (branch, next_divisor)));
            }
        }
        Some(maximum_divisor)
    }

    /// Return the non-set leaves and their full branch paths for an eligible
    /// union. For Project-only suffixes, the unit executor appends them to
    /// each descendant leaf in execution order. Other eligible unions use
    /// these leaves only to enumerate seed files and execute their full set
    /// plan per seed. Each tuple also
    /// carries the inherited suffix length: diagnostic selection must preserve
    /// the original leaf boundary even though those steps now execute locally.
    /// The traversal is
    /// iterative so query depth cannot consume the Rust call stack.
    pub fn union_leaf_plans(
        plan: &CodeQueryPlan,
    ) -> Option<Vec<(CodeQueryPlan, Vec<usize>, usize)>> {
        Self::classify_union(plan)?;
        let mut pending = vec![(plan, Vec::new(), Vec::new())];
        let mut leaves = Vec::new();
        while let Some((current, path, inherited_steps)) = pending.pop() {
            match &current.source {
                CodeQueryPlanSource::Set { branches, .. } => {
                    let mut suffix = current.steps.clone();
                    suffix.extend(inherited_steps);
                    for (index, branch) in branches.iter().enumerate().rev() {
                        let mut branch_path = path.clone();
                        branch_path.push(index);
                        pending.push((branch, branch_path, suffix.clone()));
                    }
                }
                _ => {
                    let mut leaf = current.clone();
                    let inherited_suffix_steps = inherited_steps.len();
                    leaf.steps.extend(inherited_steps);
                    leaves.push((leaf, path, inherited_suffix_steps));
                }
            }
        }
        assert!(
            !leaves.is_empty(),
            "an eligible union has at least one leaf"
        );
        Some(leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::ir::CodeQuery;
    use crate::query::schema::QueryStepShape;
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::{Value, json};

    fn plan(query: Value) -> CodeQueryPlan {
        CodeQuery::from_json(&query)
            .expect("query should parse")
            .plan
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15246: per-file relational coverage admits only audited positive binding queries"
    )]
    fn strict_value_local_binding_admits_audited_policy_queries() {
        for (operator, languages, seed) in [
            (
                "branch-relations :relation [redundant-boolean-return]",
                &[
                    "java",
                    "javascript",
                    "typescript",
                    "php",
                    "ruby",
                    "kotlin",
                    "scala",
                ][..],
                "if",
            ),
            (
                "procedure-of",
                &["java", "javascript", "typescript", "php", "ruby", "kotlin"][..],
                "callable",
            ),
            (
                "failure-handler-state",
                &[
                    "java",
                    "javascript",
                    "typescript",
                    "python",
                    "php",
                    "cpp",
                    "kotlin",
                    "scala",
                    "ruby",
                ][..],
                "catch",
            ),
        ] {
            for language in languages {
                let source = format!("({operator} (language {language} ({seed})))");
                let query = CodeQuery::from_sexp(&source)
                    .unwrap_or_else(|error| panic!("{source}: {error}"));
                assert!(
                    PlanPartitioning::is_strictly_value_local_binding(&query.plan),
                    "{source}"
                );
            }
        }

        let occurrences = "(occurrences-in :class reference :role value_reference (language python (identifier)))";
        for source in [
            format!("(filter :where ((role eq value_reference)) {occurrences})"),
            format!("(project :columns ((role occurrence_role)) {occurrences})"),
            format!("(binding-of {occurrences})"),
            format!("(binding-occurrence (binding-of {occurrences}))"),
            format!("(python-variable-of (binding-of {occurrences}))"),
            "(python-missing-self (language python (comparison)))".to_owned(),
        ] {
            let query =
                CodeQuery::from_sexp(&source).unwrap_or_else(|error| panic!("{source}: {error}"));
            assert!(
                PlanPartitioning::is_strictly_value_local_binding(&query.plan),
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15246: own-file row placement cannot certify locality of cross-file values"
    )]
    fn strict_value_local_binding_declines_unaudited_queries() {
        for (operator, languages, seed) in [
            (
                "procedure-of",
                &["c", "cpp", "rust", "go", "python", "csharp", "scala"][..],
                "callable",
            ),
            (
                "branch-relations :relation [redundant-boolean-return]",
                &["c", "cpp", "rust", "go", "python", "csharp"][..],
                "if",
            ),
        ] {
            for language in languages {
                let source = format!("({operator} (language {language} ({seed})))");
                let query = CodeQuery::from_sexp(&source)
                    .unwrap_or_else(|error| panic!("{source}: {error}"));
                assert!(
                    !PlanPartitioning::is_strictly_value_local_binding(&query.plan),
                    "{source}"
                );
            }
        }

        let cases = [
            (
                "default branch filter",
                "(branch-relations (language java (if)))",
            ),
            (
                "identical bodies",
                "(branch-relations :relation [identical-bodies] (language python (if)))",
            ),
            (
                "mixed branch filter",
                "(branch-relations :relation [redundant-boolean-return repeated-condition]
                   (language java (if)))",
            ),
            (
                "loops on a strictly local procedure",
                "(loop-relations (procedure-of (language java (callable))))",
            ),
            (
                "failed swap on a strictly local procedure",
                "(assignment-relations :relation [failed-swap]
                   (procedure-of (language java (callable))))",
            ),
            (
                "self-assignment on a strictly local procedure",
                "(assignment-relations :relation [self-assignment]
                   (procedure-of (language java (callable))))",
            ),
            (
                "C self-assignment with a dialect filter",
                "(assignment-relations
                   (filter :where ((dialect eq cpp-c)) (procedure-of (language cpp (callable)))))",
            ),
            (
                "mixed procedure languages",
                "(procedure-of (language java rust (callable)))",
            ),
            (
                "mixed redundant Boolean return languages",
                "(branch-relations :relation [redundant-boolean-return] (language java go (if)))",
            ),
            (
                "scope-of (unattributed scope derivation completeness)",
                "(scope-of (language cpp (function)))",
            ),
            (
                "bindings in scope",
                "(bindings-in (scope-of (language python (identifier))))",
            ),
            (
                "Rust failure handler",
                "(failure-handler-state (language rust (callable)))",
            ),
            (
                "Go failure handler",
                "(failure-handler-state (language go (callable)))",
            ),
            (
                "C# failure handler",
                "(failure-handler-state (language csharp (catch)))",
            ),
            (
                "unbounded failure handler",
                "(failure-handler-state (catch))",
            ),
            ("call shape", "(call-shape (language java (call)))"),
            (
                "call bindings",
                "(call-bindings (call-shape (language java (call))))",
            ),
            (
                "Rust pointer findings",
                "(rust-pointer-findings (procedure-of (language rust (function))))",
            ),
            (
                "except",
                r#"(language python (except (function) (function :name "helper")))"#,
            ),
            (
                "intersect",
                r#"(language python (intersect (function) (function :name "helper")))"#,
            ),
        ];
        for (name, source) in cases {
            let query = crate::query::CodeQuery::from_sexp(source)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                !PlanPartitioning::is_strictly_value_local_binding(&query.plan),
                "{name}"
            );
        }

        let source = "(occurrences-in :class reference :role value_reference
                        (language python (identifier)))";
        let query = crate::query::CodeQuery::from_sexp(source).expect("local occurrence query");
        assert!(PlanPartitioning::is_strictly_value_local_binding(
            &query.plan
        ));
        for step in [
            "(filter :where ((target_id is-not-null))",
            "(filter :where ((role eq (field target_kind)))",
            "(project :columns ((target_id target))",
        ] {
            let query = crate::query::CodeQuery::from_sexp(&format!("{step} {source})"))
                .unwrap_or_else(|error| panic!("{step}: {error}"));
            assert!(
                !PlanPartitioning::is_strictly_value_local_binding(&query.plan),
                "{step}"
            );
        }
    }

    #[test]
    #[hardwon("#15246: presence-only admission must cover the twelve authored binding shapes")]
    fn presence_only_row_local_accepts_target_policy_bindings() {
        let cases = [
            (
                "c-self-assignment",
                r#"(filter :where ((relation_kind eq self_assignment)
                            (storage_kind eq ordinary_local)
                            (verdict eq self_assignment)
                            (proof eq exact)
                            (coverage eq exhaustive))
              (language cpp
                (assignment-relations
                  (filter :where ((dialect eq cpp-c))
                    (procedure-of
                      (callable))))))"#,
            ),
            (
                "call-wrong-named-class-argument",
                r#"(filter :where ((reason eq unknown_keyword))
              (call-bindings
                (filter :where ((call_kind eq constructor))
                  (call-shape (language python (call))))))"#,
            ),
            (
                "catch-nullreferenceexception",
                r#"(filter :where ((caught_type eq "System.NullReferenceException"))
              (failure-handler-state
                (language csharp (catch))))"#,
            ),
            (
                "catch-of-all-exceptions",
                r#"(filter :where ((caught_type_relation eq system_exception)
                            (caught_type eq "System.Exception")
                            (has_filter eq false)
                            (rethrow_kind ne bare)
                            (rethrow_kind ne both)
                            (rethrow_kind ne unknown)
                            (proof eq exact)
                            (coverage eq exhaustive))
              (failure-handler-state
                (language csharp (catch))))"#,
            ),
            (
                "empty-failure-handler",
                r#"(filter :where ((verdict eq empty)
                            (proof eq exact)
                            (coverage eq exhaustive))
              (failure-handler-state
                (union
                  (language java javascript typescript python csharp php cpp kotlin scala ruby (catch))
                  (language rust go (callable)))))"#,
            ),
            (
                "failed-swap",
                r#"(filter :where ((relation_kind eq failed_swap)
                            (storage_kind eq ordinary_local)
                            (verdict eq failed_swap)
                            (proof eq exact)
                            (coverage eq exhaustive))
              (language java javascript typescript python csharp kotlin go rust scala php ruby cpp
                (assignment-relations :relation [failed-swap]
                  (procedure-of
                    (callable)))))"#,
            ),
            (
                "identical-conditional-branches",
                r#"(filter :where ((verdict eq proven))
              (branch-relations :relation [identical-bodies]
                (union
                  (language java (if))
                  (language javascript (if))
                  (language typescript (if))
                  (language python (if))
                  (language rust (if))
                  (language scala (if))
                  (language php (if))
                  (language ruby (if))
                  (language kotlin (if))
                  (language csharp (if))
                  (language go (if))
                  (language c (if))
                  (language cpp (if)))))"#,
            ),
            (
                "local-self-assignment",
                r#"(filter :where ((relation_kind eq self_assignment)
                            (storage_kind eq ordinary_local)
                            (verdict eq self_assignment)
                            (proof eq exact)
                            (coverage eq exhaustive))
              (language java javascript typescript python csharp kotlin go rust scala php ruby cpp
                (assignment-relations
                  (procedure-of
                    (callable)))))"#,
            ),
            (
                "loop-body-never-repeats",
                r#"(filter :where ((verdict eq proven))
              (language java javascript typescript python csharp kotlin go rust php scala ruby c cpp
                (loop-relations
                  (procedure-of
                    (callable)))))"#,
            ),
            (
                "redundant-boolean-branches",
                r#"(filter :where ((verdict eq proven))
              (branch-relations :relation [redundant-boolean-return]
                (union
                  (language java (if))
                  (language javascript (if))
                  (language typescript (if))
                  (language python (if))
                  (language rust (if))
                  (language scala (if))
                  (language php (if))
                  (language ruby (if))
                  (language csharp (if))
                  (language kotlin (if))
                  (language go (if))
                  (language c (if))
                  (language cpp (if)))))"#,
            ),
            (
                "repeated-branch-condition",
                r#"(filter :where ((verdict eq proven))
              (branch-relations :relation [repeated-condition]
                (union
                  (language java (if))
                  (language javascript (if))
                  (language typescript (if))
                  (language python (if))
                  (language rust (if))
                  (language scala (if))
                  (language php (if))
                  (language ruby (if))
                  (language kotlin (if))
                  (language csharp (if))
                  (language go (if))
                  (language c (if))
                  (language cpp (if)))))"#,
            ),
            (
                "rethrown-exception-variable",
                r#"(filter :where ((throw_relation eq caught_variable))
              (failure-handler-state
                (language csharp (throw))))"#,
            ),
        ];
        for (name, source) in cases {
            let query = crate::query::CodeQuery::from_sexp(source)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                PlanPartitioning::is_presence_only_row_local_binding(&query.plan),
                "{name}"
            );
        }
    }

    #[test]
    fn selected_roots_effect_predecessors_and_strict_families() {
        let nil = selected_roots_presence_step_rule(&QueryStep::NilnessOperations).unwrap();
        let accepts = nil.required_prev.unwrap();
        let mut before =
            crate::query::CodeQuery::from_sexp("(procedure-of (language go (callable)))")
                .unwrap()
                .plan;
        assert!(accepts(&before, 1));
        before.steps[0] = QueryStep::CallShape;
        assert!(!accepts(&before, 1));
        let failure = selected_roots_presence_step_rule(&QueryStep::ResultContractFailureUses(
            Default::default(),
        ))
        .unwrap();
        let accepts = failure.required_prev.unwrap();
        before.steps[0] = QueryStep::CallResultContracts;
        assert!(accepts(&before, 1));
        before.steps[0] = QueryStep::CallShape;
        assert!(!accepts(&before, 1));
        let mut malformed = crate::query::CodeQuery::from_sexp(
            "(nilness-operations (procedure-of (language go (callable))))",
        )
        .unwrap();
        assert!(
            PlanPartitioning::is_selected_roots_presence_only_row_local_binding(&malformed.plan)
        );
        malformed.plan.steps.remove(0);
        assert!(
            !PlanPartitioning::is_selected_roots_presence_only_row_local_binding(&malformed.plan)
        );
        assert!(!PlanPartitioning::is_presence_only_row_local_binding(
            &malformed.plan
        ));
        let go = crate::query::CodeQuery::from_sexp("(language go (callable))").unwrap();
        assert_eq!(
            strict_plan_code_language_families(&go.plan),
            Some([DiagnosticLanguageFamily::Go].into_iter().collect())
        );
        let mut unscoped = go.clone();
        let CodeQueryPlanSource::Seed(seed) = &mut unscoped.plan.source else {
            panic!("seed");
        };
        seed.languages.clear();
        assert!(strict_plan_code_language_families(&unscoped.plan).is_none());
        let CodeQueryPlanSource::Seed(seed) = &mut unscoped.plan.source else {
            unreachable!()
        };
        seed.languages.push(Language::None);
        assert!(strict_plan_code_language_families(&unscoped.plan).is_none());
    }

    #[test]
    fn selected_control_relation_requires_procedure_on_every_set_branch() {
        let query = |op: &str, second: &str| {
            CodeQuery::from_sexp(&format!(
                "(control-relations ({} (procedure-of (language javascript (call))) {}))",
                op, second
            ))
            .unwrap()
            .plan
        };
        let proc = "(procedure-of (language javascript (call)))";
        for op in ["union", "intersect"] {
            let plan = query(op, proc);
            assert!(PlanPartitioning::is_selected_roots_presence_only_row_local_binding(&plan));
            assert!(!PlanPartitioning::is_presence_only_row_local_binding(&plan));
            let mut mixed = plan.clone();
            let CodeQueryPlanSource::Set { branches, .. } = &mut mixed.source else {
                panic!("set");
            };
            branches[1].steps.clear();
            assert!(!control_relation_has_procedure_input(&mixed, 0));
        }
        assert!(!control_relation_has_procedure_input(
            &query("except", proc),
            0
        ));
        let mut empty = query("intersect", proc);
        let CodeQueryPlanSource::Set { branches, .. } = &mut empty.source else {
            panic!("set");
        };
        branches.clear();
        assert!(!control_relation_has_procedure_input(&empty, 0));
    }

    #[test]
    #[hardwon("#15246: Option III cannot admit cross-file, negative, or batched binding rows")]
    fn presence_only_row_local_declines_nonlocal_bindings() {
        let cases = [
            (
                "batched result-contract failure uses",
                r#"(result-contract-failure-uses :provenance [condition-result] :consumer [return]
                    (call-result-contracts (call-shape (call :callee "Open"))))"#,
            ),
            (
                "derived Rust pointer findings",
                "(rust-pointer-findings (procedure-of (language rust (function))))",
            ),
            (
                "call reachability",
                "(call-reachability :sources (language rust (function)) :sinks (language rust (call)))",
            ),
            (
                "callees",
                "(callees :depth 1 (enclosing-decl (language rust (function))))",
            ),
            (
                "inbound references",
                "(references-of (enclosing-decl (language python (function))))",
            ),
            (
                "except",
                r#"(language python (except (function) (function :name "helper")))"#,
            ),
            (
                "intersect",
                r#"(language python (intersect (function) (function :name "helper")))"#,
            ),
            (
                "occurrence target filter",
                "(filter :where ((target_id is-not-null))
                    (occurrences-in :class reference :role value_reference
                        (language python (identifier))))",
            ),
            (
                "occurrence target projection",
                "(project :columns ((target_id target))
                    (occurrences-in :class reference :role value_reference
                        (language python (identifier))))",
            ),
        ];
        for (name, source) in cases {
            let query = crate::query::CodeQuery::from_sexp(source)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                !PlanPartitioning::is_presence_only_row_local_binding(&query.plan),
                "{name}"
            );
        }
    }

    #[test]
    #[hardwon("#21011: ownership evaluation must not truncate the workspace by selected roots")]
    fn file_target_ownership_requires_whole_partition() {
        let query = crate::query::CodeQuery::from_sexp(
            "(file-target-ownership-of (file-of (language php (call))))",
        )
        .unwrap();
        assert!(matches!(
            PlanPartitioning::classify(&query.plan),
            PlanPartitioning::Whole(_)
        ));
        assert!(!PlanPartitioning::is_resident_selected_roots_file_local(
            &query.plan
        ));
    }

    #[test]
    #[hardwon("#15246: any unbounded code leaf makes the family's binding domain unbounded")]
    fn covered_language_families_collapse_related_languages() {
        let families = |source| {
            let query = crate::query::CodeQuery::from_sexp(source).expect("valid query");
            plan_covered_language_families(&query.plan)
        };
        assert_eq!(
            families(
                "(union (language java kotlin scala (call)) (language javascript typescript (call)))"
            ),
            Some(
                [
                    DiagnosticLanguageFamily::Jvm,
                    DiagnosticLanguageFamily::JsTs
                ]
                .into()
            )
        );
        assert_eq!(families("(union (language rust (call)) (call))"), None);
    }

    #[test]
    #[hardwon("#3394+#2586: field-index work must be hoisted without disabling seed partitioning")]
    fn field_index_requirement_is_separate_from_seed_partitionability() {
        for operation in ["class_set", "absent_member"] {
            let plan = plan(json!({
                "match": { "kind": "function" },
                "steps": [{ "op": "procedure_of" }, { "op": operation }]
            }));
            assert!(plan.requires_workspace_field_index().is_some());
            assert_eq!(PlanPartitioning::classify(&plan), PlanPartitioning::BySeed);
        }
    }

    #[test]
    #[hardwon("#3394+#2586: a nested field-index branch must trigger one workspace prepass")]
    fn nested_set_branch_retains_its_workspace_field_requirement() {
        let field = json!({
            "match": { "kind": "function" },
            "steps": [{ "op": "procedure_of" }, { "op": "class_set" }, { "op": "file_of" }]
        });
        let simple = json!({ "match": { "kind": "function" }, "steps": [{ "op": "file_of" }] });
        let plan = plan(json!({
            "union": [simple.clone(), { "union": [simple, field] }]
        }));
        assert!(plan.requires_workspace_field_index().is_some());
        assert_eq!(
            PlanPartitioning::classify(&plan),
            PlanPartitioning::BySeedUnion
        );
    }

    #[test]
    #[hardwon("#3394+#2586: ordinary sliced derivations must not trigger the field-index prepass")]
    fn ordinary_derived_queries_do_not_require_workspace_field_preparation() {
        let plan = plan(json!({
            "union": [
                { "match": { "kind": "function" }, "steps": [{ "op": "enclosing_decl" }, { "op": "callers" }, { "op": "file_of" }] },
                { "match": { "kind": "function" }, "steps": [{ "op": "file_of" }] }
            ]
        }));
        assert!(plan.requires_workspace_field_index().is_none());
        assert_eq!(
            PlanPartitioning::classify(&plan),
            PlanPartitioning::BySeedUnion
        );
    }

    #[test]
    #[hardwon("#5294+#5310: project-only union decomposition must retain original leaf boundaries")]
    fn union_projections_preserve_leaf_filters_and_boundaries() {
        let plan = plan(json!({
            "union": [
                {
                    "occurrences": { "class": "reference" },
                    "steps": [{ "op": "filter", "where": [{ "field": "target_id", "op": "is_not_null" }] }]
                },
                {
                    "occurrences": { "class": "reference" },
                    "steps": [{ "op": "filter", "where": [{ "field": "target_id", "op": "is_not_null" }] }]
                }
            ],
            "steps": [
                {
                    "op": "project",
                    "columns": [{ "source": "id", "name": "site" }]
                }
            ]
        }));
        assert_eq!(
            PlanPartitioning::classify(&plan),
            PlanPartitioning::BySeedUnion
        );
        let leaves = PlanPartitioning::union_leaf_plans(&plan).expect("union is sliceable");
        assert_eq!(leaves.len(), 2);
        for (leaf, _, inherited_suffix_steps) in leaves {
            assert_eq!(inherited_suffix_steps, 1);
            assert_eq!(
                leaf.steps.iter().map(|step| step.op()).collect::<Vec<_>>(),
                vec![QueryStepOp::Filter, QueryStepOp::Project]
            );
        }
    }

    #[test]
    fn mixed_seed_comparators_keep_a_union_whole() {
        let plan = plan(json!({
            "union": [
                { "match": { "kind": "function" }, "steps": [{ "op": "file_of" }] },
                { "occurrences": { "class": "reference" }, "steps": [{ "op": "file_of" }] }
            ]
        }));
        assert!(matches!(
            PlanPartitioning::classify(&plan),
            PlanPartitioning::Whole(_)
        ));
    }

    #[test]
    fn mixed_union_requires_every_branch_to_retain_file_owned_rows() {
        let local = plan(json!({
            "union": [
                { "except": [
                    { "match": { "kind": "function" } },
                    { "match": { "kind": "function", "name": "absent" } }
                ] },
                { "except": [
                    { "union": [
                        { "match": { "kind": "function" } },
                        { "match": { "kind": "function", "name": "absent" } }
                    ] },
                    { "match": { "kind": "function", "name": "skip" } }
                ] }
            ]
        }));
        assert_eq!(
            PlanPartitioning::classify(&local),
            PlanPartitioning::BySeedSetUnion
        );
        let intersect = plan(json!({
            "union": [
                { "except": [
                    { "match": { "kind": "function" } },
                    { "intersect": [
                        { "match": { "kind": "function" } },
                        { "match": { "kind": "function" } }
                    ] }
                ] },
                { "match": { "kind": "function" } }
            ]
        }));
        assert!(matches!(
            PlanPartitioning::classify(&intersect),
            PlanPartitioning::Whole(_)
        ));
    }

    #[test]
    #[hardwon(
        "#15033: the post-merge key checks pre-empted the file-local set tree of a filtered except branch"
    )]
    fn a_filtered_except_branch_under_a_root_union_stays_a_file_local_set_tree() {
        let query = crate::query::CodeQuery::from_sexp(
            "(union (filter :where ((path eq \"a.py\")) \
                      (except (file-of (language python (function))) \
                              (file-of (language python (class))))) \
                    (file-of (language python (function))))",
        )
        .expect("file set union parses");
        assert_eq!(
            PlanPartitioning::classify(&query.plan),
            PlanPartitioning::BySeedSetUnion
        );
    }

    #[test]
    fn console_shaped_resolved_value_branch_is_file_local_only_under_root_union() {
        let branch = "(resolved-value :resolves-to \"System.Console.Out\" :proof exact
            (except
              (language csharp (field_access :object (name \"Console\") :field (name \"Out\")))
              (language csharp (field_access :object (name \"Other\") :field (name \"Out\")))))";
        let query = CodeQuery::from_sexp(&format!(
            "(union
              (except
                (language csharp (call :callee (name \"WriteLine\")))
                (language csharp (call :callee (name \"Main\"))))
              {branch})"
        ))
        .expect("console-shaped set parses");
        assert_eq!(
            PlanPartitioning::classify(&query.plan),
            PlanPartitioning::BySeedSetUnion
        );
        let root_except = CodeQuery::from_sexp(branch).expect("root except parses");
        assert!(matches!(
            PlanPartitioning::classify(&root_except.plan),
            PlanPartitioning::Whole(_)
        ));
    }

    #[test]
    #[hardwon("#5310: filters at any union node must observe merged first-writer representatives")]
    fn filters_at_root_or_nested_union_nodes_use_post_merge_execution() {
        let leaf = json!({ "match": { "kind": "function" } });
        let filtered = json!({
            "union": [leaf.clone(), leaf.clone()],
            "steps": [{ "op": "filter", "where": [{ "field": "name", "op": "is_not_null" }] }]
        });
        for query in [filtered.clone(), json!({ "union": [filtered, leaf] })] {
            let plan = plan(query);
            assert_eq!(
                PlanPartitioning::classify(&plan),
                PlanPartitioning::BySeedUnion
            );
            assert!(PlanPartitioning::union_has_post_merge_suffix(&plan));
        }
    }

    #[test]
    #[hardwon(
        "#15246: #15033 content-keyed IDs are now isolated by #15052 ProjectFile keys across union suffixes"
    )]
    fn a_union_suffix_over_file_keyed_call_shapes_slices() {
        for sexp in [
            "(filter :where ((resolved_external_callee eq \"math.sqrt\")) \
             (union (exact-external-callee (call-shape (language python (call :arity 1)))) \
                    (exact-external-callee (call-shape (language python (call :arity 2))))))",
            "(call-result-use (union (call-shape (language python (call :arity 1))) \
                                     (call-shape (language python (call :arity 2)))))",
            "(call-effects (union (call-shape (language python (call :arity 1))) (call-shape (language python (call :arity 2)))))",
        ] {
            let query = crate::query::CodeQuery::from_sexp(sexp).expect(sexp);
            assert_eq!(
                PlanPartitioning::classify(&query.plan),
                PlanPartitioning::BySeedUnion,
                "{sexp}"
            );
        }
        for sexp in [
            "(call-result-contracts (union (call-shape (language rust (call))) (call-shape (language rust (call)))))",
            "(call-result-obligations (union (call-shape (language rust (call))) (call-shape (language rust (call)))))",
        ] {
            let query = crate::query::CodeQuery::from_sexp(sexp).expect(sexp);
            assert_eq!(
                PlanPartitioning::classify(&query.plan),
                PlanPartitioning::Whole(PlanWidenDetail::UnionNonProjectSuffix),
                "{sexp}"
            );
        }
    }

    #[test]
    #[hardwon(
        "#15033: post-merge union units need traced seed leaves and rows that stay in the seed file"
    )]
    fn post_merge_unions_over_untraced_or_relocated_rows_stay_whole() {
        for sexp in [
            // Binding and occurrence leaves start no provenance trace, which a
            // post-merge unit needs to place each merged row.
            "(binding-uses (union (language python (bindings)) (language python (bindings))))",
            "(filter :where ((relation eq undefined_placeholder_variable) \
             (outcome eq may_be_uninitialized) (completeness eq complete)) \
             (language python (python-uninitialized-variable \
               (union (binding-uses (bindings)) \
                      (occurrences :class reference :role [value_reference receiver_position])))))",
            // A field's writes lie in whichever file uses the field.
            "(filter :where ((role eq value_reference)) \
             (union (occurrences-in (file-of (field-writes-of (enclosing-decl (language python (class)))))) \
                    (occurrences-in (file-of (field-writes-of (enclosing-decl (language python (function))))))))",
        ] {
            let query = crate::query::CodeQuery::from_sexp(sexp).expect(sexp);
            assert!(
                matches!(
                    PlanPartitioning::classify(&query.plan),
                    PlanPartitioning::Whole(_)
                ),
                "{sexp}: {:?}",
                PlanPartitioning::classify(&query.plan)
            );
            assert!(
                !PlanPartitioning::restricts_to_seed_file(&query.plan),
                "{sexp}"
            );
        }
    }

    #[test]
    fn resident_selected_roots_union_allows_only_file_local_traceless_suffixes() {
        let python = crate::query::CodeQuery::from_sexp(
            "(filter :where ((relation eq undefined_placeholder_variable) \
             (outcome eq may_be_uninitialized) (completeness eq complete)) \
             (language python (python-uninitialized-variable \
               (union (binding-uses (bindings)) \
                      (occurrences :class reference :role [value_reference receiver_position])))))",
        )
        .expect("python local-variable query");
        assert!(PlanPartitioning::is_resident_selected_roots_union(
            &python.plan
        ));
        assert!(matches!(
            PlanPartitioning::classify(&python.plan),
            PlanPartitioning::Whole(PlanWidenDetail::UnionNonProjectSuffix)
        ));

        let recursion = crate::query::CodeQuery::from_sexp(
            "(callees :depth 2 (union (enclosing-decl (language rust (function))) (enclosing-decl (language rust (function)))))",
        )
        .expect("cross-file recursion query");
        assert!(!PlanPartitioning::is_resident_selected_roots_union(
            &recursion.plan
        ));

        let reachability = crate::query::CodeQuery::from_sexp(
            "(union (call-reachability :sources (language rust (function)) :sinks (language rust (call))) \
                    (call-reachability :sources (language rust (function)) :sinks (language rust (call))))",
        )
        .expect("call-reachability union");
        assert!(!PlanPartitioning::is_resident_selected_roots_union(
            &reachability.plan
        ));

        let relocated = crate::query::CodeQuery::from_sexp(
            "(filter :where ((role eq value_reference)) \
             (union (occurrences-in (file-of (field-writes-of (enclosing-decl (language python (class)))))) \
                    (occurrences-in (file-of (field-writes-of (enclosing-decl (language python (function))))))))",
        )
        .expect("relocated field-write query");
        assert!(!PlanPartitioning::is_resident_selected_roots_union(
            &relocated.plan
        ));
    }

    // Selectors from the Series 4 Family 2 rules in BrokkAi/bifrost-packs
    // (b208ba26f90c74652eee6ace2418b5b75250f4d3), plus boundary controls.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15246: selected-root set trees must preserve the whole-workspace exclusion boundary"
    )]
    fn resident_selected_roots_set_tree_admits_family_two_shapes() {
        let cases = [
            (
                "non-https-url",
                r#"(language rust
                  (except
                    (string_literal
                      (value/regex "^http://")
                      (not (or
                        (value/regex "^http://localhost(?::|/|$)")
                        (value/regex "^http://127\\.")
                        (value/regex "^http://10\\.")
                        (value/regex "^http://192\\.168\\.")
                        (value/regex "^http://172\\.(?:1[6-9]|2[0-9]|3[0-1])\\.")
                        (value/regex "^http://\\[::1\\](?::|/|$)")
                        (value/regex "^http://\\[0:0:0:0:0:0:0:1\\](?::|/|$)")
                        (value/regex "^http://\\[[fF][cCdD][0-9A-Fa-f:]*\\](?::|/|$)"))))
                    (inside
                      (call :callee (name/regex "^(?:format|format_args|print|println|eprint|eprintln|write|writeln|panic)$"))
                      (string_literal (value/regex "^http://\\{[^{]")))))"#,
            ),
            (
                "local-shadows-global",
                r#"(except
                  (filter :where ((relation eq lexical_variable_peer)
                                  (scope_kind eq function)
                                  (first_definition eq true)
                                  (related_scope_kind eq module)
                                  (related_has_definition_outside_main eq true)
                                  (related_has_deletion eq false)
                                  (related_is_pytest_fixture eq false)
                                  (is_builtin eq false)
                                  (optimizing_parameter eq false)
                                  (self_assignment eq false)
                                  (name ne "_"))
                    (python-variable-peers
                      (python-variable-of (language python (bindings)))))
                  (filter :where ((relation eq lexical_variable_peer)
                                  (definition_kind eq import)
                                  (related_has_import eq true))
                    (python-variable-peers
                      (python-variable-of (language python (bindings))))))"#,
            ),
            (
                "local-shadows-builtin",
                r#"(except
                  (filter :where ((relation eq lexical_variable_definition)
                                  (scope_kind eq function)
                                  (first_definition eq true)
                                  (is_builtin eq true)
                                  (optimizing_parameter eq false))
                    (python-variable-definitions
                      (python-variable-of (language python (bindings)))))
                  (filter :where ((name regex "^(?:iter|next|input|file|apply|slice|buffer|coerce|intern|exit|quit|license|dir|id|max|min|sum|cmp|chr|ord|bytes|_)$"))
                    (filter :where ((relation eq lexical_variable_definition)
                                    (scope_kind eq function)
                                    (first_definition eq true)
                                    (is_builtin eq true)
                                    (optimizing_parameter eq false))
                      (python-variable-definitions
                        (python-variable-of (language python (bindings)))))))"#,
            ),
            (
                "filesystem-expect",
                r#"(except
                  (language rust
                    (union
                      (not-inside (or (function :decorators [(decorator :name "test")]) (module :name "tests"))
                        (call :callee (name "expect") :receiver (call :callee (name "read_dir"))))
                      (not-inside (or (function :decorators [(decorator :name "test")]) (module :name "tests"))
                        (call :callee (name "expect") :receiver (call :callee (name "remove_file"))))))
                  (where "**/tests/**" "**/*_tests.rs" "**/test_*.rs"
                    (language rust
                      (union
                        (call :callee (name "expect") :receiver (call :callee (name "read_dir")))
                        (call :callee (name "expect") :receiver (call :callee (name "remove_file")))))))"#,
            ),
            (
                "comparison-using-is",
                r#"(except
                  (language python (python-comparison-using-is (comparison)))
                  (union
                    (language python
                      (comparison :left
                        (string_literal (value/regex "(?s)^(?:|[\\x00-\\x{FF}])$"))))
                    (language python
                      (comparison :right
                        (string_literal (value/regex "(?s)^(?:|[\\x00-\\x{FF}])$"))))
                    (language python
                      (comparison :left (tuple_literal :elements [])))
                    (language python
                      (comparison :right (tuple_literal :elements [])))
                    (language python
                      (comparison :left
                        (numeric_literal
                          (text/regex "^(?:0|[1-9](?:_?[0-9])?|1(?:_?[0-9]){2}|2(?:_?[0-4])(?:_?[0-9])|2(?:_?5)(?:_?[0-6])|0[bB]_?(?:(?:0_?)*0(?:_?0)*|(?:0_?)*1(?:_?[01]){0,7}|(?:0_?)*1_?0_?0_?0_?0_?0_?0_?0_?0)|0[oO]_?(?:(?:0_?)*0(?:_?0)*|(?:0_?)*[1-3](?:_?[0-7]){0,2}|(?:0_?)*4_?0_?0)|0[xX]_?(?:(?:0_?)*0(?:_?0)*|(?:0_?)*[1-9a-fA-F](?:_?[0-9a-fA-F])?|(?:0_?)*1_?0_?0))$"))))
                    (language python
                      (comparison :right
                        (numeric_literal
                          (text/regex "^(?:0|[1-9](?:_?[0-9])?|1(?:_?[0-9]){2}|2(?:_?[0-4])(?:_?[0-9])|2(?:_?5)(?:_?[0-6])|0[bB]_?(?:(?:0_?)*0(?:_?0)*|(?:0_?)*1(?:_?[01]){0,7}|(?:0_?)*1_?0_?0_?0_?0_?0_?0_?0_?0)|0[oO]_?(?:(?:0_?)*0(?:_?0)*|(?:0_?)*[1-3](?:_?[0-7]){0,2}|(?:0_?)*4_?0_?0)|0[xX]_?(?:(?:0_?)*0(?:_?0)*|(?:0_?)*[1-9a-fA-F](?:_?[0-9a-fA-F])?|(?:0_?)*1_?0_?0))$"))))))"#,
            ),
            (
                "command-output-unwrap",
                r#"(except
                  (where "build.rs" "**/build.rs"
                    (language rust
                      (call :callee (name "unwrap")
                            :receiver (call :callee (name "output")))))
                  (where "**/tests/**"
                    (language rust
                      (call :callee (name "unwrap")
                            :receiver (call :callee (name "output"))))))"#,
            ),
            (
                "comparison-of-identical-expressions",
                r#"(except
                  (identical-operands (language python (comparison)))
                  (python-missing-self (language python (comparison))))"#,
            ),
            (
                "incomplete-parity-check",
                r#"(language csharp
                  (except
                    (union
                      (comparison
                        :operator (text/regex "^(?:==|!=)$")
                        :left (binary_expression
                          :operator (text/regex "^%$")
                          :right (numeric_literal :integer-value "2"))
                        :right (numeric_literal :integer-value "1"))
                      (comparison
                        :operator (text/regex "^>$")
                        :left (binary_expression
                          :operator (text/regex "^%$")
                          :right (numeric_literal :integer-value "2"))
                        :right (numeric_literal :integer-value "0")))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (numeric_literal
                          (text/regex "^(?:0[xX][0-9A-Fa-f_]+|0[bB][01_]+|[0-9][0-9_]*)(?:[uU][lL]?|[lL][uU]?)?$"))))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (field_access :field (name "Length"))))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (call :callee (name "Count"))))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (cast
                          :value (numeric_literal
                            (text/regex "^(?:0[xX][0-9A-Fa-f_]+|0[bB][01_]+|[0-9][0-9_]*)(?:[uU][lL]?|[lL][uU]?)?$")))))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (cast :value (field_access :field (name "Length")))))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (cast :value (call :callee (name "Count")))))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (cast
                          :value (cast
                            :value (numeric_literal
                              (text/regex "^(?:0[xX][0-9A-Fa-f_]+|0[bB][01_]+|[0-9][0-9_]*)(?:[uU][lL]?|[lL][uU]?)?$"))))))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (cast :value (cast :value (field_access :field (name "Length"))))))
                    (comparison
                      :left (binary_expression
                        :operator (text/regex "^%$")
                        :left (cast :value (cast :value (call :callee (name "Count"))))))))"#,
            ),
            (
                "explicit-call-to-delete",
                r#"(language python
                  (except
                    (call :callee (name "__del__"))
                    (inside-decl (method :name "__del__")
                      (call :callee (name "__del__")
                        :args ((identifier :index 0 :name "self"))))
                    (inside-decl (method :name "__del__")
                        (call :callee (name "__del__")
                        :receiver (call :callee (name "super"))))))"#,
            ),
            (
                "alert-call",
                r#"(except
                  (occurrences-in :class reference :role value_reference
                    (language javascript
                      (filter :where ((call_kind ne constructor))
                        (call-shape
                          (call :callee (identifier :name "alert"))))))
                  (binding-occurrence
                    (binding-of
                      (occurrences-in :class reference :role value_reference
                        (language javascript
                          (call :callee (identifier :name "alert")))))))"#,
            ),
            (
                "file-local intersect",
                r#"(language rust (intersect (function) (function :name "target")))"#,
            ),
            (
                "except under a union",
                r#"(language rust
                    (union (except (function) (function :name "helper")) (function :name "entry")))"#,
            ),
            (
                "should-be-context-manager",
                r#"(language python
                  (except
                    (except
                      (class :has (method :name "__del__"))
                      (class :has (method :name "__enter__")))
                    (class :has (method :name "__exit__"))))"#,
            ),
            (
                "except under intersect",
                r#"(intersect (language python (function)) (except (language python (function)) (language python (function :name "skip"))))"#,
            ),
        ];
        for (name, source) in cases {
            let query = crate::query::CodeQuery::from_sexp(source)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                PlanPartitioning::is_resident_selected_roots_file_local(&query.plan),
                "{name}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15246: selected-root set trees must preserve the whole-workspace exclusion boundary"
    )]
    fn resident_selected_roots_set_tree_rejects_family_two_shapes() {
        let cases = [
            (
                "dynamic-evaluation",
                r#"(union
                  (filter :where ((relation eq builtin_identity)
                                  (outcome eq builtin)
                                  (proof eq proven)
                                  (completeness eq complete)
                                  (target_id in ["builtins.eval" "builtins.exec"]))
                    (python-builtin-identity
                      (occurrences-in :class reference :role value_reference
                        (except
                          (language python (call :callee (name/regex "^(eval|exec)$")))
                          (language python
                            (call :callee (name/regex "^(eval|exec)$") :receiver (text/regex "(?s).+")))))))
                  (language python (call :callee (name/regex "^(eval|exec)$") :receiver (name "builtins")))
                  (except
                    (intersect
                      (occurrences-in :class reference :role value_reference
                        (except
                          (language javascript (call :callee (name/regex "^(eval|Function)$")))
                          (language javascript
                            (call :callee (name/regex "^(eval|Function)$") :receiver (text/regex "(?s).+")))))
                      (occurrences-in :class reference :role value_reference
                        (language javascript (identifier (name/regex "^(eval|Function)$")))))
                    (binding-uses
                      (binding-of
                        (occurrences-in :class reference :role value_reference
                          (language javascript (identifier (name/regex "^(eval|Function)$")))))))
                  (except
                    (intersect
                      (occurrences-in :class reference :role value_reference
                        (except
                          (language typescript (call :callee (name/regex "^(eval|Function)$")))
                          (language typescript
                            (call :callee (name/regex "^(eval|Function)$") :receiver (text/regex "(?s).+")))))
                      (occurrences-in :class reference :role value_reference
                        (language typescript (identifier (name/regex "^(eval|Function)$")))))
                    (binding-uses
                      (binding-of
                        (occurrences-in :class reference :role value_reference
                          (language typescript (identifier (name/regex "^(eval|Function)$"))))))))"#,
            ),
            (
                "calls-unmanaged-code",
                r#"(language csharp
                  (call-sites-to :proof proven
                    (enclosing-decl
                      (except
                        (method (text/regex "\\A(?:\\s*\\[[^\\]]*\\])*[^\\[({;=]*?\\bextern\\b"))
                        (inside (class (text/regex "\\A(?:\\s*\\[[^\\]]*\\])*[^\\[{:(<]*?\\b(?:struct|interface)\\b"))
                          (method (text/regex "\\A(?:\\s*\\[[^\\]]*\\])*[^\\[({;=]*?\\bextern\\b")))))))"#,
            ),
            (
                "class-implements-icloneable",
                r#"(language csharp
                  (except
                    (intersect
                      (owner (enclosing-decl (method :name "Clone")))
                      (union
                        (enclosing-decl
                          (class (text/regex "\\A[^{]*?\\b(?:class|interface|record)\\s+@?\\w+\\s*(?:<[^>{]*>)?\\s*(?:\\([^){]*\\))?\\s*:\\s*(?:[\\w.:]+(?:<[\\w.:<>,\\s?\\[\\]]*>)?\\s*,\\s*)*(?:global::)?(?:System\\.)?ICloneable\\b")))
                        (subtypes
                          (union
                            (enclosing-decl
                              (class (text/regex "\\A[^{]*?\\binterface\\s+@?\\w+\\s*(?:<[^>{]*>)?\\s*:\\s*(?:[\\w.:]+(?:<[\\w.:<>,\\s?\\[\\]]*>)?\\s*,\\s*)*(?:global::)?(?:System\\.)?ICloneable\\b")))
                            (intersect
                              (subtypes :transitive true
                                (enclosing-decl
                                  (class (text/regex "\\A[^{]*?\\binterface\\s+@?\\w+\\s*(?:<[^>{]*>)?\\s*:\\s*(?:[\\w.:]+(?:<[\\w.:<>,\\s?\\[\\]]*>)?\\s*,\\s*)*(?:global::)?(?:System\\.)?ICloneable\\b"))))
                              (enclosing-decl
                                (class (text/regex "\\A(?:\\s*\\[[^\\]]*\\])*[^\\[{:(<]*?\\binterface\\b"))))))))
                    (union
                      (enclosing-decl
                        (class (text/regex "\\A(?:\\s*\\[[^\\]]*\\])*[^\\[{:(<]*?\\b(?:sealed|struct)\\b")))
                      (subtypes :transitive true (enclosing-decl (class :name "ICloneable"))))))"#,
            ),
            (
                "password-in-configuration",
                r#"(except
                  (union
                    (filter :where ((key regex "(?i)^(pwd|password)$") (value ne ""))
                      (configuration-facts :format xml :node-kind member :role xml_attribute))
                    (filter :where ((value regex "(?is)(pwd|password)\\s*=(?:\\s*[^;\\s]|\\s*$)"))
                      (configuration-facts :format xml :node-kind member :role xml_attribute)))
                  (filter :where ((key regex "^xmlns(?::|$)"))
                    (configuration-facts :format xml :node-kind member :role xml_attribute)))"#,
            ),
            (
                "cross-file call-shape subtrahend",
                r#"(except (call-shape (call)) (call-shape (call)))"#,
            ),
            (
                "value-dependent subtrahend",
                r#"(except (occurrences) (filter :where ((target_kind eq (enum resolved))) (occurrences)))"#,
            ),
            (
                "nested except in subtrahend",
                r#"(except (function) (except (function) (function)))"#,
            ),
            (
                "nested intersect in subtrahend",
                r#"(except (function) (intersect (function) (function)))"#,
            ),
            (
                "except under python-builtin-identity",
                r#"(language python (python-builtin-identity (occurrences-in (except (call) (call :callee "other")))))"#,
            ),
            (
                "rust inside-decl subtrahend",
                r#"(except (language rust (function)) (language rust (inside-decl (class :name "Owner") (function))))"#,
            ),
            (
                "language-rule subtrahend",
                r#"(except (language cpp (identifier)) (language cpp (identifier :language-rule "cpp/duplicate-include-guard")))"#,
            ),
            (
                "qualifying-type subtrahend",
                r#"(except (language rust (call)) (language rust (call :qualifying-type (instantiated-type :identity (qualified "a.B")))))"#,
            ),
            (
                "rust binding-uses subtrahend",
                r#"(except (language rust (occurrences)) (binding-uses (language rust (bindings))))"#,
            ),
            (
                "mixed union with a non-file-keyed input",
                r#"(union (function) (scopes))"#,
            ),
            (
                "non-file-keyed intermediate set suffix",
                r#"(bindings-in (scope-of (union (function) (function :name "target"))))"#,
            ),
        ];
        for (name, source) in cases {
            let query = crate::query::CodeQuery::from_sexp(source)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                !PlanPartitioning::is_resident_selected_roots_file_local(&query.plan),
                "{name}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15246: resident exclusions must reject plans that can emit unattributed adapter or body gaps"
    )]
    fn resident_selected_roots_rejects_unattributable_exclusion_shapes() {
        let cases = [
            (
                "nested body-state",
                r#"(language java (except (function) (function :has (method :body-state empty))))"#,
            ),
            (
                "Ruby paths via occurrences-in",
                r#"(except (where "keep.rs" (language rust (occurrences)))
                    (occurrences-in (file-of (language ruby (paths)))))"#,
            ),
            (
                "Ruby paths via file-of",
                r#"(except (file-of (where "keep.rs" (language rust (function))))
                    (file-of (language ruby (paths))))"#,
            ),
            ("scopes", "(except (scopes) (scopes))"),
            ("exports", "(except (exports) (exports))"),
            (
                "generation-sites",
                "(except (generation-sites) (generation-sites))",
            ),
            ("occurrences", "(except (occurrences) (occurrences))"),
            ("unbounded bindings", "(except (bindings) (bindings))"),
            (
                "unsupported occurrence role",
                "(except (occurrences) (occurrences-in :role declaration_name (language go (call))))",
            ),
            (
                "unsupported occurrence role on a union branch",
                "(except (occurrences) (occurrences-in :role declaration_name
                    (union (language javascript (call)) (language go (call)))))",
            ),
            (
                "unbounded occurrence roles",
                "(except (occurrences) (occurrences-in :role value_reference
                    (union (language javascript (call)) (call))))",
            ),
            (
                "unsupported binding-use roles",
                "(except (occurrences) (binding-uses (language go (bindings))))",
            ),
        ];
        for (name, source) in cases {
            let query = crate::query::CodeQuery::from_sexp(source)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert!(
                !PlanPartitioning::is_resident_selected_roots_file_local(&query.plan),
                "{name}"
            );
        }

        // The currently analyzable languages support both lexical axes. Inject
        // a language with no adapter to exercise the guard independently of parsing.
        let mut query =
            crate::query::CodeQuery::from_sexp("(except (bindings) (language python (bindings)))")
                .unwrap();
        let CodeQueryPlanSource::Set { branches, .. } = &mut query.plan.source else {
            unreachable!();
        };
        let CodeQueryPlanSource::Bindings(filter) = &mut branches[1].source else {
            unreachable!();
        };
        filter.languages = vec![brokk_bifrost_core::analyzer::Language::None];
        assert!(!PlanPartitioning::is_resident_selected_roots_file_local(
            &query.plan
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15246: Python comparison exclusions cannot claim adapter-wide gaps are file-local"
    )]
    fn resident_selected_roots_requires_explicit_python_comparison_exclusions() {
        for right in ["(language csharp (comparison))", "(comparison)"] {
            for step in ["identical-operands", "python-missing-self"] {
                let source = format!(
                    r#"(except (where "keep.py" (language python (comparison))) ({step} {right}))"#
                );
                let query = crate::query::CodeQuery::from_sexp(&source).unwrap();
                assert!(
                    !PlanPartitioning::is_resident_selected_roots_file_local(&query.plan),
                    "{source}"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15246: an unbounded exclusion seed can emit an unattributed unsupported feature gap"
    )]
    fn resident_selected_roots_requires_exclusion_seed_feature_support() {
        for (right, expected) in [
            ("(object_property :duplicate-key true)", false),
            (
                "(language python (object_property :duplicate-key true))",
                true,
            ),
        ] {
            let source = format!(
                r#"(except (where "keep.py" (language python (object_property))) {right})"#
            );
            let query = crate::query::CodeQuery::from_sexp(&source).unwrap();
            assert_eq!(
                PlanPartitioning::is_resident_selected_roots_file_local(&query.plan),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    fn a_union_with_a_set_suffix_stays_whole() {
        let plan = plan(json!({
            "union": [
                { "match": { "kind": "function" } },
                { "match": { "kind": "class" } }
            ],
            "steps": [{ "op": "file_of" }]
        }));
        assert!(matches!(
            PlanPartitioning::classify(&plan),
            PlanPartitioning::Whole(_)
        ));
    }

    #[test]
    fn an_except_partitions_only_when_its_minuend_orders_file_keyed_rows_by_seed() {
        let leaf = json!({ "match": { "kind": "function" } });
        let intersect = plan(json!({ "intersect": [leaf.clone(), leaf.clone()] }));
        assert!(matches!(
            PlanPartitioning::classify(&intersect),
            PlanPartitioning::Whole(_)
        ));
        assert_eq!(
            PlanPartitioning::classify_for_prefix(&intersect),
            PlanPartitioning::Prefix {
                cut: IntersectCut::Root
            }
        );
        let file_rows = plan(json!({
            "intersect": [
                { "match": { "kind": "function" }, "steps": [{ "op": "file_of" }] },
                { "match": { "kind": "function" }, "steps": [{ "op": "file_of" }] }
            ]
        }));
        assert!(matches!(
            PlanPartitioning::classify_for_prefix(&file_rows),
            PlanPartitioning::Whole(_)
        ));
        let right_with_nonlocal_suffix = plan(json!({
            "intersect": [
                leaf.clone(),
                {
                    "union": [leaf.clone(), leaf.clone()],
                    "steps": [{ "op": "filter", "where": [{ "field": "name", "op": "is_not_null" }] }]
                }
            ]
        }));
        assert!(!PlanPartitioning::restricts_to_seed_file(
            &right_with_nonlocal_suffix
        ));

        let except = plan(json!({ "except": [leaf.clone(), leaf.clone()] }));
        assert_eq!(
            PlanPartitioning::classify(&except),
            PlanPartitioning::BySeedExcept
        );
        assert_eq!(PlanPartitioning::fair_share_divisor(&except), Some(2));
        // A union subtrahend is only a membership set, so it may nest; the
        // fair share divides along the deepest path.
        let union_subtrahend = plan(json!({
            "except": [leaf.clone(), { "union": [leaf.clone(), leaf.clone(), leaf.clone()] }]
        }));
        assert_eq!(
            PlanPartitioning::classify(&union_subtrahend),
            PlanPartitioning::BySeedExcept
        );
        assert_eq!(
            PlanPartitioning::fair_share_divisor(&union_subtrahend),
            Some(6)
        );

        // A nested except keeps its own minuend's rows in seed order.
        let nested_minuend = plan(json!({
            "except": [{ "except": [leaf.clone(), leaf.clone()] }, leaf.clone()]
        }));
        assert_eq!(
            PlanPartitioning::classify(&nested_minuend),
            PlanPartitioning::BySeedExcept
        );
        assert_eq!(
            PlanPartitioning::fair_share_divisor(&nested_minuend),
            Some(4)
        );

        // The full set tree runs inside each seed file, so branch order still
        // chooses the representative of a repeated key within that file.
        let union_minuend = plan(json!({
            "except": [{ "union": [leaf.clone(), leaf.clone()] }, leaf.clone()]
        }));
        assert!(PlanPartitioning::restricts_to_seed_file(&union_minuend));
        assert_eq!(
            PlanPartitioning::classify(&union_minuend),
            PlanPartitioning::BySeedExcept
        );
        let declaration = json!({
            "match": { "kind": "function" },
            "steps": [{ "op": "enclosing_decl" }]
        });
        let declarations = plan(json!({ "except": [declaration.clone(), declaration] }));
        assert_eq!(
            PlanPartitioning::classify(&declarations),
            PlanPartitioning::BySeedExcept
        );
    }

    #[test]
    fn unsupported_kind_role_prevents_file_local_exclusion() {
        let supported = json!({ "languages": ["python"], "match": { "kind": "loop" } });
        let unsupported = json!({ "languages": ["python"], "match": { "kind": "loop", "test": { "name": "x" } } });
        let except = plan(json!({ "except": [supported.clone(), unsupported] }));
        assert!(!PlanPartitioning::is_resident_selected_roots_file_local(
            &except
        ));
        let control = plan(json!({ "except": [supported.clone(), supported] }));
        assert!(PlanPartitioning::is_resident_selected_roots_file_local(
            &control
        ));
    }

    #[test]
    fn an_except_of_file_keyed_rows_restricts_to_one_seed_file() {
        let leaf = json!({ "match": { "kind": "function" } });
        let except = plan(json!({ "except": [leaf.clone(), leaf.clone()] }));
        assert!(PlanPartitioning::restricts_to_seed_file(&except));
        let nested = plan(json!({
            "except": [{ "union": [leaf.clone(), leaf.clone()] }, { "except": [leaf.clone(), leaf.clone()] }]
        }));
        assert!(PlanPartitioning::restricts_to_seed_file(&nested));
        // Declaration keys include their source file; an intersection stays whole.
        let declarations = plan(json!({
            "except": [
                { "match": { "kind": "function" }, "steps": [{ "op": "enclosing_decl" }] },
                { "match": { "kind": "function" }, "steps": [{ "op": "enclosing_decl" }] }
            ]
        }));
        assert!(PlanPartitioning::restricts_to_seed_file(&declarations));
        let intersect = plan(json!({ "intersect": [leaf.clone(), leaf] }));
        assert!(!PlanPartitioning::restricts_to_seed_file(&intersect));
    }

    #[test]
    #[hardwon(
        "#4863: a call-sites-to selector sliced by blob returned no rows at the callers' files"
    )]
    fn a_step_that_moves_rows_out_of_the_seed_file_does_not_restrict_to_one_seed_file() {
        let call_sites = plan(json!({
            "match": { "kind": "function" },
            "steps": [{ "op": "enclosing_decl" }, { "op": "call_sites_to" }]
        }));
        assert_eq!(
            PlanPartitioning::classify(&call_sites),
            PlanPartitioning::BySeed
        );
        assert!(!PlanPartitioning::restricts_to_seed_file(&call_sites));
        let in_file = json!({
            "match": { "kind": "function" },
            "steps": [{ "op": "enclosing_decl" }]
        });
        assert!(PlanPartitioning::restricts_to_seed_file(&plan(
            in_file.clone()
        )));
        // A forward relation yields the related declaration, which can lie in
        // another file than the seed.
        for op in ["callers", "callees", "uses"] {
            let moved = json!({
                "match": { "kind": "function" },
                "steps": [{ "op": "enclosing_decl" }, { "op": op }]
            });
            assert!(
                !PlanPartitioning::restricts_to_seed_file(&plan(moved.clone())),
                "{op}"
            );
            let union = plan(json!({ "union": [in_file.clone(), moved] }));
            assert!(!PlanPartitioning::restricts_to_seed_file(&union), "{op}");
        }
    }

    #[test]
    fn registration_and_absence_steps_keep_union_whole() {
        for steps in [
            json!([
                { "op": "procedure_of" },
                { "op": "typestate", "protocol_ref": "test:protocol" }
            ]),
            json!([
                { "op": "procedure_of" },
                { "op": "absent_member" }
            ]),
        ] {
            let query = json!({
                "union": [
                    { "match": { "kind": "function" }, "steps": steps.clone() },
                    { "match": { "kind": "function" }, "steps": steps }
                ]
            });
            let plan = plan(query);
            assert!(matches!(
                PlanPartitioning::classify(&plan),
                PlanPartitioning::Whole(_)
            ));
        }
    }

    #[test]
    fn a_batched_result_contract_step_keeps_a_plan_by_seed() {
        let plan = plan(json!({
            "match": { "kind": "call" },
            "steps": [{ "op": "call_shape" }, { "op": "result_contract_calls" }]
        }));
        assert_eq!(
            plan.steps[1].op().shape(),
            QueryStepShape::Batched,
            "result_contract_calls opens per-file semantic windows"
        );
        assert_eq!(PlanPartitioning::classify(&plan), PlanPartitioning::BySeed);
    }

    #[test]
    fn a_decorator_bindings_step_forces_a_whole_plan() {
        let plan = plan(json!({
            "match": { "kind": "parameter" },
            "steps": [{ "op": "decorator_bindings" }]
        }));
        assert_eq!(plan.steps[0].op().shape(), QueryStepShape::Batched);
        assert!(matches!(
            PlanPartitioning::classify(&plan),
            PlanPartitioning::Whole(_)
        ));
    }

    /// Every registration-dependent step forces a whole plan, whatever its
    /// declared driver shape: the rows come from an analysis a host
    /// registered, read through funnels that record nothing, so a per-seed
    /// unit over one could never state what its rows depend on.
    #[test]
    fn every_registration_dependent_step_forces_a_whole_plan() {
        // Every one of them consumes a procedure, and the witness projection
        // consumes what one of the others produced, so each is spelled with
        // the shortest plan its own signature admits.
        for steps in [
            json!([
                { "op": "procedure_of" },
                { "op": "typestate", "protocol_ref": "test:protocol" }
            ]),
            json!([
                { "op": "procedure_of" },
                { "op": "value_flow", "plan_ref": "test:plan" }
            ]),
            json!([
                { "op": "procedure_of" },
                { "op": "taint", "taint_ref": "test:result" }
            ]),
            json!([
                { "op": "procedure_of" },
                { "op": "typestate", "protocol_ref": "test:protocol" },
                { "op": "witness" }
            ]),
        ] {
            let plan = plan(json!({ "match": { "kind": "function" }, "steps": steps }));
            assert!(
                plan.steps
                    .iter()
                    .any(|step| step.op().is_registration_dependent()),
                "{steps} names a registration-dependent step"
            );
            assert!(
                matches!(
                    PlanPartitioning::classify(&plan),
                    PlanPartitioning::Whole(_)
                ),
                "{steps} cannot be sliced by seed"
            );
        }
    }

    #[test]
    fn a_suffix_free_union_is_partitioned_by_seed() {
        let plan = plan(json!({
            "union": [
                { "match": { "kind": "function" } },
                { "match": { "kind": "class" } }
            ]
        }));
        assert_eq!(
            PlanPartitioning::classify(&plan),
            PlanPartitioning::BySeedUnion
        );
        assert!(PlanPartitioning::classify(&plan).is_by_seed());
        assert!(PlanPartitioning::classify(&plan).is_seed_union());
    }

    #[test]
    fn a_nested_suffix_free_union_is_partitioned_by_seed() {
        let plan = plan(json!({
            "union": [
                {
                    "union": [
                        { "match": { "kind": "function" } },
                        { "match": { "kind": "class" } }
                    ]
                },
                { "match": { "kind": "method" } }
            ]
        }));
        assert_eq!(
            PlanPartitioning::classify(&plan),
            PlanPartitioning::BySeedUnion
        );
    }
}
