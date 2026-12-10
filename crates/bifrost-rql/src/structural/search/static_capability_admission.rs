//! Scan-free admission for callers that omit execution on a proven disjoint root.
//!
//! This proves only absence of query-wide static capability gaps. Content,
//! selected-root admission, embeddings and execution limits remain the caller's
//! obligations. Unknown operators, pattern options and languages decline.

use super::*;
use crate::query::{CodeQueryPlan, CodeQueryPlanSource, ControlRelationFilter, Pattern, QueryStep};
use crate::structural::planner::QueryPlan;
use brokk_bifrost_core::analyzer::structural::control_relation::ControlRelationKind;

pub(crate) fn static_capability_diagnostics_absent(
    analyzer: &dyn IAnalyzer,
    plan: &CodeQueryPlan,
) -> bool {
    let providers = analyzer.structural_fact_providers();
    let mut pending = vec![plan];
    while let Some(node) = pending.pop() {
        if !node.steps.iter().all(step_has_no_static_diagnostics) {
            return false;
        }
        match &node.source {
            CodeQueryPlanSource::Seed(seed) => {
                // Explicit languages avoid silently assuming which providers own
                // an unbounded scope. Check every requested provider, even one
                // outside the output-producing branch.
                if seed.languages.is_empty() {
                    return false;
                }
                let mut known_patterns = true;
                seed.walk_patterns(|pattern, _, _| {
                    known_patterns &= pattern_options_known(pattern);
                });
                if !known_patterns {
                    return false;
                }
                let query_plan = QueryPlan::for_query(seed);
                for language in &seed.languages {
                    let mut matching = providers
                        .iter()
                        .filter(|provider| provider.structural_language() == *language)
                        .peekable();
                    if matching.peek().is_none()
                        || matching.any(|provider| {
                            !query_plan
                                .features()
                                .unsupported_by(|feature| {
                                    render::provider_supports_feature(*provider, feature)
                                })
                                .is_empty()
                        })
                    {
                        return false;
                    }
                }
            }
            CodeQueryPlanSource::Set { branches, .. } => {
                if branches.is_empty() {
                    return false;
                }
                pending.extend(branches);
            }
            // These sources have distinct coverage/registration preflights.
            CodeQueryPlanSource::Occurrences(_)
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
            | CodeQueryPlanSource::Join(_) => return false,
        }
    }
    true
}

// No wildcard: a new pattern option must be classified before this proof can
// compile. Options in QueryFeatures use the executor's provider check; the
// unclassified options below decline even when a particular adapter supports them.
fn pattern_options_known(pattern: &Pattern) -> bool {
    let Pattern {
        kinds: _,
        not_kinds: _,
        name: _,
        text: _,
        comment_block_text,
        boolean_value: _,
        is_async: _,
        unsafe_context: _,
        modifier: _,
        type_kind: _,
        string_value: _,
        language_rule,
        body_state,
        body_owner,
        parenthesized,
        integer_value: _,
        duplicate_key: _,
        integer_has_any_bits: _,
        integer_has_all_bits: _,
        integer_has_no_bits: _,
        assignment_target_kind: _,
        assignment_value_kind: _,
        assignment_target_unstarred_count: _,
        assignment_value_unstarred_count: _,
        assignment_target_starred: _,
        assignment_value_starred: _,
        assignment_unstarred_count_mismatch: _,
        index: _,
        arity: _,
        count: _,
        visibility,
        parameter_type,
        capture: _,
        has: _,
        each: _,
        argument_modes,
        local_value,
        not_has: _,
        not: _,
        all: _,
        any: _,
        type_operand: _,
        operand: _,
        consequence: _,
        alternative: _,
        body: _,
        label: _,
        binding: _,
        initializer_of: _,
        block: _,
        indices: _,
        dimensions: _,
        parameters: _,
        members: _,
        callee: _,
        receiver: _,
        args: _,
        kwargs: _,
        left: _,
        right: _,
        operator: _,
        module: _,
        decorators: _,
        object: _,
        field: _,
        iterable: _,
        elements: _,
        tag: _,
        attributes: _,
        children: _,
        parts: _,
        value: _,
        key: _,
        test: _,
        type_arguments: _,
        qualifying_type,
    } = pattern;
    comment_block_text.is_none()
        && language_rule.is_none()
        && body_state.is_none()
        && body_owner.is_none()
        && parenthesized.is_none()
        && visibility.is_empty()
        && parameter_type.is_none()
        && argument_modes.is_empty()
        && local_value.is_none()
        && qualifying_type.is_none()
}

// These steps do not publish query-wide static capability gaps on empty input.
// All others decline, including relation preflight and parser-dependent steps.
// The exhaustive match forces review when the executor gains an operator.
fn step_has_no_static_diagnostics(step: &QueryStep) -> bool {
    match step {
        QueryStep::Filter(..)
        | QueryStep::Project(..)
        | QueryStep::LeftOf
        | QueryStep::RightOf
        | QueryStep::CallShape
        | QueryStep::CallBindings
        | QueryStep::ResolvedCall(..)
        | QueryStep::CallArgument(..)
        | QueryStep::SiblingArgument { .. }
        | QueryStep::ProcedureOf
        | QueryStep::EnclosingDecl
        | QueryStep::ProcedureEffects => true,
        QueryStep::ControlRelations(ControlRelationFilter {
            relations,
            exit_partitions,
        }) => relations.as_slice() == [ControlRelationKind::Reaches] && exit_partitions.is_empty(),
        QueryStep::CaptureAnchor(..)
        | QueryStep::IdenticalCaptures { .. }
        | QueryStep::ConfigurationAbsence(..)
        | QueryStep::StatementFacts(..)
        | QueryStep::CppFacts(..)
        | QueryStep::ContractCases { .. }
        | QueryStep::GuardedPaths { .. }
        | QueryStep::ProgramPointOf
        | QueryStep::ProgramPointById { .. }
        | QueryStep::CfgEntry
        | QueryStep::CfgExits
        | QueryStep::CfgSuccessorEdges
        | QueryStep::CfgPredecessorEdges
        | QueryStep::CfgEdgeSource
        | QueryStep::CfgEdgeTarget
        | QueryStep::Typestate(..)
        | QueryStep::ValueFlow(..)
        | QueryStep::ClassSet
        | QueryStep::AbsentMember(..)
        | QueryStep::Taint(..)
        | QueryStep::Witness(..)
        | QueryStep::FileOf
        | QueryStep::ImportsOf
        | QueryStep::ImportersOf
        | QueryStep::PythonImportSite
        | QueryStep::PythonImportCycles
        | QueryStep::PythonCommentedOutCode
        | QueryStep::Supertypes(..)
        | QueryStep::Subtypes(..)
        | QueryStep::ClassHierarchy
        | QueryStep::ClassBases
        | QueryStep::ClassMro
        | QueryStep::MroMembers
        | QueryStep::PythonOverrides
        | QueryStep::PythonCallRelations
        | QueryStep::PythonOverrideSignatures
        | QueryStep::Members
        | QueryStep::Owner
        | QueryStep::ReferencesOf(..)
        | QueryStep::UsedBy(..)
        | QueryStep::Uses(..)
        | QueryStep::Callers(..)
        | QueryStep::Callees(..)
        | QueryStep::CallSitesTo(..)
        | QueryStep::CallSitesFrom(..)
        | QueryStep::CallInput(..)
        | QueryStep::JsxAttributeValue(..)
        | QueryStep::ReceiverTargets(..)
        | QueryStep::PointsTo(..)
        | QueryStep::MemberTargets(..)
        | QueryStep::KeyedReadValue(..)
        | QueryStep::FieldWriteValue(..)
        | QueryStep::ReceiverOutcome
        | QueryStep::ReceiverEvidence
        | QueryStep::PointsToCandidates
        | QueryStep::ExactExternalCallee(_)
        | QueryStep::CallResults
        | QueryStep::ResultSubjectUses
        | QueryStep::CallArgumentGroups
        | QueryStep::CallArguments
        | QueryStep::ResolvedValue(..)
        | QueryStep::CppBadStrncpySize
        | QueryStep::CppNetworkToHostFunctionAsArrayBound
        | QueryStep::CppNonConstantFormat
        | QueryStep::CppWrongNumberFormatArguments
        | QueryStep::CppTooManyFormatArguments
        | QueryStep::CppWrongTypeFormatArgument
        | QueryStep::CppNonPortablePrintf
        | QueryStep::CppOverflowingSnprintf
        | QueryStep::CallEffects
        | QueryStep::ResultContractCalls
        | QueryStep::CallResultContracts
        | QueryStep::CallResultObligations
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
        | QueryStep::ResultContractFailureUses(..)
        | QueryStep::NilnessOperations
        | QueryStep::SwitchCoverage
        | QueryStep::AssignmentRelations(..)
        | QueryStep::DetachedTaskTransfers
        | QueryStep::CallableSignature
        | QueryStep::LiteralOccurrences
        | QueryStep::CallableMetrics
        | QueryStep::SignatureParameters
        | QueryStep::DecoratorBindings(..)
        | QueryStep::CallableApplicability
        | QueryStep::OverloadSelection
        | QueryStep::MemberSelection
        | QueryStep::DispatchOutcome
        | QueryStep::DispatchTargets
        | QueryStep::MemberFamily
        | QueryStep::FamilyEdges
        | QueryStep::OccurrencesOf(..)
        | QueryStep::OccurrencesIn(..)
        | QueryStep::OccurrenceTarget
        | QueryStep::ScopeOf
        | QueryStep::ScopeAncestors
        | QueryStep::BindingsIn(..)
        | QueryStep::BindingOf(..)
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
        | QueryStep::CandidatesOf(..)
        | QueryStep::CandidateHierarchy
        | QueryStep::CandidateTarget
        | QueryStep::EdgesOf(..)
        | QueryStep::EdgesFrom(..)
        | QueryStep::EdgeTarget
        | QueryStep::StateEventsOf(..)
        | QueryStep::BindingInitializerCallsOf
        | QueryStep::SelectedPropertyRelationsOf
        | QueryStep::FieldWritesOf
        | QueryStep::FieldReadsOf
        | QueryStep::FlowRelationsOf(..)
        | QueryStep::FlowSource
        | QueryStep::FlowTarget
        | QueryStep::BranchRelations(..)
        | QueryStep::DirectivesOf
        | QueryStep::CppExpressions
        | QueryStep::CppInconsistentLoopDirection
        | QueryStep::CppUnsafeArrayForDaysOfTheYear
        | QueryStep::CppProvenance(..)
        | QueryStep::LoopRelations
        | QueryStep::FailureHandlerState
        | QueryStep::StatementReachability
        | QueryStep::PendingCleanupFlows
        | QueryStep::RustMarkerImplsOf
        | QueryStep::RustPointerFindings
        | QueryStep::GuardsOf
        | QueryStep::LocksHeldAt
        | QueryStep::TargetOf
        | QueryStep::SourceSetOf
        | QueryStep::TopologyEdgesOf
        | QueryStep::BuildConfigurationOf
        | QueryStep::RewritePathsOf(..)
        | QueryStep::SegmentsOf(..)
        | QueryStep::SegmentTarget
        | QueryStep::Generates
        | QueryStep::GeneratedBy
        | QueryStep::DeclarationStateOf(..)
        | QueryStep::ImplementationOf
        | QueryStep::StubsOf
        | QueryStep::ExportTarget => false,
    }
}
