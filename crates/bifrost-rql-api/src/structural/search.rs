use crate::query::*;
use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticBudgetDimension;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;
/// Whether a filter or projection demands lazy workspace-wide occurrence
/// target resolution (`target_id` / `target_kind` / `target_count`), which
/// makes row survival/values depend on declarations in other files.
fn filter_reads_occurrence_target(predicates: &[crate::query::QueryRowPredicate]) -> bool {
    predicates.iter().any(|predicate| {
        is_occurrence_target_field(&predicate.field)
            || matches!(
                &predicate.operand,
                crate::query::QueryRowPredicateOperand::Field(field)
                    if is_occurrence_target_field(field)
            )
    })
}

fn project_reads_occurrence_target(columns: &[crate::query::QueryRowProjectionColumn]) -> bool {
    columns
        .iter()
        .any(|column| is_occurrence_target_field(&column.source))
}

/// Language domain in which a step can depend on any workspace file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceDiscoveryDomain {
    /// All languages in the seed languages' diagnostic families.
    SeedLanguageFamilies,
    /// Languages whose analyzer discovers children in other files.
    CrossFileChildrenLanguages,
    /// Discovers in an exact language, constrained by the seed families.
    Language(Language),
}

/// Language of values retained by a language-specific step, when it drops all
/// input values in other languages. Discovery alone does not imply this.
pub fn step_language_restriction(step: &QueryStep) -> Option<Language> {
    match step {
        QueryStep::PythonImportCycles
        | QueryStep::PythonUnsafeCyclicImport
        | QueryStep::PythonUselessClass => Some(Language::Python),
        _ => None,
    }
}

/// The workspace domain a step can discover from, forward or inverse, if any.
pub fn step_workspace_discovery_domain(step: &QueryStep) -> Option<WorkspaceDiscoveryDomain> {
    match step {
        QueryStep::Members => Some(WorkspaceDiscoveryDomain::CrossFileChildrenLanguages),
        QueryStep::ValueFlow(..)
        | QueryStep::ImportersOf
        | QueryStep::Subtypes(..)
        | QueryStep::ReferencesOf(..)
        | QueryStep::UsedBy(..)
        | QueryStep::Callers(..)
        | QueryStep::CallSitesTo(..)
        | QueryStep::MemberFamily
        | QueryStep::FamilyEdges
        | QueryStep::OccurrencesOf(..)
        | QueryStep::EdgesOf(..)
        | QueryStep::LocksHeldAt
        | QueryStep::FieldWritesOf
        | QueryStep::FieldReadsOf => Some(WorkspaceDiscoveryDomain::SeedLanguageFamilies),
        QueryStep::PythonImportCycles
        | QueryStep::PythonUnsafeCyclicImport
        | QueryStep::PythonCallRelations
        | QueryStep::PythonUselessClass => {
            Some(WorkspaceDiscoveryDomain::Language(Language::Python))
        }
        QueryStep::GuardedPaths {
            direction, depth, ..
        } => (*direction == crate::structural::GuardedPathDirection::Incoming && *depth > 0)
            .then_some(WorkspaceDiscoveryDomain::SeedLanguageFamilies),
        QueryStep::Filter(..)
        | QueryStep::Project(..)
        | QueryStep::LeftOf
        | QueryStep::RightOf
        | QueryStep::CaptureAnchor(..)
        | QueryStep::IdenticalCaptures { .. }
        | QueryStep::ConfigurationAbsence(..)
        | QueryStep::StatementFacts(..)
        | QueryStep::CppFacts(..)
        | QueryStep::EnclosingDecl
        | QueryStep::ContractCases { .. }
        | QueryStep::ValueTransfers { .. }
        | QueryStep::ProcedureOf
        | QueryStep::ProgramPointOf
        | QueryStep::ProgramPointById { .. }
        | QueryStep::CfgEntry
        | QueryStep::CfgExits
        | QueryStep::CfgSuccessorEdges
        | QueryStep::CfgPredecessorEdges
        | QueryStep::CfgEdgeSource
        | QueryStep::CfgEdgeTarget
        | QueryStep::Typestate(..)
        | QueryStep::ClassSet
        | QueryStep::AbsentMember(..)
        | QueryStep::Taint(..)
        | QueryStep::Witness(..)
        | QueryStep::FileOf
        | QueryStep::ImportsOf
        | QueryStep::PythonImportSite
        | QueryStep::PythonCommentedOutCode
        | QueryStep::Supertypes(..)
        | QueryStep::ClassHierarchy
        | QueryStep::ClassBases
        | QueryStep::ClassMro
        | QueryStep::MroMembers
        | QueryStep::PythonOverrides
        | QueryStep::PythonOverrideSignatures
        | QueryStep::Owner
        | QueryStep::Uses(..)
        | QueryStep::Callees(..)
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
        | QueryStep::CallShape
        | QueryStep::ExactExternalCallee(_)
        | QueryStep::CallResults
        | QueryStep::ResultSubjectUses
        | QueryStep::CallArgumentGroups
        | QueryStep::CallArguments
        | QueryStep::CallBindings
        | QueryStep::ResolvedCall(..)
        | QueryStep::ResolvedValue(..)
        | QueryStep::CallArgument(..)
        | QueryStep::SiblingArgument { .. }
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
        | QueryStep::PythonDocumentation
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
        | QueryStep::ProcedureEffects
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
        | QueryStep::EdgesFrom(..)
        | QueryStep::EdgeTarget
        | QueryStep::StateEventsOf(..)
        | QueryStep::BindingInitializerCallsOf
        | QueryStep::SelectedPropertyRelationsOf
        | QueryStep::FlowRelationsOf(..)
        | QueryStep::FlowSource
        | QueryStep::FlowTarget
        | QueryStep::ControlRelations(..)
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
        | QueryStep::TargetOf
        | QueryStep::FileTargetOwnershipOf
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
        | QueryStep::ExportTarget => None,
    }
}

/// The existing Except attribution rules also admit lexical binding-use
/// traversal, subject to the operand's separate Rust macro check.
pub fn step_preserves_except_withheld_rows_path(step: &QueryStep) -> bool {
    match step {
        QueryStep::Filter(predicates) => !filter_reads_occurrence_target(predicates),
        QueryStep::Project(columns) => !project_reads_occurrence_target(columns),
        QueryStep::OccurrencesIn(_)
        | QueryStep::BindingOf(_)
        | QueryStep::BindingUses
        | QueryStep::FileOf
        | QueryStep::BindingOccurrence
        | QueryStep::PythonVariableOf
        | QueryStep::PythonVariablePeers
        | QueryStep::PythonVariableDefinitions
        | QueryStep::PythonMissingSelf
        | QueryStep::IdenticalOperands => true,
        _ => false,
    }
}

/// Procedure lookup, including declaration lookup and executable selection,
/// only needs the seed file for these languages.
pub fn is_strictly_file_local_procedure_language(language: Language) -> bool {
    matches!(
        language,
        Language::Java
            | Language::JavaScript
            | Language::TypeScript
            | Language::Php
            | Language::Ruby
            | Language::Kotlin
    )
}

/// The redundant Boolean return producer and its environment reads are
/// confined to the seed file for these audited languages.
pub fn is_strictly_file_local_redundant_boolean_branch_language(language: Language) -> bool {
    matches!(
        language,
        Language::Java
            | Language::JavaScript
            | Language::TypeScript
            | Language::Php
            | Language::Ruby
            | Language::Kotlin
            | Language::Scala
    )
}

/// Whether both row presence and values stay local through an audited step.
pub fn step_is_value_local(
    step: &QueryStep,
    covered_languages: impl FnOnce() -> Vec<Language>,
) -> bool {
    use crate::query::BranchRelationKind;

    match step {
        QueryStep::ProcedureOf => {
            let languages = covered_languages();
            !languages.is_empty()
                && languages
                    .into_iter()
                    .all(is_strictly_file_local_procedure_language)
        }
        QueryStep::BranchRelations(filter)
            if filter.relations.as_slice() == [BranchRelationKind::RedundantBooleanReturn] =>
        {
            let languages = covered_languages();
            !languages.is_empty()
                && languages
                    .into_iter()
                    .all(is_strictly_file_local_redundant_boolean_branch_language)
        }
        QueryStep::FailureHandlerState => {
            let languages = covered_languages();
            !languages.is_empty() && languages.into_iter().all(is_syntax_local_catch_language)
        }
        QueryStep::BindingUses => false,
        _ => step_preserves_except_withheld_rows_path(step),
    }
}

/// Whether a structural seed can decide every row from its own file.
pub fn seed_is_value_local(seed: &CodeQuerySeed) -> bool {
    if seed.constrains_qualifying_type()
        || seed.constrains_callable_signature()
        || seed.constrains_language_rule()
    {
        return false;
    }
    let covers_language = |predicate: fn(Language) -> bool| {
        if seed.languages.is_empty() {
            Language::ANALYZABLE.into_iter().any(predicate)
        } else {
            seed.languages.iter().copied().any(predicate)
        }
    };
    if seed.inside_decl.is_some() && covers_language(declaration_owner_may_be_non_lexical) {
        return false;
    }
    !(seed.mentions_kind(NormalizedKind::Call)
        && covers_language(|language| {
            brokk_bifrost_analysis::analyzer::languages::language_knowledge(language)
                .is_some_and(|knowledge| knowledge.has_resolution_decided_applications())
        }))
}

pub fn is_occurrence_target_field(field: &str) -> bool {
    matches!(
        field,
        "target_id" | "target_kind" | "target_count" | "target_fq_name"
    )
}

pub fn is_syntax_local_catch_language(language: Language) -> bool {
    matches!(
        language,
        Language::Java
            | Language::JavaScript
            | Language::TypeScript
            | Language::Python
            | Language::Php
            | Language::Cpp
            | Language::Kotlin
            | Language::Scala
            | Language::Ruby
    )
}

pub fn declaration_owner_may_be_non_lexical(language: Language) -> bool {
    matches!(language, Language::Rust | Language::Cpp)
}

pub fn authored_plan_nodes(plan: &CodeQueryPlan) -> Vec<(&CodeQueryPlan, Vec<usize>)> {
    let mut pending = vec![(plan, Vec::new())];
    let mut nodes = Vec::new();
    while let Some((node, path)) = pending.pop() {
        for (index, child) in node.source.child_plans().into_iter().enumerate() {
            let mut child_path = path.clone();
            child_path.push(index);
            pending.push((child, child_path));
        }
        nodes.push((node, path));
    }
    nodes
}

pub fn refusal_seed_scope(
    source: &CodeQueryPlanSource,
) -> Option<(&[Language], &crate::QueryPathScope, bool)> {
    Some(match source {
        CodeQueryPlanSource::Seed(seed) => (&seed.languages, &seed.where_globs, true),
        CodeQueryPlanSource::Occurrences(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::Scopes(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::Bindings(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::Paths(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::GenerationSites(seed) => (&seed.languages, &seed.where_globs, false),
        CodeQueryPlanSource::Exports(seed) => (&seed.languages, &seed.where_globs, false),
        _ => return None,
    })
}

pub fn plan_steps_preserve_file(node: &CodeQueryPlan) -> bool {
    node.steps
        .iter()
        .all(step_preserves_except_withheld_rows_path)
        && !(node.steps.contains(&QueryStep::BindingUses)
            && authored_plan_nodes(node).iter().any(|(leaf, _)| {
                refusal_seed_scope(&leaf.source).is_some_and(|(languages, _, _)| {
                    languages.is_empty() || languages.contains(&Language::Rust)
                })
            }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergedLimit {
    /// At least one unit reported its own truncation.
    UnitTruncated,
    /// The merged rows reached the query's own root limit.
    ResultLimit,
    ScannedFiles,
    ScannedSourceBytes,
    FactNodes,
    CallAnswers,
    PipelineRows,
    StepOutputs,
    SemanticMaterializedFiles,
    SemanticSourceBytes,
    SemanticRetainedBytes,
    SemanticRows(SemanticBudgetDimension),
    SemanticBudgetExhausted,
}

impl MergedLimit {
    /// The stable label of this lane, for diagnostics and persisted rows.
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::UnitTruncated => "unit_truncated",
            Self::ResultLimit => "result_limit",
            Self::ScannedFiles => "scanned_files",
            Self::ScannedSourceBytes => "scanned_source_bytes",
            Self::FactNodes => "fact_nodes",
            Self::CallAnswers => "call_answers",
            Self::PipelineRows => "pipeline_rows",
            Self::StepOutputs => "step_outputs",
            Self::SemanticMaterializedFiles => "semantic_materialized_files",
            Self::SemanticSourceBytes => "semantic_source_bytes",
            Self::SemanticRetainedBytes => "semantic_retained_bytes",
            Self::SemanticRows(_) => "semantic_rows",
            Self::SemanticBudgetExhausted => "semantic_budget_exhausted",
        }
    }
}

pub mod call_binding_receipts;
pub mod embedding_gaps;
pub mod plan_scope;
pub use embedding_gaps::UnanalyzedEmbeddingGaps;
pub use plan_scope::{difference_scope_requires_whole, plan_contains_difference};

#[cfg(feature = "test-support")]
pub mod test_hooks;

pub mod owned_calls;

pub mod unit_rows;

pub mod control_demand;

pub mod reached_sinks;

pub mod guards;

pub mod unit_limits;

pub fn query_plan_has_bounded_call_step(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(node) = pending.pop() {
        if node
            .steps
            .iter()
            .any(|step| matches!(step, QueryStep::Callers(_) | QueryStep::Callees(_)))
        {
            return true;
        }
        pending.extend(node.source.child_plans());
    }
    false
}
pub mod root_allotment;

pub mod value_flow_retention;

pub mod bounded_reachability;
pub mod call_reachability_operands;
pub mod detailed_result;
pub mod flow_resources;
pub mod refusal_gaps;
pub mod root_memo;
pub mod row_family_session;
pub mod scope;
pub mod unit_results;

pub use crate::engine::wrappers::{
    estimated_unit_row_bytes, execute_code_query_detailed_eager_index_in_scope,
    execute_code_query_detailed_eager_index_with_row_family_session_in_scope,
    execute_code_query_detailed_eager_index_workspace_in_scope, execute_code_query_selector_rows,
    execute_code_query_selector_rows_with_row_family_session, execute_code_query_selector_unit,
    execute_code_query_unit, execute_code_query_unit_only_in_scope, fold_query_read_incompleteness,
    fold_query_read_incompleteness_into_query_diagnostics, merge_unit_rows,
    merge_unit_rows_in_scope, plan_has_unanalyzed_embedding_leaves,
    plan_option_iii_snapshot_diagnostics, plan_refused_source_gaps,
    plan_unanalyzed_embedding_diagnostics, plan_unanalyzed_embedding_gaps,
    probe_bounded_reachability_candidates_in_files, push_memory_budget_diagnostic,
    push_skipped_unit_diagnostic, push_unit_budget_diagnostic, workspace_template_listing,
};

pub mod taint_rows;

pub mod intersect_prefix;

pub use crate::engine::wrappers::{
    continue_selector_empty_operand_zero, continue_selector_intersect_prefix,
    execute_call_reachability_sink, execute_call_reachability_source, execute_intersect_prefix,
    project_output_report, project_taint_finding_report,
};
pub use call_reachability_operands::CallReachabilitySourceProduct;
pub use intersect_prefix::{
    CompleteEmptyFromOperandZero, CorruptIntersectProduct, IntersectContinuationResult,
    IntersectPrefixProduct, QueryContinuationResult, SelectorContinuationResult,
};
pub use taint_rows::{TaintBudgetStop, TaintBudgetStopLane, TaintOutputRows};

pub use crate::engine::wrappers::{continue_empty_operand_zero, continue_intersect_prefix};

pub use crate::engine::wrappers::{
    execute_code_query_detailed_eager_index_workspace, execute_exact_call_reachability_workspace,
};

pub use crate::structural::results::{CallPathCoverage, CodeQueryCompletion};
