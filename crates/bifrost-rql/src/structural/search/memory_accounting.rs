#![allow(dead_code)]
use super::*;
use brokk_bifrost_rql_api::structural::results::{
    ContractDependency, ContractPlace, ContractPort, ContractStateWrite,
};
use std::mem::{size_of, size_of_val};

use super::type_flow::AbsentMemberRootEvidence;
use super::units::{UnitRowConfigurationAnchor, UnitRowLocation};
use crate::analyzer::semantic::{SourceSpan, UnknownReason};
use crate::analyzer::semantic_model::{
    ArtifactExtraction, ArtifactExtractionInputs, Parameter, RustSysrootProvenance,
    RustToolchainIdentity, SemanticModelActivationProvenance, SemanticModelMatchedCoordinate,
    SemanticModelMatchedEvidence, SemanticModelProvenance, TypeRef, VerifiedSysrootReceipt,
};
use crate::analyzer::usages::python_class_hierarchy::{
    PythonAncestryBasis, PythonModeledClassIdentity, PythonRuntimeBaseClaim,
};
use crate::query::{
    CallArgumentSelector, CallIdentity, CallInputSelector, ConfigurationFactsFilter,
    ConfigurationRouteFilter, ConfigurationRouteSegmentFilter, EnclosingPattern, InstantiatedType,
    KeyedReadKeySelector, QueryRowLiteral, QueryRowPredicate, QueryRowPredicateOperand,
    ResolvedCallIdentity, ResolvedCallReceiverType,
};
use brokk_bifrost_flow_api::type_flow::result::AbsentMemberProof;
use brokk_bifrost_flow_api::type_flow::site::DynamicWriteEvidence;

#[derive(Debug)]
struct BudgetedArcInner<T> {
    value: T,
    _reservation: MemoryReservation,
}

/// Shared allocation owned by one query execution and its policy memory
/// budget. The execution's capture-scoped seed memo has the same lifetime.
/// These handles never cross requests or policies and are never persisted in
/// UnitRow or IntersectTraceIdentity.
#[derive(Debug)]
pub(super) struct BudgetedArc<T>(Arc<BudgetedArcInner<T>>);

impl<T> BudgetedArc<T> {
    /// Adopt an already reserved allocation without charging it twice.
    pub(super) fn from_reservation(value: T, reservation: MemoryReservation) -> Self {
        Self(Arc::new(BudgetedArcInner {
            value,
            _reservation: reservation,
        }))
    }

    pub(super) fn allocation_bytes(heap_bytes: usize) -> usize {
        (size_of::<BudgetedArcInner<T>>() + 2 * size_of::<usize>()).saturating_add(heap_bytes)
    }

    pub(super) fn try_new(
        budget: &Arc<ExecutionMemoryBudget>,
        seed_cache: &mut SeedMemo,
        value: T,
        heap_bytes: usize,
    ) -> Result<Self, MemoryBudgetExceeded> {
        let mut reservation = MemoryReservation::new(Arc::clone(budget));
        reserve_query_bytes(
            seed_cache,
            &mut reservation,
            Self::allocation_bytes(heap_bytes),
        )?;
        Ok(Self(Arc::new(BudgetedArcInner {
            value,
            _reservation: reservation,
        })))
    }

    pub(super) fn try_new_without_seed_cache(
        budget: &Arc<ExecutionMemoryBudget>,
        value: T,
        heap_bytes: usize,
    ) -> Result<Self, MemoryBudgetExceeded> {
        let reservation = budget.try_reserve(Self::allocation_bytes(heap_bytes))?;
        Ok(Self(Arc::new(BudgetedArcInner {
            value,
            _reservation: reservation,
        })))
    }

    pub(super) fn new_untracked(value: T) -> Self {
        Self(Arc::new(BudgetedArcInner {
            value,
            _reservation: MemoryReservation::empty(),
        }))
    }

    #[cfg(test)]
    pub(super) fn strong_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    pub(super) fn get_mut(&mut self) -> Option<&mut T> {
        Arc::get_mut(&mut self.0).map(|inner| &mut inner.value)
    }

    pub(super) fn try_unwrap(self) -> Result<T, Self> {
        Arc::try_unwrap(self.0)
            .map(|inner| inner.value)
            .map_err(Self)
    }
}

impl<T> Clone for BudgetedArc<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> std::ops::Deref for BudgetedArc<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.as_ref()
    }
}

impl<T> AsRef<T> for BudgetedArc<T> {
    fn as_ref(&self) -> &T {
        &self.0.value
    }
}

#[inline]
fn string_heap(s: &str) -> usize {
    s.len()
}

#[inline]
fn opt_string_heap(s: &Option<String>) -> usize {
    s.as_deref().map_or(0, str::len)
}

#[inline]
pub(super) fn project_file_heap(file: &ProjectFile) -> usize {
    file.rel_path().as_os_str().len()
}

#[inline]
fn code_unit_heap(unit: &CodeUnit) -> usize {
    project_file_heap(unit.source())
        + unit.package_name().len()
        + unit.short_name().len()
        + unit.signature().map_or(0, str::len)
}

fn program_point_ref_heap(point: &results::CodeQueryProgramPointRef) -> usize {
    point.id.capacity() + point.procedure_id.capacity() + point.path.capacity()
}

pub(super) fn control_relation_heap(value: &ControlRelationValue) -> usize {
    project_file_heap(&value.file)
        + value.public.id.capacity()
        + value.public.procedure_id.capacity()
        + value.public.path.capacity()
        + program_point_ref_heap(&value.public.source)
        + program_point_ref_heap(&value.public.target)
        + value.public.controlling_edge_id.heap_bytes()
        + vec_storage(&value.public.uncovered_relations)
}

pub(super) fn semantic_trace_snapshot_heap(snapshot: &SemanticTraceSnapshot) -> usize {
    snapshot.public.heap_bytes()
        + snapshot.key.heap_bytes()
        + project_file_heap(&snapshot.file)
        + snapshot.stable_id.capacity()
}

pub(super) fn seed_owned_bytes(
    file: &ProjectFile,
    python_import: Option<&CodeQueryPythonImportSite>,
) -> usize {
    size_of::<SeedMatch>()
        + 2 * size_of::<usize>()
        + project_file_heap(file)
        + python_import.map_or(0, |site| {
            site.module.heap_bytes()
                + site.name.heap_bytes()
                + site.alias.heap_bytes()
                + site.modules.heap_bytes()
                + site.names.heap_bytes()
                + site.aliases.heap_bytes()
                + site.target_paths.heap_bytes()
                + vec_storage(&site.sites)
                + site
                    .sites
                    .iter()
                    .map(|leaf| {
                        leaf.module.heap_bytes()
                            + leaf.name.heap_bytes()
                            + leaf.alias.heap_bytes()
                            + leaf.target_paths.heap_bytes()
                    })
                    .sum::<usize>()
        })
}

pub(super) fn seed_captures_bytes(matched: &FactMatch) -> usize {
    // Capture slice and reservation each have an Arc header.
    size_of::<MemoryReservation>()
        + 4 * size_of::<usize>()
        + size_of_val(matched.captures.as_ref())
        + matched
            .captures
            .iter()
            .map(|capture| capture.name.capacity() + capture.text.capacity())
            .sum::<usize>()
}

pub(super) fn seed_row_bytes(file: &ProjectFile, matched: &FactMatch) -> usize {
    size_of::<PipelineRow>()
        + size_of::<PipelineTrace>()
        + seed_owned_bytes(file, None)
        + seed_captures_bytes(matched)
}

pub(super) fn query_step_heap_bytes(step: &QueryStep) -> usize {
    use QueryStep::*;

    match step {
        Filter(predicates) => predicates.heap_bytes(),
        SiblingArgument {
            selector,
            predicates,
        } => {
            predicates.heap_bytes()
                + match selector {
                    CallArgumentSelector::FormalName(name)
                    | CallArgumentSelector::FormalAnnotationType(name) => name.heap_bytes(),
                    CallArgumentSelector::FormalIndex(_) => 0,
                }
        }
        Project(columns) => columns.heap_bytes(),
        CaptureAnchor(name) => name.heap_bytes(),
        IdenticalCaptures { left, right } => left.heap_bytes() + right.heap_bytes(),
        ConfigurationAbsence(filter) => filter.heap_bytes(),
        ProgramPointById { id } => id.heap_bytes(),
        Typestate(step) => step.protocol_ref.namespace().len() + step.protocol_ref.name().len(),
        ValueFlow(step) => step.plan_ref.namespace().len() + step.plan_ref.name().len(),
        Taint(step) => step.taint_ref.namespace().len() + step.taint_ref.name().len(),
        ReferencesOf(f) | UsedBy(f) | Uses(f) => {
            vec_storage(&f.reference_kinds) + f.enclosing.heap_bytes()
        }
        CallInput(CallInputSelector::ParameterName(name)) => name.heap_bytes(),
        JsxAttributeValue(f) => f.element_name.heap_bytes() + f.property_name.heap_bytes(),
        ReceiverTargets(f) | PointsTo(f) | MemberTargets(f) => {
            f.capture.heap_bytes() + vec_storage(&f.member_form)
        }
        KeyedReadValue(f) => {
            f.runtime.heap_bytes()
                + f.global.heap_bytes()
                + f.container.heap_bytes()
                + match &f.key {
                    Some(KeyedReadKeySelector::ExactProperty(property)) => property.heap_bytes(),
                    Some(
                        KeyedReadKeySelector::ExactIndex(_)
                        | KeyedReadKeySelector::StaticProperty
                        | KeyedReadKeySelector::StaticIndexRange { .. },
                    )
                    | None => 0,
                }
        }
        FieldWriteValue(f) => f.receiver_identity_id.heap_bytes() + f.member_target_id.heap_bytes(),
        ResolvedCall(f) => f.resolves_to.heap_bytes() + f.receiver_type.heap_bytes(),
        ResolvedValue(f) => f.resolves_to.heap_bytes(),
        ExactExternalCallee(target) => target.heap_bytes(),
        CallArgument(
            CallArgumentSelector::FormalName(name)
            | CallArgumentSelector::FormalAnnotationType(name),
        ) => name.heap_bytes(),
        ResultContractFailureUses(f) => vec_storage(&f.provenances) + vec_storage(&f.consumers),
        AssignmentRelations(f) => vec_storage(&f.relations),
        DecoratorBindings(f) => {
            f.module.heap_bytes() + f.imported_name.heap_bytes() + f.annotation_type.heap_bytes()
        }
        OccurrencesOf(f) | OccurrencesIn(f) => {
            vec_storage(&f.classes) + vec_storage(&f.roles) + vec_storage(&f.namespaces)
        }
        BindingsIn(f) => vec_storage(&f.kinds) + f.names.heap_bytes() + vec_storage(&f.hoisting),
        CandidatesOf(f) => {
            vec_storage(&f.tiers)
                + vec_storage(&f.outcomes)
                + vec_storage(&f.rejection_reasons)
                + vec_storage(&f.boundaries)
        }
        EdgesOf(f) | EdgesFrom(f) => {
            vec_storage(&f.reference_kinds)
                + f.enclosing.heap_bytes()
                + vec_storage(&f.usage_kinds)
                + vec_storage(&f.relations)
                + vec_storage(&f.site_classes)
        }
        StateEventsOf(f) => {
            vec_storage(&f.classes) + vec_storage(&f.subjects) + vec_storage(&f.read_causes)
        }
        FlowRelationsOf(f) => vec_storage(&f.relations) + vec_storage(&f.certainties),
        ControlRelations(f) => vec_storage(&f.relations) + vec_storage(&f.exit_partitions),
        BranchRelations(f) => vec_storage(&f.relations),
        CppProvenance(f) => vec_storage(&f.rules),
        RewritePathsOf(f) => vec_storage(&f.domains) + vec_storage(&f.outcomes),
        DeclarationStateOf(f) => vec_storage(&f.origins),
        StatementFacts(_)
        | CppFacts(_)
        | EnclosingDecl
        | ProcedureOf
        | ProgramPointOf
        | CfgEntry
        | CfgExits
        | CfgSuccessorEdges
        | CfgPredecessorEdges
        | CfgEdgeSource
        | CfgEdgeTarget
        | ClassSet
        | AbsentMember(_)
        | Witness(_)
        | FileOf
        | ImportsOf
        | ImportersOf
        | PythonImportSite
        | PythonImportCycles
        | PythonCommentedOutCode
        | Supertypes(_)
        | Subtypes(_)
        | ClassHierarchy
        | ClassBases
        | ClassMro
        | MroMembers
        | PythonOverrides
        | PythonCallRelations
        | PythonOverrideSignatures
        | Members
        | Owner
        | Callers(_)
        | Callees(_)
        | CallSitesTo(_)
        | ContractCases { .. }
        | ValueTransfers { .. }
        | GuardedPaths { .. }
        | CallSitesFrom(_)
        | ReceiverOutcome
        | ReceiverEvidence
        | PointsToCandidates
        | CallShape
        | CallResults
        | ResultSubjectUses
        | CallArgumentGroups
        | CallArguments
        | CallBindings
        | CppBadStrncpySize
        | CppNetworkToHostFunctionAsArrayBound
        | CppNonConstantFormat
        | CppWrongNumberFormatArguments
        | CppTooManyFormatArguments
        | CppWrongTypeFormatArgument
        | CppNonPortablePrintf
        | CppOverflowingSnprintf
        | CallEffects
        | ResultContractCalls
        | CallResultContracts
        | CallResultObligations
        | ProcedureReturnProfile
        | PythonIteratorReturnProtocol
        | PythonBuiltinIdentity
        | PythonUninitializedVariable
        | PythonRaiseNotImplemented
        | PythonUnsafeCyclicImport
        | PythonDocumentation
        | PythonUselessClass
        | PythonAttributeShadowsMethod
        | PythonModificationOfDefaultValue
        | PythonOverlyComplexDelete
        | CallResultUse
        | PythonAssertionContext
        | TupleReturnAssignment
        | PythonImplicitStringConcatenation
        | TupleReturnGroups
        | LambdaForwarding
        | PythonFormatIssues
        | PythonUrlConstruction
        | PythonRaiseLegality
        | PythonSpecialMethodRaise
        | ResultContractUses
        | ResultContractOperationUses
        | NilnessOperations
        | SwitchCoverage
        | DetachedTaskTransfers
        | ProcedureEffects
        | CallableSignature
        | LiteralOccurrences
        | CallableMetrics
        | SignatureParameters
        | CallableApplicability
        | OverloadSelection
        | MemberSelection
        | DispatchOutcome
        | DispatchTargets
        | MemberFamily
        | FamilyEdges
        | OccurrenceTarget
        | ScopeOf
        | ScopeAncestors
        | BindingOf(_)
        | PythonComparisonConstants
        | PythonComparisonUsingIs
        | PythonComparisonUsingIsNonPortable
        | BindingOccurrence
        | BindingUses
        | PythonVariableOf
        | PythonVariableDefinitions
        | PythonVariableUses
        | PythonVariablePeers
        | PythonVariableNestedLoops
        | IdenticalOperands
        | PythonMissingSelf
        | CandidateHierarchy
        | CandidateTarget
        | EdgeTarget
        | BindingInitializerCallsOf
        | SelectedPropertyRelationsOf
        | FieldWritesOf
        | FieldReadsOf
        | FlowSource
        | FlowTarget
        | DirectivesOf
        | CppExpressions
        | CppInconsistentLoopDirection
        | CppUnsafeArrayForDaysOfTheYear
        | LoopRelations
        | FailureHandlerState
        | StatementReachability
        | PendingCleanupFlows
        | RustMarkerImplsOf
        | RustPointerFindings
        | GuardsOf
        | LocksHeldAt
        | TargetOf
        | FileTargetOwnershipOf
        | SourceSetOf
        | TopologyEdgesOf
        | BuildConfigurationOf
        | SegmentsOf(_)
        | SegmentTarget
        | Generates
        | GeneratedBy
        | ImplementationOf
        | StubsOf
        | ExportTarget
        | LeftOf
        | RightOf
        | CallInput(CallInputSelector::Receiver | CallInputSelector::ParameterIndex(_))
        | CallArgument(CallArgumentSelector::FormalIndex(_)) => 0,
    }
}

pub(super) fn call_site_heap_bytes(site: &CallSiteValue) -> usize {
    let CallSiteValue(call, _, id, point, site_id, identities, evidence, _, _, _, _) = site;
    project_file_heap(&call.file)
        + call.arguments.capacity()
            * size_of::<crate::analyzer::usages::call_relations::CallArgument>()
        + call
            .arguments
            .iter()
            .map(|argument| argument.name.heap_bytes() + argument.formal_name.heap_bytes())
            .sum::<usize>()
        + id.heap_bytes()
        + point.heap_bytes()
        + site_id.heap_bytes()
        + identities.argument_identities.heap_bytes()
        + identities.caller_parameter_identities.heap_bytes()
        + evidence.as_ref().map_or(0, |evidence| {
            evidence.target_id.heap_bytes()
                + evidence.target_fq_name.heap_bytes()
                + evidence.reason.heap_bytes()
        })
}

fn merged_call_site_heap_bytes(existing: &CallSiteValue, other: &CallSiteValue) -> usize {
    fn merged_optional_string_heap_bytes(left: &Option<String>, right: &Option<String>) -> usize {
        match (left, right) {
            (Some(existing), Some(candidate)) => {
                if candidate < existing {
                    candidate.heap_bytes()
                } else {
                    existing.heap_bytes()
                }
            }
            (Some(one), None) | (None, Some(one)) => one.heap_bytes(),
            (None, None) => 0,
        }
    }

    let binding_site = if existing.should_adopt_binding(other) {
        &other.0
    } else {
        &existing.0
    };
    let merged_unsettled =
        super::CallSiteTargetEvidence::merged_is_unsettled(existing.6.as_ref(), other.6.as_ref());
    let semantic_site = if existing.should_adopt_semantic(other) {
        other
    } else {
        existing
    };
    let facts_site = if existing.should_adopt_facts(other) {
        &other.5
    } else {
        &existing.5
    };
    let evidence_bytes = match (&existing.6, &other.6) {
        (Some(l), Some(r)) => {
            merged_optional_string_heap_bytes(&l.target_id, &r.target_id)
                + merged_optional_string_heap_bytes(&l.target_fq_name, &r.target_fq_name)
                + merged_optional_string_heap_bytes(&l.reason, &r.reason)
        }
        (Some(one), None) | (None, Some(one)) => {
            one.target_id.heap_bytes() + one.target_fq_name.heap_bytes() + one.reason.heap_bytes()
        }
        (None, None) => 0,
    };
    project_file_heap(&existing.0.file)
        + binding_site.arguments.capacity()
            * size_of::<crate::analyzer::usages::call_relations::CallArgument>()
        + binding_site
            .arguments
            .iter()
            .map(|argument| {
                argument.name.heap_bytes()
                    + if merged_unsettled {
                        0
                    } else {
                        argument.formal_name.heap_bytes()
                    }
            })
            .sum::<usize>()
        + semantic_site.2.heap_bytes()
        + semantic_site.3.heap_bytes()
        + semantic_site.4.heap_bytes()
        + facts_site.argument_identities.heap_bytes()
        + facts_site.caller_parameter_identities.heap_bytes()
        + evidence_bytes
}

pub(super) fn call_site_merge_growth_bytes(
    existing: &CallSiteValue,
    other: &CallSiteValue,
) -> usize {
    merged_call_site_heap_bytes(existing, other).saturating_sub(call_site_heap_bytes(existing))
}

pub(super) fn expression_site_merge_growth_bytes(
    existing: &ExpressionSiteValue,
    other: &ExpressionSiteValue,
) -> usize {
    let merged_unsettled = super::CallSiteTargetEvidence::merged_is_unsettled(
        existing.call_site.6.as_ref(),
        other.call_site.6.as_ref(),
    );
    let input_bytes = match (&existing.input, &other.input) {
        (
            ExpressionInput::Parameter {
                name: left_name,
                actual_name,
                ..
            },
            ExpressionInput::Parameter {
                name: right_name, ..
            },
        ) => {
            let name_bytes = if merged_unsettled {
                0
            } else {
                match (left_name, right_name) {
                    (Some(l), Some(r)) => {
                        if r < l {
                            r.heap_bytes()
                        } else {
                            l.heap_bytes()
                        }
                    }
                    _ => 0,
                }
            };
            name_bytes + actual_name.heap_bytes()
        }
        _ => 0,
    };
    let merged_bytes =
        merged_call_site_heap_bytes(&existing.call_site, &other.call_site) + input_bytes;
    merged_bytes.saturating_sub(expression_site_heap_bytes(existing))
}

pub(super) fn expression_site_heap_bytes(site: &ExpressionSiteValue) -> usize {
    call_site_heap_bytes(&site.call_site)
        + match &site.input {
            ExpressionInput::Receiver => 0,
            ExpressionInput::Parameter {
                name, actual_name, ..
            } => name.heap_bytes() + actual_name.heap_bytes(),
        }
}

fn receiver_analysis_heap_bytes(value: &ReceiverAnalysisValue) -> usize {
    let site = &value.report.site;
    value.capture.heap_bytes()
        + value.site_id.heap_bytes()
        + value.site_ast_id.heap_bytes()
        + project_file_heap(&site.file)
        + site.text.heap_bytes()
        + site.syntax_kind.heap_bytes()
        + site.member_name.heap_bytes()
        + vec_storage(&value.member_forms)
        + match &value.report.analysis {
            ReceiverQueryAnalysis::Values(outcome) => outcome.heap_bytes(),
            ReceiverQueryAnalysis::MemberTargets(outcome) => outcome.heap_bytes(),
        }
        + vec_storage(&value.report.definition_diagnostics)
        + value
            .report
            .definition_diagnostics
            .iter()
            .map(|diagnostic| {
                diagnostic.kind.heap_bytes()
                    + diagnostic.message.heap_bytes()
                    + diagnostic
                        .claim
                        .as_ref()
                        .map_or(0, |claim| claim.subjects.heap_bytes())
            })
            .sum::<usize>()
        + value.report.points_to.as_ref().map_or(0, |result| {
            size_of_val(result.observations())
                + result
                    .observations()
                    .iter()
                    .map(|observation| {
                        let candidates = observation.objects().candidates();
                        size_of_val(candidates)
                            + candidates
                                .iter()
                                .map(|candidate| size_of_val(candidate.provenance()))
                                .sum::<usize>()
                    })
                    .sum::<usize>()
        })
}

fn literal_occurrence_heap_bytes(value: &LiteralOccurrenceValue) -> usize {
    let row = &value.row;
    project_file_heap(&value.file)
        + row.id.heap_bytes()
        + row.scope_id.heap_bytes()
        + row.path.heap_bytes()
        + row.identity.heap_bytes()
        + row.parent_call_id.heap_bytes()
}

fn decorated_parameter_heap_bytes(value: &DecoratedParameterValue) -> usize {
    let row = &value.row;
    project_file_heap(&value.file)
        + row.id.heap_bytes()
        + row.parameter_id.heap_bytes()
        + row.decorator_id.heap_bytes()
        + row.path.heap_bytes()
        + row.owner_id.heap_bytes()
        + row.procedure_id.heap_bytes()
        + row.value_id.heap_bytes()
        + row.port_id.heap_bytes()
        + row.decorator_name.heap_bytes()
        + row.annotation_fq_name.heap_bytes()
        + row.local_name.heap_bytes()
        + row.imported_name.heap_bytes()
        + row.module.heap_bytes()
        + row.reason.heap_bytes()
        + row.annotation_type.heap_bytes()
        + row.annotation_artifact.heap_bytes()
        + value.semantic.heap_bytes()
}

fn semantic_pipeline_value_heap_bytes(value: &SemanticPipelineValue) -> usize {
    use SemanticPipelineValue::*;
    match value {
        Procedure(v) => size_of_val(v.as_ref()),
        ProcedureReference(v) => {
            size_of_val(v.as_ref())
                + v.public.id.heap_bytes()
                + v.public.path.heap_bytes()
                + v.public.artifact_id.heap_bytes()
                + v.public.evidence.heap_bytes()
                + size_of_val(v.source_range_holes.as_ref())
        }
        ProgramPoint(v) => size_of_val(v.as_ref()),
        ProgramPointReference(v) => {
            size_of_val(v.as_ref())
                + v.public.id.heap_bytes()
                + v.public.path.heap_bytes()
                + v.public.procedure_id.heap_bytes()
                + v.public.evidence.heap_bytes()
        }
        ControlEdge(v) => size_of_val(v.as_ref()),
        ControlEdgeReference(v) => {
            size_of_val(v.as_ref())
                + v.public.id.heap_bytes()
                + v.public.path.heap_bytes()
                + v.public.procedure_id.heap_bytes()
                + program_point_ref_heap(&v.public.source)
                + program_point_ref_heap(&v.public.target)
                + v.public.evidence.heap_bytes()
        }
        CallResult(v) => {
            size_of_val(v.as_ref()) + v.site_id.heap_bytes() + v.site_ast_id.heap_bytes()
        }
        TypestateFinding(v) => size_of_val(v.as_ref()) + v.public.heap_bytes(),
        TypestateWitness(v) => size_of_val(v.as_ref()) + v.public.heap_bytes(),
        FlowEndpoint(v) => size_of_val(v.as_ref()),
        FlowWitness(v) => size_of_val(v.as_ref()) + v.public.heap_bytes(),
        AbsentMemberWitness(v) => size_of_val(v.as_ref()) + v.public.heap_bytes(),
        TaintFinding(v) => size_of_val(v.as_ref()),
        RustMarkerImpl(v) => size_of_val(v.as_ref()),
        RustPointerFinding(v) => size_of_val(v.as_ref()),
    }
}

fn pipeline_via_heap_bytes(via: &PipelineVia) -> usize {
    match via {
        PipelineVia::ReferenceSite(site) => {
            size_of::<ReferenceSiteValue>() + project_file_heap(&site.file)
        }
        PipelineVia::CallSite(site) => size_of::<CallSiteValue>() + call_site_heap_bytes(site),
    }
}

pub(super) fn pipeline_trace_value_heap_bytes(value: &PipelineTraceValue) -> usize {
    match value {
        PipelineTraceValue::StructuralMatch(_) => 0,
        PipelineTraceValue::Declaration(decl) => code_unit_heap(&decl.unit),
        PipelineTraceValue::Semantic(_) => 0,
        PipelineTraceValue::PreparedSemantic(snapshot) => {
            BudgetedArc::<SemanticTraceSnapshot>::allocation_bytes(semantic_trace_snapshot_heap(
                snapshot,
            ))
        }
        PipelineTraceValue::File(file) => project_file_heap(file),
        PipelineTraceValue::ReferenceSite(site) => {
            size_of::<ReferenceSiteValue>() + project_file_heap(&site.file)
        }
        PipelineTraceValue::CallSite(site) => {
            size_of::<CallSiteValue>() + call_site_heap_bytes(site)
        }
        PipelineTraceValue::ExpressionSite(site) => {
            size_of::<ExpressionSiteValue>() + expression_site_heap_bytes(site)
        }
        PipelineTraceValue::JsxAttributeValue(_) => size_of::<JsxAttributeValue>(),
        PipelineTraceValue::ReceiverAnalysis(value)
        | PipelineTraceValue::MemberTargetAnalysis(value)
        | PipelineTraceValue::ReceiverOutcome(value) => {
            size_of::<ReceiverAnalysisValue>() + receiver_analysis_heap_bytes(value)
        }
        PipelineTraceValue::ReceiverEvidence(value) => {
            size_of::<ReceiverEvidenceValue>()
                + receiver_analysis_heap_bytes(&value.receiver)
                + value.id.heap_bytes()
                + value.parent_evidence_id.heap_bytes()
                + value.value.heap_bytes()
        }
        PipelineTraceValue::PointsToCandidate(_) => size_of::<PointsToCandidateValue>(),
        PipelineTraceValue::FieldWriteValue(_) => size_of::<FieldWriteValue>(),
        PipelineTraceValue::RuntimeKeyedReadValue(v) => {
            size_of::<RuntimeKeyedReadValue>() + project_file_heap(&v.file)
        }
        PipelineTraceValue::CallShape(_) => size_of::<CallShapeValue>(),
        PipelineTraceValue::CallArgumentGroup(_) => size_of::<CallArgumentGroupValue>(),
        PipelineTraceValue::CallArgument(_) => size_of::<CallArgumentValue>(),
        PipelineTraceValue::CallBinding(_) => size_of::<CallBindingValue>(),
        PipelineTraceValue::CallEffect(_) => size_of::<CallEffectValue>(),
        PipelineTraceValue::CallResultContract(_) => size_of::<CallResultContractValue>(),
        PipelineTraceValue::CallResultObligation(_) => size_of::<CallResultObligationValue>(),
        PipelineTraceValue::ResultSubjectUse(_) => size_of::<ResultSubjectUseValue>(),
        PipelineTraceValue::ResultContractUse(_) => size_of::<ResultContractUseValue>(),
        PipelineTraceValue::ResultContractFailureUse(_) => {
            size_of::<ResultContractFailureUseValue>()
        }
        PipelineTraceValue::NilnessOperation(_) => size_of::<NilnessOperationValue>(),
        PipelineTraceValue::SwitchCoverage(_) => size_of::<SwitchCoverageValue>(),
        PipelineTraceValue::AssignmentRelation(value) => {
            size_of::<AssignmentRelationValue>() + value.name.as_ref().map_or(0, String::capacity)
        }
        PipelineTraceValue::ClassSetRow(_) => size_of::<ClassSetRowValue>(),
        PipelineTraceValue::AbsentMemberFinding(value) => absent_member_finding_bytes(value),
        PipelineTraceValue::DetachedTaskTransfer(_) => size_of::<DetachedTaskTransferValue>(),
        PipelineTraceValue::ProcedureEffect(_) => size_of::<ProcedureEffectValue>(),
        PipelineTraceValue::CallableSignature(_) => size_of::<CallableSignatureValue>(),
        PipelineTraceValue::LiteralOccurrence(v) => {
            size_of::<LiteralOccurrenceValue>() + literal_occurrence_heap_bytes(v)
        }
        PipelineTraceValue::CallableMetrics(_) => size_of::<CallableMetricsValue>(),
        PipelineTraceValue::SignatureParameter(_) => size_of::<SignatureParameterValue>(),
        PipelineTraceValue::DecoratedParameter(v) => {
            size_of::<DecoratedParameterValue>() + decorated_parameter_heap_bytes(v)
        }
        PipelineTraceValue::CallableApplicability(_) => size_of::<CallableApplicabilityValue>(),
        PipelineTraceValue::OverloadSelection(_) => size_of::<OverloadSelectionValue>(),
        PipelineTraceValue::MemberSelection(_) => size_of::<MemberSelectionValue>(),
        PipelineTraceValue::DispatchOutcome(_) => size_of::<DispatchSiteValue>(),
        PipelineTraceValue::DispatchTarget(_) => size_of::<DispatchTargetValue>(),
        PipelineTraceValue::MemberFamily(_) => size_of::<MemberFamilyValue>(),
        PipelineTraceValue::MemberFamilyEdge(_) => size_of::<MemberFamilyEdgeValue>(),
        PipelineTraceValue::PythonHierarchyFact(_) => size_of::<PythonHierarchyFactValue>(),
        PipelineTraceValue::Occurrence(_) => size_of::<OccurrenceValue>(),
        PipelineTraceValue::LexicalScope(_) => size_of::<ScopeValue>(),
        PipelineTraceValue::Binding(v) => project_file_heap(&v.file),
        PipelineTraceValue::ResolutionCandidate(_) => size_of::<CandidateValue>(),
        PipelineTraceValue::CandidateHop(_) => size_of::<CandidateHopValue>(),
        PipelineTraceValue::GenerationSite(_) => size_of::<materialization::GenerationSiteValue>(),
        PipelineTraceValue::Export(_) => size_of::<materialization::ExportValue>(),
        PipelineTraceValue::DeclarationState(_) => {
            size_of::<materialization::DeclarationStateValue>()
        }
        PipelineTraceValue::ReferenceEdge(_) => size_of::<EdgeValue>(),
        PipelineTraceValue::StateEvent(_) => size_of::<StateEventValue>(),
        PipelineTraceValue::BindingInitializerCall(_) => size_of::<BindingInitializerCallValue>(),
        PipelineTraceValue::FieldWrite(_) => {
            size_of::<field_access::FieldAccessValue<CodeQueryFieldWrite>>()
        }
        PipelineTraceValue::FieldRead(_) => {
            size_of::<field_access::FieldAccessValue<CodeQueryFieldRead>>()
        }
        PipelineTraceValue::FlowRelation(_) => size_of::<FlowRelationValue>(),
        PipelineTraceValue::ControlRelation(_) => 0,
        PipelineTraceValue::BranchRelation(_) => size_of::<BranchRelationValue>(),
        PipelineTraceValue::GuardedPath(value) => value.heap_bytes(),
        PipelineTraceValue::ContractCase(value) => value.heap_bytes(),
        PipelineTraceValue::ValueTransfer(value) => value.heap_bytes(),
        PipelineTraceValue::LoopRelation(_) => size_of::<LoopRelationValue>(),
        PipelineTraceValue::Directive(_) => 0,
        PipelineTraceValue::CppExpression(_) => size_of::<CppExpressionValue>(),
        PipelineTraceValue::FailureHandlerState(_) => size_of::<FailureHandlerStateValue>(),
        PipelineTraceValue::StatementReachability(_) => size_of::<StatementReachabilityValue>(),
        PipelineTraceValue::PendingCleanupFlow(_) => size_of::<PendingCleanupFlowValue>(),
        PipelineTraceValue::PythonRuleFact(_) => size_of::<PythonRuleFactValue>(),
        PipelineTraceValue::Guard(_) => size_of::<GuardValue>(),
        PipelineTraceValue::LockHeld(value) => lock_held_heap_bytes(value),
        PipelineTraceValue::FileTargetOwnership(value) => {
            std::mem::size_of::<FileTargetOwnershipValue>()
                + project_file_heap(&value.file)
                + value.row.path.capacity()
                + value.row.target_id.capacity()
                + value.row.build_project_id.capacity()
                + value.row.build_file.capacity()
        }
        PipelineTraceValue::SourceSet(_) | PipelineTraceValue::BuildTarget(_) => {
            size_of::<TopologyEntityValue>()
        }
        PipelineTraceValue::TopologyEdge(_) => size_of::<TopologyEdgeValue>(),
        PipelineTraceValue::BuildConfiguration(_) => {
            size_of::<build_configuration_rows::BuildConfigurationValue>()
        }
        PipelineTraceValue::RewritePath(_) => size_of::<RewritePathValue>(),
        PipelineTraceValue::QualifiedPath(_) => size_of::<PathValue>(),
        PipelineTraceValue::PathSegment(_) => size_of::<SegmentValue>(),
        PipelineTraceValue::ConfigurationFact(_) => size_of::<ConfigurationFactValue>(),
        PipelineTraceValue::CrossDomain(value) => cross_domain_heap_bytes(value),
        PipelineTraceValue::DependencyEvidence(_) => size_of::<DependencyEvidenceValue>(),
    }
}

fn cross_domain_heap_bytes(value: &CrossDomainValue) -> usize {
    match value {
        CrossDomainValue::DependencyConfiguration(value) => {
            size_of::<CrossDomainValue>()
                + size_of_val(value.as_ref())
                + value.mapping_id.capacity()
                + value.owner.capacity()
                + size_of::<PipelineValue>()
                + pipeline_value_heap_bytes(&value.code)
        }
        CrossDomainValue::Correlated { key, .. } => size_of::<CrossDomainValue>() + key.capacity(),
        CrossDomainValue::ConfigurationCode { code, key, .. } => {
            size_of::<CrossDomainValue>()
                + key.capacity()
                + size_of::<PipelineValue>()
                + pipeline_value_heap_bytes(code)
        }
        CrossDomainValue::ConfigurationCodeAbsent { key, .. } => {
            size_of::<CrossDomainValue>() + key.capacity()
        }
        CrossDomainValue::CodeWitness(value) => {
            size_of::<CrossDomainValue>()
                + size_of::<PipelineValue>()
                + pipeline_value_heap_bytes(value)
        }
        CrossDomainValue::ConfigurationWitness(_) => size_of::<CrossDomainValue>(),
    }
}

pub(super) fn pipeline_trace_step_bytes(step: &PipelineTraceStep) -> usize {
    pipeline_trace_step_bytes_with_op(
        query_step_heap_bytes(&step.op),
        &step.value,
        step.via.as_ref(),
    )
}

pub(super) fn pipeline_trace_step_bytes_with_op(
    op_bytes: usize,
    value: &PipelineTraceValue,
    via: Option<&PipelineVia>,
) -> usize {
    size_of::<QueryStep>()
        + op_bytes
        + pipeline_trace_value_heap_bytes(value)
        + via.map_or(0, pipeline_via_heap_bytes)
}

pub(super) fn expansion_step_bytes(
    op_bytes: usize,
    expansion: &[(PipelineTraceValue, Option<PipelineVia>)],
) -> usize {
    expansion.iter().fold(0_usize, |acc, (value, via)| {
        acc.saturating_add(BudgetedArc::<PipelineTraceStep>::allocation_bytes(
            pipeline_trace_step_bytes_with_op(op_bytes, value, via.as_ref()),
        ))
    })
}

pub(super) fn pipeline_value_heap_bytes(value: &PipelineValue) -> usize {
    match value {
        PipelineValue::StructuralMatch(_) => 0,
        PipelineValue::Declaration(decl) => code_unit_heap(&decl.unit),
        PipelineValue::Semantic(value) => semantic_pipeline_value_heap_bytes(value),
        PipelineValue::File(file) => project_file_heap(file),
        PipelineValue::ReferenceSite(site) => {
            size_of::<ReferenceSiteValue>() + project_file_heap(&site.file)
        }
        PipelineValue::CallSite(site) => size_of::<CallSiteValue>() + call_site_heap_bytes(site),
        PipelineValue::ExpressionSite(site) => {
            size_of::<ExpressionSiteValue>() + expression_site_heap_bytes(site)
        }
        PipelineValue::JsxAttributeValue(_) => size_of::<JsxAttributeValue>(),
        PipelineValue::ReceiverAnalysis(value)
        | PipelineValue::MemberTargetAnalysis(value)
        | PipelineValue::ReceiverOutcome(value) => {
            size_of::<ReceiverAnalysisValue>() + receiver_analysis_heap_bytes(value)
        }
        PipelineValue::ReceiverEvidence(value) => {
            size_of::<ReceiverEvidenceValue>()
                + receiver_analysis_heap_bytes(&value.receiver)
                + value.id.heap_bytes()
                + value.parent_evidence_id.heap_bytes()
                + value.value.heap_bytes()
        }
        PipelineValue::PointsToCandidate(_) => size_of::<PointsToCandidateValue>(),
        PipelineValue::FieldWriteValue(_) => size_of::<FieldWriteValue>(),
        PipelineValue::RuntimeKeyedReadValue(v) => {
            size_of::<RuntimeKeyedReadValue>() + project_file_heap(&v.file)
        }
        PipelineValue::CallShape(_) => size_of::<CallShapeValue>(),
        PipelineValue::CallArgumentGroup(_) => size_of::<CallArgumentGroupValue>(),
        PipelineValue::CallArgument(_) => size_of::<CallArgumentValue>(),
        PipelineValue::CallBinding(_) => size_of::<CallBindingValue>(),
        PipelineValue::CallEffect(_) => size_of::<CallEffectValue>(),
        PipelineValue::CallResultContract(_) => size_of::<CallResultContractValue>(),
        PipelineValue::CallResultObligation(_) => size_of::<CallResultObligationValue>(),
        PipelineValue::ResultSubjectUse(_) => size_of::<ResultSubjectUseValue>(),
        PipelineValue::ResultContractUse(_) => size_of::<ResultContractUseValue>(),
        PipelineValue::ResultContractFailureUse(_) => size_of::<ResultContractFailureUseValue>(),
        PipelineValue::NilnessOperation(_) => size_of::<NilnessOperationValue>(),
        PipelineValue::SwitchCoverage(_) => size_of::<SwitchCoverageValue>(),
        PipelineValue::AssignmentRelation(value) => {
            size_of::<AssignmentRelationValue>() + value.name.as_ref().map_or(0, String::capacity)
        }
        PipelineValue::ClassSetRow(_) => size_of::<ClassSetRowValue>(),
        PipelineValue::AbsentMemberFinding(value) => absent_member_finding_bytes(value),
        PipelineValue::DetachedTaskTransfer(_) => size_of::<DetachedTaskTransferValue>(),
        PipelineValue::ProcedureEffect(_) => size_of::<ProcedureEffectValue>(),
        PipelineValue::CallableSignature(_) => size_of::<CallableSignatureValue>(),
        PipelineValue::LiteralOccurrence(v) => {
            size_of::<LiteralOccurrenceValue>() + literal_occurrence_heap_bytes(v)
        }
        PipelineValue::CallableMetrics(_) => size_of::<CallableMetricsValue>(),
        PipelineValue::SignatureParameter(_) => size_of::<SignatureParameterValue>(),
        PipelineValue::DecoratedParameter(v) => {
            size_of::<DecoratedParameterValue>() + decorated_parameter_heap_bytes(v)
        }
        PipelineValue::CallableApplicability(_) => size_of::<CallableApplicabilityValue>(),
        PipelineValue::OverloadSelection(_) => size_of::<OverloadSelectionValue>(),
        PipelineValue::MemberSelection(_) => size_of::<MemberSelectionValue>(),
        PipelineValue::DispatchOutcome(_) => size_of::<DispatchSiteValue>(),
        PipelineValue::DispatchTarget(_) => size_of::<DispatchTargetValue>(),
        PipelineValue::MemberFamily(_) => size_of::<MemberFamilyValue>(),
        PipelineValue::MemberFamilyEdge(_) => size_of::<MemberFamilyEdgeValue>(),
        PipelineValue::PythonHierarchyFact(_) => size_of::<PythonHierarchyFactValue>(),
        PipelineValue::Occurrence(_) => size_of::<OccurrenceValue>(),
        PipelineValue::LexicalScope(_) => size_of::<ScopeValue>(),
        PipelineValue::Binding(v) => project_file_heap(&v.file),
        PipelineValue::ResolutionCandidate(_) => size_of::<CandidateValue>(),
        PipelineValue::CandidateHop(_) => size_of::<CandidateHopValue>(),
        PipelineValue::GenerationSite(_) => size_of::<materialization::GenerationSiteValue>(),
        PipelineValue::Export(_) => size_of::<materialization::ExportValue>(),
        PipelineValue::DeclarationState(_) => size_of::<materialization::DeclarationStateValue>(),
        PipelineValue::ReferenceEdge(_) => size_of::<EdgeValue>(),
        PipelineValue::StateEvent(_) => size_of::<StateEventValue>(),
        PipelineValue::BindingInitializerCall(_) => size_of::<BindingInitializerCallValue>(),
        PipelineValue::FieldWrite(_) => {
            size_of::<field_access::FieldAccessValue<CodeQueryFieldWrite>>()
        }
        PipelineValue::FieldRead(_) => {
            size_of::<field_access::FieldAccessValue<CodeQueryFieldRead>>()
        }
        PipelineValue::FlowRelation(_) => size_of::<FlowRelationValue>(),
        PipelineValue::ControlRelation(_) => 0,
        PipelineValue::BranchRelation(_) => size_of::<BranchRelationValue>(),
        PipelineValue::GuardedPath(value) => value.heap_bytes(),
        PipelineValue::ContractCase(value) => value.heap_bytes(),
        PipelineValue::ValueTransfer(value) => value.heap_bytes(),
        PipelineValue::LoopRelation(_) => size_of::<LoopRelationValue>(),
        PipelineValue::Directive(_) => 0,
        PipelineValue::CppExpression(_) => size_of::<CppExpressionValue>(),
        PipelineValue::FailureHandlerState(_) => size_of::<FailureHandlerStateValue>(),
        PipelineValue::StatementReachability(_) => size_of::<StatementReachabilityValue>(),
        PipelineValue::PendingCleanupFlow(_) => size_of::<PendingCleanupFlowValue>(),
        PipelineValue::PythonRuleFact(_) => size_of::<PythonRuleFactValue>(),
        PipelineValue::Guard(_) => size_of::<GuardValue>(),
        PipelineValue::LockHeld(value) => lock_held_heap_bytes(value),
        PipelineValue::FileTargetOwnership(value) => {
            std::mem::size_of::<FileTargetOwnershipValue>()
                + project_file_heap(&value.file)
                + value.row.path.capacity()
                + value.row.target_id.capacity()
                + value.row.build_project_id.capacity()
                + value.row.build_file.capacity()
        }
        PipelineValue::SourceSet(_) | PipelineValue::BuildTarget(_) => {
            size_of::<TopologyEntityValue>()
        }
        PipelineValue::TopologyEdge(_) => size_of::<TopologyEdgeValue>(),
        PipelineValue::BuildConfiguration(_) => {
            size_of::<build_configuration_rows::BuildConfigurationValue>()
        }
        PipelineValue::RewritePath(_) => size_of::<RewritePathValue>(),
        PipelineValue::QualifiedPath(_) => size_of::<PathValue>(),
        PipelineValue::PathSegment(_) => size_of::<SegmentValue>(),
        PipelineValue::ConfigurationFact(_) => size_of::<ConfigurationFactValue>(),
        PipelineValue::CrossDomain(value) => cross_domain_heap_bytes(value),
        PipelineValue::Pair(_) => 0,
        PipelineValue::DependencyEvidence(_) => size_of::<DependencyEvidenceValue>(),
    }
}

fn lock_held_heap_bytes(value: &LockHeldValue) -> usize {
    let row = &value.row;
    let identity = &row.lock.identity;
    size_of::<LockHeldValue>()
        + project_file_heap(&value.file)
        + row.id.capacity()
        + row.procedure_id.capacity()
        + row.path.capacity()
        + identity.path.capacity() * size_of::<String>()
        + identity.path.iter().map(String::capacity).sum::<usize>()
        + identity
            .root
            .as_ref()
            .map_or(0, |root| root.name.capacity())
        + identity.class.as_ref().map_or(0, String::capacity)
        + row
            .cause
            .as_ref()
            .and_then(|cause| cause.detail.as_ref())
            .map_or(0, String::capacity)
        + row
            .cause
            .as_ref()
            .and_then(|cause| cause.control_gap.as_ref())
            .map_or(0, |gap| gap.detail.capacity())
}

// Keys keep the CodeUnit and its source alive after their input rows drop.
fn pipeline_key_code_unit_heap(unit: &CodeUnit) -> usize {
    unit.retained_bytes().saturating_sub(size_of::<CodeUnit>())
}

pub(super) fn pipeline_key_bytes(key: &PipelineKey) -> usize {
    let base = size_of::<(PipelineKey, usize)>() + 16;
    let extra = match key {
        PipelineKey::Pair(pair) => size_of_val(pair.as_ref())
            .saturating_add(pipeline_key_bytes(&pair[0]).saturating_sub(base))
            .saturating_add(pipeline_key_bytes(&pair[1]).saturating_sub(base)),
        PipelineKey::StructuralMatch(file, _, _)
        | PipelineKey::File(file)
        | PipelineKey::ReceiverAnalysis(_, file, _)
        | PipelineKey::MemberTargetAnalysis(_, file, _) => file.retained_heap_bytes(),
        PipelineKey::Declaration(decl) => pipeline_key_code_unit_heap(&decl.unit),
        PipelineKey::ReferenceSite(site) => site
            .file
            .retained_heap_bytes()
            .saturating_add(pipeline_key_code_unit_heap(&site.target.unit))
            .saturating_add(
                site.enclosing
                    .as_ref()
                    .map_or(0, |d| pipeline_key_code_unit_heap(&d.unit)),
            ),
        PipelineKey::CallSite(site) => call_site_heap_bytes(site)
            .saturating_sub(project_file_heap(&site.0.file))
            .saturating_add(site.0.file.retained_heap_bytes())
            .saturating_add(pipeline_key_code_unit_heap(&site.0.caller))
            .saturating_add(pipeline_key_code_unit_heap(&site.0.callee)),
        PipelineKey::ExpressionSite(site) => expression_site_heap_bytes(site)
            .saturating_sub(project_file_heap(&site.call_site.0.file))
            .saturating_add(site.call_site.0.file.retained_heap_bytes())
            .saturating_add(pipeline_key_code_unit_heap(&site.call_site.0.caller))
            .saturating_add(pipeline_key_code_unit_heap(&site.call_site.0.callee)),
        PipelineKey::JsxAttributeValue(id)
        | PipelineKey::RuntimeKeyedReadValue(id)
        | PipelineKey::ResultSubjectUse(id)
        | PipelineKey::ResultContractUse(id)
        | PipelineKey::ResultContractFailureUse(id)
        | PipelineKey::NilnessOperation(id)
        | PipelineKey::SwitchCoverage(id)
        | PipelineKey::AssignmentRelation(id)
        | PipelineKey::ClassSetRow(id)
        | PipelineKey::AbsentMemberFinding(id)
        | PipelineKey::DetachedTaskTransfer(id)
        | PipelineKey::ProcedureEffect(id)
        | PipelineKey::CallableSignature(id)
        | PipelineKey::CallableMetrics(id)
        | PipelineKey::SignatureParameter(id)
        | PipelineKey::DecoratedParameter(id)
        | PipelineKey::MemberFamily(id)
        | PipelineKey::MemberFamilyEdge(id)
        | PipelineKey::PythonHierarchyFact(id)
        | PipelineKey::BindingInitializerCall(id)
        | PipelineKey::FieldWrite(id)
        | PipelineKey::FieldRead(id)
        | PipelineKey::GuardedPath(id)
        | PipelineKey::ContractCase(id)
        | PipelineKey::ValueTransfer(id)
        | PipelineKey::LoopRelation(id)
        | PipelineKey::CppExpression(id)
        | PipelineKey::StatementReachability(id)
        | PipelineKey::PendingCleanupFlow(id)
        | PipelineKey::LockHeld(id)
        | PipelineKey::BuildConfiguration(id)
        | PipelineKey::DependencyEvidence(id)
        | PipelineKey::Directive(id) => id.capacity(),
        PipelineKey::ReceiverOutcome(file, id)
        | PipelineKey::ReceiverEvidence(file, id)
        | PipelineKey::PointsToCandidate(file, id)
        | PipelineKey::FieldWriteValue(file, id)
        | PipelineKey::CallShape(file, id)
        | PipelineKey::CallArgumentGroup(file, id)
        | PipelineKey::CallArgument(file, id)
        | PipelineKey::CallBinding(file, id)
        | PipelineKey::CallEffect(file, id)
        | PipelineKey::CallResultContract(file, id)
        | PipelineKey::CallResultObligation(file, id)
        | PipelineKey::LiteralOccurrence(file, id)
        | PipelineKey::CallableApplicability(file, id)
        | PipelineKey::OverloadSelection(file, id)
        | PipelineKey::MemberSelection(file, id)
        | PipelineKey::DispatchOutcome(file, id)
        | PipelineKey::BranchRelation(file, id)
        | PipelineKey::FailureHandlerState(file, id)
        | PipelineKey::PythonRuleFact(file, id) => {
            file.retained_heap_bytes().saturating_add(id.capacity())
        }
        PipelineKey::DispatchTarget(file, id, root) => file
            .retained_heap_bytes()
            .saturating_add(id.capacity())
            .saturating_add(root.capacity()),
        PipelineKey::Occurrence(k) => k.file.retained_heap_bytes(),
        PipelineKey::LexicalScope(k) => k.file.retained_heap_bytes(),
        PipelineKey::ResolutionCandidate(k) => k.file.retained_heap_bytes(),
        PipelineKey::CandidateHop(k) => k.file.retained_heap_bytes(),
        PipelineKey::GenerationSite(k) => k.file.retained_heap_bytes(),
        PipelineKey::Export(k) => k.file.retained_heap_bytes(),
        PipelineKey::DeclarationState(k) => k.file.retained_heap_bytes(),
        PipelineKey::RewritePath(k) => k.file.retained_heap_bytes(),
        PipelineKey::QualifiedPath(k) => k.file.retained_heap_bytes(),
        PipelineKey::PathSegment(k) => k.file.retained_heap_bytes(),
        PipelineKey::ConfigurationFact(k) => k.file.retained_heap_bytes(),
        PipelineKey::Binding(k) => k
            .file
            .retained_heap_bytes()
            .saturating_add(k.reached_from.as_ref().map_or(0, String::capacity)),
        PipelineKey::ReferenceEdge(k) => k
            .file
            .retained_heap_bytes()
            .saturating_add(pipeline_key_code_unit_heap(&k.target))
            .saturating_add(k.source.as_ref().map_or(0, pipeline_key_code_unit_heap)),
        PipelineKey::StateEvent(k) => k
            .file
            .retained_heap_bytes()
            .saturating_add(k.procedure.capacity()),
        PipelineKey::FlowRelation(k) => k
            .file
            .retained_heap_bytes()
            .saturating_add(k.procedure.capacity())
            .saturating_add(k.selected_relation.as_ref().map_or(0, String::capacity)),
        PipelineKey::ControlRelation(k) => k.procedure.capacity(),
        PipelineKey::Guard(k) => k.procedure.capacity(),
        PipelineKey::SourceSet(k) | PipelineKey::BuildTarget(k) => k.id.capacity(),
        PipelineKey::FileTargetOwnership(path, target) => path.capacity() + target.capacity(),
        PipelineKey::TopologyEdge(k) => k.id.capacity(),
        PipelineKey::CrossDomain(k) => size_of_val(k.as_ref()).saturating_add(match k.as_ref() {
            cross_domain::CrossDomainKey::DependencyConfiguration(inner, id) => {
                pipeline_key_bytes(inner)
                    .saturating_sub(base)
                    .saturating_add(id.capacity())
            }
            cross_domain::CrossDomainKey::Correlated(inner, fact)
            | cross_domain::CrossDomainKey::ConfigurationCode(inner, fact) => {
                pipeline_key_bytes(inner)
                    .saturating_sub(base)
                    .saturating_add(fact.file.retained_heap_bytes())
            }
            cross_domain::CrossDomainKey::ConfigurationCodeAbsent(fact)
            | cross_domain::CrossDomainKey::ConfigurationWitness(fact) => {
                fact.file.retained_heap_bytes()
            }
            cross_domain::CrossDomainKey::CodeWitness(inner) => {
                pipeline_key_bytes(inner).saturating_sub(base)
            }
        }),
        PipelineKey::Semantic(key) => match key {
            SemanticPipelineKey::ProgramPointReference(id)
            | SemanticPipelineKey::ControlEdgeReference(id)
            | SemanticPipelineKey::CallResult(id)
            | SemanticPipelineKey::TypestateFinding(id)
            | SemanticPipelineKey::TypestateWitness(id)
            | SemanticPipelineKey::FlowEndpoint(id)
            | SemanticPipelineKey::FlowWitness(id)
            | SemanticPipelineKey::AbsentMemberWitness(id)
            | SemanticPipelineKey::TaintFinding(id)
            | SemanticPipelineKey::RustMarkerImpl(id)
            | SemanticPipelineKey::RustPointerFinding(id) => id.capacity(),
            SemanticPipelineKey::ProcedureReference(reference) => size_of_val(reference.as_ref())
                .saturating_add(
                    brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(
                        &reference.key,
                    )
                    .saturating_sub(size_of_val(&reference.key)),
                )
                .saturating_add(reference.key.adapter().name().len())
                .saturating_add(reference.locator.retained_heap_bytes()),
            SemanticPipelineKey::Procedure(_)
            | SemanticPipelineKey::ProgramPoint(_)
            | SemanticPipelineKey::ControlEdge(_) => 0,
        },
    };
    base.saturating_add(extra)
}

pub(super) fn pipeline_row_projection_bytes(projection: &[QueryRowProjectionColumn]) -> usize {
    size_of_val(projection)
        + projection
            .iter()
            .map(|column| column.source.capacity() + column.name.capacity())
            .sum::<usize>()
}

pub(super) fn call_path_evidence_bytes(evidence: &CallPathEvidence) -> usize {
    evidence.retained_bytes() - size_of::<CallPathEvidence>()
}

pub(super) fn compute_pipeline_row_tracked_bytes(
    value: &PipelineValue,
    traces: &[PipelineTrace],
    row_projection: &[QueryRowProjectionColumn],
    call_path_evidence: Option<&CallPathEvidence>,
) -> usize {
    let traces_bytes = traces
        .iter()
        .fold(0_usize, |acc, t| acc.saturating_add(t.tracked_bytes));
    size_of::<PipelineRow>()
        .saturating_add(pipeline_value_heap_bytes(value))
        .saturating_add(traces_bytes)
        .saturating_add(pipeline_row_projection_bytes(row_projection))
        .saturating_add(call_path_evidence.map_or(0, call_path_evidence_bytes))
}

pub(super) fn diagnostic_bytes(diagnostic: &CodeQueryDiagnostic) -> usize {
    size_of::<CodeQueryDiagnostic>()
        + size_of_val(diagnostic.branch.as_slice())
        + string_heap(&diagnostic.message)
        + size_of_val(diagnostic.exhausted_roots.as_slice())
        + size_of_val(diagnostic.related.as_slice())
        + size_of_val(diagnostic.cause_codes.as_slice())
        + diagnostic
            .undecided_call_sites
            .sites()
            .iter()
            .map(|site| {
                size_of_val(site)
                    + project_file_heap(&site.file)
                    + site.actual_id.as_ref().map_or(0, |id| string_heap(id))
            })
            .sum::<usize>()
}

pub(super) fn detailed_evidence_bytes(evidence: &DetailedCodeQueryEvidence) -> usize {
    size_of::<DetailedCodeQueryEvidence>()
        + project_file_heap(&evidence.file)
        + size_of_val(evidence.provenance.as_slice())
        + evidence
            .call_path_evidence
            .as_ref()
            .map_or(0, call_path_evidence_bytes)
}

// Count borrowed views of the owned projection in place. Vector slots and
// box payloads are charged by their owners, so nested types report heap only.
trait HeapBytes {
    fn heap_bytes(&self) -> usize;
}

impl HeapBytes for Box<str> {
    fn heap_bytes(&self) -> usize {
        self.len()
    }
}

impl HeapBytes for String {
    fn heap_bytes(&self) -> usize {
        self.capacity()
    }
}

impl<T: HeapBytes> HeapBytes for Box<T> {
    fn heap_bytes(&self) -> usize {
        size_of_val(self.as_ref()) + self.as_ref().heap_bytes()
    }
}

impl<T: HeapBytes> HeapBytes for Option<T> {
    fn heap_bytes(&self) -> usize {
        self.as_ref().map_or(0, HeapBytes::heap_bytes)
    }
}

fn vec_storage<T>(values: &Vec<T>) -> usize {
    values.capacity() * size_of::<T>()
}

impl<A: HeapBytes, B: HeapBytes> HeapBytes for (A, B) {
    fn heap_bytes(&self) -> usize {
        self.0.heap_bytes() + self.1.heap_bytes()
    }
}

impl<T: HeapBytes> HeapBytes for Vec<T> {
    fn heap_bytes(&self) -> usize {
        vec_storage(self) + self.iter().map(HeapBytes::heap_bytes).sum::<usize>()
    }
}

macro_rules! inline_only {
    ($($ty:ty),+ $(,)?) => {
        $(impl HeapBytes for $ty {
            fn heap_bytes(&self) -> usize { 0 }
        })+
    };
}

inline_only!(u32, u64, usize, CodeQueryDiagnosticCode);

impl HeapBytes for serde_json::Value {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::String(value) => value.heap_bytes(),
            Self::Array(values) => values.heap_bytes(),
            Self::Object(fields) => fields
                .iter()
                .map(|(key, value)| {
                    // Include map backing storage and the owned entry payload.
                    size_of::<(String, serde_json::Value)>()
                        + 2 * size_of::<usize>()
                        + key.heap_bytes()
                        + value.heap_bytes()
                })
                .sum(),
            Self::Null | Self::Bool(_) | Self::Number(_) => 0,
        }
    }
}

macro_rules! struct_heap {
    ($ty:ty { $first:tt $(, $field:tt)* $(,)? }) => {
        impl HeapBytes for $ty {
            fn heap_bytes(&self) -> usize { self.$first.heap_bytes() $(+ self.$field.heap_bytes())* }
        }
    };
}
struct_heap!(QueryRowPredicate { field, operand });
struct_heap!(QueryRowProjectionColumn { source, name });

struct_heap!(CodeQueryDeclaration {
    path,
    fq_name,
    signature,
    id,
    site_id,
    semantic_model
});
struct_heap!(DetailedCodeQueryDecoratedParameterEvidence {
    procedure_id,
    value_id,
    port_id
});
struct_heap!(CodeQueryFlowWitness {
    id,
    endpoint_id,
    plan_ref,
    path,
    evidence,
    steps
});
struct_heap!(CodeQueryAbsentMemberWitness {
    id,
    finding_id,
    path,
    evidence,
    steps,
    unavailable_reason
});
struct_heap!(CodeQueryTypestateSubject { class, identity });
struct_heap!(CodeQueryTypestateWitnessStep {
    source,
    target,
    origin,
    evidence
});
struct_heap!(CodeQueryTypestateWitness {
    id,
    finding_id,
    protocol_ref,
    protocol_hash,
    binding_plan_hash,
    subject,
    observed_state,
    path,
    evidence,
    uncertainty,
    steps
});
struct_heap!(CodeQueryTypestateFinding {
    id,
    protocol_ref,
    protocol_hash,
    binding_plan_hash,
    subject,
    finding_kind,
    path,
    uncertainty
});
inline_only!(CodeQueryTypestateUncertainty);

impl HeapBytes for CodeQueryTypestateFindingKind {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::ErrorTransition {
                event,
                from_state,
                to_state,
            } => event.heap_bytes() + from_state.heap_bytes() + to_state.heap_bytes(),
            Self::TerminalExpectation {
                expectation,
                actual_states,
            } => expectation.heap_bytes() + actual_states.heap_bytes(),
        }
    }
}

impl HeapBytes for crate::analyzer::JavaAnnotationArtifact {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::SourceJar {
                artifact_path,
                source_path,
            } => artifact_path.heap_bytes() + source_path.heap_bytes(),
            Self::ClassFile {
                artifact_path,
                class_entry,
            } => artifact_path.heap_bytes() + class_entry.heap_bytes(),
            Self::SemanticPack {
                pack_id,
                declaration_id,
            } => pack_id.heap_bytes() + declaration_id.heap_bytes(),
        }
    }
}

impl<T: HeapBytes> HeapBytes for ReceiverAnalysisOutcome<T> {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Precise(candidates)
            | Self::Ambiguous(candidates)
            | Self::Incomplete { candidates } => candidates.heap_bytes(),
            Self::Unknown
            | Self::Unsupported { .. }
            | Self::ExceededBudget { .. }
            | Self::Stopped { .. } => 0,
        }
    }
}

impl HeapBytes for ReceiverValue {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::FactoryReturn { value, .. } => value.heap_bytes(),
            // Workspace declarations and files share their analyzer backing.
            Self::AllocationSite { .. }
            | Self::InstanceType(_)
            | Self::ClassOrStaticObject(_)
            | Self::ModuleOrExportObject(_)
            | Self::CurrentReceiver(_) => 0,
        }
    }
}

impl HeapBytes for ReceiverMemberTarget {
    fn heap_bytes(&self) -> usize {
        let Self::SemanticModel {
            receiver, member, ..
        } = self
        else {
            return 0;
        };
        receiver.heap_bytes() + member.heap_bytes()
    }
}

struct_heap!(
    crate::analyzer::usages::receiver_query::ModeledDeclarationIdentity {
        id,
        owner_id,
        name,
        qualified_name,
        language,
        provenance
    }
);

impl HeapBytes for QueryRowLiteral {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::String(value) | Self::ConstrainedEnum(value) => value.heap_bytes(),
            Self::StringList(values) => values.heap_bytes(),
            Self::IntegerList(values) => vec_storage(values),
            Self::Integer(_) | Self::Boolean(_) | Self::SiteNull => 0,
        }
    }
}

impl HeapBytes for QueryRowPredicateOperand {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Literal(literal) => literal.heap_bytes(),
            Self::Field(field) => field.heap_bytes(),
            Self::Set(literals) => literals.heap_bytes(),
            Self::None => 0,
        }
    }
}

struct_heap!(ResolvedCallIdentity {
    identity,
    callable_name
});
struct_heap!(InstantiatedType {
    identity,
    arguments,
    resolved_identities
});

impl HeapBytes for CallIdentity {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Stable(value) => value.heap_bytes(),
            Self::Qualified {
                value, resolved, ..
            } => value.heap_bytes() + resolved.heap_bytes(),
        }
    }
}

impl HeapBytes for ResolvedCallReceiverType {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Exact(root) => root.heap_bytes(),
            Self::AssignableTo {
                root,
                resolved_identities,
            } => root.heap_bytes() + resolved_identities.heap_bytes(),
        }
    }
}

impl HeapBytes for ConfigurationRouteSegmentFilter {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Key(key) => key.heap_bytes(),
            Self::Index(_) | Self::Any => 0,
        }
    }
}

struct_heap!(ConfigurationRouteFilter { 0 });

// regex 1.12.4 shares the pattern and compiled program, but each clone
// allocates an empty search pool and its factory. Round its 1,976-byte
// allocation on 64-bit targets up; provenance never searches with the clone.
const REGEX_CLONE_HEAP_BYTES: usize = 2048;

impl HeapBytes for ConfigurationFactsFilter {
    fn heap_bytes(&self) -> usize {
        vec_storage(&self.formats)
            + vec_storage(&self.node_kinds)
            + vec_storage(&self.roles)
            + vec_storage(&self.scalar_kinds)
            + self.keys.heap_bytes()
            + self.values.heap_bytes()
            + self.values_ignore_case.heap_bytes()
            + self
                .value_regex
                .as_ref()
                .map_or(0, |_| REGEX_CLONE_HEAP_BYTES)
            + self.value_lt.heap_bytes()
            + self.value_le.heap_bytes()
            + self.value_gt.heap_bytes()
            + self.value_ge.heap_bytes()
            + self.xml_parent_keys.heap_bytes()
            + self.xml_preceding_sibling_keys.heap_bytes()
            + self.xml_sibling_attribute_keys.heap_bytes()
            + self.xml_sibling_attribute_values.heap_bytes()
            + self.xml_sibling_attribute_values_ignore_case.heap_bytes()
            + self.xml_reference_source_keys.heap_bytes()
            + self.xml_reference_target_keys.heap_bytes()
            + self.xml_reference_target_element_keys.heap_bytes()
            + self.xml_reference_target_child_keys.heap_bytes()
            + self.xml_peer_element_keys.heap_bytes()
            + self.xml_peer_attribute_keys.heap_bytes()
            + self.xml_peer_child_keys.heap_bytes()
            + self.routes.heap_bytes()
            + vec_storage(&self.fact_ordinals)
            + vec_storage(&self.provenances)
            + vec_storage(&self.completenesses)
    }
}

struct_heap!(EnclosingPattern { pattern, canonical });

impl HeapBytes for crate::query::StringPredicate {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Exact(value) => value.heap_bytes(),
            Self::Regex(_) => REGEX_CLONE_HEAP_BYTES,
        }
    }
}

impl HeapBytes for crate::query::Pattern {
    fn heap_bytes(&self) -> usize {
        vec_storage(&self.kinds)
            + vec_storage(&self.not_kinds)
            + vec_storage(&self.visibility)
            + vec_storage(&self.argument_modes)
            + self
                .count
                .as_ref()
                .map_or(0, |count| count.pattern.heap_bytes())
            + self.name.heap_bytes()
            + self.text.heap_bytes()
            + self.comment_block_text.heap_bytes()
            + self.type_kind.heap_bytes()
            + self.string_value.heap_bytes()
            + self.integer_value.heap_bytes()
            + self.parameter_type.heap_bytes()
            + self.capture.heap_bytes()
            + self.has.heap_bytes()
            + self.each.heap_bytes()
            + self.local_value.heap_bytes()
            + self.not_has.heap_bytes()
            + self.not.heap_bytes()
            + self.all.heap_bytes()
            + self.any.heap_bytes()
            + self.type_operand.heap_bytes()
            + self.operand.heap_bytes()
            + self.consequence.heap_bytes()
            + self.alternative.heap_bytes()
            + self.body.heap_bytes()
            + self.label.heap_bytes()
            + self.binding.heap_bytes()
            + self.initializer_of.heap_bytes()
            + self.block.heap_bytes()
            + self.indices.heap_bytes()
            + self.dimensions.heap_bytes()
            + self.parameters.heap_bytes()
            + self.members.heap_bytes()
            + self.callee.heap_bytes()
            + self.receiver.heap_bytes()
            + self.args.heap_bytes()
            + self.kwargs.heap_bytes()
            + self.left.heap_bytes()
            + self.right.heap_bytes()
            + self.operator.heap_bytes()
            + self.module.heap_bytes()
            + self.decorators.heap_bytes()
            + self.object.heap_bytes()
            + self.field.heap_bytes()
            + self.iterable.heap_bytes()
            + self.elements.heap_bytes()
            + self.tag.heap_bytes()
            + self.attributes.heap_bytes()
            + self.children.heap_bytes()
            + self.parts.heap_bytes()
            + self.value.heap_bytes()
            + self.key.heap_bytes()
            + self.test.heap_bytes()
            + self.type_arguments.heap_bytes()
            + self.qualifying_type.heap_bytes()
    }
}

impl HeapBytes for ProjectFile {
    fn heap_bytes(&self) -> usize {
        self.retained_heap_bytes()
    }
}

inline_only!(SourceSpan);

impl HeapBytes for UnknownReason {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::UnmodeledGuard { class } => class.heap_bytes(),
            _ => 0,
        }
    }
}

impl HeapBytes for AbsentMemberProof {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Proven => 0,
            Self::Conditional {
                remainders,
                unbounded_dynamic_writes,
            } => remainders.heap_bytes() + unbounded_dynamic_writes.heap_bytes(),
        }
    }
}

impl HeapBytes for DynamicWriteEvidence {
    fn heap_bytes(&self) -> usize {
        self.site.file.heap_bytes() + self.reason.heap_bytes()
    }
}

pub(super) fn absent_member_finding_bytes(value: &AbsentMemberFindingValue) -> usize {
    size_of::<AbsentMemberFindingValue>()
        + value.id.heap_bytes()
        + value.file.heap_bytes()
        + value.member.heap_bytes()
        + value.class.heap_bytes()
        + value.class_name.heap_bytes()
        + value.proof.heap_bytes()
        + value.roots.heap_bytes()
}

impl HeapBytes for AbsentMemberRootEvidence {
    fn heap_bytes(&self) -> usize {
        self.root_procedure_id.heap_bytes()
            + self.origin_file.heap_bytes()
            + self.also_fails_at.heap_bytes()
            + self.caller.heap_bytes()
            + self
                .witness
                .as_ref()
                .map_or(0, |witness| witness.steps().heap_bytes())
    }
}

struct_heap!(CodeQueryFlowWitnessStep {
    summary_fingerprint,
    source,
    source_symbol,
    target,
    target_symbol,
    origin,
    origin_symbol,
    boundary,
    input,
    output,
    evidence
});
struct_heap!(CodeQuerySourceSite { path });
struct_heap!(CodeQueryFlowSymbolSite {
    id,
    path,
    declaration
});
struct_heap!(CodeQueryFlowDeclarationSegment { name });
struct_heap!(CodeQueryFlowEvent {
    id,
    site,
    path,
    carrier
});

impl HeapBytes for CodeQueryFlowFactSymbol {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Zero => 0,
            Self::Carrier {
                source, carrier, ..
            } => source.heap_bytes() + carrier.heap_bytes(),
            Self::Meeting { source, sink, .. } => source.heap_bytes() + sink.heap_bytes(),
        }
    }
}

impl HeapBytes for CodeQueryFlowCarrierSymbol {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Value { id, site, role, .. } => {
                id.heap_bytes() + site.heap_bytes() + role.heap_bytes()
            }
            Self::Port { id, procedure, .. } => id.heap_bytes() + procedure.heap_bytes(),
            Self::Allocation { id, site } | Self::ScopedRoot { id, site, .. } => {
                id.heap_bytes() + site.heap_bytes()
            }
            Self::CallResult {
                id,
                call,
                result,
                callee,
            } => id.heap_bytes() + call.heap_bytes() + result.heap_bytes() + callee.heap_bytes(),
            Self::RuntimeObject {
                id,
                runtime_profile_digest,
                realm,
                exposure_id,
                container_member,
                state_boundary,
                refinement_identity,
                active_model_set_hash,
                manifest_digest,
                shard_id,
                behavior_id,
                activation_source,
            } => {
                id.heap_bytes()
                    + runtime_profile_digest.heap_bytes()
                    + realm.heap_bytes()
                    + exposure_id.heap_bytes()
                    + container_member.heap_bytes()
                    + state_boundary.heap_bytes()
                    + refinement_identity.heap_bytes()
                    + active_model_set_hash.heap_bytes()
                    + manifest_digest.heap_bytes()
                    + shard_id.heap_bytes()
                    + behavior_id.heap_bytes()
                    + activation_source.heap_bytes()
            }
            Self::Location {
                id,
                root,
                selectors,
                ..
            } => id.heap_bytes() + root.heap_bytes() + selectors.heap_bytes(),
        }
    }
}

impl HeapBytes for CodeQueryFlowSelectorSymbol {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Field { field } => field.heap_bytes(),
            Self::Property { key } => key.heap_bytes(),
            Self::ExactIndex { index } => index.heap_bytes(),
            Self::ConstantIndex { index } => index.heap_bytes(),
            Self::AnyIndex => 0,
        }
    }
}

struct_heap!(UnitRowItem {
    path,
    evidence,
    coverage,
    fields,
    projected_field_names,
    unknown_fields,
    terminal,
    provenance
});
struct_heap!(UnitRowEvidence {
    call_path_evidence,
    key,
    rel_path,
    stable_owner_candidate,
    identities,
    provenance
});
struct_heap!(UnitRowProvenance {
    branch,
    seed,
    steps
});
struct_heap!(UnitRowProvenanceStep { op, result, via });
struct_heap!(UnitRowProvenanceRef {
    key,
    rel_path,
    identities
});

impl HeapBytes for UnitRowIdentities {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Primary(value) | Self::ReferenceTarget(value) => value.heap_bytes(),
            Self::Call { caller, callee } => caller.heap_bytes() + callee.heap_bytes(),
        }
    }
}

struct_heap!(UnitRowIdentityCandidate {
    rel_path,
    candidate
});

impl HeapBytes for CodeQueryStableOwnerCandidate {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Declaration { namespace, id } => namespace.heap_bytes() + id.heap_bytes(),
            Self::Derived {
                namespace,
                semantic_key,
                ..
            } => namespace.heap_bytes() + semantic_key.heap_bytes(),
        }
    }
}

struct_heap!(UnitRowField { name, value });
struct_heap!(UnitRowUnknownField { name, reason });

impl HeapBytes for CodeQueryRowFieldUnknownReason {
    fn heap_bytes(&self) -> usize {
        use results::{SiteValueNotAnalyzedReason as N, SiteValueUnknownReason as U};
        match self {
            Self::CallConversion(_)
            | Self::ConfigurationValue(_)
            | Self::BindingName(_)
            | Self::SelfRecursionBoundUnavailable => 0,
            Self::SiteValue(value) => {
                size_of::<U>()
                    + match value.as_ref() {
                        U::NotAnalyzed {
                            cause: N::Unsupported { capability },
                        } => capability.len(),
                        U::NotAnalyzed {
                            cause: N::ExceededBudget { lane, .. },
                        } => lane.len(),
                        U::NotAnalyzed {
                            cause: N::ProviderFailed { message, .. },
                        } => message.len(),
                        _ => 0,
                    }
            }
        }
    }
}

pub(super) fn row_field_unknown_reason_bytes(reason: &CodeQueryRowFieldUnknownReason) -> usize {
    reason.heap_bytes()
}

impl HeapBytes for UnitRowScalar {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::StableId(value)
            | Self::String(value)
            | Self::ConstrainedEnum(value)
            | Self::DeclarationIdentity(value) => value.heap_bytes(),
            Self::StringList(value) => value.heap_bytes(),
            Self::IntegerList(value) => value.heap_bytes(),
            Self::SiteValue(value) => match value {
                results::SiteConstant::Str(value)
                | results::SiteConstant::Int {
                    magnitude: value, ..
                } => value.heap_bytes(),
                results::SiteConstant::Bool(_) | results::SiteConstant::Null => 0,
            },
            Self::Integer(_) | Self::Boolean(_) => 0,
        }
    }
}

impl HeapBytes for UnitRowItemTerminal {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                ancestry_basis,
            } => {
                id.heap_bytes()
                    + root_id.heap_bytes()
                    + declaration_id.heap_bytes()
                    + owner_id.heap_bytes()
                    + target_id.heap_bytes()
                    + target_owner_id.heap_bytes()
                    + fact_kind.heap_bytes()
                    + outcome.heap_bytes()
                    + coverage.heap_bytes()
                    + reason.heap_bytes()
                    + ancestry_basis.heap_bytes()
            }
            Self::SourcePosition | Self::File => 0,
            Self::Directive { id, .. } => id.heap_bytes(),
            Self::RustPointerFinding { source_ranges, .. } => source_ranges.heap_bytes(),
            Self::GenerationSite { id, ast_id, kind } => {
                id.heap_bytes() + ast_id.heap_bytes() + kind.heap_bytes()
            }
            Self::CrossDomain {
                operator,
                domain,
                configuration,
                dependency_mitigation,
            } => {
                operator.heap_bytes()
                    + domain.heap_bytes()
                    + configuration.heap_bytes()
                    + dependency_mitigation.heap_bytes()
            }
            Self::StructuralMatch {
                kind,
                captures,
                heuristic,
                ..
            } => kind.heap_bytes() + captures.heap_bytes() + heuristic.heap_bytes(),
            Self::Declaration { kind, fq_name } => kind.heap_bytes() + fq_name.heap_bytes(),
            Self::Binding {
                id,
                ast_id,
                name,
                kind,
            } => id.heap_bytes() + ast_id.heap_bytes() + name.heap_bytes() + kind.heap_bytes(),
            Self::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
            } => {
                id.heap_bytes()
                    + ast_id.heap_bytes()
                    + class.heap_bytes()
                    + role.heap_bytes()
                    + namespace.heap_bytes()
            }
            Self::ReferenceSite {
                proof,
                target_fq_name,
                usage_kind,
                reference_facets,
            } => {
                proof.heap_bytes()
                    + target_fq_name.heap_bytes()
                    + usage_kind.heap_bytes()
                    + reference_facets.heap_bytes()
            }
            Self::ReferenceEdge {
                id,
                reference_facets,
                proof,
                usage_kind,
                site_class,
                owner_relation,
                edge_provenance,
                ..
            } => {
                id.heap_bytes()
                    + reference_facets.heap_bytes()
                    + proof.heap_bytes()
                    + usage_kind.heap_bytes()
                    + site_class.heap_bytes()
                    + owner_relation.heap_bytes()
                    + edge_provenance.heap_bytes()
            }
            Self::CallSite {
                proof,
                caller_fq_name,
                callee_fq_name,
            } => proof.heap_bytes() + caller_fq_name.heap_bytes() + callee_fq_name.heap_bytes(),
            Self::ExpressionSite {
                input_kind,
                parameter_name,
                ..
            } => input_kind.heap_bytes() + parameter_name.heap_bytes(),
            Self::DecoratedParameter {
                id,
                parameter_id,
                completion,
                coverage,
                ..
            } => {
                id.heap_bytes()
                    + parameter_id.heap_bytes()
                    + completion.heap_bytes()
                    + coverage.heap_bytes()
            }
            Self::JsxAttributeValue {
                id,
                ast_id,
                element_identity,
                coverage,
                reason,
            } => {
                id.heap_bytes()
                    + ast_id.heap_bytes()
                    + element_identity.heap_bytes()
                    + coverage.heap_bytes()
                    + reason.heap_bytes()
            }
            Self::FieldWriteValue {
                id,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
            } => {
                id.heap_bytes()
                    + assignment_ast_id.heap_bytes()
                    + rhs_ast_id.heap_bytes()
                    + receiver_identity_id.heap_bytes()
                    + member_target_id.heap_bytes()
                    + proof.heap_bytes()
                    + completeness.heap_bytes()
                    + coverage.heap_bytes()
            }
            Self::CallResult { proof } => proof.heap_bytes(),
            Self::CallEffect { captures } => captures.heap_bytes(),
            Self::ResultSubjectUse {
                proof,
                completeness,
                outcome,
            } => proof.heap_bytes() + completeness.heap_bytes() + outcome.heap_bytes(),
            Self::AbsentMemberFinding { also_fails_at } => also_fails_at.heap_bytes(),
        }
    }
}

struct_heap!(UnitRowLocation { path });
struct_heap!(UnitRowCapture { name, ast_id, kind });
struct_heap!(UnitRowConfigurationAnchor { path });
struct_heap!(UnitRowDependencyMitigation {
    dependency_id,
    owner,
    mapping_id,
    effective,
    contributors
});
struct_heap!(UnitRowReferenceFacets { known, undecided });
struct_heap!(UnitRowItemProvenance {
    branch,
    seed,
    steps
});
struct_heap!(UnitRowItemProvenanceStep { op, result, via });
struct_heap!(UnitRowItemRef { kind, path, value });

impl HeapBytes for UnitRowItemRefValue {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Directive { id, .. } => id.heap_bytes(),
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                ancestry_basis,
                ..
            } => {
                id.heap_bytes()
                    + root_id.heap_bytes()
                    + declaration_id.heap_bytes()
                    + owner_id.heap_bytes()
                    + target_id.heap_bytes()
                    + target_owner_id.heap_bytes()
                    + fact_kind.heap_bytes()
                    + outcome.heap_bytes()
                    + coverage.heap_bytes()
                    + reason.heap_bytes()
                    + ancestry_basis.heap_bytes()
            }
            Self::Unsupported | Self::File => 0,
            Self::StructuralMatch { kind, .. } => kind.heap_bytes(),
            Self::Binding {
                id,
                ast_id,
                name,
                kind,
                ..
            } => id.heap_bytes() + ast_id.heap_bytes() + name.heap_bytes() + kind.heap_bytes(),
            Self::LexicalScope { id, ast_id, .. } => id.heap_bytes() + ast_id.heap_bytes(),
            Self::Occurrence {
                id,
                ast_id,
                class,
                role,
                namespace,
                ..
            } => {
                id.heap_bytes()
                    + ast_id.heap_bytes()
                    + class.heap_bytes()
                    + role.heap_bytes()
                    + namespace.heap_bytes()
            }
            Self::Declaration { kind, fq_name, .. } => kind.heap_bytes() + fq_name.heap_bytes(),
            Self::GenerationSite {
                id, ast_id, kind, ..
            } => id.heap_bytes() + ast_id.heap_bytes() + kind.heap_bytes(),
            Self::ReferenceSite {
                target_fq_name,
                usage_kind,
                proof,
                reference_facets,
                ..
            } => {
                target_fq_name.heap_bytes()
                    + usage_kind.heap_bytes()
                    + proof.heap_bytes()
                    + reference_facets.heap_bytes()
            }
            Self::ReferenceEdge {
                id,
                proof,
                reference_facets,
                ..
            } => id.heap_bytes() + proof.heap_bytes() + reference_facets.heap_bytes(),
            Self::CallSite {
                caller_fq_name,
                callee_fq_name,
                proof,
                ..
            } => caller_fq_name.heap_bytes() + callee_fq_name.heap_bytes() + proof.heap_bytes(),
            Self::ExpressionSite {
                input_kind,
                parameter_name,
                ..
            } => input_kind.heap_bytes() + parameter_name.heap_bytes(),
            Self::JsxAttributeValue {
                id,
                ast_id,
                element_identity,
                coverage,
                ..
            } => {
                id.heap_bytes()
                    + ast_id.heap_bytes()
                    + element_identity.heap_bytes()
                    + coverage.heap_bytes()
            }
            Self::MemberTargetAnalysis {
                site_id,
                outcome,
                coverage,
                capture,
                ..
            } => {
                site_id.heap_bytes()
                    + outcome.heap_bytes()
                    + coverage.heap_bytes()
                    + capture.heap_bytes()
            }
            Self::FieldWriteValue {
                id,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
                proof,
                completeness,
                coverage,
                ..
            } => {
                id.heap_bytes()
                    + assignment_ast_id.heap_bytes()
                    + rhs_ast_id.heap_bytes()
                    + receiver_identity_id.heap_bytes()
                    + member_target_id.heap_bytes()
                    + proof.heap_bytes()
                    + completeness.heap_bytes()
                    + coverage.heap_bytes()
            }
            Self::ReceiverAnalysis {
                analysis_kind,
                outcome,
                capture,
                ..
            } => analysis_kind.heap_bytes() + outcome.heap_bytes() + capture.heap_bytes(),
            Self::CallableSignature {
                id,
                declaration_id,
                site_id,
                role,
                coverage,
                ..
            } => {
                id.heap_bytes()
                    + declaration_id.heap_bytes()
                    + site_id.heap_bytes()
                    + role.heap_bytes()
                    + coverage.heap_bytes()
            }
            Self::SignatureParameter {
                id, signature_id, ..
            } => id.heap_bytes() + signature_id.heap_bytes(),
            Self::DecoratedParameter {
                id, parameter_id, ..
            } => id.heap_bytes() + parameter_id.heap_bytes(),
            Self::Procedure { source_owner } => source_owner.heap_bytes(),
        }
    }
}

// SemanticTraceSnapshot only projects references produced by
// SemanticPipelineValue::public_ref. Match their owned fields explicitly.
impl HeapBytes for CodeQueryResultRef {
    fn heap_bytes(&self) -> usize {
        use CodeQueryResultRef::*;
        match self {
            Procedure {
                id,
                path,
                source_owner,
                ..
            } => id.heap_bytes() + path.heap_bytes() + source_owner.heap_bytes(),
            FlowEndpoint {
                id, plan_ref, path, ..
            } => id.heap_bytes() + plan_ref.heap_bytes() + path.heap_bytes(),
            FlowWitness {
                id,
                endpoint_id,
                path,
                ..
            } => id.heap_bytes() + endpoint_id.heap_bytes() + path.heap_bytes(),
            AbsentMemberWitness {
                id,
                finding_id,
                path,
                ..
            }
            | TypestateWitness {
                id,
                finding_id,
                path,
                ..
            } => id.heap_bytes() + finding_id.heap_bytes() + path.heap_bytes(),
            ProgramPoint {
                id,
                procedure_id,
                path,
                ..
            } => id.heap_bytes() + procedure_id.heap_bytes() + path.heap_bytes(),
            ControlEdge {
                id,
                procedure_id,
                path,
                source_id,
                target_id,
                ..
            } => {
                id.heap_bytes()
                    + procedure_id.heap_bytes()
                    + path.heap_bytes()
                    + source_id.heap_bytes()
                    + target_id.heap_bytes()
            }
            TypestateFinding {
                id,
                path,
                protocol_ref,
                ..
            } => id.heap_bytes() + path.heap_bytes() + protocol_ref.heap_bytes(),
            CallResult {
                id, site_id, path, ..
            } => id.heap_bytes() + site_id.heap_bytes() + path.heap_bytes(),
            TaintFinding { id, path, .. }
            | RustMarkerImpl { id, path, .. }
            | RustPointerFinding { id, path, .. } => id.heap_bytes() + path.heap_bytes(),
            _ => unreachable!("semantic snapshots retain only semantic result references"),
        }
    }
}

impl HeapBytes for DetailedCodeQueryKey {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::StructuralMatch { kind, analyzer_id } => {
                kind.heap_bytes() + analyzer_id.heap_bytes()
            }
            Self::Declaration {
                kind,
                fq_name,
                analyzer_id,
            } => kind.heap_bytes() + fq_name.heap_bytes() + analyzer_id.heap_bytes(),
            Self::Procedure { id }
            | Self::TypestateFinding { id }
            | Self::FlowEndpoint { id }
            | Self::ClassSetRow { id }
            | Self::AbsentMemberFinding { id }
            | Self::TaintFinding { id }
            | Self::RuntimeKeyedReadValue { id }
            | Self::ResultSubjectUse { id }
            | Self::LiteralOccurrence { id }
            | Self::Directive { id }
            | Self::CppExpression { id }
            | Self::RustMarkerImpl { id }
            | Self::RustPointerFinding { id } => id.heap_bytes(),
            Self::GuardedPath { path_id } => path_id.heap_bytes(),
            Self::ContractCase { case_id } => case_id.heap_bytes(),
            Self::ValueTransfer { transfer_id } => transfer_id.heap_bytes(),
            Self::ProgramPoint { id, procedure_id }
            | Self::ControlEdge { id, procedure_id }
            | Self::NilnessOperation { id, procedure_id }
            | Self::SwitchCoverage { id, procedure_id }
            | Self::AssignmentRelation { id, procedure_id }
            | Self::DetachedTaskTransfer { id, procedure_id }
            | Self::LoopRelation { id, procedure_id }
            | Self::StatementReachability { id, procedure_id }
            | Self::PendingCleanupFlow { id, procedure_id } => {
                id.heap_bytes() + procedure_id.heap_bytes()
            }
            Self::TypestateWitness { id, finding_id }
            | Self::AbsentMemberWitness { id, finding_id } => {
                id.heap_bytes() + finding_id.heap_bytes()
            }
            Self::FlowWitness { id, endpoint_id } => id.heap_bytes() + endpoint_id.heap_bytes(),
            Self::File => 0,
            Self::DependencyEvidence {
                id,
                ecosystem,
                package,
                evidence_kind,
                scope,
                source_digest,
                version_requirement,
                exact_version,
                source,
                declared_by,
            } => {
                id.heap_bytes()
                    + ecosystem.heap_bytes()
                    + package.heap_bytes()
                    + evidence_kind.heap_bytes()
                    + scope.heap_bytes()
                    + source_digest.heap_bytes()
                    + version_requirement.heap_bytes()
                    + exact_version.heap_bytes()
                    + source.heap_bytes()
                    + declared_by.heap_bytes()
            }
            Self::ConfigurationFact { id, fact_id } => id.heap_bytes() + fact_id.heap_bytes(),
            Self::CrossDomain {
                id,
                code_id,
                configuration_id,
            } => id.heap_bytes() + code_id.heap_bytes() + configuration_id.heap_bytes(),
            Self::ReferenceSite {
                target_id,
                target_fq_name,
            } => target_id.heap_bytes() + target_fq_name.heap_bytes(),
            Self::CallSite {
                site_id,
                caller_fq_name,
                callee_fq_name,
            } => site_id.heap_bytes() + caller_fq_name.heap_bytes() + callee_fq_name.heap_bytes(),
            Self::ExpressionSite {
                input_kind,
                parameter_name,
                ..
            } => input_kind.heap_bytes() + parameter_name.heap_bytes(),
            Self::JsxAttributeValue { id, ast_id } => id.heap_bytes() + ast_id.heap_bytes(),
            Self::LexicalScope { id, ast_id, .. } => id.heap_bytes() + ast_id.heap_bytes(),
            Self::ResolutionCandidate { id, ast_id, .. } | Self::QualifiedPath { id, ast_id } => {
                id.heap_bytes() + ast_id.heap_bytes()
            }
            Self::PathSegment { id, ast_id, .. } => id.heap_bytes() + ast_id.heap_bytes(),
            Self::ReceiverAnalysis {
                analysis_kind,
                outcome,
                capture,
            } => analysis_kind.heap_bytes() + outcome.heap_bytes() + capture.heap_bytes(),
            Self::MemberTargetAnalysis { site_id } => site_id.heap_bytes(),
            Self::ReceiverOutcome { id, site_id }
            | Self::ReceiverEvidence { id, site_id }
            | Self::PointsToCandidate { id, site_id }
            | Self::DispatchOutcome { id, site_id }
            | Self::CallShape { id, site_id }
            | Self::CallResult { id, site_id }
            | Self::CallArgumentGroup { id, site_id }
            | Self::CallBinding { id, site_id }
            | Self::CallEffect { id, site_id }
            | Self::CallResultContract { id, site_id }
            | Self::CallResultObligation { id, site_id } => id.heap_bytes() + site_id.heap_bytes(),
            Self::FieldWriteValue {
                id,
                assignment_ast_id,
                rhs_ast_id,
                receiver_identity_id,
                member_target_id,
            } => {
                id.heap_bytes()
                    + assignment_ast_id.heap_bytes()
                    + rhs_ast_id.heap_bytes()
                    + receiver_identity_id.heap_bytes()
                    + member_target_id.heap_bytes()
            }
            Self::FieldWrite {
                id,
                procedure_id,
                program_point_id,
            }
            | Self::FieldRead {
                id,
                procedure_id,
                program_point_id,
            } => id.heap_bytes() + procedure_id.heap_bytes() + program_point_id.heap_bytes(),
            Self::DispatchTarget {
                id,
                site_id,
                root_id,
                selection_key,
                ..
            } => {
                id.heap_bytes()
                    + site_id.heap_bytes()
                    + root_id.heap_bytes()
                    + selection_key.heap_bytes()
            }
            Self::MemberFamily { id, member_id } | Self::MemberFamilyEdge { id, member_id, .. } => {
                id.heap_bytes() + member_id.heap_bytes()
            }
            Self::PythonHierarchyFact {
                id,
                root_id,
                declaration_id,
                owner_id,
                target_id,
                target_owner_id,
                fact_kind,
                outcome,
                coverage,
                reason,
                ancestry_basis,
            } => {
                id.heap_bytes()
                    + root_id.heap_bytes()
                    + declaration_id.heap_bytes()
                    + owner_id.heap_bytes()
                    + target_id.heap_bytes()
                    + target_owner_id.heap_bytes()
                    + fact_kind.heap_bytes()
                    + outcome.heap_bytes()
                    + coverage.heap_bytes()
                    + reason.heap_bytes()
                    + ancestry_basis.heap_bytes()
            }
            Self::CallArgument { id, group_id } => id.heap_bytes() + group_id.heap_bytes(),
            Self::ResultContractUse { id, acquisition_id }
            | Self::ResultContractFailureUse { id, acquisition_id } => {
                id.heap_bytes() + acquisition_id.heap_bytes()
            }
            Self::ProcedureEffect {
                id,
                procedure_id,
                site_id,
            } => id.heap_bytes() + procedure_id.heap_bytes() + site_id.heap_bytes(),
            Self::CallableSignature {
                id,
                declaration_id,
                site_id,
            } => id.heap_bytes() + declaration_id.heap_bytes() + site_id.heap_bytes(),
            Self::CallableMetrics {
                id,
                callable_id,
                site_id,
            } => id.heap_bytes() + callable_id.heap_bytes() + site_id.heap_bytes(),
            Self::CallableApplicability { id, site_ast_id }
            | Self::OverloadSelection { id, site_ast_id }
            | Self::MemberSelection { id, site_ast_id } => {
                id.heap_bytes() + site_ast_id.heap_bytes()
            }
            Self::SignatureParameter { id, signature_id } => {
                id.heap_bytes() + signature_id.heap_bytes()
            }
            Self::DecoratedParameter { id, parameter_id } => {
                id.heap_bytes() + parameter_id.heap_bytes()
            }
            Self::Occurrence { id, ast_id, role } => {
                id.heap_bytes() + ast_id.heap_bytes() + role.heap_bytes()
            }
            Self::Binding { id, ast_id, name } => {
                id.heap_bytes() + ast_id.heap_bytes() + name.heap_bytes()
            }
            Self::CandidateHop {
                id, candidate_id, ..
            } => id.heap_bytes() + candidate_id.heap_bytes(),
            Self::GenerationSite { id, ast_id, kind } => {
                id.heap_bytes() + ast_id.heap_bytes() + kind.heap_bytes()
            }
            Self::Export {
                id,
                form,
                exported_name,
                local_definition,
            } => {
                id.heap_bytes()
                    + form.heap_bytes()
                    + exported_name.heap_bytes()
                    + local_definition.heap_bytes()
            }
            Self::DeclarationState {
                id,
                fq_name,
                origin,
            } => id.heap_bytes() + fq_name.heap_bytes() + origin.heap_bytes(),
            Self::ReferenceEdge {
                id,
                ast_id,
                target_fq_name,
                provenance,
            } => {
                id.heap_bytes()
                    + ast_id.heap_bytes()
                    + target_fq_name.heap_bytes()
                    + provenance.heap_bytes()
            }
            Self::StateEvent {
                id,
                ast_id,
                procedure_id,
                event_class,
            } => {
                id.heap_bytes()
                    + ast_id.heap_bytes()
                    + procedure_id.heap_bytes()
                    + event_class.heap_bytes()
            }
            Self::BindingInitializerCall {
                id,
                establishment_event_id,
                site_ast_id,
            } => id.heap_bytes() + establishment_event_id.heap_bytes() + site_ast_id.heap_bytes(),
            Self::FlowRelation {
                id,
                procedure_id,
                relation,
                certainty,
            }
            | Self::ControlRelation {
                id,
                procedure_id,
                relation,
                certainty,
            } => {
                id.heap_bytes()
                    + procedure_id.heap_bytes()
                    + relation.heap_bytes()
                    + certainty.heap_bytes()
            }
            Self::BranchRelation {
                id,
                owner_id,
                relation,
                verdict,
            } => {
                id.heap_bytes()
                    + owner_id.heap_bytes()
                    + relation.heap_bytes()
                    + verdict.heap_bytes()
            }
            Self::FailureHandlerState {
                id,
                catch_ast_id,
                verdict,
            } => id.heap_bytes() + catch_ast_id.heap_bytes() + verdict.heap_bytes(),
            Self::PythonRuleFact { id, relation } => id.heap_bytes() + relation.heap_bytes(),
            Self::LockHeld {
                id,
                procedure_id,
                hold,
            } => id.heap_bytes() + procedure_id.heap_bytes() + hold.heap_bytes(),
            Self::Guard {
                id,
                procedure_id,
                point_id,
                predicate,
            } => {
                id.heap_bytes()
                    + procedure_id.heap_bytes()
                    + point_id.heap_bytes()
                    + predicate.heap_bytes()
            }
            Self::RewritePath {
                id,
                domain,
                origin_specifier,
                outcome,
            } => {
                id.heap_bytes()
                    + domain.heap_bytes()
                    + origin_specifier.heap_bytes()
                    + outcome.heap_bytes()
            }
            Self::SourceSet { id, name } | Self::BuildTarget { id, name } => {
                id.heap_bytes() + name.heap_bytes()
            }
            Self::FileTargetOwnership { path, target_id } => {
                path.heap_bytes() + target_id.heap_bytes()
            }
            Self::TopologyEdge {
                id,
                from_name,
                to_name,
                scope,
            } => {
                id.heap_bytes() + from_name.heap_bytes() + to_name.heap_bytes() + scope.heap_bytes()
            }
            Self::BuildConfiguration {
                id,
                configuration_id,
            } => id.heap_bytes() + configuration_id.heap_bytes(),
        }
    }
}

impl HeapBytes for results::DetailedCodeQueryExportLocalDefinition {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Defined {
                binding_name,
                binding_kind,
                ..
            } => binding_name.heap_bytes() + binding_kind.heap_bytes(),
            Self::Undefined | Self::Unknown => 0,
        }
    }
}

struct_heap!(CodeQuerySemanticEvidence { reason });
struct_heap!(CodeQueryRowCoverage { partition, extent });

impl HeapBytes for CodeQueryRowCoverageExtent {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Exhaustive => 0,
            Self::Incomplete { codes } => codes.heap_bytes(),
            Self::Unsupported { capability } => capability.heap_bytes(),
        }
    }
}

struct_heap!(CodeQuerySourceSpan { path });
impl HeapBytes for CallPathEvidence {
    fn heap_bytes(&self) -> usize {
        call_path_evidence_bytes(self)
    }
}

struct_heap!(PythonAncestryBasis { claims });
struct_heap!(PythonModeledClassIdentity {
    qualified_name,
    symbol_id
});
struct_heap!(PythonRuntimeBaseClaim {
    declared_class,
    class,
    declared_bases,
    bases,
    provenance
});
struct_heap!(SemanticModelProvenance {
    extraction,
    active_model_set_hash,
    pack_digest,
    pack_id,
    pack_version,
    producer,
    producer_version,
    record_id,
    rule_id,
    activation
});
struct_heap!(SemanticModelActivationProvenance {
    status,
    reason,
    source_kind,
    source_id,
    matched_evidence
});
struct_heap!(SemanticModelMatchedCoordinate { name, version });
struct_heap!(SemanticModelMatchedEvidence {
    language,
    ecosystem,
    package,
    module,
    toolchain,
    target,
    configuration,
    artifact_sha256
});
struct_heap!(ArtifactExtraction {
    verified_sysroot,
    inputs
});

impl HeapBytes for ArtifactExtractionInputs {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Single { sha256 } => sha256.heap_bytes(),
            Self::SourceSet { digest } => digest.heap_bytes(),
        }
    }
}

struct_heap!(VerifiedSysrootReceipt { path, provenance });
struct_heap!(RustSysrootProvenance {
    toolchain,
    target,
    archive_sha256,
    archive_member
});
struct_heap!(RustToolchainIdentity {
    release,
    date,
    commit
});

impl HeapBytes for TypeRef {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Projection {
                owner,
                trait_type,
                name,
                arguments,
            } => {
                owner.heap_bytes()
                    + trait_type.heap_bytes()
                    + name.heap_bytes()
                    + arguments.heap_bytes()
            }
            Self::Unknown => 0,
            Self::Named {
                name, arguments, ..
            } => name.heap_bytes() + arguments.heap_bytes(),
            Self::Declared { id, arguments, .. } => id.heap_bytes() + arguments.heap_bytes(),
            Self::TypeParameter { name } => name.heap_bytes(),
            Self::Array { element }
            | Self::ByRef { element, .. }
            | Self::Pointer { element }
            | Self::Slice { element }
            | Self::Channel { element, .. } => element.heap_bytes(),
            Self::FixedArray { element, length } => element.heap_bytes() + length.heap_bytes(),
            Self::Map { key, value } => key.heap_bytes() + value.heap_bytes(),
            Self::Wildcard { bound, .. } => bound.heap_bytes(),
            Self::Tuple { elements } => elements.heap_bytes(),
            Self::Function { parameters, result } => parameters.heap_bytes() + result.heap_bytes(),
        }
    }
}

struct_heap!(Parameter { name, r#type });
pub(super) fn unit_row_bytes(row: &UnitRow) -> usize {
    unit_row_parts_bytes(&row.item, &row.evidence, &row.key)
}

pub(super) fn unit_row_parts_bytes(
    item: &UnitRowItem,
    evidence: &UnitRowEvidence,
    key: &UnitRowKey,
) -> usize {
    size_of::<UnitRow>() + item.heap_bytes() + evidence.heap_bytes() + key.heap_bytes()
}

pub(super) fn selector_item_bytes(item: &SelectorResultItem) -> usize {
    size_of::<SelectorResultItem>()
        + size_of_val(item.provenance.as_slice())
        + size_of_val(item.row_projection.as_slice())
}

pub(super) fn result_item_bytes(item: &CodeQueryResultItem) -> usize {
    let pair_bytes = match &item.value {
        CodeQueryResultValue::Pair { value } => size_of::<results::CodeQueryPair>()
            .saturating_add(result_item_bytes(&value.left))
            .saturating_add(result_item_bytes(&value.right)),
        _ => 0,
    };
    size_of::<CodeQueryResultItem>()
        + size_of_val(item.provenance.as_slice())
        + size_of_val(item.row_projection.as_slice())
        + pair_bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#9440: CodeUnit keys omitted retained qualified-name and placement backing")]
    fn pipeline_declaration_key_counts_retained_code_unit() {
        let file = ProjectFile::new(std::env::temp_dir(), "src/declaration.rs");
        let unit = CodeUnit::new(file, crate::analyzer::CodeUnitType::Function, "pkg", "name");
        let expected = unit.retained_bytes().saturating_sub(size_of::<CodeUnit>());
        let key = PipelineKey::Declaration(DeclarationValue {
            unit,
            range: crate::analyzer::Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
            structural_kind: None,
        });
        assert!(pipeline_key_bytes(&key) >= size_of::<(PipelineKey, usize)>() + 16 + expected);
    }

    #[test]
    #[hardwon("#9440: retained file keys omitted their Arc and root backing")]
    fn pipeline_file_key_counts_retained_backing() {
        let file = ProjectFile::new(std::env::temp_dir(), "src/file.rs");
        let expected = size_of::<(PipelineKey, usize)>() + 16 + file.retained_heap_bytes();
        assert_eq!(pipeline_key_bytes(&PipelineKey::File(file)), expected);
    }

    #[test]
    fn procedure_reference_key_counts_nested_bytes() {
        use crate::analyzer::semantic::{
            AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity, DeclarationLocator,
            DeclarationSegment, DeclarationSegmentKind, DependencyFingerprint, SemanticArtifactKey,
            SemanticIrVersion, SemanticLanguage, SemanticLocator, SemanticProcedureReference,
            SemanticRole, SourceAnchor, SourcePosition, SourceRevision, SourceSpan,
            WorkspaceMountId, WorkspaceRelativePath,
        };
        let anchor = SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
            0,
        );
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"test mount"),
            WorkspaceRelativePath::new("src/test.rs").unwrap(),
            SemanticLanguage::Standard(Language::Rust),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"source"),
            },
            AdapterSemanticsVersion::hash_bytes("test", b"adapter").unwrap(),
            SemanticIrVersion::hash_bytes(b"ir"),
            ConfigurationFingerprint::hash_bytes(b"configuration"),
            DependencyFingerprint::hash_bytes(b"dependency"),
        );
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "target", anchor, 0)
                .unwrap(),
        ])
        .unwrap();
        let locator = SemanticLocator::new(
            key.mount(),
            key.path().clone(),
            key.language(),
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        let expected_extra = size_of::<SemanticProcedureReference>()
            + brokk_bifrost_core::retention_budget::RetainedBytes::retained_bytes(&key)
                .saturating_sub(size_of_val(&key))
            + key.adapter().name().len()
            + locator.retained_heap_bytes();
        let key = PipelineKey::Semantic(SemanticPipelineKey::ProcedureReference(Box::new(
            SemanticProcedureReference { key, locator },
        )));
        assert!(expected_extra > 0);
        assert_eq!(
            pipeline_key_bytes(&key),
            size_of::<(PipelineKey, usize)>() + 16 + expected_extra
        );
    }

    #[test]
    #[hardwon("#15244: the cross-domain row and trace omitted their owned configuration key")]
    fn cross_domain_row_and_trace_charge_configuration_key_bytes() {
        use brokk_bifrost_analysis::analyzer::configuration::{
            ConfigurationIngestionOutcome, ingest_configuration_document,
        };

        let source = r#"{"feature":true}"#;
        let ConfigurationIngestionOutcome::Facts(facts) =
            ingest_configuration_document(std::path::Path::new("settings.json"), source.as_bytes())
        else {
            panic!("valid configuration document");
        };
        let file = ProjectFile::new(std::env::temp_dir().join("fixture"), "settings.json");
        let configuration = ConfigurationFactValue {
            file: file.clone(),
            document: Arc::new(*facts),
            source: Arc::from(source),
            index: 0,
        };
        let bytes = |key: String| {
            let row = |value| PipelineRow {
                call_path_evidence: None,
                value,
                traces: Vec::new(),
                provenance_truncated: false,
                row_projection: Vec::new(),
                tracked_bytes: 0,
            };
            let value = CrossDomainValue::Correlated {
                pair: BudgetedArc::new_untracked(PipelinePair {
                    left: row(PipelineValue::File(file.clone())),
                    right: row(PipelineValue::ConfigurationFact(configuration.clone())),
                }),
                key,
                binding: cross_domain::CrossDomainBinding::Unique,
            };
            (
                pipeline_value_heap_bytes(&PipelineValue::CrossDomain(Box::new(value.clone()))),
                pipeline_trace_value_heap_bytes(&PipelineTraceValue::CrossDomain(Box::new(value))),
            )
        };
        let small = bytes("k".to_owned());
        let len = 16 * 1024;
        let large = bytes("k".repeat(len));
        assert_eq!(large.0 - small.0, len - 1);
        assert_eq!(large.1 - small.1, len - 1);
    }

    #[test]
    #[hardwon("#15244: merged absent-member roots and their evidence escaped the byte budget")]
    fn absent_member_merge_charges_nested_evidence_growth() {
        use crate::analyzer::semantic::{SourcePosition, SourceSite, SourceSiteKind};
        use brokk_bifrost_flow::dataflow::SummaryWitnessError;

        let file = ProjectFile::new(std::env::temp_dir().join("fixture"), "source.py");
        let span =
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap();
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        };
        let finding = |roots: std::ops::Range<usize>| AbsentMemberFindingValue {
            id: "shared-finding".into(),
            file: file.clone(),
            range,
            member: "missing".repeat(16),
            class: "class-id".repeat(16),
            class_name: "Example".repeat(16),
            proof: AbsentMemberProof::Conditional {
                remainders: vec![UnknownReason::UnmodeledGuard {
                    class: "Guard".repeat(16).into(),
                }],
                unbounded_dynamic_writes: vec![DynamicWriteEvidence {
                    site: SourceSite {
                        file: file.clone(),
                        span,
                        kind: SourceSiteKind::ConstructorCall,
                    },
                    reason: Some(UnknownReason::UnmodeledGuard {
                        class: "Receiver".repeat(16).into(),
                    }),
                }],
            },
            roots: roots
                .map(|root| AbsentMemberRootEvidence {
                    root_procedure_id: format!("{root:02}-{}", "root".repeat(256)),
                    origin_file: file.clone(),
                    origin_range: range,
                    origin_span: span,
                    origin_kind: SourceSiteKind::ConstructorCall,
                    also_fails_at: vec![(file.with_rel_path(format!("later/{root}.py")), span)],
                    origin_is_guard: false,
                    caller: "Caller".repeat(256),
                    witness: Err(SummaryWitnessError::RetentionDisabled),
                })
                .collect(),
        };
        let first = finding(0..1);
        let incoming = finding(1..20);
        let mut merged = first.clone();
        merged.merge_evidence(incoming.clone());

        let AbsentMemberProof::Conditional {
            remainders,
            unbounded_dynamic_writes,
        } = &merged.proof
        else {
            panic!("expected conditional evidence");
        };
        let file_bytes = file.retained_heap_bytes();
        let expected = size_of::<AbsentMemberFindingValue>()
            + file_bytes
            + merged.id.capacity()
            + merged.member.capacity()
            + merged.class.capacity()
            + merged.class_name.capacity()
            + remainders.capacity() * size_of::<UnknownReason>()
            + "Guard".len() * 16
            + unbounded_dynamic_writes.capacity() * size_of::<DynamicWriteEvidence>()
            + file_bytes
            + "Receiver".len() * 16
            + merged.roots.capacity() * size_of::<AbsentMemberRootEvidence>()
            + merged
                .roots
                .iter()
                .map(|root| {
                    root.root_procedure_id.capacity()
                        + root.caller.capacity()
                        + file_bytes
                        + root.also_fails_at.capacity() * size_of::<(ProjectFile, SourceSpan)>()
                        + root.also_fails_at[0].0.retained_heap_bytes()
                })
                .sum::<usize>();
        assert_eq!(absent_member_finding_bytes(&merged), expected);

        let trace_value = PipelineTraceValue::AbsentMemberFinding(Box::new(merged));
        assert_eq!(pipeline_trace_value_heap_bytes(&trace_value), expected);
        let PipelineTraceValue::AbsentMemberFinding(merged) = trace_value else {
            unreachable!()
        };
        let value = PipelineValue::AbsentMemberFinding(merged);
        assert_eq!(pipeline_value_heap_bytes(&value), expected);

        let first_bytes = size_of::<PipelineRow>() + absent_member_finding_bytes(&first);
        let merged_bytes = size_of::<PipelineRow>() + expected;
        let key_bytes = pipeline_key_bytes(&value.key());
        for (cap, admitted) in [
            (merged_bytes + key_bytes - 1, false),
            (merged_bytes + key_bytes, true),
        ] {
            let budget = ExecutionMemoryBudget::new(cap, None);
            let mut row_reservation = MemoryReservation::new(budget.clone());
            let mut index_reservation = MemoryReservation::new(budget.clone());
            let mut rows = Vec::new();
            let mut indexes = HashMap::default();
            let mut seeds = SeedMemo::default();
            let mut insert = |finding| {
                render::insert_pipeline_row_budgeted(
                    &mut rows,
                    &mut indexes,
                    PipelineValue::AbsentMemberFinding(Box::new(finding)),
                    Vec::new(),
                    false,
                    &mut row_reservation,
                    &mut index_reservation,
                    &mut seeds,
                )
            };
            insert(first.clone()).unwrap();
            assert_eq!(insert(incoming.clone()).is_ok(), admitted);
            let [row] = rows.as_slice() else {
                panic!("one finding");
            };
            let PipelineValue::AbsentMemberFinding(value) = &row.value else {
                panic!("finding");
            };
            assert_eq!(value.roots.len(), if admitted { 20 } else { 1 });
            assert_eq!(
                row.tracked_bytes,
                if admitted { merged_bytes } else { first_bytes }
            );
            assert_eq!(row_reservation.bytes(), row.tracked_bytes);
            assert_eq!(budget.local_live_bytes(), row.tracked_bytes + key_bytes);
        }
    }

    #[test]
    #[hardwon("#15244: projected rows omitted owned strings and provenance from the byte budget")]
    fn projected_unit_row_bytes_include_owned_payload_and_provenance() {
        let domain = DetailedCodeQueryDomain::File;
        let key = serde_json::from_value(serde_json::json!({
            "arm": "File", "parts": ["seed.py"]
        }))
        .unwrap();
        let mut row = UnitRow {
            key,
            item: UnitRowItem {
                domain,
                path: "seed.py".into(),
                range: None,
                evidence: None,
                coverage: None,
                fields: Vec::new(),
                projected_field_names: Vec::new(),
                unknown_fields: Vec::new(),
                terminal: None,
                provenance: Vec::new(),
                provenance_truncated: false,
            },
            evidence: UnitRowEvidence {
                call_path_evidence: None,
                domain,
                key: DetailedCodeQueryKey::File,
                rel_path: "seed.py".into(),
                nonportable_native_path: false,
                byte_span: None,
                stable_owner_candidate: None,
                identities: UnitRowIdentities::None,
                source_slice_sha256: None,
                provenance: Vec::new(),
                source_occurrence: None,
            },
        };
        let baseline = unit_row_bytes(&row);
        let large = "s".repeat(16 * 1024);
        let n = large.len();
        row.item.fields.push(UnitRowField {
            name: "names".into(),
            value: UnitRowScalar::StringList(vec![large.clone()]),
        });
        let seed = UnitRowProvenanceRef {
            domain,
            key: DetailedCodeQueryKey::Procedure { id: large.clone() },
            rel_path: large.clone().into_boxed_str(),
            byte_span: None,
            display_range: None,
            identities: UnitRowIdentities::None,
            source_slice_sha256: None,
        };
        row.evidence.provenance.push(UnitRowProvenance {
            branch: vec![0, 1],
            steps: vec![UnitRowProvenanceStep {
                op: large,
                result: seed.clone(),
                via: Some(seed.clone()),
            }],
            seed,
        });
        let allocations = row.item.fields.capacity() * size_of::<UnitRowField>()
            + "names".len()
            + size_of::<String>()
            + row.evidence.provenance.capacity() * size_of::<UnitRowProvenance>()
            + 2 * size_of::<usize>()
            + size_of::<UnitRowProvenanceStep>();
        assert_eq!(unit_row_bytes(&row) - baseline, allocations + 8 * n);
    }
}

#[cfg(test)]
mod shared_allocation_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#15244: distinct values need their own charge even when every clone shares one")]
    fn budgeted_arc_refuses_distinct_values_and_releases_on_last_drop() {
        let heap = 1024;
        let bytes = BudgetedArc::<String>::allocation_bytes(heap);
        let budget = ExecutionMemoryBudget::new(bytes, None);
        let value =
            BudgetedArc::try_new_without_seed_cache(&budget, "x".repeat(heap), heap).unwrap();
        let copy = value.clone();
        assert_eq!(value.strong_count(), 2);
        assert_eq!(budget.local_live_bytes(), bytes);
        let mut memo = SeedMemo::default();
        assert!(BudgetedArc::try_new(&budget, &mut memo, "y".repeat(heap), heap).is_err());
        drop(value);
        assert_eq!(budget.local_live_bytes(), bytes);
        assert_eq!(copy.len(), heap);
        drop(copy);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    #[hardwon("#15244: recursive parent-chain destruction could exhaust the stack")]
    fn trace_chain_drops_iteratively_and_stops_at_a_shared_prefix() {
        let budget = ExecutionMemoryBudget::unlimited();
        let file = ProjectFile::new(std::env::temp_dir(), "control.go");
        let step = PipelineTraceStep {
            op: Box::new(QueryStep::FileOf),
            value: PipelineTraceValue::File(file),
            via: None,
        };
        let heap = pipeline_trace_step_bytes(&step);
        let step = BudgetedArc::try_new_without_seed_cache(&budget, step, heap).unwrap();
        let mut tail = None;
        for len in 1..=20_000 {
            tail = Some(
                BudgetedArc::try_new_without_seed_cache(
                    &budget,
                    PipelineTraceStepNode {
                        parent: tail,
                        step: step.clone(),
                        len,
                    },
                    0,
                )
                .unwrap(),
            );
        }
        let prefix = tail.unwrap();
        let prefix_bytes = budget.local_live_bytes();
        let tail = BudgetedArc::try_new_without_seed_cache(
            &budget,
            PipelineTraceStepNode {
                parent: Some(prefix.clone()),
                step,
                len: 20_001,
            },
            0,
        )
        .unwrap();
        assert_eq!(prefix.strong_count(), 2);
        drop(tail);
        assert_eq!(prefix.strong_count(), 1);
        assert_eq!(budget.local_live_bytes(), prefix_bytes);
        drop(prefix);
        assert_eq!(budget.local_live_bytes(), 0);
    }
}

impl<R: HeapBytes> HeapBytes for LocatedRow<R> {
    fn heap_bytes(&self) -> usize {
        self.row.heap_bytes()
            + self.procedure_file.heap_bytes()
            + self
                .event_location
                .as_ref()
                .map_or(0, |(file, _)| file.heap_bytes())
    }
}
struct_heap!(CodeQueryValueTransfer {
    transfer_id,
    procedure,
    selected_port,
    source,
    sink,
    transfers,
    guards,
    collapsed_branches,
    alternatives,
    loops,
    open,
    call_frames
});
struct_heap!(ValueTransferSelectedPort {
    site,
    written_operand,
    place,
    callee
});
struct_heap!(ValueTransferEndpoint {
    site,
    written_operand,
    place,
    callee
});
struct_heap!(ValueTransferStep { site, path });
struct_heap!(CodeQueryContractCase {
    case_id,
    procedure,
    exit,
    outcome,
    origin,
    operands,
    guards,
    collapsed_branches,
    may_prior,
    prior,
    alternatives,
    loops,
    open,
    dependencies,
    writes
});
impl HeapBytes for ContractPort {
    fn heap_bytes(&self) -> usize {
        match self {
            Self::Receiver | Self::Formal { .. } => 0,
            Self::Opaque { site } => site.heap_bytes(),
        }
    }
}
struct_heap!(ContractPlace { port, path });
struct_heap!(ContractDependency { place, site });
struct_heap!(ContractStateWrite {
    place,
    site,
    operator,
    value
});
struct_heap!(ContractOutcome {
    written,
    constructor,
    operands
});
struct_heap!(ContractConstructor { written_callee });
struct_heap!(ContractErrorOrigin {
    macro_path,
    predicate
});
struct_heap!(ContractOperand {
    written,
    file,
    base_binding,
    field_name,
    callee,
    reaching_defs
});

impl HeapBytes for GuardedPathValue {
    fn heap_bytes(&self) -> usize {
        self.row.heap_bytes()
            + self.procedure_file.heap_bytes()
            + self
                .event_location
                .as_ref()
                .map_or(0, |(file, _)| file.heap_bytes())
    }
}

inline_only!(CodeQueryRange);
struct_heap!(GuardedPathCollapsedBranch { file });
struct_heap!(CodeQueryGuardedPath {
    collapsed_branches,
    path_id,
    procedure,
    entry,
    pivot,
    event,
    guards,
    calls,
    prior,
    may_prior,
    alternatives,
    held,
    continuation,
    loops,
    open
});
/// Nested entries are counted with an explicit stack: their depth follows the
/// decision structure of the source and is not bounded here.
impl HeapBytes for GuardedPathAlternatives {
    fn heap_bytes(&self) -> usize {
        let mut total = 0usize;
        let mut pending = vec![self];
        while let Some(entry) = pending.pop() {
            total += entry.file.heap_bytes() + vec_storage(&entry.arms);
            for arm in &entry.arms {
                total += arm.guards.heap_bytes()
                    + arm.held.heap_bytes()
                    + arm.events.heap_bytes()
                    + arm.collapsed_branches.heap_bytes()
                    + vec_storage(&arm.alternatives);
                pending.extend(arm.alternatives.iter());
            }
        }
        total
    }
}
struct_heap!(GuardedPathProcedureRef {
    file,
    name,
    declaration_id,
    procedure_id
});
struct_heap!(GuardedPathSiteRef {
    file,
    call_site_id,
    ast_id,
    snippet
});
struct_heap!(GuardedPathEvent {
    file,
    point_id,
    containing_invocation,
    target_or_place,
    operands,
    cfg_gate,
    exit_or_panic_origin
});
struct_heap!(GuardedPathGuard {
    file,
    normalized,
    pattern_text,
    prior_arms_unselected,
    prior_arm_guards_possible,
    reaching_defs,
    avoids_early_exit
});
struct_heap!(GuardedPathReachingDef {
    file,
    value_version,
    origin_kind,
    snippet
});
struct_heap!(GuardedPathCallFrame {
    call_site,
    callee,
    bindings
});
struct_heap!(GuardedPathBinding {
    formal,
    actual,
    kind
});
struct_heap!(GuardedPathPriorEvent {
    file,
    target_or_place
});
struct_heap!(GuardedPathMayPriorEvent {
    file,
    target_or_place
});
struct_heap!(GuardedPathHeldValue {
    binding_name,
    place_id,
    acquired_at,
    receiver_or_place,
    detail
});
struct_heap!(GuardedPathContinuation { file, detail });
struct_heap!(GuardedPathLoopSummary { header_ranges });
struct_heap!(GuardedPathOpenFrontier { file, detail });

#[cfg(test)]
mod guarded_path_alternatives_tests {
    use super::*;
    use brokk_bifrost_rql_api::structural::results::guarded_path_fixture;

    const HEAVY: usize = 1000;

    fn heavy() -> String {
        "x".repeat(HEAVY)
    }

    fn range() -> CodeQueryRange {
        CodeQueryRange {
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 2,
        }
    }

    fn arm() -> GuardedPathArm {
        GuardedPathArm {
            guards: Vec::new(),
            alternatives: Vec::new(),
            events: Vec::new(),
            collapsed_branches: Vec::new(),
            held: Vec::new(),
        }
    }

    fn held() -> GuardedPathHeldValue {
        GuardedPathHeldValue {
            binding_name: Some(heavy()),
            place_id: "place".to_owned(),
            acquired_at: GuardedPathSiteRef {
                file: "src/lib.rs".to_owned(),
                range: None,
                call_site_id: None,
                ast_id: None,
                snippet: None,
            },
            receiver_or_place: None,
            status: GuardedPathHeldStatus::Proven,
            proof_basis: GuardedPathHeldProofBasis::PostEventUse,
            detail: None,
        }
    }

    fn entry() -> GuardedPathAlternatives {
        GuardedPathAlternatives {
            file: None,
            branch: range(),
            join: None,
            after_guard: 0,
            arms: vec![arm(), arm()],
        }
    }

    fn row_with(entry: GuardedPathAlternatives) -> CodeQueryGuardedPath {
        let mut row = guarded_path_fixture();
        row.alternatives = vec![entry];
        row
    }

    /// Every heap-owning field of the folded-decision types must reach the
    /// row's byte count, at any nesting depth. A field added to one of the
    /// types without a matching line in `HeapBytes` makes its case fail.
    #[test]
    fn alternatives_fields_are_counted_at_every_depth() {
        let baseline = row_with(entry()).heap_bytes();
        type Edit = fn(&mut GuardedPathAlternatives);
        let edits: [(&str, Edit); 8] = [
            ("entry file", |e| e.file = Some(heavy())),
            ("arm guard", |e| {
                e.arms[0].guards.push(GuardedPathGuard {
                    file: None,
                    range: None,
                    kind: GuardedPathGuardKind::Condition,
                    polarity: Some(true),
                    normalized: Some(heavy()),
                    pattern_span: None,
                    pattern_text: None,
                    prior_arms_unselected: Vec::new(),
                    prior_arm_guards_possible: Vec::new(),
                    reaching_defs: Vec::new(),
                    avoids_early_exit: None,
                })
            }),
            ("arm event", |e| {
                e.arms[1].events.push(GuardedPathMayPriorEvent {
                    kind: GuardedPathEventKind::Call,
                    file: None,
                    range: None,
                    target_or_place: Some(heavy()),
                })
            }),
            ("arm collapsed branch", |e| {
                e.arms[0]
                    .collapsed_branches
                    .push(GuardedPathCollapsedBranch {
                        file: Some(heavy()),
                        range: range(),
                    })
            }),
            ("arm held", |e| e.arms[0].held.push(held())),
            ("nested entry file", |e| {
                let mut nested = entry();
                nested.file = Some(heavy());
                e.arms[0].alternatives.push(nested);
            }),
            ("doubly nested arm event", |e| {
                let mut inner = entry();
                inner.arms[1].events.push(GuardedPathMayPriorEvent {
                    kind: GuardedPathEventKind::Call,
                    file: None,
                    range: None,
                    target_or_place: Some(heavy()),
                });
                let mut nested = entry();
                nested.arms[1].alternatives.push(inner);
                e.arms[1].alternatives.push(nested);
            }),
            ("nested arm held", |e| {
                let mut nested = entry();
                nested.arms[1].held.push(held());
                e.arms[0].alternatives.push(nested);
            }),
        ];
        for (name, edit) in edits {
            let mut changed = entry();
            edit(&mut changed);
            let bytes = row_with(changed).heap_bytes();
            assert!(
                bytes >= baseline + HEAVY,
                "{name}: {bytes} bytes did not grow by {HEAVY} over {baseline}"
            );
        }
    }
}

#[cfg(test)]
mod value_transfer_heap_tests {
    use super::*;
    use brokk_bifrost_rql_api::structural::results::{
        ContractPlace, ContractPort, ValueTransferSelectedPortKind,
    };

    #[test]
    fn a_value_transfer_counts_its_call_frames() {
        let mut row = brokk_bifrost_rql_api::value_transfer_fixture();
        let base = row.heap_bytes();
        row.call_frames.push(GuardedPathCallFrame {
            depth: 1,
            call_site: GuardedPathSiteRef {
                file: "x".repeat(1000),
                range: None,
                call_site_id: None,
                ast_id: None,
                snippet: None,
            },
            callee: GuardedPathProcedureRef {
                file: "y".repeat(1000),
                name: "z".repeat(1000),
                range: None,
                declaration_id: None,
                procedure_id: None,
            },
            bindings: vec![GuardedPathBinding {
                formal: "f".repeat(1000),
                actual: Some("a".repeat(1000)),
                kind: "positional".to_owned(),
            }],
            async_mode: GuardedPathAsyncMode::Sync,
        });
        assert!(
            row.heap_bytes() >= base + 5000,
            "{base} {}",
            row.heap_bytes()
        );
    }

    #[test]
    fn a_selected_port_counts_its_place_and_callee() {
        let site = || GuardedPathSiteRef {
            file: "x".repeat(1000),
            range: None,
            call_site_id: None,
            ast_id: None,
            snippet: None,
        };
        let mut port = ValueTransferSelectedPort {
            kind: ValueTransferSelectedPortKind::Argument,
            site: None,
            written_operand: String::new(),
            place: None,
            callee: None,
            ordinal: Some(0),
        };
        let base = port.heap_bytes();
        port.callee = Some(site());
        let with_callee = port.heap_bytes();
        assert!(with_callee >= base + 1000, "{base} {with_callee}");
        port.place = Some(ContractPlace {
            port: ContractPort::Receiver,
            path: vec!["f".repeat(1000)],
        });
        assert!(port.heap_bytes() >= with_callee + 1000);
    }
}
