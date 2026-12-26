use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;
use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range as ByteRange;
use std::sync::Arc;

use crate::resolved::LoadedPolicy;
use crate::unit_execution::{
    UnitAttempt, UnitReuse, query_slicing_widen_reason, recompute_unit_judged,
};
use crate::units::{
    PolicyIncrementalContext, PolicyUnitKey, PolicyUnitProduct, SelectorProduct,
    SelectorProductSite, UnitPartition, WidenReason,
};
use crate::{PolicyWorkMetric, PolicyWorkReport, PolicyWorkUnit, ResolvedPolicySelector};
use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_analysis::analyzer::common::language_for_file;
use brokk_bifrost_analysis::analyzer::i_analyzer::{capture_query_reads, replay_query_reads};
use brokk_bifrost_analysis::analyzer::reuse_verdict::{
    CarriesReuseVerdict, ExecutionCause, ReuseVerdict,
};
use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_analysis::analyzer::semantic::{
    CallBinding, CallSiteHandle, CallerReceiverBinding, CandidateCoverage, DispatchOracle,
    DurablePortIdentity, EvidenceCompleteness, OracleCallContext, ProcedureHandle, ProofStatus,
    SemanticArtifact, SemanticArtifactKey, SemanticArtifactLeaseCharge, SemanticArtifactLeaseChild,
    SemanticArtifactLeaseError, SemanticArtifactLeaseSet, SemanticArtifactLeaseWindow,
    SemanticBudget, SemanticBudgetDimension, SemanticBudgetScopeSnapshot, SemanticExecutionBudget,
    SemanticOutcome, SemanticProviderError, SemanticRequest, SemanticWork, ValueFlowOracle,
    ValueId,
};
use brokk_bifrost_analysis::analyzer::structural::OccurrenceRole;
use brokk_bifrost_analysis::analyzer::usages::call_relations::CallTargetOutcomeCache;
use brokk_bifrost_analysis::analyzer::usages::effects::EffectCoverage;
use brokk_bifrost_analysis::analyzer::{
    Language, ProjectFile, Range, ReadKey, ReadLedger, WorkspaceAnalyzer,
};
use brokk_bifrost_analysis::path_utils::rel_path_string;
use brokk_bifrost_rql_api::engine::wrappers::{
    execute_code_query_selector_rows as execute_code_query_detailed_eager_index_workspace_with_semantic_receipt,
    execute_code_query_selector_rows_with_row_family_session as execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_and_row_family_session,
    execute_code_query_selector_unit, merge_unit_rows_in_scope, plan_refused_source_gaps,
};
use brokk_bifrost_rql_api::query::partition::{PlanPartitioning, PlanWidenDetail};
use brokk_bifrost_rql_api::query::{
    CallArgumentSelector, CallInputSelector, CodeQuery, CodeQueryPlan, CodeQueryPlanSource,
    QueryStep, ResolvedCallProof,
};
use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
use brokk_bifrost_rql_api::structural::results::{
    CodeQueryCompletion, CodeQueryDiagnosticCode, CodeQueryDiagnosticImpact,
    CodeQueryExecutionLimits, CodeQueryExecutionWork, CodeQuerySemanticCompleteness,
    CodeQuerySemanticEvidence, CodeQuerySemanticLimits, CodeQuerySemanticProof,
    CodeQuerySemanticReceipt, CodeQuerySemanticRowLimits, CodeQuerySemanticWork,
    DetailedCodeQueryDecoratedParameterEvidence, DetailedCodeQueryEvidence, Incompleteness,
    SelectedPatternSourceEvidence, SelectorCallBindingFacts as CodeQueryCallBinding,
    SelectorQueryResult as CodeQueryResult, SelectorResultItem as CodeQueryResultItem,
    SelectorResultValue as CodeQueryResultValue,
};
use brokk_bifrost_rql_api::structural::search::detailed_result::DetailedSelectorResult as DetailedCodeQueryResult;
use brokk_bifrost_rql_api::structural::search::row_family_session::CodeQueryRowFamilySession;
use brokk_bifrost_rql_api::structural::search::scope::CodeQueryExecutionScope;
use brokk_bifrost_rql_api::structural::search::unit_limits::plan_seed_files;
use brokk_bifrost_rql_api::structural::search::unit_results::UnitExecutionResult;
use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemTerminal;

// Stored-IR reuse refusal does not invalidate an artifact from an overlay.
fn artifact_reads_admitted(reads: &ReadLedger) -> bool {
    reads.unattributed_reads() == 0 && !reads.channels().has_execution_evidence()
}

// Extra observations are ordered after the original diagnostics so they can
// never crowd the failure details out of the bounded representation.
fn bounded_taint_selector_message(
    path: &str,
    completion: &CodeQueryCompletion,
    diagnostics: &[String],
    row_account: &str,
    observations: &[String],
) -> String {
    if observations.is_empty() {
        return brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
            format_args!(
                "selector `{path}` discovery is {completion:?}; only individually usable rows were retained: {diagnostics:?}{row_account}"
            ),
            format_args!(
                "selector `{path}` discovery is {completion:?}; only individually usable rows were retained{row_account}"
            ),
            diagnostics.iter(),
        ).into_string();
    }
    let items = diagnostics.iter().chain(observations).collect::<Vec<_>>();
    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
        format_args!(
            "selector `{path}` discovery is {completion:?}; only individually usable rows were retained: {diagnostics:?}{row_account}; model identity observations: {observations:?}"
        ),
        format_args!(
            "selector `{path}` discovery is {completion:?}; only individually usable rows were retained{row_account}"
        ),
        items,
    ).into_string()
}

#[derive(Debug)]
pub(super) enum PolicySelectorSessionError {
    Incomplete {
        completion: CodeQueryCompletion,
        detail: String,
        incompleteness: Option<brokk_bifrost_rql_api::structural::results::Incompleteness>,
        /// The execution dependence the stop itself is. `Content` when the
        /// cause that stopped the selector reported its own dependence where
        /// it happened, which every stop but the session's own result-limit
        /// refusal does.
        reuse: ReuseVerdict,
    },
    Unavailable(String),
    Provider(String),
    /// One file has no semantic artifact. Every other file is unaffected.
    FileNotLowered(String),
    /// The sliced compile cannot claim to have produced what a whole compile
    /// would have produced, and the caller must compile the policy again with
    /// no units. Not a failure: the reason says which step refused, and the
    /// answer is the compile this session was avoiding.
    Widen(WidenReason),
}

pub(super) fn semantic_provider_session_error(
    error: SemanticProviderError,
) -> PolicySelectorSessionError {
    if error.is_file_scoped() {
        return PolicySelectorSessionError::FileNotLowered(error.to_string());
    }
    if let Some(cause) = error.execution_cause() {
        let code = if cause
            == brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Budget
        {
            CodeQueryDiagnosticCode::SemanticBudgetExhausted
        } else {
            CodeQueryDiagnosticCode::SemanticProviderFailed
        };
        PolicySelectorSessionError::Incomplete {
            incompleteness: Some(
                brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(cause),
            ),
            completion: incomplete_code_query_completion(code),
            detail: error.to_string(),
            reuse: error.reuse_verdict(),
        }
    } else {
        PolicySelectorSessionError::Provider(error.to_string())
    }
}

/// Classify only typed resource refusals; unavailable facts and provider
/// failures do not establish that optional proof work exhausted a budget.
pub(super) fn optional_proof_error_is_budget(error: &PolicySelectorSessionError) -> bool {
    match error {
        PolicySelectorSessionError::Incomplete {
            reuse, completion, ..
        } => {
            matches!(
                reuse,
                ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
            ) || matches!(completion, CodeQueryCompletion::Incomplete { codes } if codes.iter().any(|code| matches!(code, CodeQueryDiagnosticCode::SemanticBudgetExhausted | CodeQueryDiagnosticCode::ExecutionBudgetExhausted)))
        }
        PolicySelectorSessionError::Unavailable(_)
        | PolicySelectorSessionError::FileNotLowered(_)
        | PolicySelectorSessionError::Provider(_)
        | PolicySelectorSessionError::Widen(_) => false,
    }
}

impl CarriesReuseVerdict for PolicySelectorSessionError {
    fn reuse_verdict(&self) -> ReuseVerdict {
        match self {
            Self::Incomplete { reuse, .. } => *reuse,
            Self::Unavailable(_) | Self::FileNotLowered(_) | Self::Provider(_) | Self::Widen(_) => {
                ReuseVerdict::Content
            }
        }
    }
}

impl fmt::Display for PolicySelectorSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete { detail, .. }
            | Self::Unavailable(detail)
            | Self::FileNotLowered(detail)
            | Self::Provider(detail) => formatter.write_str(detail),
            Self::Widen(reason) => write!(
                formatter,
                "the sliced selector compile widened: {}",
                reason.stable_label()
            ),
        }
    }
}

#[derive(Clone)]
pub(super) struct PolicySelectedSite {
    /// Certified matched-value source roots, retained by the exact query row.
    pub(super) selected_source_entries:
        Option<Box<[Arc<brokk_bifrost_flow_lib::value_flow::SelectedSourceEntryView>]>>,
    pub(super) file: ProjectFile,
    pub(super) span: ByteRange<usize>,
    /// The call an operand row is written in; `None` when `span` is not an
    /// operand's own span.
    pub(super) call_span: Option<ByteRange<usize>>,
    pub(super) proof: ProofStatus,
    pub(super) completeness: EvidenceCompleteness,
    pub(super) result_contract: Option<PolicyResultContractSelection>,
    pub(super) call_shape: Option<PolicyCallShapeSelection>,
    pub(super) call_binding: Option<PolicySelectedCallBinding>,
    /// Selected semantic record even on receiver-only rows without an actual.
    pub(super) selected_model_record: Option<(String, String)>,
    /// The authored summary whose override contract made this call binding's
    /// selector exact, as (pack digest, record ID). It is independent of the
    /// declaration record above: the declaration can be a workspace source
    /// target, or live in another pack, and the selector still rests on this
    /// summary.
    pub(super) selected_summary_record: Option<(String, String)>,
    /// Model identity retained even for a receiver-only row. Those rows have
    /// no written actual to populate `call_binding`, but their declaration
    /// identity is still needed by consumers that validate an external
    /// procedure summary.
    pub(super) modeled_member_id: Option<String>,
    pub(super) modeled_target_origin: Option<&'static str>,
    /// Exact semantic value/parameter-port identity retained by a complete
    /// decorated-parameter query row. The corresponding artifact dependency
    /// is admitted into this selector session before the row escapes.
    pub(super) decorated_parameter: Option<PolicyDecoratedParameterSelection>,
    /// Exact runtime keyed-read endpoint retained for matched-value policy
    /// binding. This live descriptor is never persisted in unit products.
    pub(super) runtime_keyed_read:
        Option<brokk_bifrost_analysis::analyzer::semantic::RuntimeKeyedReadEndpoint>,
    /// A keyed-read selector may produce a complete terminal row proving that
    /// no endpoint exists. Preserve that distinction for matched-value.
    pub(super) runtime_keyed_read_row: bool,
    pub(super) runtime_keyed_read_conclusive_exclusion: bool,
    /// Exact syntactic role for a taint selector's occurrence row. A binder
    /// can be name-classified without denoting an executable value point.
    pub(super) occurrence_role: Option<OccurrenceRole>,
    /// This exact row came from the narrowly retained positive subset of an
    /// otherwise incomplete result-contract query.
    pub(super) retained_incomplete_result_contract_query: bool,
}

impl PolicySelectedSite {
    /// Visit owned children only; the caller charges the selected-site root.
    pub(super) fn retained_heap(&self, heap: &mut RetainedHeap) {
        let Self {
            selected_source_entries,
            file,
            span: _,
            call_span: _,
            proof,
            completeness,
            result_contract,
            call_shape,
            call_binding,
            selected_model_record,
            selected_summary_record,
            modeled_member_id,
            modeled_target_origin: _,
            decorated_parameter,
            runtime_keyed_read,
            runtime_keyed_read_row: _,
            runtime_keyed_read_conclusive_exclusion: _,
            occurrence_role: _,
            retained_incomplete_result_contract_query: _,
        } = self;
        if let Some(entries) = selected_source_entries {
            heap.owned_slice(entries);
            for entry in entries.iter() {
                entry.retained_heap(heap);
            }
        }
        {
            use brokk_bifrost_analysis::analyzer::semantic::service::{
                ArtifactRetentionVisitor, RetainedArtifactWalker,
            };
            let mut census = RetainedArtifactWalker::new(heap);
            census.project_file(file);
            census.finish();
        }
        heap.add(proof.retained_heap_bytes());
        heap.add(completeness.retained_heap_bytes());
        if let Some(contract) = result_contract {
            contract.retained_heap(heap);
        }
        if let Some(PolicyCallShapeSelection {
            callee_name: Some(name),
            argument_count: _,
        }) = call_shape
        {
            heap.add(name.capacity());
        }
        if let Some(binding) = call_binding {
            binding.retained_heap(heap);
        }
        for (pack, record) in selected_model_record.iter().chain(selected_summary_record) {
            heap.add(pack.capacity());
            heap.add(record.capacity());
        }
        if let Some(member) = modeled_member_id {
            heap.add(member.capacity());
        }
        if let Some(PolicyDecoratedParameterSelection {
            value_locator,
            port,
        }) = decorated_parameter
        {
            use brokk_bifrost_analysis::analyzer::semantic::service::{
                ArtifactRetentionVisitor, RetainedArtifactWalker,
            };
            let mut census = RetainedArtifactWalker::new(heap);
            census.artifact_key(value_locator.artifact_key());
            census.locator(value_locator.procedure_locator());
            port.retained_allocations(&mut census);
            census.finish();
        }
        if let Some(runtime) = runtime_keyed_read {
            use brokk_bifrost_analysis::analyzer::semantic::service::RetainedArtifactWalker;
            let mut census = RetainedArtifactWalker::new(heap);
            runtime.retained_allocations(&mut census);
            census.finish();
        }
    }

    /// Input correspondence only, never admission of the other selection.
    /// Selected views require the same pinned owner; their ordinary Eq is identity-only.
    pub(super) fn has_same_inputs(&self, other: &Self) -> bool {
        let Self {
            selected_source_entries,
            file,
            span,
            call_span,
            proof,
            completeness,
            result_contract,
            call_shape,
            call_binding,
            selected_model_record,
            selected_summary_record,
            modeled_member_id,
            modeled_target_origin,
            decorated_parameter,
            runtime_keyed_read,
            runtime_keyed_read_row,
            runtime_keyed_read_conclusive_exclusion,
            occurrence_role,
            retained_incomplete_result_contract_query,
        } = self;
        let entries_equal = match (selected_source_entries, &other.selected_source_entries) {
            (None, None) => true,
            (Some(left), Some(right)) => {
                left.len() == right.len()
                    && left
                        .iter()
                        .zip(right.iter())
                        .all(|(left, right)| left.has_same_input_backing(right))
            }
            _ => false,
        };
        // Runtime observations carry live semantic artifacts. Their ordinary
        // handle Eq names content; retain exact pinned owners as a conservative
        // additional requirement rather than treating identity as admission.
        let runtime_backing_equal = match (&self.runtime_keyed_read, &other.runtime_keyed_read) {
            (None, None) => true,
            (Some(left), Some(right)) => [
                (&left.observation, &right.observation),
                (&left.container_observation, &right.container_observation),
            ]
            .into_iter()
            .all(|(left, right)| {
                Arc::ptr_eq(
                    left.point().procedure().artifact(),
                    right.point().procedure().artifact(),
                ) && Arc::ptr_eq(
                    left.value().procedure().artifact(),
                    right.value().procedure().artifact(),
                ) && left.context().calls().len() == right.context().calls().len()
                    && left
                        .context()
                        .calls()
                        .iter()
                        .zip(right.context().calls())
                        .all(|(left, right)| {
                            Arc::ptr_eq(left.procedure().artifact(), right.procedure().artifact())
                        })
            }),
            _ => false,
        };
        entries_equal
            && runtime_backing_equal
            && file == &other.file
            && span == &other.span
            && call_span == &other.call_span
            && proof == &other.proof
            && completeness == &other.completeness
            && result_contract == &other.result_contract
            && call_shape == &other.call_shape
            && call_binding == &other.call_binding
            && selected_model_record == &other.selected_model_record
            && selected_summary_record == &other.selected_summary_record
            && modeled_member_id == &other.modeled_member_id
            && modeled_target_origin == &other.modeled_target_origin
            && decorated_parameter == &other.decorated_parameter
            && runtime_keyed_read == &other.runtime_keyed_read
            && runtime_keyed_read_row == &other.runtime_keyed_read_row
            && runtime_keyed_read_conclusive_exclusion
                == &other.runtime_keyed_read_conclusive_exclusion
            && occurrence_role == &other.occurrence_role
            && retained_incomplete_result_contract_query
                == &other.retained_incomplete_result_contract_query
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct PolicyDecoratedParameterSelection {
    pub(super) value_locator:
        brokk_bifrost_analysis::analyzer::semantic::ProcedureLocalLocator<ValueId>,
    pub(super) port: brokk_bifrost_analysis::analyzer::semantic::DurablePortIdentity,
}

#[cfg(test)]
fn query_plan_contains_decorator_bindings(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if plan
            .steps
            .iter()
            .any(|step| matches!(step, QueryStep::DecoratorBindings(_)))
        {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

// Candidate results remain opt-in until policy families adopt their enumeration proof.
#[allow(dead_code)]
pub(crate) mod candidate_enumeration {
    use super::*;
    use brokk_bifrost_analysis::analyzer::Language;
    use brokk_bifrost_analysis::analyzer::structural::kinds::NormalizedKind;
    use brokk_bifrost_rql_api::query::CallIdentity;
    use brokk_bifrost_rql_api::query::Pattern;
    use brokk_bifrost_rql_api::query::StringPredicate;

    pub(crate) struct WhitelistedCallSelector {
        pub(crate) target_fqn: String,
        pub(crate) callee_name: String,
        pub(crate) language: Language,
        structural_query: CodeQuery,
    }

    impl WhitelistedCallSelector {
        pub(crate) fn check(query: &CodeQuery) -> Option<Self> {
            let CodeQueryPlanSource::Seed(seed) = &query.plan.source else {
                return None;
            };
            let [
                QueryStep::CallShape,
                QueryStep::CallBindings,
                QueryStep::ResolvedCall(filter),
            ] = query.plan.steps.as_slice()
            else {
                return None;
            };
            let CallIdentity::Qualified { value, .. } = &filter.resolves_to else {
                return None;
            };
            if filter.proof != ResolvedCallProof::Declared
                || filter.receiver_type.is_some()
                || seed.languages != [Language::Java]
                || seed.inside.is_some()
                || seed.inside_decl.is_some()
                || seed.inside_iteration.is_some()
                || seed.not_inside.is_some()
            {
                return None;
            }
            let callee = seed.root.callee.as_ref()?;
            let Some(StringPredicate::Exact(name)) = &callee.name else {
                return None;
            };
            let expected = Pattern {
                kinds: vec![NormalizedKind::Call],
                callee: Some(Box::new(Pattern {
                    name: Some(StringPredicate::Exact(name.clone())),
                    ..Pattern::default()
                })),
                ..Pattern::default()
            };
            // Compare the canonical projections of typed patterns to reject every
            // additional constraint, including future Pattern fields. No query
            // text is parsed or inspected here.
            let mut structural_query = query.clone();
            structural_query.plan.steps.clear();
            structural_query.result_detail =
                brokk_bifrost_rql_api::query::CodeQueryResultDetail::Full;
            let mut expected_query = structural_query.clone();
            let CodeQueryPlanSource::Seed(expected_seed) = &mut expected_query.plan.source else {
                unreachable!();
            };
            expected_seed.root = expected;
            if structural_query.to_canonical_query_plan_json()
                != expected_query.to_canonical_query_plan_json()
            {
                return None;
            }
            Some(Self {
                target_fqn: value.clone(),
                callee_name: name.clone(),
                language: Language::Java,
                structural_query,
            })
        }
    }

    #[derive(Clone)]
    pub(crate) struct StructuralCallCandidate {
        pub(crate) file: ProjectFile,
        pub(crate) span: ByteRange<usize>,
        pub(crate) ast_id: String,
    }

    /// Only `enumerate` can mint this proof; it belongs to the returned inventory.
    pub(crate) struct CompleteStructuralCandidateEnumeration {
        candidates: Vec<StructuralCallCandidate>,
        structural_plan: String,
        session_id: u64,
        request_id: u64,
    }

    #[derive(Debug)]
    pub(crate) enum CandidateEnumerationRefusal {
        Execution(PolicySelectorSessionError),
        Incomplete(CodeQueryCompletion),
        Truncated,
        MissingLocation,
        ReadIncomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete),
    }

    pub(crate) enum CandidateOutcome {
        Selected {
            proof: ProofStatus,
            completeness: EvidenceCompleteness,
            /// Indices into the proof-bound result's detailed evidence.
            bindings: Vec<usize>,
        },
        Rejected,
        Undecided {
            reasons: Vec<CandidateReason>,
        },
    }

    #[derive(Debug, Clone)]
    pub(crate) enum CandidateReason {
        Read(brokk_bifrost_analysis::analyzer::QueryReadIncomplete),
        SilentDrop,
        IncompleteQuery(CodeQueryCompletion),
        Disagreement {
            file: ProjectFile,
            span: ByteRange<usize>,
        },
    }

    impl CandidateReason {
        pub(crate) fn label_parts(&self) -> (&'static str, &'static str) {
            match self {
                Self::Read(reason) => ("read:", reason.label()),
                Self::SilentDrop => ("", "silent_drop"),
                Self::IncompleteQuery(_) => ("", "incomplete_query"),
                Self::Disagreement { .. } => ("", "disagreement"),
            }
        }

        pub(crate) fn label(&self) -> String {
            let (prefix, label) = self.label_parts();
            [prefix, label].concat()
        }
    }

    /// The proof and its outcomes cannot be separated by consumers. Batch
    /// diagnostics stay conservative; binding storage also retains recovered
    /// isolated rows for M2.
    pub(crate) struct ProvenSelectorClassification {
        enumeration: CompleteStructuralCandidateEnumeration,
        outcomes: Vec<CandidateOutcome>,
        batch: DetailedCodeQueryResult,
    }

    impl ProvenSelectorClassification {
        pub(crate) fn batch_result_for_binding(&self) -> &DetailedCodeQueryResult {
            &self.batch
        }

        pub(crate) fn candidates(
            &self,
        ) -> impl Iterator<Item = (&StructuralCallCandidate, &CandidateOutcome)> {
            self.enumeration.candidates.iter().zip(&self.outcomes)
        }

        /// Complete binding rows are accessible only through their candidate
        /// outcome and enumeration proof, including selections absent in batch.
        pub(crate) fn selected_bindings(
            &self,
            candidate_index: usize,
        ) -> impl Iterator<Item = (&CodeQueryResultItem, &DetailedCodeQueryEvidence)> {
            let indices = match &self.outcomes[candidate_index] {
                CandidateOutcome::Selected { bindings, .. } => bindings.as_slice(),
                _ => &[],
            };
            indices.iter().map(move |&index| {
                let evidence = &self.batch.evidence[index];
                (&self.batch.result.results[evidence.result_index], evidence)
            })
        }

        /// Until family adoption, uncertainty remains whole-selector failure.
        pub(crate) fn into_conservative_result(
            self,
        ) -> Result<DetailedCodeQueryResult, PolicySelectorSessionError> {
            if self
                .outcomes
                .iter()
                .any(|outcome| matches!(outcome, CandidateOutcome::Undecided { .. }))
            {
                return Err(PolicySelectorSessionError::Incomplete {
                    incompleteness: None,
                    reuse: ReuseVerdict::Content,
                    completion: CodeQueryCompletion::Incomplete {
                        codes: vec![CodeQueryDiagnosticCode::SemanticProviderFailed],
                    },
                    detail: {
                        let items = self
                            .candidates()
                            .filter_map(|(candidate, outcome)| {
                                if let CandidateOutcome::Undecided { reasons } = outcome {
                                    Some(format!(
                                        "{}:{:?}: {reasons:?}",
                                        candidate.file, candidate.span
                                    ))
                                } else {
                                    None
                                }
                            })
                            .collect::<Vec<_>>();
                        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!("{}", items.join("; ")),
                            format_args!("selector candidates are undecided"),
                            items.iter(),
                        )
                        .into_string()
                    },
                });
            }
            Ok(self.batch)
        }
    }

    pub(crate) fn global_stop(result: &DetailedCodeQueryResult) -> bool {
        result.result.truncated
            || result.work.semantic.budget_exhausted
            || matches!(
                result.result.completion(),
                CodeQueryCompletion::Cancelled | CodeQueryCompletion::Invalid { .. }
            )
            || result
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|diagnostic| {
                    matches!(
                        diagnostic.incompleteness,
                        brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(_)
                    ) || matches!(
                        diagnostic.code,
                        CodeQueryDiagnosticCode::CallShapeCoverageIncomplete
                            | CodeQueryDiagnosticCode::IdentityAxisUnsupported
                    )
                })
    }

    fn whole_selector(
        result: &DetailedCodeQueryResult,
        detail: String,
    ) -> PolicySelectorSessionError {
        PolicySelectorSessionError::Incomplete {
            incompleteness: result
                .result
                .diagnostics
                .semantic()
                .iter()
                .flat_map(|diagnostic| diagnostic.incompleteness_inventory())
                .find(|incompleteness| incompleteness.execution_cause().is_some()),
            reuse: ReuseVerdict::Content,
            completion: if matches!(result.result.completion(), CodeQueryCompletion::Complete) {
                CodeQueryCompletion::Incomplete {
                    codes: vec![CodeQueryDiagnosticCode::SemanticProviderFailed],
                }
            } else {
                result.result.completion()
            },
            detail: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!("{detail}: {:?}", result.result.diagnostics),
                format_args!("{detail}"),
                result.result.diagnostics.semantic().iter(),
            )
            .into_string(),
        }
    }

    type CandidateLocations<'a> = HashMap<&'a ProjectFile, HashMap<&'a str, &'a ByteRange<usize>>>;
    type CandidateBindingIndex = HashMap<(ProjectFile, ByteRange<usize>), Vec<usize>>;

    pub(crate) fn candidate_locations(
        candidates: &[StructuralCallCandidate],
    ) -> CandidateLocations<'_> {
        let mut locations: CandidateLocations<'_> = HashMap::new();
        for candidate in candidates {
            assert!(
                locations
                    .entry(&candidate.file)
                    .or_default()
                    .insert(&candidate.ast_id, &candidate.span)
                    .is_none(),
                "enumerated candidate AST identities are unique per file"
            );
        }
        locations
    }

    pub(crate) fn selected_candidate_bindings(
        locations: &CandidateLocations<'_>,
        result: &DetailedCodeQueryResult,
    ) -> Result<CandidateBindingIndex, PolicySelectorSessionError> {
        let mut selected: CandidateBindingIndex = HashMap::new();
        for (index, evidence) in result.evidence.iter().enumerate() {
            let Some(item) = result.result.results.get(evidence.result_index) else {
                return Err(PolicySelectorSessionError::Unavailable(
                    "candidate evidence points outside result rows".into(),
                ));
            };
            if let CodeQueryResultValue::CallBinding { value } = &item.value {
                // Structural enumeration already published this content-scoped
                // AST identity. Join once-indexed identities; never hash/walk
                // file facts again for each argument row or isolated selection.
                let span = locations
                    .get(&evidence.file)
                    .and_then(|file| file.get(value.site_ast_id.as_str()))
                    .ok_or_else(|| {
                        PolicySelectorSessionError::Unavailable(format!(
                            "binding AST identity {} in {} is absent from candidate inventory",
                            value.site_ast_id, evidence.file
                        ))
                    })?;
                selected
                    .entry((evidence.file.clone(), (*span).clone()))
                    .or_default()
                    .push(index);
            }
        }
        Ok(selected)
    }

    fn charge_binding_indices(
        session: &mut PolicySelectorSession<'_>,
        selected: &CandidateBindingIndex,
    ) -> Result<(), PolicySelectorSessionError> {
        // Cover the grouping buffers and the outcome/reconciliation copies.
        // These index vectors scale with binding rows, not candidate count.
        let bytes = selected.values().fold(0usize, |bytes, indices| {
            bytes.saturating_add(
                indices
                    .capacity()
                    .saturating_add(2 * indices.len())
                    .saturating_mul(std::mem::size_of::<usize>()),
            )
        });
        session
            .semantic_budget
            .admit(SemanticWork {
                owned_text_bytes: bytes,
                ..SemanticWork::default()
            })
            .map_err(|error| {
                semantic_budget_error(format!("candidate binding index retention: {error}"))
            })
    }

    type RejectedCandidateIndex<'a> = HashSet<(&'a ProjectFile, usize, usize)>;

    fn rejected_candidate_locations<'a>(
        session: &mut PolicySelectorSession<'_>,
        rejected: &'a [(ProjectFile, Range)],
    ) -> Result<RejectedCandidateIndex<'a>, PolicySelectorSessionError> {
        // Cover hash-table slots and control bytes before constructing the
        // request-local index. Borrow the receipt's files instead of cloning.
        session
            .semantic_budget
            .admit(SemanticWork {
                owned_text_bytes: rejected
                    .len()
                    .saturating_add(1)
                    .saturating_mul(2)
                    .saturating_mul(
                        std::mem::size_of::<(&ProjectFile, usize, usize)>()
                            + std::mem::size_of::<usize>(),
                    ),
                ..SemanticWork::default()
            })
            .map_err(|error| {
                semantic_budget_error(format!("candidate rejection index retention: {error}"))
            })?;
        if !session
            .semantic_execution_budget
            .charge_external_query_work(0, rejected.len())
        {
            return Err(semantic_budget_error(
                "candidate rejection indexing exhausted request traversal budget",
            ));
        }
        Ok(rejected
            .iter()
            .map(|(file, span)| (file, span.start_byte, span.end_byte))
            .collect())
    }

    pub(crate) fn outcome_for(
        candidate: &StructuralCallCandidate,
        selected: &CandidateBindingIndex,
        rejected: &RejectedCandidateIndex<'_>,
        reasons: Vec<brokk_bifrost_analysis::analyzer::QueryReadIncomplete>,
    ) -> CandidateOutcome {
        if !reasons.is_empty() {
            return CandidateOutcome::Undecided {
                reasons: reasons.into_iter().map(CandidateReason::Read).collect(),
            };
        }
        if let Some(bindings) = selected.get(&(candidate.file.clone(), candidate.span.clone())) {
            return CandidateOutcome::Selected {
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                bindings: bindings.clone(),
            };
        }
        if rejected.contains(&(&candidate.file, candidate.span.start, candidate.span.end)) {
            return CandidateOutcome::Rejected;
        }
        CandidateOutcome::Undecided {
            reasons: vec![CandidateReason::SilentDrop],
        }
    }

    #[cfg(test)]
    thread_local! {
        static FORCE_DISAGREEMENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static FORCE_SETUP_GAP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        static DROP_BATCH_SITE: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
        static DROP_BATCH_ROW: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    }

    #[cfg(test)]
    pub(crate) fn force_next_setup_gap() {
        FORCE_SETUP_GAP.set(true);
    }

    #[cfg(test)]
    pub(crate) fn drop_next_batch_site(ast_id: String) {
        DROP_BATCH_SITE.set(Some(ast_id));
    }

    #[cfg(test)]
    pub(crate) fn drop_next_batch_row(row_id: String) {
        DROP_BATCH_ROW.set(Some(row_id));
    }

    #[cfg(test)]
    fn inject_batch_drop(batch: &mut DetailedCodeQueryResult) {
        let ast_id = DROP_BATCH_SITE.take();
        let row_id = DROP_BATCH_ROW.take();
        if ast_id.is_none() && row_id.is_none() {
            return;
        }
        let mut remap = vec![None; batch.result.results.len()];
        let mut rows = Vec::new();
        for (index, row) in std::mem::take(&mut batch.result.results)
            .into_iter()
            .enumerate()
        {
            if matches!(&row.value, CodeQueryResultValue::CallBinding { value } if ast_id.as_deref() == Some(value.site_ast_id.as_str()) || row_id.as_deref() == Some(value.id.as_str()))
            {
                continue;
            }
            remap[index] = Some(rows.len());
            rows.push(row);
        }
        batch.result.results = rows;
        batch.evidence.retain_mut(|evidence| {
            if let Some(index) = remap[evidence.result_index] {
                evidence.result_index = index;
                true
            } else {
                false
            }
        });
    }

    fn reconcile(
        candidate: &StructuralCallCandidate,
        batch: &CandidateOutcome,
        isolated: CandidateOutcome,
    ) -> CandidateOutcome {
        let decided_disagreement = matches!(
            (batch, &isolated),
            (
                CandidateOutcome::Selected { .. },
                CandidateOutcome::Rejected
            ) | (
                CandidateOutcome::Rejected,
                CandidateOutcome::Selected { .. }
            )
        );
        #[cfg(test)]
        let decided_disagreement = decided_disagreement || FORCE_DISAGREEMENT.get();
        if decided_disagreement {
            CandidateOutcome::Undecided {
                reasons: vec![CandidateReason::Disagreement {
                    file: candidate.file.clone(),
                    span: candidate.span.clone(),
                }],
            }
        } else {
            isolated
        }
    }

    #[cfg(test)]
    #[test]
    fn isolated_decision_disagreement_names_the_candidate() {
        let root = std::env::current_dir().unwrap();
        let candidate = StructuralCallCandidate {
            file: ProjectFile::new(&root, "App.java"),
            span: 25..31,
            ast_id: "test:call".into(),
        };
        let selected = || CandidateOutcome::Selected {
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            bindings: Vec::new(),
        };
        let result = reconcile(&candidate, &selected(), CandidateOutcome::Rejected);
        assert!(
            matches!(result, CandidateOutcome::Undecided { reasons } if matches!(&reasons[..], [CandidateReason::Disagreement { file, span }] if *file == candidate.file && *span == candidate.span))
        );
        FORCE_DISAGREEMENT.set(true);
        let forced = reconcile(&candidate, &selected(), selected());
        FORCE_DISAGREEMENT.set(false);
        assert!(
            matches!(forced, CandidateOutcome::Undecided { reasons } if matches!(&reasons[..], [CandidateReason::Disagreement { .. }]))
        );
        assert!(matches!(
            reconcile(&candidate, &selected(), selected()),
            CandidateOutcome::Selected { .. }
        ));
    }

    impl CompleteStructuralCandidateEnumeration {
        /// Both proof objects are required before requesting split receipts.
        /// Execution shares the session workspace snapshot (#10979), budgets,
        /// cancellation and enclosing read ledger with ordinary selectors.
        pub(crate) fn execute(
            &self,
            session: &mut PolicySelectorSession<'_>,
            selector: &WhitelistedCallSelector,
            query: &CodeQuery,
            scope: CodeQueryExecutionScope<'_>,
        ) -> Result<
            (
                DetailedCodeQueryResult,
                brokk_bifrost_rql_api::structural::search::call_binding_receipts::CallBindingReadReceipts,
            ),
            PolicySelectorSessionError,
        >{
            let request = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(
                session.workspace.analyzer(),
            );
            assert_eq!(
                self.session_id, session.session_id,
                "candidate proof belongs to this selector session"
            );
            assert_eq!(
                self.request_id,
                request.outer_request().id(),
                "candidate proof belongs to this request (#10979)"
            );
            let checked = WhitelistedCallSelector::check(query).expect("whitelisted selector");
            assert_eq!(checked.target_fqn, selector.target_fqn);
            assert_eq!(
                checked
                    .structural_query
                    .to_canonical_query_plan_json()
                    .to_string(),
                self.structural_plan
            );
            let receipts =
                brokk_bifrost_rql_api::structural::search::call_binding_receipts::CallBindingReadReceipts::default();
            let scope = scope.with_call_binding_receipts(receipts.clone());
            let (detailed, semantic_receipt) = session.execute_selector_query_core(query, scope)?;
            session.charge_query_semantic_work(detailed.work.semantic, semantic_receipt)?;
            Ok((detailed, receipts))
        }

        /// Preserve batching, then pay for independent classification only
        /// when candidate-request reads were incomplete. Each new execution
        /// owns fresh binding, dispatch and prepared-source state; owned call
        /// anchors disable compilation-wide target memo reuse. It uses the
        /// same session workspace snapshot (#10979), ledger and budgets.
        #[cfg(test)]
        pub(crate) fn classify(
            self,
            session: &mut PolicySelectorSession<'_>,
            selector: &WhitelistedCallSelector,
            query: &CodeQuery,
        ) -> Result<ProvenSelectorClassification, PolicySelectorSessionError> {
            let scope = session.execution_scope.clone();
            self.classify_in_scope(session, selector, query, scope)
        }

        pub(crate) fn classify_in_scope(
            self,
            session: &mut PolicySelectorSession<'_>,
            selector: &WhitelistedCallSelector,
            query: &CodeQuery,
            scope: CodeQueryExecutionScope<'_>,
        ) -> Result<ProvenSelectorClassification, PolicySelectorSessionError> {
            // Keep the request-local result inventory under the existing
            // semantic resident byte allowance. Outcomes cannot be persisted
            // or reused independently of this proof.
            let retained = self
                .candidates
                .capacity()
                .saturating_mul(
                    std::mem::size_of::<StructuralCallCandidate>()
                        .saturating_add(2 * std::mem::size_of::<CandidateOutcome>())
                        .saturating_add(8 * std::mem::size_of::<(ProjectFile, ByteRange<usize>)>())
                        .saturating_add(2 * std::mem::size_of::<CandidateReason>()),
                )
                .saturating_add(self.structural_plan.capacity())
                .saturating_add(self.candidates.iter().fold(0usize, |bytes, candidate| {
                    bytes
                        .saturating_add(candidate.file.retained_bytes())
                        .saturating_add(candidate.ast_id.capacity())
                }));
            session
                .semantic_budget
                .admit(SemanticWork {
                    owned_text_bytes: retained,
                    ..SemanticWork::default()
                })
                .map_err(|error| {
                    semantic_budget_error(format!("candidate inventory retention: {error}"))
                })?;
            let (mut batch, receipts) = self.execute(session, selector, query, scope.clone())?;
            #[cfg(test)]
            inject_batch_drop(&mut batch);
            if global_stop(&batch) {
                return Err(whole_selector(
                    &batch,
                    "batch execution stopped globally".into(),
                ));
            }
            let Some((setup, union)) = receipts.take() else {
                if self.candidates.is_empty()
                    && matches!(batch.result.completion(), CodeQueryCompletion::Complete)
                {
                    return Ok(ProvenSelectorClassification {
                        enumeration: self,
                        outcomes: Vec::new(),
                        batch,
                    });
                }
                return Err(whole_selector(
                    &batch,
                    "call binding route supplied no split receipt".into(),
                ));
            };
            #[cfg(test)]
            let setup = if FORCE_SETUP_GAP.replace(false) {
                let (_, receipt) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt::capture(
                        session.workspace.analyzer(),
                        || {
                            setup.replay(session.workspace.analyzer());
                            session.workspace.analyzer().record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ArtifactUnavailable("test setup gap".into()));
                        },
                    );
                receipt
            } else {
                setup
            };
            if !setup.incomplete_reasons().is_empty() {
                return Err(whole_selector(
                    &batch,
                    format!(
                        "selector setup incomplete: {:?}",
                        setup.incomplete_reasons()
                    ),
                ));
            }
            if union
                .incomplete_reasons()
                .iter()
                .any(|reason| reason.is_execution_dependent())
            {
                return Err(whole_selector(
                    &batch,
                    format!(
                        "selector execution incomplete: {:?}",
                        union.incomplete_reasons()
                    ),
                ));
            }
            let rejected_receipts = receipts.take_rejected();
            let rejected = rejected_candidate_locations(session, &rejected_receipts)?;
            let locations = candidate_locations(&self.candidates);
            let selected = selected_candidate_bindings(&locations, &batch)?;
            charge_binding_indices(session, &selected)?;
            let batch_outcomes = self
                .candidates
                .iter()
                .map(|candidate| outcome_for(candidate, &selected, &rejected, Vec::new()))
                .collect::<Vec<_>>();
            if union.incomplete_reasons().is_empty() {
                if !matches!(batch.result.completion(), CodeQueryCompletion::Complete) {
                    return Err(whole_selector(
                        &batch,
                        "selector incomplete outside candidate requests".into(),
                    ));
                }
                return Ok(ProvenSelectorClassification {
                    enumeration: self,
                    outcomes: batch_outcomes,
                    batch,
                });
            }
            let mut ranges_by_file: HashMap<&ProjectFile, Vec<ByteRange<usize>>> = HashMap::new();
            for candidate in &self.candidates {
                ranges_by_file
                    .entry(&candidate.file)
                    .or_default()
                    .push(candidate.span.clone());
            }
            let anchor_bytes = ranges_by_file.iter().fold(0usize, |bytes, (file, ranges)| {
                bytes.saturating_add(
                    brokk_bifrost_rql_api::structural::search::owned_calls::OwnedCallAnchors::allocation_upper_bound(
                        file,
                        ranges.len(),
                    ),
                )
            });
            session
                .semantic_budget
                .admit(SemanticWork {
                    owned_text_bytes: anchor_bytes,
                    ..SemanticWork::default()
                })
                .map_err(|error| {
                    semantic_budget_error(format!("candidate anchor inventory retention: {error}"))
                })?;
            if !session
                .semantic_execution_budget
                .charge_external_query_work(0, self.candidates.len())
            {
                return Err(semantic_budget_error(
                    "candidate anchor inventory exhausted request traversal budget",
                ));
            }
            let anchor_inventories = ranges_by_file
                .into_iter()
                .map(|(file, ranges)| {
                    (
                        file,
                        brokk_bifrost_rql_api::structural::search::owned_calls::CallAnchorInventory::new(
                            file.clone(),
                            ranges,
                        ),
                    )
                })
                .collect::<HashMap<_, _>>();
            // Once isolation is needed, batch payloads are provisional. Keep
            // their decisions for disagreement checks, but replace every
            // Selected binding set with its complete isolated evidence. Reuse
            // the bounded output buffers instead of retaining duplicate rows.
            batch.result.results.clear();
            batch.evidence.clear();
            let mut outcomes = Vec::with_capacity(self.candidates.len());
            let mut isolation_work = batch.work;
            let mut isolation_budgeted_work = batch.budgeted_work.clone();
            for (candidate, batch_outcome) in self.candidates.iter().zip(&batch_outcomes) {
                let receipts =
                    brokk_bifrost_rql_api::structural::search::call_binding_receipts::CallBindingReadReceipts::default();
                let anchors = std::sync::Arc::new(
                    anchor_inventories[&candidate.file].owned(vec![candidate.span.clone()]),
                );
                let scope = scope
                    .clone()
                    .restrict_seed_files(std::slice::from_ref(&candidate.file))
                    .with_owned_call_anchors(anchors)
                    .with_isolated_call_binding_receipts(receipts.clone());
                // These are executions of one logical selector, not new
                // selector entries with renewed structural allowances.
                let Some(limits) =
                    brokk_bifrost_rql_api::structural::search::unit_limits::remaining_unit_limits(
                        session.remaining_query_limits()?,
                        &isolation_work,
                        &isolation_budgeted_work,
                    )
                else {
                    return Err(whole_selector(
                        &batch,
                        "candidate isolation exhausted selector structural allowance".into(),
                    ));
                };
                // Prefix/plan reads are outside classification. A reason there
                // is global even if this candidate's binding receipt is clean.
                let outside = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(session.workspace.analyzer());
                let (isolated, semantic_receipt) =
                    session.execute_selector_query_with_limits(query, scope, limits)?;
                let outside_reasons = outside.captured_read_incompleteness();
                drop(outside);
                if !outside_reasons.is_empty() {
                    return Err(whole_selector(
                        &isolated,
                        format!(
                            "reads outside candidate classification incomplete: {outside_reasons:?}"
                        ),
                    ));
                }
                isolation_work = isolation_work.saturating_add(isolated.work);
                isolation_budgeted_work =
                    isolation_budgeted_work.saturating_add(&isolated.budgeted_work);
                session.charge_query_semantic_work(isolated.work.semantic, semantic_receipt)?;
                if global_stop(&isolated) {
                    return Err(whole_selector(
                        &isolated,
                        "candidate isolation exhausted request execution".into(),
                    ));
                }
                if let Some((setup, _)) = receipts.take()
                    && !setup.incomplete_reasons().is_empty()
                {
                    return Err(whole_selector(
                        &isolated,
                        format!(
                            "isolated setup incomplete: {:?}",
                            setup.incomplete_reasons()
                        ),
                    ));
                }
                let Some(receipt) = receipts.take_isolated() else {
                    return Err(whole_selector(
                        &isolated,
                        "candidate isolation supplied no binding receipt".into(),
                    ));
                };
                if receipt
                    .incomplete_reasons()
                    .iter()
                    .any(|reason| reason.is_execution_dependent())
                {
                    return Err(whole_selector(
                        &isolated,
                        format!(
                            "candidate execution failed: {:?}",
                            receipt.incomplete_reasons()
                        ),
                    ));
                }
                let reason_bytes =
                    receipt
                        .incomplete_reasons()
                        .iter()
                        .fold(0usize, |bytes, reason| {
                            let content = reason.retained_payload_bytes();
                            bytes
                                .saturating_add(std::mem::size_of::<CandidateReason>())
                                .saturating_add(content)
                        });
                session
                    .semantic_budget
                    .admit(SemanticWork {
                        owned_text_bytes: reason_bytes,
                        ..SemanticWork::default()
                    })
                    .map_err(|error| {
                        semantic_budget_error(format!("candidate reason retention: {error}"))
                    })?;
                let selected = selected_candidate_bindings(&locations, &isolated)?;
                charge_binding_indices(session, &selected)?;
                let rejected_receipts = receipts.take_rejected();
                let rejected = rejected_candidate_locations(session, &rejected_receipts)?;
                let mut isolated_outcome = outcome_for(
                    candidate,
                    &selected,
                    &rejected,
                    receipt.incomplete_reasons().to_vec(),
                );
                if !matches!(isolated.result.completion(), CodeQueryCompletion::Complete)
                    && !matches!(isolated_outcome, CandidateOutcome::Undecided { .. })
                {
                    isolated_outcome = CandidateOutcome::Undecided {
                        reasons: vec![CandidateReason::IncompleteQuery(
                            isolated.result.completion(),
                        )],
                    };
                }
                let mut outcome = reconcile(candidate, batch_outcome, isolated_outcome);
                if let CandidateOutcome::Selected { bindings, .. } = &mut outcome {
                    // Keep the complete isolated set even when some batch
                    // bindings survived. Evidence indices refer only to this
                    // rebuilt result, never to a provisional batch subset.
                    if batch
                        .result
                        .results
                        .len()
                        .saturating_add(isolated.result.results.len())
                        > query.limit
                    {
                        // The ambient marks and the returned verdict say the
                        // same thing: one dependence, and it is a refusal.
                        session.workspace.analyzer().mark_execution_dependent();
                        session.workspace.analyzer().record_budget_dependences(1);
                        return Err(PolicySelectorSessionError::Incomplete {
                            incompleteness: None,
                            reuse: ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
                            completion: CodeQueryCompletion::Incomplete {
                                codes: vec![CodeQueryDiagnosticCode::ResultLimitReached],
                            },
                            detail: "recovered bindings exceeded the selector result limit".into(),
                        });
                    }
                    let row_offset = batch.result.results.len();
                    let evidence_offset = batch.evidence.len();
                    batch.result.results.extend(isolated.result.results);
                    batch
                        .evidence
                        .extend(isolated.evidence.into_iter().map(|mut evidence| {
                            evidence.result_index += row_offset;
                            evidence
                        }));
                    for index in bindings {
                        *index += evidence_offset;
                    }
                }
                outcomes.push(outcome);
            }
            Ok(ProvenSelectorClassification {
                enumeration: self,
                outcomes,
                batch,
            })
        }

        pub(crate) fn candidates(&self) -> &[StructuralCallCandidate] {
            &self.candidates
        }

        #[cfg(test)]
        pub(crate) fn enumerate(
            session: &mut PolicySelectorSession<'_>,
            selector: &WhitelistedCallSelector,
        ) -> Result<Self, CandidateEnumerationRefusal> {
            let execution_scope = session.execution_scope.clone();
            Self::enumerate_in_scope(session, selector, execution_scope)
        }

        pub(crate) fn enumerate_in_scope(
            session: &mut PolicySelectorSession<'_>,
            selector: &WhitelistedCallSelector,
            execution_scope: CodeQueryExecutionScope<'_>,
        ) -> Result<Self, CandidateEnumerationRefusal> {
            let workspace = session.workspace;
            let scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
            let (detailed, receipt) = session
                .execute_selector_query_core(&selector.structural_query, execution_scope)
                .map_err(CandidateEnumerationRefusal::Execution)?;
            session
                .charge_query_semantic_work(detailed.work.semantic, receipt)
                .map_err(CandidateEnumerationRefusal::Execution)?;
            scope
                .read_completion()
                .map_err(CandidateEnumerationRefusal::ReadIncomplete)?;
            if detailed.result.truncated {
                return Err(CandidateEnumerationRefusal::Truncated);
            }
            let completion = detailed.result.completion();
            if !matches!(completion, CodeQueryCompletion::Complete) {
                return Err(CandidateEnumerationRefusal::Incomplete(completion));
            }
            // The seed executor records index/store failures and skipped files
            // in completion. Require one exact structural location per result;
            // never silently filter out an unlocated row.
            let mut locations = vec![None; detailed.result.results.len()];
            for row in &detailed.evidence {
                let location = locations
                    .get_mut(row.result_index)
                    .ok_or(CandidateEnumerationRefusal::MissingLocation)?;
                if location.is_some()
                    || !matches!(row.domain, DetailedCodeQueryDomain::StructuralMatch)
                {
                    return Err(CandidateEnumerationRefusal::MissingLocation);
                }
                *location = Some(row);
            }
            let mut candidates = Vec::with_capacity(locations.len());
            for row in locations {
                let row = row.ok_or(CandidateEnumerationRefusal::MissingLocation)?;
                candidates.push(StructuralCallCandidate {
                    file: row.file.clone(),
                    span: row
                        .byte_span
                        .clone()
                        .ok_or(CandidateEnumerationRefusal::MissingLocation)?,
                    ast_id: match &detailed.result.results[row.result_index].value {
                        CodeQueryResultValue::StructuralMatch { value } => value
                            .ast_id
                            .clone()
                            .ok_or(CandidateEnumerationRefusal::MissingLocation)?,
                        _ => return Err(CandidateEnumerationRefusal::MissingLocation),
                    },
                });
            }
            candidates.sort_by(|a, b| {
                a.file
                    .rel_path()
                    .cmp(b.file.rel_path())
                    .then(a.span.start.cmp(&b.span.start))
                    .then(a.span.end.cmp(&b.span.end))
            });
            Ok(Self {
                candidates,
                structural_plan: selector
                    .structural_query
                    .to_canonical_query_plan_json()
                    .to_string(),
                session_id: session.session_id,
                request_id: scope.outer_request().id(),
            })
        }
    }
}

fn query_guarantees_declared_call_proof(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![(plan, false)];
    while let Some((plan, has_declared_proof)) = pending.pop() {
        let has_declared_proof = has_declared_proof
            || plan.steps.iter().any(|step| {
                matches!(
                    step,
                    QueryStep::ResolvedCall(filter)
                        if filter.proof == ResolvedCallProof::Declared
                )
            });
        match &plan.source {
            CodeQueryPlanSource::Set { branches, .. } => {
                pending.extend(branches.iter().map(|branch| (branch, has_declared_proof)));
            }
            _ if !has_declared_proof => return false,
            _ => {}
        }
    }
    true
}

fn query_guarantees_workspace_exact_call_proof(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![(plan, false)];
    while let Some((plan, has_workspace_exact_proof)) = pending.pop() {
        // A formal-annotation filter reads the formal from the declaration the
        // resolver selected, so a surviving row proves the same declared
        // target/formal relation an exact workspace `resolved-call` does.
        let has_workspace_exact_proof = has_workspace_exact_proof
            || plan.steps.iter().any(|step| {
                matches!(
                    step,
                    QueryStep::ResolvedCall(filter)
                        if filter.proof == ResolvedCallProof::Exact
                            && filter.resolves_to.is_resolved_workspace_declaration()
                ) || matches!(
                    step,
                    QueryStep::CallArgument(CallArgumentSelector::FormalAnnotationType(_))
                )
            });
        match &plan.source {
            CodeQueryPlanSource::Set { branches, .. } => {
                pending.extend(
                    branches
                        .iter()
                        .map(|branch| (branch, has_workspace_exact_proof)),
                );
            }
            _ if !has_workspace_exact_proof => return false,
            _ => {}
        }
    }
    true
}

// A receiver constraint adds a dispatch obligation even to a declared selector.
// Visit set branches structurally; an obligation on any branch is conservative.
fn query_requires_receiver_dispatch(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        if plan.steps.iter().any(|step| {
            matches!(step, QueryStep::ResolvedCall(filter) if filter.receiver_type.is_some())
        }) {
            return true;
        }
        pending.extend(plan.source.child_plans());
    }
    false
}

// A resolved-call predicate validates each surviving binding independently of
// other sites' diagnostics. Carry that proof through incomplete projections;
// it proves the declared target/formal relation, not runtime dispatch.
fn query_call_binding_proof(plan: &CodeQueryPlan) -> Option<&'static str> {
    if query_guarantees_declared_call_proof(plan) {
        Some("declared")
    } else if query_guarantees_workspace_exact_call_proof(plan) {
        Some("resolved_workspace")
    } else {
        None
    }
}

// Only this exact executed pipeline carries the selected declaration and
// receiver proof unchanged to the final written-argument binding. Set arms,
// projections and other steps need a row-local receipt instead.
fn executed_workspace_call_argument_proof(plan: &CodeQueryPlan) -> bool {
    if !matches!(&plan.source, CodeQueryPlanSource::Seed(_)) {
        return false;
    }
    matches!(plan.steps.as_slice(), [
        QueryStep::CallShape,
        QueryStep::CallBindings,
        QueryStep::ResolvedCall(filter),
        QueryStep::CallArgument(CallArgumentSelector::FormalIndex(_) | CallArgumentSelector::FormalName(_)),
    ] if filter.proof == ResolvedCallProof::Exact
        && filter.resolves_to.is_resolved_workspace_declaration()
        && filter.receiver_type.is_some()
        && filter.identities_are_resolved())
}

fn executed_workspace_exact_call_binding_plan(plan: &CodeQueryPlan) -> bool {
    let mut pending = vec![plan];
    while let Some(plan) = pending.pop() {
        match &plan.source {
            CodeQueryPlanSource::Seed(_) => {
                let filter = match plan.steps.as_slice() {
                    [
                        QueryStep::CallShape,
                        QueryStep::CallBindings,
                        QueryStep::ResolvedCall(filter),
                    ]
                    | [
                        QueryStep::CallShape,
                        QueryStep::CallBindings,
                        QueryStep::ResolvedCall(filter),
                        QueryStep::CallArgument(
                            CallArgumentSelector::FormalIndex(_)
                            | CallArgumentSelector::FormalName(_),
                        ),
                    ] => filter,
                    _ => return false,
                };
                if filter.proof != ResolvedCallProof::Exact
                    || !filter.resolves_to.is_resolved_workspace_declaration()
                    || !filter.identities_are_resolved()
                {
                    return false;
                }
            }
            CodeQueryPlanSource::Set {
                op: brokk_bifrost_rql_api::query::SetOperator::Union,
                branches,
            } if plan.steps.is_empty() && !branches.is_empty() => pending.extend(branches),
            _ => return false,
        }
    }
    true
}

#[derive(Clone, Copy, Default)]
struct TaintBindingProof {
    existing: Option<&'static str>,
    executed_workspace_argument: bool,
}

fn certified_workspace_argument_row(
    item: &CodeQueryResultItem,
    evidence: &DetailedCodeQueryEvidence,
) -> bool {
    evidence.byte_span.is_some()
        && !matches!(evidence.domain, DetailedCodeQueryDomain::File)
        && matches!(&item.value, CodeQueryResultValue::CallBinding { value }
            if !value.terminal && value.binding_kind != Some("receiver")
                && value.mapping == "exact" && value.coverage == "exhaustive"
                && value.argument_id.is_some() && value.actual_index.is_some()
                && value.formal_index.is_some() && value.formal_layout_id.is_some())
}

fn admits_existing_incomplete_call_bindings(
    result: &CodeQueryResult,
    declared_call: bool,
    workspace_exact_call: bool,
) -> bool {
    let declared_call_complete = declared_call
        && !result.truncated
        && !result.diagnostics.is_empty()
        && result.diagnostics.semantic().iter().all(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::CallBindingDispatchPartial
        });
    let workspace_exact_positive = workspace_exact_call
        && !result.results.is_empty()
        && !result.truncated
        && !result.diagnostics.is_empty()
        && result.diagnostics.semantic().iter().all(|diagnostic| {
            matches!(
                diagnostic.code,
                CodeQueryDiagnosticCode::CallBindingDispatchPartial
                    | CodeQueryDiagnosticCode::SemanticAnalysisPartial
            )
        });
    declared_call_complete || workspace_exact_positive
}

/// Discharging a dispatch-only incomplete selector requires the independent
/// producer proof as well as the established policy row and plan predicate.
fn admits_certified_incomplete_call_bindings(
    result: &CodeQueryResult,
    declared_call: bool,
    workspace_exact_call: bool,
    dispatch_events_verified: bool,
) -> bool {
    dispatch_events_verified
        && result.diagnostics.semantic().iter().all(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::CallBindingDispatchPartial
        })
        && admits_existing_incomplete_call_bindings(result, declared_call, workspace_exact_call)
}

/// Whether an incomplete selector kept only gaps that are content-only, so a
/// policy kind that opted in may keep the sites it selected instead of
/// refusing the run.
///
/// The predicate reads producer-typed fields, never message text: the
/// completion, truncation, each incomplete diagnostic's own [`Incompleteness`],
/// invalid plans, and the undecided-call-site inventory. Operational stops
/// (budgets, providers, reads, cancellation), configured caps, invalid plans,
/// truncation, and any lost undecided site remain whole-selector refusals.
fn retains_content_gapped_sites(result: &CodeQueryResult) -> bool {
    if result.truncated
        || !matches!(
            result.completion(),
            CodeQueryCompletion::Incomplete { .. } | CodeQueryCompletion::ProvenSubset { .. }
        )
    {
        return false;
    }
    let diagnostics = result.diagnostics.semantic();
    diagnostics
        .iter()
        .any(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
        && diagnostics
            .iter()
            .all(|diagnostic| diagnostic.impact != CodeQueryDiagnosticImpact::Invalid)
        && diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
            .all(|diagnostic| {
                diagnostic.incompleteness == Incompleteness::Content
                    && diagnostic
                        .incompleteness_inventory()
                        .all(|cause| cause == Incompleteness::Content)
            })
        && diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.undecided_call_sites.lost_sites)
}

/// A retained content-gapped row is exact with exhaustive dispatch, or with
/// an executed workspace-exact plan and a complete producer declaration proof.
fn content_gapped_call_binding_row_is_exact(
    value: &CodeQueryCallBinding,
    executed_workspace_exact: bool,
) -> bool {
    let dispatch_exact = value.selector_exact
        && value.dispatch_outcome == "resolved"
        && value.dispatch_coverage == "exhaustive";
    let workspace_declaration_exact = executed_workspace_exact
        && value.workspace_declaration_proven
        && value.has_source_target
        && value.declared_target_id.is_some()
        && value.target_origin == Some("source")
        && value.formal_layout_id.is_some()
        && value.signature_id.is_some()
        && value.mapping == "exact"
        && value.coverage == "exhaustive"
        && ((!value.terminal
            && (value.argument_id.is_some() || value.binding_kind == Some("receiver")))
            || (value.terminal && value.actual_count == 0 && value.bound_count == 0));
    dispatch_exact || workspace_declaration_exact
}

impl From<DetailedCodeQueryDecoratedParameterEvidence> for PolicyDecoratedParameterSelection {
    fn from(value: DetailedCodeQueryDecoratedParameterEvidence) -> Self {
        Self {
            value_locator: value.value_locator,
            port: value.port,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct PolicyResultContractSelection {
    pub(super) result_ordinal: u32,
    pub(super) fresh_allocation: bool,
    pub(super) success_guard_coverage: EffectCoverage,
    pub(super) success_guard_edges:
        Vec<brokk_bifrost_analysis::analyzer::semantic::ControlEdgeLocator>,
    pub(super) possible_success_guard_edges:
        Vec<brokk_bifrost_analysis::analyzer::semantic::ControlEdgeLocator>,
    pub(super) member_contracts:
        Vec<brokk_bifrost_analysis::analyzer::semantic_model::CompiledResultMemberContract>,
}

impl PolicyResultContractSelection {
    fn retained_heap(&self, heap: &mut RetainedHeap) {
        let Self {
            result_ordinal: _,
            fresh_allocation: _,
            success_guard_coverage: _,
            success_guard_edges,
            possible_success_guard_edges,
            member_contracts,
        } = self;
        heap.vec(success_guard_edges);
        heap.vec(possible_success_guard_edges);
        {
            use brokk_bifrost_analysis::analyzer::semantic::service::{
                ArtifactRetentionVisitor, RetainedArtifactWalker,
            };
            let mut census = RetainedArtifactWalker::new(heap);
            for edge in success_guard_edges
                .iter()
                .chain(possible_success_guard_edges)
            {
                census.artifact_key(edge.artifact_key());
                census.locator(edge.procedure_locator());
            }
            census.finish();
        }
        heap.vec(member_contracts);
        for contract in member_contracts {
            use brokk_bifrost_analysis::analyzer::semantic_model::CompiledResultMemberContract;
            use brokk_bifrost_analysis::analyzer::semantic_model::model::{
                AuthoredDeclaredEffect, AuthoredOperationPrecondition, AuthoredSummaryInput,
            };
            let CompiledResultMemberContract {
                member,
                parameter_count: _,
                completeness: _,
                preconditions,
                declared_effects,
            } = contract;
            heap.add(member.capacity());
            if let Some(preconditions) = preconditions {
                heap.vec(preconditions);
                for AuthoredOperationPrecondition {
                    input,
                    predicate: _,
                } in preconditions
                {
                    let path = match input {
                        AuthoredSummaryInput::Receiver { path }
                        | AuthoredSummaryInput::Parameter { ordinal: _, path } => path,
                    };
                    if let Some(path) = path {
                        heap.owned_slice(path);
                        for step in path.iter() {
                            use brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep;
                            match step {
                                PatternProjectionStep::Named(name)
                                | PatternProjectionStep::Variant { declaration: name } => {
                                    heap.owned_slice(name.as_bytes())
                                }
                                PatternProjectionStep::Tuple(_)
                                | PatternProjectionStep::Element => {}
                            }
                        }
                    }
                }
            }
            heap.vec(declared_effects);
            for AuthoredDeclaredEffect {
                id,
                timing: _,
                certainty: _,
            } in declared_effects
            {
                heap.add(id.capacity());
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct PolicyCallShapeSelection {
    pub(super) callee_name: Option<String>,
    pub(super) argument_count: u32,
}

/// Whether a receiver-bound endpoint applies to one selected source call.
///
/// A structural selector can name syntax such as Go `package.Name(...)` that
/// looks like member access while local callable evidence or exact dispatch
/// proves it is a package function. `ExactNonMatch` is reserved for those
/// proven cases. An absent caller-side receiver without complete evidence
/// stays `Indeterminate`, so the policy compiler preserves its existing
/// fail-closed diagnostic rather than treating missing semantic support as a
/// clean miss.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReceiverBindingApplicability {
    Applicable,
    /// The lowered call has one consistent caller-side receiver, but dispatch
    /// cannot yet prove whether it is a method or a function-valued field.
    /// Consumers may inspect that structured receiver as partial evidence;
    /// they must not turn a possible match into a definite finding.
    CandidateReceiver,
    ExactNonMatch,
    Indeterminate,
    Inconsistent,
}

/// A policy-only capability supplied solely for matched-value SOURCE selection.
pub(super) struct MatchedValueSourceAdmission {
    pub(super) scope:
        Option<Arc<brokk_bifrost_flow_api::value_flow::retention::ValueFlowRetentionScope>>,
    pub(super) models: SemanticModelInput,
}

// Only positive selected-source roles request this factory. Missing or closed
// request authority is operational; a live authority refusing capacity is a
// budget dependence. Neither is a snapshot-deterministic content gap.
fn selected_source_factory(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    scope: Option<&Arc<brokk_bifrost_flow_api::value_flow::retention::ValueFlowRetentionScope>>,
) -> Result<
    Arc<brokk_bifrost_flow_lib::value_flow::SelectedSourceEntryViews>,
    brokk_bifrost_rql_api::structural::results::Incompleteness,
> {
    use brokk_bifrost_flow_api::value_flow::selected_entry::SelectedSourceEntryRetentionError;
    use brokk_bifrost_flow_lib::value_flow::SelectedSourceEntryViews;
    let Some(scope) = scope else {
        analyzer.mark_execution_dependent();
        return Err(
            brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider,
            ),
        );
    };
    match SelectedSourceEntryViews::for_request(Arc::clone(scope)) {
        Ok(factory) => Ok(factory),
        Err(SelectedSourceEntryRetentionError::Capacity) if !scope.is_closed() => {
            analyzer.mark_execution_dependent();
            analyzer.record_budget_dependences(1);
            Err(
                brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                    brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
                ),
            )
        }
        Err(
            SelectedSourceEntryRetentionError::Capacity
            | SelectedSourceEntryRetentionError::Scope(_),
        ) => {
            // Option-returning funding can race request closure. A closed scope
            // cannot establish that capacity, rather than closure, refused it.
            analyzer.mark_execution_dependent();
            Err(
                brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                    brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider,
                ),
            )
        }
    }
}

struct SourceRowCertification {
    entries: Box<[Arc<brokk_bifrost_flow_lib::value_flow::SelectedSourceEntryView>]>,
    incomplete: bool,
    incompleteness: Option<brokk_bifrost_rql_api::structural::results::Incompleteness>,
}

struct PolicySelectorQueryResult {
    gap_sites: Option<
        Arc<
            brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<CodeQueryDiagnosticCode>,
        >,
    >,
    result: CodeQueryResult,
    gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt,
    terminal_events_verified: bool,
    dispatch_events_verified: bool,
    evidence: Vec<DetailedCodeQueryEvidence>,
    artifact_charge: Option<SemanticArtifactLeaseCharge>,
    retained_incomplete_result_contracts: bool,
    retained_incomplete_taint_rows: bool,
    /// The query's content-only gaps were retained for a policy kind that
    /// opted into [`PolicySelectorSession::with_content_gap_retention`], and no
    /// established exemption already admitted it.
    retained_incomplete_content_gap_sites: bool,
    /// Proof from the resolved query actually executed for this result.
    executed_workspace_argument_proof: bool,
    source_certifications: HashMap<usize, SourceRowCertification>,
}

/// Admit a positive result-contract subset when only its guard/use derivation
/// is incomplete.
///
/// The typed contract row independently proves result identity and reviewed
/// member metadata. A converted condition result can therefore make that row
/// partial without erasing it. This exception remains deliberately narrow:
/// terminal rows, non-exhaustive dispatch, unproven rows, truncation, any other
/// incomplete diagnostic, cancellation, and invalid queries still fail closed.
/// Declared-non-exhaustive diagnostics may coexist with these exact positive
/// rows: they open the run but do not invalidate evidence already proven.
fn retains_independently_proven_result_contracts(
    result: &CodeQueryResult,
    evidence: &[DetailedCodeQueryEvidence],
) -> bool {
    let CodeQueryCompletion::Incomplete { codes } = result.completion() else {
        return false;
    };
    if result.truncated
        || codes.is_empty()
        || codes
            .iter()
            .any(|code| *code != CodeQueryDiagnosticCode::ResultContractDerivationIncomplete)
        || result
            .diagnostics
            .semantic()
            .iter()
            .any(|diagnostic| match diagnostic.impact {
                CodeQueryDiagnosticImpact::Advisory
                | CodeQueryDiagnosticImpact::DeclaredNonExhaustive => false,
                CodeQueryDiagnosticImpact::Incomplete => {
                    diagnostic.code != CodeQueryDiagnosticCode::ResultContractDerivationIncomplete
                }
                CodeQueryDiagnosticImpact::Invalid => true,
            })
    {
        return false;
    }

    let mut retained = false;
    for evidence in evidence
        .iter()
        .filter(|evidence| !matches!(evidence.domain, DetailedCodeQueryDomain::File))
    {
        let Some(item) = result.results.get(evidence.result_index) else {
            return false;
        };
        match &item.value {
            CodeQueryResultValue::CallResultContract { value }
                if !value.terminal
                    && value.result_ordinal.is_some()
                    && value.proof == Some("proven")
                    && value.coverage == "exhaustive" =>
            {
                retained = true;
            }
            _ => return false,
        }
    }
    retained
}

/// The files an incomplete result's gaps are confined to, when every
/// incomplete diagnostic names the one file whose rows it withheld and the
/// result is not capped. The executor withdraws that attribution once a later
/// operator is not row-local, so a composed query that crosses files has none
/// and reports `None`: then any file's row may be affected (#11673).
fn file_scoped_gap_files(result: &CodeQueryResult) -> Option<HashSet<&str>> {
    if result.truncated {
        return None;
    }
    let mut files = HashSet::new();
    for diagnostic in result.diagnostics.semantic() {
        if diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete {
            files.insert(diagnostic.withheld_rows_path.as_deref()?);
        }
    }
    (!files.is_empty()).then_some(files)
}

/// A taint endpoint row is useful only when the query retained a located
/// structural or semantic site. An open dispatch may still have a concrete
/// call-binding row. A terminal binding row is also a usable call site when it
/// proves an exhaustively empty actual-to-formal partition: a zero-argument
/// source still binds the call's normal return value, even though it has no
/// argument row to emit.
fn usable_taint_row(
    item: &CodeQueryResultItem,
    evidence: &DetailedCodeQueryEvidence,
    query_binding_proof: TaintBindingProof,
    certification: Option<&SourceRowCertification>,
) -> bool {
    if let Some(certification) = certification {
        return matches!(item.value, CodeQueryResultValue::StructuralMatch { .. })
            && evidence.byte_span.is_some()
            && !certification.entries.is_empty();
    }
    if evidence.byte_span.is_none() || matches!(evidence.domain, DetailedCodeQueryDomain::File) {
        return false;
    }
    match &item.value {
        CodeQueryResultValue::CallBinding { value } => {
            let located_source_binding = incomplete_source_call_binding(value);
            let executed_workspace_argument = query_binding_proof.executed_workspace_argument
                && certified_workspace_argument_row(item, evidence);
            let exact_site = value.formal_layout_id.is_some()
                && value
                    .selector_proof
                    .or(query_binding_proof.existing)
                    .is_some()
                && (value.semantic_target_id.is_some()
                    || value.model_callable_id.is_some()
                    // A resolver-owned external call can have no materialized
                    // dispatch target or callable id. Its declared selector
                    // proof is the exact target identity for a terminal
                    // zero-argument partition.
                    || (value.selector_exact && value.terminal));
            if value.terminal {
                value.mapping == "exact"
                    && value.coverage == "exhaustive"
                    && value.actual_count == 0
                    && exact_site
            } else if value.binding_kind == Some("receiver") {
                // A receiver row binds the call's receiver operand, which has
                // no argument identity. The same site proof identifies it, and
                // it is the only row of a zero-argument call (#10014).
                value.argument_id.is_none()
                    && value.mapping == "exact"
                    && (exact_site || located_source_binding)
            } else {
                value.argument_id.is_some()
                    && value.actual_index.is_some()
                    && value.formal_index.is_some()
                    && value.formal_layout_id.is_some()
                    && (exact_site || located_source_binding || executed_workspace_argument)
            }
        }
        CodeQueryResultValue::DecoratedParameter { value } => {
            value.completion == "complete"
                && value.coverage == "complete"
                && value.parameter_ordinal.is_some()
                && value.procedure_id.is_some()
                && value.value_id.is_some()
                && value.port_id.is_some()
                && evidence.decorated_parameter.is_some()
        }
        // C# can prove a field-write endpoint under open membership (#13133).
        // JS/TS likewise proves the target, receiver identity, assignment and
        // RHS for each published row; an unsupported site elsewhere cannot
        // change that row's identity or assigned value.
        CodeQueryResultValue::FieldWriteValue { value } => {
            [Language::CSharp, Language::JavaScript, Language::TypeScript]
                .iter()
                .any(|language| value.language == language.config_label())
                && value.proof == "precise"
                && value.completeness == "complete"
                && value.coverage == "exhaustive"
        }
        CodeQueryResultValue::RuntimeKeyedReadValue { value } => {
            !value.terminal && evidence.runtime_keyed_read.is_some()
        }
        // Rows that are not AST-identity rows depend on resolution, so a
        // located match alone cannot identify the selected semantic endpoint
        // when the query as a whole is incomplete. Every such row is counted in
        // the incomplete-selector gap (`withheld_taint_rows`).
        _ => false,
    }
}

/// A row whose identity is the matched syntax node itself: a literal, an
/// identifier occurrence or a field access. What it selects does not depend on
/// any resolution, so a gap in the query's other reads cannot change which node
/// it is. Such a row of an incomplete query stays a possible endpoint, unproven
/// and partial (#11210); only a row whose identity needs resolution is withheld.
fn ast_identity_taint_row(item: &CodeQueryResultItem) -> bool {
    matches!(
        item.value,
        CodeQueryResultValue::StructuralMatch { .. }
            | CodeQueryResultValue::CppExpression { .. }
            | CodeQueryResultValue::ExpressionSite { .. }
            | CodeQueryResultValue::Occurrence { .. }
            | CodeQueryResultValue::LiteralOccurrence { .. }
            | CodeQueryResultValue::PathSegment { .. }
            | CodeQueryResultValue::QualifiedPath { .. }
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TaintRowRetention {
    IndividuallyUsable,
    PossibleAst,
}

/// Compute query-wide recovery scope once, rather than allocating per row.
struct TaintRowRetentionScope<'a> {
    gap_files: Option<HashSet<&'a str>>,
}

impl<'a> TaintRowRetentionScope<'a> {
    fn for_result(result: &'a CodeQueryResult) -> Self {
        Self {
            gap_files: file_scoped_gap_files(result),
        }
    }
}

/// One retention classification shared by artifact continuation, selected
/// rows and disposition accounting. Only reliable AST identity may substitute
/// for an individual semantic binding, and remains a possible endpoint.
fn retained_taint_row(
    item: &CodeQueryResultItem,
    evidence: &DetailedCodeQueryEvidence,
    query_binding_proof: TaintBindingProof,
    scope: &TaintRowRetentionScope<'_>,
    certification: Option<&SourceRowCertification>,
) -> Option<TaintRowRetention> {
    if certification.is_some() {
        return usable_taint_row(item, evidence, query_binding_proof, certification)
            .then_some(TaintRowRetention::IndividuallyUsable);
    }
    if scope
        .gap_files
        .as_ref()
        .is_some_and(|files| !files.contains(rel_path_string(&evidence.file).as_str()))
        || usable_taint_row(item, evidence, query_binding_proof, None)
    {
        Some(TaintRowRetention::IndividuallyUsable)
    } else if evidence.byte_span.is_some()
        && !matches!(evidence.domain, DetailedCodeQueryDomain::File)
        && ast_identity_taint_row(item)
    {
        Some(TaintRowRetention::PossibleAst)
    } else {
        None
    }
}

/// What an incomplete selector query does to its located rows before binding:
/// how many syntax-identity rows stay as possible endpoints, and the rows
/// withheld because their identity needs resolution, by row kind.
fn taint_row_disposition(
    detailed: &PolicySelectorQueryResult,
    query_binding_proof: TaintBindingProof,
) -> (usize, std::collections::BTreeMap<String, usize>) {
    let mut possible = 0;
    let mut withheld = std::collections::BTreeMap::new();
    let scope = TaintRowRetentionScope::for_result(&detailed.result);
    for evidence in &detailed.evidence {
        if matches!(evidence.domain, DetailedCodeQueryDomain::File) {
            continue;
        }
        let item = detailed
            .result
            .results
            .get(evidence.result_index)
            .expect("selector evidence refers to a result row");
        match retained_taint_row(
            item,
            evidence,
            query_binding_proof,
            &scope,
            detailed.source_certifications.get(&evidence.result_index),
        ) {
            Some(TaintRowRetention::IndividuallyUsable) => {}
            Some(TaintRowRetention::PossibleAst) => possible += 1,
            None => {
                *withheld
                    .entry(format!("{:?}", evidence.domain))
                    .or_default() += 1;
            }
        }
    }
    (possible, withheld)
}

fn incomplete_source_call_binding(value: &CodeQueryCallBinding) -> bool {
    value.has_source_target
        && value.declared_target_id.is_some()
        && value.target_origin == Some("source")
        && value.coverage == "incomplete"
        && value.dispatch_outcome == "resolved"
        && value.dispatch_coverage == "exhaustive"
        && value.dispatch_target_count == 1
        && !value.dispatch_targets_truncated
        && value.mapping == "exact"
        && value.actual_count == value.bound_count
}

fn retains_taint_rows(
    result: &CodeQueryResult,
    evidence: &[DetailedCodeQueryEvidence],
    query_binding_proof: TaintBindingProof,
    certifications: &HashMap<usize, SourceRowCertification>,
) -> bool {
    let scope = TaintRowRetentionScope::for_result(result);
    matches!(
        result.completion(),
        CodeQueryCompletion::Incomplete { .. } | CodeQueryCompletion::ProvenSubset { .. }
    ) && evidence.iter().any(|row| {
        result.results.get(row.result_index).is_some_and(|item| {
            retained_taint_row(
                item,
                row,
                query_binding_proof,
                &scope,
                certifications.get(&row.result_index),
            )
            .is_some()
        })
    })
}

pub(super) type PolicyArtifactLeases = SemanticArtifactLeaseSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PolicySemanticPeaks {
    pub(super) row_dimension: usize,
    pub(super) retained_bytes: usize,
    pub(super) traversal_steps: usize,
}

impl PolicySemanticPeaks {
    /// Extend one compile-time semantic region through a child evaluation.
    ///
    /// The child scalar ledger starts at zero with the parent's remaining
    /// allowance, so its row and owned-text work are incremental and must be
    /// added to the compile work exactly once. The lease child already
    /// contains the compile-time base allocations, while the execution budget
    /// is the same shared ledger used during compilation; those two cumulative
    /// quantities must therefore be compared with the compile peak, not added
    /// to it.
    pub(super) fn with_child_evaluation(
        self,
        compile_work: SemanticWork,
        evaluation_work: SemanticWork,
        evaluation_retained_peak: usize,
        cumulative_traversal_steps: usize,
    ) -> Self {
        let total_work = compile_work
            .checked_add(evaluation_work)
            .expect("a bounded semantic child fits its parent's original limits");
        let row_dimension = CodeQuerySemanticRowLimits::ROW_DIMENSIONS
            .into_iter()
            .map(|dimension| total_work.get(dimension))
            .max()
            .unwrap_or(0);
        Self {
            row_dimension: self.row_dimension.max(row_dimension),
            retained_bytes: self
                .retained_bytes
                .max(total_work.owned_text_bytes)
                .max(evaluation_retained_peak),
            traversal_steps: self.traversal_steps.max(cumulative_traversal_steps),
        }
    }
}

pub(super) struct PolicySemanticLeaseWindow {
    child: SemanticArtifactLeaseChild,
    window: SemanticArtifactLeaseWindow,
}

impl PolicySemanticLeaseWindow {
    fn new(leases: &SemanticArtifactLeaseSet) -> Self {
        let mut child = leases.snapshot().into_child();
        let window = child.begin_window(0);
        Self { child, window }
    }

    pub(super) fn collector(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::semantic::SemanticArtifactCollector {
        self.window.collector()
    }

    fn overflow(&self) -> Option<SemanticArtifactLeaseError> {
        self.window.overflow()
    }

    pub(super) fn contains_exact(&self, artifact: &Arc<SemanticArtifact>) -> bool {
        self.window.contains_exact(artifact)
    }

    fn into_charge(self) -> Result<SemanticArtifactLeaseCharge, SemanticArtifactLeaseError> {
        let Self { mut child, window } = self;
        window.commit(&mut child)?;
        Ok(child.into_charge())
    }

    pub(super) fn discard(self) {
        let Self { child, window } = self;
        window.discard();
        drop(child);
    }

    pub(super) fn finish_scalar<R>(
        self,
        value: R,
        operation: &str,
    ) -> Result<R, PolicySelectorSessionError> {
        let error = self.overflow();
        self.discard();
        if let Some(error) = error {
            return Err(semantic_budget_error(format!(
                "{operation} exhausted the shared semantic retained-artifact budget: {error}"
            )));
        }
        Ok(value)
    }
}

pub(super) struct PolicySemanticContinuation<T> {
    // Keep the outcome first so ordinary field drop releases every handle
    // before the bounded lease window is discarded.
    outcome: SemanticOutcome<T>,
    leases: PolicySemanticLeaseWindow,
}

impl<T> PolicySemanticContinuation<T> {
    pub(super) fn outcome(&self) -> &SemanticOutcome<T> {
        &self.outcome
    }

    pub(super) fn contains_exact(&self, artifact: &Arc<SemanticArtifact>) -> bool {
        self.leases.contains_exact(artifact)
    }

    pub(super) fn commit(
        self,
        session: &mut PolicySelectorSession<'_>,
        operation: &str,
    ) -> Result<SemanticOutcome<T>, PolicySelectorSessionError> {
        let Self { outcome, leases } = self;
        session.apply_artifact_charge(leases.into_charge(), operation)?;
        Ok(outcome)
    }

    pub(super) fn finish_scalar<R>(
        self,
        value: R,
        operation: &str,
    ) -> Result<R, PolicySelectorSessionError> {
        let Self { outcome, leases } = self;
        drop(outcome);
        leases.finish_scalar(value, operation)
    }
}

/// Structured relational identity retained from one selected `call_binding` row.
///
/// `actual_index` is the actual's position inside its own argument group, as
/// the call-binding row reports it; `actual_name` is the keyword a named actual
/// is written with. Together they identify the caller-side operand.
/// `formal_index` is kept only as evidence and must never be passed to a
/// `PolicyPort::ArgumentIndex`.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct PolicySelectedCallBinding {
    pub(super) row_id: String,
    pub(super) site_id: String,
    pub(super) site_ast_id: String,
    pub(super) argument_id: String,
    pub(super) actual_index: usize,
    pub(super) actual_name: Option<String>,
    pub(super) formal_index: usize,
    pub(super) formal_name: Option<String>,
    pub(super) semantic_target_id: Option<String>,
    pub(super) model_callable_id: Option<String>,
    pub(super) formal_layout_id: String,
    pub(super) signature_id: Option<String>,
    pub(super) model_id: Option<String>,
    pub(super) pack_id: Option<String>,
    pub(super) selector_proof: &'static str,
    pub(super) requires_receiver_dispatch: bool,
    /// Whether the row has an exact selector proof or only a retained source
    /// candidate under incomplete selected-native resolution.
    pub(super) selector_provenance: &'static str,
    pub(super) selector_summary_id: Option<String>,
    pub(super) selector_summary_model_id: Option<String>,
    pub(super) selector_summary_pack_id: Option<String>,
    pub(super) selector_summary_pack_digest: Option<String>,
}

impl PolicySelectedCallBinding {
    fn retained_heap(&self, heap: &mut RetainedHeap) {
        let Self {
            row_id,
            site_id,
            site_ast_id,
            argument_id,
            actual_index: _,
            actual_name,
            formal_index: _,
            formal_name,
            semantic_target_id,
            model_callable_id,
            formal_layout_id,
            signature_id,
            model_id,
            pack_id,
            selector_proof: _,
            requires_receiver_dispatch: _,
            selector_provenance: _,
            selector_summary_id,
            selector_summary_model_id,
            selector_summary_pack_id,
            selector_summary_pack_digest,
        } = self;
        for text in [row_id, site_id, site_ast_id, argument_id, formal_layout_id] {
            heap.add(text.capacity());
        }
        for text in [
            actual_name,
            formal_name,
            semantic_target_id,
            model_callable_id,
            signature_id,
            model_id,
            pack_id,
            selector_summary_id,
            selector_summary_model_id,
            selector_summary_pack_id,
            selector_summary_pack_digest,
        ]
        .into_iter()
        .flatten()
        {
            heap.add(text.capacity());
        }
    }
}

fn accepted_model_record(
    selector_exact: bool,
    target_present: bool,
    unique_external_layout: bool,
    target_origin: Option<&str>,
    model_ambiguous: bool,
    pack_digest: Option<&str>,
    record_id: Option<&str>,
) -> Option<(String, String)> {
    if !selector_exact
        || !(target_present || unique_external_layout)
        || target_origin != Some("semantic_model")
        || model_ambiguous
    {
        return None;
    }
    Some((pack_digest?.to_owned(), record_id?.to_owned()))
}

/// The authored summary a call binding's exact selector rests on, as (pack
/// digest, record ID). The target's origin plays no part: a model declaration
/// and a workspace source target both depend on the summary that closed their
/// override boundary. A query whose own filter proves the binding does not.
fn accepted_summary_record(
    query_proves_binding: bool,
    selector_exact: bool,
    selector_proof: Option<&str>,
    pack_digest: Option<&str>,
    record_id: Option<&str>,
) -> Option<(String, String)> {
    if query_proves_binding || !selector_exact || selector_proof != Some("authored_summary") {
        return None;
    }
    Some((pack_digest?.to_owned(), record_id?.to_owned()))
}

impl PolicySelectedCallBinding {
    pub(super) fn requires_dispatch(&self) -> bool {
        self.requires_receiver_dispatch
            || matches!(
                self.selector_proof,
                "resolved_workspace" | "authored_summary" | "resolver_declaration"
            )
    }

    pub(super) fn assert_valid_identity(&self) {
        debug_assert!(!self.row_id.is_empty());
        debug_assert!(!self.site_id.is_empty());
        debug_assert!(!self.site_ast_id.is_empty());
        debug_assert!(!self.argument_id.is_empty());
        debug_assert!(
            self.semantic_target_id
                .as_ref()
                .is_none_or(|identity| !identity.is_empty())
        );
        debug_assert!(
            self.model_callable_id
                .as_ref()
                .is_none_or(|identity| !identity.is_empty())
        );
        debug_assert!(!self.formal_layout_id.is_empty());
        debug_assert!(self.signature_id.as_ref().is_none_or(|id| !id.is_empty()));
        debug_assert!(self.model_id.as_ref().is_none_or(|id| !id.is_empty()));
        debug_assert!(self.pack_id.as_ref().is_none_or(|pack| !pack.is_empty()));
        debug_assert!(matches!(
            self.selector_provenance,
            "declared"
                | "derived"
                | "authored_summary"
                | "resolved_workspace"
                | "incomplete_source_candidate"
                | "resolver_declaration"
        ));
        debug_assert!(
            self.selector_provenance != "declared"
                || (self.signature_id.is_some() && self.model_id.is_some())
        );
        debug_assert_eq!(
            self.selector_provenance == "authored_summary",
            self.selector_summary_id.is_some()
                && self.selector_summary_model_id.is_some()
                && self.selector_summary_pack_id.is_some()
                && self.selector_summary_pack_digest.is_some()
        );
        debug_assert!(matches!(
            self.selector_proof,
            "declared"
                | "derived"
                | "authored_summary"
                | "resolved_workspace"
                | "resolver_declaration"
        ));
    }
}

/// One producer cause and its native, budgeted call-site evidence. An empty
/// or lossy site set is not proof that the cause is localized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SelectorIncompleteCause {
    pub(super) code: CodeQueryDiagnosticCode,
    pub(super) incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness,
    /// Final row attribution, certified only for a top-level terminal call filter.
    pub(super) terminal_withheld_rows_path: Option<Arc<str>>,
    pub(super) undecided_call_sites: brokk_bifrost_rql_api::structural::results::UndecidedCallSites,
}

/// Request-owned charge shared by every copy of retained selector metadata.
#[derive(Clone)]
pub(super) struct SelectorMetadataReservation(
    Arc<brokk_bifrost_core::execution_memory_budget::MemoryReservation>,
);

impl std::fmt::Debug for SelectorMetadataReservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let _ = &self.0;
        f.write_str("SelectorMetadataReservation")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TaintSelectorEffect {
    FindingReducing,
    FlowRemoving,
}

/// A taint endpoint selector whose discovery did not finish.
#[derive(Debug, Clone)]
pub(super) struct IncompleteTaintSelector {
    pub(super) effect: TaintSelectorEffect,
    pub(super) path: crate::definition::PolicySelectorPath,
    pub(super) message: String,
    /// Original producer messages, before policy diagnostic rendering.
    pub(super) original_diagnostic_messages: Arc<[String]>,
    /// Retains the optional metadata charge until the last gap clone drops.
    pub(super) metadata_reservation: Option<SelectorMetadataReservation>,
    /// Display-only producer sample; shared by copies of the same execution.
    pub(super) gap_sites: Option<
        Arc<
            brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<CodeQueryDiagnosticCode>,
        >,
    >,
    /// The code and source site of each query diagnostic that left discovery
    /// open, in the order the query reported them. Empty for a selector that
    /// could not be applied at all.
    pub(super) discovery: Vec<(CodeQueryDiagnosticCode, Option<DiscoverySite>)>,
    pub(super) refusal_subjects:
        Vec<brokk_bifrost_rql_api::structural::results::CodeQueryRelatedSource>,
    pub(super) has_non_utf8_refusal: bool,
    pub(super) refusal_reason: String,
    /// The query stopped at a configured result cap, including when its own
    /// limit diagnostic was suppressed by another incomplete diagnostic.
    pub(super) truncated: bool,
    /// A selected row was discarded outside the native witness inventory.
    pub(super) has_unattributed_withheld_rows: bool,
    /// Per-diagnostic native evidence, shared with its original memory charges.
    pub(super) typed_causes: Arc<[SelectorIncompleteCause]>,
    /// Producer provenance, kept independently of rendered diagnostic caps.
    pub(super) incompleteness: Vec<brokk_bifrost_rql_api::structural::results::Incompleteness>,
}

// Equality must include evidence: callers use it to discard duplicate gaps.
impl PartialEq for IncompleteTaintSelector {
    fn eq(&self, other: &Self) -> bool {
        self.effect == other.effect
            && self.path == other.path
            && self.message == other.message
            && self.original_diagnostic_messages == other.original_diagnostic_messages
            && self.discovery == other.discovery
            && self.truncated == other.truncated
            && self.has_unattributed_withheld_rows == other.has_unattributed_withheld_rows
            && self.incompleteness == other.incompleteness
            && self.refusal_subjects == other.refusal_subjects
            && self.has_non_utf8_refusal == other.has_non_utf8_refusal
            && self.refusal_reason == other.refusal_reason
            && self.typed_causes == other.typed_causes
    }
}
impl Eq for IncompleteTaintSelector {}

/// Certify only a rejection produced by the final, top-level authored call
/// filter. A later operator may project the withheld rows to other callers.
fn terminal_call_filter_path<'a>(
    plan: &brokk_bifrost_rql_api::query::CodeQueryPlan,
    diagnostic: &'a brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic,
) -> Option<&'a str> {
    use brokk_bifrost_rql_api::query::{CodeQueryPlanSource, QueryStep};
    if !matches!(plan.source, CodeQueryPlanSource::Seed(_)) || !diagnostic.branch.is_empty() {
        return None;
    }
    let index = plan.steps.len().checked_sub(1)?;
    let step = &plan.steps[index];
    if !matches!(
        step,
        QueryStep::CallArgument(_) | QueryStep::ResolvedCall(_)
    ) || diagnostic.step_index != Some(index)
        || diagnostic.step_op.as_deref() != Some(step.label())
    {
        return None;
    }
    diagnostic.withheld_rows_path.as_deref()
}

struct RetainedSelectorMetadata {
    causes: Arc<[SelectorIncompleteCause]>,
    messages: Arc<[String]>,
    reservation: SelectorMetadataReservation,
}

/// Optional owner-localization metadata must not stop selected-row binding.
fn try_retain_selector_metadata(
    memory: &Arc<ExecutionMemoryBudget>,
    plan: &brokk_bifrost_rql_api::query::CodeQueryPlan,
    diagnostics: &[brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic],
    row_account: String,
) -> Option<RetainedSelectorMetadata> {
    let causes = diagnostics
        .iter()
        .filter(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete);
    let cause_count = causes
        .clone()
        .map(|d| d.incompleteness_inventory().count())
        .sum::<usize>();
    let attribution_bytes = diagnostics.iter().fold(0usize, |bytes, d| {
        bytes.saturating_add(d.withheld_rows_path.as_ref().map_or(0, |path| {
            path.len().saturating_add(2 * std::mem::size_of::<usize>())
        }))
    });
    let message_bytes = diagnostics.iter().fold(row_account.capacity(), |bytes, d| {
        bytes.saturating_add(d.message.len())
    });
    let work = SemanticWork {
        owned_text_bytes: message_bytes
            .saturating_add(attribution_bytes)
            .saturating_add(
                diagnostics
                    .len()
                    .saturating_add(1)
                    .saturating_mul(2 * std::mem::size_of::<String>()),
            )
            .saturating_add(
                cause_count
                    .saturating_mul(2)
                    .saturating_mul(std::mem::size_of::<SelectorIncompleteCause>())
                    .saturating_add(2 * std::mem::size_of::<usize>()),
            ),
        ..SemanticWork::default()
    };
    // Account for both shared slices and their ownership guard, including
    // transient Vec-to-Arc copies. Refusal leaves the query's semantic budget
    // untouched and the underlying selected rows remain usable.
    let reservation = memory
        .try_reserve(work.owned_text_bytes.saturating_add(
            std::mem::size_of::<brokk_bifrost_core::execution_memory_budget::MemoryReservation>()
                + 4 * std::mem::size_of::<usize>(),
        ))
        .ok()?;
    let mut typed_causes = Vec::with_capacity(cause_count);
    for d in causes {
        for (index, incompleteness) in d.incompleteness_inventory().enumerate() {
            typed_causes.push(SelectorIncompleteCause {
                code: d.code,
                incompleteness,
                terminal_withheld_rows_path: if index == 0 {
                    terminal_call_filter_path(plan, d).map(Arc::from)
                } else {
                    None
                },
                undecided_call_sites: if index == 0 {
                    d.undecided_call_sites.clone()
                } else {
                    Default::default()
                },
            });
        }
    }
    let mut messages = Vec::with_capacity(diagnostics.len() + 1);
    messages.extend(diagnostics.iter().map(|d| d.message.as_str().to_owned()));
    messages.push(row_account);
    Some(RetainedSelectorMetadata {
        causes: typed_causes.into(),
        messages: messages.into(),
        reservation: SelectorMetadataReservation(Arc::new(reservation)),
    })
}

/// Fingerprint selector evidence without formatting its live budget reservations.
/// Sequence lengths and option tags keep distinct inventories unambiguous.
#[cfg(test)]
pub(super) fn selector_gap_inventory_digest(
    gaps: &[IncompleteTaintSelector],
    workspace_root: &std::path::Path,
    memory: &Arc<ExecutionMemoryBudget>,
) -> Option<StableDigest> {
    selector_gap_inventory_digest_with_budget_refusal(gaps, workspace_root, memory, &mut false)
}

/// A missing or nonportable witness is distinct from a refused memory grant.
pub(super) fn selector_gap_inventory_digest_with_budget_refusal(
    gaps: &[IncompleteTaintSelector],
    workspace_root: &std::path::Path,
    memory: &Arc<ExecutionMemoryBudget>,
    budget_refused: &mut bool,
) -> Option<StableDigest> {
    use brokk_bifrost_analysis::analyzer::semantic::ids::LengthDelimitedDigest;
    use brokk_bifrost_rql_api::structural::results::{DiagnosticExecutionCause, Incompleteness};

    fn number(d: &mut LengthDelimitedDigest, n: usize) {
        d.push(&(n as u64).to_le_bytes());
    }
    fn optional(d: &mut LengthDelimitedDigest, value: Option<&[u8]>) {
        match value {
            Some(value) => {
                d.push(&[1]);
                d.push(value);
            }
            None => d.push(&[0]),
        }
    }
    fn cause(d: &mut LengthDelimitedDigest, value: Incompleteness) {
        let tag = match value {
            Incompleteness::Content => 0,
            Incompleteness::ConfiguredCap => 1,
            Incompleteness::Operational(DiagnosticExecutionCause::Cancelled) => 2,
            Incompleteness::Operational(DiagnosticExecutionCause::Budget) => 3,
            Incompleteness::Operational(DiagnosticExecutionCause::Snapshot) => 4,
            Incompleteness::Operational(DiagnosticExecutionCause::Provider) => 5,
        };
        d.push(&[tag]);
    }
    let mut d = LengthDelimitedDigest::new(b"bifrost.policy.selector-gap-inventory.v1");
    number(&mut d, gaps.len());
    for gap in gaps {
        d.push(&[match gap.effect {
            TaintSelectorEffect::FindingReducing => 0,
            TaintSelectorEffect::FlowRemoving => 1,
        }]);
        d.push(gap.path.as_str().as_bytes());
        number(&mut d, gap.original_diagnostic_messages.len());
        if gap.original_diagnostic_messages.is_empty() {
            // Synthetic gaps have no rendered query diagnostic in their message.
            d.push(gap.message.as_bytes());
        } else {
            for message in gap.original_diagnostic_messages.iter() {
                d.push(message.as_bytes());
            }
        }
        number(&mut d, gap.discovery.len());
        for (code, site) in &gap.discovery {
            d.push(code.as_str().as_bytes());
            match site {
                None => d.push(&[0]),
                Some((path, line)) => {
                    d.push(&[1]);
                    d.push(path.as_bytes());
                    match line {
                        Some(line) => {
                            d.push(&[1]);
                            number(&mut d, *line);
                        }
                        None => d.push(&[0]),
                    }
                }
            }
        }
        number(&mut d, gap.refusal_subjects.len());
        for subject in &gap.refusal_subjects {
            let source = &subject.source;
            d.push(source.path.as_bytes());
            d.push(subject.label.as_bytes());
            for n in [
                source.start_byte,
                source.end_byte,
                source.range.start_line,
                source.range.start_column,
                source.range.end_line,
                source.range.end_column,
            ] {
                number(&mut d, n);
            }
        }
        d.push(&[u8::from(gap.has_non_utf8_refusal)]);
        d.push(gap.refusal_reason.as_bytes());
        d.push(&[u8::from(gap.truncated)]);
        d.push(&[u8::from(gap.has_unattributed_withheld_rows)]);
        number(&mut d, gap.incompleteness.len());
        for item in &gap.incompleteness {
            cause(&mut d, *item);
        }
        number(&mut d, gap.typed_causes.len());
        for item in gap.typed_causes.iter() {
            d.push(item.code.as_str().as_bytes());
            cause(&mut d, item.incompleteness);
            optional(
                &mut d,
                item.terminal_withheld_rows_path
                    .as_deref()
                    .map(str::as_bytes),
            );
            let witnesses = &item.undecided_call_sites;
            d.push(&[u8::from(witnesses.lost_sites)]);
            number(&mut d, witnesses.sites().len());
            for site in witnesses.sites().iter() {
                // A portable relative path is unique only inside the active
                // project mount. Never collapse an unverified second mount.
                if site.file.root() != workspace_root {
                    return None;
                }
                let source_identity = site.source_identity.as_ref()?;
                site.file.rel_path().to_str()?;
                if item
                    .terminal_withheld_rows_path
                    .as_deref()
                    .is_some_and(|path| std::path::Path::new(path) != site.file.rel_path())
                {
                    return None;
                }
                let _path_reservation = match memory.try_reserve(
                    site.file
                        .rel_path()
                        .as_os_str()
                        .len()
                        .saturating_mul(4)
                        .saturating_add(128),
                ) {
                    Ok(reservation) => reservation,
                    Err(_) => {
                        *budget_refused = true;
                        return None;
                    }
                };
                let path = brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::try_from_path(site.file.rel_path()).ok()?;
                d.push(path.as_str().as_bytes());
                d.push(source_identity.as_bytes());
                number(&mut d, site.call_range.0);
                number(&mut d, site.call_range.1);
                match site.actual_range {
                    Some((start, end)) => {
                        d.push(&[1]);
                        number(&mut d, start);
                        number(&mut d, end);
                    }
                    None => d.push(&[0]),
                }
                optional(&mut d, site.actual_id.as_deref().map(str::as_bytes));
            }
        }
    }
    Some(d.finish())
}

impl IncompleteTaintSelector {
    /// Whether the analysis engine failed while this selector ran. Such a
    /// failure is a property of the files it could not analyze, not of this
    /// selector's query, so it can hide an endpoint of any selector.
    pub(super) fn is_provider_failure(&self) -> bool {
        self.discovery.iter().any(|(code, _)| {
            matches!(
                code,
                CodeQueryDiagnosticCode::SemanticProviderFailed
                    | CodeQueryDiagnosticCode::TypestateProviderFailed
                    | CodeQueryDiagnosticCode::ValueFlowProviderFailed
            )
        })
    }
}

/// Metrics-only details of one incomplete selector. Never used for deduplication.
pub(super) struct IncompleteSelectorObservation {
    pub(super) original_completion: Option<CodeQueryCompletion>,
    pub(super) original_locator_refusal_code: Option<&'static str>,
    pub(super) attributed_file: Option<String>,
}

/// A workspace-relative path and, when the diagnostic named an exact site, its
/// one-based line.
pub(super) type DiscoverySite = (String, Option<usize>);

struct MaterializedArtifact {
    artifact: Arc<SemanticArtifact>,
    reads: Option<Arc<ReadLedger>>,
    complete_key: Option<SemanticArtifactKey>,
}

pub(super) struct PolicySelectorSession<'a> {
    refusal_subject_limit: Option<usize>,
    session_id: u64,
    #[cfg(all(test, feature = "test-support"))]
    binding_candidate_probe:
        brokk_bifrost_rql_api::structural::search::test_hooks::CallBindingCandidateProbe,
    workspace: &'a WorkspaceAnalyzer,
    flow_state: brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
    analysis: &'static str,
    query_limits: CodeQueryExecutionLimits,
    root_allotment:
        brokk_bifrost_rql_api::structural::search::root_allotment::CodeQueryRootAllotment,
    max_selector_results: usize,
    cancellation: &'a CancellationToken,
    /// Which files every selector this session runs enumerates seeds over.
    ///
    /// The whole analyzed file set by default, which is byte for byte what
    /// every selector did before units existed. A caller compiling one
    /// selector unit per seed file narrows it, and only the seed enumeration
    /// narrows: callers, importers, descendants, dispatch and references still
    /// answer over the whole workspace, because those answers are what make a
    /// finding in an unedited file change.
    execution_scope: CodeQueryExecutionScope<'a>,
    memory_budget: Arc<ExecutionMemoryBudget>,
    #[cfg(test)]
    metadata_budget_override: Option<Arc<ExecutionMemoryBudget>>,
    /// Exact Rust call-target outcomes shared by selector scans in this
    /// compilation. The cache is bounded by the files and call sites the
    /// compilation actually queries and is dropped with the session.
    call_target_outcomes: Option<CallTargetOutcomeCache>,
    /// The per-seed selector units this compile may reuse, when it holds an
    /// incremental context. Absent for a compile that has nothing to reuse and
    /// for every family that does not unitize its selectors, which then run
    /// byte for byte as they always have.
    units: Option<SelectorUnits<'a>>,
    semantic_budget: SemanticBudget,
    semantic_execution_budget: SemanticExecutionBudget,
    query_work: CodeQueryExecutionWork,
    artifacts: HashMap<ProjectFile, MaterializedArtifact>,
    /// Files this session found to have no artifact, with the reads behind that
    /// answer. Producers do not keep every such answer, so without this record
    /// each selected row would lower the file again.
    unlowered_files: HashMap<ProjectFile, (String, Arc<ReadLedger>)>,
    // A refusal in an earlier region must survive its budget counter reset.
    semantic_stop_seen: bool,
    budget_refusals: Vec<String>,
    artifact_leases: PolicyArtifactLeases,
    materialized_files_limit: usize,
    // Semantic work retired by prior regions. `reset_region_semantic_budget`
    // replaces the live budgets, so their `used`/`work` counters only reflect
    // the current region; without this the reported work would collapse to the
    // last region's consumption. Accumulating the consumed counters here keeps
    // the compile-wide work report accurate. The materialization cache charges
    // each distinct file once, in whichever region first pulls it, so summing
    // per-region charges still totals distinct materializations, not duplicates.
    retired_program_points: usize,
    retired_source_bytes: usize,
    retired_semantic: SemanticWork,
    retired_materialized_files: usize,
    retired_traversal_steps: usize,
    // The largest single-region charge each per-region lane saw.  The lane
    // limits are per region -- `reset_region_semantic_budget` restores them --
    // so the quantity a lane must exceed for the compile to finish is the peak
    // one region reaches, not the sum the retired counters above accumulate.
    // These are the calibration inputs the derived-lane model never had (#1936).
    peak_row_dimension: usize,
    resident_peak: SemanticWork,
    root_work_peak: SemanticWork,
    work_peak_row_dimension: usize,
    work_peak_retained_bytes: usize,
    peak_retained_bytes: usize,
    peak_traversal_steps: usize,
    live_selector_retained_peak: usize,
    // How many procedure value-flow snapshots this compile actually built
    // through the semantic oracle, as opposed to reusing from the per-compile
    // materialization cache (#2284). The per-region budget resets above hide
    // this in the program-point total, and the program-point total also mixes
    // in dispatch, binding, and solve work, so a repeated materialization is
    // not visible there. This counter is: it must equal the number of distinct
    // procedures the compile reached, whatever their snapshots' completeness.
    semantic_snapshot_materializations: u64,
    // How many procedure visits this compile served on a handle that named a
    // second materialization of an artifact it had already seen (#2289). Keyed
    // on handles, each of those visits missed the discovery cache and re-ran
    // the oracle for the procedure's snapshot, each of its call sites'
    // dispatch, and each candidate's bindings; keyed durably they are hits. A
    // non-zero value here means the byte-bounded artifact cache is evicting
    // files this compile is still walking, which is worth knowing on its own.
    semantic_handle_identity_reuses: u64,
    // How many selector entries this compile scanned.  Each scan is granted the
    // whole-workspace scan allowance (see `remaining_query_limits`), so this is
    // the multiplier on that allowance the compile actually spent.
    selector_scans: u64,
    /// The joined reuse verdict of the query executions since the last
    /// `take_execution_reuse`. A caller's capture joins its share of it.
    execution_reuse: ReuseVerdict,
    // Exact allocations first admitted from result-contract query receipts.
    // Later direct materialization can retain the same allocation, so keeping
    // this boundary-specific count makes immediate receipt adoption auditable.
    result_contract_artifact_leases: usize,
    // Result-contract selectors whose exact positive rows were retained while
    // guard/use projection remained incomplete. Typestate carries this query-
    // level fact into its final completion even when no row can seed a subject.
    retained_incomplete_result_contract_selectors: usize,
    /// Whether this session's kind keeps the sites of an incomplete selector
    /// whose gaps are content-only instead of refusing the whole run.
    retain_content_gaps: bool,
    /// The selectors whose content-only gaps this compile retained, in the
    /// order their queries ran. The kind that opted in turns each into its own
    /// run-level gap after it has classified the selector's role.
    retained_incomplete_content_gap_selectors: Vec<String>,
    #[cfg(test)]
    inject_unknown_selector_gap: bool,
    incomplete_taint_selectors: Vec<IncompleteTaintSelector>,
    incomplete_selector_observations: Vec<IncompleteSelectorObservation>,
    /// Complete identity-only occurrence and environment rows shared across
    /// selectors in this policy compilation. The session is dropped with the
    /// compiler and keys every product by the workspace snapshot, role set
    /// and derivation options.
    row_family_session: CodeQueryRowFamilySession,
}

impl<'a> PolicySelectorSession<'a> {
    pub(super) fn with_refusal_subject_limit(mut self, limit: usize) -> Self {
        self.refusal_subject_limit = Some(limit);
        self
    }

    /// Keep the sites of incomplete selectors whose gaps are content-only.
    ///
    /// Only a policy kind whose findings can attribute that uncertainty to its
    /// own evidence opts in; every other kind keeps refusing.
    pub(super) fn with_content_gap_retention(mut self) -> Self {
        self.retain_content_gaps = true;
        self
    }

    /// The selectors whose content-only gaps this compile retained.
    pub(super) fn take_retained_incomplete_content_gap_selectors(&mut self) -> Vec<String> {
        std::mem::take(&mut self.retained_incomplete_content_gap_selectors)
    }

    /// `execution_scope` is which files every selector of this session
    /// enumerates seeds over. A per-seed selector unit passes its one seed
    /// file; everything else passes
    /// [`CodeQueryExecutionScope::whole_workspace`] and executes byte for byte
    /// as it always has.
    pub(super) fn new(
        workspace: &'a WorkspaceAnalyzer,
        flow_state: impl Into<
            brokk_bifrost_rql_api::structural::search::flow_resources::SemanticFlowResources,
        > + Clone,
        analysis: &'static str,
        query_limits: CodeQueryExecutionLimits,
        max_selector_results: usize,
        cancellation: &'a CancellationToken,
        execution_scope: CodeQueryExecutionScope<'a>,
    ) -> Self {
        static NEXT_SESSION_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let session_id = NEXT_SESSION_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        assert_ne!(session_id, 0, "selector session identity exhausted");
        let flow_state = flow_state.into();
        // Size the materialized-file budget to the workspace, not the fixed
        // per-query IDE cap. That cap bounds how much a single interactive query
        // loads; a policy compile is a whole-workspace analysis that must reach
        // every source and sink, so on a corpus larger than the cap the endpoint
        // enumeration exhausts it before discovery even begins and the whole
        // compile abstains (#1936). The content-keyed materialization cache makes
        // the real cost proportional to distinct files, which cannot exceed the
        // project file count, so this is a principled bound rather than an
        // uncapped one. `max` keeps the per-query default as the floor, so a
        // small workspace is unaffected. The per-region traversal budget, reset
        // in `reset_region_semantic_budget`, still bounds each region's work.
        let materialized_files_limit = query_limits
            .semantic
            .max_materialized_files
            .max(workspace.budget_sizing_project_file_count());
        let memory_budget = crate::evaluator::policy_memory_budget(query_limits.max_pipeline_bytes);
        // Keep optional copies outside selector peak baselines, but charge
        // them to the same request total. Request-pressure eviction can release
        // this separate child's charges even during selector scoped peaks.
        let optional_target_budget = ExecutionMemoryBudget::new(
            memory_budget.local_capacity_bytes(),
            memory_budget.shared().cloned(),
        );
        let call_target_outcomes = CallTargetOutcomeCache::for_policy_compilation(
            workspace.analyzer(),
            optional_target_budget,
        );
        Self {
            #[cfg(all(test, feature = "test-support"))]
            binding_candidate_probe: Default::default(),
            workspace,
            session_id,
            flow_state: flow_state.clone(),
            analysis,
            query_limits,
            root_allotment: brokk_bifrost_rql_api::structural::search::root_allotment::CodeQueryRootAllotment::from_execution_limits(
                &query_limits,
            ),
            max_selector_results,
            cancellation,
            refusal_subject_limit: execution_scope.refusal_subject_limit(),
            execution_scope: execution_scope
                .with_execution_memory_budget(Arc::clone(&memory_budget))
                .with_depth_bound_status(false),
            memory_budget: memory_budget.clone(),
            #[cfg(test)]
            metadata_budget_override: None,
            call_target_outcomes,
            units: None,
            semantic_budget: SemanticBudget::new(semantic_resident_limits(query_limits.semantic))
                .expect("validated CodeQuery semantic limits are positive"),
            semantic_execution_budget: SemanticExecutionBudget::new(materialized_files_limit),
            query_work: CodeQueryExecutionWork::default(),
            artifacts: HashMap::new(),
            unlowered_files: HashMap::new(),
            semantic_stop_seen: false,
            budget_refusals: Vec::new(),
            artifact_leases: SemanticArtifactLeaseSet::new_with_memory_budget(
                query_limits.semantic.max_retained_bytes,
                memory_budget.clone(),
            ),
            materialized_files_limit,
            retired_program_points: 0,
            retired_source_bytes: 0,
            retired_semantic: SemanticWork::default(),
            retired_materialized_files: 0,
            retired_traversal_steps: 0,
            peak_row_dimension: 0,
            resident_peak: SemanticWork::default(),
            root_work_peak: SemanticWork::default(),
            work_peak_row_dimension: 0,
            work_peak_retained_bytes: 0,
            peak_retained_bytes: 0,
            peak_traversal_steps: 0,
            live_selector_retained_peak: 0,
            semantic_snapshot_materializations: 0,
            semantic_handle_identity_reuses: 0,
            selector_scans: 0,
            execution_reuse: ReuseVerdict::Content,
            result_contract_artifact_leases: 0,
            retained_incomplete_result_contract_selectors: 0,
            retain_content_gaps: false,
            retained_incomplete_content_gap_selectors: Vec::new(),
            #[cfg(test)]
            inject_unknown_selector_gap: false,
            incomplete_taint_selectors: Vec::new(),
            incomplete_selector_observations: Vec::new(),
            row_family_session: CodeQueryRowFamilySession::default(),
        }
    }

    /// Record how many procedure value-flow snapshots discovery built through
    /// the oracle rather than reusing cached outcomes (#2284, #2951).
    pub(super) fn record_semantic_snapshot_materializations(&mut self, count: u64) {
        self.semantic_snapshot_materializations = self
            .semantic_snapshot_materializations
            .saturating_add(count);
    }

    /// Record how many procedure visits this compile served on a handle from a
    /// second materialization of one artifact (#2289).
    pub(super) fn record_semantic_handle_identity_reuses(&mut self, reuses: u64) {
        self.semantic_handle_identity_reuses =
            self.semantic_handle_identity_reuses.saturating_add(reuses);
    }

    /// Reset the semantic and execution budgets to their per-region starting
    /// limits.
    ///
    /// Require-model taint discovers and solves each source-to-sink region
    /// independently (#1935). Charging every region against one shared budget
    /// makes an N-file corpus abstain by accumulation, even though each region's
    /// own materialization is small: at corpus scale the shared `nested_entries`
    /// lane crosses its cap after ~76 files and the whole compile aborts.
    /// Resetting per region bounds each region on its own and lets independent
    /// flows all be analyzed. The shared materialization caches (the `#1936`
    /// discovery cache and the semantic artifact cache) are untouched, so
    /// cross-region work stays amortized and each region's budget only accounts
    /// for the material it newly pulls.
    pub(super) fn reset_region_semantic_budget(&mut self) {
        if let Some(refusal) = self.semantic_budget.first_refusal() {
            self.budget_refusals
                .push(format!("semantic/{}", refusal.exceeded.dimension().label()));
        }
        if self.semantic_execution_budget.work().exhausted {
            let verdict =
                brokk_bifrost_core::analyzer::carried_context::record_owned_budget_refusal();
            self.workspace.analyzer().join_reuse_verdict(verdict);
            self.execution_reuse.join_in(verdict);
            self.budget_refusals
                .push("semantic/materialized_files".to_string());
        }
        self.budget_refusals.sort();
        self.budget_refusals.dedup();
        self.semantic_stop_seen |= self.semantic_budget.first_refusal().is_some()
            || self.semantic_execution_budget.work().exhausted;
        // Retire the finishing region's consumed work before the counters are
        // discarded, so the compile-wide work report stays a running total.
        let used = self.semantic_budget.used();
        self.retired_semantic = self.retired_semantic.conservative_add(used);
        self.retired_program_points = self
            .retired_program_points
            .saturating_add(used.program_points);
        // The legacy source-byte lane reports performed reads and parses, not
        // the resident holds a later region re-admits (see #5920).
        self.retired_source_bytes = self
            .retired_source_bytes
            .saturating_add(self.semantic_budget.performed().source_bytes);
        let execution = self.semantic_execution_budget.work();
        self.retired_materialized_files = self
            .retired_materialized_files
            .saturating_add(execution.materialized_files);
        self.retired_traversal_steps = self
            .retired_traversal_steps
            .saturating_add(execution.traversal_steps);
        let (row_work_peak, retained_work_peak, _) = self.region_peaks(used);
        self.work_peak_row_dimension = self.work_peak_row_dimension.max(row_work_peak);
        self.work_peak_retained_bytes = self.work_peak_retained_bytes.max(retained_work_peak);
        let (row_peak, retained_peak, traversal_peak) = self.live_region_peaks();
        self.peak_row_dimension = self.peak_row_dimension.max(row_peak);
        self.root_work_peak = self
            .root_work_peak
            .component_max(self.semantic_budget.root_work_peak());
        self.resident_peak = self
            .resident_peak
            .component_max(self.semantic_budget.resident_peak());
        self.peak_retained_bytes = self.peak_retained_bytes.max(retained_peak);
        self.peak_traversal_steps = self.peak_traversal_steps.max(traversal_peak);

        // The region's scalar limits reset, but the artifact censuses this
        // compile already paid stay paid: a shared artifact is charged once per
        // compile, and a later region pays only the repeat lookup.
        let census = self.semantic_budget.scope_snapshot();
        self.semantic_budget = SemanticBudget::new_child(
            semantic_resident_limits(self.query_limits.semantic),
            &census,
        );
        self.semantic_execution_budget =
            SemanticExecutionBudget::new(self.materialized_files_limit);
        self.live_selector_retained_peak = 0;
    }

    /// The source spans of the actuals one selector's call sites pass to the
    /// formal named `name`, through the analyzer's own actual-to-formal
    /// relation (`call-input :parameter-name`, issue #2438).
    ///
    /// This is the second of the two sources a formal-name port reads. The
    /// dispatch-aware oracle relation is the first and the authoritative one,
    /// but the semantic call row records only that an actual is a keyword
    /// argument, never which keyword, so the oracle retains no mapping for
    /// `put(value=x)`. The structural relation reads the label from the call's
    /// own syntax and is exactly what `(call-input :parameter-name "value")`
    /// publishes, so a port and a query row cannot disagree about which operand
    /// the formal names.
    ///
    /// The result is a flat span list per file, not a per-call map, because a
    /// row's evidence carries only its own byte span. The caller intersects it
    /// with one selected call's own operand spans, which is what distinguishes
    /// a nested call's actual from the enclosing call's.
    pub(super) fn select_named_actuals(
        &mut self,
        selector: &ResolvedPolicySelector,
        name: &str,
    ) -> Result<Vec<(ProjectFile, ByteRange<usize>)>, PolicySelectorSessionError> {
        let Some((_, query)) = selector.as_query() else {
            return Err(PolicySelectorSessionError::Unavailable(format!(
                "selector `{}` is relational; its exact call-binding row must supply the actual directly",
                selector.path
            )));
        };
        let mut query = query.clone();
        query.limit = self.max_selector_results;
        query
            .plan
            .steps
            .push(QueryStep::CallInput(CallInputSelector::ParameterName(
                name.to_owned(),
            )));
        // A selector that does not end at call sites cannot carry a call-input
        // step. That is a typed shortfall of this route, not a failure: the
        // caller falls back to refusing the row with a named reason.
        if query.validate_steps().is_err() {
            return Ok(Vec::new());
        }
        self.selector_scans = self.selector_scans.saturating_add(1);
        let query_limits = self.remaining_query_limits()?;
        let artifact_leases = self.artifact_leases.snapshot();
        let mut detailed = execute_code_query_detailed_eager_index_workspace_with_semantic_receipt(
            self.workspace,
            &self.flow_state,
            &query,
            query_limits,
            self.root_allotment,
            Some(self.cancellation),
            &self.semantic_budget,
            &self.semantic_execution_budget,
            artifact_leases,
            self.execution_scope
                .clone()
                .with_refusal_subject_limit(self.refusal_subject_limit)
                .with_optional_shared_call_target_outcomes(self.call_target_outcomes.as_ref()),
        );
        let semantic_receipt = detailed.take_semantic_receipt();
        detailed.strip_step_attribution();
        self.record_query_budget_refusals(detailed.result.diagnostics.semantic());
        self.query_work = self.query_work.saturating_add(detailed.work);
        self.execution_reuse.join_in(detailed.reuse);
        self.charge_query_semantic_work(detailed.work.semantic, semantic_receipt)?;
        if !matches!(detailed.result.completion(), CodeQueryCompletion::Complete) {
            return Ok(Vec::new());
        }
        Ok(detailed
            .evidence
            .into_iter()
            .filter(|evidence| matches!(evidence.domain, DetailedCodeQueryDomain::ExpressionSite))
            .filter_map(|evidence| Some((evidence.file, evidence.byte_span?)))
            .collect())
    }

    #[cfg(test)]
    pub(super) fn select(
        &mut self,
        selector: &ResolvedPolicySelector,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        let retain_decorated_parameter_artifacts =
            query_plan_contains_decorator_bindings(&query.plan);
        let detailed = if retain_decorated_parameter_artifacts {
            self.execute_selector_query_with_artifact_continuation(&query)?
        } else {
            self.execute_selector_query(&query)?
        };
        let (selected, artifact_charge) = self.selected_sites(selector, detailed, &mut false)?;
        if let Some(artifact_charge) = artifact_charge {
            self.apply_artifact_charge(
                Ok(artifact_charge),
                "selector decorated-parameter continuation",
            )?;
        }
        Ok(selected)
    }

    pub(super) fn select_taint(
        &mut self,
        selector: &ResolvedPolicySelector,
        effect: TaintSelectorEffect,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        let scope = self.execution_scope.clone();
        self.select_taint_in(selector, &query, scope, effect, None)
    }

    pub(super) fn select_taint_source(
        &mut self,
        selector: &ResolvedPolicySelector,
        effect: TaintSelectorEffect,
        admission: &MatchedValueSourceAdmission,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        self.select_taint_in(
            selector,
            &query,
            self.execution_scope.clone(),
            effect,
            Some(admission),
        )
    }

    pub(super) fn select_taint_source_in_file(
        &mut self,
        selector: &ResolvedPolicySelector,
        effect: TaintSelectorEffect,
        file: &ProjectFile,
        workspace_files: &[ProjectFile],
        admission: &MatchedValueSourceAdmission,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        self.select_taint_in(
            selector,
            &query,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), workspace_files),
            effect,
            Some(admission),
        )
    }

    /// Run a taint selector sliced to the seed files `files`, or
    /// over the whole workspace when its query cannot be sliced. The second
    /// value is the reason the whole workspace answered, which the caller
    /// records; a sliced run widens nothing.
    pub(super) fn select_taint_sliced(
        &mut self,
        selector: &ResolvedPolicySelector,
        effect: TaintSelectorEffect,
        files: &[ProjectFile],
    ) -> Result<(Vec<PolicySelectedSite>, Option<WidenReason>), PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        if let Some(widen) = query_slicing_widen_reason(&query) {
            return Ok((self.select_taint(selector, effect)?, Some(widen.reason)));
        }
        // The whole-workspace enumeration is what seed diagnostics still walk;
        // the slice narrows only which files seed.
        let workspace_files = self.workspace.analyzer().analyzed_files();
        let scope = CodeQueryExecutionScope::for_seed_files(files, &workspace_files);
        Ok((
            self.select_taint_in(selector, &query, scope, effect, None)?,
            None,
        ))
    }

    /// Select one taint endpoint selector with its seed enumeration narrowed
    /// to `file`, as a per-seed unit does: callers, dispatch and references
    /// still answer over the whole workspace. The caller has checked that the
    /// query can be sliced (`query_slicing_widen_reason`).
    pub(super) fn select_taint_in_file(
        &mut self,
        selector: &ResolvedPolicySelector,
        effect: TaintSelectorEffect,
        file: &ProjectFile,
        workspace_files: &[ProjectFile],
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        self.select_taint_in(
            selector,
            &query,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), workspace_files),
            effect,
            None,
        )
    }

    /// A site-local conditional selector evaluates only the current
    /// procedure's source calls, preserving global anchor ranking. The caller still classifies source
    /// ambiguities across the entire artifact after selection.
    pub(super) fn select_taint_in_procedure(
        &mut self,
        selector: &ResolvedPolicySelector,
        effect: TaintSelectorEffect,
        file: &ProjectFile,
        workspace_files: &[ProjectFile],
        procedure: &ProcedureHandle,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        use brokk_bifrost_rql_api::structural::search::owned_calls::OwnedCallAnchors;
        use brokk_bifrost_rql_api::structural::search::owned_calls::conditional_selector_is_site_local;
        let query = self.selector_query(selector)?;
        if !conditional_selector_is_site_local(&query.plan) {
            return self.select_taint_in_file(selector, effect, file, workspace_files);
        }
        let artifact = self.materialize(file)?;
        if artifact.key() != procedure.artifact().key() {
            return Err(PolicySelectorSessionError::Unavailable(
                "conditional procedure source revision changed".into(),
            ));
        }
        let procedure = self.selected_procedure(procedure)?;
        let analyzer = self.workspace.analyzer();
        // This artifact is the complete source-call/procedure index, not a
        // textual enclosing range. Preserve honest coarse file dependencies:
        // same-file edits invalidate even when they affect another procedure.
        analyzer.record_read_obligation(&ReadKey::semantic_artifact(artifact.key()));
        let language = procedure.artifact().key().language();
        let mut recorded_file = false;
        for provider in analyzer.structural_fact_providers() {
            if language
                == brokk_bifrost_analysis::analyzer::semantic::SemanticLanguage::Standard(
                    provider.structural_language(),
                )
                && let Some(key) = provider.structural_file_read_key(file)
            {
                analyzer.record_read_obligation(&key);
                recorded_file = true;
            }
        }
        if !recorded_file {
            analyzer.record_unattributed_read();
        }
        let has_exact_ownership = procedure.semantics().call_sites().iter().all(|call| {
            procedure
                .semantics()
                .source_mapping(call.source)
                .is_some_and(|mapping| {
                    mapping.kind
                        == brokk_bifrost_analysis::analyzer::semantic::SourceMappingKind::Exact
                        && mapping.locator.path() == artifact.key().path()
                })
        });
        if !has_exact_ownership {
            // Unsupported/inexact ownership never proves that a site is foreign.
            return self.select_taint_in_file(selector, effect, file, workspace_files);
        }
        let procedures = artifact
            .procedures()
            .iter()
            .map(|row| {
                let base = artifact
                    .procedure_handle(row.id())
                    .expect("artifact owns procedure");
                self.selected_procedure(&base)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let peak_scope_work = SemanticWork {
            owned_text_bytes: OwnedCallAnchors::allocation_upper_bound(
                file,
                procedures
                    .iter()
                    .map(|procedure| procedure.semantics().call_sites().len())
                    .sum(),
            ),
            ..SemanticWork::default()
        };
        self.semantic_budget
            .admit(peak_scope_work)
            .map_err(|error| {
                semantic_budget_error(format!("conditional call ownership: {error}"))
            })?;
        let anchors = procedure
            .semantics()
            .call_sites()
            .iter()
            .map(|call| {
                let mapping = procedure
                    .semantics()
                    .source_mapping(call.source)
                    .expect("ownership validated");
                let span = mapping.locator.anchor().span();
                span.start_byte() as usize..span.end_byte() as usize
            })
            .collect::<Vec<_>>();
        // Compare structural candidates against every semantic call range,
        // including closure calls, before choosing which procedure may own it.
        // This reads structural metadata only; receiver resolution stays scoped.
        let all_anchors = procedures
            .iter()
            .flat_map(|procedure| {
                let procedure = procedure.semantics();
                procedure.call_sites().iter().map(|call| {
                    let mapping = procedure
                        .source_mapping(call.source)
                        .expect("validated semantic call has a source mapping");
                    let span = mapping.locator.anchor().span();
                    span.start_byte() as usize..span.end_byte() as usize
                })
            })
            .collect::<Vec<_>>();
        let owned = Arc::new(OwnedCallAnchors::new(file.clone(), anchors, all_anchors));
        let scope_work = SemanticWork {
            owned_text_bytes: owned.retained_bytes(),
            ..SemanticWork::default()
        };
        self.semantic_budget
            .release_admission(peak_scope_work.saturating_sub(scope_work));
        let result = self.select_taint_in(
            selector,
            &query,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(file), workspace_files)
                .with_owned_call_anchors(owned),
            effect,
            None,
        );
        self.semantic_budget.release_admission(scope_work);
        result
    }

    fn select_taint_in(
        &mut self,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
        scope: CodeQueryExecutionScope<'_>,
        effect: TaintSelectorEffect,
        source_admission: Option<&MatchedValueSourceAdmission>,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let _cpu = crate::phase_cpu::Scope::new(crate::phase_cpu::Phase::Selector);
        // Missing model declarations limit this endpoint alone. Never execute
        // an unresolved query, including an unresolved sanitizer selector.
        let first_new_gap = self.incomplete_taint_selectors.len();
        let mut bound_query = query.clone();
        if let Err(error) = crate::locator::resolve_query_locators(
            &mut bound_query,
            &mut Vec::new(),
            crate::locator::LocatorResolution::analyzer_only(self.workspace.analyzer()),
        ) {
            if !crate::locator::is_qualified_locator_code(error.diagnostic.code) {
                return Err(PolicySelectorSessionError::Provider(error.to_string()));
            }
            self.record_unavailable_taint_selector(selector, effect, &error);
            return Ok(Vec::new());
        }
        let mut detailed =
            self.execute_taint_selector_query(&bound_query, scope, source_admission)?;
        #[cfg(test)]
        if self.inject_unknown_selector_gap {
            detailed.gap_receipt = brokk_bifrost_rql_api::structural::results::GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
            );
            detailed.terminal_events_verified = false;
            detailed.dispatch_events_verified = false;
        }
        // Discard the same whole-query advisories as the normal policy path while
        // retaining original step attribution until the terminal proof is made.
        detailed
            .result
            .diagnostics
            .semantic_mut()
            .retain(|diagnostic| {
                !matches!(
                    diagnostic.code,
                    CodeQueryDiagnosticCode::StepProducedNoRows
                        | CodeQueryDiagnosticCode::KindExcludedName
                        | CodeQueryDiagnosticCode::WherePatternMatchedNoFiles
                )
            });
        let raw_completion = detailed.result.completion();
        let receipt_only_gap = matches!(
            raw_completion,
            CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. }
        ) && matches!(
            detailed.gap_receipt,
            brokk_bifrost_rql_api::structural::results::GapReceipt::Gap(_)
        );
        let completion = detailed.gap_receipt.effective_completion(raw_completion);
        // Opt-in profiling only: measure query completeness without changing
        // selector answers, receipts, logical work or persisted unit products.
        brokk_bifrost_analysis::profiling::note_with(|| {
            format!(
                "policy.taint_selection path={} completion={completion:?} rows={}",
                selector.path,
                detailed.result.results.len(),
            )
        });
        if matches!(
            completion,
            CodeQueryCompletion::Cancelled | CodeQueryCompletion::Invalid { .. }
        ) {
            return Err(PolicySelectorSessionError::Incomplete {
                incompleteness: None,
                reuse: ReuseVerdict::Content,
                completion,
                detail: format!(
                    "selector `{}` was cancelled or invalid: {:?}",
                    selector.path, detailed.result.diagnostics
                ),
            });
        }
        let declared_call = selector
            .as_query()
            .is_some_and(|(_, query)| query_guarantees_declared_call_proof(&query.plan));
        let workspace_exact_call = selector
            .as_query()
            .is_some_and(|(_, query)| query_guarantees_workspace_exact_call_proof(&query.plan));
        if !matches!(completion, CodeQueryCompletion::Complete)
            && (receipt_only_gap
                || detailed.result.results.iter().any(|item| {
                    matches!(
                        &item.value,
                        CodeQueryResultValue::CallBinding { value } if value.possible_runtime_target
                    )
                })
                || !admits_certified_incomplete_call_bindings(
                    &detailed.result,
                    declared_call,
                    workspace_exact_call,
                    detailed.dispatch_events_verified,
                ))
        {
            // Query execution deduplicated these diagnostics before subjects
            // existed. Recreate that same set before summarizing so extra
            // sites cannot change selector identity, cause counts or routing.
            let mut identities = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for diagnostic in detailed.result.diagnostics.semantic() {
                let mut identity = diagnostic.clone();
                if crate::evaluator::is_call_binding_refusal(diagnostic) {
                    identity = crate::evaluator::refusal_identity(diagnostic);
                }
                identity.step_index = None;
                identity.step_op = None;
                identity.no_rows_reason = None;
                identity.cause_codes.clear();
                if seen.insert(identity.clone()) {
                    identities.push(identity);
                }
            }
            let diagnostics = identities
                .iter()
                .map(|diagnostic| format!("{}: {diagnostic:?}", diagnostic.code.as_str()))
                .collect::<Vec<_>>();
            let discovery = identities
                .iter()
                .map(|diagnostic| {
                    let site = match (&diagnostic.source, &diagnostic.withheld_rows_path) {
                        (Some(source), _) => {
                            Some((source.path.clone(), Some(source.range.start_line)))
                        }
                        (None, Some(path)) => Some((path.clone(), None)),
                        (None, None) => None,
                    };
                    (diagnostic.code, site)
                })
                .collect();
            let attributed_file = detailed
                .result
                .diagnostics
                .semantic()
                .iter()
                .try_fold(None::<&str>, |prior, diagnostic| {
                    let path = diagnostic.withheld_rows_path.as_deref()?;
                    match prior {
                        None => Some(Some(path)),
                        Some(previous) if previous == path => Some(prior),
                        Some(_) => None,
                    }
                })
                .flatten()
                .map(str::to_owned);
            let query_binding_proof = selector
                .as_query()
                .and_then(|(_, query)| query_call_binding_proof(&query.plan));
            let query_binding_proof = TaintBindingProof {
                existing: query_binding_proof,
                executed_workspace_argument: detailed.executed_workspace_argument_proof,
            };
            let (possible, withheld) = taint_row_disposition(&detailed, query_binding_proof);
            brokk_bifrost_analysis::profiling::note_with(|| {
                format!(
                    "policy.taint_selection_rows path={} possible={possible} withheld={withheld:?}",
                    selector.path
                )
            });
            // A selector that keeps only individually usable rows says so. One
            // that also keeps syntax-identity rows as possible endpoints, or
            // loses rows whose identity needs resolution, reports both counts
            // and the withheld kinds, so no row disappears without a trace.
            let row_account = if possible == 0 && withheld.is_empty() {
                String::new()
            } else {
                use std::fmt::Write as _;
                let mut account = format!(
                    "; {possible} syntax-identity rows retained as possible endpoints, {} rows withheld because their identity needs resolution: {{",
                    withheld.values().sum::<usize>()
                );
                for (index, (kind, count)) in withheld.iter().enumerate() {
                    if index > 0 {
                        account.push_str(", ");
                    }
                    write!(&mut account, "{kind:?}: {count}").expect("writing to a string");
                }
                account.push('}');
                account
            };
            // The call-binding diagnostic does not currently retain proof of
            // selected providers. Never infer an attribution from active packs.
            let message = bounded_taint_selector_message(
                selector.path.as_ref(),
                &completion,
                &diagnostics,
                &row_account,
                &[],
            );
            // Optional localization evidence is never allowed to stop the
            // underlying selector or discard its individually usable rows.
            #[cfg(test)]
            let metadata_memory = self
                .metadata_budget_override
                .as_ref()
                .unwrap_or(&self.memory_budget);
            #[cfg(not(test))]
            let metadata_memory = &self.memory_budget;
            let metadata = try_retain_selector_metadata(
                metadata_memory,
                &bound_query.plan,
                detailed.result.diagnostics.semantic(),
                row_account,
            );
            let metadata_refused = metadata.is_none();
            let (typed_causes, original_diagnostic_messages, metadata_reservation) = match metadata
            {
                Some(RetainedSelectorMetadata {
                    causes,
                    messages,
                    reservation,
                }) => (causes, messages, Some(reservation)),
                None => (Default::default(), Default::default(), None),
            };
            if metadata_refused {
                self.record_optional_proof_budget_refusal();
                if !self
                    .budget_refusals
                    .iter()
                    .any(|lane| lane == "query/pipeline_bytes")
                {
                    self.budget_refusals.push("query/pipeline_bytes".to_owned());
                }
            }
            self.incomplete_taint_selectors
                .push(IncompleteTaintSelector {
                    effect,
                    has_unattributed_withheld_rows: metadata_refused || receipt_only_gap || !detailed.terminal_events_verified,
                    typed_causes,
                    original_diagnostic_messages,
                    metadata_reservation,
                    gap_sites: detailed.gap_sites.clone(),
                    path: selector.path.clone(),
                    message,
                    discovery,
                    refusal_subjects: detailed
                        .result
                        .diagnostics
                        .semantic()
                        .iter()
                        .filter(|diagnostic| crate::evaluator::is_call_binding_refusal(diagnostic))
                        .flat_map(crate::evaluator::refusal_subjects)
                        .collect(),
                    refusal_reason: detailed
                        .result
                        .diagnostics
                        .semantic()
                        .iter()
                        .filter(|d| crate::evaluator::is_call_binding_refusal(d))
                        .filter_map(|d| {
                            d.message
                                .split_once('\n')
                                .map(|(_, reason)| reason.to_owned())
                        })
                        .min()
                        .unwrap_or_default(),
                    has_non_utf8_refusal: detailed
                        .result
                        .diagnostics
                        .semantic()
                        .iter()
                        .filter(|d| crate::evaluator::is_call_binding_refusal(d))
                        .any(|d| d.has_non_utf8_refusal),
                    incompleteness: detailed
                        .result
                        .diagnostics
                        .semantic()
                        .iter()
                        .filter(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete)
                        .flat_map(|d| d.incompleteness_inventory())
                        .chain(metadata_refused.then_some(
                            brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                                brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
                            ),
                        ))
                        .collect(),
                    truncated: detailed.result.truncated,
                });
            self.incomplete_selector_observations
                .push(IncompleteSelectorObservation {
                    original_completion: Some(completion.clone()),
                    original_locator_refusal_code: None,
                    attributed_file,
                });
            detailed.retained_incomplete_taint_rows = receipt_only_gap
                || !admits_certified_incomplete_call_bindings(
                    &detailed.result,
                    declared_call,
                    workspace_exact_call,
                    detailed.dispatch_events_verified,
                );
        }
        for evidence in &detailed.evidence {
            if detailed
                .source_certifications
                .get(&evidence.result_index)
                .is_some_and(|certification| certification.incomplete)
            {
                self.incomplete_taint_selectors
                    .push(IncompleteTaintSelector {
                        effect,
                        has_unattributed_withheld_rows: false,
                        typed_causes: Default::default(),
                        original_diagnostic_messages: Default::default(),
                        metadata_reservation: None,
                        gap_sites: None,
                        path: selector.path.clone(),
                        message: format!(
                            "selector `{}` has an unavailable selected source entry at {}:{:?}",
                            selector.path,
                            rel_path_string(&evidence.file),
                            evidence.byte_span
                        ),
                        refusal_subjects: Vec::new(),
                        has_non_utf8_refusal: false,
                        refusal_reason: String::new(),
                        discovery: vec![(
                            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                            Some((rel_path_string(&evidence.file), None)),
                        )],
                        incompleteness: vec![
                            detailed.source_certifications[&evidence.result_index]
                                .incompleteness
                                .expect(
                                    "incomplete source certification retains its producer cause",
                                ),
                        ],
                        truncated: false,
                    });
                self.incomplete_selector_observations
                    .push(IncompleteSelectorObservation {
                        original_completion: Some(completion.clone()),
                        original_locator_refusal_code: None,
                        attributed_file: Some(rel_path_string(&evidence.file)),
                    });
            }
        }
        brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic::strip_step_attribution(
            detailed.result.diagnostics.semantic_mut(),
        );
        let mut discarded = false;
        let (selected, artifact_charge) =
            self.selected_sites(selector, detailed, &mut discarded)?;
        if discarded {
            for gap in &mut self.incomplete_taint_selectors[first_new_gap..] {
                gap.has_unattributed_withheld_rows = true;
            }
        }
        if let Some(artifact_charge) = artifact_charge {
            self.apply_artifact_charge(Ok(artifact_charge), "taint selector continuation")?;
        }
        Ok(selected)
    }

    fn record_unavailable_taint_selector(
        &mut self,
        selector: &ResolvedPolicySelector,
        effect: TaintSelectorEffect,
        error: &crate::source::PolicySourceError,
    ) {
        let gap = IncompleteTaintSelector {
            effect,
            has_unattributed_withheld_rows: false,
            typed_causes: Default::default(),
            original_diagnostic_messages: Default::default(),
            metadata_reservation: None,
            gap_sites: None,
            path: selector.path.clone(),
            message: format!(
                "selector `{}` could not be applied: {}: {}",
                selector.path, error.diagnostic.code, error.diagnostic.message,
            ),
            refusal_subjects: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_reason: String::new(),
            discovery: Vec::new(),
            incompleteness: vec![
                brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
            ],
            truncated: false,
        };
        if !self.incomplete_taint_selectors.contains(&gap) {
            self.incomplete_taint_selectors.push(gap);
            self.incomplete_selector_observations
                .push(IncompleteSelectorObservation {
                    original_completion: None,
                    original_locator_refusal_code: Some(error.diagnostic.code),
                    attributed_file: None,
                });
        }
    }

    /// Record a provider failure on every endpoint selector in `sides` that
    /// has not recorded one itself.
    ///
    /// `select_taint_in` records a failure only for the selector that ran. A
    /// failure to analyze a file hides evidence from every selector that
    /// would have read the file, including a selector that never ran (the
    /// composition engine matches sources on its frontier) or one that ran
    /// over structure alone. Without a gap on those selectors, an empty side
    /// looks proven empty and the failure's own gap is discarded as
    /// irrelevant (#12571). Each new gap is a copy of the origin gap's
    /// discovery sites and typed cause under the hidden selector's path, so
    /// its scope is what the origin diagnostics carry: a file when the
    /// producer named one, otherwise the whole workspace.
    pub(super) fn record_provider_failure_gaps<'p>(
        &mut self,
        sides: impl IntoIterator<
            Item = (
                &'p crate::definition::PolicySelectorPath,
                TaintSelectorEffect,
            ),
        >,
    ) {
        let origins: Vec<IncompleteTaintSelector> = self
            .incomplete_taint_selectors
            .iter()
            .filter(|gap| gap.is_provider_failure())
            .cloned()
            .collect();
        if origins.is_empty() {
            return;
        }
        for (side, effect) in sides {
            if origins.iter().any(|origin| &origin.path == side) {
                continue;
            }
            for origin in &origins {
                let hidden = IncompleteTaintSelector {
                    effect,
                    has_unattributed_withheld_rows: origin.has_unattributed_withheld_rows,
                    typed_causes: origin.typed_causes.clone(),
                    original_diagnostic_messages: origin.original_diagnostic_messages.clone(),
                    metadata_reservation: origin.metadata_reservation.clone(),
                    gap_sites: origin.gap_sites.clone(),
                    path: side.clone(),
                    message: format!(
                        "selector `{side}` may be hidden by a provider failure seen while \
                         evaluating selector `{}`: {}",
                        origin.path, origin.message
                    ),
                    discovery: origin.discovery.clone(),
                    refusal_subjects: origin.refusal_subjects.clone(),
                    has_non_utf8_refusal: origin.has_non_utf8_refusal,
                    refusal_reason: origin.refusal_reason.clone(),
                    truncated: origin.truncated,
                    incompleteness: origin.incompleteness.clone(),
                };
                if !self.incomplete_taint_selectors.contains(&hidden) {
                    self.incomplete_taint_selectors.push(hidden);
                    self.incomplete_selector_observations
                        .push(IncompleteSelectorObservation {
                            original_completion: None,
                            original_locator_refusal_code: None,
                            attributed_file: None,
                        });
                }
            }
        }
    }

    /// Binding gaps belong to the run even when no sink site or composition
    /// frontier caused the endpoint's selector to execute.
    pub(super) fn record_taint_binding_gaps(
        &mut self,
        policy: &LoadedPolicy,
        effects: &std::collections::HashMap<
            crate::definition::PolicySelectorPath,
            TaintSelectorEffect,
        >,
    ) -> Result<(), PolicySelectorSessionError> {
        for selector in policy.resolved_selectors() {
            let (_, query) = selector.as_query().expect("endpoint is an RQL query");
            let mut query = query.clone();
            if let Err(error) = crate::locator::resolve_query_locators(
                &mut query,
                &mut Vec::new(),
                crate::locator::LocatorResolution::analyzer_only(self.workspace.analyzer()),
            ) {
                if !crate::locator::is_qualified_locator_code(error.diagnostic.code) {
                    return Err(PolicySelectorSessionError::Provider(error.to_string()));
                }
                let effect = *effects
                    .get(&selector.path)
                    .expect("resolved taint selector has an effect");
                self.record_unavailable_taint_selector(selector, effect, &error);
            }
        }
        Ok(())
    }

    /// The joined reuse verdict of this session's query executions since the
    /// last call. A capture around selections takes the share its own
    /// selections produced and gives the rest back with
    /// [`Self::join_execution_reuse`].
    pub(super) fn take_execution_reuse(&mut self) -> ReuseVerdict {
        std::mem::take(&mut self.execution_reuse)
    }

    /// Optional proof work refused resources; preserve selected results while
    /// making the unproven scope and reuse decision execution dependent.
    pub(super) fn record_optional_proof_budget_refusal(&mut self) {
        let analyzer = self.workspace.analyzer();
        analyzer.mark_execution_dependent();
        analyzer.record_budget_dependences(1);
        analyzer.refuse_read_reuse();
        self.execution_reuse
            .join_in(ReuseVerdict::ExecutionDependent(
                ExecutionCause::BudgetRefusal,
            ));
        if !self
            .budget_refusals
            .iter()
            .any(|lane| lane == "policy/optional_proof")
        {
            self.budget_refusals
                .push("policy/optional_proof".to_owned());
        }
    }

    pub(super) fn optional_proof_budget_exhausted(&self) -> bool {
        self.semantic_budget.first_refusal().is_some()
            || self.semantic_execution_budget.work().exhausted
    }

    pub(super) fn join_execution_reuse(&mut self, reuse: ReuseVerdict) {
        self.execution_reuse.join_in(reuse);
    }

    pub(super) fn take_incomplete_taint_selectors(&mut self) -> Vec<IncompleteTaintSelector> {
        self.incomplete_selector_observations.clear();
        std::mem::take(&mut self.incomplete_taint_selectors)
    }

    pub(super) fn take_incomplete_taint_selector_observations(
        &mut self,
    ) -> (
        Vec<IncompleteTaintSelector>,
        Vec<IncompleteSelectorObservation>,
    ) {
        (
            std::mem::take(&mut self.incomplete_taint_selectors),
            std::mem::take(&mut self.incomplete_selector_observations),
        )
    }

    /// Restore a temporarily borrowed gap inventory together with its paired
    /// observations. The borrower must not execute selectors while it is out.
    pub(super) fn restore_incomplete_taint_selector_observations(
        &mut self,
        gaps: Vec<IncompleteTaintSelector>,
        observations: Vec<IncompleteSelectorObservation>,
    ) {
        assert!(self.incomplete_taint_selectors.is_empty());
        assert!(self.incomplete_selector_observations.is_empty());
        assert_eq!(gaps.len(), observations.len());
        self.incomplete_taint_selectors = gaps;
        self.incomplete_selector_observations = observations;
    }

    /// Keep the first `len` incomplete-selector notes, so a caller that binds
    /// a selector twice can drop the first pass's notes.
    pub(super) fn truncate_incomplete_taint_selectors(&mut self, len: usize) {
        self.incomplete_taint_selectors.truncate(len);
        self.incomplete_selector_observations.truncate(len);
    }

    /// Put back messages taken with `take_incomplete_taint_selectors`, after
    /// the ones recorded since.
    pub(super) fn extend_incomplete_taint_selectors(&mut self, gaps: Vec<IncompleteTaintSelector>) {
        self.incomplete_selector_observations.extend(
            std::iter::repeat_with(|| IncompleteSelectorObservation {
                original_completion: None,
                original_locator_refusal_code: None,
                attributed_file: None,
            })
            .take(gaps.len()),
        );
        self.incomplete_taint_selectors.extend(gaps);
    }

    /// Compile this session's selectors one seed file at a time, reusing what
    /// a previous run published.
    ///
    /// Called once per compile, before any selector runs. A session that is
    /// never given units executes every selector over the whole workspace,
    /// which is byte for byte what every family did before units existed.
    pub(super) fn with_units(
        &mut self,
        policy: &'a LoadedPolicy,
        incremental: &'a PolicyIncrementalContext<'a>,
        budget: &'a crate::budget::PolicyBudget,
    ) {
        let mut units = SelectorUnits::new(
            policy,
            incremental,
            budget,
            self.workspace,
            &self.flow_state,
        );
        units.reuse = units.reuse.with_memory_budget(self.memory_budget.clone());
        self.units = Some(units);
    }

    /// The keys this compile decided about and what it did with them.
    pub(super) fn take_units(&mut self) -> Option<SelectorUnitOutcome> {
        self.units.take().map(SelectorUnits::into_outcome)
    }

    #[cfg(test)]
    pub(super) fn select_with_artifact_continuation(
        &mut self,
        selector: &ResolvedPolicySelector,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        self.select_for_binding(selector, false)
    }

    pub(super) fn select_for_binding(
        &mut self,
        selector: &ResolvedPolicySelector,
        receiver_binding: bool,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        let go_method_value_specs = if receiver_binding {
            GoBoundMethodValueSeedSpec::from_query(&query)
        } else {
            Vec::new()
        };
        if self.units.is_some() {
            return self.select_sliced(selector, &query, &go_method_value_specs);
        }
        let scope = self.execution_scope.clone();
        self.select_for_binding_with_scope(selector, receiver_binding, scope)
    }

    pub(super) fn select_for_binding_in_scope(
        &mut self,
        selector: &ResolvedPolicySelector,
        receiver_binding: bool,
        scope: CodeQueryExecutionScope<'_>,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        assert!(
            self.units.is_none(),
            "scoped subjects cannot use selector units"
        );
        self.select_for_binding_with_scope(selector, receiver_binding, scope)
    }

    fn select_for_binding_with_scope(
        &mut self,
        selector: &ResolvedPolicySelector,
        receiver_binding: bool,
        scope: CodeQueryExecutionScope<'_>,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        let go_method_value_specs = if receiver_binding {
            GoBoundMethodValueSeedSpec::from_query(&query)
        } else {
            Vec::new()
        };
        let detailed =
            self.execute_selector_query_with_artifact_continuation_in_scope(&query, scope.clone())?;
        let retained_incomplete_result_contracts = detailed.retained_incomplete_result_contracts;
        let retained_incomplete_content_gaps = detailed.retained_incomplete_content_gap_sites
            || (self.retain_content_gaps
                && !matches!(detailed.result.completion(), CodeQueryCompletion::Complete)
                && detailed.result.results.iter().any(|item| {
                    matches!(
                        &item.value,
                        CodeQueryResultValue::CallBinding { value } if value.possible_runtime_target
                    )
                }));
        let (mut selected, artifact_charge) =
            self.selected_sites(selector, detailed, &mut false)?;
        if retained_incomplete_result_contracts {
            self.retained_incomplete_result_contract_selectors = self
                .retained_incomplete_result_contract_selectors
                .saturating_add(1);
        }
        // A selector unit is never published for an incomplete execution, so
        // the sliced path cannot reach this retention: it widens, and the whole
        // compile this call serves is the one that records the gap.
        if retained_incomplete_content_gaps {
            self.retained_incomplete_content_gap_selectors
                .push(selector.path.to_string());
        }
        #[cfg(any(test, feature = "test-support"))]
        let promoted_artifacts = artifact_charge
            .as_ref()
            .is_some_and(|charge| !charge.is_empty());
        if let Some(artifact_charge) = artifact_charge {
            let retained_before = self.artifact_leases.len();
            self.apply_artifact_charge(
                Ok(artifact_charge),
                "selector result-contract continuation",
            )?;
            self.result_contract_artifact_leases = self
                .result_contract_artifact_leases
                .saturating_add(self.artifact_leases.len().saturating_sub(retained_before));
        }
        if !go_method_value_specs.is_empty() {
            let candidate_files = match scope.seed_files() {
                Some(seed_files) => plan_seed_files(&query.plan, seed_files),
                None => {
                    let workspace_files = self.workspace.analyzer().analyzed_files();
                    plan_seed_files(&query.plan, &workspace_files)
                }
            };
            for file in &candidate_files {
                let Some((source, tree)) = file_passes_go_bound_method_value_prefilter(
                    file,
                    self.workspace.analyzer(),
                    &go_method_value_specs,
                ) else {
                    continue;
                };
                let extra_sites = self.collect_go_bound_method_value_sites_from_parsed_file(
                    file,
                    selector,
                    &go_method_value_specs,
                    &source,
                    &tree,
                )?;
                merge_unique_selected_sites(&mut selected, extra_sites);
            }
            // The merged method-value sites bypass the RQL query's own result
            // cap, so enforce it here and fail closed, as the
            // recovered-binding merge does.
            if selected.len() > self.max_selector_results {
                self.workspace.analyzer().mark_execution_dependent();
                self.workspace.analyzer().record_budget_dependences(1);
                return Err(PolicySelectorSessionError::Incomplete {
                    incompleteness: None,
                    reuse: ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
                    completion: CodeQueryCompletion::Incomplete {
                        codes: vec![CodeQueryDiagnosticCode::ResultLimitReached],
                    },
                    detail: format!(
                        "bound method-value sites exceeded the selector result limit of {}",
                        self.max_selector_results
                    ),
                });
            }
        }
        #[cfg(any(test, feature = "test-support"))]
        if promoted_artifacts && !selected.is_empty() {
            self.workspace
                .analyzer()
                .test_hooks()
                .invalidate_selector_continuation_semantic_cache_if_armed_for_test();
        }
        Ok(selected)
    }

    /// Compile one selector as the merge of one execution per seed file.
    ///
    /// The units are taken out of the session for the duration, because every
    /// unit's execution charges the session's own ledgers and the two cannot
    /// be borrowed at once. They go back in either way: a widened compile
    /// still reports what its attempt did.
    fn select_sliced(
        &mut self,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
        go_method_value_specs: &[GoBoundMethodValueSeedSpec],
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let mut units = self
            .units
            .take()
            .expect("a sliced selector compile holds its units");
        let selected = self.select_sliced_units(&mut units, selector, query, go_method_value_specs);
        if let Err(PolicySelectorSessionError::Widen(reason)) = &selected {
            units.widened(*reason);
        }
        self.units = Some(units);
        selected
    }

    /// The ordinary sliced compile: a recomputed unit is published.
    ///
    /// This stays a separate, non-generic function so an ordinary selector's
    /// deep execution chain keeps its own frame instead of paying for the
    /// candidate-classifying path below.
    fn select_sliced_units(
        &mut self,
        units: &mut SelectorUnits<'_>,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
        go_method_value_specs: &[GoBoundMethodValueSeedSpec],
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        self.selector_scans = self.selector_scans.saturating_add(1);
        self.refuse_refused_source_scope(selector, query)?;
        let seed_files = units.enumerate(query, selector.path.as_str())?;
        let set_source = matches!(query.plan.source, CodeQueryPlanSource::Set { .. });
        let mut products = Vec::with_capacity(seed_files.len());
        let mut selected = Vec::new();
        let mut withheld = false;
        for (index, file) in seed_files.iter().enumerate() {
            let rows = match units.published(index)? {
                Some(mut product) => {
                    // The unit's own execution moved the compile's shared
                    // semantic ledgers, and reusing it must move them the same
                    // way or the next unit would run under an allowance no
                    // whole compile would have given it.
                    self.charge_stored_selector_work(&mut product)?;
                    units.attempt.reused();
                    if !set_source {
                        selected.extend(units.sites(&product)?);
                    }
                    product.rows
                }
                None => {
                    let executed = match self.execute_selector_unit(
                        units,
                        selector,
                        query,
                        file,
                        go_method_value_specs,
                    )? {
                        SelectorUnitRun::Complete(executed) => executed,
                        // A unit that did not complete is not a partition
                        // of a complete execution, whatever it selected.
                        SelectorUnitRun::Incomplete(_) => {
                            return Err(PolicySelectorSessionError::Widen(
                                WidenReason::UnitDiagnostics,
                            ));
                        }
                    };
                    if !set_source || !executed.sites.is_empty() {
                        selected.extend(executed.sites.iter().cloned());
                    }
                    if !executed.publishable {
                        withheld = true;
                    }
                    units.publish(index, &executed);
                    executed.rows
                }
            };
            super::unit_execution::check_exhaustive_rows(&rows)
                .map_err(PolicySelectorSessionError::Widen)?;
            products.push(rows);
        }
        self.merge_sliced_selection(
            selector,
            query,
            set_source,
            products,
            selected,
            withheld,
            !go_method_value_specs.is_empty(),
        )
    }
    fn select_withheld_sliced_units(
        &mut self,
        units: &mut SelectorUnits<'_>,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
        undecided: &mut Vec<UndecidedCandidate>,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        self.selector_scans = self.selector_scans.saturating_add(1);
        self.refuse_refused_source_scope(selector, query)?;
        let seed_files = units.enumerate(query, selector.path.as_str())?;
        let set_source = matches!(query.plan.source, CodeQueryPlanSource::Set { .. });
        assert!(!set_source, "only acquisition subjects withhold units");
        let mut products = Vec::with_capacity(seed_files.len());
        let mut selected = Vec::new();
        let mut withheld = false;
        for (index, file) in seed_files.iter().enumerate() {
            let rows = match units.published(index)? {
                Some(mut product) => {
                    self.charge_stored_selector_work(&mut product)?;
                    units.attempt.reused();
                    selected.extend(units.sites(&product)?);
                    product.rows
                }
                None => {
                    let run = self.execute_selector_unit(units, selector, query, file, &[])?;
                    // A complete execution does not prove that a candidate
                    // it did not select was rejected, so the file is also
                    // classified, after the unit and under the request's
                    // own ledger, exactly as an unsliced compile is.
                    let outer = std::mem::take(&mut self.query_work);
                    let classified = self.classify_selector_candidates_in_scope(
                        query,
                        CodeQueryExecutionScope::for_seed_files(
                            std::slice::from_ref(file),
                            &units.workspace_files,
                        ),
                    );
                    let work = std::mem::replace(&mut self.query_work, outer);
                    self.query_work = self.query_work.saturating_add(work);
                    let classified = classified?.expect("a certified selector classifies");
                    // The unit's receipt and stored work hold neither the
                    // classification's reads nor its budget charges, so a
                    // reused unit would replay less than a cold compile
                    // did. The file answers this compile and is withheld.
                    let mut rows = match run {
                        SelectorUnitRun::Complete(executed) => Box::new(executed.rows),
                        SelectorUnitRun::Incomplete(rows) => rows,
                    };
                    rows.work = rows.work.saturating_add(work);
                    undecided.extend(UndecidedCandidate::of(&classified));
                    selected.extend(self.classified_sites(selector, &classified)?);
                    units.withhold();
                    withheld = true;
                    // Not exhaustive, but still this file's share of the
                    // work and rows the cumulative caps below sum.
                    products.push(*rows);
                    continue;
                }
            };
            super::unit_execution::check_exhaustive_rows(&rows)
                .map_err(PolicySelectorSessionError::Widen)?;
            products.push(rows);
        }
        self.merge_sliced_selection(
            selector, query, set_source, products, selected, withheld, false,
        )
    }

    /// Refuse a sliced selector whose scope holds a source that admission
    /// refused (#14646), exactly as `selected_sites` refuses the whole
    /// execution, which reports those files as `source_admission_refused`.
    /// The units never see the refusal: it is a workspace inventory (see
    /// `plan_refused_source_gaps`), so the coordinator refuses before keying
    /// any unit.
    fn refuse_refused_source_scope(
        &self,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
    ) -> Result<(), PolicySelectorSessionError> {
        let gaps = plan_refused_source_gaps(
            self.workspace.analyzer(),
            &query.plan,
            |_| true,
            Some(self.cancellation),
        );
        if gaps.diagnostics.is_empty() && !gaps.cancelled {
            return Ok(());
        }
        let gaps = gaps.diagnostics;
        // The whole execution observes an expired deadline before it reports
        // coverage; the refusal must not record an expired selector as a
        // finished, merely incomplete one.
        if self.cancellation.is_cancelled() {
            self.workspace.analyzer().mark_execution_dependent();
            return Err(PolicySelectorSessionError::Incomplete {
                incompleteness: None,
                reuse: ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
                completion: CodeQueryCompletion::Cancelled,
                detail: format!("selector `{}` was cancelled", selector.path),
            });
        }
        // Bounded like every selector refusal detail: whole items within the
        // report's prose limit, with exact omitted counts beyond it. The items
        // format lazily, so many refusals cost no workspace-sized string.
        struct Gap<'a>(&'a brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic);
        impl std::fmt::Debug for Gap<'_> {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(formatter, "{}: {}", self.0.code.as_str(), self.0.message)
            }
        }
        struct Gaps<'a>(&'a [brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic]);
        impl std::fmt::Display for Gaps<'_> {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                for (index, gap) in self.0.iter().enumerate() {
                    if index > 0 {
                        formatter.write_str("; ")?;
                    }
                    write!(formatter, "{:?}", Gap(gap))?;
                }
                Ok(())
            }
        }
        Err(PolicySelectorSessionError::Incomplete {
            incompleteness: gaps
                .iter()
                .flat_map(|diagnostic| diagnostic.incompleteness_inventory())
                .find(|incompleteness| incompleteness.execution_cause().is_some()),
            reuse: ReuseVerdict::Content,
            completion: brokk_bifrost_rql_api::structural::results::code_query_completion(
                false, &gaps,
            ),
            detail: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!("`{}` ({})", selector.path, Gaps(&gaps)),
                format_args!("`{}`", selector.path),
                gaps.iter().map(Gap),
            )
            .into_string(),
        })
    }

    /// Merge one sliced compile's units into the vector a whole execution
    /// would have produced, and project the sites of a set-source compile.
    #[allow(clippy::too_many_arguments)]
    fn merge_sliced_selection(
        &self,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
        set_source: bool,
        products: Vec<UnitExecutionResult>,
        selected: Vec<PolicySelectedSite>,
        withheld: bool,
        // Method-value sites are appended without unit rows, so they can push
        // the selection over the result cap even when every unit published.
        extras_may_outnumber_rows: bool,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let merged = merge_unit_rows_in_scope(
            query,
            products,
            CodeQueryExecutionScope::whole_workspace()
                .with_execution_memory_budget(self.memory_budget.clone())
                .with_depth_bound_status(false),
        );
        // Every cumulative cap the whole execution enforces, summed over the
        // units. Reaching one means the whole execution might have truncated
        // somewhere in its own order, so the merged rows are not its rows.
        // A withheld file's sites can outnumber its incomplete rows, so the
        // result cap is also checked against everything selected.
        if merged
            .reached_limit(&self.query_limits, query.limit)
            .is_some()
            || ((withheld || extras_may_outnumber_rows) && selected.len() >= query.limit)
        {
            return Err(PolicySelectorSessionError::Widen(
                WidenReason::MergedLimitReached,
            ));
        }
        if set_source {
            let evidence = merged.detailed_evidence(self.workspace.analyzer().project().root());
            let mut merged_sites = merged
                .items
                .iter()
                .zip(evidence)
                .map(|(item, evidence)| {
                    let UnitRowItemTerminal::StructuralMatch { .. } = item
                        .terminal
                        .as_ref()
                        .ok_or(PolicySelectorSessionError::Widen(
                            WidenReason::PlanCrossesSeeds,
                        ))?
                    else {
                        return Err(PolicySelectorSessionError::Widen(
                            WidenReason::PlanCrossesSeeds,
                        ));
                    };
                    let span = evidence.byte_span.ok_or_else(|| {
                        PolicySelectorSessionError::Unavailable(format!(
                            "selector `{}` produced a row without a source span",
                            selector.path
                        ))
                    })?;
                    Ok(PolicySelectedSite {
                        file: evidence.file,
                        span,
                        proof: ProofStatus::Proven,
                        completeness: if item.provenance_truncated {
                            EvidenceCompleteness::Partial(
                                "selector provenance was truncated".into(),
                            )
                        } else {
                            EvidenceCompleteness::Complete
                        },
                        result_contract: None,
                        call_shape: None,
                        call_binding: None,
                        call_span: None,
                        selected_model_record: None,
                        selected_summary_record: None,
                        modeled_member_id: None,
                        modeled_target_origin: None,
                        decorated_parameter: None,
                        runtime_keyed_read: None,
                        runtime_keyed_read_row: false,
                        runtime_keyed_read_conclusive_exclusion: false,
                        occurrence_role: None,
                        retained_incomplete_result_contract_query: false,
                        selected_source_entries: None,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            if !selected.is_empty() {
                merge_unique_selected_sites(&mut merged_sites, selected);
            }
            return Ok(merged_sites);
        }
        Ok(selected)
    }

    /// Execute only the selector RQL unit and keep its large result boxed so
    /// unoptimized (`dev`) frames do not duplicate `SelectorUnitExecution` or
    /// retain post-processing locals on the 2 MiB test-thread stack while the
    /// query recurses into resolution and SQLite.
    #[inline(never)]
    fn run_selector_unit_query(
        &self,
        units: &SelectorUnits<'_>,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
        file: &ProjectFile,
        query_limits: CodeQueryExecutionLimits,
    ) -> (
        Box<brokk_bifrost_rql_api::structural::search::unit_results::SelectorUnitExecution>,
        Option<Vec<ReadKey>>,
        std::time::Duration,
    ) {
        let artifact_leases = self.artifact_leases.snapshot();
        let (executed, reads, elapsed, _) = recompute_unit_judged(
            self.workspace.analyzer(),
            Some(self.cancellation),
            || {
                format!(
                    "policy={} partition=selector selector={:?} file={}",
                    units.policy.definition().metadata.id,
                    selector.path,
                    rel_path_string(file)
                )
            },
            || {
                let executed = Box::new(execute_code_query_selector_unit(
                    self.workspace,
                    &self.flow_state,
                    query,
                    query_limits,
                    self.root_allotment,
                    Some(self.cancellation),
                    &self.semantic_budget,
                    &self.semantic_execution_budget,
                    artifact_leases,
                    {
                        let scope = CodeQueryExecutionScope::for_seed_files(
                            std::slice::from_ref(file),
                            &units.workspace_files,
                        )
                        .with_execution_memory_budget(Arc::clone(&self.memory_budget))
                        .with_refusal_subject_limit(self.refusal_subject_limit)
                        .with_depth_bound_status(false)
                        .with_optional_shared_call_target_outcomes(
                            self.call_target_outcomes.as_ref(),
                        );
                        #[cfg(all(test, feature = "test-support"))]
                        let scope = scope
                            .with_binding_candidate_probe(self.binding_candidate_probe.clone());
                        scope
                    },
                ));
                let verdict = executed.detailed.reuse;
                (executed, verdict)
            },
        );
        (executed, reads, elapsed)
    }

    /// Run one seed file's execution of one selector, and read its sites.
    fn execute_selector_unit(
        &mut self,
        units: &SelectorUnits<'_>,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
        file: &ProjectFile,
        go_method_value_specs: &[GoBoundMethodValueSeedSpec],
    ) -> Result<SelectorUnitRun, PolicySelectorSessionError> {
        let query_limits = self.remaining_query_limits()?;
        let semantic_before = self.semantic_budget.replay_snapshot();
        let refusals_before = self.semantic_budget.refusal_count();
        let execution_before = self.semantic_execution_budget.work();
        let (executed, reads, elapsed) =
            self.run_selector_unit_query(units, selector, query, file, query_limits);
        self.finish_selector_unit(
            units,
            selector,
            query,
            file,
            go_method_value_specs,
            semantic_before,
            refusals_before,
            execution_before,
            executed,
            reads,
            elapsed,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn finish_selector_unit(
        &mut self,
        units: &SelectorUnits<'_>,
        selector: &ResolvedPolicySelector,
        query: &CodeQuery,
        file: &ProjectFile,
        go_method_value_specs: &[GoBoundMethodValueSeedSpec],
        semantic_before: brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetReplaySnapshot,
        refusals_before: usize,
        execution_before: brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionWork,
        executed: Box<
            brokk_bifrost_rql_api::structural::search::unit_results::SelectorUnitExecution,
        >,
        mut reads: Option<Vec<ReadKey>>,
        elapsed: std::time::Duration,
    ) -> Result<SelectorUnitRun, PolicySelectorSessionError> {
        units.reuse.record_recompute(elapsed);
        let mut detailed = executed.detailed;
        let mut rows = executed.unit;
        let semantic_receipt = detailed.take_semantic_receipt();
        detailed.strip_step_attribution();
        brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic::strip_step_attribution(
            &mut rows.diagnostics,
        );
        self.record_query_budget_refusals(detailed.result.diagnostics.semantic());
        self.query_work = self.query_work.saturating_add(detailed.work);
        self.execution_reuse.join_in(detailed.reuse);
        let complete = matches!(detailed.result.completion(), CodeQueryCompletion::Complete);
        let artifact_charge = self.charge_query_semantic_work_with_artifact_continuation(
            detailed.work.semantic,
            semantic_receipt,
            complete,
        )?;
        // A unit that did not complete is not a partition of a complete
        // execution, whatever it selected.
        if !complete {
            drop(detailed);
            rows.release_selector_detail_charge();
            return Ok(SelectorUnitRun::Incomplete(Box::new(rows)));
        }
        // The allocations this unit retained cannot be reproduced from a
        // stored product -- they are process-local artifacts -- so a unit that
        // retained any is used here and never published.
        let retained_artifacts = artifact_charge
            .as_ref()
            .is_some_and(|charge| !charge.is_empty());
        let set_source = matches!(query.plan.source, CodeQueryPlanSource::Set { .. });
        let (mut sites, artifact_charge) = if set_source {
            drop(detailed);
            (Vec::new(), artifact_charge)
        } else {
            self.selected_sites(
                selector,
                PolicySelectorQueryResult {
                    gap_sites: None,
                    gap_receipt: detailed.gap_receipt,
                    terminal_events_verified: false,
                    dispatch_events_verified: false,
                    result: detailed.result,
                    evidence: detailed.evidence,
                    artifact_charge,
                    retained_incomplete_result_contracts: false,
                    retained_incomplete_taint_rows: false,
                    retained_incomplete_content_gap_sites: false,
                    executed_workspace_argument_proof: false,
                    source_certifications: HashMap::new(),
                },
                &mut false,
            )?
        };
        rows.release_selector_detail_charge();
        if let Some(artifact_charge) = artifact_charge {
            let retained_before = self.artifact_leases.len();
            self.apply_artifact_charge(
                Ok(artifact_charge),
                "selector result-contract continuation",
            )?;
            self.result_contract_artifact_leases = self
                .result_contract_artifact_leases
                .saturating_add(self.artifact_leases.len().saturating_sub(retained_before));
        }
        if let Some((source, tree)) = file_passes_go_bound_method_value_prefilter(
            file,
            self.workspace.analyzer(),
            go_method_value_specs,
        ) {
            let analyzer = self.workspace.analyzer();
            let cancellation = self.cancellation;
            let policy_id = units.policy.definition().metadata.id.clone();
            let selector_path = selector.path.clone();
            let (extra_sites, extra_reads, extra_elapsed, _) = recompute_unit_judged(
                analyzer,
                Some(cancellation),
                || {
                    format!(
                        "policy={} partition=selector_go_bound_method_value selector={:?} file={}",
                        policy_id,
                        selector_path,
                        rel_path_string(file)
                    )
                },
                || {
                    (
                        self.collect_go_bound_method_value_sites_from_parsed_file(
                            file,
                            selector,
                            go_method_value_specs,
                            &source,
                            &tree,
                        ),
                        ReuseVerdict::Content,
                    )
                },
            );
            units.reuse.record_recompute(extra_elapsed);
            let extra_sites = extra_sites?;
            reads = match (reads, extra_reads) {
                (Some(mut combined), Some(extra)) => {
                    for key in extra {
                        if !combined.contains(&key) {
                            combined.push(key);
                        }
                    }
                    Some(combined)
                }
                _ => None,
            };
            merge_unique_selected_sites(&mut sites, extra_sites);
        }
        let semantic = self.semantic_budget.replay_since(&semantic_before);
        let execution_after = self.semantic_execution_budget.work();
        if self.semantic_budget.refusal_count() > refusals_before || execution_after.exhausted {
            brokk_bifrost_analysis::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=selector_boundary semantic={} execution={}",
                    file!(),
                    line!(),
                    self.semantic_budget.refusal_count() > refusals_before,
                    execution_after.exhausted
                )
            });
            reads = None;
        }
        Ok(SelectorUnitRun::Complete(Box::new(ExecutedSelectorUnit {
            reads,
            publishable: !retained_artifacts
                && !(set_source && !sites.is_empty())
                && sites.iter().all(selector_site_is_projectable),
            product: SelectorProduct {
                rows: rows.clone(),
                sites: sites.iter().map(project_selector_site).collect(),
                semantic,
                materialized_files: lane(
                    execution_after
                        .materialized_files
                        .saturating_sub(execution_before.materialized_files),
                ),
                traversal_steps: lane(
                    execution_after
                        .traversal_steps
                        .saturating_sub(execution_before.traversal_steps),
                ),
            },
            rows,
            sites,
        })))
    }

    fn collect_go_bound_method_value_sites_from_parsed_file(
        &mut self,
        file: &ProjectFile,
        selector: &ResolvedPolicySelector,
        specs: &[GoBoundMethodValueSeedSpec],
        source: &str,
        tree: &tree_sitter::Tree,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CallInvocationMode, CallableTarget, CallableTargetResolution, ProcedureKind,
        };

        let rel_path = rel_path_string(file);
        let matching_specs = specs
            .iter()
            .filter(|spec| spec.where_globs.matches(&rel_path))
            .collect::<Vec<_>>();
        if matching_specs.is_empty() {
            return Ok(Vec::new());
        }

        let workspace = self.workspace;
        let leases = self.begin_semantic_lease_window();
        let outcome = self.continue_semantic_in_window(&leases, |request| {
            workspace.materialize_program_semantics(file, request)
        })?;
        self.require_uninterrupted(&outcome, "go bound method value selector")?;
        self.require_execution_budget("go bound method value selector")?;
        if !outcome.is_complete() {
            return Err(PolicySelectorSessionError::Incomplete {
                incompleteness: None,
                reuse: ReuseVerdict::Content,
                completion: CodeQueryCompletion::Incomplete {
                    codes: vec![CodeQueryDiagnosticCode::SemanticAnalysisPartial],
                },
                detail: format!(
                    "program semantics are incomplete for {}",
                    file.abs_path().display()
                ),
            });
        }
        let artifact = outcome
            .available_value()
            .ok_or_else(|| unavailable_semantic_artifact(file))?;

        let root = tree.root_node();
        let mut sites = Vec::new();
        let mut seen_spans = HashSet::new();
        for procedure in artifact.procedures() {
            for call in procedure.call_sites() {
                if call.invocation_mode != CallInvocationMode::Ordinary || call.receiver.is_none() {
                    continue;
                }
                let Some(mapping) = procedure.source_mapping(call.source) else {
                    continue;
                };
                let span_anchor = mapping.locator.anchor().span();
                let call_span =
                    (span_anchor.start_byte() as usize)..(span_anchor.end_byte() as usize);
                if seen_spans.contains(&call_span) {
                    continue;
                }
                if go_identifier_call_expression_at_span(root, &call_span).is_none() {
                    continue;
                }
                let member_name = if let Some(selection) = call.member_selection.as_deref() {
                    Some(selection.member.as_ref())
                } else if let CallableTargetResolution::Proven(CallableTarget::Local(target_id)) =
                    &call.declared_targets
                {
                    artifact
                        .procedure(*target_id)
                        .filter(|target| target.kind() == ProcedureKind::Method)
                        .and_then(|target| {
                            let decl_mapping = target.source_mapping(target.source())?;
                            let decl_anchor = decl_mapping.locator.anchor().span();
                            let decl_span = (decl_anchor.start_byte() as usize)
                                ..(decl_anchor.end_byte() as usize);
                            go_method_declaration_name_at_span(root, source, &decl_span)
                        })
                } else {
                    None
                };
                let Some(member_name) = member_name else {
                    continue;
                };
                let arg_len = call.arguments.len();
                let Some(matched_spec) = matching_specs.iter().copied().find(|spec| {
                    spec.callee_name.matches(member_name)
                        && spec
                            .arity
                            .is_none_or(|constraint| constraint.matches(arg_len))
                }) else {
                    continue;
                };
                let call_shape = if matched_spec.emit_call_shape {
                    let argument_count = u32::try_from(arg_len).map_err(|_| {
                        PolicySelectorSessionError::Unavailable(format!(
                            "selector `{}` produced a call with too many arguments",
                            selector.path
                        ))
                    })?;
                    Some(PolicyCallShapeSelection {
                        callee_name: Some(member_name.to_owned()),
                        argument_count,
                    })
                } else {
                    None
                };
                seen_spans.insert(call_span.clone());
                sites.push(PolicySelectedSite {
                    file: file.clone(),
                    span: call_span,
                    proof: ProofStatus::Proven,
                    completeness: EvidenceCompleteness::Complete,
                    result_contract: None,
                    call_shape,
                    call_binding: None,
                    call_span: None,
                    selected_model_record: None,
                    selected_summary_record: None,
                    modeled_member_id: None,
                    modeled_target_origin: None,
                    decorated_parameter: None,
                    runtime_keyed_read: None,
                    runtime_keyed_read_row: false,
                    runtime_keyed_read_conclusive_exclusion: false,
                    occurrence_role: None,
                    retained_incomplete_result_contract_query: false,
                    selected_source_entries: None,
                });
            }
        }
        drop(outcome);
        leases.finish_scalar(sites, "go bound method value selector")
    }

    /// Charge what a reused unit's own execution took out of the shared
    /// semantic ledgers.
    ///
    /// The scalar work rather than the child charge the live path applies: a
    /// stored product carries no process-local artifact identities, so a later
    /// unit may pay a census this one already paid. That over-charges the
    /// semantic lane, which can only widen more often, never less.
    fn charge_stored_selector_work(
        &mut self,
        product: &mut SelectorProduct,
    ) -> Result<(), PolicySelectorSessionError> {
        if !super::unit_execution::unit_byte_grant_fits(
            &self.memory_budget,
            self.query_limits.max_pipeline_bytes,
            product.rows.budgeted_work.peak_tracked_bytes,
        ) {
            return Err(PolicySelectorSessionError::Widen(
                WidenReason::MergedLimitReached,
            ));
        }
        if product.rows.memory_reservation.is_none() {
            product.rows.memory_reservation = Some(
                super::unit_execution::reserve_unit_rows_with_receipt(
                    &product.rows,
                    self.memory_budget.clone(),
                )
                .map_err(PolicySelectorSessionError::Widen)?,
            );
        }
        if self
            .semantic_budget
            .replay_product(product.semantic)
            .is_err()
            || !self.semantic_execution_budget.charge_external_query_work(
                usize::try_from(product.materialized_files).unwrap_or(usize::MAX),
                usize::try_from(product.traversal_steps).unwrap_or(usize::MAX),
            )
        {
            return Err(semantic_budget_error(format!(
                "{} selectors exhausted the shared semantic materialization budget",
                self.analysis
            )));
        }
        self.record_query_budget_refusals(&product.rows.diagnostics);
        self.query_work = self.query_work.saturating_add(product.rows.work);
        Ok(())
    }

    pub(crate) fn selector_query(
        &self,
        selector: &ResolvedPolicySelector,
    ) -> Result<CodeQuery, PolicySelectorSessionError> {
        // A policy batch runs many selectors against one immutable snapshot,
        // so index reuse is guaranteed: build it on the first selector rather
        // than letting Auto's first-request deferral turn the whole batch
        // into repeated full-workspace scans.
        //
        // Endpoint selection must bind every matching site, not the interactive
        // pagination sample the selector query carries: the catalog validates
        // the authored `limit` to the shared `DEFAULT_LIMIT` of 100, which
        // truncates a corpus-scale source or sink selector before binding and
        // fails the compile closed (#1935). Raise the selection result cap to
        // the host-controlled policy bound; the structural pipeline budget
        // still governs honest truncation above it.
        let (_, query) = selector.as_query().ok_or_else(|| {
            PolicySelectorSessionError::Unavailable(format!(
                "selector `{}` has no executable query kind",
                selector.path
            ))
        })?;
        let mut query = query.clone();
        query.limit = self.max_selector_results;
        Ok(query)
    }

    /// Whether this selector selects subjects through the certified candidate
    /// inventory. A selector that is not certified keeps the ordinary
    /// whole-selector path: its candidate set is not enumerable, so it has no
    /// undecided-site product to retain.
    pub(crate) fn subject_uses_candidate_enumeration(
        &self,
        selector: &ResolvedPolicySelector,
    ) -> Result<bool, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        Ok(candidate_enumeration::WhitelistedCallSelector::check(&query).is_some())
    }

    /// Select a certified acquisition subject's sites. A certified selector
    /// also reports the candidates it could not decide, instead of failing
    /// whole. A sliced compile runs each recomputed seed file's ordinary
    /// unit, then classifies that file under the request's ledger and
    /// withholds every classified file from publication.
    pub(crate) fn select_subject_candidates(
        &mut self,
        selector: &ResolvedPolicySelector,
    ) -> Result<SubjectSelection, PolicySelectorSessionError> {
        let query = self.selector_query(selector)?;
        assert!(
            candidate_enumeration::WhitelistedCallSelector::check(&query).is_some(),
            "only a certified candidate selector classifies its subject sites"
        );
        let mut undecided = Vec::new();
        let sites = match self.units.take() {
            Some(mut units) => {
                let selected =
                    self.select_withheld_sliced_units(&mut units, selector, &query, &mut undecided);
                if let Err(PolicySelectorSessionError::Widen(reason)) = &selected {
                    units.widened(*reason);
                }
                self.units = Some(units);
                selected?
            }
            None => {
                let classified = self
                    .classify_selector_candidates(&query)?
                    .expect("a certified selector classifies");
                undecided.extend(UndecidedCandidate::of(&classified));
                self.classified_sites(selector, &classified)?
            }
        };
        Ok(SubjectSelection { sites, undecided })
    }

    /// Scoped starting subjects bypass the whole-workspace selector memo.
    /// Events and terminals may reuse the query but must still see excluded files.
    pub(crate) fn select_subject_candidates_in_scope(
        &mut self,
        selector: &ResolvedPolicySelector,
        scope: CodeQueryExecutionScope<'_>,
    ) -> Result<SubjectSelection, PolicySelectorSessionError> {
        assert!(
            self.units.is_none(),
            "scoped subjects cannot use selector units"
        );
        let query = self.selector_query(selector)?;
        let classified = self
            .classify_selector_candidates_in_scope(&query, scope)?
            .expect("only certified subject selectors support execution scope");
        Ok(SubjectSelection {
            undecided: UndecidedCandidate::of(&classified).collect(),
            sites: self.classified_sites(selector, &classified)?,
        })
    }

    /// Explicit opt-in for consumers that can carry a complete inventory
    /// proof. Ordinary selector execution does not request candidate outcomes.
    pub(crate) fn classify_selector_candidates(
        &mut self,
        query: &CodeQuery,
    ) -> Result<
        Option<candidate_enumeration::ProvenSelectorClassification>,
        PolicySelectorSessionError,
    > {
        let scope = self.execution_scope.clone();
        self.classify_selector_candidates_in_scope(query, scope)
    }

    fn classify_selector_candidates_in_scope(
        &mut self,
        query: &CodeQuery,
        scope: CodeQueryExecutionScope<'_>,
    ) -> Result<
        Option<candidate_enumeration::ProvenSelectorClassification>,
        PolicySelectorSessionError,
    > {
        use candidate_enumeration::{
            CompleteStructuralCandidateEnumeration, WhitelistedCallSelector,
        };
        let scope = scope.with_execution_memory_budget(Arc::clone(&self.memory_budget));
        let Some(selector) = WhitelistedCallSelector::check(query) else {
            return Ok(None);
        };
        let _request =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(self.workspace.analyzer());
        let _models =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::with_semantic_model_input(
                self.workspace.analyzer(),
                SemanticModelInput::capture(self.workspace.analyzer()),
            );
        // All nested scopes inherit this OuterRequest, the selected-snapshot
        // sharing point of #10979, across enumeration, batch and isolation.
        let enumeration = CompleteStructuralCandidateEnumeration::enumerate_in_scope(
            self,
            &selector,
            scope.clone(),
        )
        .map_err(|refusal| {
            use candidate_enumeration::CandidateEnumerationRefusal;
            let detail = format!("structural candidate enumeration refused: {refusal:?}");
            let completion = match refusal {
                CandidateEnumerationRefusal::Execution(error) => return error,
                // A cancelled or limited enumeration keeps that cause.
                CandidateEnumerationRefusal::Incomplete(completion) => completion,
                CandidateEnumerationRefusal::Truncated => CodeQueryCompletion::Incomplete {
                    codes: vec![CodeQueryDiagnosticCode::ResultLimitReached],
                },
                CandidateEnumerationRefusal::MissingLocation
                | CandidateEnumerationRefusal::ReadIncomplete(_) => {
                    CodeQueryCompletion::Incomplete {
                        codes: vec![CodeQueryDiagnosticCode::SemanticProviderFailed],
                    }
                }
            };
            PolicySelectorSessionError::Incomplete {
                incompleteness: None,
                completion,
                detail,
                reuse: ReuseVerdict::Content,
            }
        })?;
        enumeration
            .classify_in_scope(self, &selector, query, scope)
            .map(Some)
    }

    /// Project only proof-certified Selected rows into the ordinary binding path.
    pub(crate) fn classified_sites(
        &self,
        selector: &ResolvedPolicySelector,
        classified: &candidate_enumeration::ProvenSelectorClassification,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        let batch = &classified.batch_result_for_binding().result;
        let mut result = CodeQueryResult {
            results: Vec::new(),
            truncated: false,
            depth_bound_status: batch.depth_bound_status,
            session_subset: batch.session_subset,
            diagnostics: Vec::new().into(),
        };
        let mut evidence = Vec::new();
        for (index, _) in classified.candidates().enumerate() {
            for (item, row) in classified.selected_bindings(index) {
                let mut row = row.clone();
                row.result_index = result.results.len();
                result.results.push(item.clone());
                evidence.push(row);
            }
        }
        let (sites, charge) = self.selected_sites(
            selector,
            PolicySelectorQueryResult {
                gap_sites: None,
                gap_receipt: brokk_bifrost_rql_api::structural::results::GapReceipt::NoGap,
                terminal_events_verified: false,
                dispatch_events_verified: false,
                result,
                evidence,
                artifact_charge: None,
                retained_incomplete_result_contracts: false,
                retained_incomplete_taint_rows: false,
                retained_incomplete_content_gap_sites: false,
                executed_workspace_argument_proof: false,
                source_certifications: HashMap::new(),
            },
            &mut false,
        )?;
        assert!(charge.is_none());
        Ok(sites)
    }

    fn execute_selector_query_core(
        &mut self,
        query: &brokk_bifrost_rql_api::query::CodeQuery,
        scope: CodeQueryExecutionScope<'_>,
    ) -> Result<
        (DetailedCodeQueryResult, Option<CodeQuerySemanticReceipt>),
        PolicySelectorSessionError,
    > {
        let query_limits = self.remaining_query_limits()?;
        self.execute_selector_query_with_limits(query, scope, query_limits)
    }

    fn execute_selector_query_with_limits(
        &mut self,
        query: &CodeQuery,
        scope: CodeQueryExecutionScope<'_>,
        query_limits: CodeQueryExecutionLimits,
    ) -> Result<
        (DetailedCodeQueryResult, Option<CodeQuerySemanticReceipt>),
        PolicySelectorSessionError,
    > {
        self.execute_selector_query_with_limits_attribution(query, scope, query_limits, false)
    }

    fn execute_selector_query_with_limits_attribution(
        &mut self,
        query: &CodeQuery,
        scope: CodeQueryExecutionScope<'_>,
        query_limits: CodeQueryExecutionLimits,
        keep_attribution: bool,
    ) -> Result<
        (DetailedCodeQueryResult, Option<CodeQuerySemanticReceipt>),
        PolicySelectorSessionError,
    > {
        self.selector_scans = self.selector_scans.saturating_add(1);
        #[cfg(all(test, feature = "test-support"))]
        let scope = scope.with_binding_candidate_probe(self.binding_candidate_probe.clone());
        let artifact_leases = self.artifact_leases.snapshot();
        let mut detailed = execute_code_query_detailed_eager_index_workspace_with_semantic_receipt_and_row_family_session(
            self.workspace,
    &self.flow_state,
            query,
            query_limits,
            self.root_allotment,
            Some(self.cancellation),
            &self.semantic_budget,
            &self.semantic_execution_budget,
            artifact_leases,
            scope.clone().with_execution_memory_budget(Arc::clone(&self.memory_budget)).with_refusal_subject_limit(scope.refusal_subject_limit().or(self.refusal_subject_limit)).with_depth_bound_status(false).with_optional_shared_call_target_outcomes(self.call_target_outcomes.as_ref()),
            &mut self.row_family_session,
        );
        let semantic_receipt = detailed.take_semantic_receipt();
        if !keep_attribution {
            detailed.strip_step_attribution();
        }
        self.record_query_budget_refusals(detailed.result.diagnostics.semantic());
        self.query_work = self.query_work.saturating_add(detailed.work);
        self.execution_reuse.join_in(detailed.reuse);
        Ok((detailed, semantic_receipt))
    }

    #[cfg(test)]
    fn execute_selector_query(
        &mut self,
        query: &brokk_bifrost_rql_api::query::CodeQuery,
    ) -> Result<PolicySelectorQueryResult, PolicySelectorSessionError> {
        let scope = self.execution_scope.clone();
        let (detailed, semantic_receipt) = self.execute_selector_query_core(query, scope)?;
        self.charge_query_semantic_work(detailed.work.semantic, semantic_receipt)?;
        Ok(PolicySelectorQueryResult {
            gap_sites: None,
            gap_receipt: detailed.gap_receipt,
            terminal_events_verified: false,
            dispatch_events_verified: false,
            result: detailed.result,
            evidence: detailed.evidence,
            artifact_charge: None,
            retained_incomplete_result_contracts: false,
            retained_incomplete_taint_rows: false,
            retained_incomplete_content_gap_sites: false,
            executed_workspace_argument_proof: false,
            source_certifications: HashMap::new(),
        })
    }

    #[cfg(test)]
    fn execute_selector_query_with_artifact_continuation(
        &mut self,
        query: &brokk_bifrost_rql_api::query::CodeQuery,
    ) -> Result<PolicySelectorQueryResult, PolicySelectorSessionError> {
        let scope = self.execution_scope.clone();
        self.execute_selector_query_with_artifact_continuation_in_scope(query, scope)
    }

    fn execute_selector_query_with_artifact_continuation_in_scope(
        &mut self,
        query: &brokk_bifrost_rql_api::query::CodeQuery,
        scope: CodeQueryExecutionScope<'_>,
    ) -> Result<PolicySelectorQueryResult, PolicySelectorSessionError> {
        let (detailed, semantic_receipt) = self.execute_selector_query_core(query, scope)?;
        let retain_result_contract_subset =
            retains_independently_proven_result_contracts(&detailed.result, &detailed.evidence);
        // A kind opts in per session. The established admissions keep their own
        // behavior: a query one of them already admits is not reclassified as a
        // content-gap retention, so its rows and reasons do not move.
        let retain_content_gap = self.retain_content_gaps
            && !retain_result_contract_subset
            && !admits_existing_incomplete_call_bindings(
                &detailed.result,
                query_guarantees_declared_call_proof(&query.plan),
                query_guarantees_workspace_exact_call_proof(&query.plan),
            )
            && retains_content_gapped_sites(&detailed.result);
        let artifact_charge = self.charge_query_semantic_work_with_artifact_continuation(
            detailed.work.semantic,
            semantic_receipt,
            matches!(detailed.result.completion(), CodeQueryCompletion::Complete)
                || retain_result_contract_subset,
        )?;
        Ok(PolicySelectorQueryResult {
            gap_sites: None,
            gap_receipt: detailed.gap_receipt,
            terminal_events_verified: false,
            dispatch_events_verified: false,
            result: detailed.result,
            evidence: detailed.evidence,
            artifact_charge,
            retained_incomplete_result_contracts: retain_result_contract_subset,
            retained_incomplete_taint_rows: false,
            retained_incomplete_content_gap_sites: retain_content_gap,
            executed_workspace_argument_proof: false,
            source_certifications: HashMap::new(),
        })
    }

    /// Consume the exact language-rule authority carried by the live row.
    /// Do not rediscover candidates from the output span: it can have been
    /// projected, or merged with a different row by the query pipeline.
    fn certify_source_row(
        &mut self,
        admission: &MatchedValueSourceAdmission,
        file: &ProjectFile,
        proof: Arc<brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::SelectedPatternObservation>,
    ) -> Result<SourceRowCertification, PolicySelectorSessionError> {
        use brokk_bifrost_flow_api::dataflow::input::SemanticInputStatus;
        let views =
            match selected_source_factory(self.workspace.analyzer(), admission.scope.as_ref()) {
                Ok(views) => views,
                Err(incompleteness) => {
                    // No bound/open/funded factory never authorizes ordinary fallback.
                    return Ok(SourceRowCertification {
                        entries: Box::default(),
                        incomplete: true,
                        incompleteness: Some(incompleteness),
                    });
                }
            };
        let mut retention_error = None;
        let workspace = self.workspace;
        let continuation = self.continue_semantic(|request| {
            let (outcome, refusal) = views.admit(
                workspace,
                proof,
                // The row carries admission authority, not the materialization
                // envelope. The factory obtains the actual base status itself.
                SemanticInputStatus::Unknown,
                admission.models.clone(),
                request,
            )?;
            retention_error = refusal;
            Ok(outcome)
        })?;
        self.require_uninterrupted(
            continuation.outcome(),
            "selected source entry certification",
        )?;
        let entries = if continuation.outcome().is_complete() {
            let outcome = continuation.commit(self, "selected source entry certification")?;
            let SemanticOutcome::Complete { value, .. } = outcome else {
                unreachable!()
            };
            self.remember_artifact(
                file.clone(),
                Arc::clone(value.observation().point().procedure().artifact()),
            );
            vec![value].into_boxed_slice()
        } else {
            continuation.finish_scalar((), "selected source entry refusal")?;
            Box::default()
        };
        self.require_execution_budget("selected source entry certification")?;
        let incompleteness = entries.is_empty().then(|| {
            use brokk_bifrost_flow_api::value_flow::selected_entry::SelectedSourceEntryRetentionError;
            use brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause;
use brokk_bifrost_rql_api::structural::results::Incompleteness;
            // An untyped semantic refusal cannot prove a capacity or content cause.
            Incompleteness::Operational(match retention_error {
                Some(SelectedSourceEntryRetentionError::Capacity) => {
                    DiagnosticExecutionCause::Budget
                }
                Some(SelectedSourceEntryRetentionError::Scope(_)) | None => {
                    DiagnosticExecutionCause::Provider
                }
            })
        });
        Ok(SourceRowCertification {
            incomplete: entries.is_empty(),
            entries,
            incompleteness,
        })
    }

    fn execute_taint_selector_query(
        &mut self,
        query: &brokk_bifrost_rql_api::query::CodeQuery,
        scope: CodeQueryExecutionScope<'_>,
        source_admission: Option<&MatchedValueSourceAdmission>,
    ) -> Result<PolicySelectorQueryResult, PolicySelectorSessionError> {
        let limits = self.remaining_query_limits()?;
        let (detailed, semantic_receipt) =
            self.execute_selector_query_with_limits_attribution(query, scope, limits, true)?;
        // The query child extends the exact parent execution snapshot it saw.
        // Settle its scalar/execution charge before certification spends parent
        // work. Selected-source proof retention must also precede a new window.
        let mut artifact_charge =
            self.settle_query_semantic_work(detailed.work.semantic, semantic_receipt)?;
        let mut source_certifications = HashMap::new();
        if !matches!(
            detailed.result.completion(),
            CodeQueryCompletion::Cancelled | CodeQueryCompletion::Invalid { .. }
        ) && let Some(admission) = source_admission
        {
            if detailed.evidence.iter().any(|evidence| {
                matches!(
                    &evidence.selected_pattern_source,
                    SelectedPatternSourceEvidence::Admitted(_)
                )
            }) && let Some(charge) = artifact_charge.take()
            {
                // The original receipt owns the transported proof roots. Apply
                // it atomically before the factory opens a window against the
                // parent's current generation and retained-byte headroom.
                // This accounts actual request ownership, not completeness:
                // a later refusal leaves these owners charged until drop.
                self.apply_artifact_charge(Ok(charge), "selected source proof retention")?;
            }
            for evidence in &detailed.evidence {
                let certification = match &evidence.selected_pattern_source {
                    // Ordinary sources must keep their old binding path,
                    // including rows with no semantic artifact or provider.
                    SelectedPatternSourceEvidence::NotRequired => continue,
                    SelectedPatternSourceEvidence::Admitted(proof) => {
                        self.certify_source_row(admission, &evidence.file, Arc::clone(proof))?
                    }
                    // Retain a refusal marker even for a Complete query so
                    // selected_sites cannot fall through to ordinary binding.
                    SelectedPatternSourceEvidence::Conflict => SourceRowCertification {
                        entries: Box::default(),
                        incomplete: true,
                        incompleteness: Some(
                            brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
                        ),
                    },
                };
                source_certifications.insert(evidence.result_index, certification);
            }
        }
        // These independent producer proofs attest different event classes.
        // Neither can substitute for the other when discharging a gap.
        let dispatch_events_verified = detailed.dispatch_event_certificate.is_some();
        use brokk_bifrost_rql_api::structural::results::Incompleteness;
        let diagnostics = detailed.result.diagnostics.semantic();
        let terminal_events_verified = detailed.terminal_event_certificate.is_some()
            && diagnostics
                .iter()
                .any(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete)
            && diagnostics
                .iter()
                .filter(|d| d.impact == CodeQueryDiagnosticImpact::Incomplete)
                .all(|d| {
                    d.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected
                        && d.incompleteness_inventory()
                            .all(|cause| cause == Incompleteness::Content)
                        && d.cause_codes.is_empty()
                        && d.exhausted_roots.is_empty()
                        && !d.undecided_call_sites.lost_sites
                        && terminal_call_filter_path(&query.plan, d).is_some()
                });
        let executed_workspace_argument_proof = executed_workspace_call_argument_proof(&query.plan);
        let retain_rows = retains_taint_rows(
            &detailed.result,
            &detailed.evidence,
            TaintBindingProof {
                existing: query_call_binding_proof(&query.plan),
                executed_workspace_argument: executed_workspace_argument_proof,
            },
            &source_certifications,
        );
        let artifact_charge = artifact_charge.filter(|_| {
            matches!(detailed.result.completion(), CodeQueryCompletion::Complete) || retain_rows
        });
        Ok(PolicySelectorQueryResult {
            gap_sites: (detailed.gap_sites.total_observations() != 0)
                .then(|| Arc::new(detailed.gap_sites)),
            gap_receipt: detailed.gap_receipt,
            terminal_events_verified,
            dispatch_events_verified,
            result: detailed.result,
            evidence: detailed.evidence,
            artifact_charge,
            retained_incomplete_result_contracts: false,
            retained_incomplete_taint_rows: false,
            retained_incomplete_content_gap_sites: false,
            executed_workspace_argument_proof,
            source_certifications,
        })
    }

    fn selected_sites(
        &self,
        selector: &ResolvedPolicySelector,
        detailed: PolicySelectorQueryResult,
        discarded: &mut bool,
    ) -> Result<
        (Vec<PolicySelectedSite>, Option<SemanticArtifactLeaseCharge>),
        PolicySelectorSessionError,
    > {
        let executed_workspace_exact = selector
            .as_query()
            .is_some_and(|(_, query)| executed_workspace_exact_call_binding_plan(&query.plan));
        let result_contract_subset = detailed.retained_incomplete_result_contracts;
        let taint_subset = detailed.retained_incomplete_taint_rows;
        let content_gap_subset = detailed.retained_incomplete_content_gap_sites;
        let executed_workspace_argument_proof = detailed.executed_workspace_argument_proof;
        let declared_call = selector
            .as_query()
            .is_some_and(|(_, query)| query_guarantees_declared_call_proof(&query.plan));
        let workspace_exact_call = selector
            .as_query()
            .is_some_and(|(_, query)| query_guarantees_workspace_exact_call_proof(&query.plan));
        let query_binding_proof = selector
            .as_query()
            .and_then(|(_, query)| query_call_binding_proof(&query.plan));
        if !matches!(detailed.result.completion(), CodeQueryCompletion::Complete)
            && !admits_existing_incomplete_call_bindings(
                &detailed.result,
                declared_call,
                workspace_exact_call,
            )
            && !result_contract_subset
            && !taint_subset
            && !content_gap_subset
        {
            let diagnostics = detailed
                .result
                .diagnostics
                .semantic()
                .iter()
                .map(|diagnostic| format!("{}: {}", diagnostic.code.as_str(), diagnostic.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(PolicySelectorSessionError::Incomplete {
                incompleteness: detailed
                    .result
                    .diagnostics
                    .semantic()
                    .iter()
                    .flat_map(|diagnostic| diagnostic.incompleteness_inventory())
                    .find(|incompleteness| incompleteness.execution_cause().is_some()),
                reuse: ReuseVerdict::Content,
                completion: detailed.result.completion(),
                detail: format!("`{}` ({diagnostics})", selector.path),
            });
        }
        let retention_proof = TaintBindingProof {
            existing: query_binding_proof,
            executed_workspace_argument: executed_workspace_argument_proof,
        };
        let retention = TaintRowRetentionScope::for_result(&detailed.result);
        let dropped = std::cell::Cell::new(false);
        let selected = detailed
            .evidence
            .into_iter()
            .filter(|evidence| {
                let keep = !matches!(evidence.domain, DetailedCodeQueryDomain::File);
                if !keep { dropped.set(true); }
                keep
            })
            .filter(|evidence| {
                let certification = detailed.source_certifications.get(&evidence.result_index);
                let keep = (!taint_subset && certification.is_none()) || detailed.result.results.get(evidence.result_index).is_some_and(|item| {
                    retained_taint_row(item, evidence, retention_proof, &retention, certification).is_some()
                });
                if !keep { dropped.set(true); }
                keep
            })
            .map(|evidence| {
                let item = detailed
                    .result
                    .results
                    .get(evidence.result_index)
                    .ok_or_else(|| {
                        PolicySelectorSessionError::Unavailable(format!(
                            "selector `{}` evidence refers to an absent result row",
                            selector.path
                        ))
                    })?;
                if matches!(
                    &item.value,
                    CodeQueryResultValue::CallResultContract { value } if value.terminal
                ) {
                    // A terminal row proves that this call has no universally
                    // applicable reviewed result contract. It is not an
                    // ordinary call selection and must never fall through to
                    // indexed-result or receiver binding.
                    dropped.set(true);
                    return Ok(None);
                }
                let row_retention = retained_taint_row(item, &evidence, retention_proof, &retention, detailed.source_certifications.get(&evidence.result_index));
                let certified_workspace_row = executed_workspace_argument_proof && certified_workspace_argument_row(item, &evidence);
                let workspace_exact_call = workspace_exact_call || certified_workspace_row;
                let query_binding_proof = if certified_workspace_row { Some("resolved_workspace") } else { query_binding_proof };
                let decorated_parameter = match (
                    &item.value,
                    evidence.decorated_parameter.as_ref(),
                ) {
                    (
                        CodeQueryResultValue::DecoratedParameter { value },
                        Some(semantic),
                    ) => {
                        let parameter_port_matches = matches!(
                            &semantic.port,
                            DurablePortIdentity::Parameter { ordinal }
                                if value.parameter_ordinal == Some(*ordinal as usize)
                        );
                        let identity_matches = value.procedure_id.as_deref()
                            == Some(semantic.procedure_id.as_str())
                            && value.value_id.as_deref() == Some(semantic.value_id.as_str())
                            && value.port_id.as_deref() == Some(semantic.port_id.as_str());
                        if value.completion != "complete"
                            || value.coverage != "complete"
                            || !identity_matches
                            || !parameter_port_matches
                        {
                            return Err(PolicySelectorSessionError::Unavailable(format!(
                                "selector `{}` produced inconsistent decorated-parameter semantic evidence",
                                selector.path
                            )));
                        }
                        Some(semantic.clone().into())
                    }
                    (CodeQueryResultValue::DecoratedParameter { .. }, None) => {
                        return Err(PolicySelectorSessionError::Unavailable(format!(
                            "selector `{}` produced a decorated parameter without exact semantic evidence",
                            selector.path
                        )));
                    }
                    (_, Some(_)) => {
                        return Err(PolicySelectorSessionError::Unavailable(format!(
                            "selector `{}` attached decorated-parameter evidence to another row kind",
                            selector.path
                        )));
                    }
                    (_, None) => None,
                };
                let evidence_span = evidence.byte_span.ok_or_else(|| {
                    PolicySelectorSessionError::Unavailable(format!(
                        "selector `{}` produced a row without a source span",
                        selector.path
                    ))
                })?;
                // A receiver row has no written actual, so it names its call.
                let receiver_only_call = matches!(
                    &item.value,
                    CodeQueryResultValue::CallBinding { value }
                        if value.argument_id.is_none() && value.binding_kind == Some("receiver")
                );
                let owning_call = match &item.value {
                    CodeQueryResultValue::CallBinding { value } => Some(&value.call_byte_range),
                    CodeQueryResultValue::CallArgument { value } => Some(&value.call_byte_range),
                    CodeQueryResultValue::ExpressionSite { value } => Some(&value.call_byte_range),
                    _ => None,
                };
                let (span, call_span) = match owning_call {
                    Some(call) if receiver_only_call => (call.clone(), None),
                    Some(call) if *call != evidence_span => (evidence_span, Some(call.clone())),
                    _ => (evidence_span, None),
                };
                let (proof, completeness) = if query_binding_proof.is_some()
                    && matches!(item.value, CodeQueryResultValue::CallBinding { .. })
                {
                    (ProofStatus::Proven, EvidenceCompleteness::Complete)
                } else {
                    selected_site_quality(item)
                };
                let (proof, completeness) = if matches!(&item.value, CodeQueryResultValue::CallBinding { value } if value.possible_runtime_target) {
                    (ProofStatus::Unproven("modeled target identity is only possible".into()), EvidenceCompleteness::Partial("modeled target identity is only possible".into()))
                } else {
                    (proof, completeness)
                };
                // Only the shared predicate's AST fallback is a possible
                // endpoint. A row outside the named gap keeps its own proof;
                // the unrelated file's recovery cannot weaken that identity.
                let (proof, completeness) = if taint_subset
                    && row_retention == Some(TaintRowRetention::PossibleAst)
                {
                    (
                        ProofStatus::Unproven("selector discovery was incomplete".into()),
                        EvidenceCompleteness::Partial("selector discovery was incomplete".into()),
                    )
                } else {
                    (proof, completeness)
                };
                // A retained content-gapped query keeps a call-binding row as a
                // proven, complete site only when the row's own selector fact
                // is exact and its dispatch resolved exhaustively. The query's
                // declaration proof validates every surviving row's mapping and
                // coverage, but it does not make a doubted selector exact: the
                // query-level upgrade above would otherwise turn a row the
                // gap touched into a definite site.
                let (proof, completeness) = if content_gap_subset
                    && matches!(&item.value, CodeQueryResultValue::CallBinding { value }
                        if !content_gapped_call_binding_row_is_exact(value, executed_workspace_exact))
                {
                    (
                        ProofStatus::Unproven("selector discovery was incomplete".into()),
                        EvidenceCompleteness::Partial("selector discovery was incomplete".into()),
                    )
                } else {
                    (proof, completeness)
                };
                let result_contract = match &item.value {
                    CodeQueryResultValue::CallResultContract { value } => {
                        Some(PolicyResultContractSelection {
                            result_ordinal: value.result_ordinal.ok_or_else(|| {
                                PolicySelectorSessionError::Unavailable(format!(
                                    "selector `{}` produced a positive result-contract row without a result ordinal",
                                    selector.path
                                ))
                            })?,
                            fresh_allocation: value.fresh_allocation,
                            success_guard_coverage: value.success_guard_coverage.ok_or_else(|| {
                                PolicySelectorSessionError::Unavailable(format!(
                                    "selector `{}` produced a positive result-contract row without success-guard coverage",
                                    selector.path
                                ))
                            })?,
                            success_guard_edges: value.success_guard_edges.clone(),
                            possible_success_guard_edges: value
                                .possible_success_guard_edges
                                .clone(),
                            member_contracts: value.member_contracts.clone(),
                        })
                    }
                    _ => None,
                };
                let call_shape = match &item.value {
                    CodeQueryResultValue::CallShape { value } => Some(PolicyCallShapeSelection {
                        callee_name: value.callee_name.clone(),
                        argument_count: u32::try_from(value.argument_count).map_err(|_| {
                            PolicySelectorSessionError::Unavailable(format!(
                                "selector `{}` produced a call with too many arguments",
                                selector.path
                            ))
                        })?,
                    }),
                    _ => None,
                };
                let retained_incomplete_result_contract_query =
                    result_contract_subset && result_contract.is_some();
                let (
                    runtime_keyed_read,
                    runtime_keyed_read_row,
                    runtime_keyed_read_conclusive_exclusion,
                ) = match (
                    &item.value,
                    evidence.runtime_keyed_read.as_ref(),
                ) {
                    (
                        CodeQueryResultValue::RuntimeKeyedReadValue { .. },
                        Some(endpoint),
                    ) => (Some(endpoint.clone()), true, false),
                    (CodeQueryResultValue::RuntimeKeyedReadValue { value }, None) => {
                        (None, true, value.conclusive_exclusion)
                    }
                    (_, Some(_)) => {
                        return Err(PolicySelectorSessionError::Unavailable(format!(
                            "selector `{}` attached runtime keyed-read evidence to another row kind",
                            selector.path
                        )));
                    }
                    (_, None) => (None, false, false),
                };
                let call_binding = match &item.value {
                    CodeQueryResultValue::CallBinding { value } if value.terminal => None,
                    CodeQueryResultValue::CallBinding { .. } if receiver_only_call => None,
                    CodeQueryResultValue::CallBinding { value } => {
                        Some(PolicySelectedCallBinding {
                            row_id: value.id.clone(),
                            site_id: value.site_id.clone(),
                            site_ast_id: value.site_ast_id.clone(),
                            argument_id: value.argument_id.clone().ok_or_else(|| {
                                PolicySelectorSessionError::Unavailable(format!(
                                    "selector `{}` selected a binding without an argument identity",
                                    selector.path
                                ))
                            })?,
                            actual_index: value.actual_index.ok_or_else(|| {
                                PolicySelectorSessionError::Unavailable(format!(
                                    "selector `{}` selected a binding without an actual index",
                                    selector.path
                                ))
                            })?,
                            actual_name: value.actual_name.clone(),
                            formal_index: value.formal_index.ok_or_else(|| {
                                PolicySelectorSessionError::Unavailable(format!(
                                    "selector `{}` selected a binding without a formal index",
                                    selector.path
                                ))
                            })?,
                            formal_name: value.formal_name.clone(),
                            semantic_target_id: value.semantic_target_id.clone(),
                            model_callable_id: value.model_callable_id.clone(),
                            formal_layout_id: value.formal_layout_id.clone().ok_or_else(|| {
                                PolicySelectorSessionError::Unavailable(format!(
                                    "selector `{}` selected a binding without formal-layout identity",
                                    selector.path
                                ))
                            })?,
                            signature_id: value.signature_id.clone(),
                            model_id: value.model_id.clone(),
                            pack_id: value.pack_id.clone(),
                            requires_receiver_dispatch: selector.as_query().is_some_and(|(_, query)| {
                                query_requires_receiver_dispatch(&query.plan)
                            }),
                            selector_proof: if declared_call {
                                "declared"
                            } else if workspace_exact_call {
                                "resolved_workspace"
                            } else {
                                value.selector_proof.ok_or_else(|| {
                                    PolicySelectorSessionError::Unavailable(format!(
                                        "selector `{}` selected a binding without selector proof",
                                        selector.path
                                    ))
                                })?
                            },
                            selector_provenance: if declared_call {
                                "declared"
                            } else if workspace_exact_call {
                                "resolved_workspace"
                            } else if taint_subset && incomplete_source_call_binding(value) {
                                "incomplete_source_candidate"
                            } else {
                                value.selector_proof.ok_or_else(|| {
                                    PolicySelectorSessionError::Unavailable(format!(
                                        "selector `{}` selected a binding without selector proof",
                                        selector.path
                                    ))
                                })?
                            },
                            selector_summary_id: if query_binding_proof.is_some()
                            {
                                None
                            } else {
                                value.selector_summary_id.clone()
                            },
                            selector_summary_model_id: if query_binding_proof.is_some()
                            {
                                None
                            } else {
                                value.selector_summary_model_id.clone()
                            },
                            selector_summary_pack_id: if query_binding_proof.is_some()
                            {
                                None
                            } else {
                                value.selector_summary_pack_id.clone()
                            },
                            selector_summary_pack_digest: if query_binding_proof.is_some()
                            {
                                None
                            } else {
                                value.selector_summary_pack_digest.clone()
                            },
                        })
                    }
                    _ => None,
                };
                let (modeled_member_id, modeled_target_origin) = match &item.value {
                    CodeQueryResultValue::CallBinding { value } => {
                        (value.model_id.clone(), value.target_origin)
                    }
                    _ => (None, None),
                };
                // A source target renders directly. An unmaterialized external
                // target is accepted only with the unique callable's three exact
                // layout identities. Candidate provenance is deliberately
                // excluded, and receiver-only rows keep the record too.
                let selected_model_record = match &item.value {
                    CodeQueryResultValue::CallBinding { value } => accepted_model_record(
                        value.selector_exact,
                        value.has_source_target,
                        value.model_callable_id.is_some()
                            && value.formal_layout_id.is_some()
                            && value.signature_id.is_some(),
                        value.target_origin,
                        value.model_ambiguous.unwrap_or(true),
                        value.model_pack_digest.as_deref(),
                        value.model_record_id.as_deref(),
                    ),
                    _ => None,
                };
                // A binding that is exact only through an authored override
                // contract rests on that summary even when the flow ends at
                // the call and never traverses it. A query whose own filter
                // proves the binding does not rest on the summary.
                let selected_summary_record = match &item.value {
                    CodeQueryResultValue::CallBinding { value } => accepted_summary_record(
                        query_binding_proof.is_some(),
                        value.selector_exact,
                        value.selector_proof,
                        value.selector_summary_pack_digest.as_deref(),
                        value.selector_summary_record_id.as_deref(),
                    ),
                    _ => None,
                };
                let occurrence_role = if self.analysis == "taint" {
                    match &item.value {
                        CodeQueryResultValue::Occurrence { value } => Some(
                            OccurrenceRole::from_label(value.role)
                                .expect("occurrence rows use the registered role vocabulary"),
                        ),
                        _ => None,
                    }
                } else {
                    None
                };
                Ok(Some(PolicySelectedSite {
                    file: evidence.file,
                    span,
                    call_span,
                    proof,
                    completeness,
                    result_contract,
                    call_shape,
                    call_binding,
                    selected_model_record,
                    selected_summary_record,
                    modeled_member_id,
                    modeled_target_origin,
                    decorated_parameter,
                    runtime_keyed_read,
                    runtime_keyed_read_row,
                    runtime_keyed_read_conclusive_exclusion,
                    occurrence_role,
                    retained_incomplete_result_contract_query,
                    selected_source_entries: detailed.source_certifications.get(&evidence.result_index)
                        .map(|certification| certification.entries.clone()),
                }))
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .flatten()
            .collect();
        *discarded = dropped.get();
        Ok((selected, detailed.artifact_charge))
    }

    pub(super) fn workspace(&self) -> &'a WorkspaceAnalyzer {
        self.workspace
    }

    pub(super) fn cancellation(&self) -> &'a CancellationToken {
        self.cancellation
    }

    /// Select before enumerating executable IDs. The workspace owner replays
    /// its complete receipt on both decision fills and hits.
    pub(super) fn selected_procedure(
        &mut self,
        base: &ProcedureHandle,
    ) -> Result<ProcedureHandle, PolicySelectorSessionError> {
        let outcome = self
            .workspace
            .selected_procedure_handle(base, &mut self.semantic_request())
            .map_err(|error| PolicySelectorSessionError::Unavailable(error.to_string()))?;
        self.require_uninterrupted(&outcome, "procedure selection")?;
        match outcome {
            SemanticOutcome::Complete {
                value:
                    brokk_bifrost_analysis::analyzer::semantic::service::SelectedProcedureHandle {
                        handle: procedure,
                        ..
                    },
                ..
            } => Ok(procedure),
            _ => Err(PolicySelectorSessionError::Unavailable(format!(
                "procedure selection incomplete: {outcome:?}"
            ))),
        }
    }

    pub(super) fn semantic_request(&mut self) -> SemanticRequest<'_> {
        SemanticRequest::with_execution_budget(
            &mut self.semantic_budget,
            self.cancellation,
            &self.semantic_execution_budget,
        )
    }

    pub(super) fn begin_semantic_lease_window(&self) -> PolicySemanticLeaseWindow {
        PolicySemanticLeaseWindow::new(&self.artifact_leases)
    }

    pub(super) fn continue_semantic_in_window<T>(
        &mut self,
        leases: &PolicySemanticLeaseWindow,
        run: impl FnOnce(&mut SemanticRequest<'_>) -> Result<SemanticOutcome<T>, SemanticProviderError>,
    ) -> Result<SemanticOutcome<T>, PolicySelectorSessionError> {
        let collector = leases.collector();
        let outcome = {
            let mut request = SemanticRequest::with_execution_budget(
                &mut self.semantic_budget,
                self.cancellation,
                &self.semantic_execution_budget,
            )
            .with_artifact_collector(&collector);
            run(&mut request)
        };
        outcome.map_err(semantic_provider_session_error)
    }

    /// Run one typestate continuation operation in one bounded lease window.
    /// The caller classifies and fully decodes the primary outcome before it
    /// either commits escaping handles or discards a scalar-only result.
    pub(super) fn continue_semantic<T>(
        &mut self,
        run: impl FnOnce(&mut SemanticRequest<'_>) -> Result<SemanticOutcome<T>, SemanticProviderError>,
    ) -> Result<PolicySemanticContinuation<T>, PolicySelectorSessionError> {
        let leases = self.begin_semantic_lease_window();
        let outcome = self.continue_semantic_in_window(&leases, run)?;
        Ok(PolicySemanticContinuation { outcome, leases })
    }

    /// Classify one source call's tied semantic lowerings for a receiver port.
    ///
    /// Duplicate lowerings of one source site (for example, a `finally` body
    /// specialized per completion route) must agree on whether they publish a
    /// candidate caller-side receiver. Complete callable-reference evidence
    /// can prove a bound receiver or a receiverless function locally. When the
    /// syntax is deliberately ambiguous, only uninterrupted, exhaustive
    /// dispatch may refine it. Exact Go declarations prove their receiver
    /// shape independently of a named formal receiver binding: materialized
    /// methods carry declaration-owned procedure kinds, while external targets
    /// carry resolver-owned call shape. Other materialized targets still need
    /// complete candidate-specific call bindings. Anything less remains
    /// indeterminate and reaches the compiler's fail-closed diagnostic.
    pub(super) fn receiver_binding_applicability(
        &mut self,
        calls: &[(ProcedureHandle, CallSiteHandle)],
    ) -> Result<ReceiverBindingApplicability, PolicySelectorSessionError> {
        assert!(
            !calls.is_empty(),
            "receiver applicability requires at least one semantic call lowering"
        );
        let mut receiver_presence = calls.iter().map(|(procedure, call)| {
            procedure
                .semantics()
                .call_site(call.id())
                .expect("validated call handle resolves")
                .receiver
                .is_some()
        });
        let first = receiver_presence
            .next()
            .expect("non-empty semantic call set has one receiver state");
        if receiver_presence.any(|present| present != first) {
            return Ok(ReceiverBindingApplicability::Inconsistent);
        }
        if first
            && calls.iter().all(|(procedure, call)| {
                let row = procedure
                    .semantics()
                    .call_site(call.id())
                    .expect("validated call handle resolves");
                matches!(
                    procedure
                        .semantics()
                        .proven_caller_receiver_binding(call.id()),
                    Some(CallerReceiverBinding::Bound(receiver))
                        if Some(receiver) == row.receiver
                )
            })
        {
            return Ok(ReceiverBindingApplicability::Applicable);
        }

        if !first
            && calls.iter().all(|(procedure, call)| {
                matches!(
                    procedure
                        .semantics()
                        .proven_caller_receiver_binding(call.id()),
                    Some(CallerReceiverBinding::Absent)
                )
            })
        {
            return Ok(ReceiverBindingApplicability::ExactNonMatch);
        }

        let oracle = self.workspace.semantic_oracle_provider();
        let leases = self.begin_semantic_lease_window();
        let mut exact_receiver = first;
        let mut exact_non_match = true;
        for (procedure, call) in calls {
            let dispatch_outcome = self.continue_semantic_in_window(&leases, |request| {
                oracle.resolve_call(call, request)
            })?;
            self.require_uninterrupted(&dispatch_outcome, "receiver-port dispatch")?;
            self.require_execution_budget("receiver-port dispatch")?;
            let proven_receiver_shape = match &dispatch_outcome {
                // `Unproven` can describe evidence outside receiver shape,
                // such as an unavailable external body. It does not weaken an
                // independently complete declaration or resolver proof.
                // Unknown, unsupported, ambiguous, interrupted, and
                // budget-limited outcomes remain unusable here.
                SemanticOutcome::Complete {
                    value: dispatch, ..
                }
                | SemanticOutcome::Unproven {
                    partial: dispatch, ..
                } => dispatch.proven_receiver_shape(),
                _ => None,
            };
            if let Some(has_receiver) = proven_receiver_shape {
                // An exact receiver-shape proof does not depend on whether the
                // declaration names its receiver. Accept only the exhaustive,
                // unanimous result above: an unproven shape or conflicting
                // target set remains indeterminate.
                exact_receiver &= first && has_receiver;
                exact_non_match &= !has_receiver;
                drop(dispatch_outcome);
                continue;
            }
            let exact_dispatch = dispatch_outcome.is_complete()
                && dispatch_outcome.available_value().is_some_and(|dispatch| {
                    dispatch.coverage() == CandidateCoverage::Exhaustive
                        && !dispatch.candidates().is_empty()
                        && dispatch.boundaries().is_empty()
                        && dispatch.candidates().iter().all(|candidate| {
                            matches!(candidate.proof(), ProofStatus::Proven)
                                && matches!(
                                    candidate.completeness(),
                                    EvidenceCompleteness::Complete
                                )
                        })
                });
            if !exact_dispatch {
                exact_receiver = false;
                exact_non_match = false;
                drop(dispatch_outcome);
                continue;
            }

            let dispatch = dispatch_outcome
                .available_value()
                .expect("an exact dispatch outcome retains its result");
            for candidate in dispatch.candidates() {
                let bindings_outcome = self.continue_semantic_in_window(&leases, |request| {
                    oracle.call_bindings(call, candidate, &OracleCallContext::empty(), request)
                })?;
                self.require_uninterrupted(&bindings_outcome, "receiver-port binding")?;
                self.require_execution_budget("receiver-port binding")?;
                let exact_bindings = bindings_outcome.is_complete()
                    && bindings_outcome.available_value().is_some_and(|bindings| {
                        bindings.coverage() == CandidateCoverage::Exhaustive
                    });
                if !exact_bindings {
                    exact_receiver = false;
                    exact_non_match = false;
                    drop(bindings_outcome);
                    continue;
                }
                let bindings = bindings_outcome
                    .available_value()
                    .expect("exact call bindings retain their result");
                let receiver_bindings = bindings
                    .bindings()
                    .iter()
                    .filter_map(|binding| match binding {
                        CallBinding::Receiver { actual, .. } => Some(actual.id()),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let expected = procedure
                    .semantics()
                    .call_site(call.id())
                    .expect("validated call handle resolves")
                    .receiver;
                exact_receiver &= receiver_bindings.as_slice() == expected.as_slice();
                exact_non_match &= receiver_bindings.is_empty();
                drop(bindings_outcome);
            }
            drop(dispatch_outcome);
        }
        leases.finish_scalar(
            if exact_receiver {
                ReceiverBindingApplicability::Applicable
            } else if exact_non_match {
                ReceiverBindingApplicability::ExactNonMatch
            } else if first {
                ReceiverBindingApplicability::CandidateReceiver
            } else {
                ReceiverBindingApplicability::Indeterminate
            },
            "receiver-port classification",
        )
    }

    fn apply_artifact_charge(
        &mut self,
        charge: Result<SemanticArtifactLeaseCharge, SemanticArtifactLeaseError>,
        operation: &str,
    ) -> Result<(), PolicySelectorSessionError> {
        let charge = charge.map_err(|error| {
            semantic_budget_error(format!(
                "{operation} exhausted the shared semantic retained-artifact budget: {error}"
            ))
        })?;
        if charge.is_empty() {
            return Ok(());
        }
        self.artifact_leases
            .try_apply_charge(charge, 0)
            .map_err(|error| {
                semantic_budget_error(format!(
                    "{operation} exhausted the shared semantic retained-artifact budget: {error}"
                ))
            })
    }

    pub(super) fn execution_budget(&self) -> &SemanticExecutionBudget {
        &self.semantic_execution_budget
    }

    pub(super) fn memory_budget(&self) -> &Arc<ExecutionMemoryBudget> {
        &self.memory_budget
    }

    pub(super) fn semantic_budget_mut(&mut self) -> &mut SemanticBudget {
        &mut self.semantic_budget
    }

    pub(super) fn semantic_used(&self) -> SemanticWork {
        self.semantic_budget.used()
    }

    pub(super) fn semantic_resident_peak(&self) -> SemanticWork {
        self.resident_peak
            .component_max(self.semantic_budget.resident_peak())
    }

    pub(super) fn semantic_root_work_peak(&self) -> SemanticWork {
        self.root_work_peak
            .component_max(self.semantic_budget.root_work_peak())
    }

    pub(super) fn semantic_remaining(&self) -> SemanticWork {
        self.semantic_budget.remaining()
    }

    pub(super) fn semantic_scope_snapshot(&self) -> SemanticBudgetScopeSnapshot {
        self.semantic_budget.scope_snapshot()
    }

    pub(super) fn query_work(&self) -> CodeQueryExecutionWork {
        self.query_work
    }

    pub(super) const fn result_contract_artifact_leases(&self) -> usize {
        self.result_contract_artifact_leases
    }

    pub(super) const fn retained_incomplete_result_contract_selectors(&self) -> usize {
        self.retained_incomplete_result_contract_selectors
    }

    #[cfg(all(test, feature = "test-support"))]
    pub(super) fn binding_candidate_count_for_test(&self) -> u64 {
        self.binding_candidate_probe.count()
    }

    pub(super) const fn selector_scans(&self) -> u64 {
        self.selector_scans
    }

    pub(super) fn materialized_artifacts(&self) -> impl Iterator<Item = &Arc<SemanticArtifact>> {
        self.artifacts.values().map(|entry| &entry.artifact)
    }

    /// Retain only the structural base in the file registry. Alternate
    /// observations keep their executable arena on their endpoint handles.
    pub(super) fn remember_procedure_artifact(
        &mut self,
        file: ProjectFile,
        procedure: &ProcedureHandle,
    ) {
        if !procedure.is_candidate_alternate() {
            self.remember_artifact(file, Arc::clone(procedure.artifact()));
        }
    }

    pub(super) fn remember_artifact(&mut self, file: ProjectFile, artifact: Arc<SemanticArtifact>) {
        debug_assert!(
            artifact.candidate_evidence().is_none(),
            "a guarded arena cannot seed the file's base registry"
        );
        self.artifacts.entry(file).or_insert(MaterializedArtifact {
            artifact,
            reads: None,
            complete_key: None,
        });
    }

    /// Admit only the exact key of a charged Complete observed in this compile.
    /// A durable binding or a partial artifact can have the same read keys but
    /// has no typed outcome receipt here.
    pub(super) fn admits_rowless_complete(&self, key: &SemanticArtifactKey) -> bool {
        if self.semantic_stop_seen
            || self.semantic_budget.first_refusal().is_some()
            || self.semantic_execution_budget.work().exhausted
            || self.cancellation.is_cancelled()
        {
            return false;
        }
        let root = self.workspace.analyzer().project().root();
        let file = ProjectFile::new(root.to_path_buf(), key.path().as_path());
        let Some(entry) = self.artifacts.get(&file) else {
            return false;
        };
        let Some(complete_key) = &entry.complete_key else {
            return false;
        };
        debug_assert_eq!(entry.artifact.key(), complete_key);
        // A refused stored-IR read prevents replay of the unit, but does not
        // make a complete artifact lowered from an overlay unusable here.
        let Some(reads) = entry
            .reads
            .as_ref()
            .filter(|reads| artifact_reads_admitted(reads))
        else {
            return false;
        };
        if complete_key != key {
            return false;
        }
        replay_query_reads(self.workspace.analyzer(), reads);
        true
    }

    pub(super) fn materialize_with_artifact_continuation(
        &mut self,
        file: &ProjectFile,
    ) -> Result<Arc<SemanticArtifact>, PolicySelectorSessionError> {
        if let Some(detail) = self.known_unlowered(file) {
            return Err(PolicySelectorSessionError::FileNotLowered(detail));
        }
        let workspace = self.workspace;
        let (continuation, reads) = capture_query_reads(workspace.analyzer(), || {
            self.continue_semantic(|request| workspace.materialize_program_semantics(file, request))
        });
        let continuation =
            continuation.map_err(|error| self.remember_unlowered(file, &reads, error))?;
        self.require_uninterrupted(continuation.outcome(), "program semantics materialization")?;
        self.require_execution_budget("program semantics materialization")?;
        let Some(artifact) = continuation.outcome().available_value().cloned() else {
            let error = absent_semantic_artifact(file, &reads);
            return Err(self.remember_unlowered(file, &reads, error));
        };
        if !continuation.outcome().is_complete() {
            return Err(PolicySelectorSessionError::Incomplete {
                incompleteness: None,
                reuse: ReuseVerdict::Content,
                completion: CodeQueryCompletion::Incomplete {
                    codes: vec![CodeQueryDiagnosticCode::SemanticAnalysisPartial],
                },
                detail: format!(
                    "program semantics are incomplete for {}",
                    file.abs_path().display()
                ),
            });
        }
        let outcome = continuation.commit(self, "program semantics materialization")?;
        drop(outcome);
        assert!(
            self.artifact_leases.snapshot().contains_exact(&artifact),
            "a complete typestate materialization is leased before its handle escapes"
        );
        debug_assert!(
            artifact.candidate_evidence().is_none(),
            "materialization returns the file's base allocation"
        );
        self.artifacts.insert(
            file.clone(),
            MaterializedArtifact {
                artifact: Arc::clone(&artifact),
                reads: Some(reads),
                complete_key: None,
            },
        );
        Ok(artifact)
    }

    pub(super) fn take_artifact_leases(&mut self) -> PolicyArtifactLeases {
        {
            let snapshot = self.artifact_leases.snapshot();
            assert!(
                self.artifacts
                    .values()
                    .all(|entry| snapshot.contains_exact(&entry.artifact)),
                "typestate materialized artifacts must enter the lease ledger before handles escape"
            );
        }
        let max_retained_bytes = self.artifact_leases.max_retained_bytes();
        std::mem::replace(
            &mut self.artifact_leases,
            SemanticArtifactLeaseSet::new_with_memory_budget(
                max_retained_bytes,
                self.memory_budget.clone(),
            ),
        )
    }

    /// Why `file` has no artifact, if this session already found that out. A
    /// stopped session answers `None`, so that its caller reports the stop.
    pub(super) fn known_unlowered(&self, file: &ProjectFile) -> Option<String> {
        if self.cancellation.is_cancelled() || self.semantic_execution_budget.work().exhausted {
            return None;
        }
        let (detail, reads) = self.unlowered_files.get(file)?;
        replay_query_reads(self.workspace.analyzer(), reads);
        Some(detail.clone())
    }

    /// Record `file` when `error` says that it has no artifact.
    fn remember_unlowered(
        &mut self,
        file: &ProjectFile,
        reads: &Arc<ReadLedger>,
        error: PolicySelectorSessionError,
    ) -> PolicySelectorSessionError {
        if let PolicySelectorSessionError::FileNotLowered(detail) = &error {
            self.unlowered_files
                .insert(file.clone(), (detail.clone(), Arc::clone(reads)));
        }
        error
    }

    pub(super) fn materialize(
        &mut self,
        file: &ProjectFile,
    ) -> Result<Arc<SemanticArtifact>, PolicySelectorSessionError> {
        if let Some(entry) = self.artifacts.get(file) {
            if let Some(reads) = &entry.reads {
                replay_query_reads(self.workspace.analyzer(), reads);
            }
            return Ok(Arc::clone(&entry.artifact));
        }
        if let Some(detail) = self.known_unlowered(file) {
            return Err(PolicySelectorSessionError::FileNotLowered(detail));
        }
        let workspace = self.workspace;
        let (outcome, reads) = capture_query_reads(workspace.analyzer(), || {
            let mut request = self.semantic_request();
            workspace
                .materialize_program_semantics(file, &mut request)
                .map_err(semantic_provider_session_error)
        });
        let outcome = outcome.map_err(|error| self.remember_unlowered(file, &reads, error))?;
        self.require_uninterrupted(&outcome, "program semantics materialization")?;
        self.require_execution_budget("program semantics materialization")?;
        let complete = outcome.is_complete();
        let Some(artifact) = outcome.available_value().cloned() else {
            let error = absent_semantic_artifact(file, &reads);
            return Err(self.remember_unlowered(file, &reads, error));
        };
        debug_assert!(
            artifact.candidate_evidence().is_none(),
            "materialization returns the file's base allocation"
        );
        self.artifacts.insert(
            file.clone(),
            MaterializedArtifact {
                complete_key: complete.then(|| artifact.key().clone()),
                artifact: Arc::clone(&artifact),
                reads: Some(reads),
            },
        );
        Ok(artifact)
    }

    /// Obtain a producer-certified complete artifact for exact owner mapping.
    /// A remembered endpoint handle alone is not a complete outcome receipt.
    /// Requery the producer on such a hit, and replace it only when the fresh
    /// complete artifact has the identical key and attributed, reusable reads.
    pub(super) fn materialize_verified_complete(
        &mut self,
        file: &ProjectFile,
        budget_denied: &mut bool,
    ) -> Option<Arc<SemanticArtifact>> {
        if self.semantic_stop_seen
            || self.semantic_budget.first_refusal().is_some()
            || self.semantic_execution_budget.work().exhausted
            || self.cancellation.is_cancelled()
        {
            return None;
        }
        let had_entry = self.artifacts.contains_key(file);
        let was_exhausted = self.optional_proof_budget_exhausted();
        let remembered = match self.materialize(file) {
            Ok(artifact) => artifact,
            Err(error) => {
                *budget_denied |= optional_proof_error_is_budget(&error)
                    || (!was_exhausted && self.optional_proof_budget_exhausted());
                return None;
            }
        };
        if self.admits_rowless_complete(remembered.key()) {
            return Some(remembered);
        }
        // A newly materialized partial result is already the producer's
        // answer; a retry cannot turn it into evidence for this operation.
        if !had_entry {
            return None;
        }
        let workspace = self.workspace;
        let (outcome, reads) = capture_query_reads(workspace.analyzer(), || {
            let mut request = self.semantic_request();
            workspace.materialize_program_semantics(file, &mut request)
        });
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(_) => {
                *budget_denied |= !was_exhausted && self.optional_proof_budget_exhausted();
                return None;
            }
        };
        if matches!(&outcome, SemanticOutcome::ExceededBudget { .. }) {
            *budget_denied = true;
            return None;
        }
        self.require_uninterrupted(&outcome, "verified call-owner materialization")
            .ok()?;
        if self
            .require_execution_budget("verified call-owner materialization")
            .is_err()
        {
            *budget_denied |= !was_exhausted && self.optional_proof_budget_exhausted();
            return None;
        }
        if !outcome.is_complete() || !artifact_reads_admitted(&reads) {
            return None;
        }
        let verified = outcome.available_value()?.clone();
        if verified.key() != remembered.key() || verified.candidate_evidence().is_some() {
            return None;
        }
        self.artifacts.insert(
            file.clone(),
            MaterializedArtifact {
                complete_key: Some(verified.key().clone()),
                artifact: Arc::clone(&verified),
                reads: Some(reads),
            },
        );
        self.admits_rowless_complete(verified.key())
            .then_some(verified)
    }

    pub(super) fn require_execution_budget(
        &self,
        operation: &str,
    ) -> Result<(), PolicySelectorSessionError> {
        semantic_execution_budget_failure(&self.semantic_execution_budget, operation)
            .map_or(Ok(()), |detail| {
                Err(semantic_execution_budget_error(detail))
            })
    }

    pub(super) fn require_uninterrupted<T>(
        &self,
        outcome: &brokk_bifrost_analysis::analyzer::semantic::SemanticOutcome<T>,
        operation: &str,
    ) -> Result<(), PolicySelectorSessionError> {
        if self.semantic_execution_budget.work().exhausted {
            let reuse =
                brokk_bifrost_core::analyzer::carried_context::record_owned_budget_refusal();
            self.workspace.analyzer().join_reuse_verdict(reuse);
        }
        semantic_outcome_failure(outcome, operation).map_or(Ok(()), |(completion, detail)| {
            Err(PolicySelectorSessionError::Incomplete {
                incompleteness: None,
                completion,
                detail,
                reuse: ReuseVerdict::Content,
            })
        })
    }

    fn record_query_budget_refusals(
        &mut self,
        diagnostics: &[brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic],
    ) {
        for diagnostic in diagnostics {
            self.budget_refusals.extend(
                diagnostic
                    .exhausted_roots
                    .iter()
                    .filter(|root| root.is_budget_refusal())
                    .map(|root| root.lane.clone()),
            );
            if diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached {
                self.budget_refusals
                    .push("policy/selector_results".to_string());
            }
        }
        self.budget_refusals.sort();
        self.budget_refusals.dedup();
    }

    pub(super) fn work_report(&self, analysis: &str) -> PolicyWorkReport {
        // Report retired regions' work plus the live region's, so per-region
        // budget resets do not hide the compile's cumulative semantic cost.
        let semantic = self.semantic_budget.used();
        let execution = self.semantic_execution_budget.work();
        let semantic_peaks = self.semantic_peaks();
        let (row_work_peak, retained_work_peak, _) = self.region_peaks(semantic);
        let mut metrics: Vec<PolicyWorkMetric> = [
            (
                "semantic_materialized_files",
                PolicyWorkUnit::Count,
                self.retired_materialized_files
                    .saturating_add(execution.materialized_files),
            ),
            (
                "semantic_traversal_steps",
                PolicyWorkUnit::Count,
                self.retired_traversal_steps
                    .saturating_add(execution.traversal_steps),
            ),
            (
                brokk_bifrost_policy_api::SEMANTIC_SOURCE_BYTES,
                PolicyWorkUnit::Bytes,
                self.retired_source_bytes
                    .saturating_add(self.semantic_budget.performed().source_bytes),
            ),
            (
                "semantic_program_points",
                PolicyWorkUnit::Rows,
                self.retired_program_points
                    .saturating_add(semantic.program_points),
            ),
            // Each selector entry's subject scan is granted the whole-workspace
            // scan allowance, so this count is the multiplier on that allowance
            // the compile spent.  Reporting it keeps the compile's total scan
            // cost auditable instead of implicit in the entry list.
            (
                "selector_scans",
                PolicyWorkUnit::Count,
                usize::try_from(self.selector_scans).unwrap_or(usize::MAX),
            ),
            // Preserve the historical work-counter high-water marks across
            // regions. Resident refunds do not reduce these counters. The new
            // metrics below report residency; cache grants use semantic_peaks.
            (
                "semantic_peak_row_dimension",
                PolicyWorkUnit::Rows,
                self.work_peak_row_dimension.max(row_work_peak),
            ),
            (
                "semantic_peak_retained_bytes",
                PolicyWorkUnit::Bytes,
                self.work_peak_retained_bytes.max(retained_work_peak),
            ),
            (
                "semantic_resident_peak_nested_entries",
                PolicyWorkUnit::Rows,
                self.resident_peak
                    .nested_entries
                    .max(self.semantic_budget.resident_peak().nested_entries),
            ),
            (
                "semantic_resident_peak_retained_bytes",
                PolicyWorkUnit::Bytes,
                self.resident_peak
                    .owned_text_bytes
                    .max(self.semantic_budget.resident_peak().owned_text_bytes),
            ),
            (
                "semantic_peak_traversal_steps",
                PolicyWorkUnit::Count,
                semantic_peaks.traversal_steps,
            ),
            // The next three were once reported only when their counters had
            // moved, so a compile that materialized no value-flow snapshot
            // (#2284), saw no artifact-cache handle reuse (#2289), or took no
            // result-contract lease was not given a permanent zero. That
            // reasoning is reversed here, because the name set is not free.
            // Retention accounting sums metric name capacities
            // (`PolicyWorkReport::retained_size` feeds `PolicyRun`'s), and the
            // evaluator's retention search decides how many findings a run
            // keeps from that size. A name set that depends on the run's data
            // therefore makes the *retained finding set* depend on it. The
            // incremental/full equivalence contract requires byte-identical
            // reports, so the name set must be a function of the policy family
            // and the `analysis` label alone. #2659 already
            // settled that a permanent zero is the honest signal -- it says
            // the compile did none of this work, not that nothing was measured.
            (
                "semantic_snapshot_materializations",
                PolicyWorkUnit::Count,
                usize::try_from(self.semantic_snapshot_materializations).unwrap_or(usize::MAX),
            ),
            (
                "semantic_handle_identity_reuses",
                PolicyWorkUnit::Count,
                usize::try_from(self.semantic_handle_identity_reuses).unwrap_or(usize::MAX),
            ),
            (
                "semantic_result_contract_artifact_leases",
                PolicyWorkUnit::Count,
                self.result_contract_artifact_leases,
            ),
        ]
        .into_iter()
        .filter_map(|(name, unit, value)| {
            PolicyWorkMetric::try_new(
                format!("{analysis}.{name}"),
                unit,
                u64::try_from(value).unwrap_or(u64::MAX),
            )
            .ok()
        })
        .collect();
        let resident = self
            .resident_peak
            .component_max(self.semantic_budget.resident_peak());
        let root_work = self
            .root_work_peak
            .component_max(self.semantic_budget.root_work_peak());
        super::finding::append_semantic_budget_metrics(
            &mut metrics,
            analysis,
            self.retired_semantic.conservative_add(semantic),
            resident,
            root_work,
        );
        let mut work = PolicyWorkReport::try_new(
            self.query_work.scanned_files,
            self.query_work.scanned_source_bytes,
            self.query_work.fact_nodes,
            self.query_work.pipeline_rows,
            self.query_work.examined_references,
            0,
            0,
            0,
            metrics,
        )
        .unwrap_or_default()
        .with_budget_refusals(&self.budget_refusals);
        if let Some(refusal) = self.semantic_budget.first_refusal() {
            work.record_budget_refusal(&format!(
                "semantic/{}",
                refusal.exceeded.dimension().label()
            ));
        }
        if self.semantic_execution_budget.work().exhausted {
            work.record_budget_refusal("semantic/materialized_files");
        }
        work
    }

    pub(super) fn semantic_peaks(&self) -> PolicySemanticPeaks {
        let (row_dimension, retained_bytes, traversal_steps) = self.live_region_peaks();
        PolicySemanticPeaks {
            row_dimension: self.peak_row_dimension.max(row_dimension),
            retained_bytes: self.peak_retained_bytes.max(retained_bytes),
            traversal_steps: self.peak_traversal_steps.max(traversal_steps),
        }
    }

    /// The current region's charge against each per-region lane, as
    /// `(largest row dimension, retained bytes, traversal steps)`.
    ///
    /// This calibrates `PolicyBudget`'s row lane, and that lane is one
    /// uniform `max_rows_per_dimension` granted to every row dimension, so
    /// the charge it must exceed is the largest single dimension's, not any
    /// one dimension's on its own. Queries inside the region are now capped
    /// per dimension from this budget's own remainders (#2523), but what is
    /// being calibrated here is still the uniform grant those remainders
    /// start from.
    fn live_region_peaks(&self) -> (usize, usize, usize) {
        let peak = self
            .semantic_budget
            .resident_peak()
            .component_max(self.semantic_budget.root_work_peak());
        self.region_peaks(peak)
    }

    fn region_peaks(&self, used: SemanticWork) -> (usize, usize, usize) {
        let row_peak = CodeQuerySemanticRowLimits::ROW_DIMENSIONS
            .into_iter()
            .map(|dimension| used.get(dimension))
            .max()
            .unwrap_or(0);
        (
            row_peak,
            used.owned_text_bytes
                .max(self.live_selector_retained_peak)
                .max(self.artifact_leases.retained_bytes()),
            self.semantic_execution_budget.work().traversal_steps,
        )
    }

    /// What one more selector query may spend, taken from this session's own
    /// shared ledger.
    ///
    /// The row lanes are published per dimension rather than collapsed. They
    /// deplete at wildly different rates -- `nested_entries` is a census of
    /// every artifact's nested collections and also the dispatch walk's
    /// exploration lane, while `procedures` counts one row per procedure --
    /// so one whole-workspace bind can legitimately spend most of the first
    /// while barely touching the second. Reporting the minimum of the
    /// remainders as a uniform cap made every later query in the session run
    /// against the most depleted lane: on google/gson, reference policy B's
    /// second bind published verdicts for 6 of its 98 marked procedures
    /// before it stopped (#2523). Each dimension now carries its own
    /// remainder, so a drained lane bounds itself and nothing else.
    ///
    /// The uniform scalar stays populated with the minimum. It is not read
    /// while the table is present, and the minimum is the value that cannot
    /// overrun any lane if some later consumer reads it alone.
    fn remaining_query_limits(
        &self,
    ) -> Result<CodeQueryExecutionLimits, PolicySelectorSessionError> {
        let semantic_remaining = self.semantic_budget.remaining();
        let semantic = CodeQuerySemanticLimits {
            max_materialized_files: self
                .semantic_execution_budget
                .remaining_materialized_files(),
            max_source_bytes: semantic_remaining.source_bytes,
            max_rows_per_dimension: CodeQuerySemanticRowLimits::ROW_DIMENSIONS
                .into_iter()
                .map(|dimension| semantic_remaining.get(dimension))
                .min()
                .unwrap_or(0),
            // This is a physical live-window cap, not an additive ledger
            // remainder. Sequential selectors release their windows, so each
            // receives the region's full cap; the forked provider budget is
            // independently bounded by `semantic_remaining.owned_text_bytes`.
            max_retained_bytes: self.query_limits.semantic.max_retained_bytes,

            rows_per_dimension: Some(CodeQuerySemanticRowLimits::from_rows(|dimension| {
                semantic_remaining.get(dimension)
            })),
        };
        // The structural scan lanes are granted per selector entry, not shared
        // across the compile.  `PolicyBudget::scaled_for_workspace` sizes them to
        // one whole-workspace subject scan because that is what one selector
        // costs: Theta(workspace facts) (#1771).  Deducting each entry's scan
        // from the next entry's allowance therefore divides one whole-workspace
        // allowance across every source and sink a policy declares, so the
        // first entries consume it and the rest cannot run at all.  On OWASP
        // BenchmarkJava (2766 files, 11.5MB; scaled lane 5532 files, 23.1MB)
        // the third of the taint policy's nine selector entries was left 639
        // files and 2.57MB, exhausted mid-scan, and every category abstained
        // (#1935).  Each entry now gets the whole-workspace allowance; the
        // compile total stays bounded because `select` runs exactly once per
        // declared entry and the policy schema bounds those sets (`:entries`
        // is `SET_256` for sources and for sinks, and the registry bounds
        // match-directory endpoints at `MAX_REGISTERED_ENDPOINTS`).  The
        // `selector_scans` metric reports the multiplier this compile actually
        // used, so the total cost stays auditable rather than implicit.
        //
        // `max_pipeline_rows` follows workspace volume (#6420), but bounds
        // one query's materialized rows. It is not shared across entries;
        // retention remains per-query by construction.
        Ok(CodeQueryExecutionLimits {
            receiver_budget: self.query_limits.receiver_budget,
            max_scanned_files: self.query_limits.max_scanned_files,
            max_scanned_source_bytes: self.query_limits.max_scanned_source_bytes,
            max_fact_nodes: self.query_limits.max_fact_nodes,
            max_call_answers: self.query_limits.max_call_answers,
            max_call_scanned_files: self.query_limits.max_call_scanned_files,
            max_call_scanned_source_bytes: self.query_limits.max_call_scanned_source_bytes,
            max_pipeline_rows: self.query_limits.max_pipeline_rows,
            max_pipeline_bytes: self.query_limits.max_pipeline_bytes,
            max_rendered_output_bytes: None,
            semantic,
            typestate: self.query_limits.typestate,
            value_flow: self.query_limits.value_flow,
            taint: self.query_limits.taint,
        })
    }

    fn charge_query_semantic_work(
        &mut self,
        work: CodeQuerySemanticWork,
        receipt: Option<CodeQuerySemanticReceipt>,
    ) -> Result<(), PolicySelectorSessionError> {
        self.charge_query_semantic_work_with_artifact_continuation(work, receipt, false)?;
        Ok(())
    }

    fn charge_query_semantic_work_with_artifact_continuation(
        &mut self,
        work: CodeQuerySemanticWork,
        receipt: Option<CodeQuerySemanticReceipt>,
        completed: bool,
    ) -> Result<Option<SemanticArtifactLeaseCharge>, PolicySelectorSessionError> {
        Ok(self
            .settle_query_semantic_work(work, receipt)?
            .filter(|_| completed))
    }

    /// Apply the query's scalar/execution receipt once, retaining its bounded
    /// artifact charge until the consumer decides whether rows may escape.
    fn settle_query_semantic_work(
        &mut self,
        work: CodeQuerySemanticWork,
        receipt: Option<CodeQuerySemanticReceipt>,
    ) -> Result<Option<SemanticArtifactLeaseCharge>, PolicySelectorSessionError> {
        let semantic_work = self.selector_semantic_work(work);
        let Some(receipt) = receipt else {
            assert_eq!(
                work,
                CodeQuerySemanticWork::default(),
                "a selector that performs semantic work must return its one-shot charge",
            );
            return Ok(None);
        };
        let (semantic_charge, execution_before, execution_charge, artifact_charge) =
            receipt.into_parts();
        self.apply_query_charge(
            semantic_work,
            semantic_charge,
            execution_before,
            execution_charge,
        )?;
        Ok(Some(artifact_charge))
    }

    fn selector_semantic_work(&mut self, work: CodeQuerySemanticWork) -> SemanticWork {
        let usize_work = |value| usize::try_from(value).unwrap_or(usize::MAX);
        self.live_selector_retained_peak = self
            .live_selector_retained_peak
            .max(usize_work(work.retained_bytes));
        SemanticWork {
            source_bytes: usize_work(work.source_bytes),
            procedures: usize_work(work.procedures),
            blocks: usize_work(work.blocks),
            program_points: usize_work(work.program_points),
            values: usize_work(work.values),
            allocations: usize_work(work.allocations),
            call_sites: usize_work(work.call_sites),
            memory_locations: usize_work(work.memory_locations),
            captures: usize_work(work.captures),
            source_mappings: usize_work(work.source_mappings),
            evidence: usize_work(work.evidence),
            gaps: usize_work(work.gaps),
            events: usize_work(work.events),
            control_edges: usize_work(work.control_edges),
            nested_entries: usize_work(work.nested_entries),
            // CodeQuery reports a per-query live high-water mark here, not
            // additive semantic work. The child charge below carries the
            // provider's exact additive owned-text work.
            owned_text_bytes: 0,
        }
    }

    fn apply_query_charge(
        &mut self,
        semantic_work: SemanticWork,
        semantic_charge: brokk_bifrost_analysis::analyzer::semantic::SemanticBudgetCharge,
        execution_before: brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudgetSnapshot,
        execution_charge: brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudgetCharge,
    ) -> Result<(), PolicySelectorSessionError> {
        if self
            .semantic_budget
            .check_child_charge(semantic_work, &semantic_charge)
            .is_err()
        {
            return Err(semantic_budget_error(format!(
                "{} selectors exhausted the shared semantic materialization budget",
                self.analysis
            )));
        }
        if !self
            .semantic_execution_budget
            .can_replay_charge(&execution_before, &execution_charge)
        {
            return Err(semantic_execution_budget_error(format!(
                "{} selectors exhausted the shared semantic materialization budget",
                self.analysis
            )));
        }
        assert!(
            self.semantic_execution_budget
                .replay_charge(&execution_before, &execution_charge),
            "the preflighted selector execution child extends the exclusively borrowed parent"
        );
        self.semantic_budget
            .apply_child_charge(semantic_work, semantic_charge)
            .expect("semantic charge was preflighted against an exclusively borrowed ledger");
        Ok(())
    }
}

/// An acquisition subject's selection: the sites to bind, and the candidates
/// whose selection could not be decided.
pub(super) struct SubjectSelection {
    pub(super) sites: Vec<PolicySelectedSite>,
    pub(super) undecided: Vec<UndecidedCandidate>,
}

pub(super) struct UndecidedCandidate {
    pub(super) file: ProjectFile,
    pub(super) span: ByteRange<usize>,
    pub(super) reasons: Vec<candidate_enumeration::CandidateReason>,
}

impl UndecidedCandidate {
    fn of(
        classified: &candidate_enumeration::ProvenSelectorClassification,
    ) -> impl Iterator<Item = Self> + '_ {
        classified
            .candidates()
            .filter_map(|(candidate, outcome)| match outcome {
                candidate_enumeration::CandidateOutcome::Undecided { reasons } => Some(Self {
                    file: candidate.file.clone(),
                    span: candidate.span.clone(),
                    reasons: reasons.clone(),
                }),
                _ => None,
            })
    }
}

/// A seed file's selector execution: complete, or the rows of one that was not.
enum SelectorUnitRun {
    Complete(Box<ExecutedSelectorUnit>),
    Incomplete(Box<UnitExecutionResult>),
}

/// One recomputed selector unit, both as the compile consumes it and as the
/// store would keep it.
struct ExecutedSelectorUnit {
    rows: UnitExecutionResult,
    sites: Vec<PolicySelectedSite>,
    product: SelectorProduct,
    /// The reads that licence publishing this unit, absent when the ledger
    /// could not name every read the execution made.
    reads: Option<Vec<ReadKey>>,
    publishable: bool,
}

/// Whether a selected site is one a stored product can name.
///
/// A site whose selection carries result-contract, call-shape, call-binding or
/// decorated-parameter evidence is derived from semantic identities the
/// product does not project, so the unit that produced it is used by this
/// compile and never published. Publishability is per unit: the units around
/// it are still independent partitions and stay reusable.
fn selector_site_is_projectable(site: &PolicySelectedSite) -> bool {
    site.result_contract.is_none()
        && site.call_shape.is_none()
        && site.call_binding.is_none()
        && site.call_span.is_none()
        && site.decorated_parameter.is_none()
        && !site.runtime_keyed_read_row
        && site.runtime_keyed_read.is_none()
        && !site.runtime_keyed_read_conclusive_exclusion
        && site.occurrence_role != Some(OccurrenceRole::Binder)
        && !site.retained_incomplete_result_contract_query
}

fn project_selector_site(site: &PolicySelectedSite) -> SelectorProductSite {
    SelectorProductSite {
        rel_path: Box::from(rel_path_string(&site.file).as_str()),
        start: site.span.start,
        end: site.span.end,
        unproven: match &site.proof {
            ProofStatus::Proven => None,
            ProofStatus::Unproven(reason) => Some(reason.clone()),
        },
        partial: match &site.completeness {
            EvidenceCompleteness::Complete => None,
            EvidenceCompleteness::Partial(reason) => Some(reason.clone()),
        },
    }
}

/// Exhaustiveness is checked on the product rather than on how it was
/// obtained: a unit that truncated or raised a diagnostic is not a partition
/// of a whole execution, whichever run computed it.
fn lane(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

#[derive(Clone)]
struct GoBoundMethodValueSeedSpec {
    callee_name: brokk_bifrost_rql_api::query::StringPredicate,
    arity: Option<brokk_bifrost_rql_api::query::ArityConstraint>,
    where_globs: brokk_bifrost_rql_api::query::QueryPathScope,
    emit_call_shape: bool,
}

impl GoBoundMethodValueSeedSpec {
    fn from_query(query: &CodeQuery) -> Vec<Self> {
        use brokk_bifrost_rql_api::query::SetOperator;

        let outer_call_shape = match query.plan.steps.as_slice() {
            [] => false,
            [QueryStep::CallShape] => true,
            _ => return Vec::new(),
        };
        let mut specs = Vec::new();
        let mut stack = vec![(&query.plan, outer_call_shape)];
        while let Some((plan, inherited_call_shape)) = stack.pop() {
            let branch_call_shape = match plan.steps.as_slice() {
                [] => inherited_call_shape,
                [QueryStep::CallShape] => true,
                _ => continue,
            };
            match &plan.source {
                CodeQueryPlanSource::Seed(seed) => {
                    if let Some(spec) = Self::from_seed(seed, branch_call_shape) {
                        specs.push(spec);
                    }
                }
                CodeQueryPlanSource::Set {
                    op: SetOperator::Union,
                    branches,
                } => {
                    for branch in branches.iter().rev() {
                        stack.push((branch, branch_call_shape));
                    }
                }
                _ => {}
            }
        }
        specs
    }

    fn from_seed(
        seed: &brokk_bifrost_rql_api::query::CodeQuerySeed,
        emit_call_shape: bool,
    ) -> Option<Self> {
        use brokk_bifrost_core::analyzer::Language;
        use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;

        if !seed.languages.is_empty() && !seed.languages.contains(&Language::Go) {
            return None;
        }
        if seed.inside_decl.is_some()
            || seed.inside_iteration.is_some()
            || seed.not_inside.is_some()
        {
            return None;
        }
        if let Some(inside) = &seed.inside
            && !pattern_is_unconstrained_callable(inside)
        {
            return None;
        }

        let brokk_bifrost_rql_api::query::Pattern {
            kinds,
            not_kinds,
            name: None,
            text: None,
            comment_block_text: None,
            boolean_value: None,
            is_async: None,
            unsafe_context: None,
            modifier: None,
            type_kind: None,
            string_value: None,
            language_rule: None,
            body_state: None,
            body_owner: None,
            parenthesized: None,
            integer_value: None,
            duplicate_key: None,
            integer_has_any_bits: None,
            integer_has_all_bits: None,
            integer_has_no_bits: None,
            assignment_target_kind: None,
            assignment_value_kind: None,
            assignment_target_unstarred_count: None,
            assignment_value_unstarred_count: None,
            assignment_target_starred: None,
            assignment_value_starred: None,
            assignment_unstarred_count_mismatch: None,
            index: None,
            arity,
            count: None,
            visibility,
            parameter_type: None,
            capture: _,
            has: None,
            each: None,
            argument_modes,
            local_value: None,
            not_has: None,
            not: None,
            all,
            any,
            type_operand: None,
            operand: None,
            consequence: None,
            alternative: None,
            body: None,
            label: None,
            binding: None,
            initializer_of: None,
            block: None,
            indices,
            dimensions,
            parameters,
            members,
            callee: Some(callee_pattern),
            receiver: None,
            args,
            kwargs,
            left: None,
            right: None,
            operator: None,
            module: None,
            decorators,
            object: None,
            field: None,
            iterable: None,
            elements,
            tag: None,
            attributes,
            children,
            parts,
            value: None,
            key: None,
            test: None,
            type_arguments,
            qualifying_type: None,
        } = &seed.root
        else {
            return None;
        };

        if kinds.as_slice() != [NormalizedKind::Call]
            || !not_kinds.is_empty()
            || !visibility.is_empty()
            || !argument_modes.is_empty()
            || !all.is_empty()
            || !any.is_empty()
            || !indices.is_empty()
            || !dimensions.is_empty()
            || !parameters.is_empty()
            || !members.is_empty()
            || !args.is_empty()
            || !kwargs.is_empty()
            || !decorators.is_empty()
            || !elements.is_empty()
            || !attributes.is_empty()
            || !children.is_empty()
            || !parts.is_empty()
            || !type_arguments.is_empty()
        {
            return None;
        }

        let callee_name = pattern_callee_name_only(callee_pattern)?;
        Some(Self {
            callee_name: callee_name.clone(),
            arity: *arity,
            where_globs: seed.where_globs.clone(),
            emit_call_shape,
        })
    }
}

fn pattern_is_unconstrained_callable(pattern: &brokk_bifrost_rql_api::query::Pattern) -> bool {
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;

    let brokk_bifrost_rql_api::query::Pattern {
        kinds,
        not_kinds,
        name: None,
        text: None,
        comment_block_text: None,
        boolean_value: None,
        is_async: None,
        unsafe_context: None,
        modifier: None,
        type_kind: None,
        string_value: None,
        language_rule: None,
        body_state: None,
        body_owner: None,
        parenthesized: None,
        integer_value: None,
        duplicate_key: None,
        integer_has_any_bits: None,
        integer_has_all_bits: None,
        integer_has_no_bits: None,
        assignment_target_kind: None,
        assignment_value_kind: None,
        assignment_target_unstarred_count: None,
        assignment_value_unstarred_count: None,
        assignment_target_starred: None,
        assignment_value_starred: None,
        assignment_unstarred_count_mismatch: None,
        index: None,
        arity: None,
        count: None,
        visibility,
        parameter_type: None,
        capture: _,
        has: None,
        each: None,
        argument_modes,
        local_value: None,
        not_has: None,
        not: None,
        all,
        any,
        type_operand: None,
        operand: None,
        consequence: None,
        alternative: None,
        body: None,
        label: None,
        binding: None,
        initializer_of: None,
        block: None,
        indices,
        dimensions,
        parameters,
        members,
        callee: None,
        receiver: None,
        args,
        kwargs,
        left: None,
        right: None,
        operator: None,
        module: None,
        decorators,
        object: None,
        field: None,
        iterable: None,
        elements,
        tag: None,
        attributes,
        children,
        parts,
        value: None,
        key: None,
        test: None,
        type_arguments,
        qualifying_type: None,
    } = pattern
    else {
        return false;
    };

    kinds.as_slice() == [NormalizedKind::Callable]
        && not_kinds.is_empty()
        && visibility.is_empty()
        && argument_modes.is_empty()
        && all.is_empty()
        && any.is_empty()
        && indices.is_empty()
        && dimensions.is_empty()
        && parameters.is_empty()
        && members.is_empty()
        && args.is_empty()
        && kwargs.is_empty()
        && decorators.is_empty()
        && elements.is_empty()
        && attributes.is_empty()
        && children.is_empty()
        && parts.is_empty()
        && type_arguments.is_empty()
}

fn pattern_callee_name_only(
    pattern: &brokk_bifrost_rql_api::query::Pattern,
) -> Option<&brokk_bifrost_rql_api::query::StringPredicate> {
    use brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind;

    let brokk_bifrost_rql_api::query::Pattern {
        kinds,
        not_kinds,
        name: Some(callee_name),
        text: None,
        comment_block_text: None,
        boolean_value: None,
        is_async: None,
        unsafe_context: None,
        modifier: None,
        type_kind: None,
        string_value: None,
        language_rule: None,
        body_state: None,
        body_owner: None,
        parenthesized: None,
        integer_value: None,
        duplicate_key: None,
        integer_has_any_bits: None,
        integer_has_all_bits: None,
        integer_has_no_bits: None,
        assignment_target_kind: None,
        assignment_value_kind: None,
        assignment_target_unstarred_count: None,
        assignment_value_unstarred_count: None,
        assignment_target_starred: None,
        assignment_value_starred: None,
        assignment_unstarred_count_mismatch: None,
        index: None,
        arity: None,
        count: None,
        visibility,
        parameter_type: None,
        capture: _,
        has: None,
        each: None,
        argument_modes,
        local_value: None,
        not_has: None,
        not: None,
        all,
        any,
        type_operand: None,
        operand: None,
        consequence: None,
        alternative: None,
        body: None,
        label: None,
        binding: None,
        initializer_of: None,
        block: None,
        indices,
        dimensions,
        parameters,
        members,
        callee: None,
        receiver: None,
        args,
        kwargs,
        left: None,
        right: None,
        operator: None,
        module: None,
        decorators,
        object: None,
        field: None,
        iterable: None,
        elements,
        tag: None,
        attributes,
        children,
        parts,
        value: None,
        key: None,
        test: None,
        type_arguments,
        qualifying_type: None,
    } = pattern
    else {
        return None;
    };

    let allowed_kinds = kinds.is_empty() || kinds.as_slice() == [NormalizedKind::Identifier];
    if !allowed_kinds
        || !not_kinds.is_empty()
        || !visibility.is_empty()
        || !argument_modes.is_empty()
        || !all.is_empty()
        || !any.is_empty()
        || !indices.is_empty()
        || !dimensions.is_empty()
        || !parameters.is_empty()
        || !members.is_empty()
        || !args.is_empty()
        || !kwargs.is_empty()
        || !decorators.is_empty()
        || !elements.is_empty()
        || !attributes.is_empty()
        || !children.is_empty()
        || !parts.is_empty()
        || !type_arguments.is_empty()
    {
        return None;
    }

    Some(callee_name)
}

fn file_passes_go_bound_method_value_prefilter(
    file: &ProjectFile,
    analyzer: &dyn brokk_bifrost_analysis::analyzer::IAnalyzer,
    specs: &[GoBoundMethodValueSeedSpec],
) -> Option<(String, tree_sitter::Tree)> {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language;
    use brokk_bifrost_core::analyzer::Language;

    if specs.is_empty() || language_for_file(file) != Language::Go {
        return None;
    }
    let rel_path = rel_path_string(file);
    let matching_specs = specs
        .iter()
        .filter(|spec| spec.where_globs.matches(&rel_path))
        .collect::<Vec<_>>();
    if matching_specs.is_empty() {
        return None;
    }
    let source = analyzer.indexed_source(file)?;
    let tree = parse_tree_for_language(file, Language::Go, &source)?;
    let mut stack = vec![tree.root_node()];
    let mut found_candidate = false;
    while let Some(node) = stack.pop() {
        if node.kind() == "selector_expression"
            && !go_selector_is_direct_call_callee(node)
            && let Some(mut operand) = node.child_by_field_name("operand")
        {
            while operand.kind() == "parenthesized_expression" {
                let mut cursor = operand.walk();
                let Some(inner) = operand.named_children(&mut cursor).next() else {
                    break;
                };
                operand = inner;
            }
            if operand.kind() == "identifier"
                && let Some(field) = node.child_by_field_name("field")
                && let Some(field_text) = source.get(field.byte_range())
                && matching_specs
                    .iter()
                    .any(|spec| spec.callee_name.matches(field_text))
            {
                found_candidate = true;
                break;
            }
        }
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        for child in children.into_iter().rev() {
            stack.push(child);
        }
    }
    found_candidate.then_some((source, tree))
}

fn go_selector_is_direct_call_callee(node: tree_sitter::Node<'_>) -> bool {
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        if parent.kind() == "parenthesized_expression" {
            cur = parent;
            continue;
        }
        return parent.kind() == "call_expression"
            && parent
                .child_by_field_name("function")
                .is_some_and(|function| function.id() == cur.id());
    }
    false
}

fn go_identifier_call_expression_at_span<'tree>(
    root: tree_sitter::Node<'tree>,
    span: &ByteRange<usize>,
) -> Option<tree_sitter::Node<'tree>> {
    let mut node = root.descendant_for_byte_range(span.start, span.end)?;
    loop {
        if node.byte_range() == *span && node.kind() == "call_expression" {
            let mut function = node.child_by_field_name("function")?;
            while function.kind() == "parenthesized_expression" {
                let mut cursor = function.walk();
                function = function.named_children(&mut cursor).next()?;
            }
            return (function.kind() == "identifier").then_some(node);
        }
        let parent = node.parent()?;
        if parent.start_byte() > span.start || parent.end_byte() < span.end {
            return None;
        }
        node = parent;
    }
}

fn go_method_declaration_name_at_span<'a>(
    root: tree_sitter::Node<'_>,
    source: &'a str,
    span: &ByteRange<usize>,
) -> Option<&'a str> {
    let mut node = root.descendant_for_byte_range(span.start, span.end)?;
    loop {
        if node.kind() == "method_declaration" {
            let name_node = node.child_by_field_name("name")?;
            if node.byte_range() == *span || name_node.byte_range() == *span {
                return source.get(name_node.byte_range());
            }
            return None;
        }
        let parent = node.parent()?;
        node = parent;
    }
}

fn merge_unique_selected_sites(
    existing: &mut Vec<PolicySelectedSite>,
    extra: Vec<PolicySelectedSite>,
) {
    for site in extra {
        if !existing
            .iter()
            .any(|prior| prior.file == site.file && prior.span == site.span)
        {
            existing.push(site);
        }
    }
}

/// The per-seed selector units of one policy compile.
///
/// One of these is built per compile that holds an incremental context. It
/// owns the shared reuse decision, the key of every unit every selector of the
/// policy asks about, and the count of what the compile did with them.
pub(super) struct SelectorUnits<'a> {
    reuse: UnitReuse<'a>,
    policy: &'a LoadedPolicy,
    incremental: &'a PolicyIncrementalContext<'a>,
    workspace_files: Vec<ProjectFile>,
    files_by_rel: HashMap<String, ProjectFile>,
    /// The keys of the selector this session is executing now, in seed order.
    current: Vec<PolicyUnitKey>,
    keys: Vec<PolicyUnitKey>,
    attempt: UnitAttempt,
    widen: Option<WidenReason>,
    /// Whether every unit this compile decided about is in the store. A run's
    /// unit list is what another run replays instead of evaluating the policy,
    /// so a list naming a unit that was never published would name work no run
    /// did.
    all_published: bool,
}

impl<'a> SelectorUnits<'a> {
    fn new(
        policy: &'a LoadedPolicy,
        incremental: &'a PolicyIncrementalContext<'a>,
        budget: &'a crate::budget::PolicyBudget,
        workspace: &WorkspaceAnalyzer,
        flow: &brokk_bifrost_flow_lib::engine::FlowWorkspaceState,
    ) -> Self {
        let workspace_files = workspace.analyzer().analyzed_files();
        let files_by_rel = workspace_files
            .iter()
            .map(|file| (rel_path_string(file), file.clone()))
            .collect();
        Self {
            reuse: UnitReuse::new(policy, incremental, budget, flow),
            policy,
            incremental,
            workspace_files,
            files_by_rel,
            current: Vec::new(),
            keys: Vec::new(),
            attempt: UnitAttempt::default(),
            widen: None,
            all_published: true,
        }
    }

    /// Key every seed file of one selector, and load them all in one batch.
    fn enumerate(
        &mut self,
        query: &CodeQuery,
        selector_path: &str,
    ) -> Result<Vec<ProjectFile>, PolicySelectorSessionError> {
        if let Some(reason) = self
            .incremental
            .base_workspace_widen(&self.policy.definition().metadata.id)
        {
            return Err(PolicySelectorSessionError::Widen(reason));
        }
        // Set selectors must retain typed rows through the shared merge.
        // Only seed-local unions of structural matches have a site projection.
        if matches!(query.plan.source, CodeQueryPlanSource::Set { .. })
            && (PlanPartitioning::classify(&query.plan) != PlanPartitioning::BySeedUnion
                || query.validate_row_kinds().ok()
                    != Some(vec![
                        brokk_bifrost_rql_api::query::QueryValueKind::StructuralMatch,
                    ]))
        {
            self.attempt
                .set_widen_detail(Some(PlanWidenDetail::TypestateSetSource));
            return Err(PolicySelectorSessionError::Widen(
                WidenReason::PlanCrossesSeeds,
            ));
        }
        if let PlanPartitioning::Whole(detail) = PlanPartitioning::classify(&query.plan) {
            self.attempt.set_widen_detail(Some(detail));
            return Err(PolicySelectorSessionError::Widen(
                WidenReason::PlanCrossesSeeds,
            ));
        }
        // A changed-fact set that could not be completed is smaller than the
        // truth, and a smaller set would let a changed input pass verification.
        if !self.incremental.changed().is_complete() {
            return Err(PolicySelectorSessionError::Widen(
                WidenReason::ReverseDependencyEvidenceMissing,
            ));
        }
        let seed_files = plan_seed_files(&query.plan, &self.workspace_files);
        self.attempt.enumerated(seed_files.len());
        let selector = StableDigest::sha256(selector_path);
        self.current = Vec::with_capacity(seed_files.len());
        for file in &seed_files {
            let language =
                brokk_bifrost_analysis::analyzer::languages::analyzed_file_language(file);
            let rel_path = rel_path_string(file);
            let Some(blob) = self.incremental.changed().head_blob(language, &rel_path) else {
                // Without the blob this path resolves to there is no content
                // identity to key the unit by, which is missing evidence rather
                // than evidence of sameness.
                return Err(PolicySelectorSessionError::Widen(
                    WidenReason::ReverseDependencyEvidenceMissing,
                ));
            };
            self.current.push(self.incremental.inputs().unit_key(
                self.policy,
                UnitPartition::Selector {
                    language,
                    rel_path: rel_path.into_boxed_str(),
                    blob,
                    selector,
                },
            ));
        }
        self.reuse
            .prefetch(&self.current, None)
            .map_err(PolicySelectorSessionError::Widen)?;
        self.keys.extend(self.current.iter().cloned());
        Ok(seed_files)
    }

    /// The published product for one seed file of the selector being compiled.
    fn published(
        &mut self,
        index: usize,
    ) -> Result<Option<SelectorProduct>, PolicySelectorSessionError> {
        let key = self.current[index].clone();
        match self
            .reuse
            .published(&key)
            .map_err(PolicySelectorSessionError::Widen)?
        {
            Some(product) => {
                // One key names one product shape; anything else is a store
                // that answered a different question.
                let product = product
                    .into_selector()
                    .ok_or(PolicySelectorSessionError::Widen(
                        WidenReason::ProductLoadFailed,
                    ))?;
                Ok(Some(product))
            }
            None => {
                self.attempt.recomputed();
                Ok(None)
            }
        }
    }

    /// One stored product's sites, against this workspace's files.
    fn sites(
        &self,
        product: &SelectorProduct,
    ) -> Result<Vec<PolicySelectedSite>, PolicySelectorSessionError> {
        product
            .sites
            .iter()
            .map(|site| {
                let file = self.files_by_rel.get(site.rel_path.as_ref()).ok_or(
                    // The unit verified against this head, so every path it
                    // named is a path this head analyzes.
                    PolicySelectorSessionError::Widen(
                        WidenReason::ReverseDependencyEvidenceMissing,
                    ),
                )?;
                Ok(PolicySelectedSite {
                    file: file.clone(),
                    span: site.start..site.end,
                    proof: match &site.unproven {
                        None => ProofStatus::Proven,
                        Some(reason) => ProofStatus::Unproven(reason.clone()),
                    },
                    completeness: match &site.partial {
                        None => EvidenceCompleteness::Complete,
                        Some(reason) => EvidenceCompleteness::Partial(reason.clone()),
                    },
                    result_contract: None,
                    call_shape: None,
                    call_binding: None,
                    call_span: None,
                    selected_model_record: None,
                    selected_summary_record: None,
                    modeled_member_id: None,
                    modeled_target_origin: None,
                    decorated_parameter: None,
                    runtime_keyed_read: None,
                    runtime_keyed_read_row: false,
                    runtime_keyed_read_conclusive_exclusion: false,
                    occurrence_role: None,
                    retained_incomplete_result_contract_query: false,
                    selected_source_entries: None,
                })
            })
            .collect()
    }

    /// Publish one recomputed unit under the reads that produced it.
    fn publish(&mut self, index: usize, executed: &ExecutedSelectorUnit) {
        if !executed.publishable {
            self.all_published = false;
            return;
        }
        let Some(reads) = executed.reads.clone() else {
            self.all_published = false;
            self.attempt.unbounded();
            return;
        };
        self.reuse.publish(
            self.current[index].clone(),
            PolicyUnitProduct::Selector(Box::new(executed.product.clone())),
            reads,
            None,
        );
    }

    fn widened(&mut self, reason: WidenReason) {
        self.widen.get_or_insert(reason);
    }

    /// A seed file answered by an execution that is not published.
    fn withhold(&mut self) {
        self.all_published = false;
    }

    fn into_outcome(mut self) -> SelectorUnitOutcome {
        // Consumers may share a selector, but the recorded dependency set
        // names each unit once. Preserve first-consumer order.
        let mut seen = HashSet::with_capacity(self.keys.len());
        self.keys.retain(|key| seen.insert(key.clone()));
        SelectorUnitOutcome {
            staged: self.reuse.take_staged(),
            all_published: self.all_published,
            keys: if self.all_published {
                self.keys
            } else {
                Vec::new()
            },
            attempt: self.attempt,
            widen: self.widen,
        }
    }
}

/// What one compile's selector units did.
///
/// `keys` is empty when any unit was not published, because a run's unit list
/// is what another run replays instead of evaluating the policy, and a list
/// naming a unit that was never published would name work no run did.
#[derive(Debug, Default)]
pub(super) struct SelectorUnitOutcome {
    pub(super) keys: Vec<PolicyUnitKey>,
    /// The units the compile recomputed, provisional until the solve that
    /// shares its attempt commits them or drops them.
    pub(super) staged: crate::units::StagedUnits,
    pub(super) attempt: UnitAttempt,
    pub(super) widen: Option<WidenReason>,
    pub(super) all_published: bool,
}

fn semantic_budget_error(detail: impl Into<String>) -> PolicySelectorSessionError {
    PolicySelectorSessionError::Incomplete {
        incompleteness: None,
        reuse: ReuseVerdict::Content,
        completion: incomplete_code_query_completion(
            CodeQueryDiagnosticCode::SemanticBudgetExhausted,
        ),
        detail: detail.into(),
    }
}

// Execution-budget preflight does not charge the ledger, and an already
// exhausted ledger may have been marked in an earlier capture. Mark this
// capture and carry the verdict along with the error.
fn semantic_execution_budget_error(detail: impl Into<String>) -> PolicySelectorSessionError {
    let reuse = brokk_bifrost_core::analyzer::carried_context::record_owned_budget_refusal();
    PolicySelectorSessionError::Incomplete {
        incompleteness: None,
        reuse,
        completion: incomplete_code_query_completion(
            CodeQueryDiagnosticCode::SemanticBudgetExhausted,
        ),
        detail: detail.into(),
    }
}

pub(super) fn find_resolved_selector<'a>(
    selectors: &HashMap<&crate::definition::PolicySelectorPath, &'a ResolvedPolicySelector>,
    path: &crate::definition::PolicySelectorPath,
) -> Option<&'a ResolvedPolicySelector> {
    selectors.get(path).copied()
}

fn unavailable_semantic_artifact(file: &ProjectFile) -> PolicySelectorSessionError {
    PolicySelectorSessionError::Unavailable(format!(
        "program semantics are unavailable for {}",
        rel_path_string(file)
    ))
}

/// Why materializing `file` gave no artifact.
///
/// A lowerer that has no artifact for the source and a stored publication that
/// changed under the read look the same in the outcome. The second is an
/// execution dependence, which the read ledger records. A refused reuse says
/// only that the read cannot be replayed, so it does not decide this.
fn absent_semantic_artifact(file: &ProjectFile, reads: &ReadLedger) -> PolicySelectorSessionError {
    match unavailable_semantic_artifact(file) {
        PolicySelectorSessionError::Unavailable(detail)
            if artifact_reads_admitted(reads) && !reads.store_failed() =>
        {
            PolicySelectorSessionError::FileNotLowered(detail)
        }
        error => error,
    }
}

pub(super) fn incomplete_code_query_completion(
    code: CodeQueryDiagnosticCode,
) -> CodeQueryCompletion {
    CodeQueryCompletion::Incomplete { codes: vec![code] }
}

pub(super) fn semantic_execution_budget_failure(
    budget: &SemanticExecutionBudget,
    operation: &str,
) -> Option<String> {
    budget
        .work()
        .exhausted
        .then(|| format!("{operation} exhausted the shared semantic file or traversal budget"))
}

pub(super) fn semantic_outcome_failure<T>(
    outcome: &SemanticOutcome<T>,
    operation: &str,
) -> Option<(CodeQueryCompletion, String)> {
    match outcome {
        SemanticOutcome::Cancelled { .. } => Some((
            CodeQueryCompletion::Cancelled,
            format!("{operation} was cancelled"),
        )),
        SemanticOutcome::ExceededBudget { exceeded, .. } => Some((
            incomplete_code_query_completion(CodeQueryDiagnosticCode::SemanticBudgetExhausted),
            format!("{operation} exceeded the shared semantic budget: {exceeded}"),
        )),
        SemanticOutcome::Complete { .. }
        | SemanticOutcome::Ambiguous { .. }
        | SemanticOutcome::Unknown { .. }
        | SemanticOutcome::Unsupported { .. }
        | SemanticOutcome::Unproven { .. } => None,
    }
}

pub(super) fn semantic_resident_limits(limits: CodeQuerySemanticLimits) -> SemanticWork {
    use SemanticBudgetDimension as Dimension;
    SemanticWork {
        source_bytes: limits.max_source_bytes,
        procedures: limits.rows(Dimension::Procedures),
        blocks: limits.rows(Dimension::Blocks),
        program_points: limits.rows(Dimension::ProgramPoints),
        values: limits.rows(Dimension::Values),
        allocations: limits.rows(Dimension::Allocations),
        call_sites: limits.rows(Dimension::CallSites),
        memory_locations: limits.rows(Dimension::MemoryLocations),
        captures: limits.rows(Dimension::Captures),
        source_mappings: limits.rows(Dimension::SourceMappings),
        evidence: limits.rows(Dimension::Evidence),
        gaps: limits.rows(Dimension::Gaps),
        events: limits.rows(Dimension::Events),
        control_edges: limits.rows(Dimension::ControlEdges),
        nested_entries: limits.rows(Dimension::NestedEntries),
        owned_text_bytes: limits.max_retained_bytes,
    }
}

pub(super) fn source_range(span: &ByteRange<usize>) -> Range {
    Range {
        start_byte: span.start,
        end_byte: span.end,
        start_line: 0,
        end_line: 0,
    }
}

pub(super) fn selected_site_quality(
    item: &CodeQueryResultItem,
) -> (ProofStatus, EvidenceCompleteness) {
    let semantic = match &item.value {
        CodeQueryResultValue::Procedure { value } => Some(&value.evidence),
        CodeQueryResultValue::ProgramPoint { value } => Some(&value.evidence),
        CodeQueryResultValue::ControlEdge { value } => Some(&value.evidence),
        CodeQueryResultValue::TypestateWitness { value } => Some(&value.evidence),
        CodeQueryResultValue::AbsentMemberWitness { value } => Some(&value.evidence),
        CodeQueryResultValue::TaintFinding { value } => Some(&value.evidence),
        _ => None,
    };
    let (proof, mut completeness) = if let Some(semantic) = semantic {
        semantic_binding_quality(semantic)
    } else {
        match &item.value {
            CodeQueryResultValue::Pair { .. } => unreachable!("policy joins are rejected before selector compilation"),
            CodeQueryResultValue::DependencyEvidence { value } => (
                ProofStatus::Proven,
                if value.complete {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial("dependency file record was only partially interpreted".into())
                },
            ),
            CodeQueryResultValue::PythonRuleFact { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        value
                            .reason
                            .clone()
                            .unwrap_or_else(|| "Python rule fact evidence is incomplete".into())
                            .into(),
                    )
                },
            ),
            CodeQueryResultValue::RustMarkerImpl { value } => (
                proof_from_label(if value.completeness == "complete" { "proven" } else { "unproven" }),
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        "Rust marker impl evidence is incomplete".to_owned()
                            .into(),
                    )
                },
            ),
            CodeQueryResultValue::RustPointerFinding { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        value
                            .reason
                            .clone()
                            .unwrap_or_else(|| "Rust pointer finding evidence is incomplete".into())
                            .into(),
                    )
                },
            ),
            CodeQueryResultValue::TypestateFinding { value } => (
                if value.path_proven {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven("selector path is unproven".into())
                },
                if value.path_complete && value.analysis_complete {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial("selector analysis is incomplete".into())
                },
            ),
            CodeQueryResultValue::ReferenceSite { value } => (
                proof_from_label(value.proof),
                EvidenceCompleteness::Complete,
            ),
            CodeQueryResultValue::CallSite { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" && value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        "call-site target is unresolved or candidate coverage is incomplete".into(),
                    )
                },
            ),
            CodeQueryResultValue::PointsToCandidate { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" && value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        "points-to candidate set is not exhaustive".into(),
                    )
                },
            ),
            CodeQueryResultValue::JsxAttributeValue { value } => (
                ProofStatus::Proven,
                if value.coverage == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        value
                            .reason
                            .unwrap_or("JSX attribute value projection is incomplete")
                            .to_string()
                            .into(),
                    )
                },
            ),
            CodeQueryResultValue::FieldWriteValue { value } => (
                if value.proof == "precise" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven(
                        format!("field-write proof is {}", value.proof).into(),
                    )
                },
                if value.completeness == "complete" && value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!(
                            "field-write evidence is completeness={}, coverage={}",
                            value.completeness, value.coverage
                        )
                        .into(),
                    )
                },
            ),
            CodeQueryResultValue::RuntimeKeyedReadValue { value } => {
                if value.terminal {
                    if value.conclusive_exclusion && value.outcome == "conclusive_exclusion" {
                        (ProofStatus::Proven, EvidenceCompleteness::Complete)
                    } else {
                        (
                            ProofStatus::Unproven(
                                "runtime keyed-read endpoint coverage is incomplete".into(),
                            ),
                            EvidenceCompleteness::Partial(
                                format!(
                                    "runtime keyed-read limitations are {:?}",
                                    value.limitations
                                )
                                .into(),
                            ),
                        )
                    }
                } else {
                    let proof = proof_from_label(value.proof);
                    let completeness = if value.outcome == "endpoint"
                        && value.completeness == "complete"
                        && value.source_origin == "pristine_runtime_input"
                    {
                        EvidenceCompleteness::Complete
                    } else {
                        EvidenceCompleteness::Partial(
                            format!(
                                "runtime keyed-read evidence is outcome={}, source_origin={}, completeness={}",
                                value.outcome, value.source_origin, value.completeness
                            )
                            .into(),
                        )
                    };
                    (proof, completeness)
                }
            }
            // An edge row carries its own proof attribution, exactly as a
            // reference site does; set-level completeness is the query's
            // diagnostics' business (#1479).
            CodeQueryResultValue::ReferenceEdge { value } => (
                proof_from_label(value.proof),
                EvidenceCompleteness::Complete,
            ),
            // A flow-state row is exactly what the derivation computed; its
            // per-axis account is the row's own `completeness` field, so a
            // partial derivation makes the selector's evidence partial rather
            // than silently complete (#1480).
            CodeQueryResultValue::StateEvent { value } => (
                ProofStatus::Proven,
                flow_state_completeness(value.completeness, &value.uncovered_axes),
            ),
            // Each relation row is an exact binding-to-call AST link; overall
            // derivation completeness is carried by query diagnostics.
            CodeQueryResultValue::BindingInitializerCall { .. } => {
                (ProofStatus::Proven, EvidenceCompleteness::Complete)
            }
            // A field access row is a store or load of the production IR; its
            // own proof and completeness are the IR record's. Whether the
            // whole answer is complete is carried by query diagnostics.
            CodeQueryResultValue::FieldWrite { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("field write completeness is {}", value.completeness).into(),
                    )
                },
            ),
            CodeQueryResultValue::FieldRead { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("field read completeness is {}", value.completeness).into(),
                    )
                },
            ),
            CodeQueryResultValue::FlowRelation { value } => (
                ProofStatus::Proven,
                flow_state_completeness(value.completeness, &value.uncovered_axes),
            ),
            // A control-relation row states its own per-relation completeness
            // the same way, so a derivation whose budget ran out makes the
            // selector's evidence partial rather than silently complete
            // (#2443).
            CodeQueryResultValue::ControlRelation { value } => (
                ProofStatus::Proven,
                control_relation_completeness(value.completeness, &value.uncovered_relations),
            ),
            CodeQueryResultValue::BranchRelation { value } => (
                ProofStatus::Proven,
                if value.verdict == "open" {
                    EvidenceCompleteness::Partial(format!(
                        "branch relation is open: {:?}",
                        value.reason
                    ).into())
                } else {
                    EvidenceCompleteness::Complete
                },
            ),
            CodeQueryResultValue::ContractCase { value } => (
                if matches!(
                    value.exit.raise_certainty,
                    Some(
                        brokk_bifrost_rql_api::structural::results::GuardedPathRaiseCertainty::ConditionalAssertion
                            | brokk_bifrost_rql_api::structural::results::GuardedPathRaiseCertainty::ConditionalDebugAssertion
                    )
                ) || value.exit.cfg_gate.is_some()
                {
                    ProofStatus::Unproven(
                        "contract case targets a conditional or cfg-gated raise whose trigger condition is not proven".into(),
                    )
                } else {
                    match value.feasibility {
                        brokk_bifrost_rql_api::structural::results::GuardedPathFeasibility::ConstantProven => {
                            ProofStatus::Proven
                        }
                        brokk_bifrost_rql_api::structural::results::GuardedPathFeasibility::RepresentedCfgPath => {
                            ProofStatus::Unproven(
                                "contract case proves represented control-flow only; guard conjunction feasibility is not SMT-decided".into(),
                            )
                        }
                    }
                },
                if value.complete {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial("contract case has incomplete evidence".into())
                },
            ),
            CodeQueryResultValue::GuardedPath { value } => (
                if matches!(
                    value.event.raise_certainty,
                    Some(
                        brokk_bifrost_rql_api::structural::results::GuardedPathRaiseCertainty::ConditionalAssertion
                            | brokk_bifrost_rql_api::structural::results::GuardedPathRaiseCertainty::ConditionalDebugAssertion
                    )
                ) || value.event.cfg_gate.is_some()
                {
                    ProofStatus::Unproven(
                        "guarded path targets a conditional or cfg-gated raise whose trigger condition is not proven".into(),
                    )
                } else {
                    match value.feasibility {
                        brokk_bifrost_rql_api::structural::results::GuardedPathFeasibility::ConstantProven => {
                            ProofStatus::Proven
                        }
                        brokk_bifrost_rql_api::structural::results::GuardedPathFeasibility::RepresentedCfgPath => {
                            ProofStatus::Unproven(
                                "guarded path proves represented control-flow only; guard conjunction feasibility is not SMT-decided".into(),
                            )
                        }
                    }
                },
                if value.complete {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial("guarded path has incomplete evidence".into())
                },
            ),
            CodeQueryResultValue::LoopRelation { value } => (
                ProofStatus::Proven,
                if value.verdict == "open" {
                    EvidenceCompleteness::Partial(
                        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!("loop relation is open: {:?}", value.reasons),
                            format_args!("loop relation is open"),
                            value.reasons.iter(),
                        ).into_string().into(),
                    )
                } else {
                    EvidenceCompleteness::Complete
                },
            ),
            CodeQueryResultValue::StatementReachability { value } => (
                ProofStatus::Proven,
                if value.verdict == "open" {
                    EvidenceCompleteness::Partial(
                        format!("statement reachability is open: {:?}", value.reason).into(),
                    )
                } else {
                    EvidenceCompleteness::Complete
                },
            ),
            CodeQueryResultValue::PendingCleanupFlow { value } => (
                if value.proof == "exact" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven(
                        format!("pending cleanup proof is {}", value.proof).into(),
                    )
                },
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("pending cleanup flow is incomplete: {:?}", value.reason).into(),
                    )
                },
            ),
            CodeQueryResultValue::FailureHandlerState { value } => (
                if value.proof == "exact" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven(
                        format!("failure handler proof is {}", value.proof).into(),
                    )
                },
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("failure handler is incomplete: {:?}", value.reason).into(),
                    )
                },
            ),
            // A guard row carries the IR evidence of the decision it records,
            // so an unproven or partial lowering makes the selector's evidence
            // unproven or partial rather than silently clean (#2443).
            CodeQueryResultValue::LockHeld { value } => (
                ProofStatus::Proven,
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial("lock held evidence is incomplete".into())
                },
            ),
            CodeQueryResultValue::Guard { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        "guard lowering evidence is partial".into(),
                    )
                },
            ),
            CodeQueryResultValue::CallResult { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        "call-result lowering evidence is partial".into(),
                    )
                },
            ),
            CodeQueryResultValue::ResultSubjectUse { value } => (
                proof_from_label(value.proof),
                if value.completeness == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        value.reason.unwrap_or("normal-result subject coverage is incomplete").into(),
                    )
                },
            ),
            // A topology row states its own completeness the same way: a build
            // model nobody could read in full makes the selector's evidence
            // partial rather than silently complete (#2448).
            CodeQueryResultValue::SourceSet { value } => (
                ProofStatus::Proven,
                topology_completeness(value.completeness),
            ),
            CodeQueryResultValue::BuildTarget { value } => (
                ProofStatus::Proven,
                topology_completeness(value.completeness),
            ),
            CodeQueryResultValue::FileTargetOwnership { .. } => (
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            ),
            CodeQueryResultValue::TopologyEdge { value } => (
                ProofStatus::Proven,
                topology_completeness(value.completeness),
            ),
            // An undecided build constraint makes the selector's evidence
            // partial: the row cannot say whether the file is built (#9048).
            CodeQueryResultValue::BuildConfiguration { value } => (
                ProofStatus::Proven,
                if value.file_status == "unknown"
                    || value.os_scope == "unknown"
                    || value.arch_scope == "unknown"
                {
                    EvidenceCompleteness::Partial(
                        "the file's build constraint is undecided under its build configuration"
                            .into(),
                    )
                } else {
                    EvidenceCompleteness::Complete
                },
            ),
            // A rewrite-path row states its own per-domain completeness the
            // same way, so a derivation that could not run makes the
            // selector's evidence partial rather than silently complete
            // (#1480).
            CodeQueryResultValue::RewritePath { value } => (
                ProofStatus::Proven,
                rewrite_path_completeness(value.completeness, &value.uncovered_domains),
            ),
            CodeQueryResultValue::ReceiverAnalysis { .. }
            | CodeQueryResultValue::MemberTargetAnalysis { .. }
            | CodeQueryResultValue::FlowEndpoint { .. }
            | CodeQueryResultValue::ValueTransfer { .. }
            | CodeQueryResultValue::FlowWitness { .. } => (
                ProofStatus::Unproven("selector evidence is not exact".into()),
                EvidenceCompleteness::Partial("selector evidence is not exhaustive".into()),
            ),
            CodeQueryResultValue::CallShape { value } => (
                ProofStatus::Proven,
                if value.coverage == "exact" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("call shape coverage is {}", value.coverage).into(),
                    )
                },
            ),
            // A signature row is proven evidence of what the analyzer
            // persisted, but it is only complete when the language actually
            // recorded an arity. An `arity_unrecorded` or `unrecorded` row
            // must turn an exact-arity assertion unreliable rather than clean.
            CodeQueryResultValue::CallableSignature { value } => (
                ProofStatus::Proven,
                if value.coverage == "exact" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("callable signature coverage is {}", value.coverage).into(),
                    )
                },
            ),
            CodeQueryResultValue::LiteralOccurrence { value } => (
                if value.coverage == "exact" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven("literal decoder coverage is open".into())
                },
                if value.coverage == "exact" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("literal occurrence coverage is {}", value.coverage).into(),
                    )
                },
            ),
            // Callable-metrics rows are exact only when the shared AST walk
            // and ownership evidence are exact. Incomplete and unrecorded
            // rows keep selector policies open, so a stale overlay cannot
            // become a clean negative by omission.
            CodeQueryResultValue::CallableMetrics { value } => {
                if value.coverage == "exact" {
                    (ProofStatus::Proven, EvidenceCompleteness::Complete)
                } else {
                    (
                        ProofStatus::Unproven(
                            format!("callable metrics coverage is {}", value.coverage).into(),
                        ),
                        EvidenceCompleteness::Partial(
                            format!("callable metrics coverage is {}", value.coverage).into(),
                        ),
                    )
                }
            }
            // A parameter row whose optionality the language never recorded
            // cannot support a required-versus-optional claim.
            CodeQueryResultValue::SignatureParameter { value } => (
                ProofStatus::Proven,
                if value.optional.is_some() {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        "declared parameter optionality is unrecorded".into(),
                    )
                },
            ),
            // A decorated parameter is an exact source anchor, but a policy
            // endpoint can bind its value only when the row retained a
            // complete parameter port and decorator-binding identity.
            CodeQueryResultValue::DecoratedParameter { value } => {
                let complete = value.terminal
                    && value.completion == "complete"
                    && value.coverage == "complete"
                    && value.procedure_id.is_some()
                    && value.value_id.is_some()
                    && value.parameter_ordinal.is_some()
                    && value.port_id.is_some();
                if complete {
                    (ProofStatus::Proven, EvidenceCompleteness::Complete)
                } else {
                    (
                        ProofStatus::Unproven(
                            "decorated parameter binding or value port is incomplete".into(),
                        ),
                        EvidenceCompleteness::Partial(
                            "decorated parameter binding or value port is incomplete".into(),
                        ),
                    )
                }
            }
            // An overload-selection summary is proven evidence of what the
            // resolver considered, but it is complete only when every verdict
            // was decidable. `unknown_shape` -- an unsupported language, an
            // untraced site, or any undecidable candidate -- must turn an
            // exact-cardinality assertion over the site unreliable rather than
            // clean.
            CodeQueryResultValue::OverloadSelection { value } => (
                ProofStatus::Proven,
                if value.resolution == "unknown_shape" {
                    EvidenceCompleteness::Partial(
                        if value.supported {
                            "overload selection is undecidable at this site"
                        } else {
                            "this language does not report callable applicability"
                        }
                        .into(),
                    )
                } else {
                    EvidenceCompleteness::Complete
                },
            ),
            // A candidate whose applicability nobody could decide cannot
            // support an applicable-or-not claim.
            CodeQueryResultValue::CallableApplicability { value } => (
                ProofStatus::Proven,
                if value.verdict == "unknown" {
                    EvidenceCompleteness::Partial(
                        "candidate applicability is undecided".into(),
                    )
                } else {
                    EvidenceCompleteness::Complete
                },
            ),
            CodeQueryResultValue::CallArgumentGroup { .. }
            | CodeQueryResultValue::CallArgument { .. } => (
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            ),
            // An effect row's own quality is its derivation and its coverage:
            // a `declared` row with an exhaustive site or procedure is a
            // complete claim, and anything else admits a missing effect.
            CodeQueryResultValue::CallEffect { value } => (
                ProofStatus::Proven,
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("call effect coverage is {}", value.coverage).into(),
                    )
                },
            ),
            CodeQueryResultValue::ResultContractUse { value } => (
                ProofStatus::Proven,
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("result-contract use coverage is {}", value.coverage).into(),
                    )
                },
            ),
            CodeQueryResultValue::ResultContractFailureUse { value } => (
                proof_from_label(value.proof),
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("result-contract failure-use coverage is {}", value.coverage)
                            .into(),
                    )
                },
            ),
            // Result-contract identity is a dispatch-derived claim. A row can
            // have exhaustive candidate coverage while its target proof is
            // still unproven, so neither axis may be inferred from query-level
            // completion alone.
            CodeQueryResultValue::CallResultContract { value } => (
                value.proof.map_or_else(
                    || ProofStatus::Unproven("result-contract dispatch proof is absent".into()),
                    proof_from_label,
                ),
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("result-contract dispatch coverage is {}", value.coverage).into(),
                    )
                },
            ),
            CodeQueryResultValue::CallResultObligation { value } => (
                if !value.terminal && value.coverage == "exhaustive" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven("reviewed result obligation is not established".into())
                },
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("result-obligation coverage is {}: {:?}", value.coverage, value.reason).into(),
                    )
                },
            ),
            CodeQueryResultValue::ProcedureEffect { value } => (
                ProofStatus::Proven,
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("procedure effect coverage is {}", value.coverage).into(),
                    )
                },
            ),
            CodeQueryResultValue::CallBinding { value } => (
                if value.selector_exact {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven("call-binding selector proof is absent".into())
                },
                if value.mapping == "exact"
                    && value.coverage == "exhaustive"
                    && value.selector_exact
                    && value.selector_proof.is_some()
                    // A receiver row binds the receiver operand, which has no
                    // argument identity; the exact site proof identifies it,
                    // as it does for a taint endpoint (#10014, #14297).
                    && ((!value.terminal
                        && (value.argument_id.is_some()
                            || value.binding_kind == Some("receiver")))
                        || (value.terminal && value.actual_count == 0))
                {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!(
                            "call binding is mapping={}, coverage={}, terminal={}, selector={}/{:?}, dispatch={}/{}/{:?}, targets={}, truncated={}",
                            value.mapping,
                            value.coverage,
                            value.terminal,
                            value.selector_exact,
                            value.selector_proof,
                            value.dispatch_outcome,
                            value.dispatch_coverage,
                            value.dispatch_completeness,
                            value.dispatch_target_count,
                            value.dispatch_targets_truncated,
                        )
                        .into(),
                    )
                },
            ),
            CodeQueryResultValue::ReceiverOutcome { value } => (
                ProofStatus::Proven,
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("receiver outcome coverage is {}", value.coverage).into(),
                    )
                },
            ),
            CodeQueryResultValue::ReceiverEvidence { value } => (
                proof_from_label(value.proof),
                if value.completeness == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("receiver evidence is {}", value.completeness).into(),
                    )
                },
            ),
            CodeQueryResultValue::MemberSelection { value } => (
                ProofStatus::Proven,
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("member selection coverage is {}", value.coverage).into(),
                    )
                },
            ),
            CodeQueryResultValue::NilnessOperation { value } => (
                if value.proof == "exact" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven(
                        value.reason.unwrap_or("nilness proof is open").into(),
                    )
                },
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        value.reason.unwrap_or("nilness coverage is open").into(),
                    )
                },
            ),
            CodeQueryResultValue::SwitchCoverage { value } => (
                if value.proof == "exact" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven(
                        value.reason.unwrap_or("switch coverage proof is open").into(),
                    )
                },
                if value.verdict == "unknown" {
                    EvidenceCompleteness::Partial(
                        value.reason.unwrap_or("switch coverage is unknown").into(),
                    )
                } else {
                    EvidenceCompleteness::Complete
                },
            ),
            CodeQueryResultValue::AssignmentRelation { value } => (
                if value.proof == "exact" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven(
                        value
                            .reason
                            .unwrap_or("assignment relation proof is open")
                            .into(),
                    )
                },
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        value
                            .reason
                            .unwrap_or("assignment relation coverage is open")
                            .into(),
                    )
                },
            ),
            // A class-set row's own status is its proof story: only a `known`
            // row is a proven claim, every other status carries no proof.
            CodeQueryResultValue::ClassSetRow { value } => (
                if value.status == "known" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven("class-set row carries no proof".into())
                },
                if value.status == "known" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!("class-set status is {}", value.status).into(),
                    )
                },
            ),
            // A proven absent-member finding fires only on a fully known class
            // set and a proven-absent member lookup, so the row is its own
            // proof; set-level completeness is the query diagnostics'
            // business, the reference-edge precedent. A conditional finding
            // proves the class and the absence but not that the class is the
            // only value that reaches the access, so it is reported unproven
            // with the open remainders as its partial evidence.
            CodeQueryResultValue::AbsentMemberFinding { value } => {
                if value.proof == "proven" {
                    (ProofStatus::Proven, EvidenceCompleteness::Complete)
                } else {
                    let condition = value
                        .condition
                        .as_deref()
                        .expect("a conditional absent-member row states its condition");
                    (
                        ProofStatus::Unproven(condition.into()),
                        EvidenceCompleteness::Partial(
                            format!(
                                "receiver class set is open: {}",
                                value.remainders.join(", ")
                            )
                            .into(),
                        ),
                    )
                }
            }
            CodeQueryResultValue::DetachedTaskTransfer { value } => (
                if value.proof == "exact" {
                    ProofStatus::Proven
                } else {
                    ProofStatus::Unproven(
                        value.reason.unwrap_or("detached object identity is open").into(),
                    )
                },
                if value.coverage == "exhaustive" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        value.reason.unwrap_or("detached object identity is open").into(),
                    )
                },
            ),
            CodeQueryResultValue::PythonHierarchyFact { value } => (
                ProofStatus::Proven,
                if value.coverage == "complete" {
                    EvidenceCompleteness::Complete
                } else {
                    EvidenceCompleteness::Partial(
                        format!(
                            "Python hierarchy fact is open: outcome={}, reason={:?}",
                            value.outcome, value.reason
                        )
                        .into(),
                    )
                },
            ),
            CodeQueryResultValue::StructuralMatch { .. }
            | CodeQueryResultValue::Directive { .. }
            | CodeQueryResultValue::CppExpression { .. }
            | CodeQueryResultValue::Declaration { .. }
            | CodeQueryResultValue::File { .. }
            | CodeQueryResultValue::CandidateHop { .. }
            | CodeQueryResultValue::DispatchOutcome { .. }
            | CodeQueryResultValue::DispatchTarget { .. }
            | CodeQueryResultValue::MemberFamily { .. }
            | CodeQueryResultValue::MemberFamilyEdge { .. }
            | CodeQueryResultValue::ExpressionSite { .. }
            // An occurrence row is an exact parser fact about one token. Its
            // completeness question is per role and is answered by the query's
            // diagnostics, not by this per-row evidence judgement.
            | CodeQueryResultValue::Occurrence { .. }
            // A scope, a binding and a candidate row are each an exact record
            // of what one producer derived at one position; whether the *set*
            // is complete is per axis and is answered by the query's
            // diagnostics, exactly as for an occurrence.
            | CodeQueryResultValue::LexicalScope { .. }
            | CodeQueryResultValue::Binding { .. }
            | CodeQueryResultValue::ResolutionCandidate { .. }
            // The materialization rows follow the same reasoning (#1476):
            // each is an exact record of recorded provenance, and per-axis
            // completeness arrives through the query's diagnostics.
            | CodeQueryResultValue::GenerationSite { .. }
            | CodeQueryResultValue::Export { .. }
            | CodeQueryResultValue::DeclarationState { .. }
            // A configuration-fact row is an exact parser record of one
            // authored document fact (#3277); whether the ingested document
            // set is whole arrives through the query's diagnostics, never
            // through this per-row judgement.
            | CodeQueryResultValue::ConfigurationFact { .. }
            // A cross-domain row records one structurally proven pair or one
            // contributing row of a satisfied requirement (#3284); a key that
            // names several facts is the row's own `binding` column, and
            // input completeness arrives through the query's diagnostics.
            | CodeQueryResultValue::CrossDomain { .. }
            // The identity-route rows are parser facts with the same per-axis
            // completeness story (#1475).
            | CodeQueryResultValue::QualifiedPath { .. }
            | CodeQueryResultValue::PathSegment { .. } => {
                (ProofStatus::Proven, EvidenceCompleteness::Complete)
            }
            CodeQueryResultValue::Procedure { .. }
            | CodeQueryResultValue::ProgramPoint { .. }
            | CodeQueryResultValue::ControlEdge { .. }
            | CodeQueryResultValue::TypestateWitness { .. }
            | CodeQueryResultValue::AbsentMemberWitness { .. }
            | CodeQueryResultValue::TaintFinding { .. } => {
                unreachable!("semantic result evidence was handled above")
            }
        }
    };
    if item.provenance_truncated {
        completeness = EvidenceCompleteness::Partial("selector provenance was truncated".into());
    }
    (proof, completeness)
}

fn semantic_binding_quality(
    evidence: &CodeQuerySemanticEvidence,
) -> (ProofStatus, EvidenceCompleteness) {
    let proof = match evidence.proof {
        CodeQuerySemanticProof::Proven => ProofStatus::Proven,
        CodeQuerySemanticProof::Unproven => {
            ProofStatus::Unproven("selector semantic evidence is unproven".into())
        }
    };
    let completeness = match evidence.completeness {
        CodeQuerySemanticCompleteness::Complete => EvidenceCompleteness::Complete,
        CodeQuerySemanticCompleteness::Partial => {
            EvidenceCompleteness::Partial("selector semantic evidence is partial".into())
        }
    };
    (proof, completeness)
}

/// The evidence completeness one flow-state row carries (#1480).
///
/// `partial` is never silently upgraded: the uncovered axes travel into the
/// reason string so a policy reader sees which part of the derivation is
/// missing rather than a bare "incomplete".
fn flow_state_completeness(
    completeness: &str,
    uncovered_axes: &[&'static str],
) -> EvidenceCompleteness {
    derivation_completeness(completeness, "flow-state", uncovered_axes)
}

/// The evidence completeness one rewrite-path row carries (#1480).
fn rewrite_path_completeness(
    completeness: &str,
    uncovered_domains: &[&'static str],
) -> EvidenceCompleteness {
    derivation_completeness(completeness, "rewrite-path", uncovered_domains)
}

fn derivation_completeness(
    completeness: &str,
    derivation: &str,
    uncovered: &[&'static str],
) -> EvidenceCompleteness {
    if completeness == "complete" {
        EvidenceCompleteness::Complete
    } else {
        EvidenceCompleteness::Partial(
            format!(
                "{derivation} derivation does not cover [{}]",
                uncovered.join(", ")
            )
            .into(),
        )
    }
}

fn topology_completeness(completeness: &str) -> EvidenceCompleteness {
    if completeness == "complete" {
        EvidenceCompleteness::Complete
    } else {
        EvidenceCompleteness::Partial(
            "the workspace's declared build topology was not read in full".into(),
        )
    }
}

fn control_relation_completeness(
    completeness: &str,
    uncovered_relations: &[&'static str],
) -> EvidenceCompleteness {
    if completeness == "complete" {
        EvidenceCompleteness::Complete
    } else {
        EvidenceCompleteness::Partial(
            format!(
                "control-relation derivation does not cover [{}]",
                uncovered_relations.join(", ")
            )
            .into(),
        )
    }
}

fn proof_from_label(label: &str) -> ProofStatus {
    if label == "proven" {
        ProofStatus::Proven
    } else {
        ProofStatus::Unproven(format!("selector evidence is {label}").into())
    }
}

/// Whether one formal parameter slot names `expected`.
///
/// A slot carries every spelling the declaration gives one parameter, because
/// some languages name a formal twice (Swift's external and internal labels)
/// and some prefix it in source but not in a call (PHP's `$value`). Matching
/// any spelling is what lets one authored `(argument :name "value")` bind the
/// same formal in every language that declares it.
pub(super) fn parameter_names_match(names: &[String], expected: &str) -> bool {
    names
        .iter()
        .any(|name| parameter_name_matches(name, expected))
}

/// The single-spelling form of [`parameter_names_match`], for a name taken
/// from a call's keyword actual rather than from a declaration slot.
pub(super) fn parameter_name_matches(name: &str, expected: &str) -> bool {
    name == expected
        || name.strip_prefix('$') == Some(expected)
        || expected.strip_prefix('$') == Some(name)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    mod workspace_argument_proof;

    #[test]
    #[hardwon("#20807: an unrelated interface call must not weaken a proven workspace declaration")]
    fn workspace_exact_content_gap_proofs_are_row_local() {
        let source = r#"(policy :schema-version 1 :id "test.workspace-exact" :name "Workspace exact"
          :message "protocol" :severity error
          :analysis (analysis :type typestate :mode may
            :uncertainty (uncertainty :escape inconclusive)
            :subjects (subject-set :entries [(subject :id transfer :subject return-value
              :selector (rql :schema-version 1 (language java (resolved-call :resolves-to "com.acme.ledger.Ledger.openTransfer" :proof exact (call-bindings (call-shape (call :callee (name "openTransfer"))))))))])
            :automaton (automaton :states [opened violated] :initial opened :accepting-states [opened] :error-states [violated]
              :events [(event :id post :calls (calls :selector (rql :schema-version 1 (language java (resolved-call :resolves-to "com.acme.ledger.Transfer.post" :proof exact :receiver-type (assignable-to "com.acme.ledger.Transfer") (call-bindings (call-shape (call :callee (name "post"))))))) :subject receiver :phase after-normal-return))]
              :transitions [(transition :from opened :on post :to violated)] :terminal-expectations [])))"#;
        let project = InlineTestProject::with_language(Language::Java)
            .file("com/acme/ledger/Transfer.java", "package com.acme.ledger; public interface Transfer { void reserve(); void post(); void release(); }\n")
            .file("com/acme/ledger/Ledger.java", "package com.acme.ledger; public interface Ledger { Transfer openTransfer(String a, String b, long c); }\n")
            .file("Good.java", "import com.acme.ledger.Transfer; class Good { void run(Transfer t) { t.post(); } }\n")
            .file("Audit.java", "interface AuditLog { void post(); } class Audit { void run(AuditLog a) { a.post(); } }\n")
            .file("policy.rqlp", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let catalogs = Arc::new(crate::catalog::TaintCatalogRegistry::new_without_workspace(
            Default::default(),
        ));
        let mut registry = crate::registry::PolicyRegistry::new_for_workspace(
            project.root().to_path_buf(),
            catalogs,
            Default::default(),
        )
        .unwrap();
        let policy = registry
            .load_policy_path_with_analyzer("policy.rqlp", workspace.analyzer())
            .unwrap();
        let selector = policy
            .resolved_selectors()
            .iter()
            .find(|selector| selector.path.to_string().contains("/events/post/selector"))
            .expect("post selector");
        let (_, query) = selector.as_query().unwrap();
        assert!(executed_workspace_exact_call_binding_plan(&query.plan));
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "typestate",
            PolicyBudget::default().query_limits(),
            128,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        )
        .with_content_gap_retention();
        let (detailed, _) = session
            .execute_selector_query_core(query, CodeQueryExecutionScope::whole_workspace())
            .unwrap();
        let clean = detailed
            .result
            .results
            .iter()
            .find_map(|item| match &item.value {
                CodeQueryResultValue::CallBinding { value }
                    if value.path.ends_with("Good.java") && value.workspace_declaration_proven =>
                {
                    Some(value.as_ref().clone())
                }
                _ => None,
            })
            .expect("clean workspace source call has a producer proof");
        assert!(content_gapped_call_binding_row_is_exact(&clean, true));
        for (name, mutate) in [
            (
                "missing producer proof",
                (|v: &mut CodeQueryCallBinding| v.workspace_declaration_proven = false)
                    as fn(&mut CodeQueryCallBinding),
            ),
            ("defaulted row", |v: &mut CodeQueryCallBinding| {
                v.terminal = false;
                v.argument_id = None;
                v.binding_kind = Some("defaulted");
            }),
            ("non-empty terminal", |v: &mut CodeQueryCallBinding| {
                v.terminal = true;
                v.actual_count = 1;
                v.bound_count = 0;
            }),
            ("partial coverage", |v: &mut CodeQueryCallBinding| {
                v.coverage = "incomplete"
            }),
        ] {
            let mut row = clean.clone();
            row.selector_exact = false;
            row.dispatch_coverage = "open";
            mutate(&mut row);
            assert!(
                !content_gapped_call_binding_row_is_exact(&row, true),
                "{name}"
            );
        }
        let selected = session
            .select_for_binding(selector, true)
            .expect("content gap retains sites");
        assert!(
            !session
                .take_retained_incomplete_content_gap_selectors()
                .is_empty()
        );
        assert!(
            selected
                .iter()
                .any(|site| site.file.rel_path().ends_with("Good.java")
                    && matches!(site.proof, ProofStatus::Proven)
                    && matches!(site.completeness, EvidenceCompleteness::Complete))
        );
        assert!(
            !selected
                .iter()
                .any(|site| site.file.rel_path().ends_with("Audit.java"))
        );

        let gapped_project = InlineTestProject::with_language(Language::Java)
            .file("com/acme/ledger/Transfer.java", "package com.acme.ledger; public interface Transfer { void reserve(); void post(); void release(); }\n")
            .file("com/acme/ledger/Ledger.java", "package com.acme.ledger; public interface Ledger { Transfer openTransfer(String a, String b, long c); }\n")
            .file("Gapped.java", "import com.acme.ledger.Transfer; class Gapped implements org.missing.Deserializer { void run(Transfer t) { t.post(); } }\n")
            .file("policy.rqlp", source).build();
        let gapped_workspace = gapped_project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let catalogs = Arc::new(crate::catalog::TaintCatalogRegistry::new_without_workspace(
            Default::default(),
        ));
        let mut registry = crate::registry::PolicyRegistry::new_for_workspace(
            gapped_project.root().to_path_buf(),
            catalogs,
            Default::default(),
        )
        .unwrap();
        let policy = registry
            .load_policy_path_with_analyzer("policy.rqlp", gapped_workspace.analyzer())
            .unwrap();
        let gapped_selector = policy
            .resolved_selectors()
            .iter()
            .find(|selector| selector.path.to_string().contains("/events/post/selector"))
            .unwrap();
        let mut gapped_session = PolicySelectorSession::new(
            &gapped_workspace,
            &flow,
            "typestate",
            PolicyBudget::default().query_limits(),
            128,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        )
        .with_content_gap_retention();
        let (_, gapped_query) = gapped_selector.as_query().unwrap();
        let (gapped_result, _) = gapped_session
            .execute_selector_query_core(gapped_query, CodeQueryExecutionScope::whole_workspace())
            .unwrap();
        assert!(
            gapped_result
                .result
                .results
                .iter()
                .all(|item| match &item.value {
                    CodeQueryResultValue::CallBinding { value } =>
                        !value.workspace_declaration_proven,
                    _ => true,
                })
        );
        match gapped_session.select_for_binding(gapped_selector, true) {
            Ok(sites) => {
                assert!(
                    !sites
                        .iter()
                        .any(|site| site.file.rel_path().ends_with("Gapped.java")
                            && matches!(site.proof, ProofStatus::Proven)
                            && matches!(site.completeness, EvidenceCompleteness::Complete))
                )
            }
            Err(PolicySelectorSessionError::Incomplete { detail, .. }) => {
                assert!(detail.contains("Gapped"), "{detail}")
            }
            Err(error) => panic!("unexpected selector failure: {error:?}"),
        }

        let plan = query.plan.clone();
        let mut projected = plan.clone();
        projected.steps.push(
            CodeQuery::from_source("(project :columns [id] (call :callee (name \"post\")))")
                .unwrap()
                .plan
                .steps
                .pop()
                .unwrap(),
        );
        assert!(!executed_workspace_exact_call_binding_plan(&projected));
        let mut annotation = plan.clone();
        annotation.steps.push(QueryStep::CallArgument(
            CallArgumentSelector::FormalAnnotationType("Example".into()),
        ));
        assert!(!executed_workspace_exact_call_binding_plan(&annotation));
        let mut external = plan.clone();
        let filter = external
            .steps
            .iter_mut()
            .find_map(|step| match step {
                QueryStep::ResolvedCall(filter) => Some(filter),
                _ => None,
            })
            .unwrap();
        let brokk_bifrost_rql_api::query::CallIdentity::Qualified {
            resolved: Some(identity),
            ..
        } = &mut filter.resolves_to
        else {
            panic!("resolved workspace locator")
        };
        identity.kind = brokk_bifrost_rql_api::query::ResolvedCallIdentityKind::ActiveSemanticModel;
        let mut external_union = plan.clone();
        external_union.source = CodeQueryPlanSource::Set {
            op: brokk_bifrost_rql_api::query::SetOperator::Union,
            branches: vec![plan.clone(), external],
        };
        external_union.steps.clear();
        assert!(!executed_workspace_exact_call_binding_plan(&external_union));
        let mut mixed = plan.clone();
        mixed.source = CodeQueryPlanSource::Set {
            op: brokk_bifrost_rql_api::query::SetOperator::Union,
            branches: vec![plan.clone(), projected],
        };
        mixed.steps.clear();
        assert!(!executed_workspace_exact_call_binding_plan(&mixed));
        let mut union = plan.clone();
        union.source = CodeQueryPlanSource::Set {
            op: brokk_bifrost_rql_api::query::SetOperator::Union,
            branches: vec![plan.clone(), plan.clone()],
        };
        union.steps.clear();
        assert!(executed_workspace_exact_call_binding_plan(&union));
        for operator in [
            brokk_bifrost_rql_api::query::SetOperator::Except,
            brokk_bifrost_rql_api::query::SetOperator::Intersect,
        ] {
            let mut excluded = union.clone();
            if let CodeQueryPlanSource::Set { op, .. } = &mut excluded.source {
                *op = operator;
            }
            assert!(!executed_workspace_exact_call_binding_plan(&excluded));
        }
        let mut outer_steps = union;
        outer_steps.steps.push(plan.steps[0].clone());
        assert!(!executed_workspace_exact_call_binding_plan(&outer_steps));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#17818: verdict-only evidence passed policy artifact reuse gates"
    )]
    fn artifact_read_gate_rejects_verdict_only_and_keeps_reuse_refusal() {
        let clean = ReadLedger::new();
        assert!(artifact_reads_admitted(&clean));
        clean.refuse_read_reuse();
        assert!(artifact_reads_admitted(&clean));
        let capped = ReadLedger::new();
        capped.join_verdict(ReuseVerdict::ExecutionDependent(
            ExecutionCause::ConfiguredCap,
        ));
        assert_eq!(capped.execution_dependences(), 0);
        assert!(!capped.reuse_refused());
        assert!(!artifact_reads_admitted(&capped));
    }

    #[test]
    fn guarded_path_quality_separates_feasibility_and_completeness() {
        for feasibility in ["constant_proven", "represented_cfg_path"] {
            for complete in [true, false] {
                let row = serde_json::from_value(serde_json::json!({
                    "path_id": "test-path",
                    "direction": "outgoing", "depth": 0,
                    "procedure": {"file": "test.rs", "name": "entry"},
                    "entry": {"file": "test.rs", "name": "entry"},
                    "event": {"kind": "call", "file": "test.rs", "operands": []},
                    "guards": [], "calls": [], "prior": [], "held": [], "loops": [], "open": [],
                    "continuation": {"kind": "raise", "complete": true},
                    "feasibility": feasibility, "complete": complete
                }))
                .unwrap();
                let item = CodeQueryResultItem {
                    value: CodeQueryResultValue::GuardedPath {
                        value: Box::new(row),
                    },
                    provenance: Vec::new(),
                    provenance_truncated: false,
                    row_projection: Vec::new(),
                };
                let (proof, completeness) = selected_site_quality(&item);
                match feasibility {
                    "constant_proven" => assert!(matches!(proof, ProofStatus::Proven)),
                    _ => assert!(matches!(proof, ProofStatus::Unproven(_))),
                }
                if complete {
                    assert!(matches!(completeness, EvidenceCompleteness::Complete));
                } else {
                    assert!(matches!(completeness, EvidenceCompleteness::Partial(_)));
                }
            }
        }
    }

    #[test]
    fn guarded_path_quality_marks_conditional_and_cfg_gated_raises_unproven() {
        let cases = [
            (Some("conditional_assertion"), None, false),
            (
                Some("conditional_debug_assertion"),
                Some("debug_assertions"),
                false,
            ),
            (None, Some("debug_assertions"), false),
            (Some("unconditional_on_entry"), None, true),
        ];
        for (raise_certainty, cfg_gate, expect_proven) in cases {
            let row = serde_json::from_value(serde_json::json!({
                "path_id": "test-raise",
                "direction": "outgoing", "depth": 0,
                "procedure": {"file": "test.rs", "name": "entry"},
                "entry": {"file": "test.rs", "name": "entry"},
                "event": {
                    "kind": "raise",
                    "file": "test.rs",
                    "operands": [],
                    "raise_certainty": raise_certainty,
                    "cfg_gate": cfg_gate
                },
                "guards": [], "calls": [], "prior": [], "held": [], "loops": [], "open": [],
                "continuation": {"kind": "fallthrough", "complete": true},
                "feasibility": "constant_proven", "complete": true
            }))
            .unwrap();
            let item = CodeQueryResultItem {
                value: CodeQueryResultValue::GuardedPath {
                    value: Box::new(row),
                },
                provenance: Vec::new(),
                provenance_truncated: false,
                row_projection: Vec::new(),
            };
            let (proof, completeness) = selected_site_quality(&item);
            assert_eq!(
                matches!(proof, ProofStatus::Proven),
                expect_proven,
                "raise_certainty={raise_certainty:?}, cfg_gate={cfg_gate:?}: {proof:?}"
            );
            assert!(matches!(completeness, EvidenceCompleteness::Complete));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15808: selector compilation order changed narrowed binding evidence"
    )]
    fn rust_candidate_scoping_is_independent_of_policy_selector_order() {
        use brokk_bifrost_core::execution_memory_budget::RequestMemoryBudget;
        let broad = r#"(sink :id broad :display-name "broad" :categories [test.sink]
            :selector (rql :schema-version 1 (language rust
                (call-bindings (call-shape (call)))))
            :dangerous-operand receiver :accepts [untrusted])"#;
        let narrow = r#"(sink :id narrow :display-name "narrow" :categories [test.sink]
            :selector (rql :schema-version 1 (language rust
                (resolved-call :resolves-to "selector_order.Sink.target" :proof exact
                    (call-bindings (call-shape (call))))))
            :dangerous-operand receiver :accepts [untrusted])"#;
        let policy_source = |entries: String| {
            format!(
                r#"(policy :schema-version 1
            :id test.selector-order :name "Selector order" :message "test" :severity warning
            :analysis (analysis :type taint :mode may
                :sources (endpoint-set :entries [
                    (source :id text :display-name "text" :categories [test.input]
                        :selector (rql :schema-version 1 (language rust (string_literal)))
                        :bind matched-value :labels [untrusted])])
                :sinks (endpoint-set :entries [{entries}])))"#
            )
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"selector_order\"\nversion = \"0.0.0\"\nedition = \"2021\"\n")
            .file("src/lib.rs", "pub struct Sink; impl Sink { pub fn target(&self) {} pub fn other(&self) {} }\npub fn run() { let known = Sink; known.target(); known.other(); let mut sink = Sink; sink = Sink; sink.target(); let bytes = [7_u8; 19]; let _: Missing = bytes.into(); bytes.into().expect(\"conversion\"); }\n")
            .file("broad-first.rqlp", policy_source(format!("{broad}\n{narrow}")))
            .file("narrow-first.rqlp", policy_source(format!("{narrow}\n{broad}")))
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = brokk_bifrost_core::CancellationToken::new();
        assert!(matches!(
            workspace
                .ensure_resolution_for_languages(&[Language::Rust], &cancellation, &cancellation)
                .unwrap(),
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ));
        let file = project.file("src/lib.rs");
        let facts = workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(&file))
            .unwrap();
        let source = workspace.analyzer().indexed_source(&file).unwrap();
        let call = facts
            .nodes()
            .iter()
            .find(|node| &source[node.range.start_byte..node.range.end_byte] == "sink.target()")
            .unwrap();
        assert!(
            call.call_site
                .as_ref()
                .unwrap()
                .callee_name_fixed_by_method_syntax
        );
        assert!(call.call_site.as_ref().unwrap().callee_provenance.as_ref().is_some_and(|fact|
            fact.provenance == brokk_bifrost_core::analyzer::structural::callable::CalleeProvenance::Unknown
        ), "the retained candidate must run provenance refinement");
        for text in ["known.target()", "known.other()"] {
            let call = facts
                .nodes()
                .iter()
                .find(|node| &source[node.range.start_byte..node.range.end_byte] == text)
                .unwrap();
            assert!(call.call_site.as_ref().unwrap().callee_provenance.as_ref().is_some_and(|fact|
                fact.provenance == brokk_bifrost_core::analyzer::structural::callable::CalleeProvenance::Declared
            ), "{text} must bypass refinement");
        }
        let mut tight_capacity = None;
        let mut default_narrow_answer = None;
        for tight in [false, true] {
            let mut narrow_peak = 0usize;
            let mut observed = std::collections::BTreeMap::<_, Vec<_>>::new();
            for (path, order) in [
                ("broad-first.rqlp", ["broad", "narrow"]),
                ("narrow-first.rqlp", ["narrow", "broad"]),
            ] {
                let catalogs = Arc::new(
                    crate::catalog::TaintCatalogRegistry::new_without_workspace(Default::default()),
                );
                let mut registry = crate::registry::PolicyRegistry::new_for_workspace(
                    project.root().to_path_buf(),
                    catalogs,
                    Default::default(),
                )
                .unwrap();
                let policy = registry
                    .load_policy_path_with_analyzer(path, workspace.analyzer())
                    .unwrap();
                let store = std::sync::Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
                let store: &std::sync::Mutex<dyn crate::units::PolicyUnitStore> = &store;
                let changed =
                    brokk_bifrost_analysis::analyzer::ChangedFacts::between(&workspace, &workspace);
                let snapshot = crate::units::workspace_snapshot(&workspace).unwrap();
                let incremental = PolicyIncrementalContext::new(
                    store,
                    &workspace,
                    &changed,
                    crate::units::WorkspaceUnitInputs::of(&workspace, None, None),
                    crate::units::IncrementalBaseState::Evaluated,
                    crate::units::UnitSnapshots::of(snapshot),
                );
                let budget = PolicyBudget::default();
                let query_limits = budget.query_limits();
                let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
                let units = SelectorUnits::new(policy, &incremental, &budget, &workspace, &flow);
                let cancellation = CancellationToken::default();
                let _request =
                    brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
                let request_memory = RequestMemoryBudget::new(query_limits.max_pipeline_bytes);
                let _memory_scope =
                    crate::evaluator::PolicyMemoryScope::install(ExecutionMemoryBudget::new(
                        query_limits.max_pipeline_bytes,
                        Some(request_memory.clone()),
                    ));
                let session = PolicySelectorSession::new(
                    &workspace,
                    &flow,
                    "test",
                    query_limits,
                    64,
                    &cancellation,
                    CodeQueryExecutionScope::whole_workspace(),
                );
                assert!(session.call_target_outcomes.is_some());
                for name in order {
                    let sink = policy
                        .resolved_taint()
                        .unwrap()
                        .sinks
                        .iter()
                        .find(|sink| sink.definition.display_name == name)
                        .unwrap();
                    let selector = policy
                        .resolved_selectors()
                        .iter()
                        .find(|selector| selector.path == sink.definition.selector_path)
                        .unwrap();
                    let query = session.selector_query(selector).unwrap();
                    // Use the compiler's own unit execution and receipt projection;
                    // no selector-specific capture is installed by the test.
                    #[cfg(feature = "test-support")]
                    let before = session.binding_candidate_count_for_test();
                    // Always measure this cache: it is compiled into the lib
                    // test build through the analysis dev-dependency's
                    // `test-support` feature. Leaving it out under default
                    // features would calibrate the tight budget without the
                    // optional request charge it is meant to evict.
                    let retained_cache = session
                        .call_target_outcomes
                        .as_ref()
                        .unwrap()
                        .retained_bytes_for_test();
                    // Leave less than the narrow peak free at the request level
                    // when broad batches are resident. The required query must
                    // evict them even while its policy scoped peak is active.
                    let _tight_peak = (tight && name == "narrow")
                        .then(|| session.memory_budget.begin_scope_peak());
                    let _other_required = if tight && name == "narrow" {
                        assert_eq!(session.memory_budget.local_live_bytes(), 0);
                        let headroom = if retained_cache > 0 {
                            let required_peak = tight_capacity.unwrap() - 1024;
                            required_peak - (retained_cache / 2).min(required_peak / 2)
                        } else {
                            tight_capacity.unwrap()
                        };
                        let reservation = session
                            .memory_budget
                            .try_reserve(
                                session.memory_budget.local_capacity_bytes()
                                    - retained_cache
                                    - headroom,
                            )
                            .expect("required setup leaves the optional cache resident");
                        assert_eq!(
                            session
                                .call_target_outcomes
                                .as_ref()
                                .unwrap()
                                .retained_bytes_for_test(),
                            retained_cache
                        );
                        Some(reservation)
                    } else {
                        None
                    };
                    let (executed, reads, _) = session.run_selector_unit_query(
                        &units,
                        selector,
                        &query,
                        &project.file("src/lib.rs"),
                        query_limits,
                    );
                    if tight && name == "narrow" && retained_cache > 0 {
                        assert_eq!(
                            session
                                .call_target_outcomes
                                .as_ref()
                                .unwrap()
                                .retained_bytes_for_test(),
                            0,
                            "narrow required allocations must evict the broad request cache"
                        );
                    }
                    if tight && name == "broad" {
                        assert!(
                            session
                                .call_target_outcomes
                                .as_ref()
                                .unwrap()
                                .retained_bytes_for_test()
                                > 0,
                            "the broad control must actually retain optional outcomes"
                        );
                    }
                    #[cfg(feature = "test-support")]
                    if !tight || name == "narrow" {
                        assert_eq!(
                            session.binding_candidate_count_for_test() - before,
                            if name == "broad" && !tight { 6 } else { 2 },
                            "bound candidates for {name}"
                        );
                    }
                    if name == "broad" && !tight {
                        assert!(
                            executed.unit.diagnostics.iter().any(|diagnostic| matches!(
                                diagnostic.incompleteness,
                                brokk_bifrost_rql::Incompleteness::Operational(
                                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider
                                )
                            )),
                            "the broad control must exercise a provider refusal"
                        );
                    }
                    if name == "narrow" {
                        assert_eq!(
                            executed.unit.rows.len(),
                            2,
                            "tight budget must preserve both narrow answers"
                        );
                        assert!(
                            !executed.unit.diagnostics.iter().any(|diagnostic| matches!(
                                diagnostic.incompleteness,
                                brokk_bifrost_rql::Incompleteness::Operational(
                                    brokk_bifrost_rql::DiagnosticExecutionCause::Budget
                                )
                            )),
                            "narrow selector lost required headroom"
                        );
                        // Calibrate physical eviction from the fresh narrow-first session.
                        // The persisted replay peak is logical and can differ.
                        if !tight && path == "narrow-first.rqlp" {
                            narrow_peak = session.memory_budget.local_peak_bytes();
                        }
                        assert!(
                            reads.is_some(),
                            "the narrowed selector must retain a read projection"
                        );
                    }
                    let mut reads = reads;
                    if let Some(reads) = &mut reads {
                        reads.sort();
                    }
                    {
                        let mut causes = executed
                            .unit
                            .diagnostics
                            .iter()
                            .map(|diagnostic| {
                                format!("{:?}:{:?}", diagnostic.code, diagnostic.incompleteness)
                            })
                            .collect::<Vec<_>>();
                        causes.sort();
                        causes.dedup();
                        observed.entry(name).or_default().push((
                            executed.unit.rows.len(),
                            format!("{:?}", executed.unit.diagnostics),
                            format!("{:?}", executed.unit.completion),
                            causes,
                            reads,
                        ));
                    }
                }
            }
            let narrow = &observed["narrow"][0];
            let answer = (narrow.0, narrow.2.clone());
            if tight {
                assert_eq!(
                    Some(answer),
                    default_narrow_answer,
                    "tight retention must not change the narrow answer/completion"
                );
            } else {
                default_narrow_answer = Some(answer);
                assert!(narrow_peak > 0);
                tight_capacity = Some(narrow_peak.saturating_add(1024));
                assert!(
                    tight_capacity.unwrap()
                        < PolicyBudget::default().query_limits().max_pipeline_bytes
                );
            }
            for (name, snapshots) in observed {
                assert_eq!(snapshots.len(), 2);
                if !tight || name == "narrow" {
                    assert_eq!(snapshots[0], snapshots[1], "selector {name}, tight={tight}");
                }
            }
        }
    }

    #[cfg(feature = "test-support")]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15808: fallback policy pipeline and optional cache escaped their shared cap"
    )]
    fn fallback_policy_budget_shares_cap_and_evicts_cache() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"fallback_budget\"\nversion = \"0.0.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "pub fn f(_: i32) {} pub fn run() { f(1); f(2); }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cap = 16 * 1024 * 1024;
        let limits = CodeQueryExecutionLimits {
            max_pipeline_bytes: cap,
            ..CodeQueryExecutionLimits::default()
        };
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let cancellation = CancellationToken::default();
        let session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            limits,
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let request = session
            .memory_budget
            .shared()
            .expect("fallback has a request parent");
        let cache = session.call_target_outcomes.as_ref().expect("shared cache");
        let query =
            CodeQuery::from_sexp("(language rust (call-bindings (call-shape (call))))").unwrap();
        let result = brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace_in_scope(
            &workspace, &flow, &query, limits, None,
            CodeQueryExecutionScope::whole_workspace()
                .with_execution_memory_budget(Arc::clone(&session.memory_budget))
                .with_optional_shared_call_target_outcomes(Some(cache)),
        );
        assert_eq!(result.result.results.len(), 2);
        drop(result);
        let retained = cache.retained_bytes_for_test();
        assert!(retained > 0 && request.live_bytes() >= retained);
        assert!(request.peak_bytes() <= cap);
        let _peak = session.memory_budget.begin_scope_peak();
        let reservation = session
            .memory_budget
            .try_reserve(cap)
            .expect("pipeline pressure evicts cache");
        assert_eq!(cache.retained_bytes_for_test(), 0);
        assert_eq!(request.live_bytes(), cap);
        assert!(request.peak_bytes() <= cap);
        drop(reservation);
        assert_eq!(request.live_bytes(), 0);
        let supplied = brokk_bifrost_core::execution_memory_budget::RequestMemoryBudget::new(cap);
        let budget = crate::evaluator::policy_execution_budget(cap, Some(&supplied));
        assert!(Arc::ptr_eq(budget.shared().unwrap(), &supplied));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16490: many model observations hid the original selector failure and exceeded the diagnostic limit"
    )]
    fn model_observations_respect_taint_diagnostic_limit() {
        let path = "/analysis/sinks/entries/socket-bind/selector";
        let completion = CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::SemanticAnalysisPartial],
        };
        let failure = "app.py:9: call_bindings retained an incomplete callee lookup".to_owned();
        let observations = (0..100)
            .map(|id| format!("provider-{id}: different ID {}", "x".repeat(120)))
            .collect::<Vec<_>>();
        let message = bounded_taint_selector_message(
            path,
            &completion,
            std::slice::from_ref(&failure),
            "",
            &observations,
        );
        assert!(message.len() <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES);
        assert!(message.contains(path), "{message}");
        assert!(message.contains("Incomplete"), "{message}");
        assert!(message.contains(&failure), "{message}");
        assert!(message.contains("total_items=101"), "{message}");
        assert!(message.contains("omitted_items="), "{message}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: selected-source retention refusal lost transient read provenance"
    )]
    fn selected_factory_refusals_reach_captured_read_channels() {
        use brokk_bifrost_analysis::analyzer::OuterRequest;
        use brokk_bifrost_flow::value_flow::{ValueFlowRetentionBudget, ValueFlowRetentionScope};

        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "pub fn run() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        // Capture the production resolver, including its real root allocation.
        // Nested forwarding checks the observing caller's channels, not messages.
        let observe = |scope: Option<&Arc<ValueFlowRetentionScope>>| {
            let ((factory, child), parent) = capture_query_reads(workspace.analyzer(), || {
                capture_query_reads(workspace.analyzer(), || {
                    selected_source_factory(workspace.analyzer(), scope)
                })
            });
            assert_eq!(parent.channels(), child.channels());
            (factory, parent.channels())
        };
        let (missing, reads) = observe(None);
        assert!(matches!(
            missing,
            Err(
                brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                    brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider
                )
            )
        ));
        assert!(reads.execution_dependences > 0);
        assert_eq!(reads.budget_dependences, 0);

        let capped_request = OuterRequest::new();
        let capped_budget = ValueFlowRetentionBudget::new(1, 1);
        let capped = ValueFlowRetentionScope::bind(&capped_request, &capped_budget).unwrap();
        let (refused, reads) = observe(Some(&capped));
        assert!(matches!(
            refused,
            Err(
                brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                    brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget
                )
            )
        ));
        assert!(reads.budget_dependences > 0);
        assert_eq!(reads.execution_dependences, reads.budget_dependences);
        assert_eq!(capped_budget.retained_plan_bytes(), 0);

        let outer = OuterRequest::new();
        let budget = ValueFlowRetentionBudget::new(1 << 20, 1 << 20);
        let scope = ValueFlowRetentionScope::bind(&outer, &budget).unwrap();
        let (factory, reads) = observe(Some(&scope));
        assert!(factory.is_ok());
        assert_eq!(reads.execution_dependences, 0);
        assert_eq!(reads.budget_dependences, 0);
        let (alias, reads) = observe(Some(&scope));
        assert!(Arc::ptr_eq(
            factory.as_ref().unwrap(),
            alias.as_ref().unwrap()
        ));
        assert_eq!(reads.execution_dependences, 0);
        assert_eq!(reads.budget_dependences, 0);
        outer.close();
        let (closed, reads) = observe(Some(&scope));
        assert!(matches!(
            closed,
            Err(
                brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                    brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider
                )
            )
        ));
        assert!(reads.execution_dependences > 0);
        assert_eq!(reads.budget_dependences, 0);
    }

    #[test]
    fn structural_candidate_enumeration_whitelist_and_limits() {
        use super::candidate_enumeration::*;
        let source = "(resolved-call :resolves-to \"java.nio.file.Files.newInputStream\" :proof declared (language java (call-bindings (call-shape (call :callee (name \"open\"))))))";
        let query = CodeQuery::from_source(source).unwrap();
        let selector = WhitelistedCallSelector::check(&query).expect("whitelisted pipeline");
        assert_eq!(selector.target_fqn, "java.nio.file.Files.newInputStream");
        assert_eq!(selector.callee_name, "open");
        assert_eq!(selector.language, Language::Java);
        for steps in [
            vec![QueryStep::CallShape, query.plan.steps[2].clone()],
            vec![
                QueryStep::CallShape,
                QueryStep::CallBindings,
                QueryStep::FileOf,
            ],
            {
                let mut steps = query.plan.steps.clone();
                steps.push(QueryStep::FileOf);
                steps
            },
        ] {
            let mut other = query.clone();
            other.plan.steps = steps;
            assert!(WhitelistedCallSelector::check(&other).is_none());
        }
        let code = "class App { void run() { open(); other(); open(); } }";
        let project = InlineTestProject::with_language(Language::Java)
            .file("App.java", code)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let _request =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let inventory =
            CompleteStructuralCandidateEnumeration::enumerate(&mut session, &selector).unwrap();
        let candidates = inventory.candidates();
        assert_eq!(candidates.len(), 2);
        assert!(
            candidates
                .iter()
                .all(|c| c.file.rel_path() == std::path::Path::new("App.java"))
        );
        assert_eq!(
            candidates
                .iter()
                .map(|c| c.span.clone())
                .collect::<Vec<_>>(),
            vec![25..31, 42..48]
        );
        let scope = session.execution_scope.clone();
        let (captured, receipts) = inventory
            .execute(&mut session, &selector, &query, scope)
            .unwrap();
        assert!(
            receipts.take().is_some(),
            "execution must reach split receipt producer"
        );
        let ordinary = session.execute_selector_query(&query).unwrap();
        assert_eq!(captured.result.results.len(), ordinary.result.results.len());
        assert_eq!(captured.result.completion(), ordinary.result.completion());
        // A complete structural inventory does not turn a filtered-away row
        // into a rejection. Missing proof remains an explicit silent drop.
        let locations = candidate_locations(inventory.candidates());
        let selected = selected_candidate_bindings(&locations, &captured).unwrap();
        for candidate in inventory.candidates() {
            let outcome = outcome_for(candidate, &selected, &HashSet::new(), Vec::new());
            assert!(
                matches!(outcome, CandidateOutcome::Undecided { reasons } if matches!(reasons.as_slice(), [CandidateReason::SilentDrop]))
            );
            let gap = brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ArtifactUnavailable(
                "test missing artifact".into(),
            );
            assert!(
                matches!(outcome_for(candidate, &selected, &HashSet::new(), vec![gap]), CandidateOutcome::Undecided { reasons } if matches!(reasons.as_slice(), [CandidateReason::Read(_)]))
            );
        }
        let first = &inventory.candidates()[0];
        let isolated_receipts =
            brokk_bifrost_rql_api::structural::search::call_binding_receipts::CallBindingReadReceipts::default();
        let anchors = std::sync::Arc::new(
            brokk_bifrost_rql_api::structural::search::owned_calls::OwnedCallAnchors::new(
                first.file.clone(),
                vec![first.span.clone()],
                inventory
                    .candidates()
                    .iter()
                    .map(|candidate| candidate.span.clone())
                    .collect(),
            ),
        );
        let (mut isolated, semantic_receipt) = session
            .execute_selector_query_core(
                &query,
                CodeQueryExecutionScope::whole_workspace()
                    .with_owned_call_anchors(anchors)
                    .with_isolated_call_binding_receipts(isolated_receipts.clone()),
            )
            .unwrap();
        session
            .charge_query_semantic_work(isolated.work.semantic, semantic_receipt)
            .unwrap();
        assert!(
            isolated_receipts.take_isolated().is_some(),
            "isolated call-binding boundary must run"
        );
        isolated.work.semantic.budget_exhausted = true;
        assert!(
            global_stop(&isolated),
            "a budget stop cannot enter candidate isolation"
        );
        let non_whitelisted = CodeQuery::from_source("(language java (call))").unwrap();
        assert!(
            session
                .classify_selector_candidates(&non_whitelisted)
                .unwrap()
                .is_none()
        );
        let mut limited = query.clone();
        limited.limit = 1;
        let limited = WhitelistedCallSelector::check(&limited).unwrap();
        assert!(matches!(
            CompleteStructuralCandidateEnumeration::enumerate(&mut session, &limited),
            Err(CandidateEnumerationRefusal::Truncated)
        ));
    }

    #[test]
    fn selected_summary_record_follows_the_authored_proof_only() {
        let accepted = |proves, exact, proof, digest, record| {
            accepted_summary_record(proves, exact, proof, digest, record)
        };
        let expected = Some(("pack-digest".to_owned(), "summary-id".to_owned()));
        assert_eq!(
            accepted(
                false,
                true,
                Some("authored_summary"),
                Some("pack-digest"),
                Some("summary-id")
            ),
            expected,
            "declaration origin is not an input: model and source targets alike"
        );
        for (proves, exact, proof) in [
            (true, true, Some("authored_summary")),
            (false, false, Some("authored_summary")),
            (false, true, Some("derived")),
            (false, true, None),
        ] {
            assert_eq!(
                accepted(
                    proves,
                    exact,
                    proof,
                    Some("pack-digest"),
                    Some("summary-id")
                ),
                None
            );
        }
        assert_eq!(
            accepted(
                false,
                true,
                Some("authored_summary"),
                Some("pack-digest"),
                None
            ),
            None
        );
    }

    #[test]
    fn selected_model_record_rejects_incomplete_candidate_provenance() {
        let selected = accepted_model_record(
            true,
            true,
            false,
            Some("semantic_model"),
            false,
            Some("pack-digest"),
            Some("member-id"),
        );
        assert_eq!(selected, Some(("pack-digest".into(), "member-id".into())));
        assert_eq!(
            accepted_model_record(
                true,
                false,
                true,
                Some("semantic_model"),
                false,
                Some("pack-digest"),
                Some("member-id")
            ),
            selected,
            "a receiver-only Unique external binding has no rendered target"
        );
        // A partial pack can supply this exact selected member: pack-wide
        // completeness is deliberately absent from the acceptance test.
        assert_eq!(
            accepted_model_record(
                true,
                false,
                false,
                Some("semantic_model"),
                false,
                Some("pack-digest"),
                Some("member-id")
            ),
            None
        );
        assert_eq!(
            accepted_model_record(
                false,
                true,
                true,
                Some("semantic_model"),
                false,
                Some("pack-digest"),
                Some("member-id")
            ),
            None
        );
        assert_eq!(
            accepted_model_record(
                true,
                true,
                true,
                Some("semantic_model"),
                true,
                Some("pack-digest"),
                Some("member-id")
            ),
            None
        );
    }
    use crate::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use crate::{
        PolicyBudget, PolicySelectorPath, PolicySourceIdentity, SchemaVersionOrigin,
        SchemaVersionResolution, SelectorOrigin,
    };
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        CatalogOptions, CompilerOptions, SemanticModelActivationEvidence,
        SemanticModelActivationRequest, SemanticModelRuntimeLimits, SemanticModelRuntimeOutcome,
        SemanticPackCatalog, SessionPackSource, SessionPackSourceKind, SourceFormat,
        acquire_active_semantic_models, compile_source,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
    use brokk_bifrost_rql_api::query::CodeQuery;
    use brokk_bifrost_test_macros::hardwon;

    const EXACT_EXTERNAL_RECEIVER_MODEL: &str = r#"{
  "schema_version": 2,
  "pack_id": "bifrost.test.go.external-receiver",
  "version": "1.0.0",
  "producer": { "name": "bifrost-test", "version": "1.0.0" },
  "language": "go",
  "ecosystem": "go",
  "compatibility": { "bifrost": ">=0.10.6, <1.0.0", "toolchains": [] },
  "provenance": { "source": "test fixture", "revision": "1" },
  "license": "MIT",
  "completeness": "complete",
  "safety": { "generated_code_only": false, "review_required": false },
  "shards": [{
    "id": "go.external.receiver.declarations",
    "activation": [{}],
    "payload": {
      "kind": "declaration_facts",
      "types": [{
        "id": "type.external-module",
        "name": "example.com/external",
        "type_kind": "module",
        "visibility": "package",
        "is_abstract": false,
        "is_sealed": false,
        "has_explicit_type_terms": false,
        "type_parameters": [],
        "type_parameter_constraints": [],
        "embedded_types": [],
        "hierarchy": [],
        "aliases": ["external"],
        "extension_surfaces": [],
        "locator": {
          "kind": "artifact",
          "path": "src/example.com/external/file.go",
          "symbol": "example.com/external"
        }
      }, {
        "id": "type.external-resource",
        "name": "example.com/external.Resource",
        "type_kind": "struct",
        "visibility": "public",
        "is_abstract": false,
        "is_sealed": false,
        "has_explicit_type_terms": false,
        "type_parameters": [],
        "type_parameter_constraints": [],
        "embedded_types": [],
        "hierarchy": [],
        "aliases": [],
        "extension_surfaces": [],
        "locator": {
          "kind": "artifact",
          "path": "src/example.com/external/file.go",
          "symbol": "example.com/external.Resource"
        }
      }],
      "members": [{
        "id": "member.external-open",
        "owner": "type.external-module",
        "name": "Open",
        "member_kind": "function",
        "visibility": "public",
        "is_static": true,
        "is_abstract": false,
        "is_virtual": false,
        "signature": {
          "type_parameters": [],
          "parameters": [],
          "returns": {
            "kind": "tuple",
            "elements": [{
              "kind": "pointer",
              "element": {
                "kind": "declared",
                "id": "type.external-resource",
                "arguments": [],
                "nullable": false
              }
            }, {
              "kind": "named",
              "name": "error",
              "arguments": [],
              "nullable": false
            }]
          }
        },
        "aliases": [],
        "locator": {
          "kind": "artifact",
          "path": "src/example.com/external/file.go",
          "symbol": "example.com/external.Open"
        }
      }, {
        "id": "member.external-resource-read",
        "owner": "type.external-resource",
        "name": "Read",
        "member_kind": "method",
        "visibility": "public",
        "is_static": false,
        "is_abstract": false,
        "is_virtual": false,
        "signature": {
          "type_parameters": [],
          "parameters": [],
          "returns": {
            "kind": "named",
            "name": "error",
            "arguments": [],
            "nullable": false
          }
        },
        "receiver": { "pointer": true },
        "aliases": [],
        "locator": {
          "kind": "artifact",
          "path": "src/example.com/external/file.go",
          "symbol": "example.com/external.Resource.Read"
        }
      }],
      "relations": []
    }
  }, {
    "id": "go.external.receiver.summaries",
    "activation": [{}],
    "payload": {
      "kind": "procedure_summaries",
      "summaries": [{
        "id": "external.open",
        "target": {
          "path": "src/example.com/external/file.go",
          "symbol": "example.com/external.Open()",
          "has_receiver": false,
          "parameter_count": 0
        },
        "completeness": "complete",
        "normal_result_count": 2,
        "transfers": [],
        "effects": [],
        "result_contracts": [{
          "result_ordinal": 0,
          "condition_result_ordinal": 1,
          "predicate": "null",
          "result_success_predicate": "non_null",
          "member_contracts": [{
            "member": "Read",
            "parameter_count": 0,
            "completeness": "complete",
            "preconditions": []
          }]
        }]
      }]
    }
  }]
}"#;

    #[test]
    fn scoped_selector_keeps_excluded_source_dependency_reads() {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "src/Included.java",
                "class Included { void run() { dep.Api.useDependency(1); } }",
            )
            .file(
                "excluded/dep/Api.java",
                "package dep; public class Api { public static void useDependency(int value) {} }",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let seed = project.file("src/Included.java");
        let files = workspace.analyzer().analyzed_files();
        let selector = resolved_selector(
            r#"(language java (call-bindings (call-shape (call :callee (name "useDependency")))))"#,
            "/analysis/test",
        );
        let (selected, reads) = brokk_bifrost_analysis::analyzer::i_analyzer::capture_query_reads(
            workspace.analyzer(),
            || {
                let _request =
                    brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
                let cancellation = CancellationToken::default();
                let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
                let mut session = PolicySelectorSession::new(
                    &workspace,
                    &flow,
                    "test",
                    PolicyBudget::default().query_limits(),
                    64,
                    &cancellation,
                    CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&seed), &files),
                );
                session.select_with_artifact_continuation(&selector)
            },
        );
        assert!(!selected.unwrap().is_empty());
        assert!(
            format!("{:?}", reads.keys()).contains("excluded/dep/Api.java"),
            "{:?}",
            reads.keys()
        );
    }

    /// A test-only JDK pack whose `test.Api.open(int,int)` is declared and whose
    /// `String` callable inventory is deliberately incomplete, so a
    /// `String.open(..)` call is an undecided candidate for a certified
    /// `test.Api.open` subject selector.
    pub(crate) fn candidate_isolation_pack()
    -> brokk_bifrost_analysis::analyzer::semantic_model::CompiledSemanticModelPack {
        // Test-only declarations, derived from the small receiver fixture in
        // this module. The Api surface is closed; String's callable inventory
        // deliberately remains unavailable.
        let mut model: serde_json::Value =
            serde_json::from_str(EXACT_EXTERNAL_RECEIVER_MODEL).unwrap();
        model["schema_version"] = serde_json::json!(19);
        model["compatibility"]
            .as_object_mut()
            .unwrap()
            .remove("bifrost");
        model["pack_id"] = serde_json::json!("test.candidate-isolation");
        model["language"] = serde_json::json!("java");
        model["ecosystem"] = serde_json::json!("jdk");
        model["shards"].as_array_mut().unwrap().truncate(1);
        let mut api = model["shards"][0]["payload"]["types"][0].clone();
        api["id"] = serde_json::json!("type.api");
        api["name"] = serde_json::json!("test.Api");
        api["type_kind"] = serde_json::json!("class");
        api["visibility"] = serde_json::json!("public");
        api["aliases"] = serde_json::json!([]);
        api["locator"] = serde_json::json!({"kind":"artifact", "path":"test-only/test/Api.java", "symbol":"test.Api"});
        api["jvm_inventory"] = serde_json::json!({"callables_complete":true,"values_complete":true,"types_complete":true,"supertypes_complete":true,"supertypes":[],"nested_types":[],"additional_members":[]});
        let mut object = api.clone();
        object["id"] = serde_json::json!("type.object");
        object["name"] = serde_json::json!("java.lang.Object");
        object["locator"]["path"] = serde_json::json!("test-only/java/lang/Object.java");
        object["locator"]["symbol"] = serde_json::json!("java.lang.Object");
        let mut string = object.clone();
        string["id"] = serde_json::json!("type.string");
        string["name"] = serde_json::json!("java.lang.String");
        string["locator"]["path"] = serde_json::json!("test-only/java/lang/String.java");
        string["locator"]["symbol"] = serde_json::json!("java.lang.String");
        string["jvm_inventory"]["callables_complete"] = serde_json::json!(false);
        let mut open = model["shards"][0]["payload"]["members"][0].clone();
        open["id"] = serde_json::json!("member.api-open");
        open["owner"] = serde_json::json!("type.api");
        open["name"] = serde_json::json!("open");
        open["member_kind"] = serde_json::json!("method");
        open["callable_family_complete"] = serde_json::json!(true);
        open["signature"]["returns"] =
            serde_json::json!({"kind":"named","name":"void","arguments":[],"nullable":false});
        open["locator"] = serde_json::json!({"kind":"artifact", "path":"test-only/test/Api.java", "symbol":"test.Api.open(int,int)"});
        open["signature"]["parameters"] = serde_json::json!([
            {"name":"a","type":{"kind":"named","name":"int","arguments":[],"nullable":false},"optional":false,"variadic":false},
            {"name":"b","type":{"kind":"named","name":"int","arguments":[],"nullable":false},"optional":false,"variadic":false}
        ]);
        model["shards"][0]["payload"]["types"] = serde_json::json!([api, object, string]);
        model["shards"][0]["payload"]["members"] = serde_json::json!([open]);
        compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&model).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap_or_else(|diagnostics| panic!("test declarations: {diagnostics:?}"))
    }

    /// The workspace over `project` with only `candidate_isolation_pack` as its
    /// JVM inventory.
    pub(crate) fn candidate_isolation_workspace(
        project: &BuiltInlineTestProject,
    ) -> WorkspaceAnalyzer {
        let pack = candidate_isolation_pack();
        // This fixture supplies its entire JVM inventory through the test pack.
        // A discovered host JDK would require additional, unactivated shards.
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..brokk_bifrost_analysis::test_support::no_host_jdk_config()
        });
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default()).unwrap();
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:candidate-isolation".into(),
                },
            )
            .unwrap();
        let activation = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION").parse().unwrap(),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "java".into(),
                    ecosystem: "jdk".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            },
            &CancellationToken::default(),
        );
        assert!(
            matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
            "{activation:?}"
        );
        workspace
    }

    #[test]
    #[hardwon("#10985: isolation exhausted file budgets and discarded recovered binding rows")]
    #[hardwon("#14413: host JDK discovery required shards outside the fixture's activated pack")]
    fn candidate_isolation_keeps_the_complete_sibling_selected() {
        use super::candidate_enumeration::{CandidateOutcome, CandidateReason};
        let mut project = InlineTestProject::with_language(Language::Java)
            .file(
                "Known.java",
                format!(
                    "class Known {{ void run() {{ {} }} }}",
                    "test.Api.open(1, 2);".repeat(64)
                ),
            )
            .file(
                "Unknown.java",
                "class Unknown { void run() { String.open(1, 2); } }",
            );
        for index in 0..64 {
            project = project.file(
                format!("Unrelated{index}.java"),
                format!("class Unrelated{index} {{}}"),
            );
        }
        let project = project.build();
        let workspace = candidate_isolation_workspace(&project);
        let _request =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        // One batch workspace scan plus one file per candidate must fit.
        // Repeating workspace scans exhausted this shared allowance instead.
        session.query_limits.max_scanned_files = workspace.project_file_count() + 65;
        let mut query = CodeQuery::from_source(r#"(resolved-call :resolves-to "test.Api.open" :proof declared (language java (call-bindings (call-shape (call :callee (name "open"))))))"#).unwrap();
        query.limit = 256;
        crate::locator::resolve_query_locators(
            &mut query,
            &mut Vec::new(),
            crate::locator::LocatorResolution::analyzer_only(workspace.analyzer()),
        )
        .unwrap();
        let mut default_session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        // Opt-in measurement reuses the hard-won mixed corpus and production
        // counters. Initialization and model activation are outside samples.
        if std::env::var_os("BIFROST_MEASURE_CANDIDATE_ISOLATION").is_some() {
            use brokk_bifrost_analysis::analyzer::store::resolution_operation::selected_sql_trace::{
                begin_production_general_sql_trace, finish_production_general_sql_trace,
            };
            for complete in [false, true] {
                for classify in [false, true] {
                    let complete_files = [ProjectFile::new(project.root(), "Known.java")];
                    let scope = if complete {
                        CodeQueryExecutionScope::whole_workspace()
                            .restrict_seed_files(&complete_files)
                    } else {
                        CodeQueryExecutionScope::whole_workspace()
                    };
                    let mut measured = PolicySelectorSession::new(
                        &workspace,
                        &flow,
                        "test",
                        PolicyBudget::default().query_limits(),
                        256,
                        &cancellation,
                        scope,
                    );
                    let store = workspace.store().unwrap();
                    let _trace_scope = begin_production_general_sql_trace(
                        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                            store.as_ref(),
                        ),
                    );
                    let started = brokk_bifrost_analysis::profiling::thread_cpu_time();
                    if classify {
                        let result = measured
                            .classify_selector_candidates(&query)
                            .unwrap()
                            .unwrap();
                        assert_eq!(
                            result
                                .candidates()
                                .filter(|(_, outcome)| matches!(
                                    outcome,
                                    CandidateOutcome::Undecided { .. }
                                ))
                                .count(),
                            usize::from(!complete)
                        );
                    } else {
                        measured.execute_selector_query(&query).unwrap();
                    }
                    let cpu = brokk_bifrost_analysis::profiling::thread_cpu_time()
                        .saturating_sub(started);
                    let sql = finish_production_general_sql_trace(
                        brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                            store.as_ref(),
                        ),
                    );
                    eprintln!(
                        "M1_COST complete={complete} classify={classify} cpu_seconds={:.6} selected_reader_sql={} scans={} work={:?}",
                        cpu.as_secs_f64(),
                        sql.statement_count(),
                        measured.selector_scans,
                        measured.query_work
                    );
                }
            }
        }
        let default = default_session.execute_selector_query(&query).unwrap();
        use brokk_bifrost_analysis::analyzer::store::resolution_operation::selected_sql_trace::{
            begin_production_general_sql_trace, finish_production_general_sql_trace,
        };
        let store = workspace.store().expect("fixture workspace store");
        let _trace_scope = begin_production_general_sql_trace(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()),
        );
        let classified = session
            .classify_selector_candidates(&query)
            .unwrap_or_else(|error| panic!("classification: {error:?}"))
            .expect("whitelisted");
        let selected_sql = finish_production_general_sql_trace(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(store.as_ref()),
        );
        eprintln!(
            "candidate isolation selected-reader SQL: statements={}, decoded_rows={}",
            selected_sql.statement_count(),
            selected_sql.decoded_rows,
        );
        let outcomes = classified.candidates().collect::<Vec<_>>();
        assert_eq!(outcomes.len(), 65);
        assert!(
            session.semantic_execution_budget.work().traversal_steps >= outcomes.len(),
            "anchor inventory preprocessing is charged to request traversal work"
        );
        assert!(
            session.query_work.scanned_files
                <= u64::try_from(workspace.project_file_count() + outcomes.len()).unwrap()
                    + classified.batch_result_for_binding().work.scanned_files,
            "enumeration and batch scan the workspace; isolation scans one candidate file: {:?}",
            session.query_work,
        );
        assert_eq!(
            serde_json::to_value(&default.result).unwrap(),
            serde_json::to_value(&classified.batch_result_for_binding().result).unwrap(),
            "opting in preserves the batched answer"
        );
        let diagnostics = outcomes
            .iter()
            .map(|(candidate, outcome)| match outcome {
                CandidateOutcome::Selected { .. } => format!("{}: Selected", candidate.file),
                CandidateOutcome::Rejected => format!("{}: Rejected", candidate.file),
                CandidateOutcome::Undecided { reasons } => {
                    format!("{}: Undecided {reasons:?}", candidate.file)
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(
            outcomes
                .iter()
                .filter(|(candidate, outcome)| candidate.file.rel_path()
                    == std::path::Path::new("Known.java")
                    && matches!(
                        outcome,
                        CandidateOutcome::Selected {
                            proof: ProofStatus::Proven,
                            completeness: EvidenceCompleteness::Complete,
                            ..
                        }
                    ))
                .count(),
            64,
            "{diagnostics:?}"
        );
        assert!(outcomes.iter().any(|(candidate, outcome)| candidate.file.rel_path() == std::path::Path::new("Unknown.java") && matches!(outcome, CandidateOutcome::Undecided { reasons } if reasons.iter().any(|reason| matches!(reason, CandidateReason::Read(_))))), "{diagnostics:?}");
        for (index, (candidate, outcome)) in classified.candidates().enumerate() {
            let bindings = classified.selected_bindings(index).collect::<Vec<_>>();
            if matches!(outcome, CandidateOutcome::Selected { .. }) {
                assert_eq!(
                    bindings.len(),
                    2,
                    "each selected call retains both argument bindings"
                );
                assert!(bindings.iter().all(|(row, evidence)| evidence.file == candidate.file && matches!(&row.value, CodeQueryResultValue::CallBinding { value } if value.site_ast_id == candidate.ast_id)));
            } else {
                assert!(bindings.is_empty());
            }
        }
        eprintln!(
            "candidate isolation corpus: Known.java=64 complete calls, Unknown.java=1 gap; selector scans={}, query work={:?}",
            session.selector_scans, session.query_work
        );
        // Simulate a complete candidate silently disappearing from the
        // incomplete batch. Isolation must restore all of its binding data,
        // not only the Selected label, and rebase both evidence indices.
        let dropped_id = outcomes
            .iter()
            .find(|(candidate, _)| candidate.file.rel_path() == std::path::Path::new("Known.java"))
            .unwrap()
            .0
            .ast_id
            .clone();
        assert!(classified.into_conservative_result().is_err());
        let mut recovery_session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            256,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        super::candidate_enumeration::drop_next_batch_site(dropped_id.clone());
        let recovered = recovery_session
            .classify_selector_candidates(&query)
            .unwrap()
            .unwrap();
        let assert_recovered =
            |recovered: super::candidate_enumeration::ProvenSelectorClassification| {
                let recovered_index = recovered
                    .candidates()
                    .position(|(candidate, outcome)| {
                        candidate.ast_id == dropped_id
                            && matches!(outcome, CandidateOutcome::Selected { .. })
                    })
                    .expect("isolated selection recovered");
                let expected = default.evidence.iter().filter_map(|evidence| {
            let row = &default.result.results[evidence.result_index];
            matches!(&row.value, CodeQueryResultValue::CallBinding { value } if value.site_ast_id == dropped_id).then_some((row, evidence))
        }).collect::<Vec<_>>();
                let actual = recovered
                    .selected_bindings(recovered_index)
                    .collect::<Vec<_>>();
                assert_eq!(actual.len(), 2);
                assert_eq!(expected.len(), 2);
                for ((row, evidence), (expected_row, expected_evidence)) in
                    actual.iter().zip(&expected)
                {
                    assert_eq!(
                        serde_json::to_value(row).unwrap(),
                        serde_json::to_value(expected_row).unwrap()
                    );
                    let mut expected_evidence = (*expected_evidence).clone();
                    expected_evidence.result_index = evidence.result_index;
                    assert_eq!(**evidence, expected_evidence);
                }
                assert_eq!(
                    recovered.batch_result_for_binding().result.results.len(),
                    default.result.results.len()
                );
                assert!(recovered.into_conservative_result().is_err());
            };
        assert_recovered(recovered);
        let dropped_row = default
            .result
            .results
            .iter()
            .find_map(|row| match &row.value {
                CodeQueryResultValue::CallBinding { value } if value.site_ast_id == dropped_id => {
                    Some(value.id.clone())
                }
                _ => None,
            })
            .unwrap();
        let mut partial_session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            256,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        super::candidate_enumeration::drop_next_batch_row(dropped_row);
        assert_recovered(
            partial_session
                .classify_selector_candidates(&query)
                .unwrap()
                .unwrap(),
        );

        // The complete batch path uses the same published AST-ID index for
        // multiple rows per site, with no isolation or per-row fact traversal.
        let complete_file = ProjectFile::new(project.root(), "Known.java");
        let mut complete_session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            256,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace()
                .restrict_seed_files(std::slice::from_ref(&complete_file)),
        );
        let complete = complete_session
            .classify_selector_candidates(&query)
            .unwrap()
            .unwrap();
        assert_eq!(complete.candidates().count(), 64);
        assert_eq!(
            complete_session.selector_scans, 2,
            "complete batches do not isolate"
        );
        for (index, (_, outcome)) in complete.candidates().enumerate() {
            assert!(matches!(outcome, CandidateOutcome::Selected { .. }));
            assert_eq!(complete.selected_bindings(index).count(), 2);
        }
        assert_eq!(
            complete
                .into_conservative_result()
                .unwrap()
                .result
                .results
                .len(),
            128
        );

        // M3: a scoped subject read must neither visit the undecidable sibling
        // nor seed the whole-workspace memo used for event and terminal roles.
        let selector = ResolvedPolicySelector::try_new(
            PolicySelectorPath::new("/analysis/subjects/test").unwrap(),
            SchemaVersionResolution {
                version: 1,
                origin: SchemaVersionOrigin::Explicit,
            },
            query.clone(),
            SelectorOrigin::Document {
                source: PolicySourceIdentity::new("test.rqlp"),
            },
        )
        .unwrap();
        let mut scoped_session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            256,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let scope =
            brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
                workspace.analyzer(),
            );
        let scoped = scoped_session
            .select_subject_candidates_in_scope(
                &selector,
                CodeQueryExecutionScope::whole_workspace()
                    .restrict_seed_files(std::slice::from_ref(&complete_file)),
            )
            .unwrap();
        assert!(scoped.undecided.is_empty());
        assert_eq!(scoped.sites.len(), 128);
        assert!(
            scope.captured_read_incompleteness().is_empty(),
            "{:?}",
            scope.captured_read_incompleteness()
        );
        // An auxiliary selector must still execute the global query and
        // encounter its undecidable sibling, even after scoped selection.
        assert!(
            scoped_session
                .select_with_artifact_continuation(&selector)
                .is_err()
        );
        let global = scoped_session.select_subject_candidates(&selector).unwrap();
        assert_eq!(global.undecided.len(), 1);
        assert_eq!(
            global.undecided[0].file.rel_path(),
            std::path::Path::new("Unknown.java")
        );
        let narrowed = scoped_session
            .select_subject_candidates_in_scope(
                &selector,
                CodeQueryExecutionScope::whole_workspace()
                    .restrict_seed_files(std::slice::from_ref(&complete_file)),
            )
            .unwrap();
        assert_eq!(narrowed.sites.len(), 128);
        assert!(narrowed.undecided.is_empty());

        let mut setup_session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        super::candidate_enumeration::force_next_setup_gap();
        assert!(
            matches!(setup_session.classify_selector_candidates(&query), Err(PolicySelectorSessionError::Incomplete { detail, .. }) if detail.contains("selector setup incomplete"))
        );
        assert_eq!(
            setup_session.selector_scans, 2,
            "enumeration and batch only; setup failure forbids isolation"
        );
        let mut limited = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let selector =
            super::candidate_enumeration::WhitelistedCallSelector::check(&query).unwrap();
        let proof =
            super::candidate_enumeration::CompleteStructuralCandidateEnumeration::enumerate(
                &mut limited,
                &selector,
            )
            .unwrap();
        limited.query_limits.max_pipeline_rows = 1;
        let scans = limited.selector_scans;
        assert!(matches!(
            proof.classify(&mut limited, &selector, &query),
            Err(PolicySelectorSessionError::Incomplete { .. })
        ));
        assert_eq!(
            limited.selector_scans - scans,
            1,
            "a batch budget stop forbids isolation"
        );
    }

    fn one_file_workspace() -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "subject.go",
                "package subject\n\nfunc subject() {}\nfunc second() {}\nfunc third() {}\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        (project, workspace)
    }

    #[test]
    #[hardwon("#10480: a materialized-file refusal must make an output capture non-reusable")]
    fn materialized_file_refusal_cannot_publish_unit_reads() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("first.go", "package subject\nfunc first() {}\n")
            .file("second.go", "package subject\nfunc second() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let mut limits = PolicyBudget::default().query_limits();
        limits.semantic.max_materialized_files = 1;
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            limits,
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert!(workspace.project_file_count() > limits.semantic.max_materialized_files);
        let allowance = session.materialized_files_limit;
        let (result, reads, _, _) = crate::unit_execution::recompute_unit_judged(
            workspace.analyzer(),
            Some(&cancellation),
            || "test output".to_owned(),
            || {
                // A replayed selector reports anonymous materializations. A
                // later real file must fail once those charges fill the cap.
                assert!(
                    session
                        .execution_budget()
                        .charge_external_query_work(allowance, 0)
                );
                let result = session.materialize(&ProjectFile::new(project.root(), "first.go"));
                (result, ReuseVerdict::Content)
            },
        );
        assert!(session.execution_budget().work().exhausted);
        assert!(result.is_err(), "the file materialization must hit the cap");
        // unit_execution.rs:1493-1500 reaches reuse.publish only with Some reads.
        assert!(
            reads.is_none(),
            "a stopped unit must have no publishable receipt"
        );
        let (_, reads, _, _) = crate::unit_execution::recompute_unit_judged(
            workspace.analyzer(),
            Some(&cancellation),
            || "later output".to_owned(),
            || {
                assert!(session.require_execution_budget("later output").is_err());
                ((), ReuseVerdict::Content)
            },
        );
        assert!(
            reads.is_none(),
            "an earlier refusal must taint the current receipt"
        );
    }

    #[test]
    #[hardwon("#8386: a cached selector artifact lost its original materialization reads")]
    fn cached_materialization_replays_its_receipt_to_sites_and_partitions() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            capture_query_reads, capture_query_reads_deferred,
        };

        let (project, workspace) = one_file_workspace();
        let file = ProjectFile::new(project.root(), "subject.go");
        let cancellation = CancellationToken::default();
        let flow_state = brokk_bifrost_flow::FlowWorkspaceState::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow_state,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let analyzer = workspace.analyzer();
        let ((cold, warm_site, warm_partition, cold_reads, site_reads, partition_reads), whole) =
            capture_query_reads(analyzer, || {
                let (cold, cold_reads) =
                    capture_query_reads_deferred(analyzer, || session.materialize(&file).unwrap());
                replay_query_reads(analyzer, &cold_reads);
                let charged = session.semantic_used();
                let (warm_site, site_reads) =
                    capture_query_reads_deferred(analyzer, || session.materialize(&file).unwrap());
                replay_query_reads(analyzer, &site_reads);
                let (warm_partition, partition_reads) =
                    capture_query_reads_deferred(analyzer, || session.materialize(&file).unwrap());
                replay_query_reads(analyzer, &partition_reads);
                assert_eq!(
                    session.semantic_used(),
                    charged,
                    "cached reads do not recharge work"
                );
                (
                    cold,
                    warm_site,
                    warm_partition,
                    cold_reads,
                    site_reads,
                    partition_reads,
                )
            });
        assert!(Arc::ptr_eq(&cold, &warm_site));
        assert!(Arc::ptr_eq(&cold, &warm_partition));
        assert!(!cold_reads.keys().is_empty());
        assert_eq!(cold_reads.keys(), site_reads.keys());
        assert_eq!(cold_reads.keys(), partition_reads.keys());
        assert_eq!(cold_reads.keys(), whole.keys());
        assert!(session.admits_rowless_complete(cold.key()));

        let mut unobserved = PolicySelectorSession::new(
            &workspace,
            &flow_state,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        unobserved.remember_artifact(file.clone(), Arc::clone(&cold));
        assert!(!unobserved.admits_rowless_complete(cold.key()));

        project
            .file("subject.go")
            .write(
                "package subject\n\nfunc subject() {}\nfunc second() {}\nfunc third() {}\n// revised\n",
            )
            .expect("write the revised subject");
        // A saved edit advances the workspace generation through `update`, so
        // the artifact key carries the revised content identity.
        let revised_workspace = workspace.update(&std::collections::BTreeSet::from([file.clone()]));
        let mut revised_session = PolicySelectorSession::new(
            &revised_workspace,
            &flow_state,
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let revised_artifact = revised_session
            .materialize(&ProjectFile::new(project.root(), "subject.go"))
            .unwrap();
        assert_ne!(cold.key(), revised_artifact.key());
        assert!(!session.admits_rowless_complete(revised_artifact.key()));

        cancellation.cancel();
        assert!(!session.admits_rowless_complete(cold.key()));
    }

    #[test]
    #[hardwon(
        "#3732: keep located taint findings from partial selector discovery without claiming completion"
    )]
    fn taint_selection_retains_located_rows_under_a_result_limit() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "subject.go",
                "package subject\nfunc target(value int) {}\nfunc run() { target(1); target(2) }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let selector = resolved_selector(
            "(language go (call-bindings (call-shape (call :callee (name \"target\")))))",
            "/analysis/sources/entries/target/selector",
        );
        let cancellation = CancellationToken::default();
        let limits = PolicyBudget::default().query_limits();
        let mut limited = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "taint",
            limits,
            1,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let retained = limited
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("a located positive row survives incomplete enumeration");
        assert_eq!(retained.len(), 1);
        assert_eq!(limited.take_incomplete_taint_selectors().len(), 1);

        let mut complete = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "taint",
            limits,
            16,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_eq!(
            complete
                .select_taint(&selector, TaintSelectorEffect::FindingReducing)
                .unwrap()
                .len(),
            2
        );
        assert!(complete.take_incomplete_taint_selectors().is_empty());
    }

    #[test]
    fn dispatch_discharge_requires_independent_assurance_and_existing_predicate() {
        use brokk_bifrost_rql_api::structural::results::{Incompleteness, incomplete_diagnostic};
        let diagnostic = |code| {
            incomplete_diagnostic(
                code,
                Incompleteness::Content,
                "workspace",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("fixture"),
                Vec::new(),
            )
        };
        let mut result = CodeQueryResult {
            results: Vec::new(),
            truncated: false,
            depth_bound_status: None,
            session_subset: None,
            diagnostics: vec![diagnostic(
                CodeQueryDiagnosticCode::CallBindingDispatchPartial,
            )]
            .into(),
        };
        assert!(admits_certified_incomplete_call_bindings(
            &result, true, false, true
        ));
        assert!(!admits_certified_incomplete_call_bindings(
            &result, true, false, false
        ));
        assert!(!admits_certified_incomplete_call_bindings(
            &result, false, false, true
        ));
        result.truncated = true;
        assert!(!admits_certified_incomplete_call_bindings(
            &result, true, false, true
        ));
        result.truncated = false;
        result.diagnostics.semantic_mut().push(diagnostic(
            CodeQueryDiagnosticCode::CallBindingSelectorRejected,
        ));
        assert!(!admits_certified_incomplete_call_bindings(
            &result, true, false, true
        ));
    }

    #[test]
    fn workspace_exact_positive_does_not_discharge_real_partial_binding() {
        use brokk_bifrost_rql_api::query::{
            CallIdentity, ResolvedCallIdentity, ResolvedCallIdentityKind,
        };

        // The known call retains an exact workspace binding. The independent
        // dynamic call has no materialized target and produces a real partial
        // actual/formal binding gap in the same query.
        let source = "def take(wanted):\n    pass\ntake(1)\ndef run(target):\n    target(11, 22)\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("sample.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("sample.py");
        let target_id = workspace
            .analyzer()
            .get_declarations(&file)
            .iter()
            .find(|unit| unit.identifier() == "take")
            .expect("workspace target")
            .declaration_id()
            .to_string();
        let mut query = CodeQuery::from_source(
            r#"(call-argument :formal-name "wanted" (resolved-call :resolves-to "take" :proof exact (call-bindings (call-shape (language python (call))))))"#,
        ).unwrap();
        let filter = query
            .plan
            .steps
            .iter_mut()
            .find_map(|step| match step {
                QueryStep::ResolvedCall(filter) => Some(filter),
                _ => None,
            })
            .expect("workspace-exact step");
        let CallIdentity::Qualified { resolved, .. } = &mut filter.resolves_to else {
            panic!("expected workspace locator");
        };
        *resolved = Some(ResolvedCallIdentity {
            kind: ResolvedCallIdentityKind::WorkspaceDeclaration,
            identity: target_id,
            callable_name: Some("take".to_owned()),
        });
        assert!(query_guarantees_workspace_exact_call_proof(&query.plan));
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let make_session = || {
            PolicySelectorSession::new(
                &workspace,
                &flow,
                "taint",
                PolicyBudget::default().query_limits(),
                64,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        let mut probe = make_session();
        let limits = probe.remaining_query_limits().unwrap();
        let (mut detailed, _) = probe
            .execute_selector_query_with_limits_attribution(
                &query,
                CodeQueryExecutionScope::whole_workspace(),
                limits,
                true,
            )
            .expect("execute selector");
        assert!(!detailed.result.results.is_empty(), "{detailed:#?}");
        assert!(
            detailed
                .result
                .diagnostics
                .semantic()
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial),
            "{detailed:#?}"
        );
        assert!(
            detailed.dispatch_event_certificate.is_none(),
            "{detailed:#?}"
        );
        // Exercise the policy gate against the genuine diagnostic and positive
        // row even if a caller mistakenly supplied an assurance flag.
        detailed
            .result
            .diagnostics
            .semantic_mut()
            .retain(|d| d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial);
        assert!(admits_existing_incomplete_call_bindings(
            &detailed.result,
            false,
            true
        ));
        assert!(!admits_certified_incomplete_call_bindings(
            &detailed.result,
            false,
            true,
            true
        ));
        let selector = ResolvedPolicySelector::try_new(
            PolicySelectorPath::new("/analysis/sources/entries/input/selector").unwrap(),
            SchemaVersionResolution {
                version: u32::try_from(query.schema_version).unwrap(),
                origin: SchemaVersionOrigin::Explicit,
            },
            query,
            SelectorOrigin::Document {
                source: PolicySourceIdentity::new("test.rqlp"),
            },
        )
        .unwrap();
        let mut session = make_session();
        let selected = session
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("taint selection");
        assert!(
            !selected.is_empty(),
            "the workspace-exact positive remains usable"
        );
        assert!(
            selected.iter().any(|site| site.file == file
                && site.span.start < source.find("target(11, 22)").unwrap()),
            "the retained positive belongs to the known workspace call"
        );
        let gaps = session.take_incomplete_taint_selectors();
        assert!(
            gaps.iter().any(|gap| gap
                .typed_causes
                .iter()
                .any(|cause| cause.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial)),
            "{gaps:#?}"
        );
        assert!(
            gaps.iter().any(|gap| gap.has_unattributed_withheld_rows),
            "{gaps:#?}"
        );
    }

    #[test]
    fn terminal_call_attribution_rejects_a_later_filter() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "sample.py",
                "def take(wanted):\n    pass\ntake(1)\ndef run(target):\n    target(11, 22)\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let direct = r#"(call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call)))))"#;
        let downstream = format!("(call-argument :formal-index 0 {direct})");
        for (text, terminal) in [(direct, true), (downstream.as_str(), false)] {
            let query = CodeQuery::from_source(text).expect("valid selector");
            let mut session = PolicySelectorSession::new(
                &workspace,
                &flow,
                "taint",
                PolicyBudget::default().query_limits(),
                64,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            );
            let limits = session.remaining_query_limits().unwrap();
            let (result, _) = session
                .execute_selector_query_with_limits_attribution(
                    &query,
                    CodeQueryExecutionScope::whole_workspace(),
                    limits,
                    true,
                )
                .unwrap();
            assert!(
                result.terminal_event_certificate.is_none(),
                "the independent binding gap prevents an exhaustive rejection certificate"
            );
            let diagnostic = result
                .result
                .diagnostics
                .semantic()
                .iter()
                .find(|d| d.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected)
                .expect("native rejection witness");
            assert!(!diagnostic.undecided_call_sites.sites().is_empty());
            assert_eq!(
                terminal_call_filter_path(&query.plan, diagnostic),
                terminal.then_some("sample.py")
            );

            let selector = resolved_selector(text, "/analysis/sources/entries/input/selector");
            let mut policy_session = PolicySelectorSession::new(
                &workspace,
                &flow,
                "taint",
                PolicyBudget::default().query_limits(),
                64,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            );
            let selected = policy_session
                .select_taint(&selector, TaintSelectorEffect::FindingReducing)
                .expect("taint selection");
            if terminal {
                assert!(
                    !selected.is_empty(),
                    "the exact positive row remains usable"
                );
            }
            let gaps = policy_session.take_incomplete_taint_selectors();
            // The unresolved target also reports an independent binding gap.
            // Its rejection witness remains useful, but cannot own all gaps.
            assert!(
                gaps.iter().any(|gap| {
                    gap.has_unattributed_withheld_rows
                        && gap.typed_causes.iter().any(|cause| {
                            cause.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                        })
                        && gap.typed_causes.iter().any(|cause| {
                            cause.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected
                                && !cause.undecided_call_sites.sites().is_empty()
                        })
                }),
                "the independent binding gap must keep ownership unknown: {gaps:?}"
            );
            let cause = gaps
                .iter()
                .flat_map(|gap| gap.typed_causes.iter())
                .find(|cause| {
                    cause.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected
                        && !cause.undecided_call_sites.sites().is_empty()
                })
                .expect("policy retains the native rejection");
            assert_eq!(
                cause.terminal_withheld_rows_path.as_deref(),
                terminal.then_some("sample.py")
            );
        }
    }

    #[test]
    fn certified_terminal_rejection_reaches_taint_selector() {
        use brokk_bifrost_rql_api::query::{
            CallIdentity, ResolvedCallIdentity, ResolvedCallIdentityKind, ResolvedCallReceiverType,
        };

        // Same real workspace free-function and unrelated receiver as the RQL
        // execution-boundary control. No certificate is constructed by the test.
        let source =
            "struct Owner;\nfn target(value: i32) { let _ = value; }\nfn run() { target(11); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::test_support::prepare_test_resolution(workspace.analyzer());
        let file = project.file("src/lib.rs");
        let declarations = workspace.analyzer().get_declarations(&file);
        let identity = |name: &str| {
            declarations
                .iter()
                .find(|unit| unit.identifier() == name)
                .unwrap_or_else(|| panic!("missing workspace declaration {name}"))
                .declaration_id()
                .to_string()
        };
        let mut query = CodeQuery::from_source(
            r#"(resolved-call :resolves-to "target" :proof exact :receiver-type "Owner" (call-bindings (call-shape (language rust (call :callee (name "target"))))))"#,
        ).unwrap();
        let QueryStep::ResolvedCall(filter) = query.plan.steps.last_mut().unwrap() else {
            panic!("expected terminal resolved-call");
        };
        let bind_workspace = |identity: &mut CallIdentity, stable: String, name: &str| {
            let CallIdentity::Qualified { resolved, .. } = identity else {
                panic!("expected qualified workspace locator");
            };
            *resolved = Some(ResolvedCallIdentity {
                kind: ResolvedCallIdentityKind::WorkspaceDeclaration,
                identity: stable,
                callable_name: Some(name.to_owned()),
            });
        };
        bind_workspace(&mut filter.resolves_to, identity("target"), "target");
        let Some(ResolvedCallReceiverType::Exact(receiver)) = &mut filter.receiver_type else {
            panic!("expected exact receiver locator");
        };
        bind_workspace(receiver, identity("Owner"), "Owner");

        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let make_session = || {
            PolicySelectorSession::new(
                &workspace,
                &flow,
                "taint",
                PolicyBudget::default().query_limits(),
                64,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        let mut probe = make_session();
        let limits = probe.remaining_query_limits().unwrap();
        let (detailed, _) = probe
            .execute_selector_query_with_limits_attribution(
                &query,
                CodeQueryExecutionScope::whole_workspace(),
                limits,
                true,
            )
            .expect("execute the real selector");
        assert!(
            detailed.terminal_event_certificate.is_some(),
            "{detailed:#?}"
        );
        let selector = ResolvedPolicySelector::try_new(
            PolicySelectorPath::new("/analysis/sources/entries/input/selector").unwrap(),
            SchemaVersionResolution {
                version: u32::try_from(query.schema_version).unwrap(),
                origin: SchemaVersionOrigin::Explicit,
            },
            query,
            SelectorOrigin::Document {
                source: PolicySourceIdentity::new("test.rqlp"),
            },
        )
        .unwrap();
        let mut session = make_session();
        assert!(
            session
                .select_taint(&selector, TaintSelectorEffect::FindingReducing)
                .expect("taint selection")
                .is_empty()
        );
        let gaps = session.take_incomplete_taint_selectors();
        assert_eq!(gaps.len(), 1, "{gaps:#?}");
        let gap = &gaps[0];
        assert!(!gap.has_unattributed_withheld_rows, "{gap:#?}");
        assert!(!gap.truncated);
        assert_eq!(gap.typed_causes.len(), 1, "{gap:#?}");
        let cause = &gap.typed_causes[0];
        assert_eq!(
            cause.code,
            CodeQueryDiagnosticCode::CallBindingSelectorRejected
        );
        assert_eq!(
            cause.terminal_withheld_rows_path.as_deref(),
            Some("src/lib.rs")
        );
        assert!(!cause.undecided_call_sites.lost_sites);
        let sites = cause.undecided_call_sites.sites();
        assert_eq!(sites.len(), 1, "{sites:#?}");
        let site = sites.first().unwrap();
        let start = source.find("target(11)").unwrap();
        assert_eq!(site.file, file);
        assert_eq!(site.call_range, (start, start + "target(11)".len()));
        assert!(site.source_identity.is_some());
    }

    #[test]
    fn independent_unknown_does_not_erase_native_witness_or_selected_rows() {
        let project = InlineTestProject::with_language(Language::Python)
            .file(
                "sample.py",
                "def take(wanted):\n    pass\ntake(1)\ndef run(target):\n    target(11, 22)\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let cancellation = CancellationToken::default();
        let selector = resolved_selector(
            r#"(call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call)))))"#,
            "/analysis/sources/entries/input/selector",
        );
        let make_session = || {
            PolicySelectorSession::new(
                &workspace,
                &flow,
                "taint",
                PolicyBudget::default().query_limits(),
                64,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        let mut baseline = make_session();
        let selected = baseline
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("baseline");
        assert!(!selected.is_empty());
        let mut injected = make_session();
        injected.inject_unknown_selector_gap = true;
        let retained = injected
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("positive rows survive");
        assert_eq!(
            retained
                .iter()
                .map(|site| (&site.file, &site.span))
                .collect::<Vec<_>>(),
            selected
                .iter()
                .map(|site| (&site.file, &site.span))
                .collect::<Vec<_>>()
        );
        let gaps = injected.take_incomplete_taint_selectors();
        assert!(gaps.iter().any(|gap| {
            gap.has_unattributed_withheld_rows
                && gap
                    .typed_causes
                    .iter()
                    .any(|cause| !cause.undecided_call_sites.sites().is_empty())
        }));
    }

    #[test]
    fn receipt_only_unknown_retains_selected_rows_and_opens_gap() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("sample.py", "def take(wanted):\n    pass\ntake(1)\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let cancellation = CancellationToken::default();
        let selector = resolved_selector(
            r#"(call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call)))))"#,
            "/analysis/sources/entries/input/selector",
        );
        let make_session = || {
            PolicySelectorSession::new(
                &workspace,
                &flow,
                "taint",
                PolicyBudget::default().query_limits(),
                64,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        let mut baseline = make_session();
        let selected = baseline
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("baseline");
        assert!(!selected.is_empty());
        assert!(baseline.take_incomplete_taint_selectors().is_empty());
        let mut injected = make_session();
        injected.inject_unknown_selector_gap = true;
        let retained = injected
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("independent rows survive");
        assert_eq!(
            retained
                .iter()
                .map(|site| (&site.file, &site.span))
                .collect::<Vec<_>>(),
            selected
                .iter()
                .map(|site| (&site.file, &site.span))
                .collect::<Vec<_>>()
        );
        let gaps = injected.take_incomplete_taint_selectors();
        assert!(gaps.iter().any(|gap| gap.has_unattributed_withheld_rows));
    }

    #[test]
    fn optional_metadata_budget_denial_keeps_usable_taint_rows() {
        use brokk_bifrost_rql_api::structural::results::{
            DiagnosticExecutionCause, Incompleteness,
        };
        let source = "def take(wanted):\n    pass\ntake(1)\ndef run(target):\n    target(11, 22)\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("sample.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let cancellation = CancellationToken::default();
        let selector = resolved_selector(
            r#"(call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call)))))"#,
            "/analysis/sources/entries/input/selector",
        );
        let make_session = || {
            PolicySelectorSession::new(
                &workspace,
                &flow,
                "taint",
                PolicyBudget::default().query_limits(),
                64,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            )
        };
        let mut baseline = make_session();
        let expected = baseline
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("baseline selected rows");
        assert!(
            !expected.is_empty(),
            "fixture needs an individually usable row"
        );
        let mut limited = make_session();
        limited.metadata_budget_override = Some(ExecutionMemoryBudget::new(0, None));
        let selected = limited
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("metadata denial must not stop selection");
        assert_eq!(selected.len(), expected.len());
        assert_eq!(
            selected
                .iter()
                .map(|s| (&s.file, &s.span))
                .collect::<Vec<_>>(),
            expected
                .iter()
                .map(|s| (&s.file, &s.span))
                .collect::<Vec<_>>()
        );
        let gaps = limited.take_incomplete_taint_selectors();
        let gap = gaps
            .iter()
            .find(|g| g.has_unattributed_withheld_rows)
            .expect("denial must leave an unknown gap");
        assert!(gap.typed_causes.is_empty());
        assert!(gap.incompleteness.contains(&Incompleteness::Operational(
            DiagnosticExecutionCause::Budget
        )));
        assert!(!limited.take_execution_reuse().is_content());
        assert!(
            limited.semantic_budget.first_refusal().is_none(),
            "optional metadata must not poison the semantic budget"
        );
        assert!(
            limited
                .budget_refusals
                .iter()
                .any(|lane| lane == "query/pipeline_bytes")
        );
        limited.record_optional_proof_budget_refusal();
        limited.record_optional_proof_budget_refusal();
        assert_eq!(
            limited
                .budget_refusals
                .iter()
                .filter(|lane| *lane == "policy/optional_proof")
                .count(),
            1
        );
    }

    #[test]
    fn policy_withheld_selected_row_is_recorded_separately_from_native_witness() {
        let source = "def take(wanted):\n    pass\ntake(1)\ndef run(target):\n    target(11, 22)\n";
        let project = InlineTestProject::with_language(Language::Python)
            .file("sample.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let cancellation = CancellationToken::default();
        let selector = resolved_selector(
            r#"(call-argument :formal-name "wanted" (call-bindings (call-shape (language python (call)))))"#,
            "/analysis/sources/entries/input/selector",
        );
        let query = selector.as_query().unwrap().1;
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "taint",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let mut detailed = session
            .execute_taint_selector_query(query, CodeQueryExecutionScope::whole_workspace(), None)
            .expect("selector query");
        let witness = detailed
            .result
            .diagnostics
            .semantic()
            .iter()
            .find(|d| d.code == CodeQueryDiagnosticCode::CallBindingSelectorRejected)
            .expect("native rejection")
            .undecided_call_sites
            .sites()
            .first()
            .expect("witness")
            .call_range;
        assert_eq!(witness.0, source.find("target(11, 22)").unwrap());
        let selected = detailed
            .evidence
            .iter()
            .find(|e| {
                e.byte_span
                    .as_ref()
                    .is_some_and(|span| span.start < witness.0)
                    && matches!(
                        detailed.result.results[e.result_index].value,
                        CodeQueryResultValue::CallBinding { .. }
                    )
            })
            .expect("selected row belongs to a different owner")
            .result_index;
        let CodeQueryResultValue::CallBinding { value } =
            &mut detailed.result.results[selected].value
        else {
            unreachable!()
        };
        value.formal_layout_id = None;
        detailed.retained_incomplete_taint_rows = true;
        let mut discarded = false;
        let (sites, _) = session
            .selected_sites(&selector, detailed, &mut discarded)
            .expect("selection");
        assert!(
            discarded,
            "the unbindable selected row must remain an independent unknown"
        );
        assert!(sites.is_empty(), "the modified row is withheld");
    }

    #[test]
    fn selector_gap_digest_ignores_live_witness_budget() {
        use brokk_bifrost_core::execution_memory_budget::{
            ExecutionMemoryBudget, MemoryReservation,
        };
        use brokk_bifrost_rql_api::structural::results::{
            Incompleteness, UndecidedCallSite, UndecidedCallSites,
        };
        let file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("fixture"),
            "main.rs",
        );
        let site = UndecidedCallSite {
            file,
            source_identity: Some(
                brokk_bifrost_analysis::analyzer::semantic::ContentIdentity::hash_bytes(b"source"),
            ),
            call_range: (1, 8),
            actual_range: Some((3, 4)),
            actual_id: Some("actual".into()),
        };
        let make = |budget: Arc<ExecutionMemoryBudget>, site: &UndecidedCallSite| {
            let sites = UndecidedCallSites::freeze(
                std::collections::BTreeSet::from([site.clone()]),
                false,
                MemoryReservation::new(budget.clone()),
                budget,
            );
            IncompleteTaintSelector {
                effect: TaintSelectorEffect::FindingReducing,
                path: resolved_selector(
                    "(language rust (call))",
                    "/analysis/sources/entries/a/selector",
                )
                .path,
                message: "incomplete".into(),
                original_diagnostic_messages: Default::default(),
                metadata_reservation: None,
                gap_sites: None,
                discovery: vec![],
                refusal_subjects: vec![],
                has_non_utf8_refusal: false,
                refusal_reason: String::new(),
                truncated: false,
                incompleteness: vec![Incompleteness::Content],
                has_unattributed_withheld_rows: false,
                typed_causes: vec![SelectorIncompleteCause {
                    code: CodeQueryDiagnosticCode::CallBindingSelectorRejected,
                    incompleteness: Incompleteness::Content,
                    terminal_withheld_rows_path: None,
                    undecided_call_sites: sites,
                }]
                .into(),
            }
        };
        let digest_memory = ExecutionMemoryBudget::unlimited();
        let a = ExecutionMemoryBudget::unlimited();
        let b = ExecutionMemoryBudget::unlimited();
        let _extra = b.try_reserve(128).unwrap();
        let first = make(a, &site);
        let mut second = make(b, &site);
        assert_eq!(format!("{first:?}"), format!("{second:?}"));
        assert_eq!(
            selector_gap_inventory_digest(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            ),
            selector_gap_inventory_digest(
                std::slice::from_ref(&second),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            )
        );
        assert!(
            selector_gap_inventory_digest(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("wrong-root"),
                &digest_memory
            )
            .is_none()
        );
        assert!(
            selector_gap_inventory_digest(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            )
            .is_some()
        );
        let no_memory = ExecutionMemoryBudget::new(0, None);
        let mut budget_refused = false;
        assert!(
            selector_gap_inventory_digest_with_budget_refusal(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("wrong-root"),
                &no_memory,
                &mut budget_refused,
            )
            .is_none()
        );
        assert!(!budget_refused, "a foreign mount is not a budget refusal");
        let mut mismatch = first.clone();
        Arc::make_mut(&mut mismatch.typed_causes)[0].terminal_withheld_rows_path =
            Some(Arc::from("elsewhere.py"));
        assert!(
            selector_gap_inventory_digest_with_budget_refusal(
                &[mismatch],
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &no_memory,
                &mut budget_refused,
            )
            .is_none()
        );
        assert!(
            !budget_refused,
            "an attribution mismatch is not a budget refusal"
        );
        assert!(
            selector_gap_inventory_digest_with_budget_refusal(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &no_memory,
                &mut budget_refused,
            )
            .is_none()
        );
        assert!(
            budget_refused,
            "a denied path reservation is a budget refusal"
        );
        let mut invalid_site = site.clone();
        invalid_site.file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("fixture"),
            "bad:name.rs",
        );
        let invalid = make(ExecutionMemoryBudget::unlimited(), &invalid_site);
        assert!(
            selector_gap_inventory_digest(
                &[invalid],
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            )
            .is_none()
        );
        let mut moved_site = site.clone();
        moved_site.file = brokk_bifrost_analysis::analyzer::ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("other-checkout"),
            "main.rs",
        );
        let moved = make(ExecutionMemoryBudget::unlimited(), &moved_site);
        assert_eq!(
            selector_gap_inventory_digest(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            ),
            selector_gap_inventory_digest(
                &[moved],
                &brokk_bifrost_core::test_support::absolute_test_root("other-checkout"),
                &digest_memory
            )
        );
        let mut different_site = site.clone();
        different_site.call_range.0 += 1;
        let different = make(ExecutionMemoryBudget::unlimited(), &different_site);
        assert_ne!(
            selector_gap_inventory_digest(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            ),
            selector_gap_inventory_digest(
                &[different],
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            )
        );
        different_site = site.clone();
        different_site.source_identity = Some(
            brokk_bifrost_analysis::analyzer::semantic::ContentIdentity::hash_bytes(b"different"),
        );
        let different = make(ExecutionMemoryBudget::unlimited(), &different_site);
        assert_ne!(
            selector_gap_inventory_digest(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            ),
            selector_gap_inventory_digest(
                &[different],
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            )
        );
        Arc::make_mut(&mut second.typed_causes)[0]
            .undecided_call_sites
            .lost_sites = true;
        assert_ne!(
            selector_gap_inventory_digest(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            ),
            selector_gap_inventory_digest(
                std::slice::from_ref(&second),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            )
        );
        Arc::make_mut(&mut second.typed_causes)[0]
            .undecided_call_sites
            .lost_sites = false;
        second.has_unattributed_withheld_rows = true;
        assert_ne!(first, second);
        assert_ne!(
            selector_gap_inventory_digest(
                std::slice::from_ref(&first),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            ),
            selector_gap_inventory_digest(
                std::slice::from_ref(&second),
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            )
        );
        second.has_unattributed_withheld_rows = false;
        second.truncated = true;
        assert_ne!(
            selector_gap_inventory_digest(
                &[first],
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            ),
            selector_gap_inventory_digest(
                &[second],
                &brokk_bifrost_core::test_support::absolute_test_root("fixture"),
                &digest_memory
            )
        );
    }

    #[test]
    #[hardwon(
        "f3fffc13b78d: a literal, identifier or field-access source row was dropped silently when its selector query was incomplete"
    )]
    fn incomplete_taint_selector_keeps_syntax_rows_as_possible_endpoints() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "struct Config { secret: u8 }\n\
                 fn target(_: u8) {}\n\
                 fn read_secret() -> u8 { 1 }\n\
                 fn run(secret_key: u8, config: &Config) {\n\
                 let _ = (\"one\", \"two\");\n\
                 target(secret_key); target(secret_key);\n\
                 target(config.secret); target(config.secret);\n\
                 read_secret(); read_secret();\n\
                 }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let cancellation = CancellationToken::default();
        for (form, selector, syntax_row) in [
            (
                "inside",
                "(language rust (inside (function) (string_literal)))",
                true,
            ),
            (
                "occurrences-in",
                "(language rust (occurrences-in :role [value_reference] :namespace value (identifier :name/regex \"^secret_key$\")))",
                true,
            ),
            (
                "field_access",
                "(language rust (field_access :name/regex \"^secret$\"))",
                true,
            ),
            (
                "call callee",
                "(language rust (call :callee (name/regex \"^read_secret$\")))",
                false,
            ),
        ] {
            let selector = resolved_selector(selector, "/analysis/sources/entries/source/selector");
            // A row cap of one leaves the second match missing: the query is
            // incomplete for a reason unrelated to what the first row is.
            let mut capped = PolicySelectorSession::new(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                "taint",
                PolicyBudget::default().query_limits(),
                1,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            );
            let retained = capped
                .select_taint(&selector, TaintSelectorEffect::FindingReducing)
                .unwrap_or_else(|error| panic!("{form}: {error:?}"));
            let gaps = capped.take_incomplete_taint_selectors();
            assert_eq!(gaps.len(), 1, "{form}: {gaps:#?}");
            assert!(gaps[0].truncated, "{form}: {gaps:#?}");
            // Equality is used by gap merging: a loss flag must never be
            // erased just because the presentation and routing are equal.
            let mut with_loss = gaps[0].clone();
            let mut causes = with_loss.typed_causes.to_vec();
            let mut lost_sites =
                brokk_bifrost_rql_api::structural::results::UndecidedCallSites::default();
            lost_sites.lost_sites = true;
            causes.push(SelectorIncompleteCause {
                code: CodeQueryDiagnosticCode::CallBindingSelectorRejected,
                incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Content,
                terminal_withheld_rows_path: None,
                undecided_call_sites: lost_sites,
            });
            with_loss.typed_causes = causes.into();
            assert_ne!(gaps[0], with_loss);
            if syntax_row {
                assert!(
                    gaps[0].message.contains("syntax-identity rows retained"),
                    "{form}: the retained syntax rows are reported: {gaps:#?}"
                );
                // The artifact continuation and the row filter share one
                // predicate: rows that are retained keep their artifact lease.
                let query = capped.selector_query(&selector).expect("selector query");
                let (detailed, _receipt) = capped
                    .execute_selector_query_core(&query, CodeQueryExecutionScope::whole_workspace())
                    .expect("capped selector query");
                assert!(
                    retains_taint_rows(
                        &detailed.result,
                        &detailed.evidence,
                        TaintBindingProof::default(),
                        &HashMap::new()
                    ),
                    "{form}: syntax rows of an incomplete query are retained"
                );
                assert_eq!(retained.len(), 1, "{form}: {gaps:#?}");
                assert!(
                    matches!(retained[0].proof, ProofStatus::Unproven(_))
                        && matches!(retained[0].completeness, EvidenceCompleteness::Partial(_)),
                    "{form}: a syntax row of an incomplete query is a possible endpoint: {:?} {:?}",
                    retained[0].proof,
                    retained[0].completeness
                );
            } else {
                // A call row needs resolution. It is retained when it binds
                // exactly; otherwise the gap names the rows it withheld.
                assert!(
                    !retained.is_empty() || gaps[0].message.contains("rows withheld"),
                    "{form}: a removed row leaves a typed trace: {gaps:#?}"
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "f3fffc13b78d: an operational proof stop recorded by the sink phase in an enclosing scope made every later source selector incomplete"
    )]
    fn source_selector_is_not_made_incomplete_by_an_enclosing_proof_stop() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "fn target(_: u8) {}\nfn run() { let _ = (\"one\", \"two\"); }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let selector = resolved_selector(
            "(language rust (inside (function) (string_literal)))",
            "/analysis/sources/entries/source/selector",
        );
        let cancellation = CancellationToken::default();
        // The sink phase binds its calls in the policy's enclosing scope and
        // stops there operationally. The source selector reads none of that.
        let enclosing = AnalyzerQueryScope::new(workspace.analyzer());
        workspace
            .analyzer()
            .record_query_incomplete(QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolutionUnsupportedSemantic),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            });
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "taint",
            PolicyBudget::default().query_limits(),
            16,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let selected = session
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("source selector");
        let gaps = session.take_incomplete_taint_selectors();
        assert!(gaps.is_empty(), "{gaps:#?}");
        assert_eq!(selected.len(), 2);
        assert!(
            selected.iter().all(|site| {
                matches!(site.proof, ProofStatus::Proven)
                    && matches!(site.completeness, EvidenceCompleteness::Complete)
            }),
            "the rows keep their own proof"
        );
        drop(enclosing);
    }

    #[test]
    #[hardwon("#15244: persisted selector replay bypassed the execution peak byte grant")]
    fn stored_selector_unit_checks_peak_before_charging_its_rows() {
        let (_directory, workspace) = one_file_workspace();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let cancellation = CancellationToken::default();
        let query = CodeQuery::from_sexp("(language go (function))").unwrap();
        let limits = PolicyBudget::default().query_limits();
        let rows = brokk_bifrost_rql_api::engine::wrappers::execute_code_query_unit_only_in_scope(
            workspace.analyzer(),
            &flow,
            Some(&workspace),
            &query,
            limits,
            None,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_eq!(rows.rows.len(), 3);
        let peak = rows.budgeted_work.peak_tracked_bytes;
        assert!(peak > 0);
        let persisted = serde_json::to_string(&SelectorProduct {
            rows,
            sites: Vec::new(),
            semantic: Default::default(),
            materialized_files: 0,
            traversal_steps: 0,
        })
        .unwrap();

        for grant in [peak - 1, peak, peak + 1] {
            let mut session = PolicySelectorSession::new(
                &workspace,
                &flow,
                "taint",
                CodeQueryExecutionLimits {
                    max_pipeline_bytes: grant,
                    ..limits
                },
                16,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace(),
            );
            let mut product: SelectorProduct = serde_json::from_str(&persisted).unwrap();
            assert_eq!(product.rows.budgeted_work.peak_tracked_bytes, peak);
            let admitted = session.charge_stored_selector_work(&mut product);
            if grant < peak {
                assert!(matches!(
                    admitted,
                    Err(PolicySelectorSessionError::Widen(
                        WidenReason::MergedLimitReached
                    ))
                ));
                assert!(product.rows.memory_reservation.is_none());
                assert_eq!(session.memory_budget.local_live_bytes(), 0);
            } else {
                admitted.unwrap();
                assert!(product.rows.memory_reservation.is_some());
            }
        }
    }

    #[test]
    #[hardwon("#12936: policy query scope did not bound refusal subjects before retention")]
    fn policy_scope_bounds_refusal_subjects_before_retention() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("subject.rs", "fn caller() { missing(); missing(); missing(); missing(); missing(); missing(); }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let selector = resolved_selector(
            "(language rust (call-bindings (call-shape (call :callee (name \"missing\")))))",
            "/analysis/sources/refused/selector",
        );
        let (_, query) = selector.as_query().expect("inline query");
        let cancellation = CancellationToken::default();
        let run = |bound| {
            let mut session = PolicySelectorSession::new(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                "taint",
                PolicyBudget::default().query_limits(),
                16,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace().with_refusal_subject_limit(bound),
            );
            session
                .execute_selector_query_core(query, CodeQueryExecutionScope::whole_workspace())
                .unwrap()
                .0
                .result
        };
        let baseline = run(None);
        for bound in [0, 2] {
            let result = run(Some(bound));
            assert_eq!(result.completion(), baseline.completion());
            let subjects = result
                .diagnostics
                .semantic()
                .iter()
                .filter(|diagnostic| crate::evaluator::is_call_binding_refusal(diagnostic))
                .collect::<Vec<_>>();
            assert_eq!(subjects.len(), 1, "{:#?}", result.diagnostics);
            let diagnostic = crate::PolicyDiagnostic::new_bounded(
                crate::PolicyDiagnosticCode::EvaluationFailure,
                crate::PolicyDiagnosticSeverity::Warning,
                crate::PolicyDiagnosticImpact::RunIncomplete,
                selector.path.to_string(),
            );
            let rendered = crate::evaluator::attach_refusal_subjects(
                diagnostic,
                &crate::evaluator::refusal_subjects(subjects[0]),
                bound,
                subjects[0].has_non_utf8_refusal,
                "call-binding refusal: CalleeUnresolved",
            );
            assert!(rendered.primary().is_some());
            assert_eq!(rendered.related().len(), bound);
            let counts = rendered.refusal_omissions().unwrap();
            assert_eq!(counts.bound_trimmed, (5 - bound) as u64);
            assert_eq!(counts.unrepresentable_path, 0);
            assert!(!counts.has_non_utf8_refusal);
        }
        // Distinct authored branches can select the same calls. Their union
        // must still count the six physical sites once at this selector.
        let second = resolved_selector(
            "(language rust (call-bindings (call-shape (call :callee (name \"missing\") (arity 0)))))",
            "/analysis/sources/overlap/selector",
        );
        let (_, second_query) = second.as_query().unwrap();
        for split_after_bindings in [false, true] {
            let mut left = query.plan.clone();
            let mut right = second_query.plan.clone();
            let suffix = if split_after_bindings {
                Vec::new()
            } else {
                let suffix = left.steps.split_off(left.steps.len() - 1);
                right.steps.pop();
                suffix
            };
            let mut union = query.clone();
            union.plan = brokk_bifrost_rql_api::query::CodeQueryPlan {
                source: brokk_bifrost_rql_api::query::CodeQueryPlanSource::Set {
                    op: brokk_bifrost_rql_api::query::SetOperator::Union,
                    branches: vec![left, right],
                },
                steps: suffix,
            };
            let mut session = PolicySelectorSession::new(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                "taint",
                PolicyBudget::default().query_limits(),
                16,
                &cancellation,
                CodeQueryExecutionScope::whole_workspace().with_refusal_subject_limit(Some(2)),
            );
            let (detailed, _) = session
                .execute_selector_query_core(&union, CodeQueryExecutionScope::whole_workspace())
                .unwrap();
            assert_eq!(detailed.result.completion(), baseline.completion());
            let mut sites = Vec::new();
            let mut omitted = false;
            for diagnostic in detailed
                .result
                .diagnostics
                .semantic()
                .iter()
                .filter(|diagnostic| crate::evaluator::is_call_binding_refusal(diagnostic))
            {
                sites.extend(crate::evaluator::refusal_subjects(diagnostic));
                omitted |= diagnostic.has_non_utf8_refusal;
            }
            let diagnostic = crate::PolicyDiagnostic::new_bounded(
                crate::PolicyDiagnosticCode::EvaluationFailure,
                crate::PolicyDiagnosticSeverity::Warning,
                crate::PolicyDiagnosticImpact::RunIncomplete,
                selector.path.to_string(),
            );
            let diagnostic = crate::evaluator::attach_refusal_subjects(
                diagnostic,
                &sites,
                2,
                omitted,
                "call-binding refusal: CalleeUnresolved",
            );
            assert_eq!(
                diagnostic.omitted_related_locations_lower_bound(),
                crate::RelatedLocationOmissions::Known(3),
                "split_after_bindings={split_after_bindings}"
            );
            let counts = diagnostic.refusal_omissions().unwrap();
            assert_eq!(counts.bound_trimmed, 3);
            assert_eq!(counts.unrepresentable_path, 0);
            assert!(!counts.has_non_utf8_refusal);
        }
    }

    #[test]
    #[hardwon("#12936: persisted seed units can diagnose the same derived call site")]
    fn persisted_refusal_sites_merge_before_rendering() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname='refusal_overlap'\nversion='0.1.0'\nedition='2021'\n")
            .file("src/lib.rs", "mod a; mod b; mod shared;\n")
            .file("src/a.rs", "pub fn first() { crate::shared::shared(); }\n")
            .file("src/b.rs", "pub fn second() { crate::shared::shared(); }\n")
            .file("src/shared.rs", "pub fn shared() { missing(); missing(); missing(); missing(); missing(); missing(); }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let selector = resolved_selector(
            r#"(language rust (call-bindings (call-shape (occurrences-in :class reference (file-of (callees :depth 1 (enclosing-decl (call :callee (name "shared")))))))))"#,
            "/analysis/overlap/selector",
        );
        let (_, query) = selector.as_query().unwrap();
        let files = workspace.analyzer().analyzed_files();
        let budget = PolicyBudget::default();
        let cancellation = CancellationToken::default();
        let mut units = Vec::new();
        for name in ["src/a.rs", "src/b.rs"] {
            let seed = project.file(name);
            let unit = brokk_bifrost_rql_api::engine::wrappers::execute_code_query_unit(
                workspace.analyzer(),
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                Some(&workspace),
                query,
                budget.query_limits(),
                Some(&cancellation),
                CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&seed), &files),
            );
            let subjects = unit
                .diagnostics
                .iter()
                .filter(|d| crate::evaluator::is_call_binding_refusal(d))
                .flat_map(crate::evaluator::refusal_subjects)
                .collect::<Vec<_>>();
            assert_eq!(subjects.len(), 6, "{:#?}", unit.diagnostics);
            let wire = serde_json::to_value(&unit).unwrap();
            assert!(!wire.to_string().contains("bound_trimmed"));
            assert!(!wire.to_string().contains("omitted_related"));
            let reused: UnitExecutionResult = serde_json::from_value(wire).unwrap();
            assert!(
                reused
                    .diagnostics
                    .iter()
                    .all(|d| d.refusal_sites.is_empty())
            );
            units.push(reused);
        }
        let merged = merge_unit_rows_in_scope(
            query,
            units.clone(),
            CodeQueryExecutionScope::whole_workspace(),
        );
        let single = merge_unit_rows_in_scope(
            query,
            units.into_iter().take(1),
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_eq!(merged.completion(), single.completion());
        let subjects = merged
            .diagnostics
            .iter()
            .filter(|d| crate::evaluator::is_call_binding_refusal(d))
            .flat_map(crate::evaluator::refusal_subjects)
            .collect::<Vec<_>>();
        assert_eq!(
            subjects.len(),
            6,
            "each shared site occurs once after persisted merge"
        );
        let diagnostic = crate::PolicyDiagnostic::new_bounded(
            crate::PolicyDiagnosticCode::EvaluationFailure,
            crate::PolicyDiagnosticSeverity::Warning,
            crate::PolicyDiagnosticImpact::RunIncomplete,
            selector.path.to_string(),
        );
        let rendered = crate::evaluator::attach_refusal_subjects(
            diagnostic,
            &subjects,
            2,
            false,
            "call-binding refusal: CalleeUnresolved",
        );
        assert!(rendered.primary().is_some());
        assert_eq!(rendered.related().len(), 2);
        assert_eq!(rendered.refusal_omissions().unwrap().bound_trimmed, 3);
        assert_eq!(
            rendered.refusal_omissions().unwrap().unrepresentable_path,
            0
        );
        assert_eq!(
            rendered.omitted_related_locations_lower_bound(),
            crate::RelatedLocationOmissions::Known(3)
        );
    }

    #[test]
    #[hardwon("#12936: bounded incomplete selector units must never publish")]
    fn bounded_refusal_selector_unit_is_not_publishable() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("subject.rs", "fn caller() { missing(); missing(); missing(); missing(); missing(); missing(); }\n")
            .file("policy.rqlp", r#"(policy :schema-version 1 :id "test.refusal-unit" :name "Refusal unit"
                :message "No reads" :severity warning
                :analysis (analysis :type assertion
                    :subject (rql :schema-version 1 (language rust (function :capture "at")))
                    :asserts [(assert :id no-reads :at "at" :role value_reference :expect none)]))"#)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let catalogs = Arc::new(crate::catalog::TaintCatalogRegistry::new_without_workspace(
            crate::catalog::CatalogRegistryLimits::default(),
        ));
        let mut registry = crate::registry::PolicyRegistry::new_for_workspace(
            project.root().to_path_buf(),
            catalogs,
            crate::registry::PolicyRegistryLimits::default(),
        )
        .unwrap();
        let policy = registry.load_policy_path("policy.rqlp").unwrap();
        let store = std::sync::Mutex::new(crate::units::InMemoryPolicyUnitStore::new());
        let store: &std::sync::Mutex<dyn crate::units::PolicyUnitStore> = &store;
        let changed =
            brokk_bifrost_analysis::analyzer::ChangedFacts::between(&workspace, &workspace);
        let snapshot = crate::units::workspace_snapshot(&workspace).unwrap();
        let incremental = PolicyIncrementalContext::new(
            store,
            &workspace,
            &changed,
            crate::units::WorkspaceUnitInputs::of(&workspace, None, None),
            crate::units::IncrementalBaseState::Evaluated,
            crate::units::UnitSnapshots::of(snapshot),
        );
        let budget = PolicyBudget::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let units = SelectorUnits::new(policy, &incremental, &budget, &workspace, &flow);
        let cancellation = CancellationToken::default();
        let selector = resolved_selector(
            r#"(language rust (call-bindings (call-shape (call :callee (name "missing")))))"#,
            "/analysis/refusal/selector",
        );
        let (_, query) = selector.as_query().unwrap();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            budget.query_limits(),
            16,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace().with_refusal_subject_limit(Some(2)),
        );
        let run = session
            .execute_selector_unit(&units, &selector, query, &project.file("subject.rs"), &[])
            .unwrap();
        let SelectorUnitRun::Incomplete(rows) = run else {
            panic!("refused selector must return before constructing a publishable product");
        };
        let sites = rows
            .diagnostics
            .iter()
            .filter(|d| crate::evaluator::is_call_binding_refusal(d))
            .flat_map(crate::evaluator::refusal_subjects)
            .collect::<Vec<_>>();
        assert_eq!(sites.len(), 6);
        assert!(units.keys.is_empty());
    }

    #[test]
    fn bound_method_value_seed_rejects_iteration_constraint() {
        let ordinary = resolved_selector(
            r#"(language go (call-shape (call :callee (name "Close"))))"#,
            "/analysis/events/close",
        );
        let constrained = resolved_selector(
            r#"(language go (call-shape (inside-iteration (loop) (call :callee (name "Close")))))"#,
            "/analysis/events/close",
        );
        assert_eq!(
            GoBoundMethodValueSeedSpec::from_query(ordinary.as_query().unwrap().1).len(),
            1
        );
        assert!(
            GoBoundMethodValueSeedSpec::from_query(constrained.as_query().unwrap().1).is_empty()
        );
    }

    #[test]
    #[hardwon("#10143: method-value sites past the selector result cap fail closed")]
    fn bound_method_value_sites_respect_the_selector_result_cap() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "subject.go",
                r#"package subject

type Res struct{}
func (r *Res) Close() {}
func OpenRes() *Res { return &Res{} }
func a() { r := OpenRes(); f := r.Close; f() }
func b() { r := OpenRes(); f := r.Close; f() }
"#,
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let selector = resolved_selector(
            "(language go (call-shape (call :callee (name \"Close\"))))",
            "/analysis/events/close",
        );
        let cancellation = CancellationToken::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let budget = PolicyBudget::default();

        // The two method-value calls both select under a wide cap.
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            budget.query_limits(),
            16,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let selected = session
            .select_for_binding(&selector, true)
            .expect("both method-value sites select under a wide cap");
        assert_eq!(selected.len(), 2);

        // At a cap of 1 the same compile fails closed instead of returning
        // an over-limit selection.
        let mut session = PolicySelectorSession::new(
            &workspace,
            &flow,
            "test",
            budget.query_limits(),
            1,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let error = session
            .select_for_binding(&selector, true)
            .map(|selected| selected.len())
            .expect_err("two method-value sites exceed the cap of 1");
        let PolicySelectorSessionError::Incomplete { completion, .. } = error else {
            panic!("expected Incomplete, got {error:?}");
        };
        let CodeQueryCompletion::Incomplete { codes } = completion else {
            panic!("expected incomplete completion, got {completion:?}");
        };
        assert_eq!(codes, vec![CodeQueryDiagnosticCode::ResultLimitReached]);
    }

    #[test]
    fn zero_argument_call_binding_retains_the_call_site() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "subject.go",
                "package subject\n\nfunc source() {}\nfunc caller() { source() }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let selector = resolved_selector(
            "(language go (call-bindings (call-shape (call :callee (name \"source\") (arity 0)))))",
            "/analysis/sources/zero-argument",
        );
        let cancellation = CancellationToken::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "taint",
            PolicyBudget::default().query_limits(),
            16,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );

        let selected = session
            .select_taint(&selector, TaintSelectorEffect::FindingReducing)
            .expect("an exact zero-argument call binding is a usable source site");

        assert_eq!(selected.len(), 1);
        assert!(
            selected[0].call_binding.is_none(),
            "a terminal row has no operand binding but retains its call-site span"
        );
        assert!(selected[0].span.start < selected[0].span.end);
    }

    #[test]
    #[hardwon(
        "#10014: an exact receiver-only binding of a zero-argument call was dropped under incomplete discovery"
    )]
    fn exact_receiver_only_binding_is_usable_under_incomplete_discovery() {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "App.java",
                "class App { void zero() {} void run() { new App().zero(); } }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let selector = resolved_selector(
            "(language java (call-bindings (call-shape (call :callee (name \"zero\") (arity 0)))))",
            "/analysis/sinks/zero",
        );
        let cancellation = CancellationToken::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "taint",
            PolicyBudget::default().query_limits(),
            16,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let (_, query) = selector.as_query().expect("query selector");
        let (detailed, _) = session
            .execute_selector_query_core(query, CodeQueryExecutionScope::whole_workspace())
            .expect("call-binding query");
        let (index, item) = detailed
            .result
            .results
            .iter()
            .enumerate()
            .find(|(_, item)| matches!(&item.value, CodeQueryResultValue::CallBinding { value } if value.binding_kind == Some("receiver")))
            .expect("receiver binding");
        let evidence = detailed
            .evidence
            .iter()
            .find(|row| row.result_index == index)
            .expect("located receiver evidence");
        let mut item = item.clone();
        let CodeQueryResultValue::CallBinding { value } = &mut item.value else {
            unreachable!("selected receiver binding");
        };
        // Give the located row the proof fields of the model-backed JDK row
        // that was dropped (`File.exists()` in the CodeQL CWE-022 test).
        value.has_source_target = false;
        value.declared_target_id = None;
        value.target_origin = Some("model");
        value.coverage = "exhaustive";
        value.mapping = "exact";
        value.actual_count = 0;
        value.bound_count = 0;
        value.formal_layout_id = Some("layout".into());
        value.selector_proof = Some("authored_summary");
        value.selector_exact = true;
        value.semantic_target_id = Some("target".into());
        value.model_callable_id = Some("callable".into());
        assert!(!value.terminal);
        assert_eq!(value.argument_id, None);
        assert_eq!(value.actual_index, None);
        assert_eq!(value.formal_index, None);
        assert!(usable_taint_row(
            &item,
            evidence,
            TaintBindingProof::default(),
            None
        ));

        if let CodeQueryResultValue::CallBinding { value } = &mut item.value {
            value.mapping = "incomplete";
        }
        assert!(!usable_taint_row(
            &item,
            evidence,
            TaintBindingProof::default(),
            None
        ));
        if let CodeQueryResultValue::CallBinding { value } = &mut item.value {
            value.mapping = "exact";
            value.formal_layout_id = None;
            value.selector_proof = None;
        }
        assert!(!usable_taint_row(
            &item,
            evidence,
            TaintBindingProof::default(),
            None
        ));
    }

    #[test]
    fn named_gap_file_requires_its_own_semantic_binding_proof() {
        let project = InlineTestProject::with_language(Language::Java)
            .file(
                "App.java",
                "class App { void zero() {} void run() { new App().zero(); } }\n",
            )
            .file(
                "Other.java",
                "class Other { void zero() {} void run() { new Other().zero(); } }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let selector = resolved_selector(
            "(language java (call-bindings (call-shape (call :callee (name \"zero\")))))",
            "/analysis/sources/entries/s/selector",
        );
        let cancellation = CancellationToken::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "taint",
            PolicyBudget::default().query_limits(),
            16,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let (_, query) = selector.as_query().expect("query selector");
        let (detailed, _) = session
            .execute_selector_query_core(query, CodeQueryExecutionScope::whole_workspace())
            .expect("call-binding query");
        let app = project.file("App.java");
        let gap_path = rel_path_string(&app);
        let scope = TaintRowRetentionScope {
            gap_files: Some(HashSet::from([gap_path.as_str()])),
        };
        let mut compared = 0;
        for evidence in &detailed.evidence {
            let mut item = detailed.result.results[evidence.result_index].clone();
            let CodeQueryResultValue::CallBinding { value } = &mut item.value else {
                continue;
            };
            if value.binding_kind != Some("receiver") {
                continue;
            }
            value.has_source_target = false;
            value.declared_target_id = None;
            value.target_origin = Some("model");
            value.coverage = "exhaustive";
            value.mapping = "exact";
            value.formal_layout_id = None;
            value.selector_proof = None;
            assert!(!usable_taint_row(
                &item,
                evidence,
                TaintBindingProof::default(),
                None
            ));
            let expected = (evidence.file != app).then_some(TaintRowRetention::IndividuallyUsable);
            assert_eq!(
                retained_taint_row(&item, evidence, TaintBindingProof::default(), &scope, None),
                expected
            );
            let CodeQueryResultValue::CallBinding { value } = &mut item.value else {
                unreachable!();
            };
            value.formal_layout_id = Some("layout".into());
            value.selector_proof = Some("authored_summary");
            value.semantic_target_id = Some("target".into());
            value.model_callable_id = Some("callable".into());
            assert!(usable_taint_row(
                &item,
                evidence,
                TaintBindingProof::default(),
                None
            ));
            assert_eq!(
                retained_taint_row(&item, evidence, TaintBindingProof::default(), &scope, None),
                Some(TaintRowRetention::IndividuallyUsable)
            );
            compared += 1;
        }
        assert_eq!(compared, 2, "both files must supply a real receiver row");
    }

    fn cfg_entry_selector(name: &str, path: &str) -> ResolvedPolicySelector {
        let query = CodeQuery::from_source(&format!(
            r#"(cfg-entry (procedure-of (function :name "{name}")))"#
        ))
        .expect("valid semantic selector");
        ResolvedPolicySelector::try_new(
            PolicySelectorPath::new(path).expect("valid selector path"),
            SchemaVersionResolution {
                version: u32::try_from(query.schema_version).expect("u32 schema version"),
                origin: SchemaVersionOrigin::Explicit,
            },
            query,
            SelectorOrigin::Document {
                source: PolicySourceIdentity::new("test.rqlp"),
            },
        )
        .expect("resolved selector")
    }

    fn resolved_selector(source: &str, path: &str) -> ResolvedPolicySelector {
        let query = CodeQuery::from_source(source).expect("valid test selector");
        ResolvedPolicySelector::try_new(
            PolicySelectorPath::new(path).expect("valid selector path"),
            SchemaVersionResolution {
                version: u32::try_from(query.schema_version).expect("u32 schema version"),
                origin: SchemaVersionOrigin::Explicit,
            },
            query,
            SelectorOrigin::Document {
                source: PolicySourceIdentity::new("test.rqlp"),
            },
        )
        .expect("resolved selector")
    }

    fn limits_for_one_census_and_repeats(
        mut limits: CodeQueryExecutionLimits,
        census: SemanticWork,
        retained_peak: usize,
        repeats: usize,
    ) -> CodeQueryExecutionLimits {
        let row_limit = |dimension| {
            census.get(dimension).max(1).saturating_add(
                usize::from(dimension == SemanticBudgetDimension::NestedEntries) * repeats,
            )
        };
        limits.semantic = CodeQuerySemanticLimits {
            max_materialized_files: 1,
            max_source_bytes: census.source_bytes.max(1),
            max_rows_per_dimension: 1,
            max_retained_bytes: retained_peak.max(census.owned_text_bytes).max(1),
            rows_per_dimension: Some(CodeQuerySemanticRowLimits::from_rows(row_limit)),
        };
        limits
    }

    #[test]
    #[hardwon(
        "57a6c0b0faa6: successful typestate evaluation must preserve compile peaks without recounting cumulative work"
    )]
    fn child_evaluation_extends_peaks_without_recounting_cumulative_ledgers() {
        let compile_peaks = PolicySemanticPeaks {
            row_dimension: 12,
            retained_bytes: 150,
            traversal_steps: 17,
        };
        let compile_work = SemanticWork {
            nested_entries: 10,
            owned_text_bytes: 100,
            ..SemanticWork::default()
        };
        let evaluation_work = SemanticWork {
            nested_entries: 7,
            owned_text_bytes: 40,
            ..SemanticWork::default()
        };

        let peaks = compile_peaks.with_child_evaluation(compile_work, evaluation_work, 180, 23);

        assert_eq!(peaks.row_dimension, 17);
        assert_eq!(peaks.retained_bytes, 180);
        assert_eq!(peaks.traversal_steps, 23);
    }

    #[test]
    #[hardwon(
        "3ac44dca99bb: Go receiver binding must keep function, method, field, and unknown outcomes distinct"
    )]
    fn receiver_binding_distinguishes_go_function_method_field_and_unknown() {
        let project = InlineTestProject::new()
            .file("go.mod", "module example.com/receiver-binding\n\ngo 1.22\n")
            .file(
                "app.go",
                r#"package app

import (
    "encoding/binary"
    external "example.com/external"
    unknownpkg "example.com/unknown"
)

type resource struct{}
type callbacks struct { Read func() error }

func Source() resource { return resource{} }
func (resource) Read() error { return nil }

func inspect(item resource, callback callbacks, unknown unknownpkg.Resource) {
    _ = binary.Read(nil, binary.LittleEndian, nil)
    _ = item.Read()
    _ = callback.Read()
    known, err := external.Open()
    if err != nil { return }
    _ = known.Read()
    _ = Source().Read()
    _ = unknown.Read()
}
"#,
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let pack = compile_source(
            SourceFormat::Json,
            EXACT_EXTERNAL_RECEIVER_MODEL.as_bytes(),
            &CompilerOptions::default(),
        )
        .unwrap_or_else(|diagnostics| {
            panic!("external receiver model must compile: {diagnostics:#?}")
        });
        let catalog = SemanticPackCatalog::open_ephemeral(CatalogOptions::default())
            .expect("ephemeral semantic-pack catalog");
        catalog
            .register_session_pack(
                &pack,
                &SessionPackSource {
                    kind: SessionPackSourceKind::Embedded,
                    source_id: "test:exact-external-receiver".to_owned(),
                },
            )
            .expect("external receiver model registers");
        let activation = acquire_active_semantic_models(
            workspace.analyzer(),
            &catalog,
            None,
            &SemanticModelActivationRequest {
                release_selection: Default::default(),
                host_activation: brokk_bifrost_analysis::analyzer::semantic_model::HostActivationContext::library_none(),
                approximate_standard_libraries: Vec::new(),
                bifrost_version: env!("CARGO_PKG_VERSION")
                    .parse()
                    .expect("crate version is semver"),
                evidence: vec![SemanticModelActivationEvidence {
            authored_block: None,
                    language: "go".to_owned(),
                    ecosystem: "go".to_owned(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                controls: Vec::new(),
                limits: SemanticModelRuntimeLimits::default(),
            },
            &CancellationToken::default(),
        );
        assert!(
            matches!(activation, SemanticModelRuntimeOutcome::Ready { .. }),
            "external receiver model activates: {activation:#?}"
        );
        let selector = resolved_selector(
            r#"(language go (call-shape (call :callee (name "Read"))))"#,
            "/analysis/events/inspect",
        );
        let cancellation = CancellationToken::default();
        let budget = PolicyBudget::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            budget.query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let mut selected = session
            .select(&selector)
            .expect("all Read calls are selected structurally");
        selected.sort_by_key(|site| site.span.start);
        assert_eq!(selected.len(), 6);

        let mut applicability = Vec::new();
        for (site_index, site) in selected.into_iter().enumerate() {
            let artifact = session
                .materialize(&site.file)
                .expect("selected Go file materializes");
            let mut calls = Vec::new();
            for semantics in artifact.procedures() {
                let procedure = artifact
                    .procedure_handle(semantics.id())
                    .expect("artifact procedure has a handle");
                for call in semantics.call_sites() {
                    let span = semantics
                        .source_mapping(call.source)
                        .expect("validated call has a source mapping")
                        .locator
                        .anchor()
                        .span();
                    if span.start_byte() as usize == site.span.start
                        && span.end_byte() as usize == site.span.end
                    {
                        calls.push((
                            procedure.clone(),
                            procedure
                                .call_site_handle(call.id)
                                .expect("validated call has a handle"),
                        ));
                    }
                }
            }
            assert!(!calls.is_empty(), "selected row names a semantic call");
            if site_index == 3 {
                let [(_, call)] = calls.as_slice() else {
                    panic!("the exact external receiver has one semantic lowering: {calls:#?}");
                };
                let oracle = workspace.semantic_oracle_provider();
                let mut semantic_budget = SemanticBudget::default();
                let dispatch_outcome = oracle
                    .resolve_call(
                        call,
                        &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                    )
                    .expect("exact external receiver dispatch runs");
                let SemanticOutcome::Complete {
                    value: dispatch, ..
                } = dispatch_outcome
                else {
                    panic!(
                        "the declaration and summary packs must close this exact external dispatch: {dispatch_outcome:#?}"
                    );
                };
                assert_eq!(dispatch.coverage(), CandidateCoverage::Exhaustive);
                assert!(dispatch.candidates().is_empty());
                let [boundary] = dispatch.boundaries() else {
                    panic!("exact external receiver keeps one boundary: {dispatch:#?}");
                };
                assert!(matches!(
                    &boundary.completeness,
                    EvidenceCompleteness::Partial(_)
                ));
                assert_eq!(boundary.proven_external_receiver_shape(), Some(true));
            }
            applicability.push(
                session
                    .receiver_binding_applicability(&calls)
                    .expect("receiver applicability is available"),
            );
        }

        assert_eq!(
            applicability,
            [
                ReceiverBindingApplicability::ExactNonMatch,
                ReceiverBindingApplicability::Applicable,
                ReceiverBindingApplicability::ExactNonMatch,
                ReceiverBindingApplicability::Applicable,
                ReceiverBindingApplicability::Applicable,
                ReceiverBindingApplicability::CandidateReceiver,
            ]
        );
    }

    /// Issue #2523. The lanes of the shared semantic ledger deplete at wildly
    /// different rates, so one bind that legitimately spends most of
    /// `nested_entries` must not cap every other dimension of every later
    /// query at what is left of that one lane.
    #[test]
    #[hardwon("#2523: draining nested-entry work must not cap independent semantic row dimensions")]
    fn a_drained_lane_caps_itself_and_no_other_dimension() {
        let (_directory, workspace) = one_file_workspace();
        let cancellation = CancellationToken::default();
        let budget = PolicyBudget::default();
        let rows = budget.query_limits().semantic.max_rows_per_dimension;
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            budget.query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );

        session
            .semantic_budget
            .admit(SemanticWork {
                nested_entries: rows - 1,
                procedures: 1,
                ..SemanticWork::default()
            })
            .expect("the charge fits the fresh ledger");

        let semantic = session
            .remaining_query_limits()
            .expect("one drained lane does not exhaust the session")
            .semantic;
        assert_eq!(semantic.rows(SemanticBudgetDimension::NestedEntries), 1);
        assert_eq!(semantic.rows(SemanticBudgetDimension::Procedures), rows - 1);
        for dimension in CodeQuerySemanticRowLimits::ROW_DIMENSIONS {
            if matches!(
                dimension,
                SemanticBudgetDimension::NestedEntries | SemanticBudgetDimension::Procedures
            ) {
                continue;
            }
            assert_eq!(
                semantic.rows(dimension),
                rows,
                "an untouched lane keeps its whole remainder: {dimension:?}"
            );
        }
    }

    /// A selector and the policy compiler continuation are one accounting
    /// scope. The selector pays the artifact census; immediate materialization
    /// may pay only the one repeat lookup, even though RQL released its Arc.
    #[test]
    #[hardwon(
        "9b6029ba83b9: immediate materialization must reuse the selector's paid semantic census"
    )]
    fn selector_charge_allows_immediate_post_selection_materialization() {
        let (_directory, workspace) = one_file_workspace();
        let cancellation = CancellationToken::default();
        let default_limits = PolicyBudget::default().query_limits();
        let selector = cfg_entry_selector("subject", "/analysis/subject");

        let mut calibration = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            default_limits,
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let calibrated = calibration
            .select(&selector)
            .expect("calibration selector completes");
        assert_eq!(calibrated.len(), 1);
        let census = calibration.semantic_used();
        let retained_peak = calibration.live_selector_retained_peak;
        assert!(retained_peak > 0);
        assert!(retained_peak >= census.owned_text_bytes);

        let tight_limits =
            limits_for_one_census_and_repeats(default_limits, census, retained_peak, 1);
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            tight_limits,
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let selected = session
            .select(&selector)
            .expect("one tightly budgeted selector completes");
        assert_eq!(selected.len(), 1);
        assert_eq!(session.materialized_artifacts().count(), 0);
        let before = session.semantic_used();
        let execution_before = session.execution_budget().work();

        session
            .materialize(&selected[0].file)
            .expect("the continuation pays only repeat work");

        let after = session.semantic_used();
        for dimension in SemanticBudgetDimension::ALL {
            let expected = before.get(dimension).saturating_add(usize::from(
                dimension == SemanticBudgetDimension::NestedEntries,
            ));
            assert_eq!(after.get(dimension), expected, "{dimension:?}");
        }
        assert_eq!(
            session.execution_budget().work().materialized_files,
            execution_before.materialized_files
        );
    }

    /// Sequential RQL windows have a physical high-water limit, while the
    /// provider's exact owned-text and row work remains additive. A paid file
    /// can therefore be revisited with zero new-file and no additive
    /// owned-text allowance. Its revisits are non-refusing repeat lookups.
    #[test]
    #[hardwon(
        "9b6029ba83b9: overlapping selectors must share paid identity and a truthful retention high-water mark"
    )]
    fn overlapping_selectors_share_identity_and_retained_high_water() {
        let (_directory, workspace) = one_file_workspace();
        let cancellation = CancellationToken::default();
        let default_limits = PolicyBudget::default().query_limits();
        let first = cfg_entry_selector("subject", "/analysis/first");
        let second = cfg_entry_selector("second", "/analysis/second");
        let third = cfg_entry_selector("third", "/analysis/third");

        let mut calibration = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            default_limits,
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_eq!(
            calibration
                .select(&first)
                .expect("calibration selector completes")
                .len(),
            1
        );
        let census = calibration.semantic_used();
        let retained_peak = calibration.live_selector_retained_peak;
        assert!(retained_peak >= census.owned_text_bytes);

        let tight_limits =
            limits_for_one_census_and_repeats(default_limits, census, retained_peak, 1);
        assert_eq!(tight_limits.semantic.max_retained_bytes, retained_peak);
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            tight_limits,
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        assert_eq!(
            session
                .select(&first)
                .expect("the first selector pays one census")
                .len(),
            1
        );
        assert_eq!(session.execution_budget().work().materialized_files, 1);

        // Drain the additive provider-owned lane. Residency is separate: the
        // live windows have already released their own admissions, so the
        // physical cap still has room for the paid revisit's live census.
        let owned_remaining = tight_limits
            .semantic
            .max_retained_bytes
            .saturating_sub(session.semantic_used().owned_text_bytes);
        session
            .semantic_budget
            .admit(SemanticWork {
                owned_text_bytes: owned_remaining,
                ..SemanticWork::default()
            })
            .expect("the test fills only the additive provider-owned lane");
        assert_eq!(
            tight_limits
                .semantic
                .max_retained_bytes
                .saturating_sub(session.semantic_used().owned_text_bytes),
            0,
            "the additive provider-owned lane is drained"
        );
        assert_eq!(
            session
                .remaining_query_limits()
                .expect("zero provider-owned delta still permits a paid revisit")
                .semantic
                .max_retained_bytes,
            tight_limits.semantic.max_retained_bytes
        );
        let before_second = session.semantic_used();

        assert_eq!(
            session
                .select(&second)
                .expect("the overlapping selector pays one repeat")
                .len(),
            1
        );
        let after_second = session.semantic_used();
        // `procedure_of` and `cfg_entry` are independent semantic windows.
        // Each resolves the same paid artifact through the complete-artifact
        // cache and closes it before the next, so the overlapping selector
        // performs one repeat lookup per window and never the census again.
        const REPEAT_LOOKUPS: usize = 2;
        for dimension in SemanticBudgetDimension::ALL {
            let expected = before_second.get(dimension).saturating_add(
                usize::from(dimension == SemanticBudgetDimension::NestedEntries) * REPEAT_LOOKUPS,
            );
            assert_eq!(after_second.get(dimension), expected, "{dimension:?}");
        }
        assert_eq!(session.execution_budget().work().materialized_files, 1);
        assert_eq!(session.live_selector_retained_peak, retained_peak);
        let work_report = session.work_report("test");
        let reported_retained_peak = work_report
            .metrics()
            .iter()
            .find(|metric| metric.name() == "test.semantic_peak_retained_bytes")
            .expect("retained peak metric");
        assert_eq!(
            reported_retained_peak.value(),
            u64::try_from(retained_peak).expect("fixture retained peak fits u64")
        );

        // Repeat lookups are non-refusing work (#5113): a third visit pays
        // the same two lookups and re-admits only its live census. It never
        // recharges the artifact census into the work counters, and it cannot
        // be refused by an additive lane the scope already spent.
        let before_third = session.semantic_used();
        assert_eq!(
            session
                .select(&third)
                .expect("repeat lookups are non-refusing work")
                .len(),
            1
        );
        let after_third = session.semantic_used();
        for dimension in SemanticBudgetDimension::ALL {
            let expected = before_third.get(dimension).saturating_add(
                usize::from(dimension == SemanticBudgetDimension::NestedEntries) * REPEAT_LOOKUPS,
            );
            assert_eq!(after_third.get(dimension), expected, "{dimension:?}");
        }
    }

    #[test]
    fn terminal_result_contract_rows_do_not_become_policy_sites() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "subject.go",
                r#"package subject

func target() {}
func caller() { target() }
"#,
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let cancellation = CancellationToken::default();
        let selector = resolved_selector(
            r#"(call-result-contracts (call-shape (call :callee (name "target"))))"#,
            "/analysis/terminal-result-contract",
        );
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            PolicyBudget::default().query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );

        let selected = session
            .select_with_artifact_continuation(&selector)
            .expect("an exact unmodeled call produces a complete terminal contract row");

        assert!(
            selected.is_empty(),
            "a terminal result-contract row is a proven non-applicability result"
        );
    }
    #[test]
    fn a_fully_spent_ledger_publishes_zero_delta_row_limits() {
        let (_directory, workspace) = one_file_workspace();
        let cancellation = CancellationToken::default();
        let budget = PolicyBudget::default();
        let rows = budget.query_limits().semantic.max_rows_per_dimension;
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            budget.query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );

        session
            .semantic_budget
            .admit(SemanticWork {
                procedures: rows,
                blocks: rows,
                program_points: rows,
                values: rows,
                allocations: rows,
                call_sites: rows,
                memory_locations: rows,
                captures: rows,
                source_mappings: rows,
                evidence: rows,
                gaps: rows,
                events: rows,
                control_edges: rows,
                nested_entries: rows,
                ..SemanticWork::default()
            })
            .expect("the charge exactly fills every row lane");

        let semantic = session
            .remaining_query_limits()
            .expect("zero delta limits are valid for a paid-artifact revisit")
            .semantic;
        for dimension in CodeQuerySemanticRowLimits::ROW_DIMENSIONS {
            assert_eq!(semantic.rows(dimension), 0, "{dimension:?}");
        }
        assert!(semantic.max_retained_bytes > 0);
    }

    #[test]
    #[should_panic(
        expected = "a selector that performs semantic work must return its one-shot charge"
    )]
    fn semantic_query_work_without_a_charge_fails_closed() {
        let (_directory, workspace) = one_file_workspace();
        let cancellation = CancellationToken::default();
        let budget = PolicyBudget::default();
        let mut session = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            budget.query_limits(),
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );

        let _ = session.charge_query_semantic_work(
            CodeQuerySemanticWork {
                procedures: 1,
                ..CodeQuerySemanticWork::default()
            },
            None,
        );
    }
    #[test]
    fn a_narrowed_selector_session_enumerates_only_its_seed_files() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("a.go", "package p\n\nfunc target() {}\n")
            .file("b.go", "package p\n\nfunc target() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let limits = PolicyBudget::default().query_limits();
        let selector = resolved_selector(r#"(function :name "target")"#, "/analysis/subject");

        let mut whole = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            limits,
            64,
            &cancellation,
            CodeQueryExecutionScope::whole_workspace(),
        );
        let every_site = whole
            .select_with_artifact_continuation(&selector)
            .expect("the whole-workspace selector completes");
        assert_eq!(
            every_site.len(),
            2,
            "the default scope enumerates both files, not {}",
            every_site.len()
        );

        let mut files = workspace.analyzer().analyzed_files();
        files.sort();
        let seed = project.file("a.go");
        let mut narrowed = PolicySelectorSession::new(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            "test",
            limits,
            64,
            &cancellation,
            CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(&seed), &files),
        );
        let one_site = narrowed
            .select_with_artifact_continuation(&selector)
            .expect("the narrowed selector completes");
        assert_eq!(
            one_site.len(),
            1,
            "the narrowed scope enumerates one file, not {}",
            one_site.len()
        );
        assert_eq!(one_site[0].file, seed);
    }
}
