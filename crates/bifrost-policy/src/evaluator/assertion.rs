use brokk_bifrost_analysis::analyzer::ReadKey;
use brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::structural::edges::EdgeProvenance;
use brokk_bifrost_analysis::analyzer::structural::resolution::BindingKind;
use brokk_bifrost_analysis::analyzer::usages::UsageHitKind;
use brokk_bifrost_analysis::path_utils::workspace_relative_slash_path;
use brokk_bifrost_rql_api::query::{BindingFilter, BindingSeed};
use brokk_bifrost_rql_api::structural::results::{CodeQueryRowScalarRef, GapReceipt};
#[cfg(test)]
use brokk_bifrost_rql_api::structural::search::detailed_result::DetailedCodeQueryResult;
use brokk_bifrost_rql_api::structural::search::unit_results::MergedUnitRows;
use brokk_bifrost_rql_api::structural::{DiagnosticLanguageFamily, DiagnosticOriginPaths};
use std::collections::HashSet;
use std::sync::Arc;

#[cfg(test)]
mod occurrence_parity;
mod subject_batch;
pub(crate) use subject_batch::SubjectQueryBatch;
pub(super) use subject_batch::match_guard_batch_identity;

use crate::definition::{
    PolicyAssertId, RelationalAssertionPlan, RowBinding, relational_binding_selector_path,
};
use crate::relational::{
    FilePartitionedCoverage, FilePartitionedInput, OwnerJoinProof, RelationalPlanIr,
    evaluate_plan_ir_with_owner_inputs, lower_occurrence_assert, lower_relational_assertion_plan,
    prove_owner_join, prove_prepared_relational_source_keys,
    relational_file_partitioning_is_proved, validate_plan_ir,
};

use super::super::finding::InconclusiveScope;
use super::super::unit_execution::{UnitDecodeError, UnitSlice, evaluate_reusable_slice};
use super::super::units::{AssertFileProduct, AssertFileRetention};
use super::*;

/// One subject row: the node an assertion is evaluated at, plus every capture
/// it bound.
#[derive(Debug)]
struct AssertionSubject {
    path: WorkspaceRelativePath,
    location: PolicySourceLocation,
    captures: HashMap<String, Vec<SubjectCapture>>,
    /// A capture that carries no AST id cannot be joined at all. Recorded here
    /// rather than dropped, so the run reports a capability gap instead of an
    /// empty pass.
    captures_without_ast_id: Vec<String>,
}

impl AssertionSubject {
    /// The AST ids bound to one capture name, or `None` when the subject
    /// selector does not bind that capture at all.
    fn ast_ids(&self, name: &str) -> Option<Vec<&str>> {
        self.captures.get(name).map(|captures| {
            captures
                .iter()
                .filter_map(|capture| capture.ast_id.as_deref())
                .collect()
        })
    }

    /// Whether one capture of this name binds a node that is not an
    /// identifier -- a field access, for example -- and therefore never has
    /// an identifier-occurrence row of any role.
    fn binds_non_identifier(&self, name: &str) -> bool {
        self.captures.get(name).is_some_and(|captures| {
            captures.iter().any(|capture| {
                capture
                    .kind
                    .as_deref()
                    .is_some_and(|kind| kind != "identifier")
            })
        })
    }
}

/// One capture of one subject row.
#[derive(Debug)]
struct SubjectCapture {
    ast_id: Option<String>,
    /// The captured node's normalized kind, which says whether the capture is
    /// an identifier occurrence at all.
    kind: Option<Box<str>>,
    /// The captured node's display region, which is what a containment assert
    /// compares a declaring scope against. Absent when the match carried no
    /// node range.
    range: Option<CodeQueryRange>,
}

/// Whether one display region contains another. Both regions address nodes of
/// the same file, so containment is the region order rather than any text.
fn region_contains(outer: CodeQueryRange, inner: CodeQueryRange) -> bool {
    let start = (outer.start_line, outer.start_column) <= (inner.start_line, inner.start_column);
    let end = (inner.end_line, inner.end_column) <= (outer.end_line, outer.end_column);
    start && end
}

/// One query's rows, however this run obtained them.
///
/// A whole run projects one workspace-wide execution into this; a sliced run
/// merges one execution per seed file into it. Everything after this point is
/// the same code either way, which is what makes the two runs answer alike by
/// construction rather than by comparison. An assertion policy's subject
/// selector and each binding of a relational plan are both one query, so both
/// arrive here.
pub(super) struct ExecutedQueryRows {
    pub(super) items: Vec<UnitRowItem>,
    pub(super) evidence: Vec<UnitRowEvidence>,
    pub(super) completion: CodeQueryCompletion,
    pub(super) gap_receipt: GapReceipt,
    pub(super) gap_sites:
        brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<CodeQueryDiagnosticCode>,
    pub(super) depth_bound_status: Option<DepthBoundStatus>,
    pub(super) truncated: bool,
    pub(super) diagnostics: Vec<CodeQueryDiagnostic>,
    pub(super) work: CodeQueryExecutionWork,
    /// The execution's reuse verdict, which the capture around it joins.
    pub(super) reuse: ReuseVerdict,
    /// The query's candidate count, for a match policy's report. `None` is not
    /// measured, which publishes no metric.
    pub(super) candidate_sites: Option<u64>,
    _memory_reservation:
        Option<Arc<brokk_bifrost_core::execution_memory_budget::MemoryReservation>>,
    _owner_reservation: Option<Arc<brokk_bifrost_core::execution_memory_budget::MemoryReservation>>,
}

impl ExecutedQueryRows {
    fn of_semantic(
        mut unit: brokk_bifrost_rql_api::structural::search::unit_results::UnitExecutionResult,
    ) -> Self {
        CodeQueryDiagnostic::strip_step_attribution(&mut unit.diagnostics);
        let (items, evidence) = unit
            .rows
            .into_iter()
            .map(|row| (row.item, row.evidence))
            .unzip();
        Self {
            items,
            evidence,
            gap_receipt: unit.gap_receipt,
            gap_sites: unit.gap_sites,
            completion: unit.completion,
            depth_bound_status: unit.depth_bound_status,
            truncated: unit.truncated,
            diagnostics: unit.diagnostics,
            work: unit.work,
            reuse: unit.reuse,
            candidate_sites: unit.budgeted_work.candidate_sites,
            _memory_reservation: unit.memory_reservation,
            _owner_reservation: None,
        }
    }

    #[cfg(test)]
    /// One whole execution's rendered rows, projected into exactly the product
    /// a unit publishes, so no consumer can tell which path produced them.
    fn of_detailed(mut detailed: DetailedCodeQueryResult) -> Self {
        detailed.strip_step_attribution();
        Self {
            items: detailed
                .result
                .results
                .iter()
                .map(UnitRowItem::project)
                .collect(),
            evidence: detailed
                .evidence
                .iter()
                .map(UnitRowEvidence::project)
                .collect(),
            gap_receipt: detailed.gap_receipt,
            gap_sites: detailed.gap_sites,
            completion: detailed.result.completion(),
            depth_bound_status: detailed.result.depth_bound_status,
            truncated: detailed.result.truncated,
            diagnostics: detailed.result.diagnostics.into_semantic(),
            work: detailed.work,
            reuse: detailed.reuse,
            candidate_sites: detailed.budgeted_work.candidate_sites,
            _memory_reservation: None,
            _owner_reservation: None,
        }
    }

    /// The rows several units produced, merged in seed order.
    fn of_merged(merged: MergedUnitRows) -> Self {
        Self {
            completion: merged.completion(),
            gap_receipt: merged.gap_receipt,
            gap_sites: merged.gap_sites,
            depth_bound_status: merged.depth_bound_status,
            truncated: merged.truncated,
            diagnostics: merged.diagnostics,
            work: merged.work,
            candidate_sites: merged.budgeted_work.candidate_sites,
            _memory_reservation: merged.memory_reservation,
            _owner_reservation: merged.owner_reservation,
            items: merged.items,
            evidence: merged.evidence,
            reuse: merged.reuse,
        }
    }

    /// Discard optional owner evidence the prepared plan cannot consume,
    /// retaining independent file and cause attribution. A shared combined
    /// reservation still belongs to its other holders and cannot be split.
    fn discard_branch_owner_proof(&mut self) {
        let bytes = self.gap_receipt.estimated_branch_owner_bytes();
        if bytes == 0 {
            return;
        }
        self.gap_receipt.discard_branch_owners();
        if self._owner_reservation.is_some() {
            self._owner_reservation.take();
        } else if let Some(reservation) = self._memory_reservation.as_mut().and_then(Arc::get_mut) {
            reservation.release(bytes);
        }
    }

    /// Only a content-only branch gap with complete row evidence can use the
    /// owner proof. Everything else keeps the ordinary coverage envelope.
    fn usable_branch_owner_gaps(&self) -> Option<&std::collections::BTreeSet<String>> {
        use brokk_bifrost_rql_api::structural::results::{
            CodeQueryDiagnosticImpact, CodeQueryRowCoverageExtent, Incompleteness,
        };
        let eligible = !self.truncated
            && self.items.len() == self.evidence.len()
            && self
                .evidence
                .iter()
                .all(|evidence| !evidence.nonportable_native_path)
            && self.items.iter().all(|row| {
                row.coverage.as_ref().is_none_or(|coverage| {
                    matches!(coverage.extent, CodeQueryRowCoverageExtent::Exhaustive)
                })
            })
            && matches!(
                &self.completion,
                CodeQueryCompletion::Incomplete { codes }
                    if !codes.is_empty() && codes.iter().all(|code| matches!(
                        code,
                        CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
                            | CodeQueryDiagnosticCode::RowPredicateUndecided
                    ))
            )
            && self
                .diagnostics
                .iter()
                .all(|diagnostic| match diagnostic.impact {
                    CodeQueryDiagnosticImpact::Incomplete => {
                        matches!(
                            diagnostic.code,
                            CodeQueryDiagnosticCode::BranchRelationDerivationIncomplete
                                | CodeQueryDiagnosticCode::RowPredicateUndecided
                        ) && diagnostic.cause_codes.is_empty()
                            && diagnostic.exhausted_roots.is_empty()
                            && diagnostic
                                .incompleteness_inventory()
                                .all(|cause| cause == Incompleteness::Content)
                    }
                    CodeQueryDiagnosticImpact::DeclaredNonExhaustive
                    | CodeQueryDiagnosticImpact::Invalid => false,
                    _ => true,
                });
        eligible
            .then(|| self.gap_receipt.affected_branch_owners())
            .flatten()
    }
}

fn discard_unusable_relational_owner_proofs(
    executed: &mut [ExecutedQueryRows],
    owner_proof: Option<&OwnerJoinProof>,
) {
    for rows in executed {
        if owner_proof.is_none() || rows.usable_branch_owner_gaps().is_none() {
            rows.discard_branch_owner_proof();
        }
    }
}

/// Everything one assert-file iteration reads that the run computed once from
/// the policy alone.
///
/// None of it depends on which file is being evaluated, which is exactly why a
/// file's iteration is a pure function of its own subject slice plus this.
struct AssertRunPlan<'a> {
    spec: &'a AssertionPolicySpec,
    occurrence_roles: Vec<OccurrenceRole>,
    occurrence_plans: HashMap<PolicyAssertId, RelationalPlanIr>,
    candidate_roles: Vec<OccurrenceRole>,
    value_origin_roles: Vec<OccurrenceRole>,
    binding_row_roles: Vec<OccurrenceRole>,
    origin_shape_asserts: Vec<&'a OriginShapeAssert>,
    needs_generation: bool,
    needs_declaration_state: bool,
    needs_identity_producers: bool,
    occurrence_target_fields: Vec<&'static str>,
    severity: FindingSeverity,
    message: String,
    classification: super::super::classification::FindingClassification,
}

fn assertion_presentation(
    policy: &LoadedPolicy,
) -> Result<(String, super::super::classification::FindingClassification), &'static str> {
    let PolicyMessageSpec::Static { text } = &policy.definition().metadata.message else {
        return Err("assertion policy presentation could not be projected into a finding");
    };
    let classification = reduce_finding_classification(
        policy.definition().classification.as_ref(),
        ClassificationProjection::assertion_finding(),
        None,
    )
    .map_err(|_| "assertion policy classification could not be reduced")?;
    Ok((text.clone(), classification))
}

/// Retain policy-level validation and presentation when no row is needed.
pub(super) fn assemble_certified_relational_assertion(
    policy: &LoadedPolicy,
    plan: &RelationalAssertionPlan,
    budget: &PolicyBudget,
    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    if let Err(message) = prepare_relational_binding_queries(policy, plan) {
        return failed_policy_run(policy, PolicyAnalysisType::Assertion, &message, budget);
    }
    if let Err(message) = assertion_presentation(policy) {
        return failed_policy_run(policy, PolicyAnalysisType::Assertion, message, budget);
    }
    finish_assembled_run(
        policy,
        PolicyAnalysisType::Assertion,
        PolicyRunCompletion::Complete,
        Vec::new(),
        PolicyDiagnostics::default(),
        false,
        PolicyWorkReport::default(),
        "assertion evaluation produced an invalid policy run",
        budget,
        hint,
    )
}

impl<'a> AssertRunPlan<'a> {
    /// Derive the plan, or state why this policy cannot be evaluated at all.
    fn build(
        policy: &'a LoadedPolicy,
        spec: &'a AssertionPolicySpec,
    ) -> Result<Self, &'static str> {
        // Every family needs the occurrence rows, not only the occurrence
        // family: an assert about how a token resolves does not apply to a
        // token that is not an occurrence of its role at all, and "the assert
        // does not apply here" must be distinguishable from "the resolver
        // recorded no trace".
        let mut occurrence_roles = asserted_roles(spec, |_| true);
        // The canonical and route families join a *second* capture to
        // occurrence rows, so those roles must be derived (and their adapter
        // gaps reported) exactly like the primary ones.
        for assertion in &spec.asserts {
            match assertion {
                PolicyAssert::Canonical(assertion) => occurrence_roles.push(assertion.equals_role),
                PolicyAssert::Route(assertion) => occurrence_roles.push(assertion.to_role),
                // Origin-shape reports role() as None so the generic anchor
                // gates stay out of its way; its iterable join still needs the
                // role's occurrence and binding rows.
                PolicyAssert::OriginShape(assertion) => occurrence_roles.push(assertion.role),
                _ => {}
            }
        }
        occurrence_roles.sort();
        occurrence_roles.dedup();
        let candidate_roles = asserted_roles(spec, |assertion| {
            matches!(
                assertion,
                PolicyAssert::Resolution(_) | PolicyAssert::Boundary(_)
            )
        });
        let value_origin_roles = asserted_roles(spec, |assertion| {
            matches!(assertion, PolicyAssert::ValueOrigin(_))
        });
        // Both families read the same binding-of rows, keyed by the role each
        // assert names. The value-origin family also needs establishment-target
        // roles, `value_reference` and `binder`, but only for a file that
        // actually has an establishment site inside a subject's region. That is
        // decided per file, after the establishment probes run.
        let mut binding_row_roles = asserted_roles(spec, |assertion| {
            matches!(
                assertion,
                PolicyAssert::BindingScope(_) | PolicyAssert::ValueOrigin(_)
            )
        });
        for assertion in &spec.asserts {
            if let PolicyAssert::OriginShape(assertion) = assertion {
                binding_row_roles.push(assertion.role);
            }
        }
        binding_row_roles.sort();
        binding_row_roles.dedup();
        let origin_shape_asserts: Vec<&OriginShapeAssert> = spec
            .asserts
            .iter()
            .filter_map(|assertion| match assertion {
                PolicyAssert::OriginShape(assertion) => Some(assertion),
                _ => None,
            })
            .collect();
        let (message, classification) = assertion_presentation(policy)?;
        let occurrence_plans: HashMap<PolicyAssertId, RelationalPlanIr> = spec
            .asserts
            .iter()
            .filter_map(|assertion| {
                let PolicyAssert::Occurrence(assertion) = assertion else {
                    return None;
                };
                let lowered = lower_occurrence_assert(assertion);
                validate_plan_ir(&lowered)
                    .expect("occurrence lowering must produce a valid relational plan");
                Some((assertion.id.clone(), lowered))
            })
            .collect();
        let mut occurrence_target_fields = occurrence_plans
            .values()
            .flat_map(|plan| plan.occurrence_target_fields_for_source("occurrence"))
            .collect::<Vec<_>>();
        occurrence_target_fields.sort_unstable();
        occurrence_target_fields.dedup();
        Ok(Self {
            spec,
            occurrence_plans,
            occurrence_roles,
            candidate_roles,
            value_origin_roles,
            binding_row_roles,
            origin_shape_asserts,
            needs_generation: spec
                .asserts
                .iter()
                .any(|assertion| matches!(assertion, PolicyAssert::Generation(_))),
            needs_declaration_state: spec
                .asserts
                .iter()
                .any(|assertion| matches!(assertion, PolicyAssert::DeclarationState(_))),
            needs_identity_producers: spec.asserts.iter().any(|assertion| {
                matches!(
                    assertion,
                    PolicyAssert::Canonical(_)
                        | PolicyAssert::Route(_)
                        | PolicyAssert::RoundTrip(_)
                )
            }),
            occurrence_target_fields,
            severity: finding_severity(&policy.definition().metadata.severity, None),
            message,
            classification,
        })
    }

    /// Whether this policy states a property of a file set rather than of its
    /// subject rows.
    ///
    /// The termination family anchors on the min-by-(path, span) subject across
    /// the whole run and, with no scope, enumerates the workspace, so no
    /// per-file partition of it exists: a policy containing one is evaluated
    /// whole.
    fn asserts_over_a_file_set(spec: &AssertionPolicySpec) -> bool {
        spec.asserts
            .iter()
            .any(|assertion| matches!(assertion, PolicyAssert::RewriteTermination(_)))
    }

    fn presentation<'p>(&'p self, policy: &'p LoadedPolicy) -> AssertionFindingPresentation<'p> {
        AssertionFindingPresentation {
            policy,
            policy_id: &policy.definition().metadata.id,
            severity: self.severity,
            message: &self.message,
            classification: &self.classification,
        }
    }
}

/// The four memo caches an assert-file iteration reads through.
///
/// Every one of them is a memo keyed by a declaration, a file or a path -- an
/// answer that does not depend on which files were asked about before -- so a
/// unit that starts with empty caches computes exactly what a whole run's
/// shared caches would have answered. That is what lets a sliced run give each
/// unit its own set.
struct AssertFileCaches<'a> {
    identity: Option<IdentityAssertSupport>,
    edge: EdgeAssertContext<'a>,
    flow: FlowStateAssertContext<'a>,
}

impl<'a> AssertFileCaches<'a> {
    fn new(
        plan: &AssertRunPlan<'_>,
        context: &'a PolicyEvaluationContext<'a>,
        semantic_model_input: SemanticModelInput,
    ) -> Self {
        Self {
            identity: plan
                .needs_identity_producers
                .then(|| IdentityAssertSupport::new(context.analyzer)),
            edge: EdgeAssertContext::new(context.analyzer, context.cancellation),
            flow: FlowStateAssertContext::new(
                context.workspace,
                context.cancellation,
                semantic_model_input,
            ),
        }
    }
}

/// Why one assert-file iteration could not conclude, and what the run reports
/// when it does not.
///
/// Three shapes, because the three failures state different things: a plan
/// error reports no findings and no work at all, a failed row query reports the
/// typed reason its execution gave, and a projection failure reports every
/// finding the run had assembled including this file's.
enum AssertFileFailure {
    QueryPlan(&'static str),
    Run {
        reason: PolicyFailureReason,
        message: String,
        work: CodeQueryExecutionWork,
    },
    Projection {
        message: &'static str,
        findings: Vec<PolicyFinding>,
        work: CodeQueryExecutionWork,
    },
}

/// What the per-file iterations contribute to the run.
///
/// One accumulator per thing the run finishes with, filled in path order.
/// A sliced run fills it from published products and a whole run from products
/// it just computed; neither can tell the difference, which is the whole claim.
struct AssertionRunTotals {
    gap_sites:
        brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<CodeQueryDiagnosticCode>,
    gap_receipt: GapReceipt,
    retention: AssertFileRetention,
    findings: Vec<PolicyFinding>,
    unconcluded_files: Vec<(String, Vec<PolicyIncompleteReason>)>,
    /// Whether a file-set assert could not conclude a file. Its one finding is
    /// anchored at the run's first subject, which need not lie in that file,
    /// so the run cannot promise which files its verdict concerns (#5433).
    unconcluded_file_set: bool,
    memory_budget_refused: bool,
    row_completions: Vec<CodeQueryCompletion>,
    query_diagnostics: Vec<CodeQueryDiagnostic>,
    work: CodeQueryExecutionWork,
    /// Cancellation stopped the file loop before every file was decided. It
    /// joins the run's reasons before the run is fitted to its report budget.
    cancelled: bool,
}

impl AssertionRunTotals {
    /// The totals a run starts from: what the subject query itself cost and
    /// said.
    fn of_subject(rows: &ExecutedQueryRows) -> Self {
        let mut subject_reasons = incomplete_reasons(&rows.completion);
        if subject_reasons.is_empty() && matches!(rows.gap_receipt, GapReceipt::Gap(_)) {
            subject_reasons.push(PolicyIncompleteReason::PartialDiscovery);
        }
        let unconcluded_files = match &rows.gap_receipt {
            GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Files(paths)
                | brokk_bifrost_rql_api::structural::results::GapAttribution::FilesWithCauses {
                    files: paths,
                    ..
                },
            ) => paths
                .paths()
                .iter()
                .map(|path| (path.as_str().to_owned(), subject_reasons.clone()))
                .collect(),
            _ => Vec::new(),
        };
        Self {
            gap_sites: rows.gap_sites.clone(),
            // The aggregate has no separate reservation for an owner set.
            gap_receipt: rows.gap_receipt.clone_without_branch_owners(),
            retention: AssertFileRetention::None,
            findings: Vec::new(),
            unconcluded_files,
            unconcluded_file_set: false,
            memory_budget_refused: false,
            row_completions: Vec::new(),
            query_diagnostics: rows.diagnostics.clone(),
            work: rows.work,
            cancelled: false,
        }
    }

    /// Merge one file's product, exactly as the per-file loop appended it.
    fn merge(&mut self, path: &str, product: AssertFileProduct) {
        debug_assert!(
            product.findings.is_empty() || product.unconcluded.is_empty(),
            "a file that could not be concluded reports no findings"
        );
        if product
            .unconcluded
            .contains(&PolicyIncompleteReason::Cancelled)
        {
            self.cancelled = true;
        }
        if !matches!(product.gap_receipt, GapReceipt::NoGap) {
            self.gap_receipt = std::mem::replace(&mut self.gap_receipt, GapReceipt::NoGap)
                .union(product.gap_receipt);
        }
        self.gap_sites.merge(product.gap_sites);
        self.retention = self.retention.combined(product.retention);
        self.memory_budget_refused |= product.memory_budget_refused;
        self.findings.extend(product.findings);
        if !product.unconcluded.is_empty() {
            self.unconcluded_files
                .push((path.to_string(), product.unconcluded));
        }
        self.row_completions.extend(product.row_completions);
        self.query_diagnostics.extend(product.diagnostics);
        self.work = self.work.saturating_add(product.work);
    }
}

/// The per-subject-file cut. The generic evaluator owns reuse and read proof;
/// this contract owns the file product, ordered merge, and finalization.
struct AssertFileSlice<'a, F> {
    hint: Option<&'a crate::AcceptanceHint<'a>>,
    rows: &'a ExecutedQueryRows,
    policy: &'a LoadedPolicy,
    budget: &'a PolicyBudget,
    execute: F,
}

impl<'a, F> UnitSlice for AssertFileSlice<'a, F>
where
    F: Fn(
        (&'a str, &'a [&'a AssertionSubject]),
    ) -> Result<AssertFileProduct, Box<AssertFileFailure>>,
{
    type Capture<'b> = ();
    type Seed = (&'a str, &'a [&'a AssertionSubject]);
    type Prefix = (&'a str, AssertFileProduct);
    type Error = Box<AssertFileFailure>;
    type BudgetState = ();
    type Allowance = ();
    type Merged = AssertionRunTotals;
    type Output = Result<PolicyRun, PolicyRunError>;

    fn capture<'b>(&self, _analyzer: &'b dyn IAnalyzer) -> Self::Capture<'b> {}

    fn remaining(&self, _state: &Self::BudgetState) -> Option<Self::Allowance> {
        Some(())
    }

    fn prefix(
        &self,
        (path, subjects): &Self::Seed,
        _allowance: Self::Allowance,
    ) -> Result<Self::Prefix, Self::Error> {
        (self.execute)((path, subjects)).map(|product| (*path, product))
    }

    fn decode(
        &self,
        (path, _): &Self::Seed,
        product: PolicyUnitProduct,
        _reads: &[ReadKey],
    ) -> Result<Self::Prefix, UnitDecodeError> {
        product
            .into_assert_file()
            .map(|product| (*path, product))
            .ok_or(UnitDecodeError::Widen(WidenReason::ProductLoadFailed))
    }

    fn encode(&self, (_, product): &Self::Prefix) -> PolicyUnitProduct {
        PolicyUnitProduct::AssertFile(product.clone())
    }

    fn validate(&self, _seed: &Self::Seed, (_, product): &Self::Prefix) -> Result<(), WidenReason> {
        check_exhaustive_assert_file(product)
    }

    fn publishable(&self, (_, product): &Self::Prefix) -> bool {
        !product
            .unconcluded
            .contains(&PolicyIncompleteReason::Cancelled)
    }

    fn missing_reads(
        &self,
        attempt: &mut UnitAttempt,
        _prefix: &mut Self::Prefix,
    ) -> Result<(), WidenReason> {
        attempt.unbounded();
        Err(WidenReason::UnitUnbounded)
    }

    fn failure(&self, failure: Self::Error, products: Vec<Self::Prefix>) -> Self::Output {
        let mut totals = self.merge(products);
        assert_file_failure_run(self.policy, *failure, &mut totals, self.budget, self.hint)
    }

    fn merge(&self, products: impl IntoIterator<Item = Self::Prefix>) -> Self::Merged {
        let mut totals = AssertionRunTotals::of_subject(self.rows);
        for (path, product) in products {
            totals.merge(path, product);
        }
        totals
    }

    fn cancelled(
        &self,
        mut totals: Self::Merged,
        skipped: usize,
        _cancelled: usize,
    ) -> Self::Output {
        totals.cancelled = true;
        self.suffix(totals, skipped)
    }

    fn suffix(&self, totals: Self::Merged, _skipped: usize) -> Self::Output {
        finish_assertion_run(
            self.policy,
            &self.rows.completion,
            totals,
            self.budget,
            self.hint,
        )
    }
}

/// The run-level values every subject file's iteration reads.
struct AssertionRun<'a> {
    plan: AssertRunPlan<'a>,
    subjects: Vec<AssertionSubject>,
    subject_diagnostics: Vec<CodeQueryDiagnostic>,
    subject_completion: CodeQueryCompletion,
    files_by_rel: HashMap<String, brokk_bifrost_analysis::analyzer::ProjectFile>,
}

impl<'a> AssertionRun<'a> {
    /// This run's subject files, in path order, each with the subject rows it
    /// carries.
    ///
    /// Sorted because the merge appends in this order and two runs that walked
    /// the files differently would assemble the same findings into different
    /// reports.
    fn subjects_by_path(&self) -> Vec<(&str, Vec<&AssertionSubject>)> {
        let mut by_path: HashMap<&str, Vec<&AssertionSubject>> = HashMap::new();
        for subject in &self.subjects {
            by_path
                .entry(subject.path.as_str())
                .or_default()
                .push(subject);
        }
        let mut paths = by_path.keys().copied().collect::<Vec<_>>();
        paths.sort_unstable();
        paths
            .into_iter()
            .map(|path| {
                let subjects = by_path
                    .remove(path)
                    .expect("every listed path has subjects");
                (path, subjects)
            })
            .collect()
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_assertion_policy(
    policy: &LoadedPolicy,
    spec: &AssertionPolicySpec,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    semantic_model_input: SemanticModelInput,
    subject_batch: Option<&SubjectQueryBatch<'_>>,
    seed_scope: &PolicySeedScope<'_>,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> Result<PolicyRun, PolicyRunError> {
    if let Some(plan) = &spec.relational {
        // A relational plan is sliced by its own bindings, and records its own
        // reuse review while doing it.
        return evaluate_relational_assertion_policy(
            policy,
            plan,
            context,
            budget,
            seed_scope,
            anchor_hosts,
        );
    }
    let execution_scope = seed_scope.query_scope();
    let subject_query = match assertion_subject_query(policy, budget) {
        Ok(query) => query,
        Err(message) => {
            return failed_policy_run(policy, PolicyAnalysisType::Assertion, message, budget);
        }
    };

    let Some(incremental) = context.incremental.filter(|_| execution_scope.is_none()) else {
        return whole_assertion_run(
            policy,
            spec,
            &subject_query,
            context,
            budget,
            semantic_model_input,
            subject_batch,
            execution_scope,
            anchor_hosts,
        );
    };
    let mut attempt = UnitAttempt::default();
    let sliced = sliced_assertion_run(
        policy,
        spec,
        &subject_query,
        incremental,
        context,
        budget,
        semantic_model_input.clone(),
        &mut attempt,
        anchor_hosts,
    );
    let (run, reason) = match sliced {
        Ok(run) => (run, None),
        Err(reason) => (
            whole_assertion_run(
                policy,
                spec,
                &subject_query,
                context,
                budget,
                semantic_model_input,
                subject_batch,
                execution_scope,
                anchor_hosts,
            ),
            Some(reason),
        ),
    };
    let review = attempt.into_run(policy.definition().metadata.id.clone(), reason);
    note_incremental_run(&review, incremental);
    incremental.record_run(review);
    run
}

/// Whether an assertion policy states a property of a file set rather than of
/// its individual subject rows.
pub(super) fn asserts_over_a_file_set(spec: &AssertionPolicySpec) -> bool {
    AssertRunPlan::asserts_over_a_file_set(spec)
}

/// A pure file-set policy has no ordinary assertion findings to project.
pub(super) fn asserts_only_over_a_file_set(spec: &AssertionPolicySpec) -> bool {
    asserts_over_a_file_set(spec)
        && spec
            .asserts
            .iter()
            .all(|assertion| matches!(assertion, PolicyAssert::RewriteTermination(_)))
}

/// Identify the authored file-set assertion, not its ordinary siblings.
pub(crate) fn is_file_set_assertion(spec: &AssertionPolicySpec, id: &str) -> bool {
    spec.asserts.iter().any(|assertion| {
        matches!(assertion, PolicyAssert::RewriteTermination(_)) && assertion.id().as_str() == id
    })
}

/// The resolved `/analysis/subject` query of a non-relational assertion policy,
/// without mutating its detail level or row limit.
pub(crate) fn assertion_subject_selector_query(policy: &LoadedPolicy) -> Option<&CodeQuery> {
    policy
        .resolved_selectors()
        .iter()
        .find(|selector| selector.path.as_str() == ASSERTION_SUBJECT_SELECTOR_PATH)
        .and_then(|selector| selector.as_query().map(|(_, query)| query))
}

/// The exact query an assertion policy's subject selector executes.
///
/// Every path an assertion policy takes -- one whole execution, or one per seed
/// file -- runs this query and no other, so a sliced run and a whole run cannot
/// differ by their result detail or their row limit.
fn assertion_subject_query(
    policy: &LoadedPolicy,
    budget: &PolicyBudget,
) -> Result<CodeQuery, &'static str> {
    let Some(selector) = policy
        .resolved_selectors()
        .iter()
        .find(|selector| selector.path.as_str() == ASSERTION_SUBJECT_SELECTOR_PATH)
    else {
        return Err("resolved assertion policy is missing /analysis/subject");
    };
    let Some((_, query)) = selector.as_query() else {
        return Err("assertion subjects require a query selector; row selectors are endpoint-only");
    };
    let mut subject_query = query.clone();
    subject_query.result_detail = CodeQueryResultDetail::Full;
    subject_query.limit = budget.query_limits().max_pipeline_rows;
    Ok(subject_query)
}

/// Evaluate one assertion policy as the merge of its units.
///
/// Two unit kinds, and the same algorithm for both. The subject selector is a
/// query like any other, so it runs through the shared per-seed-file path; each
/// subject file is then an assert unit keyed by that file, its blob, and the
/// digest of the subject rows it asserts over, whose product is one iteration
/// of the per-file loop. The merge appends products in path order into the same
/// accumulators a whole run fills, and the run finishes identically.
///
/// `Err` is the demand to evaluate the whole policy instead, with the reason
/// that demand exists.
#[allow(clippy::too_many_arguments)]
fn sliced_assertion_run(
    policy: &LoadedPolicy,
    spec: &AssertionPolicySpec,
    subject_query: &CodeQuery,
    incremental: &PolicyIncrementalContext<'_>,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    semantic_model_input: SemanticModelInput,
    attempt: &mut UnitAttempt,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> Result<Result<PolicyRun, PolicyRunError>, WidenReason> {
    // The termination family states a property of a file set: it anchors on the
    // min-by-(path, span) subject across the whole run and, with no scope,
    // enumerates the workspace. No per-file partition of that exists, so a
    // policy containing one is evaluated whole.
    if AssertRunPlan::asserts_over_a_file_set(spec) {
        return Err(WidenReason::WholePolicyFamily);
    }

    let limits = budget.query_limits();
    let workspace_files = context.analyzer.analyzed_files();
    let execution = UnitQueryExecution {
        memory_budget: context.execution_memory_budget(budget),
        flow_state: context.flow_resources(),
        analyzer: context.analyzer,
        // Subject units need the same semantic services as whole_assertion_run.
        workspace: context.workspace,
        cancellation: context.cancellation,
        limits,
        depth_opt_in: false,
        barrier_out_at_sinks: false,
        workspace_files: &workspace_files,
        subject_batch: None,
        guard_identity: None,
    };
    let mut reuse = UnitReuse::new(policy, incremental, budget, &context.flow_resources())
        .with_memory_budget(execution.memory_budget.clone());
    let subject_units = {
        let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
            format!("policy.subject_query[{}]", policy.definition().metadata.id)
        });
        super::super::unit_execution::sliced_query_units_with_observer(
            policy,
            subject_query,
            &mut reuse,
            &execution,
            SeedPartition::seed,
            attempt,
            subject_anchor_verifier(policy, anchor_hosts),
        )?
    };
    let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
        format!("policy.row_family[{}]", policy.definition().metadata.id)
    });
    let rows = ExecutedQueryRows::of_merged(subject_units.merged);
    let run = match assertion_run(policy, spec, &rows, context) {
        Ok(run) => run,
        Err(refusal) => {
            // The refused run is the merge of the subject units alone.
            reuse.commit_attempt_units(attempt, subject_units.keys);
            return Ok(refusal.into_run(policy, budget));
        }
    };

    // Every unit key this policy will ask about, in one batch before the first
    // lookup, exactly as the query path prefetches its own.
    let subjects_by_path = run.subjects_by_path();
    let mut keys = subject_units.keys;
    let mut assert_keys = Vec::with_capacity(subjects_by_path.len());
    for (path, file_subjects) in &subjects_by_path {
        let Some(file) = run.files_by_rel.get(*path) else {
            // A subject row named a path the head does not analyze, so there is
            // no content identity to key its unit by.
            return Err(WidenReason::ReverseDependencyEvidenceMissing);
        };
        let language = brokk_bifrost_analysis::analyzer::languages::analyzed_file_language(file);
        let Some(blob) = incremental.changed().head_blob(language, path) else {
            return Err(WidenReason::ReverseDependencyEvidenceMissing);
        };
        assert_keys.push(incremental.inputs().unit_key(
            policy,
            UnitPartition::AssertFile {
                language,
                rel_path: Box::from(*path),
                blob,
                subjects: subject_rows_digest(&rows, file_subjects.len(), path),
            },
        ));
    }
    attempt.enumerated(assert_keys.len());
    reuse.prefetch(&assert_keys, None)?;

    let presentation = run.plan.presentation(policy);
    let slice = AssertFileSlice {
        hint: context.acceptance_hint,
        rows: &rows,
        policy,
        budget,
        execute: |(path, file_subjects): (&str, &[&AssertionSubject])| {
            let mut caches =
                AssertFileCaches::new(&run.plan, context, semantic_model_input.clone());
            let file = run.files_by_rel.get(path).expect("subject file exists");
            let Ok(recovery) =
                CaptureAnchorRecovery::new(context, file, file_subjects, run.plan.spec)
            else {
                return Ok(cancelled_assert_file_product());
            };
            evaluate_assert_file(
                path,
                file_subjects,
                &recovery,
                &run.plan,
                &presentation,
                &run.subject_diagnostics,
                &run.files_by_rel,
                &mut caches,
                context,
                budget,
            )
        },
    };
    let result = evaluate_reusable_slice(
        &slice,
        subjects_by_path
            .iter()
            .zip(assert_keys.iter())
            .map(|((path, subjects), key)| ((*path, subjects.as_slice()), key)),
        &mut reuse,
        attempt,
        context.analyzer,
        context.cancellation,
    )?;

    keys.extend(assert_keys);
    reuse.commit_attempt_units(attempt, keys);
    Ok(result)
}

fn check_exhaustive_assert_file(product: &AssertFileProduct) -> Result<(), WidenReason> {
    if product.diagnostics.iter().any(|diagnostic| {
        diagnostic.code.is_execution_state()
            || diagnostic.incompleteness.execution_cause().is_some()
    }) {
        return Err(WidenReason::UnitDiagnostics);
    }
    Ok(())
}

/// The digest of one file's subject rows, as the assert unit's key carries it.
///
/// The rows themselves, in the order the merge produced them: a subject
/// selector that bound different rows in the same bytes asked a different
/// question of the same file, and the digest is what makes that a different
/// unit rather than a wrong answer.
fn subject_rows_digest(
    rows: &ExecutedQueryRows,
    expected: usize,
    path: &str,
) -> brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest {
    let mut digested = 0_usize;
    let mut material = String::new();
    for (item, evidence) in rows.items.iter().zip(&rows.evidence) {
        if evidence.rel_path.as_ref() != path {
            continue;
        }
        digested += 1;
        material.push_str(
            &serde_json::to_string(&(item, evidence))
                .expect("a projected subject row renders as canonical JSON"),
        );
        material.push('\u{1}');
    }
    assert_eq!(
        digested, expected,
        "every subject of `{path}` is one of its own file's rows"
    );
    brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest::sha256(material)
}

/// Evaluate one assertion policy over the whole workspace.
#[allow(clippy::too_many_arguments)]
fn whole_assertion_run(
    policy: &LoadedPolicy,
    spec: &AssertionPolicySpec,
    subject_query: &CodeQuery,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    semantic_model_input: SemanticModelInput,
    subject_batch: Option<&SubjectQueryBatch<'_>>,
    execution_scope: Option<CodeQueryExecutionScope<'_>>,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> Result<PolicyRun, PolicyRunError> {
    let verifier = subject_anchor_verifier(policy, anchor_hosts);
    let rows = {
        let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
            format!("policy.subject_query[{}]", policy.definition().metadata.id)
        });
        match subject_batch {
            Some(batch) => batch.execute(subject_query, context, budget, false, false),
            None => ExecutedQueryRows::of_semantic(match context.workspace {
                Some(workspace) => execute_code_query_unit_only_in_scope(
                    workspace.analyzer(),
                    context.flow_resources(),
                    Some(workspace),
                    subject_query,
                    budget.query_limits(),
                    context.cancellation,
                    observe_primary_scope(
                        execution_scope
                            .unwrap_or_else(CodeQueryExecutionScope::whole_workspace)
                            .with_execution_memory_budget(context.execution_memory_budget(budget))
                            .with_depth_bound_status(false),
                        verifier.as_ref(),
                    ),
                ),
                None => execute_code_query_unit_only_in_scope(
                    context.analyzer,
                    context.flow_resources(),
                    None,
                    subject_query,
                    budget.query_limits(),
                    context.cancellation,
                    observe_primary_scope(
                        execution_scope
                            .unwrap_or_else(CodeQueryExecutionScope::whole_workspace)
                            .with_execution_memory_budget(context.execution_memory_budget(budget))
                            .with_depth_bound_status(false),
                        verifier.as_ref(),
                    ),
                ),
            })
            .into(),
        }
    };
    let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
        format!("policy.row_family[{}]", policy.definition().metadata.id)
    });
    let run = match assertion_run(policy, spec, &rows, context) {
        Ok(run) => run,
        Err(refusal) => return refusal.into_run(policy, budget),
    };

    let mut totals = AssertionRunTotals::of_subject(&rows);
    let presentation = run.plan.presentation(policy);
    let mut caches = AssertFileCaches::new(&run.plan, context, semantic_model_input);
    let mut capture_recoveries = HashMap::new();
    let has_scoped_rewrite = run.plan.spec.asserts.iter().any(|assertion| {
        matches!(assertion, PolicyAssert::RewriteTermination(assertion) if assertion.scope.is_some())
    });
    for (path, file_subjects) in run.subjects_by_path() {
        let file = run.files_by_rel.get(path).expect("subject file exists");
        let Ok(recovery) = CaptureAnchorRecovery::new(context, file, &file_subjects, run.plan.spec)
        else {
            totals.cancelled = true;
            return finish_assertion_run(
                policy,
                &rows.completion,
                totals,
                budget,
                context.acceptance_hint,
            );
        };
        let result = evaluate_assert_file(
            path,
            &file_subjects,
            &recovery,
            &run.plan,
            &presentation,
            &run.subject_diagnostics,
            &run.files_by_rel,
            &mut caches,
            context,
            budget,
        );
        if has_scoped_rewrite {
            capture_recoveries.insert(path, recovery);
        }
        match result {
            Ok(product) => totals.merge(path, product),
            Err(failure) => {
                return assert_file_failure_run(
                    policy,
                    *failure,
                    &mut totals,
                    budget,
                    context.acceptance_hint,
                );
            }
        }
    }

    let mut rewrite_assert_context =
        RewriteAssertContext::new(context.analyzer, context.cancellation);
    // The termination family states a property of a *file set*, not of one
    // captured node, so it is evaluated once per run rather than once per
    // subject row, and one assert produces at most one finding: "these chases
    // cycle" is a single statement whose evidence is an ordered list, not one
    // finding per offending import. Its accounting joins the same per-file
    // ledger every other family uses, so an unreliable file degrades exactly
    // itself.
    for assertion in &run.plan.spec.asserts {
        let PolicyAssert::RewriteTermination(assertion) = assertion else {
            continue;
        };
        let work = work_report(totals.work, totals.findings.len(), 0);
        // The finding is anchored at a subject row, exactly as every other
        // family's is: an assertion finding's identity is its subject node,
        // and the offending chases are stated as evidence beside it. The
        // deterministic choice is the first subject in path order.
        let anchor_subject = run
            .subjects
            .iter()
            .filter(|subject| {
                assertion
                    .scope
                    .as_ref()
                    .is_none_or(|capture| subject.captures.contains_key(capture))
            })
            .min_by_key(|subject| {
                (
                    subject.path.as_str(),
                    subject
                        .location
                        .byte_span()
                        .map_or(u64::MAX, |span| span.start()),
                )
            });
        let files = match &assertion.scope {
            // Without a scope the assert is about the domain itself, which is
            // a workspace property: the mined regression was a chase over the
            // workspace's own imports, not over a captured token.
            None => rewrite_assert_context.workspace_files().to_vec(),
            Some(capture) => {
                let mut paths = run
                    .subjects
                    .iter()
                    .filter(|subject| subject.captures.contains_key(capture))
                    .map(|subject| subject.path.as_str())
                    .collect::<Vec<_>>();
                if paths.is_empty() {
                    return failed_policy_run_with_reason(
                        policy,
                        PolicyAnalysisType::Assertion,
                        std::mem::take(&mut totals.findings),
                        PolicyFailureReason::InvalidExecutionPlan,
                        &format!(
                            "assert `{}` scopes to capture `{}`, which the subject selector does not bind anywhere",
                            assertion.id, capture
                        ),
                        work,
                        budget,
                        context.acceptance_hint,
                    );
                }
                paths.sort_unstable();
                paths.dedup();
                paths
                    .into_iter()
                    .map(|path| {
                        ProjectFile::new(
                            context.analyzer.project().root().to_path_buf(),
                            path.to_string(),
                        )
                    })
                    .collect()
            }
        };

        let mut cycles: Vec<String> = Vec::new();
        let mut origins: Vec<PolicySourceLocation> = Vec::new();
        for file in files {
            let derived = rewrite_assert_context.for_file(&file);
            let key = workspace_relative_key(&file);
            if !derived.completeness.covers(assertion.domain) {
                totals.unconcluded_file_set = true;
                totals.unconcluded_files.push((
                    key,
                    derived
                        .completeness
                        .reasons()
                        .iter()
                        .map(|reason| match reason {
                            RewritePathIncompleteReason::Cancelled => {
                                PolicyIncompleteReason::Cancelled
                            }
                            RewritePathIncompleteReason::CanonicalFactsUnavailable
                            | RewritePathIncompleteReason::NoDomainAnalyzer(_)
                            | RewritePathIncompleteReason::NoIndexedSource => {
                                PolicyIncompleteReason::CapabilityIncomplete
                            }
                        })
                        .collect(),
                ));
                continue;
            }
            for path in derived
                .paths
                .iter()
                .filter(|path| path.domain == assertion.domain)
            {
                match termination_verdict(&path.outcome) {
                    TerminationVerdict::Satisfied => continue,
                    // Absence of evidence: the chase stopped without deciding,
                    // so this file concludes nothing in either direction. It
                    // is never a finding and never a pass.
                    TerminationVerdict::Inconclusive => {
                        totals.unconcluded_file_set = true;
                        totals
                            .unconcluded_files
                            .push((key.clone(), vec![PolicyIncompleteReason::PartialDiscovery]));
                        continue;
                    }
                    TerminationVerdict::Counterexample => {}
                }
                let witness = path.outcome.witness();
                cycles.push(format!(
                    "the chase from `{}` at {}:{} repeats a semantic state; witness: {} (declared bound {}, {} step(s))",
                    path.origin.specifier,
                    key,
                    path.origin.range.start_line,
                    witness.join(" -> "),
                    path.declared_bound,
                    path.steps.len(),
                ));
                if let Ok(origin_path) = WorkspaceRelativePath::new(key.as_str()) {
                    origins.push(PolicySourceLocation::artifact(origin_path));
                } else {
                    return failed_policy_run_with_reason(
                        policy,
                        PolicyAnalysisType::Assertion,
                        std::mem::take(&mut totals.findings),
                        PolicyFailureReason::InternalInvariant,
                        "a rewrite origin could not be projected into a workspace-relative path",
                        work,
                        budget,
                        context.acceptance_hint,
                    );
                }
            }
        }

        if cycles.is_empty() {
            continue;
        }
        // Nothing to anchor the finding to: the subject selector chose no row
        // this assert applies to, which is the same vacuous shape every other
        // family has and not a verdict of its own.
        let Some(anchor_subject) = anchor_subject else {
            continue;
        };
        let count = u64::try_from(cycles.len()).unwrap_or(u64::MAX);
        let anchor_id = if let Some(capture) = assertion.scope.as_deref() {
            let id = anchor_subject
                .ast_ids(capture)
                .and_then(|ids| ids.first().map(|id| (*id).to_owned()));
            let anchors = capture_recoveries
                .get(anchor_subject.path.as_str())
                .and_then(|recovery| {
                    recovery.subjects(capture, anchor_subject.path.as_str(), assertion.id.as_str())
                });
            match id.and_then(|id| anchors?.get(&id).cloned()) {
                Some(id) => id,
                None => {
                    totals.unconcluded_file_set = true;
                    totals
                        .findings
                        .retain(|finding| finding.primary().path() != anchor_subject.path.as_str());
                    totals.unconcluded_files.push((
                        anchor_subject.path.as_str().to_string(),
                        vec![PolicyIncompleteReason::CapabilityIncomplete],
                    ));
                    continue;
                }
            }
        } else {
            String::new()
        };
        let anchor = super::super::finding_identity::AssertionFindingAnchor::new(
            anchor_subject.path.clone(),
            anchor_id,
            assertion.id.as_str(),
        );
        let Ok(evidence) = super::super::finding::AssertionFindingEvidence::try_new(
            anchor,
            "rewrite_termination",
            "declaration",
            "rewrite_path",
            assertion.expectation(),
            Some(cycles.join("; ")),
            count,
            // This family reads no occurrence rows, so there is no adapter
            // role gap for it to report.
            Vec::new(),
            // A rewrite path is a declaration cycle, not an effect relation.
            Vec::new(),
            0,
        ) else {
            return failed_policy_run_with_reason(
                policy,
                PolicyAnalysisType::Assertion,
                std::mem::take(&mut totals.findings),
                PolicyFailureReason::InternalInvariant,
                "a violated assertion could not be projected into validated policy evidence",
                work,
                budget,
                context.acceptance_hint,
            );
        };
        let Ok(related) = std::iter::once((
            PolicyLocationRelationship::Subject,
            anchor_subject.location.clone(),
        ))
        .chain(
            origins
                .into_iter()
                .map(|origin| (PolicyLocationRelationship::Evidence, origin)),
        )
        .map(|(relationship, location)| {
            RelatedPolicyLocation::try_new(relationship, location, Vec::new())
        })
        .collect::<Result<Vec<_>, _>>() else {
            return failed_policy_run_with_reason(
                policy,
                PolicyAnalysisType::Assertion,
                std::mem::take(&mut totals.findings),
                PolicyFailureReason::InternalInvariant,
                "an evidence row could not be projected into a related policy location",
                work,
                budget,
                context.acceptance_hint,
            );
        };
        match presentation.assemble(
            anchor_subject.location.clone(),
            related,
            false,
            0,
            evidence,
            budget,
        ) {
            Ok((finding, detail_omitted)) => {
                if detail_omitted {
                    totals.retention = totals
                        .retention
                        .combined(AssertFileRetention::DetailRetention);
                }
                totals.findings.push(finding);
            }
            Err(()) => {
                return failed_policy_run_with_reason(
                    policy,
                    PolicyAnalysisType::Assertion,
                    std::mem::take(&mut totals.findings),
                    PolicyFailureReason::InternalInvariant,
                    "a validated assertion violation could not be retained as a finding",
                    work,
                    budget,
                    context.acceptance_hint,
                );
            }
        }
    }
    finish_assertion_run(
        policy,
        &run.subject_completion,
        totals,
        budget,
        context.acceptance_hint,
    )
}

/// Everything one run computes between its subject rows and its per-file
/// iterations, or the refusal that stops it.
fn assertion_run<'a>(
    policy: &'a LoadedPolicy,
    spec: &'a AssertionPolicySpec,
    rows: &ExecutedQueryRows,
    context: &PolicyEvaluationContext<'_>,
) -> Result<AssertionRun<'a>, Box<AssertionRunRefusal>> {
    // Subject discovery is the one run-level completeness question left: if the
    // selector could not enumerate its subjects, the evaluator does not even
    // know which files it failed to consider, so per-file attribution is
    // impossible by construction and the whole run is inconclusive.
    let run_failures = failure_reasons(&rows.completion);
    let mut subject_incomplete = incomplete_reasons(&rows.completion);
    if subject_incomplete.is_empty()
        && matches!(rows.gap_receipt, GapReceipt::Gap(_))
        && run_failures.is_empty()
    {
        subject_incomplete.push(PolicyIncompleteReason::PartialDiscovery);
    }
    let subjects = match collect_assertion_subjects(&rows.items, &rows.evidence) {
        Ok(subjects) => subjects,
        Err(message) => return Err(Box::new(AssertionRunRefusal::Failed(message))),
    };
    if !run_failures.is_empty() {
        return Err(Box::new(AssertionRunRefusal::QueryFailed {
            reason: run_failures[0],
            work: rows.work,
        }));
    }
    // A direct structural seed and occurrence assertions are independent per
    // subject: each retained finding is anchored in that subject's own file.
    // Other families, nonlocal projections, truncation and unknown gaps keep
    // the original refusal until they have their own affirmative proof.
    let independent_subjects = !rows.truncated
        && !matches!(
            rows.completion,
            CodeQueryCompletion::Cancelled | CodeQueryCompletion::Invalid { .. }
        )
        && assertion_subject_selector_query(policy).is_some_and(|query| {
            crate::anchor_domain::withheld_finding_anchor_files(
                &crate::anchor_domain::CompiledAnchorPlan::OccurrenceAssertion { query, spec },
                &rows.gap_receipt,
            )
            .is_some()
        });
    if !subject_incomplete.is_empty() && !independent_subjects {
        return Err(Box::new(AssertionRunRefusal::SubjectsIncomplete {
            reasons: subject_incomplete,
            gap_sites: rows.gap_sites.clone(),
            work: rows.work,
            memory_budget_refused: rows
                .diagnostics
                .iter()
                .flat_map(|diagnostic| &diagnostic.exhausted_roots)
                .any(|root| root.lane == "query/pipeline_bytes"),
        }));
    }
    let plan = match AssertRunPlan::build(policy, spec) {
        Ok(plan) => plan,
        Err(message) => return Err(Box::new(AssertionRunRefusal::Failed(message))),
    };
    // The run snapshot supplies both exact-file query scopes and, when used,
    // declaration-state rows. It is created before any assert unit attaches a
    // read ledger, so enumerating the workspace does not become a unit read.
    let files_by_rel = context
        .analyzer
        .analyzed_files()
        .into_iter()
        .map(|file| (workspace_relative_key(&file), file))
        .collect();
    Ok(AssertionRun {
        plan,
        subjects,
        subject_diagnostics: rows.diagnostics.clone(),
        subject_completion: rows.completion.clone(),
        files_by_rel,
    })
}

/// Why a run stopped before it evaluated a single file.
enum AssertionRunRefusal {
    Failed(&'static str),
    QueryFailed {
        reason: PolicyFailureReason,
        work: CodeQueryExecutionWork,
    },
    SubjectsIncomplete {
        reasons: Vec<PolicyIncompleteReason>,
        gap_sites:
            brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<CodeQueryDiagnosticCode>,
        work: CodeQueryExecutionWork,
        memory_budget_refused: bool,
    },
}

impl AssertionRunRefusal {
    fn into_run(
        self,
        policy: &LoadedPolicy,
        budget: &PolicyBudget,
    ) -> Result<PolicyRun, PolicyRunError> {
        match self {
            Self::Failed(message) => {
                failed_policy_run(policy, PolicyAnalysisType::Assertion, message, budget)
            }
            Self::QueryFailed { reason, work } => failed_policy_run_with_reason(
                policy,
                PolicyAnalysisType::Assertion,
                Vec::new(),
                reason,
                "assertion evaluation could not execute a valid query plan",
                work_report(work, 0, 0),
                budget,
                None,
            ),
            Self::SubjectsIncomplete {
                reasons,
                gap_sites,
                work,
                memory_budget_refused,
            } => {
                let mut work = work_report(work, 0, 0);
                if memory_budget_refused {
                    work.record_budget_refusal("query/pipeline_bytes");
                }
                inconclusive_policy_run_many(
                    policy,
                    PolicyAnalysisType::Assertion,
                    IncompleteRunCause {
                        reasons,
                        diagnostic_code: None,
                        incompleteness: None,
                    },
                    "assertion evaluation could not observe a complete row set",
                    work,
                    budget,
                    gap_sites,
                )
            }
        }
    }
}

/// The failed run one refused assert-file iteration produces.
fn assert_file_failure_run(
    policy: &LoadedPolicy,
    failure: AssertFileFailure,
    totals: &mut AssertionRunTotals,
    budget: &PolicyBudget,

    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    match failure {
        AssertFileFailure::QueryPlan(message) => {
            failed_policy_run(policy, PolicyAnalysisType::Assertion, message, budget)
        }
        AssertFileFailure::Run {
            reason,
            message,
            work,
        } => failed_policy_run_with_reason(
            policy,
            PolicyAnalysisType::Assertion,
            Vec::new(),
            reason,
            &message,
            work_report(totals.work.saturating_add(work), 0, 0),
            budget,
            hint,
        ),
        AssertFileFailure::Projection {
            message,
            findings,
            work,
        } => {
            let charged = totals.work.saturating_add(work);
            let mut assembled = std::mem::take(&mut totals.findings);
            assembled.extend(findings);
            failed_policy_run_with_reason(
                policy,
                PolicyAnalysisType::Assertion,
                assembled,
                PolicyFailureReason::InternalInvariant,
                message,
                work_report(charged, 0, 0),
                budget,
                hint,
            )
        }
    }
}

/// Assemble the run every assertion evaluation ends with.
fn finish_assertion_run(
    policy: &LoadedPolicy,
    subject_completion: &CodeQueryCompletion,
    totals: AssertionRunTotals,
    budget: &PolicyBudget,

    hint: Option<&crate::AcceptanceHint<'_>>,
) -> Result<PolicyRun, PolicyRunError> {
    debug_assert!(
        !matches!(subject_completion, CodeQueryCompletion::Incomplete { .. })
            || !matches!(totals.gap_receipt, GapReceipt::NoGap)
    );
    let adapted = adapt_query_diagnostics(
        &totals.query_diagnostics,
        budget.max_diagnostics(),
        budget.max_related_locations_per_finding(),
    );
    let mut diagnostics = adapted.diagnostics;
    let mut diagnostics_truncated = adapted.truncated;
    // A per-file assert decides each file from that file alone, so a finding
    // this run could not decide lies in one of its unconcluded files (#5433).
    // A file-set assert, a retention reason and an unconcluded path that is
    // not workspace-relative cannot keep that promise.
    let scope = match totals
        .unconcluded_files
        .iter()
        .map(|(path, _)| WorkspaceRelativePath::new(path.as_str()))
        .collect::<Result<Vec<_>, _>>()
    {
        // Files a cancellation left unvisited are not attributed, so a
        // cancelled run's scope is the whole run.
        Ok(files)
            if !diagnostics.entries_dropped()
                && !totals.unconcluded_file_set
                && !totals.cancelled =>
        {
            InconclusiveScope::of_files(&files)
        }
        _ => InconclusiveScope::Run,
    };
    let mut run_incomplete: Vec<PolicyIncompleteReason> = totals
        .unconcluded_files
        .iter()
        .flat_map(|(_, reasons)| reasons.iter().copied())
        .collect();
    if totals.cancelled {
        run_incomplete.push(PolicyIncompleteReason::Cancelled);
    }
    if !totals.unconcluded_files.is_empty() {
        retain_unconcluded_files_diagnostic(
            &totals.unconcluded_files,
            &mut diagnostics,
            &mut diagnostics_truncated,
            budget.max_diagnostics(),
        );
    }
    run_incomplete.sort();
    run_incomplete.dedup();

    let mut completion = if run_incomplete.is_empty() {
        // Every declared omission participates, including row queries when
        // the subject itself is a subset. A sorted union is independent of
        // file order and of the order in which unit products are replayed.
        let mut codes = std::iter::once(subject_completion)
            .chain(totals.row_completions.iter())
            .filter_map(|completion| match completion {
                CodeQueryCompletion::ProvenSubset { codes } => Some(codes.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect::<Vec<_>>();
        codes.sort_unstable();
        codes.dedup();
        if codes.is_empty() {
            PolicyRunCompletion::Complete
        } else {
            PolicyRunCompletion::proven_subset(codes)
                .expect("the subject or row queries declared non-exhaustive omissions")
        }
    } else {
        super::completion_with_query_sites(run_incomplete, scope, totals.gap_sites)
    };
    if diagnostics_truncated {
        completion.reflect_truncated_diagnostics(&diagnostics);
    }
    let mut work = work_report(totals.work, totals.findings.len(), 0)
        .with_budget_refusals(&adapted.budget_refusals);
    if totals.memory_budget_refused {
        work.record_budget_refusal("query/pipeline_bytes");
    }
    if adapted.result_limit_reached {
        work.record_budget_refusal("query/pipeline_rows");
    }
    match totals.retention {
        AssertFileRetention::None => {}
        AssertFileRetention::DetailRetention => {
            record_detail_retention(&mut completion, &mut diagnostics, &mut work)
        }
        AssertFileRetention::FindingRetention {
            omitted_lower_bound,
        } => {
            work.add_retention_omitted_findings(omitted_lower_bound.get());
            completion.mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
        }
    }
    if adapted.adaptation_failed {
        completion = PolicyRunCompletion::failed(vec![PolicyFailureReason::InternalInvariant])
            .expect("one typed failure reason");
        diagnostics.retain_failed_run_diagnostics();
        if retain_adaptation_failure(
            &mut diagnostics,
            budget.max_diagnostics(),
            adapted
                .failure_detail
                .as_deref()
                .expect("adapter failure has detail"),
        ) {
            diagnostics_truncated = true;
            work.record_budget_refusal("policy/diagnostics");
        }
    }
    finish_assembled_run(
        policy,
        PolicyAnalysisType::Assertion,
        completion,
        totals.findings,
        diagnostics,
        diagnostics_truncated,
        work,
        "assertion evaluation produced an invalid policy run",
        budget,
        hint,
    )
}

fn cancelled_assert_file_product() -> AssertFileProduct {
    AssertFileProduct {
        gap_sites: Default::default(),
        gap_receipt: GapReceipt::Gap(
            brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
        ),
        memory_budget_refused: false,
        retention: AssertFileRetention::None,
        findings: Vec::new(),
        unconcluded: vec![PolicyIncompleteReason::Cancelled],
        row_completions: vec![CodeQueryCompletion::Cancelled],
        diagnostics: Vec::new(),
        work: CodeQueryExecutionWork::default(),
    }
    .checked_gap_receipt()
}

/// Evaluate one subject file's row families and asserts.
///
/// This is one iteration of the per-file loop, and it is a pure function of its
/// inputs plus the memo caches: the file's subject slice, the run-level plan,
/// and the caches, which are memos rather than accumulators. That is what makes
/// a subject file an evaluation unit -- the same inputs give the same product,
/// whichever run computes it and whatever order the files were walked in.
#[allow(clippy::too_many_arguments)]
fn evaluate_assert_file(
    path: &str,
    file_subjects: &[&AssertionSubject],
    recovery: &CaptureAnchorRecovery,
    plan: &AssertRunPlan<'_>,
    presentation: &AssertionFindingPresentation<'_>,
    subject_diagnostics: &[CodeQueryDiagnostic],
    files_by_rel: &HashMap<String, brokk_bifrost_analysis::analyzer::ProjectFile>,
    caches: &mut AssertFileCaches<'_>,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
) -> Result<AssertFileProduct, Box<AssertFileFailure>> {
    // One file's independent assertion queries ask the same occurrence and
    // lexical-environment producers different relational questions. Their
    // query budgets, diagnostics and completion stay separate; only complete
    // immutable producer products live for this one file iteration.
    let mut row_family_session = CodeQueryRowFamilySession::default();
    let mut file_work = CodeQueryExecutionWork::default();
    let mut file_failures: Vec<PolicyFailureReason> = Vec::new();
    let mut file_retention = AssertFileRetention::None;
    let mut file_diagnostics: Vec<CodeQueryDiagnostic> = Vec::new();
    let mut row_completions: Vec<CodeQueryCompletion> = Vec::new();
    let file_paths = [path];
    let subject_file = files_by_rel
        .get(path)
        .expect("an assert-file unit is keyed by an analyzed file")
        .clone();
    let seed_files = [subject_file];
    let mut workspace_files = files_by_rel.values().cloned().collect::<Vec<_>>();
    workspace_files.sort();
    let memory_budget = context.execution_memory_budget(budget);
    let execution_scope = CodeQueryExecutionScope::for_seed_files(&seed_files, &workspace_files)
        .with_execution_memory_budget(Arc::clone(&memory_budget))
        .with_depth_bound_status(false);
    let mut file_incomplete: Vec<PolicyIncompleteReason> = Vec::new();

    // Establishment probes precede correlated row queries: retain each actual
    // target occurrence before binding-of can select a different canonical
    // binder. Only sites inside a compared region need that later join.
    let mut establishment_outcomes = Vec::new();
    if !plan.value_origin_roles.is_empty() {
        for query in [
            assertion_assignment_query(&file_paths, budget),
            assertion_iteration_binding_query(&file_paths, budget),
        ] {
            let query = query.map_err(|message| Box::new(AssertFileFailure::QueryPlan(message)))?;
            let mut outcome =
                execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
                    context.analyzer,
                    context.flow_resources(),
                    &query,
                    budget.query_limits(),
                    context.cancellation,
                    &mut row_family_session,
                    execution_scope.clone(),
                );
            outcome.strip_step_attribution();
            file_incomplete.extend(incomplete_reasons(&outcome.result.completion()));
            file_failures.extend(failure_reasons(&outcome.result.completion()));
            file_diagnostics.extend(outcome.result.diagnostics.semantic().iter().cloned());
            file_work = file_work.saturating_add(outcome.work);
            row_completions.push(outcome.result.completion());
            establishment_outcomes.push(outcome);
        }
    }
    let value_origin_regions = value_origin_regions(plan.spec, file_subjects);
    let mut establishment_positions = Vec::new();
    for outcome in &establishment_outcomes {
        establishment_positions.extend(establishment_sites(
            &outcome.result.results,
            &value_origin_regions,
            &mut file_incomplete,
        ));
    }
    let mut joined_ast_ids: Vec<String> = file_subjects
        .iter()
        .flat_map(|subject| subject.captures.values())
        .flatten()
        .filter_map(|capture| capture.ast_id.clone())
        .collect();
    joined_ast_ids.extend(
        establishment_positions
            .iter()
            .map(|(ast_id, _)| (*ast_id).to_owned()),
    );
    row_family_session = if plan.origin_shape_asserts.is_empty() {
        CodeQueryRowFamilySession::for_ast_ids(joined_ast_ids)
    } else {
        // Origin-shape's iterable and assignment probes discover additional
        // AST identities after these row queries are planned. Their
        // occurrence domain remains exhaustive; narrowing it to subject
        // captures would hide the origin rows the assert must inspect.
        CodeQueryRowFamilySession::default()
    };
    let mut binding_row_roles = plan.binding_row_roles.clone();
    if !establishment_positions.is_empty() {
        binding_row_roles.extend([OccurrenceRole::ValueReference, OccurrenceRole::Binder]);
        binding_row_roles.sort();
        binding_row_roles.dedup();
    }

    let mut queries: Vec<CodeQuery> = Vec::new();
    if !plan.occurrence_roles.is_empty() {
        match assertion_occurrence_query(&file_paths, &plan.occurrence_roles, Vec::new(), budget) {
            Ok(mut query) => {
                if let Err(message) =
                    append_occurrence_target_projection(&mut query, &plan.occurrence_target_fields)
                {
                    return Err(Box::new(AssertFileFailure::QueryPlan(message)));
                }
                queries.push(query);
            }
            Err(message) => {
                return Err(Box::new(AssertFileFailure::QueryPlan(message)));
            }
        }
    }
    if !plan.candidate_roles.is_empty() {
        match assertion_occurrence_query(
            &file_paths,
            &plan.candidate_roles,
            vec![QueryStep::CandidatesOf(CandidateFilter::default())],
            budget,
        ) {
            Ok(query) => queries.push(query),
            Err(message) => {
                return Err(Box::new(AssertFileFailure::QueryPlan(message)));
            }
        }
    }
    if !binding_row_roles.is_empty() {
        match assertion_occurrence_query(
            &file_paths,
            &binding_row_roles,
            vec![QueryStep::BindingOf(BindingOfOptions::default())],
            budget,
        ) {
            Ok(query) => queries.push(query),
            Err(message) => {
                return Err(Box::new(AssertFileFailure::QueryPlan(message)));
            }
        }
        match assertion_scope_query(&file_paths, budget) {
            Ok(query) => queries.push(query),
            Err(message) => {
                return Err(Box::new(AssertFileFailure::QueryPlan(message)));
            }
        }
    }

    if !plan.origin_shape_asserts.is_empty() {
        match origin_shape_iterable_query(&file_paths, budget) {
            Ok(query) => queries.push(query),
            Err(message) => {
                return Err(Box::new(AssertFileFailure::QueryPlan(message)));
            }
        }
        match origin_shape_assignment_query(&file_paths, budget) {
            Ok(query) => queries.push(query),
            Err(message) => {
                return Err(Box::new(AssertFileFailure::QueryPlan(message)));
            }
        }
        let mut maxes: Vec<u32> = plan
            .origin_shape_asserts
            .iter()
            .map(|assertion| assertion.max_elements)
            .collect();
        maxes.sort_unstable();
        maxes.dedup();
        for max in maxes {
            match origin_shape_literal_query(&seed_files[0], path, max, budget) {
                Ok(Some(query)) => queries.push(query),
                Ok(None) => {}
                Err(message) => {
                    return Err(Box::new(AssertFileFailure::QueryPlan(message)));
                }
            }
        }
    }

    let mut executed = Vec::new();
    for query in &queries {
        let mut outcome = execute_code_query_detailed_eager_index_with_row_family_session_in_scope(
            context.analyzer,
            context.flow_resources(),
            query,
            budget.query_limits(),
            context.cancellation,
            &mut row_family_session,
            execution_scope.clone(),
        );
        outcome.strip_step_attribution();
        file_incomplete.extend(incomplete_reasons(&outcome.result.completion()));
        file_failures.extend(failure_reasons(&outcome.result.completion()));
        file_diagnostics.extend(outcome.result.diagnostics.semantic().iter().cloned());
        file_work = file_work.saturating_add(outcome.work);
        row_completions.push(outcome.result.completion());
        executed.push(outcome);
    }

    if plan.needs_generation {
        let query = match assertion_generation_query(&file_paths, budget) {
            Ok(query) => query,
            Err(message) => {
                return Err(Box::new(AssertFileFailure::QueryPlan(message)));
            }
        };
        let mut outcome = execute_code_query_detailed_eager_index_in_scope(
            context.analyzer,
            context.flow_resources(),
            &query,
            budget.query_limits(),
            context.cancellation,
            CodeQueryExecutionScope::whole_workspace()
                .with_execution_memory_budget(Arc::clone(&memory_budget))
                .with_depth_bound_status(false),
        );
        outcome.strip_step_attribution();
        // A dynamic generation site reports the generated-set axis
        // incomplete at query level, but here that honesty is handled per
        // row: a dynamic site makes exactly the asserts over it
        // inconclusive (or, under :forbid-dynamic, the finding), never the
        // whole file.
        outcome
            .result
            .diagnostics
            .semantic_mut()
            .retain(|diagnostic| {
                diagnostic.code != CodeQueryDiagnosticCode::MaterializationDerivationIncomplete
            });
        file_incomplete.extend(incomplete_reasons(&outcome.result.completion()));
        file_failures.extend(failure_reasons(&outcome.result.completion()));
        file_diagnostics.extend(outcome.result.diagnostics.semantic().iter().cloned());
        file_work = file_work.saturating_add(outcome.work);
        row_completions.push(outcome.result.completion());
        executed.push(outcome);
    }

    let file_gap_sites = executed.iter().fold(
        brokk_bifrost_rql_api::structural::results::GapSiteAccumulator::default(),
        |mut sites, outcome| {
            let codes = match outcome.result.completion() {
                CodeQueryCompletion::Incomplete { codes } => codes,
                _ => Vec::new(),
            };
            sites.merge(
                outcome
                    .gap_sites
                    .clone()
                    .map_groups(|code| codes.contains(code).then_some(*code)),
            );
            sites
        },
    );
    if !file_failures.is_empty() {
        return Err(Box::new(AssertFileFailure::Run {
            reason: file_failures[0],
            message: "assertion evaluation could not execute a valid query plan".to_string(),
            work: file_work,
        }));
    }

    let mut state_results: Vec<std::sync::Arc<MaterializationFileResult>> = Vec::new();
    if plan.needs_declaration_state {
        match files_by_rel.get(path) {
            None => file_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete),
            Some(file) => {
                let result = std::sync::Arc::new(materialization_for_file(context.analyzer, file));
                if !result
                    .completeness
                    .covers(MaterializationAxis::DeclarationState)
                {
                    file_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                }
                state_results.push(result);
            }
        }
    }

    if file_subjects
        .iter()
        .any(|subject| !subject.captures_without_ast_id.is_empty())
    {
        file_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
    }

    // Soundness rule 1, per file: a verdict over an incomplete row set is
    // never a pass and never a finding, so this file's asserts are not
    // evaluated at all and the file is reported as unconcluded.
    if !file_incomplete.is_empty() {
        file_incomplete.sort();
        file_incomplete.dedup();
        return Ok(AssertFileProduct {
            gap_sites: file_gap_sites.clone(),
            gap_receipt: GapReceipt::Gap(
                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
            ),
            memory_budget_refused: false,
            retention: file_retention,
            findings: Vec::new(),
            unconcluded: file_incomplete,
            row_completions,
            diagnostics: file_diagnostics,
            work: file_work,
        }
        .checked_gap_receipt());
    }

    let mut rows_by_ast_id: HashMap<&str, Vec<&CodeQueryOccurrence>> = HashMap::new();
    let mut candidates_by_ast_id: HashMap<&str, Vec<&CodeQueryResolutionCandidate>> =
        HashMap::new();
    // A binding-of answer is an answer about one occurrence, and the row
    // says which one: the join is that identity, never the binding's name.
    // The identity is path-qualified because a canonical AST id repeats
    // verbatim across files with identical content, and the binding must
    // only join occurrences of its own file.
    let mut bindings_by_occurrence: HashMap<(&str, &str), Vec<&CodeQueryBinding>> = HashMap::new();
    let mut scopes_by_index: HashMap<(&str, u32), &CodeQueryLexicalScope> = HashMap::new();
    let mut sites_by_ast_id: HashMap<&str, Vec<&CodeQueryGenerationSite>> = HashMap::new();
    for query in &executed {
        for item in &query.result.results {
            match &item.value {
                CodeQueryResultValue::Occurrence { value } => rows_by_ast_id
                    .entry(value.ast_id.as_str())
                    .or_default()
                    .push(value),
                CodeQueryResultValue::ResolutionCandidate { value } => candidates_by_ast_id
                    .entry(value.ast_id.as_str())
                    .or_default()
                    .push(value),
                CodeQueryResultValue::Binding { value } => {
                    if let Some(reached_from) = value.reached_from_ast_id.as_deref() {
                        bindings_by_occurrence
                            .entry((value.path.as_str(), reached_from))
                            .or_default()
                            .push(value);
                    }
                }
                CodeQueryResultValue::LexicalScope { value } => {
                    scopes_by_index.insert((value.path.as_str(), value.index), value);
                }
                CodeQueryResultValue::GenerationSite { value } => {
                    if let Some(ast_id) = value.ast_id.as_deref() {
                        sites_by_ast_id.entry(ast_id).or_default().push(value);
                    }
                }
                _ => {}
            }
        }
    }
    // Origin-shape row material: every assignment's (left, right) capture
    // pair, and per element bound the collection-literal facts within it.
    // A right operand without an AST id is unjoinable and is kept as
    // `None`: it can establish a binding but can never prove the literal
    // shape, which is exactly the conservative direction this family
    // fails in.
    let mut origin_assignments: Vec<(&str, Option<&str>)> = Vec::new();
    let mut origin_literals: HashMap<u32, HashSet<&str>> = HashMap::new();
    // Which expression each for-each loop iterates, joined by the loop
    // node's AST identity. A loop absent from this map -- a while loop, a
    // counting for, or a for-each whose iterable carried no identity --
    // has an unknown iteration source, which the assert reports.
    let mut origin_iterables: HashMap<&str, Vec<&str>> = HashMap::new();
    for query in &executed {
        for item in &query.result.results {
            let CodeQueryResultValue::StructuralMatch { value } = &item.value else {
                continue;
            };
            let mut left: Option<&str> = None;
            let mut right: Option<Option<&str>> = None;
            let mut loop_node: Option<&str> = None;
            let mut iterable: Option<&str> = None;
            for capture in &value.captures {
                if capture.name == ORIGIN_LEFT_CAPTURE {
                    left = capture.ast_id.as_deref();
                } else if capture.name == ORIGIN_RIGHT_CAPTURE {
                    right = Some(capture.ast_id.as_deref());
                } else if capture.name == ORIGIN_LOOP_CAPTURE {
                    loop_node = capture.ast_id.as_deref();
                } else if capture.name == ORIGIN_ITERABLE_CAPTURE {
                    iterable = capture.ast_id.as_deref();
                } else if let Some(max) = capture
                    .name
                    .strip_prefix(ORIGIN_LITERAL_CAPTURE_PREFIX)
                    .and_then(|suffix| suffix.parse::<u32>().ok())
                    && let Some(ast_id) = capture.ast_id.as_deref()
                {
                    origin_literals.entry(max).or_default().insert(ast_id);
                }
            }
            if let (Some(left), Some(right)) = (left, right) {
                origin_assignments.push((left, right));
            }
            if let (Some(loop_node), Some(iterable)) = (loop_node, iterable) {
                origin_iterables
                    .entry(loop_node)
                    .or_default()
                    .push(iterable);
            }
        }
    }
    let mut states_by_ast_id: HashMap<String, Vec<&DeclarationStateRow>> = HashMap::new();
    for result in &state_results {
        for row in &result.states {
            if let Some(ast_id) = row.ast_id() {
                states_by_ast_id.entry(ast_id).or_default().push(row);
            }
        }
    }

    // Capability reporting on this file's findings depends on the subject
    // query plus this file's own row queries, not on gaps another file
    // surfaced.
    let mut capability_diagnostics = subject_diagnostics
        .iter()
        .filter(|diagnostic| {
            diagnostic
                .withheld_rows_path
                .as_deref()
                .and_then(|path| WorkspaceRelativePath::new(path).ok())
                .is_none_or(|subject_path| subject_path.as_str() == path)
        })
        .cloned()
        .collect::<Vec<_>>();
    for query in &executed {
        capability_diagnostics.extend(query.result.diagnostics.semantic().iter().cloned());
    }
    for outcome in &establishment_outcomes {
        capability_diagnostics.extend(outcome.result.diagnostics.semantic().iter().cloned());
    }
    let capability = assertion_capabilities(&capability_diagnostics);

    let mut file_findings: Vec<PolicyFinding> = Vec::new();
    // Soundness rule 3, per file: an input a single assert cannot conclude
    // over -- an unattributed tier, a rejection-dependent assert on a
    // selection-only trace, a missing selection -- makes this *file*
    // inconclusive with zero findings, exactly like an incomplete query.
    // The file's assembled verdicts are discarded rather than reported
    // beside an admission; other files' verdicts stand.
    let capture_anchors: HashMap<_, _> = plan
        .spec
        .asserts
        .iter()
        .filter_map(|assertion| {
            let at = assertion.at()?;
            Some((
                assertion.id().as_str(),
                recovery.subjects(at, path, assertion.id().as_str()),
            ))
        })
        .collect();
    let mut late_incomplete: Vec<PolicyIncompleteReason> = Vec::new();
    if capture_anchors.values().any(Option::is_none)
        || plan
            .spec
            .asserts
            .iter()
            .filter_map(PolicyAssert::at)
            .any(|name| {
                file_subjects.iter().any(|subject| {
                    subject.captures.get(name).is_some_and(|captures| {
                        captures.iter().any(|capture| capture.ast_id.is_none())
                    })
                })
            })
    {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
    }
    let mut memory_budget_refused = false;
    for subject in file_subjects.iter().copied() {
        for assertion in &plan.spec.asserts {
            // Soundness rule 2: an unbound `:at` is an authoring error,
            // never a vacuous pass.
            // The termination family is about a file set rather than one
            // captured node, so it binds no subject capture and is
            // evaluated once per run, after this loop.
            let Some(at) = assertion.at() else {
                continue;
            };
            let Some(ast_ids) = subject.ast_ids(at) else {
                return Err(Box::new(AssertFileFailure::Run {
                    reason: PolicyFailureReason::InvalidExecutionPlan,
                    message: format!(
                        "assert `{}` names capture `{}`, which the subject selector does not bind at {}",
                        assertion.id(),
                        at,
                        subject.path.as_str()
                    ),
                    work: file_work,
                }));
            };
            // A capture that carries no occurrence of the asserted role is
            // not a subject this assert is about. The occurrence family,
            // whose whole question is how many such rows exist, evaluates
            // anyway. The flow family also evaluates when the capture
            // binds a non-identifier node: its join is the state-event
            // row, and a property read anchors on the whole field access,
            // which has no identifier-occurrence row of any role (#2015).
            // An identifier capture of the wrong role stays skipped for
            // it like for every other family.
            let non_identifier_flow_subject =
                matches!(assertion, PolicyAssert::FlowEstablishment(_))
                    && subject.binds_non_identifier(at);
            if let Some(role) = assertion.role()
                && !matches!(assertion, PolicyAssert::Occurrence(_))
                && !non_identifier_flow_subject
                && !joined_role_rows(&ast_ids, &rows_by_ast_id, role)
            {
                continue;
            }
            let violation = match assertion {
                PolicyAssert::Occurrence(assertion) => {
                    let lowered = plan
                        .occurrence_plans
                        .get(&assertion.id)
                        .expect("every occurrence assertion was lowered before file execution");
                    #[cfg(test)]
                    let violation = occurrence_parity::evaluate(
                        assertion,
                        subject.path.as_str(),
                        &ast_ids,
                        &rows_by_ast_id,
                        lowered,
                        context.cancellation,
                        Arc::clone(&memory_budget),
                        (&mut late_incomplete, &mut memory_budget_refused),
                    );
                    #[cfg(not(test))]
                    let violation = evaluate_lowered_occurrence_assert(
                        assertion,
                        subject.path.as_str(),
                        &ast_ids,
                        &rows_by_ast_id,
                        lowered,
                        context.cancellation,
                        Arc::clone(&memory_budget),
                        (&mut late_incomplete, &mut memory_budget_refused),
                    );
                    violation
                }
                PolicyAssert::Resolution(assertion) => evaluate_resolution_assert(
                    assertion,
                    &ast_ids,
                    &candidates_by_ast_id,
                    &mut late_incomplete,
                ),
                PolicyAssert::Boundary(assertion) => evaluate_boundary_assert(
                    assertion,
                    &ast_ids,
                    &candidates_by_ast_id,
                    &mut late_incomplete,
                ),
                PolicyAssert::Generation(assertion) => evaluate_generation_assert(
                    assertion,
                    &ast_ids,
                    &sites_by_ast_id,
                    &mut late_incomplete,
                ),
                PolicyAssert::DeclarationState(assertion) => {
                    evaluate_declaration_state_assert(assertion, &ast_ids, &states_by_ast_id)
                }
                PolicyAssert::EdgeParity(assertion) => evaluate_edge_parity_assert(
                    assertion,
                    &ast_ids,
                    &rows_by_ast_id,
                    &mut caches.edge,
                    &mut late_incomplete,
                ),
                PolicyAssert::EdgeClass(assertion) => evaluate_edge_class_assert(
                    assertion,
                    &ast_ids,
                    &rows_by_ast_id,
                    &mut caches.edge,
                    &mut late_incomplete,
                ),
                PolicyAssert::FlowEstablishment(assertion) => evaluate_flow_establishment_assert(
                    assertion,
                    subject,
                    &ast_ids,
                    &mut caches.flow,
                    &mut late_incomplete,
                ),
                // Evaluated once per run, below; the subject loop skipped
                // it at the `:at` check above.
                PolicyAssert::RewriteTermination(_) => None,
                PolicyAssert::Canonical(assertion) => match subject.ast_ids(&assertion.equals) {
                    Some(equals_ids) => evaluate_canonical_assert(
                        assertion,
                        subject,
                        &ast_ids,
                        &equals_ids,
                        caches
                            .identity
                            .as_mut()
                            .expect("identity producers exist when a canonical assert does"),
                        context,
                        &mut late_incomplete,
                    ),
                    None => {
                        return Err(Box::new(AssertFileFailure::Run {
                            reason: PolicyFailureReason::InvalidExecutionPlan,
                            message: format!(
                                "assert `{}` names capture `{}`, which the subject selector does not bind at {}",
                                assertion.id,
                                assertion.equals,
                                subject.path.as_str()
                            ),
                            work: file_work,
                        }));
                    }
                },
                PolicyAssert::Route(assertion) => match subject.ast_ids(&assertion.to) {
                    Some(to_ids) => evaluate_route_assert(
                        assertion,
                        subject,
                        &ast_ids,
                        &to_ids,
                        caches
                            .identity
                            .as_mut()
                            .expect("identity producers exist when a route assert does"),
                        context,
                        &mut late_incomplete,
                    ),
                    None => {
                        return Err(Box::new(AssertFileFailure::Run {
                            reason: PolicyFailureReason::InvalidExecutionPlan,
                            message: format!(
                                "assert `{}` names capture `{}`, which the subject selector does not bind at {}",
                                assertion.id,
                                assertion.to,
                                subject.path.as_str()
                            ),
                            work: file_work,
                        }));
                    }
                },
                PolicyAssert::RoundTrip(assertion) => evaluate_round_trip_assert(
                    assertion,
                    subject,
                    &ast_ids,
                    caches
                        .identity
                        .as_mut()
                        .expect("identity producers exist when a round-trip assert does"),
                    context,
                    &mut late_incomplete,
                ),
                PolicyAssert::OriginShape(assertion) => evaluate_origin_shape_assert(
                    assertion,
                    subject,
                    &bindings_by_occurrence,
                    &origin_iterables,
                    &origin_assignments,
                    &origin_literals,
                ),
                PolicyAssert::ValueOrigin(assertion) => {
                    match subject.ast_ids(&assertion.relative_to) {
                        Some(_) => evaluate_value_origin_assert(
                            assertion,
                            subject,
                            &ast_ids,
                            &bindings_by_occurrence,
                            &scopes_by_index,
                            &establishment_positions,
                            &mut late_incomplete,
                        ),
                        None => {
                            return Err(Box::new(AssertFileFailure::Run {
                                reason: PolicyFailureReason::InvalidExecutionPlan,
                                message: format!(
                                    "assert `{}` names capture `{}`, which the subject selector does not bind at {}",
                                    assertion.id,
                                    assertion.relative_to,
                                    subject.path.as_str()
                                ),
                                work: file_work,
                            }));
                        }
                    }
                }
                PolicyAssert::BindingScope(assertion) => {
                    match subject.ast_ids(&assertion.relative_to) {
                        Some(_) => evaluate_binding_scope_assert(
                            assertion,
                            subject,
                            &ast_ids,
                            &bindings_by_occurrence,
                            &scopes_by_index,
                            &mut late_incomplete,
                        ),
                        None => {
                            return Err(Box::new(AssertFileFailure::Run {
                                reason: PolicyFailureReason::InvalidExecutionPlan,
                                message: format!(
                                    "assert `{}` names capture `{}`, which the subject selector does not bind at {}",
                                    assertion.id,
                                    assertion.relative_to,
                                    subject.path.as_str()
                                ),
                                work: file_work,
                            }));
                        }
                    }
                }
            };
            let Some(violation) = violation else {
                continue;
            };

            let Some(anchor_id) = ast_ids.first().and_then(|id| {
                capture_anchors
                    .get(assertion.id().as_str())?
                    .as_ref()?
                    .get(*id)
            }) else {
                late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                continue;
            };
            let anchor = super::super::finding_identity::AssertionFindingAnchor::new(
                subject.path.clone(),
                anchor_id,
                assertion.id().as_str(),
            );
            let Ok(evidence) = super::super::finding::AssertionFindingEvidence::try_new(
                anchor,
                assertion.kind_label(),
                match assertion {
                    // role() is None for this family so the generic gates
                    // join on the anchor, but the evidence names the role
                    // its iterable join actually used.
                    PolicyAssert::OriginShape(assertion) => assertion.role.label(),
                    _ => assertion.role().map_or("declaration", |role| role.label()),
                },
                violation.expected_class,
                violation.expectation.clone(),
                violation.observed.clone(),
                violation.actual_count,
                capability.clone(),
                // The capture families assert over occurrence and declaration
                // rows; only the relational plan can bind an effect relation.
                Vec::new(),
                0,
            ) else {
                return Err(Box::new(AssertFileFailure::Projection {
                    message: "a violated assertion could not be projected into validated policy evidence",
                    findings: file_findings,
                    work: file_work,
                }));
            };

            let mut related_truncated = false;
            let mut omitted_related = 0_u64;
            let related = match assertion_related_locations(
                subject,
                &violation,
                budget,
                &mut related_truncated,
                &mut omitted_related,
            ) {
                Ok(related) => related,
                Err(()) => {
                    return Err(Box::new(AssertFileFailure::Projection {
                        message: "an evidence row could not be projected into a related policy location",
                        findings: file_findings,
                        work: file_work,
                    }));
                }
            };

            let finding = presentation.assemble(
                subject.location.clone(),
                related,
                related_truncated,
                omitted_related,
                evidence,
                budget,
            );
            match finding {
                Ok((finding, detail_omitted)) => {
                    if detail_omitted {
                        file_retention =
                            file_retention.combined(AssertFileRetention::DetailRetention);
                    }
                    file_findings.push(finding);
                }
                Err(_) => {
                    return Err(Box::new(AssertFileFailure::Projection {
                        message: "a validated assertion violation could not be retained as a finding",
                        findings: file_findings,
                        work: file_work,
                    }));
                }
            }
        }
    }

    // Several subject rows can carry one finding identity: a call under three
    // nested loops matches a two-loop selector once per pair of enclosing
    // loops, and every match anchors on the same call. They state one
    // finding. Keep the match whose subject starts first and spans furthest,
    // the outermost one, so the choice does not depend on row order.
    file_findings.sort_by(|left, right| {
        let span = |finding: &PolicyFinding| {
            finding
                .primary()
                .byte_span()
                .map(|span| (span.start(), std::cmp::Reverse(span.end())))
        };
        left.id()
            .cmp(&right.id())
            .then_with(|| span(left).cmp(&span(right)))
    });
    file_findings.dedup_by(|later, kept| later.id() == kept.id());

    // Soundness rule 3 again, stated as the product's shape: a file whose
    // asserts could not conclude reports no findings at all, so the two
    // halves of the product are never both populated.
    if late_incomplete.is_empty() {
        debug_assert!(
            file_findings.iter().all(|finding| {
                finding
                    .certainty()
                    .reasons()
                    .iter()
                    .all(|reason| !matches!(reason, CertaintyReason::PolicyDeclared { .. }))
            }),
            "assertion file products precede the policy certainty ceiling"
        );
        return Ok(AssertFileProduct {
            gap_sites: file_gap_sites.clone(),
            gap_receipt: GapReceipt::NoGap,
            memory_budget_refused,
            retention: file_retention,
            findings: file_findings,
            unconcluded: Vec::new(),
            row_completions,
            diagnostics: file_diagnostics,
            work: file_work,
        }
        .checked_gap_receipt());
    }
    late_incomplete.sort();
    late_incomplete.dedup();
    Ok(AssertFileProduct {
        gap_sites: file_gap_sites.clone(),
        gap_receipt: GapReceipt::Gap(
            brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
        ),
        memory_budget_refused,
        retention: file_retention,
        findings: Vec::new(),
        unconcluded: late_incomplete,
        row_completions,
        diagnostics: file_diagnostics,
        work: file_work,
    }
    .checked_gap_receipt())
}

/// The presentation values every assertion finding of one run shares.
///
/// Two producers build assertion findings: the per-subject loop, and the
/// termination family, which is about a file set rather than a captured node
/// and therefore runs once per policy run. They must project identically, so
/// the projection lives here rather than being written twice.
struct AssertionFindingPresentation<'presentation> {
    policy: &'presentation LoadedPolicy,
    policy_id: &'presentation super::super::definition::PolicyId,
    severity: FindingSeverity,
    message: &'presentation str,
    classification: &'presentation super::super::classification::FindingClassification,
}

impl AssertionFindingPresentation<'_> {
    fn assemble(
        &self,
        location: PolicySourceLocation,
        related: Vec<RelatedPolicyLocation>,
        related_truncated: bool,
        omitted_related: u64,
        evidence: super::super::finding::AssertionFindingEvidence,
        budget: &PolicyBudget,
    ) -> Result<(PolicyFinding, bool), ()> {
        let completeness = if related_truncated {
            FindingCompleteness::partial(vec![FindingIncompleteReason::RelatedLocationsTruncated])
                .expect("one typed finding-incomplete reason is canonical")
        } else {
            FindingCompleteness::Complete
        };
        let proof = ProofMetadata::try_new(
            ProofState::Proven,
            vec![ProofReason::DirectStructuralMatch],
            Vec::new(),
        )
        .expect("a proven direct structural match is a canonical proof");
        PolicyFinding::try_new_shedding_detail(
            self.policy_id.clone(),
            self.policy.semantic_hash(),
            self.severity,
            self.message.to_string(),
            self.classification.clone(),
            FindingCertainty::Definite,
            completeness,
            location,
            related,
            related_truncated,
            omitted_related,
            PolicyFindingEvidence::Assertion { evidence },
            false,
            0,
            None,
            None,
            proof,
            Vec::new(),
            false,
            0,
            budget,
        )
        .map_err(|_| ())
    }
}

/// Retain one diagnostic that names every file whose verdict this run could
/// not conclude, with each file's typed reasons. The complete set is listed
/// unless the report prose bound forces a tail count.
fn retain_unconcluded_files_diagnostic(
    unconcluded_files: &[(String, Vec<PolicyIncompleteReason>)],
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    max_diagnostics: usize,
) {
    struct UnconcludedFiles<'a>(&'a [(String, Vec<PolicyIncompleteReason>)]);
    impl std::fmt::Display for UnconcludedFiles<'_> {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            for (index, (path, reasons)) in self.0.iter().enumerate() {
                if index > 0 {
                    formatter.write_str("; ")?;
                }
                write!(formatter, "{path} {reasons:?}")?;
            }
            Ok(())
        }
    }
    let message = brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
        format_args!(
            "assertion evaluation could not conclude these subject files: {}",
            UnconcludedFiles(unconcluded_files)
        ),
        format_args!("assertion evaluation could not conclude these subject files"),
        unconcluded_files.iter(),
    )
    .into_string();
    let upstream = diagnostics.causes().clone();
    let reasons = unconcluded_files
        .iter()
        .flat_map(|(_, reasons)| reasons.iter().copied())
        .collect::<Vec<_>>();
    retain_incomplete_summary_diagnostic(
        diagnostics,
        diagnostics_truncated,
        max_diagnostics,
        &upstream,
        &reasons,
        PolicyDiagnostic::new_bounded(
            PolicyDiagnosticCode::EvaluationFailure,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
            message,
        ),
    );
}

pub(crate) fn relational_binding_query<'a>(
    policy: &'a LoadedPolicy,
    binding: &RowBinding,
) -> Result<&'a CodeQuery, String> {
    let path = relational_binding_selector_path(&binding.name);
    let selector = policy
        .resolved_selectors()
        .iter()
        .find(|selector| selector.path.as_str() == path)
        .ok_or_else(|| {
            format!(
                "resolved relational policy is missing binding selector `{}`",
                binding.name
            )
        })?;
    selector.as_query().map(|(_, query)| query).ok_or_else(|| {
        format!(
            "relational binding `{}` requires a query selector; nested row selectors are unsupported",
            binding.name
        )
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RelationalResidentMode {
    StrictlyValueLocal,
    PresenceOnlyOptionIii,
    Unsupported,
}

pub(crate) struct PreparedRelationalBindings {
    ir: crate::relational::RelationalPlanIr,
    pub(crate) queries: Vec<CodeQuery>,
    pub(crate) mode: RelationalResidentMode,
    owner_proof: Option<OwnerJoinProof>,
}

impl PreparedRelationalBindings {
    pub(crate) fn selected_roots_mode(&self) -> RelationalResidentMode {
        // Positive upper bounds require global coverage for clean groups.
        // Slicing away a recovered sibling must not erase that absence
        // obligation. Keep the presence-only evaluator for whole-workspace
        // witnesses, but decline slicing until missed-row coverage is proved.
        if self.mode == RelationalResidentMode::PresenceOnlyOptionIii
            && self.ir.assertions.iter().any(
                |assertion| matches!(assertion.cardinality, crate::AssertCardinality::AtMost(n) if n > 0),
            )
        {
            RelationalResidentMode::Unsupported
        } else {
            self.mode
        }
    }
}

fn prepare_relational_binding_queries(
    policy: &LoadedPolicy,
    plan: &RelationalAssertionPlan,
) -> Result<PreparedRelationalBindings, String> {
    let mut ir = lower_relational_assertion_plan(plan).map_err(|error| error.to_string())?;
    validate_plan_ir(&ir).map_err(|error| error.to_string())?;
    let queries = plan
        .bindings
        .iter()
        .map(|binding| {
            let mut query = relational_binding_query(policy, binding)?.clone();
            query.result_detail = CodeQueryResultDetail::Full;
            let target_fields = ir.occurrence_target_fields_for_source(binding.name.as_str());
            append_occurrence_target_projection(&mut query, &target_fields)?;
            Ok(query)
        })
        .collect::<Result<Vec<_>, String>>()?;
    // Prove locality after projection, including sources unused by any assertion.
    let named_queries = || {
        plan.bindings
            .iter()
            .zip(&queries)
            .map(|(binding, query)| (binding.name.as_str(), query))
    };
    let mode = if relational_file_partitioning_is_proved(&ir, named_queries()) {
        RelationalResidentMode::StrictlyValueLocal
    } else if queries.iter().all(|query| {
        brokk_bifrost_rql_api::query::PlanPartitioning::is_presence_only_row_local_binding(
            &query.plan,
        )
    }) {
        prove_prepared_relational_source_keys(&mut ir, named_queries());
        if ir.is_presence_only_monotone() {
            RelationalResidentMode::PresenceOnlyOptionIii
        } else {
            RelationalResidentMode::Unsupported
        }
    } else {
        RelationalResidentMode::Unsupported
    };
    // This proof governs coverage during relational evaluation only. It must
    // not change the separate admission decision for resident file units.
    let owner_proof = prove_owner_join(&ir, named_queries());
    Ok(PreparedRelationalBindings {
        ir,
        queries,
        mode,
        owner_proof,
    })
}

fn prepare_selected_roots_relational_binding_queries(
    policy: &LoadedPolicy,
    plan: &RelationalAssertionPlan,
) -> Result<PreparedRelationalBindings, String> {
    let mut prepared = prepare_relational_binding_queries(policy, plan)?;
    if prepared.mode == RelationalResidentMode::Unsupported
        && prepared.queries.iter().all(|query| {
            brokk_bifrost_rql_api::query::PlanPartitioning::is_selected_roots_presence_only_row_local_binding(&query.plan)
        })
    {
        prove_prepared_relational_source_keys(
            &mut prepared.ir,
            plan.bindings.iter().zip(&prepared.queries).map(|(binding, query)| (binding.name.as_str(), query)),
        );
        if prepared.ir.is_presence_only_monotone() {
            prepared.mode = RelationalResidentMode::PresenceOnlyOptionIii;
        }
    }
    Ok(prepared)
}

pub(crate) fn prepared_relational_policy_bindings(
    policy: &LoadedPolicy,
) -> Option<PreparedRelationalBindings> {
    let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis else {
        return None;
    };
    prepare_selected_roots_relational_binding_queries(policy, spec.relational.as_ref()?).ok()
}

pub(crate) fn relational_policy_resident_mode(policy: &LoadedPolicy) -> RelationalResidentMode {
    prepared_relational_policy_bindings(policy)
        .map_or(RelationalResidentMode::Unsupported, |prepared| {
            prepared.selected_roots_mode()
        })
}

fn build_control_reaches_demand(
    plan: Option<&crate::relational::ControlReachesPlan>,
    binding: usize,
    executed: &[ExecutedQueryRows],
    usable_receipts: bool,
    memory: &Arc<brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget>,
) -> Option<
    Result<
        Arc<brokk_bifrost_rql_api::structural::search::control_demand::ControlReachesDemand>,
        brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    >,
> {
    use brokk_bifrost_rql_api::structural::results::CodeQueryRowCoverageExtent;
    use brokk_bifrost_rql_api::structural::search::control_demand::ControlReachesDemand;

    let plan = plan.filter(|plan| plan.binding == binding)?;
    if !usable_receipts
        || executed.iter().any(|sibling| {
            sibling.truncated
                || !sibling.reuse.is_content()
                || !matches!(
                    sibling.completion,
                    CodeQueryCompletion::Complete | CodeQueryCompletion::Incomplete { .. }
                )
                || sibling.diagnostics.iter().any(|diagnostic| {
                    diagnostic.incompleteness
                        != brokk_bifrost_rql_api::structural::results::Incompleteness::Content
                        || diagnostic.code == CodeQueryDiagnosticCode::SourceAdmissionRefused
                })
                || sibling.items.iter().any(|row| {
                    row.coverage.as_ref().is_some_and(|coverage| {
                        matches!(
                            &coverage.extent,
                            CodeQueryRowCoverageExtent::Unsupported { .. }
                        )
                    })
                })
        })
    {
        return None;
    }
    let mut demand = match ControlReachesDemand::new(plan.target.is_some(), Arc::clone(memory)) {
        Ok(demand) => demand,
        Err(exceeded) => return Some(Err(exceeded)),
    };
    for (target, input) in
        std::iter::once((false, &plan.source)).chain(plan.target.iter().map(|input| (true, input)))
    {
        for row in &executed[input.binding].items {
            match row.field(&input.field) {
                Ok(Some(CodeQueryRowScalarRef::StableId(id))) => {
                    let result = if input.same_file {
                        demand.insert(target, &row.path, id)
                    } else {
                        demand.insert_global(target, id)
                    };
                    if let Err(exceeded) = result {
                        return Some(Err(exceeded));
                    }
                }
                Ok(None) => {}
                // Keep the original relational field failure/unknown evidence.
                _ => return None,
            }
        }
    }
    Some(Ok(Arc::new(demand)))
}

/// Execute a decoded relational assertion plan: run every named query and
/// binding as a CodeQuery, evaluate the bounded join/group/aggregate
/// plan over the returned rows, and assemble each violated group into one
/// finding anchored at exact source ranges.
///
/// A failed query fails the run. Coverage and witness evidence determine
/// which individual verdicts can be published from an inconclusive run.
fn relational_anchor_verifier(
    policy: &LoadedPolicy,
    plan: &RelationalAssertionPlan,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> Option<(usize, Arc<crate::anchor_verifier::AnchorVerifier>)> {
    let primary = crate::anchor_domain::primary_relational_binding(policy)?;
    let index = plan
        .bindings
        .iter()
        .position(|binding| &binding.name == primary)?;
    let anchor = crate::anchor_domain::positive_anchor_languages(policy)?;
    Some((
        index,
        Arc::new(crate::anchor_verifier::AnchorVerifier::with_host_cache(
            Some(anchor),
            anchor_hosts.clone(),
        )),
    ))
}

fn evaluate_relational_assertion_policy(
    policy: &LoadedPolicy,
    plan: &RelationalAssertionPlan,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    seed_scope: &PolicySeedScope<'_>,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
) -> Result<PolicyRun, PolicyRunError> {
    let PreparedRelationalBindings {
        ir: relational_ir,
        queries: mut binding_queries,
        mode,
        owner_proof,
    } = match if matches!(seed_scope, PolicySeedScope::ResidentSelectedRoots(..)) {
        prepare_selected_roots_relational_binding_queries(policy, plan)
    } else {
        prepare_relational_binding_queries(policy, plan)
    } {
        Ok(prepared) => prepared,
        Err(message) => {
            return failed_policy_run(policy, PolicyAnalysisType::Assertion, &message, budget);
        }
    };
    let demand_plan =
        crate::relational::ControlReachesPlan::admit(&relational_ir, &binding_queries);
    for query in &mut binding_queries {
        query.limit = budget.query_limits().max_pipeline_rows;
    }
    let binding_index_by_name = plan
        .bindings
        .iter()
        .enumerate()
        .map(|(index, binding)| (&binding.name, index))
        .collect();
    let primary_observer = relational_anchor_verifier(policy, plan, anchor_hosts);
    let execution_scope = seed_scope.query_scope();

    let Some(incremental) = context.incremental.filter(|_| execution_scope.is_none()) else {
        let mut executed = {
            let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
                format!(
                    "policy.relational_bindings[{}]",
                    policy.definition().metadata.id
                )
            });
            whole_relational_bindings_observed(
                &binding_queries,
                demand_plan.as_ref(),
                context,
                budget,
                execution_scope,
                primary_observer.as_ref(),
                owner_proof.as_ref(),
            )
        };
        if let PolicySeedScope::ResidentSelectedRoots(_, Some(snapshot_diagnostics)) = seed_scope {
            assert_eq!(mode, RelationalResidentMode::PresenceOnlyOptionIii);
            assert_eq!(executed.len(), snapshot_diagnostics.len());
            for (rows, diagnostics) in executed.iter_mut().zip(*snapshot_diagnostics) {
                if !diagnostics.is_empty() {
                    rows.diagnostics.extend(diagnostics.iter().cloned());
                    rows.completion = brokk_bifrost_rql_api::structural::code_query_completion(
                        rows.truncated,
                        &rows.diagnostics,
                    );
                    if matches!(
                        rows.completion,
                        CodeQueryCompletion::Incomplete { .. } | CodeQueryCompletion::Cancelled
                    ) {
                        brokk_bifrost_rql_api::structural::search::unit_results::union_unowned_gap_receipt(
                            &mut rows.gap_receipt,
                            &mut rows._memory_reservation,
                            &mut rows._owner_reservation,
                            GapReceipt::Gap(
                                brokk_bifrost_rql_api::structural::results::GapAttribution::Unknown,
                            ),
                        );
                    }
                }
            }
        }
        discard_unusable_relational_owner_proofs(&mut executed, owner_proof.as_ref());
        let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
            format!(
                "policy.relational_evaluation[{}]",
                policy.definition().metadata.id
            )
        });
        return relational_run_with_owner_proof(
            policy,
            plan,
            &binding_index_by_name,
            &executed,
            budget,
            context.cancellation,
            context.execution_memory_budget(budget),
            context.acceptance_hint,
            mode,
            Some(context.analyzer),
            seed_scope,
            (&relational_ir, &binding_queries),
            owner_proof.as_ref().map(|proof| (&relational_ir, proof)),
        );
    };
    let mut attempt = UnitAttempt::default();
    let sliced = {
        let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
            format!(
                "policy.relational_sliced_bindings[{}]",
                policy.definition().metadata.id
            )
        });
        sliced_relational_bindings(
            policy,
            plan,
            &binding_queries,
            demand_plan.as_ref(),
            context,
            budget,
            &mut attempt,
            anchor_hosts,
            owner_proof.as_ref(),
        )
    };
    let (mut executed, reason) = match sliced {
        Ok(executed) => (executed, None),
        Err(reason) => {
            let _timing = brokk_bifrost_analysis::profiling::scope_with(|| {
                format!(
                    "policy.relational_fallback_bindings[{}]",
                    policy.definition().metadata.id
                )
            });
            (
                whole_relational_bindings_observed(
                    &binding_queries,
                    demand_plan.as_ref(),
                    context,
                    budget,
                    execution_scope,
                    primary_observer.as_ref(),
                    owner_proof.as_ref(),
                ),
                Some(reason),
            )
        }
    };
    let review = attempt.into_run(policy.definition().metadata.id.clone(), reason);
    note_incremental_run(&review, incremental);
    incremental.record_run(review);
    discard_unusable_relational_owner_proofs(&mut executed, owner_proof.as_ref());
    relational_run_with_owner_proof(
        policy,
        plan,
        &binding_index_by_name,
        &executed,
        budget,
        context.cancellation,
        context.execution_memory_budget(budget),
        context.acceptance_hint,
        mode,
        Some(context.analyzer),
        seed_scope,
        (&relational_ir, &binding_queries),
        owner_proof.as_ref().map(|proof| (&relational_ir, proof)),
    )
}

/// Execute every row binding of a relational plan over the whole workspace.
///
/// A binding that expands into a semantic row family (the #1477 dispatch rows)
/// needs the generation-bound workspace oracles; the analyzer-only path serves
/// an evaluation context that carries no workspace.
#[cfg(test)]
fn whole_relational_bindings(
    queries: &[CodeQuery],
    demand_plan: Option<&crate::relational::ControlReachesPlan>,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    execution_scope: Option<CodeQueryExecutionScope<'_>>,
) -> Vec<ExecutedQueryRows> {
    whole_relational_bindings_observed(
        queries,
        demand_plan,
        context,
        budget,
        execution_scope,
        None,
        None,
    )
}

fn whole_relational_bindings_observed(
    queries: &[CodeQuery],
    demand_plan: Option<&crate::relational::ControlReachesPlan>,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    execution_scope: Option<CodeQueryExecutionScope<'_>>,
    primary_observer: Option<&(usize, Arc<crate::anchor_verifier::AnchorVerifier>)>,
    owner_proof: Option<&OwnerJoinProof>,
) -> Vec<ExecutedQueryRows> {
    let memory = context.execution_memory_budget(budget);
    let scope = execution_scope
        .unwrap_or_else(CodeQueryExecutionScope::whole_workspace)
        .with_execution_memory_budget(Arc::clone(&memory))
        .with_depth_bound_status(false);
    let mut executed = Vec::with_capacity(queries.len());
    let mut usable_receipts = true;
    for (index, query) in queries.iter().enumerate() {
        let demand =
            build_control_reaches_demand(demand_plan, index, &executed, usable_receipts, &memory);
        let run = || {
            ExecutedQueryRows::of_semantic(execute_code_query_unit_only_in_scope(
                context.analyzer,
                context.flow_resources(),
                context.workspace,
                query,
                budget.query_limits(),
                context.cancellation,
                observe_primary_scope(
                    scope.clone().with_control_reaches_demand(demand),
                    primary_observer
                        .filter(|(primary, _)| *primary == index)
                        .map(|(_, observer)| observer),
                ),
            ))
        };
        let mut rows = if demand_plan.is_some_and(|plan| index < plan.binding) {
            use brokk_bifrost_analysis::analyzer::i_analyzer::capture_subsumed_query_read_receipt_judged;
            let (rows, receipt) =
                capture_subsumed_query_read_receipt_judged(context.analyzer, || {
                    let rows = run();
                    let reuse = rows.reuse;
                    (rows, reuse)
                });
            usable_receipts &=
                receipt.channels.is_bounded() && receipt.channels.persistence_refusals == 0;
            rows
        } else {
            run()
        };
        discard_unusable_relational_owner_proofs(std::slice::from_mut(&mut rows), owner_proof);
        executed.push(rows);
    }
    executed
}

/// Execute every row binding as the merge of one execution per seed file.
///
/// One binding is one query, so it is sliced by exactly the shared path a match
/// selector and an assertion subject selector take; the only thing this adds is
/// the binding's own name in the partition, because one relational policy runs
/// one query per binding over the same seed files.
///
/// The merged row vector is the vector a whole execution would have built, in
/// the same order, which is what the plan evaluation needs: a violation's
/// contributors are positional indices into it and a finding anchors at the
/// first representative row.
///
/// `Err` is the demand to evaluate the whole policy instead, with the reason
/// that demand exists.
#[allow(clippy::too_many_arguments)]
fn sliced_relational_bindings(
    policy: &LoadedPolicy,
    plan: &super::super::definition::RelationalAssertionPlan,
    queries: &[CodeQuery],
    demand_plan: Option<&crate::relational::ControlReachesPlan>,
    context: &PolicyEvaluationContext<'_>,
    budget: &PolicyBudget,
    attempt: &mut UnitAttempt,
    anchor_hosts: &Arc<crate::anchor_verifier::AnchorHostCache>,
    owner_proof: Option<&OwnerJoinProof>,
) -> Result<Vec<ExecutedQueryRows>, WidenReason> {
    let incremental = context
        .incremental
        .expect("sliced execution has an incremental context");
    // Check every binding before executing any units: a later workspace
    // prepass would otherwise discard earlier sliced work and run it again.
    if let Some(widen) = queries.iter().find_map(query_slicing_widen_reason) {
        attempt.set_widen_detail(Some(widen.detail));
        return Err(widen.reason);
    }
    let limits = budget.query_limits();
    let workspace_files = context.analyzer.analyzed_files();
    let execution = UnitQueryExecution {
        memory_budget: context.execution_memory_budget(budget),
        flow_state: context.flow_resources(),
        analyzer: context.analyzer,
        workspace: context.workspace,
        cancellation: context.cancellation,
        limits,
        depth_opt_in: false,
        barrier_out_at_sinks: false,
        workspace_files: &workspace_files,
        // Binding queries are not counted as batch consumers.
        subject_batch: None,
        guard_identity: None,
    };
    let mut reuse = UnitReuse::new(policy, incremental, budget, &context.flow_resources())
        .with_memory_budget(execution.memory_budget.clone());
    let mut executed = Vec::with_capacity(queries.len());
    let mut keys = Vec::new();
    let primary_observer = relational_anchor_verifier(policy, plan, anchor_hosts);
    assert_eq!(
        plan.bindings.len(),
        queries.len(),
        "one executable query is built for every declared row binding"
    );
    for (index, (binding, query)) in plan.bindings.iter().zip(queries).enumerate() {
        let name = binding.name.as_str();
        let demand = build_control_reaches_demand(
            demand_plan,
            index,
            &executed,
            attempt.all_recomputed_published() && reuse.retained_staging(),
            &execution.memory_budget,
        )
        .transpose()
        .map_err(|_| WidenReason::MergedLimitReached)?;
        let sliced = super::super::unit_execution::sliced_query_units_with_reaches(
            policy,
            query,
            &mut reuse,
            &execution,
            |seed| seed.binding(name),
            attempt,
            demand.as_ref(),
            primary_observer
                .as_ref()
                .filter(|(primary, _)| *primary == index)
                .map(|(_, observer)| observer.clone()),
        )?;
        keys.extend(sliced.keys);
        let mut rows = ExecutedQueryRows::of_merged(sliced.merged);
        discard_unusable_relational_owner_proofs(std::slice::from_mut(&mut rows), owner_proof);
        executed.push(rows);
    }
    reuse.commit_attempt_units(attempt, keys);
    Ok(executed)
}

/// Which files an inconclusive relational run concerns (#5451).
///
/// A plan whose every missed finding is anchored at a row the run did not see
/// concerns only the files of those rows. The run knows them when every gap in
/// every binding carries an exhaustive withheld-row file receipt. Any other cause can hide a row anywhere: a truncated, cancelled
/// or deliberately restricted row set, a solver partition named by a root
/// rather than a file, an evaluator limit, an unnamed diagnostic. Each of
/// those, and every other plan, concerns the whole run.
fn relational_inconclusive_scope(
    plan: &super::super::definition::RelationalAssertionPlan,
    prepared: (&RelationalPlanIr, &[CodeQuery]),
    executed: &[ExecutedQueryRows],
    binding_coverage: &[super::super::relational::RelationCoverage],
    evaluation: &super::super::relational::RelationalAssertionEvaluation,
) -> InconclusiveScope {
    use super::super::relational::{CoverageExtent, RelationalObligationKind};

    if evaluation.limit_exceeded
        || evaluation.memory_budget_refused
        || evaluation.obligations_truncated
        || evaluation.unmet_obligations.iter().any(|obligation| {
            obligation.kind != RelationalObligationKind::AbsenceRequiresExhaustiveCoverage
        })
    {
        return InconclusiveScope::Run;
    }
    let mut files = Vec::new();
    let mut file_receipt = None;
    for (rows, coverage) in executed.iter().zip(binding_coverage) {
        let attributable = !rows.truncated
            && matches!(
                rows.completion,
                CodeQueryCompletion::Complete | CodeQueryCompletion::Incomplete { .. }
            )
            && matches!(
                coverage.extent(),
                CoverageExtent::Exhaustive | CoverageExtent::Incomplete { .. }
            )
            && coverage.partition().is_query_scope();
        if !attributable {
            return InconclusiveScope::Run;
        }
        match &rows.gap_receipt {
            GapReceipt::NoGap if rows.completion == CodeQueryCompletion::Complete => {}
            GapReceipt::Gap(_) => {
                let Some(paths) = rows.gap_receipt.file_paths() else {
                    return InconclusiveScope::Run;
                };
                files.extend(paths.paths().iter().cloned());
                file_receipt = Some(&rows.gap_receipt);
            }
            GapReceipt::NoGap => return InconclusiveScope::Run,
        }
    }
    if let Some(receipt) = file_receipt {
        let mut ir = prepared.0.clone();
        prove_prepared_relational_source_keys(
            &mut ir,
            plan.bindings
                .iter()
                .zip(prepared.1)
                .map(|(binding, query)| (binding.name.as_str(), query)),
        );
        if crate::anchor_domain::withheld_finding_anchor_files(
            &crate::anchor_domain::CompiledAnchorPlan::Relational(&ir),
            receipt,
        )
        .is_none()
        {
            return InconclusiveScope::Run;
        }
    }
    InconclusiveScope::of_files(&files)
}

/// Evaluate one relational plan over the rows its bindings produced.
///
/// Everything from here is the same code whichever path produced those rows,
/// which is what makes a sliced run and a whole run answer alike by
/// construction rather than by comparison.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn relational_run(
    policy: &LoadedPolicy,
    plan: &super::super::definition::RelationalAssertionPlan,
    binding_index_by_name: &HashMap<&super::super::definition::RowBindingName, usize>,
    executed: &[ExecutedQueryRows],
    budget: &PolicyBudget,
    cancellation: Option<&CancellationToken>,
    memory_budget: Arc<ExecutionMemoryBudget>,
    hint: Option<&crate::AcceptanceHint<'_>>,
    mode: RelationalResidentMode,
    analyzer: Option<&dyn IAnalyzer>,
    seed_scope: &PolicySeedScope<'_>,
) -> Result<PolicyRun, PolicyRunError> {
    let prepared = prepare_relational_binding_queries(policy, plan).expect("valid test plan");
    relational_run_with_owner_proof(
        policy,
        plan,
        binding_index_by_name,
        executed,
        budget,
        cancellation,
        memory_budget,
        hint,
        mode,
        analyzer,
        seed_scope,
        (&prepared.ir, &prepared.queries),
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn relational_run_with_owner_proof(
    policy: &LoadedPolicy,
    plan: &super::super::definition::RelationalAssertionPlan,
    binding_index_by_name: &HashMap<&super::super::definition::RowBindingName, usize>,
    executed: &[ExecutedQueryRows],
    budget: &PolicyBudget,
    cancellation: Option<&CancellationToken>,
    memory_budget: Arc<ExecutionMemoryBudget>,
    hint: Option<&crate::AcceptanceHint<'_>>,
    mode: RelationalResidentMode,
    analyzer: Option<&dyn IAnalyzer>,
    seed_scope: &PolicySeedScope<'_>,
    scope_prepared: (&RelationalPlanIr, &[CodeQuery]),
    owner_prepared: Option<(&RelationalPlanIr, &OwnerJoinProof)>,
) -> Result<PolicyRun, PolicyRunError> {
    use super::super::assertion_policy::{
        RelationalInput, RelationalViolationRow, evaluate_relational_assertion_rows_with_budget,
    };
    use super::super::finding::EffectDerivationEvidence;
    use super::super::relational::RelationCoverage;

    /// How many declared-effect chains one violated group retains.
    ///
    /// The representative tuples are already bounded, so this is the second
    /// bound rather than the first; it exists so a plan that raised its own
    /// representative limit cannot make one finding's evidence unbounded.
    const MAX_RETAINED_EFFECT_DERIVATIONS: usize = 16;

    let mut run_incomplete: Vec<PolicyIncompleteReason> = Vec::new();
    let mut run_failures: Vec<PolicyFailureReason> = Vec::new();
    let mut query_diagnostics: Vec<CodeQueryDiagnostic> = Vec::new();
    let mut query_gap_sites =
        brokk_bifrost_rql_api::structural::results::GapSiteAccumulator::default();
    let mut binding_coverage: Vec<RelationCoverage> = Vec::with_capacity(executed.len());
    let mut total_work: Option<CodeQueryExecutionWork> = None;

    for rows in executed {
        // A whole binding can cover several files. If a proof discharges only
        // part of it, keep its bounded observations rather than interpreting
        // their sampled display paths as a complete contributor inventory.
        query_gap_sites.merge(rows.gap_sites.clone());
        // Loss of presentation diagnostics cannot turn a gap into exhaustive
        // relational coverage or certify an absence.
        let hidden_gap = matches!(rows.gap_receipt, GapReceipt::Gap(_))
            && matches!(
                rows.completion,
                CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. }
            );
        let effective_completion = if hidden_gap {
            CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::SemanticResultsOmitted],
            }
        } else {
            rows.completion.clone()
        };
        let reasons = incomplete_reasons(&effective_completion);
        run_incomplete.extend(reasons.iter().copied());
        // One binding's rows, one coverage. This is the mapping issue 2435 is
        // about: `ProvenSubset` is not "not exhaustive", and a suppressed row
        // set is not a partial one -- it is a relation the producer refused to
        // describe at all.
        let coverage =
            RelationCoverage::from_query(&rows.items, &effective_completion, rows.truncated);
        run_incomplete.extend(coverage.incomplete_reasons());
        binding_coverage.push(coverage);
        run_failures.extend(failure_reasons(&rows.completion));
        query_diagnostics.extend(rows.diagnostics.iter().cloned());
        total_work = Some(match total_work {
            Some(work) => work.saturating_add(rows.work),
            None => rows.work,
        });
    }
    let total_work = total_work.expect("a validated relational plan has at least one binding");
    let work = work_report(total_work, 0, 0);

    run_failures.sort();
    run_failures.dedup();
    if !run_failures.is_empty() {
        return failed_policy_run_with_reason(
            policy,
            PolicyAnalysisType::Assertion,
            Vec::new(),
            run_failures[0],
            "relational assertion evaluation could not execute a valid query plan",
            work,
            budget,
            hint,
        );
    }
    for rows in executed {
        if rows.items.len() != rows.evidence.len() {
            return failed_policy_run_with_reason(
                policy,
                PolicyAnalysisType::Assertion,
                Vec::new(),
                PolicyFailureReason::InternalInvariant,
                "relational binding rows and their detailed evidence disagree",
                work,
                budget,
                hint,
            );
        }
    }

    let inputs = plan
        .bindings
        .iter()
        .zip(executed)
        .zip(&binding_coverage)
        .map(|((binding, rows), coverage)| RelationalInput {
            binding: &binding.name,
            rows: &rows.items,
            coverage: coverage.clone(),
        })
        .collect::<Vec<_>>();
    crate::units::allow_pending_publication_eviction(&memory_budget);
    let mode = if executed
        .iter()
        .all(|rows| rows.evidence.iter().all(|row| !row.nonportable_native_path))
    {
        mode
    } else {
        RelationalResidentMode::Unsupported
    };
    let file_partitioned_mode = mode == RelationalResidentMode::StrictlyValueLocal;
    let presence_only = mode == RelationalResidentMode::PresenceOnlyOptionIii;
    let unknown_verdict = policy.definition().on_unknown.verdict;
    let may_evidence = crate::relational::MayEvidencePolicy::from_verdict(unknown_verdict);
    let owner_proof = owner_prepared.map(|(_, proof)| proof);
    let evaluated = if file_partitioned_mode || presence_only || owner_proof.is_some() {
        let file_inputs = plan
            .bindings
            .iter()
            .zip(executed)
            .map(|(binding, rows)| {
                (
                    binding.name.as_str(),
                    FilePartitionedInput {
                        evidence: &rows.evidence,
                        owner_gaps: owner_proof.and_then(|_| rows.usable_branch_owner_gaps()),
                        coverage: file_partitioned_mode.then(|| {
                            FilePartitionedCoverage::from_query(
                                &rows.items,
                                &rows.evidence,
                                &rows.completion,
                                rows.truncated,
                                &rows.gap_receipt,
                                &rows.diagnostics,
                            )
                        }),
                    },
                )
            })
            .collect::<HashMap<_, _>>();
        let owner_proof =
            owner_proof.filter(|_| file_inputs.values().any(|input| input.owner_gaps.is_some()));
        let invalid_plan = |error: crate::relational::RelationalAssertionPlanError| {
            crate::relational::RelationalAssertionEvaluationError::InvalidPlan {
                message: error.to_string(),
            }
        };
        if !file_partitioned_mode && !presence_only && owner_proof.is_none() {
            evaluate_relational_assertion_rows_with_budget(
                plan,
                &inputs,
                cancellation,
                memory_budget,
                may_evidence,
            )
        } else if let (Some((ir, _)), Some(proof)) = (owner_prepared, owner_proof) {
            evaluate_plan_ir_with_owner_inputs(
                ir,
                &inputs,
                cancellation,
                memory_budget,
                Some(&file_inputs),
                Some(proof),
                may_evidence,
            )
        } else {
            lower_relational_assertion_plan(plan)
                .map_err(invalid_plan)
                .and_then(|ir| {
                    validate_plan_ir(&ir).map_err(invalid_plan)?;
                    evaluate_plan_ir_with_owner_inputs(
                        &ir,
                        &inputs,
                        cancellation,
                        memory_budget,
                        Some(&file_inputs),
                        owner_proof,
                        may_evidence,
                    )
                })
        }
    } else {
        evaluate_relational_assertion_rows_with_budget(
            plan,
            &inputs,
            cancellation,
            memory_budget,
            may_evidence,
        )
    };
    let mut evaluation = match evaluated {
        Ok(evaluation) => evaluation,
        Err(error) => {
            return failed_policy_run_with_reason(
                policy,
                PolicyAnalysisType::Assertion,
                Vec::new(),
                PolicyFailureReason::InvalidExecutionPlan,
                &format!("relational assertion evaluation could not conclude: {error:?}"),
                work,
                budget,
                hint,
            );
        }
    };
    let work = relational_work_report(total_work, evaluation.work, 0, 0);

    if presence_only {
        // A local union arm can retain a file-scoped refusal even when the
        // binding as a whole requires Option III. Use the snapshot family for
        // finding evidence on both paths, while retaining its rows-path proof.
        for diagnostic in &mut query_diagnostics {
            if diagnostic.code == CodeQueryDiagnosticCode::SourceAdmissionRefused
                && matches!(diagnostic.origin_paths(), DiagnosticOriginPaths::Files(_))
                && let Some(family) =
                    DiagnosticLanguageFamily::from_config_label(diagnostic.language)
            {
                diagnostic.set_origin_paths(DiagnosticOriginPaths::LanguageFamily(family));
            }
        }
    }
    let (capability, capabilities_by_file) = if file_partitioned_mode {
        relational_assertion_capabilities(&query_diagnostics)
    } else if presence_only {
        (Vec::new(), HashMap::new())
    } else {
        (assertion_capabilities(&query_diagnostics), HashMap::new())
    };
    let mut option_iii_global = Vec::new();
    let mut option_iii_by_family = HashMap::<_, Vec<_>>::new();
    let mut option_iii_by_file = HashMap::<_, Vec<_>>::new();
    if presence_only {
        for diagnostic in &query_diagnostics {
            if diagnostic.impact != CodeQueryDiagnosticImpact::Incomplete {
                continue;
            }
            match diagnostic.origin_paths() {
                DiagnosticOriginPaths::Global => option_iii_global.push(diagnostic),
                DiagnosticOriginPaths::LanguageFamily(family) => {
                    option_iii_by_family
                        .entry(*family)
                        .or_default()
                        .push(diagnostic);
                }
                DiagnosticOriginPaths::Files(paths) => {
                    for path in paths {
                        option_iii_by_file
                            .entry(path.as_str())
                            .or_default()
                            .push(diagnostic);
                    }
                }
            }
        }
    }
    let mut option_iii_capabilities = HashMap::new();
    let adapted = adapt_query_diagnostics(
        &query_diagnostics,
        budget.max_diagnostics(),
        budget.max_related_locations_per_finding(),
    );
    let scope = if adapted.truncated || adapted.adaptation_failed {
        InconclusiveScope::Run
    } else {
        relational_inconclusive_scope(
            plan,
            scope_prepared,
            executed,
            &binding_coverage,
            &evaluation,
        )
    };
    // Snapshot the complete query inventory before policy presentation adds its
    // own causes. Detail retention in adaptation does not remove this inventory.
    let upstream_causes = adapted.diagnostics.causes().clone();
    let mut diagnostics = adapted.diagnostics;
    let mut diagnostics_truncated = adapted.truncated;

    // An exhaustive empty resident selection says nothing about vacuity over
    // the workspace. Skip the advisory before recording causes or charging
    // diagnostic retention. Coverage obligations below still apply to S.
    if !matches!(seed_scope, PolicySeedScope::ResidentSelectedRoots(..)) {
        retain_vacuous_assertion_diagnostics(
            &mut diagnostics,
            &mut diagnostics_truncated,
            budget.max_diagnostics(),
            &policy.definition().metadata.id,
            &evaluation,
        );
    }

    run_incomplete.extend(evaluation.incomplete_reasons.iter().copied());
    // An assertion whose verdict the coverage rules blocked makes the run
    // non-reliable, which is what keeps status 0 impossible. It does not
    // discard the verdicts the same evaluation did prove.
    for obligation in &evaluation.unmet_obligations {
        run_incomplete.extend(obligation.reasons.iter().copied());
    }
    if !evaluation.exhaustive && run_incomplete.is_empty() {
        run_incomplete.push(PolicyIncompleteReason::PartialDiscovery);
    }
    run_incomplete.sort();
    run_incomplete.dedup();
    assert!(
        evaluation.unmet_obligations.is_empty() || !run_incomplete.is_empty(),
        "unmet relational obligations must carry at least one incomplete reason"
    );
    assert!(
        !evaluation.obligations_truncated || !run_incomplete.is_empty(),
        "truncated relational obligations must preserve at least one incomplete reason"
    );
    let mut completion = if run_incomplete.is_empty() {
        PolicyRunCompletion::Complete
    } else {
        let only_withheld_may = !evaluation.unmet_obligations.is_empty()
            && evaluation.exhaustive
            && evaluation.incomplete_reasons.is_empty()
            && !evaluation.obligations_truncated
            && evaluation
                .unmet_obligations
                .iter()
                .all(|obligation| obligation.withheld_may_evidence);
        let declared = run_incomplete.contains(&PolicyIncompleteReason::DeclaredInconclusive);
        let summary_message = if declared && run_incomplete.len() == 1 {
            "relational assertion evaluation has violations declared inconclusive by the policy"
        } else if declared {
            "relational assertion evaluation has declared inconclusive violations and other incomplete evidence"
        } else if run_incomplete.contains(&PolicyIncompleteReason::MayProofIncomplete) {
            "relational assertion evaluation could not establish or represent a may-dependent verdict"
        } else if only_withheld_may {
            "relational assertion evaluation withheld verdicts backed only by may evidence under the policy's on-unknown verdict"
        } else {
            "relational assertion evaluation could not observe a complete row set"
        };
        retain_incomplete_summary_diagnostic(
            &mut diagnostics,
            &mut diagnostics_truncated,
            budget.max_diagnostics(),
            &upstream_causes,
            &run_incomplete,
            PolicyDiagnostic::new_bounded(
                PolicyDiagnosticCode::EvaluationFailure,
                PolicyDiagnosticSeverity::Warning,
                PolicyDiagnosticImpact::RunIncomplete,
                summary_message,
            ),
        );
        // One diagnostic per blocked verdict, so a reader sees which
        // assertion could not conclude and why, not only that something
        // could not. Every obligation states at least one reason, so this
        // list is non-empty exactly when the run is inconclusive, which is
        // the completion a `RunIncomplete` diagnostic requires.
        retain_relational_obligation_diagnostics(
            &mut diagnostics,
            &mut diagnostics_truncated,
            budget.max_diagnostics(),
            &evaluation,
            unknown_verdict,
        );
        super::completion_with_query_sites(run_incomplete, scope, query_gap_sites)
    };
    if diagnostics_truncated {
        completion.reflect_truncated_diagnostics(&diagnostics);
    }

    let metadata = &policy.definition().metadata;
    let (message, classification) = match assertion_presentation(policy) {
        Ok(presentation) => presentation,
        Err(message) => {
            return preserving_diagnostic_summary(
                failed_policy_run(policy, PolicyAnalysisType::Assertion, message, budget),
                &diagnostics.omitted_summary(),
            );
        }
    };
    let severity = finding_severity(&metadata.severity, None);

    let row_location = |row: &RelationalViolationRow| -> Option<PolicySourceLocation> {
        let index = *binding_index_by_name.get(&row.binding)?;
        let rows = &executed[index];
        let item = rows.items.get(row.row)?;
        let evidence = rows.evidence.get(row.row)?;
        let path = WorkspaceRelativePath::new(evidence.rel_path.as_ref()).ok()?;
        match (evidence.byte_span.as_ref(), item.range) {
            (Some(byte_span), Some(range)) => policy_span_location(path, byte_span, range).ok(),
            _ => Some(PolicySourceLocation::artifact(path)),
        }
    };
    // An effect row is a derivation rather than a position: the chain that
    // reaches the declared effect is its whole content, so a `why` answer that
    // published only its location could not name what the effect policy is
    // about (issue 3207). Every field below is read from the row's own declared
    // field surface, the same way the conflict endpoints below are.
    let row_effect_derivation = |row: &RelationalViolationRow| -> Option<EffectDerivationEvidence> {
        let index = *binding_index_by_name.get(&row.binding)?;
        let item = executed[index].items.get(row.row)?;
        if item.domain != DetailedCodeQueryDomain::ProcedureEffect {
            return None;
        }
        EffectDerivationEvidence::try_new(
            row_text(item, "effect_id")?,
            row_text(item, "classification")?,
            row_text(item, "derivation")?,
            row_text(item, "certainty").map(str::to_owned),
            row_text(item, "timing").map(str::to_owned),
            row_text(item, "execution_timing").map(str::to_owned),
            row_number(item, "depth"),
            row_text(item, "coverage")?,
            row_text(item, "witness_chain").map(str::to_owned),
            row_number(item, "witness_steps").unwrap_or(0),
            row_boolean(item, "witness_truncated").unwrap_or(false),
        )
        .ok()
    };
    let row_also_fails_at_locations =
        |row: &RelationalViolationRow| -> Option<Vec<PolicySourceLocation>> {
            let index = *binding_index_by_name.get(&row.binding)?;
            let item = executed[index].items.get(row.row)?;
            if item.domain != DetailedCodeQueryDomain::AbsentMemberFinding {
                return Some(Vec::new());
            }
            let Some(UnitRowItemTerminal::AbsentMemberFinding { also_fails_at }) = &item.terminal
            else {
                return None;
            };
            also_fails_at
                .iter()
                .map(|location| {
                    let path = WorkspaceRelativePath::new(location.path.as_ref()).ok()?;
                    PolicySourceLocation::span_from_coordinates(
                        path,
                        location.start_byte,
                        location.end_byte,
                        u64::try_from(location.range.start_line).ok()?,
                        u64::try_from(location.range.start_column).ok()?,
                        u64::try_from(location.range.end_line).ok()?,
                        u64::try_from(location.range.end_column).ok()?,
                    )
                    .ok()
                })
                .collect()
        };

    let Some(subjects) =
        relational_anchor_subjects(&evaluation.violations, binding_index_by_name, executed)
    else {
        return failed_policy_run_with_reason(
            policy,
            PolicyAnalysisType::Assertion,
            Vec::new(),
            PolicyFailureReason::InternalInvariant,
            "a violated relational group key names an identity no contributing row carries",
            work,
            budget,
            hint,
        );
    };
    let mut findings = Vec::new();
    for (violation, subject) in std::mem::take(&mut evaluation.violations)
        .into_iter()
        .zip(&subjects)
    {
        let assertion = plan
            .assertions
            .iter()
            .find(|assertion| assertion.id == violation.assertion)
            .expect("a violation always references an assertion of its own plan");
        let Some(primary_row) = violation
            .representatives
            .first()
            .and_then(|tuple| tuple.first())
        else {
            return preserving_diagnostic_summary(
                failed_policy_run_with_reason(
                    policy,
                    PolicyAnalysisType::Assertion,
                    findings,
                    PolicyFailureReason::InternalInvariant,
                    "a violated relational group retained no contributing row",
                    work,
                    budget,
                    hint,
                ),
                &diagnostics.omitted_summary(),
            );
        };
        let Some(primary_location) = row_location(primary_row) else {
            return preserving_diagnostic_summary(
                failed_policy_run_with_reason(
                    policy,
                    PolicyAnalysisType::Assertion,
                    findings,
                    PolicyFailureReason::InternalInvariant,
                    "a relational violation row could not be projected into a source location",
                    work,
                    budget,
                    hint,
                ),
                &diagnostics.omitted_summary(),
            );
        };
        let key_text = render_relational_key(&violation.key);

        let mut related = Vec::new();
        let mut related_truncated = false;
        let mut omitted_related = 0_u64;
        let mut effect_derivations = Vec::new();
        let mut omitted_effect_derivations = 0_u64;
        for (tuple_index, tuple) in violation.representatives.iter().enumerate() {
            for (row_index, row) in tuple.iter().enumerate() {
                if let Some(derivation) = row_effect_derivation(row) {
                    if effect_derivations.len() < MAX_RETAINED_EFFECT_DERIVATIONS {
                        effect_derivations.push(derivation);
                    } else {
                        omitted_effect_derivations = omitted_effect_derivations.saturating_add(1);
                    }
                }
                let relationship = if tuple_index == 0 && row_index == 0 {
                    PolicyLocationRelationship::Subject
                } else {
                    PolicyLocationRelationship::Evidence
                };
                if related.len() == budget.max_related_locations_per_finding() {
                    related_truncated = true;
                    omitted_related = omitted_related.saturating_add(1);
                    continue;
                }
                let Some(location) = row_location(row) else {
                    return preserving_diagnostic_summary(
                        failed_policy_run_with_reason(
                            policy,
                            PolicyAnalysisType::Assertion,
                            findings,
                            PolicyFailureReason::InternalInvariant,
                            "a relational violation row could not be projected into a source location",
                            work,
                            budget,
                            hint,
                        ),
                        &diagnostics.omitted_summary(),
                    );
                };
                let Ok(entry) = RelatedPolicyLocation::try_new(relationship, location, Vec::new())
                else {
                    return preserving_diagnostic_summary(
                        failed_policy_run_with_reason(
                            policy,
                            PolicyAnalysisType::Assertion,
                            findings,
                            PolicyFailureReason::InternalInvariant,
                            "an evidence row could not be projected into a related policy location",
                            work,
                            budget,
                            hint,
                        ),
                        &diagnostics.omitted_summary(),
                    );
                };
                related.push(entry);
                let Some(additional_locations) = row_also_fails_at_locations(row) else {
                    return preserving_diagnostic_summary(
                        failed_policy_run_with_reason(
                            policy,
                            PolicyAnalysisType::Assertion,
                            findings,
                            PolicyFailureReason::InternalInvariant,
                            "an absent-member row could not project its masked access locations",
                            work,
                            budget,
                            hint,
                        ),
                        &diagnostics.omitted_summary(),
                    );
                };
                for location in additional_locations {
                    if related.iter().any(|entry| entry.location() == &location) {
                        continue;
                    }
                    if related.len() == budget.max_related_locations_per_finding() {
                        related_truncated = true;
                        omitted_related = omitted_related.saturating_add(1);
                        continue;
                    }
                    let Ok(entry) = RelatedPolicyLocation::try_new(
                        PolicyLocationRelationship::AlsoFailsAt,
                        location,
                        Vec::new(),
                    ) else {
                        return preserving_diagnostic_summary(
                            failed_policy_run_with_reason(
                                policy,
                                PolicyAnalysisType::Assertion,
                                findings,
                                PolicyFailureReason::InternalInvariant,
                                "a masked absent-member access could not be retained as related evidence",
                                work,
                                budget,
                                hint,
                            ),
                            &diagnostics.omitted_summary(),
                        );
                    };
                    related.push(entry);
                }
            }
        }

        let Ok(anchor_path) = WorkspaceRelativePath::new(primary_location.path()) else {
            return preserving_diagnostic_summary(
                failed_policy_run_with_reason(
                    policy,
                    PolicyAnalysisType::Assertion,
                    findings,
                    PolicyFailureReason::InternalInvariant,
                    "a relational violation location has no workspace-relative path",
                    work,
                    budget,
                    hint,
                ),
                &diagnostics.omitted_summary(),
            );
        };
        let finding_capabilities = if presence_only {
            option_iii_capabilities
                .entry(anchor_path.clone())
                .or_insert_with(|| {
                    let language = match analyzer {
                        Some(analyzer) => {
                            let file =
                                ProjectFile::new(analyzer.project().root(), anchor_path.as_path());
                            resident_file_language(analyzer, &file)
                        }
                        None => {
                            let binding = binding_index_by_name[&primary_row.binding];
                            let item = &executed[binding].items[primary_row.row];
                            row_text(item, "language")
                                .and_then(Language::from_config_label)
                                .filter(|&language| language != Language::None)
                        }
                    };
                    let family = language.and_then(DiagnosticLanguageFamily::of_language);
                    let family_diagnostics = family
                        .and_then(|family| option_iii_by_family.get(&family))
                        .into_iter()
                        .flatten();
                    let file_diagnostics = option_iii_by_file
                        .get(anchor_path.as_str())
                        .into_iter()
                        .flatten();
                    assertion_capabilities(
                        option_iii_global
                            .iter()
                            .chain(family_diagnostics)
                            .chain(file_diagnostics)
                            .copied()
                            .filter(|diagnostic| {
                                diagnostic
                                    .origin_paths()
                                    .matches_finding(anchor_path.as_str(), language)
                            }),
                    )
                })
                .clone()
        } else {
            let mut finding_capabilities = capability.clone();
            if let Some(own_file) = capabilities_by_file.get(&anchor_path) {
                finding_capabilities.extend(own_file.iter().cloned());
                finding_capabilities.sort();
                finding_capabilities.dedup();
            }
            finding_capabilities
        };
        let anchor = super::super::finding_identity::AssertionFindingAnchor::new(
            anchor_path,
            subject,
            assertion.id.as_str(),
        );
        let expectation = format!(
            "({} {})",
            assertion.cardinality.label(),
            assertion.cardinality.count()
        );
        let observed = if violation.is_lower_bound {
            format!(
                "aggregate `{}.{}` over group key `{key_text}` >= {} (definite lower bound; additional may rows withheld)",
                assertion.group, assertion.aggregate, violation.actual
            )
        } else {
            format!(
                "aggregate `{}.{}` over group key `{key_text}` = {}",
                assertion.group, assertion.aggregate, violation.actual
            )
        };
        let Ok(evidence) = super::super::finding::AssertionFindingEvidence::try_new(
            anchor,
            "relational",
            "row",
            violation.group.as_str(),
            expectation,
            Some(observed),
            violation.actual,
            finding_capabilities,
            effect_derivations,
            omitted_effect_derivations,
        ) else {
            return preserving_diagnostic_summary(
                failed_policy_run_with_reason(
                    policy,
                    PolicyAnalysisType::Assertion,
                    findings,
                    PolicyFailureReason::InternalInvariant,
                    "a violated assertion could not be projected into validated policy evidence",
                    work,
                    budget,
                    hint,
                ),
                &diagnostics.omitted_summary(),
            );
        };

        let certainty = violation.certainty;
        assert!(
            unknown_verdict == super::super::definition::UnknownVerdict::TreatMayAsFinding
                || certainty == FindingCertainty::Definite,
            "relational assertion projected non-definite violation under (on-unknown :verdict {})",
            unknown_verdict.label()
        );
        let mut incomplete = Vec::new();
        if related_truncated {
            incomplete.push(FindingIncompleteReason::RelatedLocationsTruncated);
        }
        if matches!(certainty, FindingCertainty::Possible { .. }) {
            incomplete.push(FindingIncompleteReason::ProofPartial);
        }
        let completeness = if incomplete.is_empty() {
            FindingCompleteness::Complete
        } else {
            FindingCompleteness::partial(incomplete)
                .expect("typed finding-incomplete reasons are canonical")
        };
        let proof = match &certainty {
            FindingCertainty::Definite => ProofMetadata::try_new(
                ProofState::Proven,
                vec![ProofReason::DirectStructuralMatch],
                Vec::new(),
            ),
            FindingCertainty::Possible { .. } => ProofMetadata::try_new(
                ProofState::Unproven,
                vec![ProofReason::AnalyzerEvidence {
                    code: "explicit-may-row".to_string(),
                }],
                Vec::new(),
            ),
        }
        .expect("relational row evidence has canonical proof metadata");
        let finding = PolicyFinding::try_new_shedding_detail(
            metadata.id.clone(),
            policy.semantic_hash(),
            severity,
            message.clone(),
            classification.clone(),
            certainty,
            completeness,
            primary_location,
            related,
            related_truncated,
            omitted_related,
            PolicyFindingEvidence::Assertion { evidence },
            false,
            0,
            None,
            None,
            proof,
            Vec::new(),
            false,
            0,
            budget,
        );
        match finding {
            Ok((finding, detail_omitted)) => {
                if detail_omitted {
                    completion.mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
                    diagnostics.record_typed_cause(
                        &PolicyDiagnosticCode::ReportRetentionBudget,
                        PolicyDiagnosticImpact::RunIncomplete,
                        crate::finding::PolicyDiagnosticExecutionCause::DetailRetention,
                    );
                }
                findings.push(finding);
            }
            Err(_) => {
                return preserving_diagnostic_summary(
                    failed_policy_run_with_reason(
                        policy,
                        PolicyAnalysisType::Assertion,
                        findings,
                        PolicyFailureReason::InternalInvariant,
                        "a validated assertion violation could not be retained as a finding",
                        work,
                        budget,
                        hint,
                    ),
                    &diagnostics.omitted_summary(),
                );
            }
        }
    }

    let mut work = relational_work_report(total_work, evaluation.work, findings.len(), 0)
        .with_budget_refusals(&adapted.budget_refusals);
    if evaluation.memory_budget_refused {
        work.record_budget_refusal("query/pipeline_bytes");
    }
    if diagnostics.causes().iter().any(|cause| {
        cause.execution_cause() == crate::finding::PolicyDiagnosticExecutionCause::DetailRetention
    }) {
        work.record_budget_refusal("policy/retained_report_bytes");
    }
    if adapted.result_limit_reached {
        work.record_budget_refusal("query/pipeline_rows");
    }
    if adapted.adaptation_failed {
        completion = PolicyRunCompletion::failed(vec![PolicyFailureReason::InternalInvariant])
            .expect("one typed failure reason");
        diagnostics.retain_failed_run_diagnostics();
        if retain_adaptation_failure(
            &mut diagnostics,
            budget.max_diagnostics(),
            adapted
                .failure_detail
                .as_deref()
                .expect("adapter failure has detail"),
        ) {
            diagnostics_truncated = true;
            work.record_budget_refusal("policy/diagnostics");
        }
    }
    let mut run = finish_assembled_run(
        policy,
        PolicyAnalysisType::Assertion,
        completion,
        findings,
        diagnostics,
        diagnostics_truncated,
        work,
        "relational assertion evaluation produced an invalid policy run",
        budget,
        hint,
    )?;
    attach_relational_obligations(&mut run, &evaluation, plan, budget);
    Ok(run)
}

/// One text scalar of a projected row, by the field name its domain declares.
///
/// `None` for a field the domain does not declare and for one whose declared
/// type is not textual, which are both reader errors rather than row states;
/// every caller here reads a field its own domain declares as required.
fn row_text<'a>(item: &'a UnitRowItem, field: &str) -> Option<&'a str> {
    match item.field(field).ok()?? {
        CodeQueryRowScalarRef::StableId(value)
        | CodeQueryRowScalarRef::String(value)
        | CodeQueryRowScalarRef::ConstrainedEnum(value)
        | CodeQueryRowScalarRef::DeclarationIdentity(value) => Some(value),
        CodeQueryRowScalarRef::StringList(_)
        | CodeQueryRowScalarRef::IntegerList(_)
        | CodeQueryRowScalarRef::Integer(_)
        | CodeQueryRowScalarRef::Boolean(_)
        | CodeQueryRowScalarRef::SiteValue(_) => None,
    }
}

/// One boolean scalar of a projected row, read like [`row_text`].
fn row_boolean(item: &UnitRowItem, field: &str) -> Option<bool> {
    match item.field(field).ok()?? {
        CodeQueryRowScalarRef::Boolean(value) => Some(value),
        CodeQueryRowScalarRef::Integer(_)
        | CodeQueryRowScalarRef::StringList(_)
        | CodeQueryRowScalarRef::IntegerList(_)
        | CodeQueryRowScalarRef::StableId(_)
        | CodeQueryRowScalarRef::String(_)
        | CodeQueryRowScalarRef::ConstrainedEnum(_)
        | CodeQueryRowScalarRef::DeclarationIdentity(_)
        | CodeQueryRowScalarRef::SiteValue(_) => None,
    }
}

/// One integer scalar of a projected row, read like [`row_text`].
fn row_number(item: &UnitRowItem, field: &str) -> Option<u64> {
    match item.field(field).ok()?? {
        CodeQueryRowScalarRef::Integer(value) => Some(value),
        CodeQueryRowScalarRef::StableId(_)
        | CodeQueryRowScalarRef::StringList(_)
        | CodeQueryRowScalarRef::IntegerList(_)
        | CodeQueryRowScalarRef::String(_)
        | CodeQueryRowScalarRef::ConstrainedEnum(_)
        | CodeQueryRowScalarRef::DeclarationIdentity(_)
        | CodeQueryRowScalarRef::Boolean(_)
        | CodeQueryRowScalarRef::SiteValue(_) => None,
    }
}

/// Publish every unmet obligation as structured report data beside the
/// diagnostics that already name it.
///
/// The diagnostics are the human-visible summary channel and stay exactly as
/// they were; this list is what an agent reads. Both are built from the same
/// evaluation in the same order, so they can never disagree about which
/// verdict was blocked.
///
/// Nothing here can make a run more trustworthy: obligations are attached only
/// to an `Inconclusive` run, and a run whose assembly degraded to `Failed`
/// published no verdict at all, so it carries none. The retained-bytes bound
/// is respected by dropping obligations from the end of the deterministic
/// order and recording the loss in the truncation pair.
fn attach_relational_obligations(
    run: &mut PolicyRun,
    evaluation: &super::super::assertion_policy::RelationalAssertionEvaluation,
    plan: &super::super::definition::RelationalAssertionPlan,
    budget: &PolicyBudget,
) {
    use super::super::finding::{PolicyCoveragePartition, PolicyObligation};

    if !matches!(run.completion(), PolicyRunCompletion::Inconclusive { .. }) {
        return;
    }
    let mut obligations = Vec::new();
    let mut truncated = evaluation.obligations_truncated;
    let mut omitted = evaluation.omitted_obligations_lower_bound;
    for obligation in &evaluation.unmet_obligations {
        if obligations.len() >= budget.max_obligations_per_run() {
            truncated = true;
            omitted = omitted.saturating_add(1);
            continue;
        }
        let key = render_relational_key(&obligation.key);
        let declared_reason = plan
            .assertions
            .iter()
            .find(|assertion| assertion.id == obligation.assertion)
            .and_then(|assertion| assertion.declared_inconclusive.as_deref());
        let projected = PolicyObligation::try_new(
            obligation.assertion.as_str(),
            policy_obligation_kind(obligation.kind),
            obligation.group.as_str(),
            (!obligation.key.is_empty()).then_some(key.as_str()),
            obligation
                .partition
                .roots()
                .iter()
                .map(|root| PolicyCoveragePartition::new(root.family.label(), root.root.as_ref()))
                .collect(),
            obligation.partition.truncated(),
            obligation.reasons.clone(),
            if obligation.declared_certainty.is_some() {
                declared_reason
            } else {
                None
            },
            obligation.declared_certainty,
        );
        match projected {
            Ok(projected) => obligations.push(projected),
            Err(_) => {
                truncated = true;
                omitted = omitted.saturating_add(1);
            }
        }
    }
    // `omitted > 0` without `truncated` is unrepresentable, and so is the
    // reverse; the evaluation's own pair already agrees, and every increment
    // above sets both.
    if truncated && omitted == 0 {
        omitted = 1;
    }
    loop {
        if run
            .set_obligations(&obligations, truncated, omitted, budget)
            .is_ok()
        {
            return;
        }
        if obligations.pop().is_none() {
            return;
        }
        truncated = true;
        omitted = omitted.saturating_add(1);
    }
}

/// The report's published spelling of one evaluator obligation kind.
const fn policy_obligation_kind(
    kind: super::super::relational::RelationalObligationKind,
) -> super::super::finding::PolicyObligationKind {
    use super::super::finding::PolicyObligationKind;
    use super::super::relational::RelationalObligationKind;
    match kind {
        RelationalObligationKind::AbsenceRequiresExhaustiveCoverage => {
            PolicyObligationKind::AbsenceRequiresExhaustiveCoverage
        }
        RelationalObligationKind::VerdictRequiresWitnessedRows => {
            PolicyObligationKind::VerdictRequiresWitnessedRows
        }
        RelationalObligationKind::DeclaredInconclusive => {
            PolicyObligationKind::DeclaredInconclusive
        }
        RelationalObligationKind::MayProofIncomplete => PolicyObligationKind::MayProofIncomplete,
    }
}

/// One advisory note per assertion whose group relation held no group at all.
///
/// The verdict is clean and the run is complete: an assertion over no group
/// cannot be violated, and reading that as an incompleteness would make an
/// honest negative unusable. What the report must not do is let a reader
/// mistake the vacuous verdict for a proven one, so the note names the
/// assertion and its group. `PolicyDiagnostic::empty_selection` carries the
/// code, severity and impact so this and the taint evaluator cannot drift.
fn retain_vacuous_assertion_diagnostics(
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    max_diagnostics: usize,
    policy_id: &PolicyId,
    evaluation: &super::super::assertion_policy::RelationalAssertionEvaluation,
) {
    for vacuous in &evaluation.vacuous_assertions {
        diagnostics.record_typed_cause(
            &PolicyDiagnosticCode::EmptySelection,
            PolicyDiagnosticImpact::Advisory,
            crate::finding::PolicyDiagnosticExecutionCause::Known(None),
        );
        if diagnostics.len() >= max_diagnostics {
            diagnostics.record_omitted_severity(PolicyDiagnosticSeverity::Note);
            *diagnostics_truncated = true;
            return;
        }
        match PolicyDiagnostic::empty_selection(format!(
            "assertion policy `{}` observed no group for relational assertion `{}` group `{}`: \
             its selection matched no row in the scanned workspace, so this run reports zero \
             findings vacuously rather than proving the asserted condition holds",
            policy_id.as_str(),
            vacuous.assertion,
            vacuous.group,
        )) {
            Ok(diagnostic) => diagnostics.push_recorded(diagnostic),
            Err(_) => {
                diagnostics.record_omitted_severity(PolicyDiagnosticSeverity::Note);
                *diagnostics_truncated = true;
            }
        }
    }
}

fn retain_relational_obligation_diagnostics(
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    max_diagnostics: usize,
    evaluation: &super::super::assertion_policy::RelationalAssertionEvaluation,
    unknown_verdict: super::super::definition::UnknownVerdict,
) {
    if evaluation.obligations_truncated {
        // The run summary already recorded the complete evaluator cause inventory.
        diagnostics.record_omitted_severity(PolicyDiagnosticSeverity::Warning);
        *diagnostics_truncated = true;
    }
    let upstream = diagnostics.causes().clone();
    for obligation in &evaluation.unmet_obligations {
        // The reasons are already canonical and sorted on the obligation, and
        // their serialized spelling is the same one the report publishes.
        let reasons = obligation
            .reasons
            .iter()
            .map(|reason| match serde_json::to_value(reason) {
                Ok(serde_json::Value::String(label)) => label,
                _ => format!("{reason:?}"),
            })
            .collect::<Vec<_>>()
            .join(", ");
        let key = render_relational_key(&obligation.key);
        let scope = if obligation.key.is_empty() {
            format!("group `{}`", obligation.group)
        } else {
            format!("group `{}` key `{key}`", obligation.group)
        };
        // The partition is what makes an analysis-backed obligation actionable:
        // the reasons say a solve did not finish, and this says which one.
        let partition = render_coverage_partition(&obligation.partition);
        let message = if let Some(cause) = obligation.may_cause_description() {
            format!(
                "relational assertion `{}` published no verdict for {scope}{partition}: {cause}",
                obligation.assertion
            )
        } else if obligation.withheld_may_evidence {
            let verdict = unknown_verdict.label();
            brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "relational assertion `{}` withheld its verdict for {scope}{partition} because the evidence is only may under (on-unknown :verdict {verdict}): {} ({reasons})",
                    obligation.assertion,
                    obligation.kind.label()
                ),
                format_args!(
                    "relational assertion `{}` withheld its verdict for {scope}{partition} because the evidence is only may under (on-unknown :verdict {verdict}): {}",
                    obligation.assertion,
                    obligation.kind.label()
                ),
                obligation.reasons.iter(),
            )
            .into_string()
        } else {
            brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "relational assertion `{}` published no verdict for {scope}{partition}: {} ({reasons})",
                    obligation.assertion,
                    obligation.kind.label()
                ),
                format_args!(
                    "relational assertion `{}` published no verdict for {scope}{partition}: {}",
                    obligation.assertion,
                    obligation.kind.label()
                ),
                obligation.reasons.iter(),
            )
            .into_string()
        };
        let diagnostic = PolicyDiagnostic::try_new_in_family(
            PolicyDiagnosticCode::EvaluationFailure,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
            format!("relational_obligation/{}", obligation.kind.label()),
            crate::finding::bounded_report_prose(message),
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .expect("relational obligation prose is bounded");
        retain_incomplete_summary_diagnostic(
            diagnostics,
            diagnostics_truncated,
            max_diagnostics,
            &upstream,
            &obligation.reasons,
            diagnostic,
        );
    }
}

/// Render the analysis partitions an obligation is about, as the phrase that
/// follows the blocked group in a diagnostic message.
///
/// Empty for a query-scope partition: the row set itself was short, which the
/// reasons already state, and naming "the whole query" adds nothing.
fn render_coverage_partition(partition: &super::super::relational::CoveragePartition) -> String {
    if partition.roots().is_empty() {
        return if partition.truncated() {
            " in analysis partitions the report could not retain".to_string()
        } else {
            String::new()
        };
    }
    let named = partition
        .roots()
        .iter()
        .map(|root| format!("{} `{}`", root.family.label(), root.root))
        .collect::<Vec<_>>()
        .join(", ");
    let suffix = if partition.truncated() { ", ..." } else { "" };
    format!(" in analysis partition {named}{suffix}")
}

/// Render one group key as a human-readable correlation string for the
/// finding's observed text. It is presentation only: a `StableId` component
/// can be a lever-scoped semantic wire id, so the finding identity uses
/// [`relational_anchor_subjects`] instead. Component positions have stable
/// types; distinguishing identical text across different types is out of scope.
fn render_relational_key(key: &[Option<super::super::assertion_policy::RowScalar>]) -> String {
    key.iter()
        .map(|scalar| {
            let value = render_relational_scalar(scalar);
            if scalar.is_none() {
                return value;
            }
            if value == "<null>" {
                return r"\<null>".to_string();
            }
            let mut escaped = String::with_capacity(value.len());
            for character in value.chars() {
                if matches!(character, '\\' | '|') {
                    escaped.push('\\');
                }
                escaped.push(character);
            }
            escaped
        })
        .collect::<Vec<_>>()
        .join("|")
}

fn render_relational_scalar(scalar: &Option<super::super::assertion_policy::RowScalar>) -> String {
    use super::super::assertion_policy::RowScalar;
    match scalar {
        None => "<null>".to_string(),
        Some(RowScalar::StableId(value))
        | Some(RowScalar::String(value))
        | Some(RowScalar::ConstrainedEnum(value))
        | Some(RowScalar::DeclarationIdentity(value)) => value.clone(),
        Some(RowScalar::Integer(value)) => value.to_string(),
        Some(RowScalar::Boolean(value)) => value.to_string(),
        Some(RowScalar::StringList(values)) => format!("{values:?}"),
        Some(RowScalar::IntegerList(values)) => format!("{values:?}"),
        Some(RowScalar::SiteValue(value)) => format!("{value:?}"),
    }
}

fn hash_anchor_owner_and_slice(
    hasher: &mut Sha256,
    owner: Option<&CodeQueryStableOwnerCandidate>,
    slice: Option<[u8; 32]>,
) {
    match owner {
        Some(CodeQueryStableOwnerCandidate::Declaration { namespace, id }) => {
            update_hash(hasher, b"declaration");
            update_hash(hasher, namespace.as_bytes());
            update_hash(hasher, id.as_bytes());
        }
        Some(CodeQueryStableOwnerCandidate::Derived {
            namespace,
            derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
            semantic_key,
        }) => {
            update_hash(hasher, b"canonical-ast");
            update_hash(hasher, namespace.as_bytes());
            update_hash(hasher, semantic_key.as_bytes());
        }
        _ => update_hash(hasher, b"file"),
    }
    match slice {
        Some(slice) => {
            update_hash(hasher, b"source-slice");
            update_hash(hasher, &slice);
        }
        None => update_hash(hasher, b"no-source-slice"),
    }
}

/// Incremental coordinates for fact starts, including a safe reset if a
/// provider supplies a backward arena offset.
struct CaptureCoordinateCursor<'a> {
    source: &'a str,
    line_starts: &'a [usize],
    cursor: brokk_bifrost_core::text_utils::LineColumnCursor<'a>,
    previous_start: usize,
}

impl<'a> CaptureCoordinateCursor<'a> {
    fn new(source: &'a str, line_starts: &'a [usize]) -> Self {
        Self {
            source,
            line_starts,
            cursor: brokk_bifrost_core::text_utils::LineColumnCursor::new(source, line_starts),
            previous_start: 0,
        }
    }

    fn position(&mut self, start: usize) -> (usize, usize) {
        if start < self.previous_start {
            self.cursor = brokk_bifrost_core::text_utils::LineColumnCursor::new(
                self.source,
                self.line_starts,
            );
        }
        self.previous_start = start;
        self.cursor.position(start)
    }
}

/// Capture nodes recovered once per file, before evaluating any verdict.
/// The capture range supplies an exact start-coordinate filter; only matching
/// arena nodes need the content-scoped AST hash used to confirm identity.
type RankedCaptureAnchor = ([u8; 32], u64, String);

struct CaptureAnchorRecovery {
    by_name: HashMap<String, Option<Vec<RankedCaptureAnchor>>>,
}

impl CaptureAnchorRecovery {
    fn new(
        context: &PolicyEvaluationContext<'_>,
        file: &ProjectFile,
        subjects: &[&AssertionSubject],
        spec: &AssertionPolicySpec,
    ) -> Result<Self, ()> {
        use brokk_bifrost_analysis::analyzer::structural::{
            identity::canonical_ast_key_with_visit, occurrence_rows::ast_id,
        };
        use brokk_bifrost_core::cancellation::optional_is_cancelled;
        if optional_is_cancelled(context.cancellation) {
            return Err(());
        }
        let names: HashSet<&str> = spec
            .asserts
            .iter()
            .filter_map(|assertion| match assertion {
                PolicyAssert::RewriteTermination(assertion) => assertion.scope.as_deref(),
                _ => assertion.at(),
            })
            .collect();
        let mut ids_by_name: HashMap<String, HashSet<String>> = names
            .iter()
            .map(|name| ((*name).to_owned(), HashSet::new()))
            .collect();
        let mut coordinates: HashSet<(usize, usize)> = HashSet::new();
        for subject in subjects {
            if optional_is_cancelled(context.cancellation) {
                return Err(());
            }
            for &name in &names {
                for capture in subject.captures.get(name).into_iter().flatten() {
                    if let Some(id) = &capture.ast_id {
                        ids_by_name
                            .get_mut(name)
                            .expect("selected capture name")
                            .insert(id.clone());
                        if let Some(range) = capture.range {
                            coordinates.insert((range.start_line, range.start_column));
                        }
                    }
                }
            }
        }
        let lines: HashSet<usize> = coordinates.iter().map(|(line, _)| *line).collect();
        let mut needed: HashSet<String> = ids_by_name
            .values()
            .flat_map(|ids| ids.iter().cloned())
            .collect();
        let mut recovered = HashMap::new();
        if !needed.is_empty()
            && let Some(facts) = context
                .analyzer
                .structural_fact_providers()
                .into_iter()
                .find_map(|provider| provider.structural_facts(file))
        {
            let language = brokk_bifrost_analysis::analyzer::common::language_for_file(file);
            let mut cursor = CaptureCoordinateCursor::new(facts.source(), facts.line_starts());
            for (index, node) in facts.nodes().iter().enumerate() {
                if optional_is_cancelled(context.cancellation) {
                    return Err(());
                }
                let start = node.range.start_byte;
                if !lines.contains(&facts.line_of_byte(start)) {
                    continue;
                }
                if !coordinates.contains(&cursor.position(start)) {
                    continue;
                }
                let Ok(index) = u32::try_from(index) else {
                    break;
                };
                let id = ast_id(facts.source_identity(), index);
                if !needed.remove(&id) {
                    continue;
                }
                let Some(source) = facts
                    .source()
                    .as_bytes()
                    .get(node.range.start_byte..node.range.end_byte)
                else {
                    continue;
                };
                let slice: [u8; 32] = Sha256::digest(source).into();
                if optional_is_cancelled(context.cancellation) {
                    return Err(());
                }
                let owner =
                    canonical_ast_key_with_visit(&facts, index, |_| true).map(|semantic_key| {
                        CodeQueryStableOwnerCandidate::Derived {
                            namespace: language.config_label().to_string(),
                            derivation: CodeQueryStableOwnerDerivation::CanonicalAstIdentity,
                            semantic_key,
                        }
                    });
                if optional_is_cancelled(context.cancellation) {
                    return Err(());
                }
                let mut basis = Sha256::new();
                hash_anchor_owner_and_slice(&mut basis, owner.as_ref(), Some(slice));
                recovered.insert(
                    id.clone(),
                    (
                        <[u8; 32]>::from(basis.finalize()),
                        node.range.start_byte,
                        node.range.end_byte,
                        id,
                    ),
                );
                if needed.is_empty() {
                    break;
                }
            }
        }
        let by_name = ids_by_name
            .into_iter()
            .map(|(name, ids)| {
                let nodes = ids
                    .iter()
                    .map(|id| recovered.get(id).cloned())
                    .collect::<Option<Vec<_>>>()
                    .and_then(|mut nodes| {
                        nodes.sort();
                        let mut previous = None;
                        let mut ordinal = 0_u64;
                        let mut ranked = Vec::with_capacity(nodes.len());
                        for (basis, _, _, id) in nodes {
                            if previous == Some(basis) {
                                ordinal = ordinal.checked_add(1)?;
                            } else {
                                ordinal = 0;
                            }
                            previous = Some(basis);
                            ranked.push((basis, ordinal, id));
                        }
                        Some(ranked)
                    });
                (name, nodes)
            })
            .collect();
        if optional_is_cancelled(context.cancellation) {
            return Err(());
        }
        Ok(Self { by_name })
    }

    fn subjects(
        &self,
        capture_name: &str,
        path: &str,
        assert_id: &str,
    ) -> Option<HashMap<String, String>> {
        let nodes = self.by_name.get(capture_name)?.as_ref()?;
        let mut result = HashMap::new();
        for (basis, ordinal, id) in nodes {
            let mut digest = Sha256::new();
            update_hash(&mut digest, b"bifrost-policy-capture-assertion-subject/v1");
            update_hash(&mut digest, path.as_bytes());
            update_hash(&mut digest, basis);
            update_hash(&mut digest, &ordinal.to_be_bytes());
            update_hash(&mut digest, assert_id.as_bytes());
            result.insert(
                id.clone(),
                brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                    &digest.finalize().into(),
                ),
            );
        }
        Some(result)
    }
}

const RELATIONAL_SUBJECT_DOMAIN: &[u8] = b"bifrost-policy-relational-assertion-subject/v1";

/// The anchor subject of each violated group, in violation order, or `None`
/// when a group key names an identity no contributing row carries.
///
/// A group key can hold `StableId` row fields, and many of those are semantic
/// wire ids: digests scoped by the adapter fingerprint and the semantic IR
/// version, which a cache-identity lever token rotates without any change to
/// the analyzed code. A finding id must survive that rotation, because users
/// store it in baselines and suppressions (#12029). So the subject never
/// hashes a `StableId` value. Each such key component is replaced by what it
/// names in the source: the first-tuple row that carries the value, by its
/// binding, domain, role, owning declaration and selected source bytes.
/// Every other key component is a value the rows state and is hashed as it
/// is.
///
/// The subject is also position-free: no byte span or line enters it, so
/// lines inserted above the declaration, or an edit to another declaration,
/// leave it unchanged. Groups that share a basis, for example two copies of
/// the same call text in one function, are told apart by an ordinal. The
/// basis already names the owning declaration, so the ordinal counts only
/// equal groups within it, in their relative source order there. It is not
/// assigned in violation order: violations are sorted by the raw key, which
/// is exactly the lever-scoped order this avoids.
///
/// A `StableId` component that is the own identity of a statement-reachability
/// row (#16432) also names that row's `source_occurrence` when it is above 0:
/// the number of earlier byte-identical statements in its file, counted by the
/// producer before anything is withheld. A positive occurrence joins the
/// basis, so a finding with an earlier identical statement gets an id that the
/// old rank-only recipe never produced, and an old suppression or baseline for
/// that finding is orphaned instead of applying to another statement. An
/// occurrence of 0 adds nothing: a statement without an earlier identical
/// statement keeps its id. The ordinal below is unchanged; it ranks groups that
/// still share a basis, such as two identical call sites in one statement. A
/// component that only names a statement through a representative row, such as
/// the procedure id, takes no occurrence.
fn relational_anchor_subjects(
    violations: &[super::super::relational::RelationalAssertionViolation],
    binding_index_by_name: &HashMap<&super::super::definition::RowBindingName, usize>,
    executed: &[ExecutedQueryRows],
) -> Option<Vec<String>> {
    use super::super::assertion_policy::RowScalar;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowScalar;

    let row_evidence = |row: &super::super::assertion_policy::RelationalViolationRow| {
        let index = *binding_index_by_name.get(&row.binding)?;
        Some((
            &executed[index].items[row.row],
            &executed[index].evidence[row.row],
        ))
    };
    let mut bases = Vec::with_capacity(violations.len());
    let mut source_orders = Vec::with_capacity(violations.len());
    for violation in violations {
        let tuple = violation.representatives.first()?;
        let mut hasher = Sha256::new();
        update_hash(&mut hasher, RELATIONAL_SUBJECT_DOMAIN);
        update_hash(&mut hasher, violation.assertion.as_str().as_bytes());
        for component in &violation.key {
            match component {
                None => update_hash(&mut hasher, b"null"),
                Some(RowScalar::StableId(value)) => {
                    let (row, item, evidence) = tuple.iter().find_map(|row| {
                        let (item, evidence) = row_evidence(row)?;
                        item.fields
                            .iter()
                            .any(|field| {
                                matches!(&field.value, UnitRowScalar::StableId(id) if id.as_ref() == value.as_str())
                            })
                            .then_some((row, item, evidence))
                    })?;
                    update_hash(&mut hasher, b"row");
                    update_hash(&mut hasher, row.binding.as_str().as_bytes());
                    update_hash(&mut hasher, evidence.domain.label().as_bytes());
                    match row_text(item, "role") {
                        Some(role) => {
                            update_hash(&mut hasher, b"role");
                            update_hash(&mut hasher, role.as_bytes());
                        }
                        None => update_hash(&mut hasher, b"no-role"),
                    }
                    update_hash(&mut hasher, evidence.rel_path.as_bytes());
                    hash_anchor_owner_and_slice(
                        &mut hasher,
                        evidence.stable_owner_candidate.as_ref(),
                        evidence.source_slice_sha256,
                    );
                    // The occurrence certifies the row itself, so only a
                    // component that is the row's own identity may take it. A
                    // group key such as the procedure id names a row only by
                    // whichever statement is its representative, which a
                    // filter can change.
                    let own_identity = matches!(
                        &evidence.key,
                        DetailedCodeQueryKey::StatementReachability { id, .. } if id == value
                    );
                    if let Some(occurrence) = evidence
                        .source_occurrence
                        .filter(|occurrence| own_identity && *occurrence > 0)
                    {
                        update_hash(&mut hasher, b"source-occurrence");
                        update_hash(&mut hasher, &occurrence.to_be_bytes());
                    }
                }
                Some(value) => {
                    let tag: &[u8] = match value {
                        RowScalar::StableId(_) => unreachable!("handled above"),
                        RowScalar::String(_) => b"string",
                        RowScalar::StringList(_) => b"string-list",
                        RowScalar::IntegerList(_) => b"integer-list",
                        RowScalar::Integer(_) => b"integer",
                        RowScalar::Boolean(_) => b"boolean",
                        RowScalar::ConstrainedEnum(_) => b"enum",
                        RowScalar::DeclarationIdentity(_) => b"declaration",
                        RowScalar::SiteValue(
                            brokk_bifrost_rql_api::structural::results::SiteConstant::Str(_),
                        ) => b"site-string",
                        RowScalar::SiteValue(
                            brokk_bifrost_rql_api::structural::results::SiteConstant::Int {
                                ..
                            },
                        ) => b"site-integer",
                        RowScalar::SiteValue(
                            brokk_bifrost_rql_api::structural::results::SiteConstant::Bool(_),
                        ) => b"site-boolean",
                        RowScalar::SiteValue(
                            brokk_bifrost_rql_api::structural::results::SiteConstant::Null,
                        ) => b"site-null",
                    };
                    update_hash(&mut hasher, tag);
                    update_hash(&mut hasher, render_relational_scalar(component).as_bytes());
                }
            }
        }
        bases.push(<[u8; 32]>::from(hasher.finalize()));
        // Positions only order groups that share a basis, and the basis names
        // their declaration, so an edit above or elsewhere keeps that order.
        // No position enters the subject.
        source_orders.push(
            tuple
                .iter()
                .map(|row| {
                    let (_, evidence) = row_evidence(row)?;
                    Some((
                        evidence.rel_path.clone(),
                        evidence
                            .byte_span
                            .as_ref()
                            .map(|span| (span.start, span.end)),
                    ))
                })
                .collect::<Option<Vec<_>>>()?,
        );
    }

    let mut order = (0..violations.len()).collect::<Vec<_>>();
    order.sort_by(|&left, &right| {
        bases[left]
            .cmp(&bases[right])
            .then_with(|| source_orders[left].cmp(&source_orders[right]))
    });
    let mut subjects = vec![String::new(); violations.len()];
    let mut ordinal = 0_u32;
    for (position, &index) in order.iter().enumerate() {
        if position > 0 && bases[order[position - 1]] == bases[index] {
            ordinal = ordinal.checked_add(1)?;
        } else {
            ordinal = 0;
        }
        let mut hasher = Sha256::new();
        update_hash(&mut hasher, &bases[index]);
        update_hash(&mut hasher, &ordinal.to_be_bytes());
        subjects[index] = brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
            &hasher.finalize().into(),
        );
    }
    Some(subjects)
}

/// The roles asserted by one family of asserts, deduplicated. Capability
/// reporting narrows to exactly these, so an adapter gap in a role no assert
/// mentions cannot make the run unreliable.
fn asserted_roles(
    spec: &AssertionPolicySpec,
    selects: impl Fn(&PolicyAssert) -> bool,
) -> Vec<OccurrenceRole> {
    let mut roles = spec
        .asserts
        .iter()
        .filter(|assertion| selects(assertion))
        .filter_map(PolicyAssert::role)
        .collect::<Vec<_>>();
    roles.sort();
    roles.dedup();
    roles
}

/// Whether any occurrence row of one role joined to a subject capture.
fn joined_role_rows(
    ast_ids: &[&str],
    rows_by_ast_id: &HashMap<&str, Vec<&CodeQueryOccurrence>>,
    role: OccurrenceRole,
) -> bool {
    matching_role_rows(ast_ids, rows_by_ast_id, role)
        .next()
        .is_some()
}

fn matching_role_rows<'a, 'rows: 'a>(
    ast_ids: &'a [&'a str],
    rows_by_ast_id: &'a HashMap<&'a str, Vec<&'rows CodeQueryOccurrence>>,
    role: OccurrenceRole,
) -> impl Iterator<Item = &'rows CodeQueryOccurrence> + 'a {
    ast_ids.iter().flat_map(move |ast_id| {
        rows_by_ast_id
            .get(ast_id)
            .into_iter()
            .flat_map(move |rows| {
                rows.iter()
                    .copied()
                    .filter(move |row| row.role == role.label())
            })
    })
}

/// What one violated assert observed, in the shape the finding needs.
struct AssertionViolation<'rows> {
    /// The occurrence class the joined rows must carry.
    expected_class: &'static str,
    expectation: String,
    observed: Option<String>,
    actual_count: u64,
    /// Occurrence rows that joined, listed as actual occurrences.
    occurrences: Vec<&'rows CodeQueryOccurrence>,
    /// Candidate rows the resolver considered, listed as considered
    /// candidates. The selected ones lead.
    candidates: Vec<&'rows CodeQueryResolutionCandidate>,
    /// The binding a binding-scope assert reached, listed as the binding-of answer.
    binding: Option<&'rows CodeQueryBinding>,
    /// The scope the binding is declared in.
    declaring_scope: Option<&'rows CodeQueryLexicalScope>,
    /// Generation-site rows a generation assert fired on; the site and each
    /// generated declaration's naming argument become related locations.
    generation_sites: Vec<&'rows CodeQueryGenerationSite>,
    /// Prebuilt evidence locations for the families that read a derivation
    /// layer rather than wire rows: the unmatched edge's site and target
    /// files, or the considered establishments of a temporal assert. Built at
    /// evaluation time, in the order the evidence is stated, because these
    /// rows never travelled through a query.
    derivation_locations: Vec<PolicySourceLocation>,
    /// Producer-derived evidence locations (route provenance, compared
    /// tokens, terminal declarations), already shaped as policy locations
    /// because their rows never travelled through a query.
    extra_locations: Vec<(PolicyLocationRelationship, PolicySourceLocation)>,
}

impl<'rows> AssertionViolation<'rows> {
    fn new(expected_class: &'static str, expectation: String, observed: Option<String>) -> Self {
        Self {
            expected_class,
            expectation,
            observed,
            actual_count: 0,
            occurrences: Vec::new(),
            candidates: Vec::new(),
            binding: None,
            declaring_scope: None,
            generation_sites: Vec::new(),
            derivation_locations: Vec::new(),
            extra_locations: Vec::new(),
        }
    }
}

/// Adapt a complete subject partition into the shared row engine, then project
/// its verdict back through the existing occurrence finding contract. Query
/// completion and AssertFile unit boundaries stay with the caller.
#[allow(clippy::too_many_arguments)]
fn evaluate_lowered_occurrence_assert<'rows>(
    assertion: &OccurrenceAssert,
    subject_path: &str,
    ast_ids: &[&str],
    rows_by_ast_id: &HashMap<&str, Vec<&'rows CodeQueryOccurrence>>,
    lowered: &RelationalPlanIr,
    cancellation: Option<&CancellationToken>,
    memory_budget: Arc<ExecutionMemoryBudget>,
    (late_incomplete, memory_budget_refused): (&mut Vec<PolicyIncompleteReason>, &mut bool),
) -> Option<AssertionViolation<'rows>> {
    use crate::relational::{
        IrLimits, IrRelationId, RelationCoverage, RelationalInput, evaluate_plan_ir_with_budget,
    };
    use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowField;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowScalar;

    assert!(
        !ast_ids.is_empty(),
        "a complete subject capture has an AST identity"
    );
    // This is an indexed source restriction, not the assertion's join or
    // predicate: retain every role at the demanded AST nodes. Deduplicate the
    // lookup keys, not the source rows, so repeated captures retain bag semantics.
    let mut demanded = HashSet::new();
    let occurrences = ast_ids
        .iter()
        .filter(|ast_id| demanded.insert(**ast_id))
        .filter_map(|ast_id| rows_by_ast_id.get(ast_id))
        .flatten()
        .copied()
        .collect::<Vec<_>>();
    // A demanded but undecided target cannot satisfy or refute this assertion.
    // Limit the refusal to the captured rows and classification axes it counts.
    if assertion.require_target && occurrences.iter().any(|row| {
        row.role == assertion.role.label()
            && assertion.namespace.is_none_or(|namespace| row.namespace == namespace.label())
            && match &row.target {
                brokk_bifrost_rql_api::structural::results::CodeQueryOccurrenceTarget::Unresolved { status } =>
                    !matches!(*status, "no_definition" | "not_a_reference"),
                brokk_bifrost_rql_api::structural::results::CodeQueryOccurrenceTarget::NotDerived => true,
                brokk_bifrost_rql_api::structural::results::CodeQueryOccurrenceTarget::None
                | brokk_bifrost_rql_api::structural::results::CodeQueryOccurrenceTarget::Resolved { .. }
                | brokk_bifrost_rql_api::structural::results::CodeQueryOccurrenceTarget::Lexical { .. }
                | brokk_bifrost_rql_api::structural::results::CodeQueryOccurrenceTarget::ModeledExternal { .. } => false,
            }
    }) {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    }
    let occurrence_rows = occurrences
        .iter()
        .map(|row| {
            UnitRowItem::project(&CodeQueryResultItem {
                value: CodeQueryResultValue::Occurrence {
                    value: Box::new((*row).clone()),
                },
                provenance: Vec::new(),
                provenance_truncated: false,
                row_projection: Vec::new(),
            })
        })
        .collect::<Vec<_>>();
    // Only identity columns are read. These are projections of the captured
    // AST nodes, not newly manufactured occurrence rows. One invocation is one
    // subject, so its first capture provides a common, internal grouping key;
    // that key never participates in a persisted finding or unit identity.
    // Carry the subject's path so RowFile-scoped ast_id joins match the file's
    // occurrence rows.
    let captures = ast_ids
        .iter()
        .map(|ast_id| UnitRowItem {
            domain: DetailedCodeQueryDomain::StructuralMatch,
            path: subject_path.into(),
            range: None,
            evidence: None,
            coverage: None,
            fields: vec![
                UnitRowField {
                    name: "id".into(),
                    value: UnitRowScalar::StableId(ast_ids[0].into()),
                },
                UnitRowField {
                    name: "ast_id".into(),
                    value: UnitRowScalar::StableId((*ast_id).into()),
                },
            ],
            unknown_fields: Vec::new(),
            projected_field_names: Vec::new(),
            terminal: None,
            provenance: Vec::new(),
            provenance_truncated: false,
        })
        .collect::<Vec<_>>();

    // Inputs have already passed the existing subject/query budgets. Exact
    // input-derived bounds let the shared engine run without introducing a
    // second, smaller limit or truncating occurrence evidence at eight rows.
    let tuples = captures.len().saturating_mul(occurrence_rows.len().max(1));
    let mut plan = lowered.clone();
    plan.limits = IrLimits {
        max_source_rows: captures.len().max(occurrence_rows.len()),
        max_expanded_rows: 1,
        max_join_comparisons: tuples,
        max_joined_rows: tuples,
        max_groups: 1,
        max_values_per_group: tuples,
        max_representative_tuples: tuples,
    };
    let evaluation = evaluate_plan_ir_with_budget(
        &plan,
        &[
            RelationalInput {
                binding: plan
                    .source_binding(IrRelationId(0))
                    .expect("capture source"),
                rows: &captures,
                coverage: RelationCoverage::exhaustive(),
            },
            RelationalInput {
                binding: plan
                    .source_binding(IrRelationId(1))
                    .expect("occurrence source"),
                rows: &occurrence_rows,
                coverage: RelationCoverage::exhaustive(),
            },
        ],
        cancellation,
        memory_budget,
    )
    .expect("validated occurrence IR reads its declared row fields");
    *memory_budget_refused |= evaluation.memory_budget_refused;
    if evaluation
        .incomplete_reasons
        .contains(&PolicyIncompleteReason::Cancelled)
    {
        late_incomplete.push(PolicyIncompleteReason::Cancelled);
        return None;
    }
    if evaluation.limit_exceeded || evaluation.memory_budget_refused {
        late_incomplete.extend(evaluation.incomplete_reasons);
        return None;
    }
    assert!(
        evaluation.exhaustive
            && !evaluation.limit_exceeded
            && evaluation.unmet_obligations.is_empty(),
        "complete occurrence inputs fit their derived bounds: {evaluation:?}"
    );
    assert_eq!(
        evaluation.work.produced_groups, 1,
        "left join preserves the subject even at zero occurrences"
    );
    let mut violations = evaluation.violations.into_iter();
    let result = violations.next()?;
    assert!(
        violations.next().is_none(),
        "one subject has one cardinality assertion"
    );
    let mut violation = AssertionViolation::new(
        assertion.expect.label(),
        assertion.cardinality.to_string(),
        None,
    );
    violation.actual_count = result.actual;
    violation.occurrences = result
        .representatives
        .iter()
        .flatten()
        .filter(|row| row.binding.as_str() == "occurrence")
        .map(|row| occurrences[row.row])
        .collect();
    assert_eq!(
        violation.actual_count,
        violation.occurrences.len() as u64,
        "the occurrence report retains every counted row before applying its presentation budget"
    );
    Some(violation)
}

/// The candidate rows joined to one subject capture, in row order.
fn joined_candidates<'rows>(
    ast_ids: &[&str],
    candidates_by_ast_id: &HashMap<&str, Vec<&'rows CodeQueryResolutionCandidate>>,
) -> Vec<&'rows CodeQueryResolutionCandidate> {
    let mut rows = Vec::new();
    for ast_id in ast_ids {
        if let Some(joined) = candidates_by_ast_id.get(ast_id) {
            rows.extend(joined.iter().copied());
        }
    }
    rows
}

const SELECTED_OUTCOME: &str = "selected";
const SELECTION_ONLY_TRACE: &str = "selection_only";
const NAME_ONLY_FALLBACK_TIER: &str = "name_only_fallback";

/// Per-run memo of edge derivations for the edge assert families.
///
/// The derivation layer is consulted directly rather than through internal
/// queries: the asserts need the canonical rows' `CodeUnit` targets and typed
/// completeness, and both are first-class on the derivation result while the
/// wire rows re-render them.
struct EdgeAssertContext<'a> {
    analyzer: &'a dyn IAnalyzer,
    cancellation: Option<&'a CancellationToken>,
    inverse: HashMap<CodeUnit, Arc<EdgeDerivationResult>>,
    forward: HashMap<ProjectFile, Option<Arc<EdgeDerivationResult>>>,
    /// The selected inverse index of every language that registers one, built
    /// at most once per language per run.
    selected: SelectedInverseEdgeCache,
}

impl<'a> EdgeAssertContext<'a> {
    fn new(analyzer: &'a dyn IAnalyzer, cancellation: Option<&'a CancellationToken>) -> Self {
        Self {
            analyzer,
            cancellation,
            inverse: HashMap::new(),
            forward: HashMap::new(),
            selected: SelectedInverseEdgeCache::default(),
        }
    }

    fn file(&self, rel_path: &str) -> ProjectFile {
        ProjectFile::new(self.analyzer.project().root().to_path_buf(), rel_path)
    }

    fn inverse_for(&mut self, declaration: &CodeUnit) -> Arc<EdgeDerivationResult> {
        if let Some(cached) = self.inverse.get(declaration) {
            return Arc::clone(cached);
        }
        // A language that registers a selected inverse provider answers from
        // its own whole-workspace index, including when that index refuses to
        // build: an edge assert must read that refusal as an incomplete axis,
        // not as an absent reference.
        let derived = match self
            .selected
            .inverse_for(self.analyzer, declaration, self.cancellation)
        {
            Some(selected) => Arc::new(selected),
            None => Arc::new(inverse_edges_for_declaration(
                self.analyzer,
                declaration,
                self.cancellation,
            )),
        };
        self.inverse
            .insert(declaration.clone(), Arc::clone(&derived));
        derived
    }

    /// `None` only on cancellation.
    fn forward_for(&mut self, file: &ProjectFile) -> Option<Arc<EdgeDerivationResult>> {
        if let Some(cached) = self.forward.get(file) {
            return cached.clone();
        }
        let token = self.cancellation.cloned().unwrap_or_default();
        let derived = forward_edges_for_file(self.analyzer, file, &token)
            .ok()
            .map(Arc::new);
        self.forward.insert(file.clone(), derived.clone());
        derived
    }
}

/// The classification axes a parity comparison depends on. Site identity and
/// the projection axes themselves are checked separately per direction.
const EDGE_PARITY_CLASSIFICATION_AXES: &[EdgeAxis] = &[
    EdgeAxis::KindClassification,
    EdgeAxis::ProofAttribution,
    EdgeAxis::OwnerClassification,
];

fn edge_result_covers(result: &EdgeDerivationResult, projection: EdgeAxis) -> bool {
    result.covers(projection)
        && EDGE_PARITY_CLASSIFICATION_AXES
            .iter()
            .all(|axis| result.covers(*axis))
}

/// Forward coverage scoped to the asserted role: occurrence incompleteness in
/// an unrelated role must not decide an unrelated verdict (the #1474 M6
/// lesson, applied to edges).
fn forward_covers_for_role(result: &EdgeDerivationResult, role: OccurrenceRole) -> bool {
    result.covers_forward_role(role)
        && EDGE_PARITY_CLASSIFICATION_AXES
            .iter()
            .all(|axis| result.covers(*axis))
}

fn edge_surface_admits(surface: Option<UsageHitSurface>, row: &ReferenceEdgeRow) -> bool {
    surface.is_none_or(|surface| row.included_in(surface))
}

/// The site identity two producers must agree on: the file plus the exact byte
/// interval, and the AST identity whenever both producers state one.
fn edge_sites_match(left: &ReferenceEdgeRow, right: &ReferenceEdgeRow) -> bool {
    left.site.file == right.site.file
        && left.site.range.start_byte == right.site.range.start_byte
        && left.site.range.end_byte == right.site.range.end_byte
        && match (&left.site.ast_id, &right.site.ast_id) {
            (Some(left), Some(right)) => left == right,
            _ => true,
        }
}

/// A forward `Reference` row is the honest fallback when the occurrence role
/// and owner evidence do not prove a more specific usage kind. Only a
/// non-`Reference` forward row can make a field-level usage-kind claim that
/// parity should enforce; an inverse-only classification must not manufacture
/// a finding against that fallback.
fn forward_usage_kind_is_classified(row: &ReferenceEdgeRow) -> bool {
    row.provenance == EdgeProvenance::Forward && row.usage_kind != UsageHitKind::Reference
}

/// The explicit field-for-field comparison. Returns the labels of the fields
/// that disagree; empty means parity.
/// The compared fields the two producers disagree on, or `None` when a
/// compared field is `unknown` on one side and classified on the other.
///
/// `OwnerRelation::Unknown` states that the classifier could not relate the
/// site's owner to the target's owner, and that relation's contract is
/// explicit that an assertion over an unknown relation is inconclusive rather
/// than clean. Reporting it as a disagreement would turn one producer's
/// abstention into a finding against the other producer's classification --
/// the same reading `assert-edge-class` already refuses through
/// `EdgeClassVerdict::Undecidable`.
fn edge_field_mismatches(left: &ReferenceEdgeRow, right: &ReferenceEdgeRow) -> Option<Vec<String>> {
    let mut mismatches = Vec::new();
    // Facets are compared kind by kind. Both producers stating the same truth
    // for a kind agree, including both leaving it undecided; one proving a
    // kind present and the other proving it absent is a disagreement; one
    // proving a kind that the other leaves undecided is a difference in
    // evidence, not a contradiction, so the comparison is inconclusive.
    let mut kind_unknown = false;
    for kind in brokk_bifrost_analysis::analyzer::usages::ReferenceKind::ALL {
        use brokk_bifrost_analysis::analyzer::usages::{ReferenceKindSet, Truth};
        let requested = ReferenceKindSet::from_kinds([kind]);
        let left_match = left.reference_kind.matches(requested);
        let right_match = right.reference_kind.matches(requested);
        if left_match == right_match {
            continue;
        }
        if left_match == Truth::Unknown || right_match == Truth::Unknown {
            kind_unknown = true;
            continue;
        }
        mismatches.push(format!(
            "reference facet {}: {} != {}",
            brokk_bifrost_rql_api::query::schema::reference_kind_label(kind),
            edge_kind_label(left),
            edge_kind_label(right)
        ));
    }
    if left.proof != right.proof {
        mismatches.push("proof".to_string());
    }
    // Compare usage kinds only when the forward producer made a structured
    // non-fallback classification. When it says `reference`, the inverse
    // producer may still have stronger self/import knowledge; that is an
    // honest abstention, not a parity mismatch. Surface membership remains an
    // explicit comparison through the assert's :surface option.
    if (forward_usage_kind_is_classified(left) || forward_usage_kind_is_classified(right))
        && left.usage_kind != right.usage_kind
    {
        mismatches.push(format!(
            "usage_kind {} != {}",
            left.usage_kind.wire_label(),
            right.usage_kind.wire_label()
        ));
    }
    if left.site_class != right.site_class {
        mismatches.push(format!(
            "site_class {} != {}",
            left.site_class.label(),
            right.site_class.label()
        ));
    }
    if left.owner_relation != right.owner_relation {
        if left.owner_relation == OwnerRelation::Unknown
            || right.owner_relation == OwnerRelation::Unknown
        {
            return None;
        }
        mismatches.push(format!(
            "owner_relation {} != {}",
            left.owner_relation.label(),
            right.owner_relation.label()
        ));
    }
    if kind_unknown && mismatches.is_empty() {
        return None;
    }
    Some(mismatches)
}

fn edge_kind_label(row: &ReferenceEdgeRow) -> String {
    let labels = |kinds: brokk_bifrost_analysis::analyzer::usages::ReferenceKindSet| {
        kinds
            .iter()
            .map(brokk_bifrost_rql_api::query::schema::reference_kind_label)
            .collect::<Vec<_>>()
    };
    format!(
        "known={:?}, undecided={:?}",
        labels(row.reference_kind.known()),
        labels(row.reference_kind.undecided())
    )
}

/// One human-readable statement of an edge, used in observed text so a finding
/// names the unmatched edge exactly.
fn edge_description(row: &ReferenceEdgeRow) -> String {
    format!(
        "{}:{}..{} -> {} [{}; {}; {}; {}; {}]",
        workspace_relative_key(&row.site.file),
        row.site.range.start_byte,
        row.site.range.end_byte,
        row.target.fq_name(),
        edge_kind_label(row),
        if row.proof == UsageProof::Proven {
            "proven"
        } else {
            "unproven"
        },
        row.usage_kind.wire_label(),
        row.site_class.label(),
        row.owner_relation.label(),
    )
}

fn derivation_file_location(file: &ProjectFile) -> Option<PolicySourceLocation> {
    WorkspaceRelativePath::try_from_path(file.rel_path())
        .ok()
        .map(PolicySourceLocation::artifact)
}

/// The subject occurrence rows an edge assert is about.
fn edge_subject_rows<'rows>(
    role: OccurrenceRole,
    ast_ids: &[&str],
    rows_by_ast_id: &HashMap<&str, Vec<&'rows CodeQueryOccurrence>>,
) -> Vec<&'rows CodeQueryOccurrence> {
    matching_role_rows(ast_ids, rows_by_ast_id, role).collect()
}

/// The forward edges whose site is exactly one subject token.
fn forward_edges_at_token(
    result: &EdgeDerivationResult,
    token: &CodeQueryOccurrence,
) -> Vec<ReferenceEdgeRow> {
    result
        .edges
        .iter()
        .filter(|row| row.site.ast_id.as_deref() == Some(token.ast_id.as_str()))
        .cloned()
        .collect()
}

/// The declaration a declaration-name token names, addressed by containment of
/// the token in the declaration's range.
fn declaration_of_token(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    token: &CodeQueryOccurrence,
) -> Option<CodeUnit> {
    analyzer.enclosing_code_unit(
        file,
        &AnalyzerRange {
            start_byte: token.start_byte,
            end_byte: token.end_byte,
            start_line: token.range.start_line,
            end_line: token.range.end_line,
        },
    )
}

fn evaluate_edge_parity_assert<'rows>(
    assertion: &EdgeParityAssert,
    ast_ids: &[&str],
    rows_by_ast_id: &HashMap<&str, Vec<&'rows CodeQueryOccurrence>>,
    edges: &mut EdgeAssertContext<'_>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let tokens = edge_subject_rows(assertion.role, ast_ids, rows_by_ast_id);
    let mut unmatched: Vec<String> = Vec::new();
    let mut locations: Vec<PolicySourceLocation> = Vec::new();
    let mut count = 0u64;

    for token in &tokens {
        let file = edges.file(&token.path);
        if assertion.role == OccurrenceRole::DeclarationName {
            // Inverse direction: every inverse edge of the declaration this
            // token names must have a field-identical forward counterpart in
            // the file that spelled the site.
            let Some(unit) = declaration_of_token(edges.analyzer, &file, token) else {
                late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                return None;
            };
            let inverse = edges.inverse_for(&unit);
            if !edge_result_covers(&inverse, EdgeAxis::InverseProjection) {
                late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                return None;
            }
            for edge in &inverse.edges {
                if !edge_surface_admits(assertion.surface, edge) {
                    continue;
                }
                let Some(forward) = edges.forward_for(&edge.site.file) else {
                    late_incomplete.push(PolicyIncompleteReason::Cancelled);
                    return None;
                };
                if !edge_result_covers(&forward, EdgeAxis::ForwardProjection) {
                    late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                    return None;
                }
                if forward.generation != inverse.generation {
                    // Two generations cannot be compared; refusing is the
                    // contract, not a finding and not a pass.
                    late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                    return None;
                }
                // The counterpart must belong to the compared surface too: a
                // surface-scoped parity claim compares the two surface
                // projections, not one projection against the complete set.
                let counterpart = forward.edges.iter().find(|candidate| {
                    edge_surface_admits(assertion.surface, candidate)
                        && edge_sites_match(candidate, edge)
                        && candidate.target == edge.target
                });
                match counterpart {
                    None => {
                        count += 1;
                        unmatched.push(format!(
                            "inverse edge {} has no forward counterpart",
                            edge_description(edge)
                        ));
                        locations.extend(derivation_file_location(&edge.site.file));
                    }
                    Some(counterpart) => {
                        let Some(mismatches) = edge_field_mismatches(counterpart, edge) else {
                            late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                            return None;
                        };
                        if !mismatches.is_empty() {
                            count += 1;
                            unmatched.push(format!(
                                "edge {} disagrees across producers on {}",
                                edge_description(edge),
                                mismatches.join(", ")
                            ));
                            locations.extend(derivation_file_location(&edge.site.file));
                        }
                    }
                }
            }
        } else {
            // Forward direction: every forward edge the resolver states at
            // this token must appear, field-identical, in its target's
            // inverse listing.
            let Some(forward) = edges.forward_for(&file) else {
                late_incomplete.push(PolicyIncompleteReason::Cancelled);
                return None;
            };
            if !forward_covers_for_role(&forward, assertion.role) {
                late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                return None;
            }
            for edge in forward_edges_at_token(&forward, token) {
                if !edge_surface_admits(assertion.surface, &edge) {
                    continue;
                }
                let inverse = edges.inverse_for(&edge.target);
                if !edge_result_covers(&inverse, EdgeAxis::InverseProjection) {
                    late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                    return None;
                }
                if forward.generation != inverse.generation {
                    late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                    return None;
                }
                let counterpart = inverse.edges.iter().find(|candidate| {
                    edge_surface_admits(assertion.surface, candidate)
                        && edge_sites_match(candidate, &edge)
                        && candidate.target == edge.target
                });
                match counterpart {
                    None => {
                        count += 1;
                        unmatched.push(format!(
                            "forward edge {} has no inverse counterpart",
                            edge_description(&edge)
                        ));
                        locations.extend(derivation_file_location(edge.target.source()));
                    }
                    Some(counterpart) => {
                        let Some(mismatches) = edge_field_mismatches(&edge, counterpart) else {
                            late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                            return None;
                        };
                        if !mismatches.is_empty() {
                            count += 1;
                            unmatched.push(format!(
                                "edge {} disagrees across producers on {}",
                                edge_description(&edge),
                                mismatches.join(", ")
                            ));
                            locations.extend(derivation_file_location(edge.target.source()));
                        }
                    }
                }
            }
        }
    }

    if unmatched.is_empty() {
        return None;
    }
    let mut violation = AssertionViolation::new(
        "reference",
        assertion.expectation(),
        Some(unmatched.join("; ")),
    );
    violation.actual_count = count;
    violation.occurrences = tokens;
    violation.derivation_locations = locations;
    Some(violation)
}

fn evaluate_edge_class_assert<'rows>(
    assertion: &EdgeClassAssert,
    ast_ids: &[&str],
    rows_by_ast_id: &HashMap<&str, Vec<&'rows CodeQueryOccurrence>>,
    edges: &mut EdgeAssertContext<'_>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let tokens = edge_subject_rows(assertion.role, ast_ids, rows_by_ast_id);
    let mut offending: Vec<String> = Vec::new();
    let mut locations: Vec<PolicySourceLocation> = Vec::new();
    let mut count = 0u64;

    for token in &tokens {
        let file = edges.file(&token.path);
        let rows: Vec<ReferenceEdgeRow> = if assertion.role == OccurrenceRole::DeclarationName {
            let Some(unit) = declaration_of_token(edges.analyzer, &file, token) else {
                late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                return None;
            };
            let inverse = edges.inverse_for(&unit);
            if !edge_result_covers(&inverse, EdgeAxis::InverseProjection) {
                late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                return None;
            }
            inverse.edges.clone()
        } else {
            let Some(forward) = edges.forward_for(&file) else {
                late_incomplete.push(PolicyIncompleteReason::Cancelled);
                return None;
            };
            if !forward_covers_for_role(&forward, assertion.role) {
                late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                return None;
            }
            forward_edges_at_token(&forward, token)
        };
        for edge in rows {
            if !edge_surface_admits(assertion.surface, &edge) {
                continue;
            }
            let verdict = edge_class_verdict(&assertion.constraint, &edge);
            match verdict {
                EdgeClassVerdict::Satisfied => {}
                EdgeClassVerdict::Undecidable => {
                    // The constrained axis is `unknown` on this row; unknown
                    // can neither satisfy nor violate a classification.
                    late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                    return None;
                }
                EdgeClassVerdict::Violated(reason) => {
                    count += 1;
                    offending.push(format!("edge {} {reason}", edge_description(&edge)));
                    locations.extend(derivation_file_location(&edge.site.file));
                }
            }
        }
    }

    if offending.is_empty() {
        return None;
    }
    let mut violation = AssertionViolation::new(
        "reference",
        assertion.expectation(),
        Some(offending.join("; ")),
    );
    violation.actual_count = count;
    violation.occurrences = tokens;
    violation.derivation_locations = locations;
    Some(violation)
}

enum EdgeClassVerdict {
    Satisfied,
    Violated(String),
    Undecidable,
}

fn edge_class_verdict(
    constraint: &EdgeClassConstraint,
    edge: &ReferenceEdgeRow,
) -> EdgeClassVerdict {
    fn check<T: PartialEq + Copy>(
        value: T,
        require: &[T],
        forbid: &[T],
        label: impl Fn(T) -> String,
    ) -> EdgeClassVerdict {
        if forbid.contains(&value) {
            return EdgeClassVerdict::Violated(format!("carries forbidden value {}", label(value)));
        }
        if !require.is_empty() && !require.contains(&value) {
            return EdgeClassVerdict::Violated(format!(
                "carries {} outside the required set",
                label(value)
            ));
        }
        EdgeClassVerdict::Satisfied
    }
    match constraint {
        EdgeClassConstraint::Relation { require, forbid } => {
            if edge.owner_relation == OwnerRelation::Unknown
                && !forbid.contains(&OwnerRelation::Unknown)
                && !require.contains(&OwnerRelation::Unknown)
            {
                return EdgeClassVerdict::Undecidable;
            }
            check(edge.owner_relation, require, forbid, |value| {
                value.label().to_string()
            })
        }
        EdgeClassConstraint::Usage { require, forbid } => {
            check(edge.usage_kind, require, forbid, |value| {
                value.wire_label().to_string()
            })
        }
        EdgeClassConstraint::SiteClass { require, forbid } => {
            check(edge.site_class, require, forbid, |value| {
                value.label().to_string()
            })
        }
        EdgeClassConstraint::Kind { require, forbid } => {
            use brokk_bifrost_analysis::analyzer::usages::{ReferenceKindSet, Truth};
            let forbidden = edge
                .reference_kind
                .matches(ReferenceKindSet::from_kinds(forbid.iter().copied()));
            if forbidden == Truth::True {
                return EdgeClassVerdict::Violated(format!(
                    "carries forbidden reference facet: {}",
                    edge_kind_label(edge)
                ));
            }
            let required = if require.is_empty() {
                Truth::True
            } else {
                edge.reference_kind
                    .matches(ReferenceKindSet::from_kinds(require.iter().copied()))
            };
            match (required, forbidden) {
                (Truth::False, _) => EdgeClassVerdict::Violated(format!(
                    "lacks required reference facet: {}",
                    edge_kind_label(edge)
                )),
                (Truth::Unknown, _) | (_, Truth::Unknown) => EdgeClassVerdict::Undecidable,
                (Truth::True, Truth::False) => EdgeClassVerdict::Satisfied,
                (_, Truth::True) => unreachable!(),
            }
        }
    }
}

/// What one terminal rewrite outcome means for a termination assert.
///
/// The three outcomes are deliberately not two: a cycle is a concrete
/// counterexample, convergence is a positive answer, and budget exhaustion is
/// *absence of evidence*, which may never become either verdict. Budget
/// exhaustion is structurally unreachable in the one domain declared today
/// (every rewrite consumes one distinct binder root, so the hop count cannot
/// pass the root count), so this mapping is pinned by a unit test rather than
/// by a fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TerminationVerdict {
    Satisfied,
    Counterexample,
    Inconclusive,
}

pub(super) const fn termination_verdict(outcome: &RewriteOutcome) -> TerminationVerdict {
    match outcome {
        RewriteOutcome::Converged { .. } => TerminationVerdict::Satisfied,
        RewriteOutcome::Cycle { .. } => TerminationVerdict::Counterexample,
        RewriteOutcome::ExceededBudget { .. } => TerminationVerdict::Inconclusive,
    }
}

/// Per-run memo of bounded rewrite-path derivations for the termination
/// family (#1480).
///
/// Unlike the flow-state family this needs no workspace snapshot: the domain's
/// chase reads the file's own import binder, so it runs in every execution
/// mode.
struct RewriteAssertContext<'context> {
    analyzer: &'context dyn IAnalyzer,
    cancellation: Option<&'context CancellationToken>,
    files: HashMap<ProjectFile, Arc<FileRewritePaths>>,
    /// The unscoped termination assert walks every analyzed file; the listing
    /// does not change within one run, so it is enumerated and sorted once.
    workspace_files: Option<Arc<[ProjectFile]>>,
}

impl<'context> RewriteAssertContext<'context> {
    fn new(
        analyzer: &'context dyn IAnalyzer,
        cancellation: Option<&'context CancellationToken>,
    ) -> Self {
        Self {
            analyzer,
            cancellation,
            files: HashMap::new(),
            workspace_files: None,
        }
    }

    fn workspace_files(&mut self) -> Arc<[ProjectFile]> {
        if let Some(cached) = &self.workspace_files {
            return Arc::clone(cached);
        }
        let mut files = self.analyzer.analyzed_files();
        files.sort_by_key(|file| file.rel_path().to_path_buf());
        let files: Arc<[ProjectFile]> = files.into();
        self.workspace_files = Some(Arc::clone(&files));
        files
    }

    fn for_file(&mut self, file: &ProjectFile) -> Arc<FileRewritePaths> {
        if let Some(cached) = self.files.get(file) {
            return Arc::clone(cached);
        }
        let derived = Arc::new(
            brokk_bifrost_analysis::analyzer::structural::rewrite_paths::
                rewrite_paths_for_file_with_cancellation(self.analyzer, file, self.cancellation),
        );
        self.files.insert(file.clone(), Arc::clone(&derived));
        derived
    }
}

/// Per-run memo of flow-state derivations for the temporal assert family
/// (#1480).
///
/// The derivation layer is consulted directly, exactly as the edge asserts
/// consult theirs: the assert needs the typed per-axis completeness and the
/// dense event identities both ends of a relation join on, and the wire rows
/// only re-render those.
struct FlowStateAssertContext<'context> {
    /// The production CFG is a workspace artifact. A host that supplied no
    /// workspace snapshot has not given this family its evidence source, and
    /// there is no second one.
    workspace: Option<&'context WorkspaceAnalyzer>,
    cancellation: Option<&'context CancellationToken>,
    /// Retained so every asserted file sees one activation snapshot even if a
    /// host publishes another set while this policy run is in progress.
    semantic_model_input: SemanticModelInput,
    active_model_set_hash: Option<Arc<str>>,
    files: HashMap<FlowStateAssertCacheKey, Arc<FileFlowState>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FlowStateAssertCacheKey {
    file: ProjectFile,
    active_model_set_hash: Option<Arc<str>>,
}

impl<'context> FlowStateAssertContext<'context> {
    fn new(
        workspace: Option<&'context WorkspaceAnalyzer>,
        cancellation: Option<&'context CancellationToken>,
        semantic_model_input: SemanticModelInput,
    ) -> Self {
        let active_model_set_hash = semantic_model_input
            .snapshot()
            .map(|snapshot| Arc::<str>::from(snapshot.active_models().active_model_set_hash()));
        Self {
            workspace,
            cancellation,
            semantic_model_input,
            active_model_set_hash,
            files: HashMap::new(),
        }
    }

    /// Derive (or replay) one workspace-relative file's flow state. `None`
    /// means the run has no workspace snapshot, which is a capability gap, not
    /// an empty answer.
    fn for_path(&mut self, path: &str) -> Option<Arc<FileFlowState>> {
        let workspace = self.workspace?;
        let file = ProjectFile::new(
            workspace.analyzer().project().root().to_path_buf(),
            path.to_string(),
        );
        let key = FlowStateAssertCacheKey {
            file: file.clone(),
            active_model_set_hash: self.active_model_set_hash.clone(),
        };
        if let Some(cached) = self.files.get(&key) {
            return Some(Arc::clone(cached));
        }
        let derived = Arc::new(flow_state_for_file_with_semantic_model_input(
            workspace,
            &file,
            self.cancellation,
            self.semantic_model_input.clone(),
        ));
        self.files.insert(key, Arc::clone(&derived));
        Some(derived)
    }
}

/// One human-readable statement of what a state event is about.
fn flow_subject_description(subject: &FlowSubject) -> String {
    match subject.member() {
        Some(member) => format!("property `.{member}`"),
        None => "binding".to_string(),
    }
}

/// One event, named by its subject and the line that spells it.
fn state_event_description(event: &StateEventRow) -> String {
    format!(
        "{} at {}:{}",
        flow_subject_description(&event.subject),
        workspace_relative_key(&event.site.file),
        event.site.range.start_line,
    )
}

/// Why one establishment does not serve one read, read off the derived
/// relations rather than guessed.
///
/// Only relations the derivation actually emitted are stated: "killed" is
/// claimed exactly when a kill of the same subject dominates the read, which
/// is a derived fact, and never inferred from the presence of a kill event
/// somewhere in the procedure.
fn establishment_rejection(
    derivation: &FlowStateDerivation,
    establishment: &StateEventRow,
    read: &StateEventRow,
    require: EstablishmentRequirement,
) -> &'static str {
    let relates = |relation: FlowRelation| {
        derivation.relations.iter().any(|row| {
            row.relation == relation
                && row.source_event == establishment.event
                && row.target_event == read.event
        })
    };
    if relates(FlowRelation::SameEvaluation) {
        return "serves its own evaluation of the read";
    }
    if require == EstablishmentRequirement::Dominated && relates(FlowRelation::Reaching) {
        return "reaches the read but does not dominate it";
    }
    "does not reach the read"
}

/// Whether a kill of the read's subject dominates the read, which is the one
/// provable form of "the establishment was killed before this read".
fn killed_before(derivation: &FlowStateDerivation, read: &StateEventRow) -> bool {
    derivation.relations.iter().any(|row| {
        row.relation == FlowRelation::Dominates && row.target_event == read.event && {
            let source = derivation.event(row.source_event);
            source.event_class == StateEventClass::Kill && source.subject == read.subject
        }
    })
}

/// The temporal assert: every read the capture joins must be reached by, or
/// dominated by, an establishment of its own subject, and -- under
/// `:forbid-same-evaluation` -- must never be served by a binder of its own
/// evaluation.
fn evaluate_flow_establishment_assert<'rows>(
    assertion: &FlowEstablishmentAssert,
    subject: &AssertionSubject,
    ast_ids: &[&str],
    flow: &mut FlowStateAssertContext<'_>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let Some(state) = flow.for_path(subject.path.as_str()) else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let mut offending: Vec<String> = Vec::new();
    let mut locations: Vec<PolicySourceLocation> = Vec::new();
    let mut count = 0_u64;
    let mut joined_any_read = false;

    for derivation in &state.procedures {
        let reads: Vec<&StateEventRow> = derivation
            .events
            .iter()
            .filter(|event| {
                event.event_class == StateEventClass::Read
                    && event
                        .site
                        .ast_id
                        .as_deref()
                        .is_some_and(|id| ast_ids.contains(&id))
            })
            .collect();
        if reads.is_empty() {
            continue;
        }
        joined_any_read = true;
        for read in reads {
            if assertion.forbid_same_evaluation {
                let mut same_evaluation_found = false;
                for row in derivation.relations.iter().filter(|row| {
                    row.relation == FlowRelation::SameEvaluation && row.target_event == read.event
                }) {
                    let establishment = derivation.event(row.source_event);
                    count += 1;
                    offending.push(format!(
                        "establishment of {} serves the read of {} in the same evaluation",
                        state_event_description(establishment),
                        state_event_description(read),
                    ));
                    locations.extend(derivation_file_location(&establishment.site.file));
                    locations.extend(derivation_file_location(&read.site.file));
                    same_evaluation_found = true;
                }
                // Absence is only an answer over an enumerated axis. A
                // *present* relation, by contrast, is a proven counterexample
                // whatever else the derivation could not enumerate, so the
                // coverage question is asked here and not before the search.
                if !same_evaluation_found
                    && !derivation
                        .completeness
                        .covers(FlowStateAxis::SameEvaluationRelation)
                {
                    late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                    return None;
                }
            }

            let required = assertion.require.relation();
            let qualifies = |event: usize| {
                let candidate = derivation.event(event);
                candidate.event_class == StateEventClass::Establish
                    && candidate.subject == read.subject
            };
            if derivation.relations.iter().any(|row| {
                row.relation == required
                    && row.target_event == read.event
                    && qualifies(row.source_event)
            }) {
                // Satisfied by a relation the derivation actually states; no
                // coverage question arises, because nothing is concluded from
                // an absence.
                continue;
            }
            // The finding below rests on two absences -- no qualifying
            // relation, and no further establishment of this subject -- so
            // both axes must be enumerable before it can be stated.
            if assertion
                .consulted_axes(Some(read.subject.axis()))
                .iter()
                .any(|axis| !derivation.completeness.covers(*axis))
            {
                late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
                return None;
            }

            // The ordered witness: every establishment of this subject the
            // derivation knows, in program-point order, each with the reason it
            // does not serve this read.
            let mut considered: Vec<&StateEventRow> = derivation
                .events
                .iter()
                .filter(|event| {
                    event.event_class == StateEventClass::Establish && event.subject == read.subject
                })
                .collect();
            considered.sort_by_key(|event| (event.point.index(), event.site.range.start_byte));
            let witness = if considered.is_empty() {
                "no establishment of this subject exists in the procedure".to_string()
            } else {
                considered
                    .iter()
                    .map(|event| {
                        format!(
                            "{} ({})",
                            state_event_description(event),
                            establishment_rejection(derivation, event, read, assertion.require),
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            count += 1;
            offending.push(format!(
                "the read of {} is not {} by any establishment; considered: {witness}{}",
                state_event_description(read),
                assertion.require.label(),
                if killed_before(derivation, read) {
                    "; a kill of this subject dominates the read"
                } else {
                    ""
                },
            ));
            locations.extend(derivation_file_location(&read.site.file));
            for event in considered {
                locations.extend(derivation_file_location(&event.site.file));
            }
        }
    }

    if !joined_any_read {
        // "This capture reads nothing the CFG models" is a complete answer
        // only when both event axes were enumerable across the whole file --
        // the file-level account for a file that did not lower at all, and
        // every procedure's own account for a procedure whose events are
        // partial. Otherwise the absence is unknown, not proven.
        let axes = assertion.consulted_axes(None);
        let covered = axes.iter().all(|axis| state.completeness.covers(*axis))
            && state.procedures.iter().all(|derivation| {
                axes.iter()
                    .all(|axis| derivation.completeness.covers(*axis))
            });
        if !covered {
            late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        }
        return None;
    }

    if offending.is_empty() {
        return None;
    }
    let mut violation = AssertionViolation::new(
        "reference",
        assertion.expectation(),
        Some(offending.join("; ")),
    );
    violation.actual_count = count;
    violation.derivation_locations = locations;
    Some(violation)
}

fn evaluate_resolution_assert<'rows>(
    assertion: &ResolutionAssert,
    ast_ids: &[&str],
    candidates_by_ast_id: &HashMap<&str, Vec<&'rows CodeQueryResolutionCandidate>>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let considered = joined_candidates(ast_ids, candidates_by_ast_id);
    let selected = considered
        .iter()
        .copied()
        .filter(|row| row.outcome == SELECTED_OUTCOME)
        .collect::<Vec<_>>();
    // Nothing was selected, so there is no tier to compare. That is an absent
    // verdict, not a satisfied one and not a violated one.
    if selected.is_empty() {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    }
    // An absent tier means the recording seam could not name one. It is never
    // the weakest tier, so it can neither pass nor fail a tier comparison.
    if selected.iter().any(|row| row.tier.is_none()) {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    }
    // Uniqueness is a claim about the whole considered set, which a trace that
    // records no rejections does not state.
    if assertion.require_unique
        && considered
            .iter()
            .any(|row| row.trace_completeness == SELECTION_ONLY_TRACE)
    {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    }

    let unique_violated = assertion.require_unique && selected.len() > 1;
    let tier_violated = selected.iter().any(|row| {
        row.tier
            .and_then(PrecedenceTier::from_label)
            .is_some_and(|tier| !assertion.accepts(tier))
    });
    if !unique_violated && !tier_violated {
        return None;
    }

    let observed = selected
        .iter()
        .filter_map(|row| row.tier)
        .collect::<Vec<_>>()
        .join(", ");
    let mut violation = AssertionViolation::new(
        "reference",
        assertion.expectation(),
        Some(format!(
            "{} selected candidate(s) at tier(s) {observed}",
            selected.len()
        )),
    );
    violation.actual_count = u64::try_from(selected.len()).unwrap_or(u64::MAX);
    violation.candidates = ordered_candidates(&selected, &considered);
    Some(violation)
}

fn evaluate_boundary_assert<'rows>(
    assertion: &BoundaryAssert,
    ast_ids: &[&str],
    candidates_by_ast_id: &HashMap<&str, Vec<&'rows CodeQueryResolutionCandidate>>,
    _late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let considered = joined_candidates(ast_ids, candidates_by_ast_id);
    let selected = considered
        .iter()
        .copied()
        .filter(|row| row.outcome == SELECTED_OUTCOME)
        .collect::<Vec<_>>();
    // Unlike the tier assert, this one is a pure prohibition: nothing selected
    // is nothing selected by bare name, which satisfies it. Requiring a
    // selection here would report a boundary the resolver correctly refused to
    // cross as an unanswerable question.
    let offending = selected
        .iter()
        .copied()
        .filter(|row| {
            row.tier == Some(NAME_ONLY_FALLBACK_TIER)
                && BoundaryStatus::from_label(row.boundary)
                    .is_some_and(|status| assertion.forbid_fallback_past.reached_by(status))
        })
        .collect::<Vec<_>>();
    if offending.is_empty() {
        return None;
    }
    let observed = offending
        .iter()
        .map(|row| row.boundary)
        .collect::<Vec<_>>()
        .join(", ");
    let mut violation = AssertionViolation::new(
        "reference",
        assertion.expectation(),
        Some(format!(
            "name_only_fallback selected at boundary(s) {observed}"
        )),
    );
    violation.actual_count = u64::try_from(offending.len()).unwrap_or(u64::MAX);
    violation.candidates = ordered_candidates(&offending, &considered);
    Some(violation)
}

fn evaluate_generation_assert<'rows>(
    assertion: &GenerationAssert,
    ast_ids: &[&str],
    sites_by_ast_id: &HashMap<&str, Vec<&'rows CodeQueryGenerationSite>>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let joined: Vec<&CodeQueryGenerationSite> = ast_ids
        .iter()
        .filter_map(|ast_id| sites_by_ast_id.get(ast_id))
        .flatten()
        .copied()
        .filter(|row| assertion.kind.is_none_or(|kind| row.kind == kind.label()))
        .collect();
    // A capture that addresses no generation site is not a subject this
    // assert is about, exactly as a role-less token is not a subject of a
    // resolution assert.
    if joined.is_empty() {
        return None;
    }
    for row in &joined {
        if row.input == "dynamic" {
            if assertion.forbid_dynamic {
                let mut violation = AssertionViolation::new(
                    "generation_site",
                    assertion.expectation(),
                    Some("a generation site with dynamic inputs".to_string()),
                );
                violation.actual_count = 1;
                violation.generation_sites = vec![row];
                return Some(violation);
            }
            // The generated set of a dynamic site is honestly unknown, so a
            // cardinality over it can neither pass nor fail.
            late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
            continue;
        }
        if let Some(cardinality) = assertion.cardinality {
            let actual = u32::try_from(row.generated_count).unwrap_or(u32::MAX);
            if !cardinality.satisfied_by(actual) {
                let mut violation = AssertionViolation::new(
                    "generation_site",
                    assertion.expectation(),
                    Some(format!(
                        "{} generated declaration(s): {}",
                        row.generated_count,
                        row.generated
                            .iter()
                            .map(|generated| generated.fq_name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )),
                );
                violation.actual_count = u64::from(actual);
                violation.generation_sites = vec![row];
                return Some(violation);
            }
        }
    }
    None
}

fn evaluate_declaration_state_assert<'rows>(
    assertion: &DeclarationStateAssert,
    ast_ids: &[&str],
    states_by_ast_id: &HashMap<String, Vec<&'rows DeclarationStateRow>>,
) -> Option<AssertionViolation<'rows>> {
    let joined: Vec<&DeclarationStateRow> = ast_ids
        .iter()
        .filter_map(|ast_id| states_by_ast_id.get(*ast_id))
        .flatten()
        .copied()
        .collect();
    // A capture whose node anchors no state row is not a subject this assert
    // is about.
    if joined.is_empty() {
        return None;
    }
    for row in &joined {
        let origin_ok = assertion
            .expect_origin
            .is_none_or(|origin| row.origin == origin);
        let declaration_only_ok = assertion
            .declaration_only
            .is_none_or(|expected| row.declaration_only == expected);
        let config_gated_ok = assertion
            .config_gated
            .is_none_or(|expected| row.config_gated == expected);
        if origin_ok && declaration_only_ok && config_gated_ok {
            continue;
        }
        let mut violation = AssertionViolation::new(
            "declaration_state",
            assertion.expectation(),
            Some(format!(
                "{} is {}{}{}",
                row.unit.fq_name(),
                row.origin.label(),
                if row.declaration_only {
                    ", declaration-only"
                } else {
                    ""
                },
                if row.config_gated {
                    ", config-gated"
                } else {
                    ""
                },
            )),
        );
        violation.actual_count = 1;
        return Some(violation);
    }
    None
}

/// Selected rows first, then every other considered row, so a reader sees the
/// answer before the alternatives it beat.
fn ordered_candidates<'rows>(
    leading: &[&'rows CodeQueryResolutionCandidate],
    considered: &[&'rows CodeQueryResolutionCandidate],
) -> Vec<&'rows CodeQueryResolutionCandidate> {
    let mut rows = leading.to_vec();
    for row in considered {
        if !rows.iter().any(|kept| kept.id == row.id) {
            rows.push(row);
        }
    }
    rows
}

fn binding_origin_for_capture<'rows>(
    subject: &AssertionSubject,
    relative_to: &str,
    ast_ids: &[&str],
    bindings_by_occurrence: &HashMap<(&str, &str), Vec<&'rows CodeQueryBinding>>,
    scopes_by_index: &HashMap<(&str, u32), &'rows CodeQueryLexicalScope>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<(
    &'rows CodeQueryBinding,
    &'rows CodeQueryLexicalScope,
    CodeQueryRange,
)> {
    let mut reached = Vec::new();
    for ast_id in ast_ids {
        if let Some(rows) = bindings_by_occurrence.get(&(subject.path.as_str(), *ast_id)) {
            reached.extend(rows.iter().copied().filter(|row| !row.shadowed));
        }
    }
    // No lexical binding is a complete answer; missing scope or capture rows
    // mean the adapter did not provide enough evidence.
    let binding = reached.first().copied()?;
    let Some(scope) = scopes_by_index
        .get(&(binding.path.as_str(), binding.declaring_scope_index))
        .copied()
    else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let Some(related) = subject
        .captures
        .get(relative_to)
        .and_then(|captures| captures.iter().find_map(|capture| capture.range))
    else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    assert_eq!(
        binding.path.as_str(),
        subject.path.as_str(),
        "a binding-of answer must belong to the file of the occurrence it was reached from"
    );
    assert_eq!(
        scope.path.as_str(),
        subject.path.as_str(),
        "a declaring scope must belong to the file of the binding that names it"
    );
    Some((binding, scope, related))
}

fn evaluate_binding_scope_assert<'rows>(
    assertion: &BindingScopeAssert,
    subject: &AssertionSubject,
    ast_ids: &[&str],
    bindings_by_occurrence: &HashMap<(&str, &str), Vec<&'rows CodeQueryBinding>>,
    scopes_by_index: &HashMap<(&str, u32), &'rows CodeQueryLexicalScope>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let (binding, scope, related) = binding_origin_for_capture(
        subject,
        &assertion.relative_to,
        ast_ids,
        bindings_by_occurrence,
        scopes_by_index,
        late_incomplete,
    )?;
    let contained = region_contains(related, scope.range);
    if assertion.containment.satisfied_by(contained) {
        return None;
    }
    let mut violation = AssertionViolation::new(
        "reference",
        assertion.expectation(),
        Some(format!(
            "binding `{}` is declared {} capture `{}`",
            binding.name,
            if contained { "inside" } else { "outside" },
            assertion.relative_to
        )),
    );
    violation.actual_count = 1;
    violation.binding = Some(binding);
    violation.declaring_scope = Some(scope);
    Some(violation)
}

/// The capture the assignment row family binds to an assignment's left
/// operand. It is internal to the evaluator: the value-origin family builds
/// the query, so no authored selector can collide with it.
const ASSIGNED_VALUE_CAPTURE: &str = "__bifrost_assigned_value";
const ORIGIN_LEFT_CAPTURE: &str = "__bifrost_origin_left";
const ORIGIN_LOOP_CAPTURE: &str = "__bifrost_origin_loop";
const ORIGIN_ITERABLE_CAPTURE: &str = "__bifrost_origin_iterable";
const ORIGIN_RIGHT_CAPTURE: &str = "__bifrost_origin_right";
const ORIGIN_LITERAL_CAPTURE_PREFIX: &str = "__bifrost_origin_literal_";

/// The refined loop-invariance predicate: where is the value read here
/// *established*?
///
/// Two origins count, and the requirement is over their union:
///
/// - the declaring scope of the binding in effect at the reference, which is
///   the question [`evaluate_binding_scope_assert`] asks on its own; and
/// - an explicit assignment target or classified loop-target site that reaches
///   that same binding, which is how a value declared once outside a loop but
///   overwritten on every pass is
///   distinguished from one that is genuinely re-used unchanged.
///
/// The join from a target is binding identity, never the spelled name: an
/// assignment to a different `values` in a nested scope writes a different
/// value and must not exempt this one.
fn evaluate_value_origin_assert<'rows>(
    assertion: &ValueOriginAssert,
    subject: &AssertionSubject,
    ast_ids: &[&str],
    bindings_by_occurrence: &HashMap<(&str, &str), Vec<&'rows CodeQueryBinding>>,
    scopes_by_index: &HashMap<(&str, u32), &'rows CodeQueryLexicalScope>,
    establishment_positions: &[(&str, CodeQueryRange)],
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let (binding, scope, related) = binding_origin_for_capture(
        subject,
        &assertion.relative_to,
        ast_ids,
        bindings_by_occurrence,
        scopes_by_index,
        late_incomplete,
    )?;

    let declared_inside = region_contains(related, scope.range);
    let mut established_at_site = false;
    for (ast_id, range) in establishment_positions {
        if !region_contains(related, *range) {
            continue;
        }
        let mut winners = bindings_by_occurrence
            .get(&(subject.path.as_str(), *ast_id))
            .into_iter()
            .flatten()
            .copied()
            .filter(|row| !row.shadowed);
        let Some(winner) = winners.next() else {
            // The retained event ledger distinguishes a missing join from no
            // event. Subject-side complete NoBinding remains a separate case.
            late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
            return None;
        };
        if winners.any(|other| !same_binding(other, winner)) {
            late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
            return None;
        }
        // Do not stop at a match: a later relevant event can still have a
        // missing or ambiguous answer that prevents this file's verdict.
        established_at_site |= same_binding(winner, binding);
    }
    let established_inside = declared_inside || established_at_site;
    if assertion.containment.satisfied_by(established_inside) {
        return None;
    }
    // State only what was checked. Under the `outside` polarity the violation
    // is an origin that *was* found inside, and naming which one is the
    // evidence; under `inside` it is the absence of both, and the message says
    // both absences rather than implying a search that did not happen.
    let observed = if established_inside {
        format!(
            "binding `{}` is established inside capture `{}`: {}",
            binding.name,
            assertion.relative_to,
            match (declared_inside, established_at_site) {
                (true, true) => "declared there, and established at a target there",
                (true, false) => "declared there",
                (false, true) => "established at a target there",
                (false, false) => unreachable!("an established origin is one of the two"),
            }
        )
    } else {
        format!(
            "binding `{}` is declared outside capture `{}`, and no supported establishment site inside it reaches that binding",
            binding.name, assertion.relative_to
        )
    };
    let mut violation =
        AssertionViolation::new("reference", assertion.expectation(), Some(observed));
    violation.actual_count = 1;
    violation.binding = Some(binding);
    violation.declaring_scope = Some(scope);
    Some(violation)
}

/// The regions every value-origin assert of this policy compares against, for
/// the subjects of one file. Establishment sites outside all of them cannot
/// exempt any subject, so only in-region occurrences need binding-of queries.
fn value_origin_regions(
    spec: &AssertionPolicySpec,
    file_subjects: &[&AssertionSubject],
) -> Vec<CodeQueryRange> {
    let mut regions = Vec::new();
    for assertion in &spec.asserts {
        let PolicyAssert::ValueOrigin(assertion) = assertion else {
            continue;
        };
        for subject in file_subjects {
            let Some(captures) = subject.captures.get(&assertion.relative_to) else {
                continue;
            };
            regions.extend(captures.iter().filter_map(|capture| capture.range));
        }
    }
    regions
}

fn region_contains_any(regions: &[CodeQueryRange], inner: CodeQueryRange) -> bool {
    regions.iter().any(|outer| region_contains(*outer, inner))
}

/// Original establishment tokens, before their binding-of answers select the
/// canonical identity. Assignment captures and raw loop-variable binding rows
/// retain a discovered site even when the later occurrence join produces no row.
fn establishment_sites<'rows>(
    results: &'rows [CodeQueryResultItem],
    regions: &[CodeQueryRange],
    incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Vec<(&'rows str, CodeQueryRange)> {
    let mut sites = Vec::new();
    let mut retain = |ast_id: Option<&'rows str>, range: Option<CodeQueryRange>| {
        let Some(range) = range else {
            incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
            return;
        };
        if !region_contains_any(regions, range) {
            return;
        }
        match ast_id {
            Some(ast_id) => sites.push((ast_id, range)),
            None => incomplete.push(PolicyIncompleteReason::CapabilityIncomplete),
        }
    };
    for item in results {
        match &item.value {
            CodeQueryResultValue::StructuralMatch { value } => {
                for capture in &value.captures {
                    if capture.name == ASSIGNED_VALUE_CAPTURE {
                        retain(capture.ast_id.as_deref(), capture.range);
                    }
                }
            }
            CodeQueryResultValue::Binding { value } => {
                retain(value.ast_id.as_deref(), Some(value.range));
            }
            _ => unreachable!("establishment queries return assignment captures or binding rows"),
        }
    }
    sites
}

/// Whether two binding-of rows name the same binder. Rows reached from two
/// occurrences are two rows of one binding, so identity is the binder token's
/// file and byte interval rather than the row's own id.
fn same_binding(left: &CodeQueryBinding, right: &CodeQueryBinding) -> bool {
    left.path == right.path
        && left.start_byte == right.start_byte
        && left.end_byte == right.end_byte
}

/// The subject rows of one assertion run, as the rows every consumer joins on.
///
/// The rows arrive as the same serializable projection a match policy's
/// adapter consumes, on both the whole-run path and the unit path, so a subject
/// cannot differ by which execution produced it.
fn collect_assertion_subjects(
    results: &[UnitRowItem],
    evidence: &[UnitRowEvidence],
) -> Result<Vec<AssertionSubject>, &'static str> {
    if results.len() != evidence.len() {
        return Err("assertion subject rows and their detailed evidence disagree");
    }
    let mut subjects = Vec::with_capacity(results.len());
    for (item, evidence) in results.iter().zip(evidence) {
        let (node_range, row_captures) = match &item.terminal {
            Some(UnitRowItemTerminal::StructuralMatch {
                node_range,
                captures,
                ..
            }) => (*node_range, captures.as_slice()),
            Some(UnitRowItemTerminal::CallEffect { captures }) => (item.range, captures.as_slice()),
            _ => {
                return Err(
                    "an assertion subject selector must produce structural matches carrying captures",
                );
            }
        };
        let Ok(path) = WorkspaceRelativePath::new(evidence.rel_path.as_ref()) else {
            return Err("an assertion subject row has no workspace-relative path");
        };
        let (Some(byte_span), Some(range)) = (evidence.byte_span.as_ref(), node_range) else {
            return Err("an assertion subject row is missing its exact source span");
        };
        let Ok(location) = policy_span_location(path.clone(), byte_span, range) else {
            return Err("an assertion subject row span could not be projected");
        };
        let mut captures: HashMap<String, Vec<SubjectCapture>> = HashMap::new();
        let mut captures_without_ast_id = Vec::new();
        for capture in row_captures {
            if capture.ast_id.is_none() {
                captures_without_ast_id.push(capture.name.to_string());
            }
            captures
                .entry(capture.name.to_string())
                .or_default()
                .push(SubjectCapture {
                    ast_id: capture.ast_id.as_ref().map(ToString::to_string),
                    kind: capture.kind.clone(),
                    range: capture.range,
                });
        }
        subjects.push(AssertionSubject {
            path,
            location,
            captures,
            captures_without_ast_id,
        });
    }
    Ok(subjects)
}

fn assertion_occurrence_query(
    paths: &[&str],
    roles: &[OccurrenceRole],
    steps: Vec<QueryStep>,
    budget: &PolicyBudget,
) -> Result<CodeQuery, &'static str> {
    // An empty exact-path list is an unrestricted seed; a caller with no
    // subject files must skip the query instead of scanning the workspace.
    assert!(
        !paths.is_empty(),
        "assertion row queries require subject paths"
    );
    let Ok(seed) = OccurrenceSeed::for_exact_paths(paths.iter().copied(), roles.to_vec()) else {
        return Err("an assertion subject path is not a valid scan pattern");
    };
    Ok(assertion_code_query(
        CodeQueryPlan {
            source: CodeQueryPlanSource::Occurrences(Box::new(seed)),
            steps,
        },
        budget,
    ))
}

/// Preserve the query's visible row fields and append fields read by a later
/// relational operator. The terminal project makes the consumer visible to
/// RQL's ordinary lazy target planner, after that query's earlier filters.
fn append_occurrence_target_projection(
    query: &mut CodeQuery,
    target_fields: &[&'static str],
) -> Result<(), &'static str> {
    if target_fields.is_empty() {
        return Ok(());
    }
    let Ok((kind, fields)) = query.validate_row_fields() else {
        return Err("a relational target consumer has an invalid row query");
    };
    if kind != QueryValueKind::Occurrence {
        return Ok(());
    }

    let mut columns = fields
        .into_iter()
        .map(
            |(name, _)| brokk_bifrost_rql_api::query::QueryRowProjectionColumn {
                source: name.clone(),
                name,
            },
        )
        .collect::<Vec<_>>();
    for &field in target_fields {
        if !columns.iter().any(|column| column.name == field) {
            columns.push(brokk_bifrost_rql_api::query::QueryRowProjectionColumn {
                source: field.to_owned(),
                name: field.to_owned(),
            });
        }
    }
    query.plan.steps.push(QueryStep::Project(columns));
    Ok(())
}

/// Full detail preserves the capture AST identities every assertion join uses.
fn assertion_code_query(plan: CodeQueryPlan, budget: &PolicyBudget) -> CodeQuery {
    CodeQuery {
        schema_version: SCHEMA_VERSION,
        plan,
        limit: budget.query_limits().max_pipeline_rows,
        result_detail: CodeQueryResultDetail::Full,
        execution_mode: Default::default(),
    }
}

fn assertion_where_globs(
    paths: &[&str],
    empty_paths_message: &'static str,
) -> Result<brokk_bifrost_rql_api::query::QueryPathScope, &'static str> {
    assert!(!paths.is_empty(), "{empty_paths_message}");
    exact_path_globs(paths.iter().copied())
        .map_err(|_| "an assertion subject path is not a valid scan pattern")
}

fn assertion_seed_code_query(
    paths: &[&str],
    languages: Vec<brokk_bifrost_analysis::analyzer::Language>,
    root: Pattern,
    budget: &PolicyBudget,
    empty_paths_message: &'static str,
) -> Result<CodeQuery, &'static str> {
    let where_globs = assertion_where_globs(paths, empty_paths_message)?;
    Ok(assertion_code_query(
        CodeQueryPlan {
            source: CodeQueryPlanSource::Seed(Box::new(CodeQuerySeed {
                where_globs,
                languages,
                root,
                inside: None,
                inside_decl: None,
                inside_iteration: None,
                not_inside: None,
            })),
            steps: Vec::new(),
        },
        budget,
    ))
}

/// Every assignment of the subject file whose left operand is a named value,
/// with that operand captured so its binding-of answer can be joined.
///
/// Assignment targets can be binders as well as value references. Both roles
/// participate in the binding-of join: a binder's declaring scope can be
/// outside the region even when the assignment establishes its value inside
/// it, as with Python's function-scoped locals.
fn assertion_assignment_query(
    paths: &[&str],
    budget: &PolicyBudget,
) -> Result<CodeQuery, &'static str> {
    let assigned = Pattern {
        kinds: vec![NormalizedKind::Identifier],
        capture: Some(ASSIGNED_VALUE_CAPTURE.to_owned()),
        ..Pattern::default()
    };
    let root = Pattern {
        kinds: vec![NormalizedKind::Assignment],
        left: Some(Box::new(assigned)),
        ..Pattern::default()
    };
    assertion_seed_code_query(
        paths,
        Vec::new(),
        root,
        budget,
        "assertion assignment queries require subject paths",
    )
}

/// Raw already-classified loop-variable tokens, independent of lexical owning
/// scope. Retain their identity before a later occurrence projection can drop it. This is supported binding evidence, not every language's iteration
/// write: existing-variable targets need not introduce a LoopVariable row.
fn assertion_iteration_binding_query(
    paths: &[&str],
    budget: &PolicyBudget,
) -> Result<CodeQuery, &'static str> {
    Ok(assertion_code_query(
        CodeQueryPlan {
            source: CodeQueryPlanSource::Bindings(Box::new(BindingSeed {
                where_globs: assertion_where_globs(
                    paths,
                    "iteration origins require subject paths",
                )?,
                languages: Vec::new(),
                filter: BindingFilter {
                    kinds: vec![BindingKind::LoopVariable],
                    ..BindingFilter::default()
                },
            })),
            steps: Vec::new(),
        },
        budget,
    ))
}

/// Every for-each loop of the subject file with its iterated expression
/// captured, for the origin-shape family (#2647). The `iterable` sub-pattern
/// is deliberately unconstrained: whatever expression the loop iterates, the
/// map must know it, and the assert decides what qualifies.
fn origin_shape_iterable_query(
    paths: &[&str],
    budget: &PolicyBudget,
) -> Result<CodeQuery, &'static str> {
    let iterable = Pattern {
        capture: Some(ORIGIN_ITERABLE_CAPTURE.to_owned()),
        ..Pattern::default()
    };
    let root = Pattern {
        kinds: vec![NormalizedKind::ForLoop],
        iterable: Some(Box::new(iterable)),
        capture: Some(ORIGIN_LOOP_CAPTURE.to_owned()),
        ..Pattern::default()
    };
    assertion_seed_code_query(
        paths,
        Vec::new(),
        root,
        budget,
        "assertion row queries require subject paths",
    )
}

/// Every assignment in a language with supported declarator-origin evidence,
/// with both operands captured, for the origin-shape family (#2647). Unlike
/// [`assertion_assignment_query`], the left operand is joined two ways -- by
/// binding-of row for a reassignment, and by binder AST identity for a
/// declaration initializer -- and the right operand is captured because *it*
/// is the establishing value whose shape the assert checks. Python's
/// assignment rows do not establish this proof, so Python collections remain
/// open when reached through a local name; direct iterable literals are still
/// checked by `origin_shape_literal_query`.
fn origin_shape_assignment_query(
    paths: &[&str],
    budget: &PolicyBudget,
) -> Result<CodeQuery, &'static str> {
    let left = Pattern {
        kinds: vec![NormalizedKind::Identifier],
        capture: Some(ORIGIN_LEFT_CAPTURE.to_owned()),
        ..Pattern::default()
    };
    let right = Pattern {
        capture: Some(ORIGIN_RIGHT_CAPTURE.to_owned()),
        ..Pattern::default()
    };
    let root = Pattern {
        kinds: vec![NormalizedKind::Assignment],
        left: Some(Box::new(left)),
        right: Some(Box::new(right)),
        ..Pattern::default()
    };
    assertion_seed_code_query(
        paths,
        vec![
            brokk_bifrost_analysis::analyzer::Language::Java,
            brokk_bifrost_analysis::analyzer::Language::JavaScript,
            brokk_bifrost_analysis::analyzer::Language::TypeScript,
            brokk_bifrost_analysis::analyzer::Language::Rust,
        ],
        root,
        budget,
        "assertion row queries require subject paths",
    )
}

/// Every collection literal of the subject file with at most `max_elements`
/// elements, for the origin-shape family (#2647). The normalized model gives
/// lists and tuples their own kinds, while sets and dictionaries use
/// `collection_literal`, so query all three exact kinds. The element bound
/// rides the arity predicate, which counts the literal's `elements` role edges
/// the same way it counts a call's `args`.
fn origin_shape_literal_query(
    file: &ProjectFile,
    path: &str,
    max_elements: u32,
    budget: &PolicyBudget,
) -> Result<Option<CodeQuery>, &'static str> {
    // Composite literal arity cannot bound Go structs or sparse arrays/slices.
    // Do not seed a Go query at all; other files keep file-scoped capability.
    if language_for_file(file) == Language::Go {
        return Ok(None);
    }
    let where_globs =
        assertion_where_globs(&[path], "assertion row queries require subject paths")?;
    let branch = |kinds, languages| CodeQueryPlan {
        source: CodeQueryPlanSource::Seed(Box::new(CodeQuerySeed {
            where_globs: where_globs.clone(),
            languages,
            root: Pattern {
                kinds,
                // At least one element: a Rust repeat array emits no element
                // edges precisely so it can never qualify, and an empty
                // display literal has nothing bounded to prove either.
                arity: Some(ArityConstraint {
                    min: Some(1),
                    max: Some(max_elements),
                }),
                capture: Some(format!("{ORIGIN_LITERAL_CAPTURE_PREFIX}{max_elements}")),
                ..Pattern::default()
            },
            inside: None,
            inside_decl: None,
            inside_iteration: None,
            not_inside: None,
        })),
        steps: Vec::new(),
    };
    Ok(Some(assertion_code_query(
        CodeQueryPlan {
            source: CodeQueryPlanSource::Set {
                op: brokk_bifrost_rql_api::query::SetOperator::Union,
                branches: vec![
                    branch(vec![NormalizedKind::CollectionLiteral], Vec::new()),
                    branch(
                        vec![NormalizedKind::ListLiteral, NormalizedKind::TupleLiteral],
                        vec![brokk_bifrost_analysis::analyzer::Language::Python],
                    ),
                ],
            },
            steps: Vec::new(),
        },
        budget,
    )))
}

#[cfg(test)]
mod origin_shape_literal_query_tests {
    use super::*;

    #[test]
    fn origin_shape_literal_query_excludes_go() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
        use brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace;
        let project = crate::inline_project::InlineTestProject::with_language(Language::Go)
            .file("main.go", "package p\ntype T struct { X int }\nvar a = T{X: 1}\nvar b = [1000000]int{1}\nvar c = []int{1000000: 1}\nvar d = [...]int{1000000: 1}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let budget = PolicyBudget::default();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let control = CodeQuery::from_source("(language go (collection_literal))").unwrap();
        let control = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &flow,
            &control,
            budget.query_limits(),
            None,
        );
        assert_eq!(control.result.results.len(), 4, "{control:?}");
        let file = ProjectFile::new(project.root().to_path_buf(), "main.go");
        assert!(
            origin_shape_literal_query(&file, "main.go", 8, &budget)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn origin_shape_literal_query_keeps_mixed_workspace_file_scoped() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
        use brokk_bifrost_rql::structural::search::execute_code_query_detailed_eager_index_workspace;
        let project = crate::inline_project::InlineTestProject::new()
            .file("main.js", "const values = [1, 2];")
            .file("other.kt", "fun test() = 1")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let budget = PolicyBudget::default();
        let file = ProjectFile::new(project.root().to_path_buf(), "main.js");
        assert_eq!(language_for_file(&file), Language::JavaScript);
        let query = origin_shape_literal_query(&file, "main.js", 8, &budget)
            .unwrap()
            .unwrap();
        let result = execute_code_query_detailed_eager_index_workspace(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            budget.query_limits(),
            None,
        );
        assert_eq!(
            result.result.completion(),
            CodeQueryCompletion::Complete,
            "{result:?}"
        );
        assert_eq!(result.result.results.len(), 1, "{result:?}");
    }
}

/// The exclusion half of a review-prompt policy (#2647): does the value read
/// at the `at` capture provably originate from a collection literal with at
/// most `max_elements` elements?
///
/// The polarity is inverted relative to every other family. The others
/// abstain when the subject is out of evidence, because their finding is a
/// positive claim; here the finding is the *review prompt the subject match
/// already earned*, and the assert only withdraws it on positive proof of the
/// bounded-literal shape. Everything short of proof -- the capture absent on
/// this subject row, a reference with no lexical binding, no establishing
/// initializer in evidence, an unjoinable initializer, or any establishing
/// initializer that is not a small collection literal -- keeps the finding.
fn evaluate_origin_shape_assert<'rows>(
    assertion: &OriginShapeAssert,
    subject: &AssertionSubject,
    bindings_by_occurrence: &HashMap<(&str, &str), Vec<&'rows CodeQueryBinding>>,
    origin_iterables: &HashMap<&str, Vec<&str>>,
    origin_assignments: &[(&str, Option<&str>)],
    origin_literals: &HashMap<u32, HashSet<&str>>,
) -> Option<AssertionViolation<'rows>> {
    let violation = |observed: String, binding: Option<&'rows CodeQueryBinding>| {
        let mut violation =
            AssertionViolation::new("reference", assertion.expectation(), Some(observed));
        violation.actual_count = 1;
        violation.binding = binding;
        Some(violation)
    };
    let empty = HashSet::new();
    let literals = origin_literals
        .get(&assertion.max_elements)
        .unwrap_or(&empty);

    let Some(captures) = subject.captures.get(&assertion.at) else {
        return violation(
            format!(
                "capture `{}` is not bound on this subject, so the iterated value is out of evidence",
                assertion.at
            ),
            None,
        );
    };
    let loop_ids: Vec<&str> = captures
        .iter()
        .filter_map(|capture| capture.ast_id.as_deref())
        .collect();
    if loop_ids.is_empty() {
        return violation(
            format!(
                "capture `{}` carries no AST identity, so the iterated value is out of evidence",
                assertion.at
            ),
            None,
        );
    }
    // The captured loop joins to its iterated expression by AST identity. A
    // loop with no iterable row -- a while loop, a counting for, an adapter
    // that could not attach the edge -- has an unknown iteration source.
    let ast_ids: Vec<&str> = loop_ids
        .iter()
        .filter_map(|loop_id| origin_iterables.get(loop_id))
        .flatten()
        .copied()
        .collect();
    if ast_ids.is_empty() {
        return violation(
            "the enclosing loop does not iterate an expression in evidence, so the iteration source is unknown".to_owned(),
            None,
        );
    }

    // Direct case: the captured expression is itself a qualifying literal.
    if ast_ids.iter().all(|ast_id| literals.contains(ast_id)) {
        return None;
    }

    let mut reached: Vec<&CodeQueryBinding> = Vec::new();
    for ast_id in &ast_ids {
        if let Some(rows) = bindings_by_occurrence.get(&(subject.path.as_str(), *ast_id)) {
            reached.extend(rows.iter().copied().filter(|row| !row.shadowed));
        }
    }
    let Some(binding) = reached.first().copied() else {
        return violation(
            "the iterated expression is not a qualifying literal and resolves to no lexical binding".to_owned(),
            None,
        );
    };

    // Establishing initializers: the declaration initializer joins by the
    // binder token's AST identity, a reassignment by its left operand's
    // binding-of row. Identity, never the spelled name.
    let mut establishing: Vec<Option<&str>> = Vec::new();
    for (left, right) in origin_assignments {
        let is_declaration_initializer = binding.ast_id.as_deref() == Some(*left);
        let reaches_binding = bindings_by_occurrence
            .get(&(subject.path.as_str(), *left))
            .is_some_and(|rows| {
                rows.iter()
                    .filter(|row| !row.shadowed)
                    .any(|row| same_binding(row, binding))
            });
        if is_declaration_initializer || reaches_binding {
            establishing.push(*right);
        }
    }
    if establishing.is_empty() {
        return violation(
            format!(
                "binding `{}` has no establishing initializer in evidence",
                binding.name
            ),
            Some(binding),
        );
    }
    let all_literal = establishing
        .iter()
        .all(|right| right.is_some_and(|ast_id| literals.contains(ast_id)));
    if all_literal {
        return None;
    }
    violation(
        format!(
            "binding `{}` is established by an initializer that is not a collection literal with at most {} elements",
            binding.name, assertion.max_elements
        ),
        Some(binding),
    )
}

/// Every scope of the subject files, so a binding's declaring scope index can
/// be projected to the interval a containment assert compares against.
fn assertion_scope_query(paths: &[&str], budget: &PolicyBudget) -> Result<CodeQuery, &'static str> {
    assert!(
        !paths.is_empty(),
        "assertion scope queries require subject paths"
    );
    let Ok(seed) = ScopeSeed::for_exact_paths(paths.iter().copied()) else {
        return Err("an assertion subject path is not a valid scan pattern");
    };
    Ok(assertion_code_query(
        CodeQueryPlan {
            source: CodeQueryPlanSource::Scopes(Box::new(seed)),
            steps: Vec::new(),
        },
        budget,
    ))
}

/// Every generation site of the subject files, joined to captures by the
/// site's own AST identity (#1476).
fn assertion_generation_query(
    paths: &[&str],
    budget: &PolicyBudget,
) -> Result<CodeQuery, &'static str> {
    // An empty exact-path list is an unrestricted seed; a caller with no
    // subject files must skip the query instead of scanning the workspace.
    assert!(
        !paths.is_empty(),
        "assertion generation queries require subject paths"
    );
    let Ok(seed) = GenerationSiteSeed::for_exact_paths(paths.iter().copied()) else {
        return Err("an assertion subject path is not a valid scan pattern");
    };
    Ok(assertion_code_query(
        CodeQueryPlan {
            source: CodeQueryPlanSource::GenerationSites(Box::new(seed)),
            steps: Vec::new(),
        },
        budget,
    ))
}

fn assertion_related_locations(
    subject: &AssertionSubject,
    violation: &AssertionViolation<'_>,
    budget: &PolicyBudget,
    related_truncated: &mut bool,
    omitted_related: &mut u64,
) -> Result<Vec<RelatedPolicyLocation>, ()> {
    let mut related = vec![
        RelatedPolicyLocation::try_new(
            PolicyLocationRelationship::Subject,
            subject.location.clone(),
            Vec::new(),
        )
        .map_err(|_| ())?,
    ];
    if violation.occurrences.is_empty()
        && violation.candidates.is_empty()
        && violation.binding.is_none()
        && violation.generation_sites.is_empty()
        && violation.extra_locations.is_empty()
    {
        // An absence violation has no offending row to point at, so the place
        // the row was expected is the subject node itself.
        related.push(
            RelatedPolicyLocation::try_new(
                PolicyLocationRelationship::ExpectedOccurrence,
                subject.location.clone(),
                Vec::new(),
            )
            .map_err(|_| ())?,
        );
    }
    let mut push = |relationship: PolicyLocationRelationship,
                    location: PolicySourceLocation,
                    related: &mut Vec<RelatedPolicyLocation>|
     -> Result<(), ()> {
        if related.len() >= budget.max_related_locations_per_finding() {
            *related_truncated = true;
            *omitted_related = omitted_related.saturating_add(1);
            return Ok(());
        }
        related.push(
            RelatedPolicyLocation::try_new(relationship, location, Vec::new()).map_err(|_| ())?,
        );
        Ok(())
    };
    for row in &violation.occurrences {
        let location = occurrence_row_location(&subject.path, row)?;
        push(
            PolicyLocationRelationship::ActualOccurrence,
            location,
            &mut related,
        )?;
    }
    for (index, row) in violation.candidates.iter().enumerate() {
        let relationship = if index == 0 && row.outcome == SELECTED_OUTCOME {
            PolicyLocationRelationship::SelectedCandidate
        } else {
            PolicyLocationRelationship::ConsideredCandidate
        };
        push(relationship, candidate_row_location(row)?, &mut related)?;
    }
    for row in &violation.generation_sites {
        let path = WorkspaceRelativePath::new(&row.path).map_err(|_| ())?;
        push(
            PolicyLocationRelationship::GenerationSite,
            policy_span_location(path.clone(), &(row.start_byte..row.end_byte), row.range)?,
            &mut related,
        )?;
        for generated in &row.generated {
            push(
                PolicyLocationRelationship::GeneratedDeclaration,
                policy_span_location(
                    path.clone(),
                    &(generated.argument_start_byte..generated.argument_end_byte),
                    generated.argument_range,
                )?,
                &mut related,
            )?;
        }
    }
    for location in &violation.derivation_locations {
        push(
            PolicyLocationRelationship::Evidence,
            location.clone(),
            &mut related,
        )?;
    }
    if let Some(binding) = violation.binding {
        push(
            PolicyLocationRelationship::BindingOf,
            binding_row_location(binding)?,
            &mut related,
        )?;
    }
    if let Some(scope) = violation.declaring_scope {
        push(
            PolicyLocationRelationship::DeclaringScope,
            scope_row_location(scope)?,
            &mut related,
        )?;
    }
    for (relationship, location) in &violation.extra_locations {
        push(*relationship, location.clone(), &mut related)?;
    }
    Ok(related)
}

/// Producer access for the canonical, route, and round-trip families, which
/// read the analyzer's identity producers directly rather than query rows:
/// their inputs are `CodeUnit`s, which no serialized row carries. Occurrence
/// derivations are memoised per file, and a policy without these families
/// never constructs this at all.
struct IdentityAssertSupport {
    files_by_path: HashMap<String, ProjectFile>,
    occurrences: HashMap<String, std::sync::Arc<OccurrenceFileResult>>,
}

impl IdentityAssertSupport {
    fn new(analyzer: &dyn IAnalyzer) -> Self {
        let mut files_by_path = HashMap::new();
        for file in analyzer.analyzed_files() {
            files_by_path.insert(workspace_relative_key(&file), file);
        }
        Self {
            files_by_path,
            occurrences: HashMap::new(),
        }
    }

    fn file(&self, path: &WorkspaceRelativePath) -> Option<&ProjectFile> {
        self.files_by_path.get(path.as_str())
    }

    /// The internal occurrence rows of one file. `None` on cancellation or an
    /// unknown path; a caller records the gap rather than passing silently.
    fn rows(
        &mut self,
        analyzer: &dyn IAnalyzer,
        path: &WorkspaceRelativePath,
        cancellation: Option<&CancellationToken>,
    ) -> Option<std::sync::Arc<OccurrenceFileResult>> {
        if let Some(cached) = self.occurrences.get(path.as_str()) {
            return Some(std::sync::Arc::clone(cached));
        }
        let file = self.files_by_path.get(path.as_str())?.clone();
        let token = cancellation.cloned().unwrap_or_default();
        let derived = occurrences_for_file(analyzer, &file, &token).ok()?;
        let derived = std::sync::Arc::new(derived);
        self.occurrences
            .insert(path.as_str().to_string(), std::sync::Arc::clone(&derived));
        Some(derived)
    }
}

/// The stable workspace-relative key an analyzed file is addressed by: path
/// components joined with `/`, matching how subject paths are rendered.
fn workspace_relative_key(file: &ProjectFile) -> String {
    workspace_relative_slash_path(file.rel_path())
}

/// The declarations one internal occurrence row names: its resolved targets
/// for a reference-class token, or the declared unit itself for a
/// declaration-name token.
fn row_declarations(row: &InternalOccurrenceRow) -> Option<Vec<CodeUnit>> {
    match &row.target {
        InternalOccurrenceTarget::Resolved(units) => Some(units.clone()),
        InternalOccurrenceTarget::None => row
            .enclosing
            .as_ref()
            .map(|unit| vec![unit.clone()])
            .filter(|_| row.class == InternalOccurrenceClass::Declaration),
        // These comparisons currently model source CodeUnit identities only.
        // Treating a modeled symbol as an empty set could prove two references
        // to the same model distinct; mixed source/model identity is not modeled.
        InternalOccurrenceTarget::ModeledExternal(_) => None,
        InternalOccurrenceTarget::Lexical(_) | InternalOccurrenceTarget::Unresolved(_) => None,
        // The identity families derive their own rows with targets; a row
        // without them cannot answer this question, and saying "no
        // declarations" would be a claim the row does not support.
        InternalOccurrenceTarget::NotDerived => None,
    }
}

/// The internal row of one role joined to one capture's AST ids.
fn internal_row_by_ast<'rows>(
    rows: &'rows OccurrenceFileResult,
    ast_ids: &[&str],
    role: OccurrenceRole,
) -> Option<&'rows InternalOccurrenceRow> {
    rows.rows
        .iter()
        .find(|row| row.role == role && ast_ids.contains(&row.ast_id().as_str()))
}

fn evaluate_canonical_assert<'rows>(
    assertion: &CanonicalAssert,
    subject: &AssertionSubject,
    ast_ids: &[&str],
    equals_ids: &[&str],
    support: &mut IdentityAssertSupport,
    context: &PolicyEvaluationContext<'_>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let Some(rows) = support.rows(context.analyzer, &subject.path, context.cancellation) else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let subject_row = internal_row_by_ast(&rows, ast_ids, assertion.role)?;
    // The compared capture without a row of its role is not a pair this
    // assert is about; a resolver that could not answer either token is.
    let compared_row = internal_row_by_ast(&rows, equals_ids, assertion.equals_role)?;
    let (Some(subject_units), Some(compared_units)) = (
        row_declarations(subject_row),
        row_declarations(compared_row),
    ) else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let subject_identities: Vec<_> = subject_units
        .iter()
        .map(|unit| canonical_identity_of(context.analyzer, unit))
        .collect();
    let compared_identities: Vec<_> = compared_units
        .iter()
        .map(|unit| canonical_identity_of(context.analyzer, unit))
        .collect();
    let shared = subject_identities
        .iter()
        .any(|identity| compared_identities.contains(identity));
    let violated = if assertion.distinct { shared } else { !shared };
    if !violated {
        return None;
    }
    let mut violation = AssertionViolation::new(
        "reference",
        assertion.expectation(),
        Some(format!(
            "subject resolves to [{}]; `{}` resolves to [{}]",
            identity_renderings(&subject_identities),
            assertion.equals,
            identity_renderings(&compared_identities),
        )),
    );
    violation.actual_count = u64::try_from(subject_identities.len()).unwrap_or(u64::MAX);
    if let Ok(location) = internal_row_location(&subject.path, compared_row) {
        violation
            .extra_locations
            .push((PolicyLocationRelationship::Evidence, location));
    }
    Some(violation)
}

fn identity_renderings(identities: &[CanonicalIdentity]) -> String {
    identities
        .iter()
        .map(|identity| {
            format!(
                "{} {} {}",
                identity.namespace.label(),
                identity.diagnostic_rendering(),
                match identity.generic_arity {
                    Some(arity) => format!("<{arity}>"),
                    None => String::new(),
                }
            )
            .trim_end()
            .to_string()
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn internal_row_location(
    path: &WorkspaceRelativePath,
    row: &InternalOccurrenceRow,
) -> Result<PolicySourceLocation, ()> {
    policy_span_location(
        path.clone(),
        &(row.range.start_byte..row.range.end_byte),
        CodeQueryRange {
            start_line: row.range.start_line,
            start_column: 1,
            end_line: row.range.end_line,
            end_column: 1,
        },
    )
}

fn evaluate_route_assert<'rows>(
    assertion: &RouteAssert,
    subject: &AssertionSubject,
    ast_ids: &[&str],
    to_ids: &[&str],
    support: &mut IdentityAssertSupport,
    context: &PolicyEvaluationContext<'_>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let Some(rows) = support.rows(context.analyzer, &subject.path, context.cancellation) else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let subject_row = internal_row_by_ast(&rows, ast_ids, assertion.role)?;
    let target_row = internal_row_by_ast(&rows, to_ids, assertion.to_role)?;
    let Some(targets) = row_declarations(target_row) else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let Some(file) = support.file(&subject.path).cloned() else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };

    // An adapter that supplies no route relations at all cannot state the
    // absence of a route, so a missing route there is a capability gap.
    if !file_supplies_route_relations(&file) {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    }

    // The traversal follows the identity-preserving hops plus whatever `:via`
    // names explicitly: a route is about one identity flowing, and letting the
    // walk wander through projection hops (nested owners, partial parts) would
    // terminate it at a *different* identity than the one the site names --
    // the same trap the round-trip check documents.
    let mut allowed: Vec<RouteHopKind> = IDENTITY_PRESERVING_HOPS.to_vec();
    if let Some(via) = assertion.via
        && !allowed.contains(&via)
    {
        allowed.push(via);
    }
    if let Some(forbidden) = assertion.forbid {
        allowed.retain(|kind| *kind != forbidden);
    }
    let allowed = Some(allowed);
    // Relation rows anchor at import/export sites; every other token's route
    // starts at what it resolves to. A site with no outgoing rows is not
    // evidence of no route, so both starts are walked: the site's own rows
    // where they exist, and the resolved declarations' otherwise.
    let mut starts = vec![RouteEndpoint::Site {
        file,
        range: subject_row.range,
        name: subject_row.effective_spelling().to_owned(),
    }];
    if let Some(subject_units) = row_declarations(subject_row) {
        for unit in subject_units {
            starts.push(RouteEndpoint::Declaration(unit));
        }
    }
    let token = context.cancellation.cloned().unwrap_or_default();
    let mut routes = Vec::new();
    for start in &starts {
        let Ok(mut from_start) =
            identity_routes_from(context.analyzer, start, allowed.as_deref(), &token)
        else {
            late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
            return None;
        };
        routes.append(&mut from_start);
    }

    let matched = routes.iter().any(|route| {
        route
            .terminal_declaration()
            .is_some_and(|terminal| targets.contains(terminal))
            && assertion
                .via
                .is_none_or(|via| route.hops.iter().any(|hop| hop.kind == via))
    });
    if matched {
        return None;
    }
    // A traversal that could not run to completion is not evidence of absence.
    if routes.iter().any(|route| {
        matches!(
            route.termination,
            RouteTermination::Cycle
                | RouteTermination::FanOutTruncated
                | RouteTermination::DepthTruncated
                | RouteTermination::Incomplete
        )
    }) {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    }

    let mut violation = AssertionViolation::new(
        "reference",
        assertion.expectation(),
        Some(format!(
            "{} terminal route(s) observed, none reaching the target through the required hops",
            routes
                .iter()
                .filter(|route| route.termination == RouteTermination::Terminal)
                .count()
        )),
    );
    if let Ok(location) = internal_row_location(&subject.path, target_row) {
        violation
            .extra_locations
            .push((PolicyLocationRelationship::Evidence, location));
    }
    Some(violation)
}

fn evaluate_round_trip_assert<'rows>(
    assertion: &RoundTripAssert,
    subject: &AssertionSubject,
    ast_ids: &[&str],
    support: &mut IdentityAssertSupport,
    context: &PolicyEvaluationContext<'_>,
    late_incomplete: &mut Vec<PolicyIncompleteReason>,
) -> Option<AssertionViolation<'rows>> {
    let Some(rows) = support.rows(context.analyzer, &subject.path, context.cancellation) else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let subject_row = internal_row_by_ast(&rows, ast_ids, assertion.role)?;
    let Some(file) = support.file(&subject.path).cloned() else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let token = context.cancellation.cloned().unwrap_or_default();
    let start = RouteEndpoint::Site {
        file: file.clone(),
        range: subject_row.range,
        name: subject_row.effective_spelling().to_owned(),
    };
    // The inverse enumeration needs every file a forward terminal lives in:
    // a facade's origin is in another file, and inverse edges over the
    // subject file alone could never reach back across it.
    let Ok(forward) = identity_routes_from(
        context.analyzer,
        &start,
        Some(IDENTITY_PRESERVING_HOPS),
        &token,
    ) else {
        late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
        return None;
    };
    let mut scope = vec![file.clone()];
    for route in &forward {
        if let Some(terminal) = route.terminal_declaration()
            && !scope.contains(terminal.source())
        {
            scope.push(terminal.source().clone());
        }
    }
    let outcome = round_trip_from_site(
        context.analyzer,
        &file,
        subject_row.range,
        subject_row.effective_spelling(),
        &scope,
        &token,
    );
    match outcome {
        Ok(RoundTripOutcome::Holds { .. }) => None,
        Ok(RoundTripOutcome::ForwardInconclusive) | Err(_) => {
            late_incomplete.push(PolicyIncompleteReason::CapabilityIncomplete);
            None
        }
        Ok(RoundTripOutcome::InverseMisses { terminal }) => {
            let mut violation = AssertionViolation::new(
                "reference",
                assertion.expectation(),
                Some(format!(
                    "forward resolution reaches `{}`, which inverse enumeration cannot walk back to the site",
                    terminal.fq_name()
                )),
            );
            violation.actual_count = 1;
            let terminal_path =
                WorkspaceRelativePath::new(workspace_relative_key(terminal.source()));
            if let Ok(terminal_path) = terminal_path {
                violation.extra_locations.push((
                    PolicyLocationRelationship::Declaration,
                    PolicySourceLocation::artifact(terminal_path),
                ));
            }
            Some(violation)
        }
    }
}

/// A candidate row's location.
///
/// The row itself carries the *reference's* span, which is the position whose
/// resolution the candidate explains. A unit-backed candidate additionally
/// names the file its declaration lives in, and that file is a more useful
/// answer than repeating the reference, so it is used where it exists. It is
/// file-only because a candidate declaration carries no byte span.
fn candidate_row_location(row: &CodeQueryResolutionCandidate) -> Result<PolicySourceLocation, ()> {
    if let CodeQueryCandidateRef::Unit { unit } = &row.candidate
        && let Ok(path) = WorkspaceRelativePath::new(&unit.path)
    {
        return Ok(PolicySourceLocation::artifact(path));
    }
    row_location(&row.path, row.start_byte, row.end_byte, row.range)
}

fn binding_row_location(row: &CodeQueryBinding) -> Result<PolicySourceLocation, ()> {
    row_location(&row.path, row.start_byte, row.end_byte, row.range)
}

fn scope_row_location(row: &CodeQueryLexicalScope) -> Result<PolicySourceLocation, ()> {
    row_location(&row.path, row.start_byte, row.end_byte, row.range)
}

fn row_location(
    path: &str,
    start_byte: usize,
    end_byte: usize,
    range: CodeQueryRange,
) -> Result<PolicySourceLocation, ()> {
    let path = WorkspaceRelativePath::new(path).map_err(|_| ())?;
    policy_span_location(path, &(start_byte..end_byte), range)
}

fn occurrence_row_location(
    path: &WorkspaceRelativePath,
    row: &CodeQueryOccurrence,
) -> Result<PolicySourceLocation, ()> {
    policy_span_location(path.clone(), &(row.start_byte..row.end_byte), row.range)
}

fn assertion_capabilities<'a>(
    diagnostics: impl IntoIterator<Item = &'a CodeQueryDiagnostic>,
) -> Vec<PolicyCapability> {
    let mut capabilities = Vec::new();
    for diagnostic in diagnostics {
        if diagnostic.impact != CodeQueryDiagnosticImpact::Incomplete {
            continue;
        }
        if let Ok(capability) =
            PolicyCapability::query_feature(diagnostic.language, diagnostic.code.as_str())
        {
            capabilities.push(capability);
        }
    }
    capabilities.sort();
    capabilities.dedup();
    capabilities
}

fn relational_assertion_capabilities(
    diagnostics: &[CodeQueryDiagnostic],
) -> (
    Vec<PolicyCapability>,
    HashMap<WorkspaceRelativePath, Vec<PolicyCapability>>,
) {
    let mut global = Vec::new();
    let mut by_file = HashMap::<_, Vec<_>>::new();
    for diagnostic in diagnostics {
        if diagnostic.impact != CodeQueryDiagnosticImpact::Incomplete {
            continue;
        }
        let path = diagnostic
            .withheld_rows_path
            .as_deref()
            .and_then(|path| WorkspaceRelativePath::new(path).ok());
        if let Some(path) = path {
            by_file.entry(path).or_default().push(diagnostic);
        } else {
            global.push(diagnostic);
        }
    }
    (
        assertion_capabilities(global),
        by_file
            .into_iter()
            .map(|(path, diagnostics)| (path, assertion_capabilities(diagnostics)))
            .collect(),
    )
}

#[cfg(test)]
mod capture_recovery_tests {
    use super::CaptureCoordinateCursor;
    use brokk_bifrost_core::text_utils::{compute_line_starts, line_column_for_offset};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#17447: capture coordinate scanning repeated long prefixes and could misread backward offsets"
    )]
    fn capture_coordinates_match_independent_lookup_after_backward_offsets() {
        let source = format!("{}\r\nend\rline\n", "aé".repeat(4096));
        let starts = compute_line_starts(&source);
        let mut cursor = CaptureCoordinateCursor::new(&source, &starts);
        for offset in [
            0,
            1,
            2,
            3000,
            8000,
            starts[1],
            starts[2],
            3,
            6000,
            source.len(),
        ] {
            assert_eq!(
                cursor.position(offset),
                line_column_for_offset(&source, &starts, offset)
            );
        }
    }
}

#[cfg(test)]
mod value_origin_tests {
    use super::*;
    use crate::definition::DeclaredContainment;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#5812: missing or conflicting event joins became complete outside-origin proofs")]
    fn establishment_event_joins_require_unique_canonical_binding() {
        let range = |start_line, end_line| CodeQueryRange {
            start_line,
            start_column: 1,
            end_line,
            end_column: 20,
        };
        let binding = |start_byte, shadowed| CodeQueryBinding {
            id: format!("binding-{start_byte}"),
            ast_id: Some(format!("canonical-{start_byte}")),
            path: "origin.py".to_owned(),
            language: "python",
            name: "target".to_owned(),
            immediate_parent_kind: None,
            whole_let_initializer: false,
            whole_match_arm_identifier: false,
            kind: "local",
            hoisting: "scope_wide",
            namespace: "value",
            // The selected canonical token is outside the event's region.
            range: range(30, 30),
            start_byte,
            end_byte: start_byte + 1,
            activation_start_byte: 0,
            activation_end_byte: 100,
            declaring_scope_index: 1,
            source_order: 0,
            visibility: "unknown",
            import: None,
            shadowed,
            reached_from_ast_id: None,
        };
        let receiver = binding(10, false);
        let mut duplicate = receiver.clone();
        duplicate.id.push_str("-correlated-copy");
        let other = binding(20, false);
        let shadowed = binding(20, true);
        let scope = CodeQueryLexicalScope {
            id: "owner".to_owned(),
            ast_id: Some("owner".to_owned()),
            path: "origin.py".to_owned(),
            language: "python",
            index: 1,
            kind: Some("function"),
            range: range(1, 40),
            start_byte: 0,
            end_byte: 100,
            parent_index: None,
        };
        let path = WorkspaceRelativePath::new("origin.py").unwrap();
        let subject = AssertionSubject {
            location: PolicySourceLocation::artifact(path.clone()),
            path,
            captures: HashMap::from([(
                "region".to_owned(),
                vec![SubjectCapture {
                    ast_id: Some("loop".to_owned()),
                    kind: Some("for_loop".into()),
                    range: Some(range(5, 20)),
                }],
            )]),
            captures_without_ast_id: Vec::new(),
        };
        let assertion = ValueOriginAssert {
            id: PolicyAssertId::new("origin").unwrap(),
            at: "receiver".to_owned(),
            role: OccurrenceRole::ReceiverPosition,
            containment: DeclaredContainment::Inside,
            relative_to: "region".to_owned(),
        };
        let scopes = HashMap::from([(("origin.py", 1), &scope)]);
        for (name, event_rows, trailing_event, incomplete_expected, finding_expected) in [
            ("complete empty", vec![], None, true, false),
            ("shadowed only", vec![&shadowed], None, true, false),
            ("unique winner", vec![&receiver], None, false, false),
            (
                "duplicate winner",
                vec![&receiver, &duplicate],
                None,
                false,
                false,
            ),
            (
                "ignore shadowed loser",
                vec![&receiver, &shadowed],
                None,
                false,
                false,
            ),
            (
                "distinct winners",
                vec![&receiver, &other],
                None,
                true,
                false,
            ),
            ("unique different", vec![&other], None, false, true),
            (
                "later missing event",
                vec![&receiver],
                Some(range(7, 7)),
                true,
                false,
            ),
            (
                "unrelated missing event",
                vec![&receiver],
                Some(range(41, 41)),
                false,
                false,
            ),
        ] {
            let mut bindings = HashMap::from([
                (("origin.py", "receiver"), vec![&receiver]),
                (("origin.py", "event"), event_rows),
            ]);
            // Keep an explicit complete-empty relation rather than inventing
            // source syntax that makes the public producer incomplete.
            bindings.insert(("origin.py", "missing"), Vec::new());
            let mut sites = vec![("event", range(6, 6))];
            if let Some(range) = trailing_event {
                sites.push(("missing", range));
            }
            let mut incomplete = Vec::new();
            let violation = evaluate_value_origin_assert(
                &assertion,
                &subject,
                &["receiver"],
                &bindings,
                &scopes,
                &sites,
                &mut incomplete,
            );
            assert_eq!(violation.is_some(), finding_expected, "{name}");
            assert_eq!(!incomplete.is_empty(), incomplete_expected, "{name}");
            if incomplete_expected {
                assert_eq!(
                    incomplete,
                    vec![PolicyIncompleteReason::CapabilityIncomplete],
                    "{name}"
                );
            }
        }
    }
}

#[cfg(test)]
mod relational_subject_tests {
    use super::*;
    use crate::assertion_policy::{RelationalViolationRow, RowScalar};
    use crate::definition::{PolicyAssertId, RowBindingName, RowGroupName};
    use crate::relational::RelationalAssertionViolation;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowField;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowIdentities;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItemTerminal;
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowScalar;
    use brokk_bifrost_test_macros::hardwon;

    /// One `uses` row: its id, its source slice (`None` for a row without
    /// one), its byte offset and its owning declaration.
    struct Row {
        id: &'static str,
        slice: Option<u8>,
        start: usize,
        owner: char,
    }

    fn executed(rows: &[Row]) -> ExecutedQueryRows {
        let (items, evidence) = rows
            .iter()
            .map(|row| {
                let item = UnitRowItem {
                    domain: DetailedCodeQueryDomain::CallSite,
                    path: "app.js".into(),
                    range: None,
                    evidence: None,
                    coverage: None,
                    fields: vec![UnitRowField {
                        name: "id".into(),
                        value: UnitRowScalar::StableId(row.id.into()),
                    }],
                    projected_field_names: Vec::new(),
                    unknown_fields: Vec::new(),
                    terminal: Some(UnitRowItemTerminal::SourcePosition),
                    provenance: Vec::new(),
                    provenance_truncated: false,
                };
                let evidence = UnitRowEvidence {
                    call_path_evidence: None,
                    domain: DetailedCodeQueryDomain::CallSite,
                    key: DetailedCodeQueryKey::CallSite {
                        site_id: Some(row.id.to_owned()),
                        caller_fq_name: "app.run".to_owned(),
                        callee_fq_name: "sink".to_owned(),
                    },
                    rel_path: "app.js".into(),
                    nonportable_native_path: false,
                    byte_span: Some(row.start..row.start + 5),
                    stable_owner_candidate: Some(CodeQueryStableOwnerCandidate::Declaration {
                        namespace: "javascript".to_owned(),
                        id: format!("decl:v1:{}", row.owner.to_string().repeat(64)),
                    }),
                    identities: UnitRowIdentities::None,
                    source_slice_sha256: row.slice.map(|slice| [slice; 32]),
                    provenance: Vec::new(),
                    source_occurrence: None,
                };
                (item, evidence)
            })
            .unzip();
        ExecutedQueryRows {
            gap_sites: Default::default(),
            _memory_reservation: None,
            _owner_reservation: None,
            items,
            evidence,
            gap_receipt: GapReceipt::NoGap,
            completion: CodeQueryCompletion::Complete,
            depth_bound_status: None,
            truncated: false,
            diagnostics: Vec::new(),
            work: CodeQueryExecutionWork::default(),
            reuse: Default::default(),
            candidate_sites: None,
        }
    }

    /// The anchor subject of the group of each row, by row, with one
    /// violation per row grouped by its id and sorted by that key as the
    /// relational evaluator publishes them.
    fn subjects_by_row(rows: &[Row]) -> Vec<String> {
        let executed = [executed(rows)];
        let binding = RowBindingName::new("uses").unwrap();
        let binding_index_by_name = HashMap::from([(&binding, 0)]);
        let mut violations = rows
            .iter()
            .enumerate()
            .map(|(index, row)| RelationalAssertionViolation {
                assertion: PolicyAssertId::new("no-uses").unwrap(),
                group: RowGroupName::new("by-use").unwrap(),
                key: vec![Some(RowScalar::StableId(row.id.to_owned()))],
                actual: 1,
                is_lower_bound: false,
                certainty: FindingCertainty::Definite,
                representatives: vec![vec![RelationalViolationRow {
                    binding: binding.clone(),
                    row: index,
                }]],
            })
            .collect::<Vec<_>>();
        violations.sort_by(|left, right| left.key.cmp(&right.key));
        let subjects = relational_anchor_subjects(&violations, &binding_index_by_name, &executed)
            .expect("every key id is carried by a contributing row");
        let mut by_row = vec![String::new(); rows.len()];
        for (violation, subject) in violations.iter().zip(subjects) {
            by_row[violation.representatives[0][0].row] = subject;
        }
        by_row
    }

    /// A statement row (id `5511`, procedure `pp`) and two call rows with
    /// identical text in it, as executed rows. The statement row carries
    /// `occurrence`.
    fn statement_with_calls(occurrence: Option<u32>) -> ExecutedQueryRows {
        let mut executed = executed(&[
            Row {
                id: "5511",
                slice: Some(0xa1),
                start: 0,
                owner: 'a',
            },
            Row {
                id: "c1",
                slice: Some(0xb2),
                start: 10,
                owner: 'a',
            },
            Row {
                id: "c2",
                slice: Some(0xb2),
                start: 20,
                owner: 'a',
            },
        ]);
        executed.evidence[0].key = DetailedCodeQueryKey::StatementReachability {
            id: "5511".to_owned(),
            procedure_id: "pp".to_owned(),
        };
        executed.evidence[0].source_occurrence = occurrence;
        executed.items[0].fields.push(UnitRowField {
            name: "procedure_id".into(),
            value: UnitRowScalar::StableId("pp".into()),
        });
        executed
    }

    fn subjects_of(executed: ExecutedQueryRows, keys: &[(&str, &[usize])]) -> Option<Vec<String>> {
        let executed = [executed];
        let binding = RowBindingName::new("uses").unwrap();
        let binding_index_by_name = HashMap::from([(&binding, 0)]);
        let violations = keys
            .iter()
            .map(|(key, rows)| RelationalAssertionViolation {
                assertion: PolicyAssertId::new("no-uses").unwrap(),
                group: RowGroupName::new("by-use").unwrap(),
                key: key
                    .split(',')
                    .map(|id| Some(RowScalar::StableId(id.to_owned())))
                    .collect(),
                actual: 1,
                is_lower_bound: false,
                certainty: FindingCertainty::Definite,
                representatives: vec![
                    rows.iter()
                        .map(|&row| RelationalViolationRow {
                            binding: binding.clone(),
                            row,
                        })
                        .collect(),
                ],
            })
            .collect::<Vec<_>>();
        relational_anchor_subjects(&violations, &binding_index_by_name, &executed)
    }

    #[test]
    #[hardwon(
        "#16432: a statement-reachability finding with an earlier identical statement took an id that the old rank-only recipe also produced for another statement"
    )]
    fn positive_statement_occurrence_joins_the_basis_and_zero_changes_nothing() {
        let by_statement = |occurrence| {
            subjects_of(statement_with_calls(occurrence), &[("5511", &[0])]).unwrap()[0].clone()
        };
        // No earlier identical statement: the master subject, byte for byte.
        assert_eq!(by_statement(Some(0)), by_statement(None));
        // An earlier identical statement: a subject no rank-only recipe
        // produces for this basis (rank 0 here, and rank 1 hashes another
        // basis-and-ordinal), distinct per occurrence.
        assert_ne!(by_statement(Some(1)), by_statement(None));
        assert_ne!(by_statement(Some(1)), by_statement(Some(2)));
    }

    #[test]
    #[hardwon(
        "#16432: a group key with two statement identities hashed an occurrence of 0 and changed an unaffected id"
    )]
    fn occurrence_zero_on_every_component_keeps_the_master_subject() {
        let two_statements = |occurrence| {
            let mut executed = executed(&[
                Row {
                    id: "5511",
                    slice: Some(0xa1),
                    start: 0,
                    owner: 'a',
                },
                Row {
                    id: "5522",
                    slice: Some(0xa2),
                    start: 10,
                    owner: 'a',
                },
            ]);
            for (row, id) in ["5511", "5522"].into_iter().enumerate() {
                executed.evidence[row].key = DetailedCodeQueryKey::StatementReachability {
                    id: id.to_owned(),
                    procedure_id: "pp".to_owned(),
                };
                executed.evidence[row].source_occurrence = occurrence;
            }
            subjects_of(executed, &[("5511,5522", &[0, 1])]).unwrap()[0].clone()
        };
        assert_eq!(two_statements(Some(0)), two_statements(None));
        assert_ne!(two_statements(Some(1)), two_statements(None));
    }

    #[test]
    #[hardwon(
        "#16432: a group key holding a statement and a second identity shared one producer ordinal and failed the run"
    )]
    fn groups_that_share_a_statement_are_still_ranked_apart() {
        // Two call sites of identical text inside one statement: the groups
        // share the statement's basis and are ranked as on master.
        let both = subjects_of(
            statement_with_calls(Some(1)),
            &[("5511,c1", &[0, 1]), ("5511,c2", &[0, 2])],
        )
        .expect("groups that share a basis are not an error");
        assert_ne!(both[0], both[1]);
        let first = subjects_of(statement_with_calls(Some(1)), &[("5511,c1", &[0, 1])]).unwrap();
        assert_eq!(first[0], both[0]);
    }

    #[test]
    #[hardwon(
        "#16432: the occurrence of a statement row anchored a group keyed by its procedure id, so a filter changed the id"
    )]
    fn statement_occurrence_certifies_only_the_rows_own_identity() {
        // Grouped by the procedure id, the representative statement is not
        // the group, so its occurrence is ignored.
        let by_procedure = |occurrence| {
            subjects_of(statement_with_calls(occurrence), &[("pp", &[0])]).unwrap()[0].clone()
        };
        assert_eq!(by_procedure(Some(7)), by_procedure(None));
    }

    #[test]
    #[hardwon(
        "#12029: a relational finding id hashed its group key, so a lever token that rotated the semantic row ids changed stored finding ids"
    )]
    fn relational_subjects_are_lever_and_position_free() {
        // In declaration `a`: two rows with the same call text and one row
        // without a source slice. In declaration `b`: other call text.
        let before = subjects_by_row(&[
            Row {
                id: "11aa",
                slice: Some(0xa1),
                start: 0,
                owner: 'a',
            },
            Row {
                id: "22bb",
                slice: Some(0xa1),
                start: 40,
                owner: 'a',
            },
            Row {
                id: "33cc",
                slice: None,
                start: 60,
                owner: 'a',
            },
            Row {
                id: "44dd",
                slice: Some(0xb2),
                start: 80,
                owner: 'b',
            },
        ]);
        let mut distinct = before.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), 4, "{before:?}");

        // A lever rotation changes every id and reverses the key order the
        // evaluator sorts violations by. Lines inserted above both
        // declarations move every row. Neither changes a subject.
        let rotated_and_moved = subjects_by_row(&[
            Row {
                id: "f4",
                slice: Some(0xa1),
                start: 100,
                owner: 'a',
            },
            Row {
                id: "e3",
                slice: Some(0xa1),
                start: 140,
                owner: 'a',
            },
            Row {
                id: "d2",
                slice: None,
                start: 160,
                owner: 'a',
            },
            Row {
                id: "c1",
                slice: Some(0xb2),
                start: 180,
                owner: 'b',
            },
        ]);
        assert_eq!(before, rotated_and_moved);

        // An edit to declaration `b` that adds the same call text there, ahead
        // of everything in `a`, leaves the subjects in `a` unchanged.
        let other_declaration_edited = subjects_by_row(&[
            Row {
                id: "11aa",
                slice: Some(0xa1),
                start: 300,
                owner: 'a',
            },
            Row {
                id: "22bb",
                slice: Some(0xa1),
                start: 340,
                owner: 'a',
            },
            Row {
                id: "33cc",
                slice: None,
                start: 360,
                owner: 'a',
            },
            Row {
                id: "44dd",
                slice: Some(0xb2),
                start: 0,
                owner: 'b',
            },
            Row {
                id: "55ee",
                slice: Some(0xa1),
                start: 20,
                owner: 'b',
            },
        ]);
        assert_eq!(before[..3], other_declaration_edited[..3]);
    }
}

#[cfg(test)]
mod budget_telemetry_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13204: folding assertion diagnostics widened concrete unconcluded files to run scope"
    )]
    fn assertion_detail_fold_preserves_unconcluded_file_scope() {
        let catalogs = Arc::new(crate::TaintCatalogRegistry::new_without_workspace(
            crate::CatalogRegistryLimits::default(),
        ));
        let mut registry = crate::PolicyRegistry::new_without_workspace(
            catalogs,
            crate::PolicyRegistryLimits::default(),
        );
        registry.register_policy_bytes(crate::PolicySourceIdentity::new("test:assertion-budget"), br#"(policy :id "test.assertion-budget" :name "Budget" :message "M" :severity warning
            :analysis (analysis :type assertion :subject (rql (identifier :capture "site"))
            :asserts [(assert-round-trip :id check :at "site" :role type_operand)]))"#).unwrap();
        let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
            ),
            code: CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("cut"),
            source: None,
            related: Vec::new(),
            exhausted_roots: vec![brokk_bifrost_rql_api::structural::CodeQueryExhaustedRoot {
                path: ".".to_string(),
                procedure: None,
                lane: "query/fact_nodes".to_string(),
                stage: None,
                budget: None,
                charge: None,
                feedback_iteration: None,
            }],
            withheld_rows_path: None,
            origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
            call_relation_facts: None,
        });
        let totals = AssertionRunTotals {
            gap_sites: Default::default(),
            gap_receipt: GapReceipt::NoGap,
            retention: AssertFileRetention::None,
            findings: Vec::new(),
            unconcluded_files: vec![(
                "lib.rs".to_owned(),
                vec![PolicyIncompleteReason::CapabilityIncomplete],
            )],
            unconcluded_file_set: false,
            memory_budget_refused: false,
            row_completions: Vec::new(),
            query_diagnostics: (0..3)
                .map(|site| {
                    let mut diagnostic = diagnostic.clone();
                    diagnostic.message = brokk_bifrost_core::bounded_prose!("cut {site}");
                    diagnostic
                })
                .collect(),
            work: CodeQueryExecutionWork::default(),
            cancelled: false,
        };
        let budget = PolicyBudget::builder()
            .with_max_diagnostics(2)
            .unwrap()
            .build()
            .unwrap();
        let run = finish_assertion_run(
            registry.policies().next().unwrap(),
            &CodeQueryCompletion::Complete,
            totals,
            &budget,
            None,
        )
        .unwrap();
        let files = vec![WorkspaceRelativePath::new("lib.rs").unwrap()];
        let expected = InconclusiveScope::of_files(&files);
        assert!(run.diagnostics_truncated());
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { scope, .. } if scope == &expected),
            "{:?}",
            run.completion()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11321: assertion assembly discarded refused work lanes when diagnostics were capped"
    )]
    fn assertion_budget_telemetry_survives_diagnostic_cap() {
        let catalogs = Arc::new(crate::TaintCatalogRegistry::new_without_workspace(
            crate::CatalogRegistryLimits::default(),
        ));
        let mut registry = crate::PolicyRegistry::new_without_workspace(
            catalogs,
            crate::PolicyRegistryLimits::default(),
        );
        registry.register_policy_bytes(crate::PolicySourceIdentity::new("test:assertion-budget"), br#"(policy :id "test.assertion-budget" :name "Budget" :message "M" :severity warning
            :analysis (analysis :type assertion :subject (rql (identifier :capture "site"))
            :asserts [(assert-round-trip :id check :at "site" :role type_operand)]))"#).unwrap();
        let diagnostic = CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql_api::structural::results::Incompleteness::Operational(
                brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
            ),
            code: CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: "workspace",
            message: brokk_bifrost_core::bounded_output::BoundedProse::fixed("cut"),
            source: None,
            related: Vec::new(),
            exhausted_roots: vec![
                brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot {
                    path: ".".to_string(),
                    procedure: None,
                    lane: "query/fact_nodes".to_string(),
                    stage: None,
                    budget: None,
                    charge: None,
                    feedback_iteration: None,
                },
            ],
            withheld_rows_path: None,
            origin_paths: brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
            call_relation_facts: None,
        });
        let totals = AssertionRunTotals {
            gap_sites: Default::default(),
            gap_receipt: GapReceipt::NoGap,
            retention: AssertFileRetention::None,
            findings: Vec::new(),
            unconcluded_files: Vec::new(),
            unconcluded_file_set: false,
            memory_budget_refused: false,
            row_completions: Vec::new(),
            query_diagnostics: vec![diagnostic],
            work: CodeQueryExecutionWork::default(),
            cancelled: false,
        };
        let budget = PolicyBudget::builder()
            .with_max_diagnostics(0)
            .unwrap()
            .build()
            .unwrap();
        let run = finish_assertion_run(
            registry.policies().next().unwrap(),
            &CodeQueryCompletion::Complete,
            totals,
            &budget,
            None,
        )
        .unwrap();
        assert_eq!(
            run.budget_refusals(),
            ["policy/diagnostics", "query/fact_nodes"]
        );
    }
}

#[cfg(test)]
mod cause_tests {
    use super::*;
    use brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause;
    use brokk_bifrost_rql_api::structural::results::Incompleteness;
    use brokk_bifrost_test_macros::hardwon;
    use serde_json::json;

    #[test]
    #[hardwon("#6522: hidden gap receipts must block per-file absence findings")]
    fn hidden_receipt_blocks_strictly_local_absence_findings() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
        use brokk_bifrost_rql_api::structural::results::{GapAttribution, NonEmptyPaths};

        let registry = crate::test_support::registry_with_policy(
            "test:hidden-local-gap",
            r#"(policy :schema-version 1 :id "test.hidden-local-gap"
                :name "Two branches" :message "Missing branch"
                :severity warning :analysis (analysis :type assertion
                (bind :name branches :query (rql (language kotlin (if))))
                (group :name by-branch :by (branches.id) (aggregate :name n :op count))
                (assert :group by-branch :value n :cardinality (at-least 2))))"#,
            "valid policy",
        );
        let policy = registry.policies().next().unwrap();
        let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis else {
            panic!("assertion policy");
        };
        let plan = spec.relational.as_ref().unwrap();
        let bindings = HashMap::from([(&plan.bindings[0].name, 0)]);
        let project = InlineTestProject::with_language(Language::Kotlin)
            .file("app.kt", "fun f(x: Boolean) { if (x) println(x) }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut query = CodeQuery::from_sexp("(language kotlin (if))").unwrap();
        query.result_detail = brokk_bifrost_rql_api::query::CodeQueryResultDetail::Full;
        let detailed = brokk_bifrost_rql::structural::search::execute_code_query_detailed(
            workspace.analyzer(),
            &query,
            PolicyBudget::default().query_limits(),
            None,
        );
        let mut input = ExecutedQueryRows::of_detailed(detailed);
        assert_eq!(input.items.len(), 1);
        assert!(input.diagnostics.is_empty());
        let mut run = |receipt| {
            input.gap_receipt = receipt;
            relational_run(
                policy,
                plan,
                &bindings,
                std::slice::from_ref(&input),
                &PolicyBudget::default(),
                None,
                ExecutionMemoryBudget::unlimited(),
                None,
                RelationalResidentMode::StrictlyValueLocal,
                None,
                &PolicySeedScope::Whole,
            )
            .unwrap()
        };
        assert_eq!(run(GapReceipt::NoGap).findings().len(), 1);
        for gap in [
            GapAttribution::Unknown,
            GapAttribution::Files(NonEmptyPaths::new(
                [WorkspaceRelativePath::new("app.kt").unwrap()]
                    .into_iter()
                    .collect(),
            )),
        ] {
            let run = run(GapReceipt::Gap(gap));
            assert!(run.findings().is_empty(), "{run:?}");
            assert!(matches!(
                run.completion(),
                PolicyRunCompletion::Inconclusive { .. }
            ));
        }
        let other = GapAttribution::Files(NonEmptyPaths::new(
            [WorkspaceRelativePath::new("other.kt").unwrap()]
                .into_iter()
                .collect(),
        ));
        assert_eq!(run(GapReceipt::Gap(other)).findings().len(), 1);
    }

    #[test]
    #[hardwon("#15246: a resident vacuity advisory must consume no diagnostic budget")]
    fn resident_relational_vacuity_does_not_consume_diagnostic_retention() {
        let registry = crate::test_support::registry_with_policy(
            "test:relational-vacuity",
            r#"(policy :schema-version 1 :id "test.relational-vacuity"
                :name "No branches" :message "Branch"
                :severity warning :analysis (analysis :type assertion
                (bind :name branches :query (rql (language kotlin (if))))
                (group :name by-branch :by (branches.id) (aggregate :name n :op count))
                (assert :group by-branch :value n :cardinality (exactly 0))))"#,
            "valid policy",
        );
        let policy = registry.policies().next().unwrap();
        let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis else {
            panic!("assertion policy");
        };
        let plan = spec.relational.as_ref().unwrap();
        let bindings = HashMap::from([(&plan.bindings[0].name, 0)]);
        let input = [ExecutedQueryRows {
            gap_sites: Default::default(),
            _memory_reservation: None,
            _owner_reservation: None,
            items: Vec::new(),
            evidence: Vec::new(),
            gap_receipt: GapReceipt::NoGap,
            completion: CodeQueryCompletion::Complete,
            depth_bound_status: None,
            truncated: false,
            diagnostics: Vec::new(),
            work: CodeQueryExecutionWork::default(),
            reuse: Default::default(),
            candidate_sites: None,
        }];
        let no_diagnostics = PolicyBudget::builder()
            .with_max_diagnostics(0)
            .unwrap()
            .build()
            .unwrap();
        let retained = PolicyBudget::default();
        for (scope, budget, vacuous) in [
            (PolicySeedScope::Whole, &retained, true),
            (
                PolicySeedScope::Explicit(CodeQueryExecutionScope::for_seed_files(&[], &[])),
                &retained,
                true,
            ),
            (
                PolicySeedScope::ResidentSelectedRoots(
                    CodeQueryExecutionScope::for_seed_files(&[], &[]),
                    None,
                ),
                &no_diagnostics,
                false,
            ),
        ] {
            let run = relational_run(
                policy,
                plan,
                &bindings,
                &input,
                budget,
                None,
                ExecutionMemoryBudget::unlimited(),
                None,
                RelationalResidentMode::StrictlyValueLocal,
                None,
                &scope,
            )
            .unwrap();
            assert_eq!(run.completion(), &PolicyRunCompletion::Complete);
            assert!(!run.diagnostics_truncated());
            assert!(run.obligations().is_empty());
            assert_eq!(
                run.diagnostics()
                    .iter()
                    .any(|d| d.code() == &PolicyDiagnosticCode::EmptySelection),
                vacuous,
            );
            assert_eq!(
                run.diagnostic_causes()
                    .iter()
                    .any(|cause| cause.code() == "empty_selection"),
                vacuous,
            );
            assert!(run.budget_refusals().is_empty());
        }
    }

    #[test]
    #[hardwon("#15246: CE1 - recovered syntax in a foreign file changed a proved finding's bytes")]
    fn relational_finding_bytes_are_independent_of_a_foreign_syntax_gap() {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};

        let registry = crate::test_support::registry_with_policy(
            "test:relational-capabilities",
            r#"(policy :schema-version 1 :id "test.relational-capabilities"
                :name "No branches" :message "Branch"
                :severity warning :analysis (analysis :type assertion
                (bind :name branches :query (rql (language kotlin (if))))
                (group :name by-branch :by (branches.id) (aggregate :name n :op count))
                (assert :group by-branch :value n :cardinality (exactly 0))))"#,
            "valid policy",
        );
        let policy = registry.policies().next().unwrap();
        let crate::definition::PolicyAnalysis::Assertion { spec } = &policy.definition().analysis
        else {
            panic!("assertion policy")
        };
        let plan = spec.relational.as_ref().unwrap();
        let run = |broken: bool, scoped: bool| {
            let mut project = InlineTestProject::with_language(Language::Kotlin).file(
                "Clean.kt",
                "fun clean(c: Boolean): Boolean { if (c) return true; return false }\n",
            );
            if broken {
                project = project.file(
                    "Broken.kt",
                    "fun broken(c: Boolean): Boolean {\n    if c return true else return false\n}\n",
                );
            }
            let project = project.build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let context = PolicyEvaluationContext {
                acceptance_hint: None,
                analyzer: workspace.analyzer(),
                workspace: Some(&workspace),
                flow_state: &brokk_bifrost_flow::FlowWorkspaceState::default(),
                root_memo: None,
                cancellation: None,
                cvss_overlays: &[],
                organizational_risk: &[],
                incremental: None,
                identifier_typos: None,
            };
            let files = workspace.analyzer().analyzed_files();
            let scope = if scoped {
                PolicySeedScope::Explicit(CodeQueryExecutionScope::for_seed_files(&files, &files))
            } else {
                PolicySeedScope::Whole
            };
            evaluate_relational_assertion_policy(
                policy,
                plan,
                &context,
                &PolicyBudget::default(),
                &scope,
                &crate::anchor_verifier::AnchorHostCache::new(None),
            )
            .unwrap()
        };
        for scoped in [false, true] {
            let clean = run(false, scoped);
            let pair = run(true, scoped);
            assert_eq!(clean.completion(), &PolicyRunCompletion::Complete);
            assert!(matches!(
                pair.completion(),
                PolicyRunCompletion::Inconclusive { .. }
            ));
            let [finding] = pair.findings() else {
                panic!("one surviving clean finding: {pair:?}");
            };
            let PolicyFindingEvidence::Assertion { evidence } = finding.evidence() else {
                panic!("assertion finding");
            };
            assert!(evidence.capability().is_empty());
            assert_eq!(
                serde_json::to_vec(pair.findings()).unwrap(),
                serde_json::to_vec(clean.findings()).unwrap(),
            );
        }
    }

    #[test]
    #[hardwon("#15246: CE4 - a late target projection invalidates a previously local binding")]
    fn relational_file_proof_observes_the_late_occurrence_projection() {
        use brokk_bifrost_rql_api::query::partition::PlanPartitioning;

        let mut query = CodeQuery::from_sexp(
            "(occurrences-in :class reference :role value_reference
               (language python (identifier)))",
        )
        .unwrap();
        assert!(PlanPartitioning::is_strictly_value_local_binding(
            &query.plan
        ));
        // This is the same preparation step the relational policy applies
        // when an operator reads the lazily materialized target.
        append_occurrence_target_projection(&mut query, &["target_id"]).unwrap();
        assert!(!PlanPartitioning::is_strictly_value_local_binding(
            &query.plan
        ));
    }

    #[test]
    #[hardwon(
        "#19859: evaluator cancellation and row limits stay run-scoped (#12105 execution causes)"
    )]
    fn relational_evaluator_stops_preserve_execution_causes() {
        let registry = crate::test_support::registry_with_policy(
            "test:relational-causes",
            r#"(policy
            :schema-version 1 :id "test.relational-causes" :name "Causes" :message "Unreachable"
            :severity warning :analysis (analysis :type assertion
                (bind :name read :query (rql (occurrences :role [value_reference])))
                (group :name by-read :by (read.ast_id) (aggregate :name reads :op count))
                (assert :group by-read :value reads :cardinality (at-most 10))))"#,
            "valid policy",
        );
        let policy = registry.policies().next().unwrap();
        let crate::definition::PolicyAnalysis::Assertion { spec } = &policy.definition().analysis
        else {
            panic!("assertion policy")
        };
        for (cancelled, cap, expected) in [
            (true, 0, "cancelled"),
            (true, 256, "cancelled"),
            (false, 0, "budget"),
            (false, 256, "budget"),
        ] {
            let mut plan = spec.relational.clone().unwrap();
            if !cancelled {
                plan.limits.max_source_rows = 1;
            }
            let (mut items, evidence) = super::super::tests::projected_binding_rows();
            // This test exercises a row cap, not the helper's projected-field
            // rejection case. Restore the full registered field domain.
            for item in &mut items {
                item.projected_field_names.clear();
            }
            let input = ExecutedQueryRows {
                gap_sites: Default::default(),
                _memory_reservation: None,
                _owner_reservation: None,
                items,
                evidence,
                gap_receipt: GapReceipt::NoGap,
                completion: CodeQueryCompletion::Complete,
                depth_bound_status: None,
                truncated: false,
                diagnostics: Vec::new(),
                work: CodeQueryExecutionWork::default(),
                reuse: Default::default(),
                candidate_sites: None,
            };
            let token = CancellationToken::new();
            if cancelled {
                token.cancel();
            }
            let budget = PolicyBudget::builder()
                .with_max_diagnostics(cap)
                .unwrap()
                .build()
                .unwrap();
            let bindings = plan
                .bindings
                .iter()
                .enumerate()
                .map(|(i, binding)| (&binding.name, i))
                .collect();
            let run = relational_run(
                policy,
                &plan,
                &bindings,
                &[input],
                &budget,
                Some(&token),
                ExecutionMemoryBudget::unlimited(),
                None,
                RelationalResidentMode::Unsupported,
                None,
                &PolicySeedScope::Whole,
            )
            .unwrap();
            assert!(run.findings().is_empty());
            assert_eq!(
                run.completion().inconclusive_scope(),
                Some(&InconclusiveScope::Run),
                "cap={cap}, cancelled={cancelled}, run={run:?}"
            );
            let causes = run
                .diagnostic_causes()
                .iter()
                .filter(|cause| cause.code() == "evaluation_failure")
                .map(|cause| serde_json::to_value(cause.execution_cause()).unwrap())
                .collect::<Vec<_>>();
            assert_eq!(
                causes,
                vec![json!(expected)],
                "cap={cap}, cancelled={cancelled}, run={run:?}"
            );
        }
    }

    #[test]
    #[hardwon("#15244: relational grouping did not report which execution budget stopped it")]
    fn relational_group_memory_cut_reports_pipeline_byte_refusal() {
        let registry = crate::test_support::registry_with_policy(
            "test:relational-memory",
            r#"(policy
            :schema-version 1 :id "test.relational-memory" :name "Memory" :message "Unreachable"
            :severity warning :analysis (analysis :type assertion
                (bind :name read :query (rql (occurrences :role [value_reference])))
                (group :name by-read :by (read.ast_id) (aggregate :name reads :op count))
                (assert :group by-read :value reads :cardinality (at-most 10))))"#,
            "valid policy",
        );
        let policy = registry.policies().next().unwrap();
        let crate::definition::PolicyAnalysis::Assertion { spec } = &policy.definition().analysis
        else {
            panic!("assertion policy");
        };
        let plan = spec.relational.as_ref().unwrap();
        let (mut items, evidence) = super::super::tests::projected_binding_rows();
        for item in &mut items {
            item.projected_field_names.clear();
        }
        let input = [ExecutedQueryRows {
            gap_sites: Default::default(),
            _memory_reservation: None,
            _owner_reservation: None,
            items,
            evidence,
            gap_receipt: GapReceipt::NoGap,
            completion: CodeQueryCompletion::Complete,
            depth_bound_status: None,
            truncated: false,
            diagnostics: Vec::new(),
            work: CodeQueryExecutionWork::default(),
            reuse: Default::default(),
            candidate_sites: None,
        }];
        let bindings = HashMap::from([(&plan.bindings[0].name, 0)]);
        let budget = PolicyBudget::default();
        let evaluate = |memory| {
            relational_run(
                policy,
                plan,
                &bindings,
                &input,
                &budget,
                None,
                memory,
                None,
                RelationalResidentMode::Unsupported,
                None,
                &PolicySeedScope::Whole,
            )
            .unwrap()
        };
        let open = ExecutionMemoryBudget::unlimited();
        assert!(evaluate(Arc::clone(&open)).budget_refusals().is_empty());
        let cut = evaluate(ExecutionMemoryBudget::new(
            open.local_peak_bytes() - 1,
            None,
        ));
        assert_eq!(cut.budget_refusals(), ["query/pipeline_bytes"]);
    }

    #[test]
    #[hardwon("#15280: pending publication copies starved cold relational folds")]
    fn cold_relational_fold_reclaims_staged_publications() {
        use crate::units::{
            InMemoryPolicyUnitStore, IncrementalBaseState, PolicyUnit, StagedUnits, UnitSnapshots,
            WorkspaceUnitInputs, workspace_snapshot,
        };
        use brokk_bifrost_analysis::analyzer::i_analyzer::PolicyCompletionOwner;
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, ChangedFacts, Language};
        let registry = crate::test_support::registry_with_policy(
            "test:cold-relational-memory",
            r#"(policy :id "test.cold-relational-memory" :name "Memory" :message "Unreachable"
            :severity warning :analysis (analysis :type assertion
                (bind :name read :query (rql (occurrences :role [value_reference])))
                (group :name by-read :by (read.ast_id) (aggregate :name reads :op count))
                (assert :group by-read :value reads :cardinality (at-most 10))))"#,
            "valid policy",
        );
        let policy = registry.policies().next().unwrap();
        let crate::definition::PolicyAnalysis::Assertion { spec } = &policy.definition().analysis
        else {
            panic!("assertion policy")
        };
        let plan = spec.relational.as_ref().unwrap();
        let (mut items, evidence) = super::super::tests::projected_binding_rows();
        for item in &mut items {
            item.projected_field_names.clear();
        }
        let input = [ExecutedQueryRows {
            gap_sites: Default::default(),
            _memory_reservation: None,
            _owner_reservation: None,
            items,
            evidence,
            gap_receipt: GapReceipt::NoGap,
            completion: CodeQueryCompletion::Complete,
            depth_bound_status: None,
            truncated: false,
            diagnostics: Vec::new(),
            work: CodeQueryExecutionWork::default(),
            reuse: Default::default(),
            candidate_sites: None,
        }];
        let bindings = HashMap::from([(&plan.bindings[0].name, 0)]);
        let budget = PolicyBudget::default();
        let evaluate = |memory| {
            relational_run(
                policy,
                plan,
                &bindings,
                &input,
                &budget,
                None,
                memory,
                None,
                RelationalResidentMode::Unsupported,
                None,
                &PolicySeedScope::Whole,
            )
            .unwrap()
        };
        let open = ExecutionMemoryBudget::unlimited();
        assert!(evaluate(open.clone()).budget_refusals().is_empty());
        let cap = open.local_peak_bytes();
        let warm = evaluate(ExecutionMemoryBudget::new(cap, None));
        assert!(warm.budget_refusals().is_empty());

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("lib.py", "pass")
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let snapshot = workspace_snapshot(&workspace).unwrap();
        let changed = ChangedFacts::between(&workspace, &workspace);
        let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
        let store = std::sync::Mutex::new(InMemoryPolicyUnitStore::new());
        let incremental = PolicyIncrementalContext::new(
            &store,
            &workspace,
            &changed,
            inputs,
            IncrementalBaseState::Evaluated,
            UnitSnapshots::of(snapshot),
        );
        let key = inputs.unit_key(policy, UnitPartition::Whole);
        let owner = Arc::new(PolicyCompletionOwner::default());
        let _owner = owner.install();
        let memory = ExecutionMemoryBudget::new(cap, None);
        let mut publications = StagedUnits::default();
        publications.stage(
            PolicyUnit::new(
                key.clone(),
                None,
                PolicyUnitProduct::Prefix(
                    crate::units::EncodedUnitProduct::raw_for_test("{}".into()),
                    0,
                ),
                Vec::new(),
                brokk_bifrost_analysis::analyzer::invalidation::BudgetMode::Exhaustive,
                vec![snapshot],
            ),
            Some(Arc::new(memory.try_reserve(cap / 2).unwrap())),
        );
        incremental.commit_units(
            policy.definition().metadata.id.clone(),
            publications,
            vec![key],
        );
        let cold = evaluate(memory);
        assert_eq!(cold.completion(), warm.completion());
        assert_eq!(cold.budget_refusals(), warm.budget_refusals());
        incremental.complete_policy_publications(&owner);
        assert!(
            incremental.published_units().is_empty(),
            "the evicted product leaves no complete list"
        );
    }

    #[test]
    #[hardwon("#21535: a witness gap budget edge must agree after a persisted workspace reopens")]
    fn witness_gap_budget_edge_agrees_after_workspace_reopen() {
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language, WorkspaceAnalyzer};
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        use brokk_bifrost_rql_api::structural::results::GapAttribution;

        let registry = crate::test_support::registry_with_policy(
            "test:witness-gap-budget",
            r#"(policy :schema-version 1 :id "test.witness-gap-budget" :name "Gap" :message "Gap"
              :severity warning :analysis (analysis :type assertion
                (bind :name read :query (rql (occurrences :role [value_reference])))
                (bind :name other :query (rql (occurrences :role [value_reference])))
                (join :left read :right other :kind anti :on ((ast_id ast_id)))
                (group :name by-read :by (read.ast_id) (aggregate :name reads :op count))
                (assert :group by-read :value reads :cardinality (at-most 0))))"#,
            "gap budget policy",
        );
        let policy = registry.policies().next().unwrap();
        let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis else {
            panic!("assertion policy");
        };
        let plan = spec.relational.as_ref().unwrap();
        let indexes = plan
            .bindings
            .iter()
            .enumerate()
            .map(|(i, b)| (&b.name, i))
            .collect();
        let prepared = prepare_relational_binding_queries(policy, plan).unwrap();
        let budget = PolicyBudget::default();
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("app.py", "def f(x):\n    return x + x\n")
            .build();
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let build = || {
            WorkspaceAnalyzer::build_persisted(
                fixture.certified_project_dyn(),
                AnalyzerConfig::default(),
            )
            .unwrap()
        };
        let sample = |workspace: &WorkspaceAnalyzer, cap: Option<usize>| {
            let context = PolicyEvaluationContext {
                acceptance_hint: None,
                analyzer: workspace.analyzer(),
                workspace: Some(workspace),
                flow_state: &flow,
                root_memo: None,
                cancellation: None,
                cvss_overlays: &[],
                organizational_risk: &[],
                incremental: None,
                identifier_typos: None,
            };
            let mut rows =
                whole_relational_bindings(&prepared.queries, None, &context, &budget, None);
            assert!(!rows[0].items.is_empty(), "real workspace must supply rows");
            rows[1].items.clear();
            rows[1].evidence.clear();
            rows[1].completion = CodeQueryCompletion::Incomplete {
                codes: vec![CodeQueryDiagnosticCode::NoEnclosingProcedure],
            };
            rows[1].gap_receipt = GapReceipt::Gap(GapAttribution::Unknown);
            let memory = cap.map_or_else(ExecutionMemoryBudget::unlimited, |cap| {
                ExecutionMemoryBudget::new(cap, None)
            });
            let run = relational_run(
                policy,
                plan,
                &indexes,
                &rows,
                &budget,
                None,
                Arc::clone(&memory),
                None,
                RelationalResidentMode::StrictlyValueLocal,
                None,
                &PolicySeedScope::Whole,
            )
            .unwrap();
            if cap.is_none() {
                assert!(
                    !run.obligations().is_empty(),
                    "the incomplete right side must reach settlement"
                );
            }
            let peak = memory.local_peak_bytes();
            let result = serde_json::to_value((
                run.completion(),
                run.findings(),
                run.obligations(),
                run.budget_refusals(),
            ))
            .unwrap();
            let refused = !run.budget_refusals().is_empty();
            drop(run);
            assert_eq!(memory.local_live_bytes(), 0);
            (peak, result, refused)
        };
        let cold = build();
        let (peak, open, open_refused) = sample(&cold, None);
        assert!(!open_refused);
        assert!(peak > 1);
        let (_, edge, edge_refused) = sample(&cold, Some(peak - 1));
        assert!(edge_refused);
        let (_, repeat, _) = sample(&cold, Some(peak - 1));
        assert_eq!(edge, repeat);
        drop(cold);
        let reopened = build();
        let (_, reopened_open, _) = sample(&reopened, None);
        let (_, reopened_edge, _) = sample(&reopened, Some(peak - 1));
        assert_eq!(open, reopened_open);
        assert_eq!(edge, reopened_edge);
    }

    #[test]
    #[hardwon("#15280: a lowered occurrence fold dropped its pipeline byte refusal")]
    fn lowered_occurrence_memory_cut_reports_pipeline_byte_refusal() {
        let registry = crate::test_support::registry_with_policy(
            "test:occurrence-memory",
            r#"(policy :id "test.occurrence-memory" :name "Memory" :message "Forbidden"
                :severity warning :analysis (analysis :type assertion
                :subject (rql (identifier :capture "target"))
                :asserts [(assert :id no-reads :at "target" :role value_reference :expect none)]))"#,
            "valid policy",
        );
        let policy = registry.policies().next().unwrap();
        let crate::definition::PolicyAnalysis::Assertion { spec } = &policy.definition().analysis
        else {
            panic!("assertion policy")
        };
        let PolicyAssert::Occurrence(assertion) = &spec.asserts[0] else {
            panic!("occurrence assertion")
        };
        let lowered = lower_occurrence_assert(assertion);
        let mut reasons = Vec::new();
        let mut refused = false;
        assert!(
            evaluate_lowered_occurrence_assert(
                assertion,
                "lib.rs",
                &["subject"],
                &HashMap::new(),
                &lowered,
                None,
                ExecutionMemoryBudget::new(1, None),
                (&mut reasons, &mut refused),
            )
            .is_none()
        );
        assert!(reasons.contains(&PolicyIncompleteReason::ExecutionMemoryBudget));
        let totals = AssertionRunTotals {
            gap_sites: Default::default(),
            gap_receipt: GapReceipt::NoGap,
            retention: AssertFileRetention::None,
            findings: Vec::new(),
            unconcluded_files: vec![("lib.rs".to_owned(), reasons)],
            unconcluded_file_set: false,
            memory_budget_refused: refused,
            row_completions: Vec::new(),
            query_diagnostics: Vec::new(),
            work: CodeQueryExecutionWork::default(),
            cancelled: false,
        };
        let run = finish_assertion_run(
            policy,
            &CodeQueryCompletion::Complete,
            totals,
            &PolicyBudget::default(),
            None,
        )
        .unwrap();
        assert_eq!(run.budget_refusals(), ["query/pipeline_bytes"]);
    }

    #[test]
    #[hardwon("#12105: relational summaries invented Unknown over typed and omitted query causes")]
    fn relational_summary_preserves_causes_before_detail_retention() {
        for (inputs, reasons, expected) in [
            (
                vec![Incompleteness::Content],
                vec![PolicyIncompleteReason::CapabilityIncomplete],
                json!([null]),
            ),
            (
                vec![Incompleteness::Operational(
                    DiagnosticExecutionCause::Provider,
                )],
                vec![],
                json!(["provider"]),
            ),
            (
                vec![
                    Incompleteness::Content,
                    Incompleteness::Operational(DiagnosticExecutionCause::Provider),
                ],
                vec![],
                json!([null, "provider"]),
            ),
            (
                vec![],
                vec![PolicyIncompleteReason::Cancelled],
                json!(["cancelled"]),
            ),
            (
                vec![],
                vec![PolicyIncompleteReason::PipelineRowBudget],
                json!(["budget"]),
            ),
            (
                vec![Incompleteness::Content],
                vec![
                    PolicyIncompleteReason::Cancelled,
                    PolicyIncompleteReason::PipelineRowBudget,
                ],
                json!([null, "cancelled", "budget"]),
            ),
            (
                vec![Incompleteness::ConfiguredCap],
                vec![PolicyIncompleteReason::QueryResultLimit],
                json!([null]),
            ),
        ] {
            let query = inputs
                .into_iter()
                .map(|incompleteness| {
                    CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        undecided_call_sites: Default::default(),
                        incompleteness,
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::StatementReachabilityDerivationIncomplete,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: "rust",
                        message: brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                            "open control evidence",
                        ),
                        uses_omissions: Vec::new(),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        origin_paths:
                            brokk_bifrost_rql_api::structural::DiagnosticOriginPaths::Global,
                        ambiguity_sites: Vec::new(),
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                        call_relation_facts: None,
                    })
                })
                .collect::<Vec<_>>();
            for cap in [0, 256] {
                let adapted = adapt_query_diagnostics(&query, cap, 64);
                let upstream = adapted.diagnostics.causes().clone();
                let mut diagnostics = adapted.diagnostics;
                let mut truncated = adapted.truncated;
                retain_incomplete_summary_diagnostic(
                    &mut diagnostics,
                    &mut truncated,
                    cap,
                    &upstream,
                    &reasons,
                    PolicyDiagnostic::new_bounded(
                        PolicyDiagnosticCode::EvaluationFailure,
                        PolicyDiagnosticSeverity::Warning,
                        PolicyDiagnosticImpact::RunIncomplete,
                        "relational assertion evaluation could not observe a complete row set",
                    ),
                );
                let summary = diagnostics
                    .causes()
                    .iter()
                    .filter(|cause| cause.code() == "evaluation_failure")
                    .map(|cause| serde_json::to_value(cause.execution_cause()).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(json!(summary), expected, "cap={cap}");
                if cap == 0 {
                    assert!(diagnostics.is_empty());
                    assert!(truncated);
                } else {
                    let retained = diagnostics
                        .iter()
                        .find(|diagnostic| {
                            diagnostic.code() == &PolicyDiagnosticCode::EvaluationFailure
                        })
                        .unwrap();
                    let retained_only: PolicyDiagnostics = vec![retained.clone()].into();
                    assert_eq!(
                        serde_json::to_value(retained_only.causes()).unwrap()[0]["execution_cause"],
                        *expected.as_array().unwrap().last().unwrap()
                    );
                }
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12105: assertion unit replay lost the detail-retention producer event"
    )]
    fn assertion_unit_replay_preserves_required_retention_origin() {
        use serde::de::DeserializeSeed;
        let registry = crate::test_support::registry_with_policy(
            "test:retention",
            r#"(policy :id "test.retention" :name "Retention" :message "matched" :severity warning :analysis (analysis :type assertion :subject (rql (identifier :capture "site")) :asserts [(assert-round-trip :id check :at "site" :role type_operand)]))"#,
            "valid retention policy",
        );
        let budget = PolicyBudget::builder()
            .with_max_diagnostics(0)
            .unwrap()
            .build()
            .unwrap();
        for retention in [
            AssertFileRetention::None,
            AssertFileRetention::DetailRetention,
            AssertFileRetention::FindingRetention {
                omitted_lower_bound: std::num::NonZeroU64::new(2).unwrap(),
            },
        ] {
            let product = AssertFileProduct {
                gap_sites: Default::default(),
                gap_receipt: GapReceipt::NoGap,
                memory_budget_refused: false,
                retention,
                findings: Vec::new(),
                unconcluded: Vec::new(),
                row_completions: Vec::new(),
                diagnostics: Vec::new(),
                work: CodeQueryExecutionWork::default(),
            };
            let wire = serde_json::to_value(&product).unwrap();
            let replay = crate::units::AssertFileProductSeed::new(&budget)
                .deserialize(wire.clone())
                .unwrap();
            assert_eq!(replay.retention, retention);
            let mut missing = wire;
            missing.as_object_mut().unwrap().remove("retention");
            assert!(
                crate::units::AssertFileProductSeed::new(&budget)
                    .deserialize(missing)
                    .is_err()
            );
            let mut totals = AssertionRunTotals {
                gap_sites: Default::default(),
                gap_receipt: GapReceipt::NoGap,
                retention: AssertFileRetention::None,
                findings: Vec::new(),
                unconcluded_files: Vec::new(),
                unconcluded_file_set: false,
                memory_budget_refused: false,
                row_completions: Vec::new(),
                query_diagnostics: Vec::new(),
                work: CodeQueryExecutionWork::default(),
                cancelled: false,
            };
            totals.merge("app.ts", replay);
            let run = finish_assertion_run(
                registry.policies().next().unwrap(),
                &CodeQueryCompletion::Complete,
                totals,
                &budget,
                None,
            )
            .unwrap();
            assert_eq!(
                run.work().retention_omitted_findings_lower_bound(),
                if matches!(retention, AssertFileRetention::FindingRetention { .. }) {
                    2
                } else {
                    0
                }
            );
            let expected = match retention {
                AssertFileRetention::None => None,
                AssertFileRetention::DetailRetention => {
                    Some(crate::finding::PolicyDiagnosticExecutionCause::DetailRetention)
                }
                AssertFileRetention::FindingRetention { .. } => {
                    Some(crate::finding::PolicyDiagnosticExecutionCause::FindingRetention)
                }
            };
            assert_eq!(
                run.diagnostic_causes()
                    .iter()
                    .find(|cause| cause.code() == "report_retention_budget")
                    .map(|cause| cause.execution_cause()),
                expected
            );
        }
        assert!(
            serde_json::from_value::<AssertFileRetention>(
                serde_json::json!({"type":"finding_retention","omitted_lower_bound":0})
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod control_reaches_demand_tests {
    use super::*;
    use crate::relational::{ControlReachesPlan, EndpointInput};
    use brokk_bifrost_analysis::analyzer::reuse_verdict::ExecutionCause;
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#15414: certified seed units and selected roots evaluate the same guarded reaches as whole execution"
    )]
    fn guarded_reaches_agrees_across_whole_sliced_and_selected_root_execution() {
        use crate::units::{
            InMemoryPolicyUnitStore, IncrementalBaseState, UnitSnapshots, WorkspaceUnitInputs,
            workspace_snapshot,
        };
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, ChangedFacts, Language};

        let registry = crate::test_support::registry_with_policy(
            "test:guarded-reaches",
            r#"(policy :schema-version 1 :id "test.guarded-reaches" :name "Reaches" :message "Reached exit"
              :severity warning :analysis (analysis :type assertion
                (bind :name starts :query (rql (cfg-entry (procedure-of (language python (function))))))
                (bind :name ends :query (rql (cfg-exits (procedure-of (language python (function))))))
                (bind :name reaches :query (rql (control-relations :relation [reaches]
                    (procedure-of (language python (function))))))
                (join :left starts :right reaches :on ((id source_id)))
                (join :left reaches :right ends :on ((target_id id)))
                (group :name exits :by (ends.id) (aggregate :name reached :op count))
                (assert :group exits :value reached :cardinality (exactly 0))))"#,
            "guarded reaches policy",
        );
        let policy = registry.policies().next().unwrap();
        let crate::definition::PolicyAnalysis::Assertion { spec } = &policy.definition().analysis
        else {
            panic!("assertion policy");
        };
        let plan = spec.relational.as_ref().unwrap();
        let ir = lower_relational_assertion_plan(plan).unwrap();
        let mut queries = plan
            .bindings
            .iter()
            .map(|binding| {
                let path = crate::definition::relational_binding_selector_path(&binding.name);
                let (_, query) = policy
                    .resolved_selectors()
                    .iter()
                    .find(|selector| selector.path.as_str() == path)
                    .unwrap()
                    .as_query()
                    .unwrap();
                let mut query = query.clone();
                query.result_detail = CodeQueryResultDetail::Full;
                query
            })
            .collect::<Vec<_>>();
        let demand = ControlReachesPlan::admit(&ir, &queries).expect("both endpoints qualify");
        assert!(demand.target.is_some());
        let budget = PolicyBudget::default();
        for query in &mut queries {
            query.limit = budget.query_limits().max_pipeline_rows;
        }

        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Python)
            .with_git()
            .file("one.py", "def first():\n    return 1\n")
            .file("two.py", "def second():\n    return 2\n")
            .build();
        let workspace = fixture.certified_workspace_analyzer(AnalyzerConfig::default());
        let snapshot = workspace_snapshot(&workspace).unwrap();
        let changed = ChangedFacts::between(&workspace, &workspace);
        let inputs = WorkspaceUnitInputs::of(&workspace, None, None);
        let store = std::sync::Mutex::new(InMemoryPolicyUnitStore::new());
        let incremental = PolicyIncrementalContext::new(
            &store,
            &workspace,
            &changed,
            inputs,
            IncrementalBaseState::Evaluated,
            UnitSnapshots::of(snapshot),
        );
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let context = PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: workspace.analyzer(),
            workspace: Some(&workspace),
            flow_state: &flow,
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: Some(&incremental),
            identifier_typos: None,
        };
        let bindings = plan
            .bindings
            .iter()
            .enumerate()
            .map(|(i, binding)| (&binding.name, i))
            .collect();
        let evaluate = |executed: &[ExecutedQueryRows]| {
            relational_run(
                policy,
                plan,
                &bindings,
                executed,
                &budget,
                None,
                ExecutionMemoryBudget::unlimited(),
                None,
                RelationalResidentMode::Unsupported,
                None,
                &PolicySeedScope::Whole,
            )
            .unwrap()
        };

        let full = whole_relational_bindings(&queries, None, &context, &budget, None);
        let whole = whole_relational_bindings(&queries, Some(&demand), &context, &budget, None);
        assert!(!whole[2].items.is_empty());
        assert!(
            whole[2].items.len() < full[2].items.len(),
            "whole execution must use demand"
        );
        let reference = evaluate(&full);
        let candidate = evaluate(&whole);
        assert_eq!(reference.findings().len(), 2);
        assert_eq!(candidate.findings(), reference.findings());
        assert_eq!(candidate.completion(), reference.completion());

        for _ in 0..2 {
            let mut attempt = UnitAttempt::default();
            let units = sliced_relational_bindings(
                policy,
                plan,
                &queries,
                Some(&demand),
                &context,
                &budget,
                &mut attempt,
                &crate::anchor_verifier::AnchorHostCache::new(None),
                None,
            )
            .expect("this fixture must actually slice");
            assert_eq!(units[2].items, whole[2].items);
            let sliced = evaluate(&units);
            assert_eq!(sliced.findings(), reference.findings());
            assert_eq!(sliced.completion(), reference.completion());
        }
        let keys = incremental.published_units();
        assert!(keys.iter().any(|(_, keys)| {
            keys.iter()
                .any(|key| matches!(&key.partition, UnitPartition::Prefix { .. }))
        }));

        let files = workspace.analyzer().analyzed_files();
        let seed = files
            .iter()
            .find(|file| file.rel_path() == std::path::Path::new("one.py"))
            .unwrap();
        let scope = CodeQueryExecutionScope::for_seed_files(std::slice::from_ref(seed), &files);
        let restricted_full =
            whole_relational_bindings(&queries, None, &context, &budget, Some(scope.clone()));
        let restricted =
            whole_relational_bindings(&queries, Some(&demand), &context, &budget, Some(scope));
        let restricted_full = evaluate(&restricted_full);
        let restricted = evaluate(&restricted);
        assert_eq!(restricted_full.findings().len(), 1);
        assert_eq!(restricted.findings(), restricted_full.findings());
        assert_eq!(restricted.completion(), restricted_full.completion());
    }

    #[test]
    #[hardwon("#15414: an incomplete sibling can supply returned keys only with a usable receipt")]
    fn tainted_siblings_cannot_supply_endpoint_demand() {
        let plan = ControlReachesPlan {
            binding: 1,
            source: EndpointInput {
                binding: 0,
                field: "program_point_id".into(),
                same_file: false,
            },
            target: None,
        };
        let memory = ExecutionMemoryBudget::unlimited();
        let mut siblings = [ExecutedQueryRows {
            gap_sites: Default::default(),
            items: vec![],
            evidence: vec![],
            gap_receipt: GapReceipt::NoGap,
            completion: CodeQueryCompletion::Complete,
            depth_bound_status: None,
            truncated: false,
            diagnostics: vec![],
            work: Default::default(),
            reuse: ReuseVerdict::Content,
            candidate_sites: None,
            _memory_reservation: None,
            _owner_reservation: None,
        }];
        let build = |siblings: &[ExecutedQueryRows], usable_receipts| {
            build_control_reaches_demand(Some(&plan), 1, siblings, usable_receipts, &memory)
        };
        assert!(
            matches!(build(&siblings, true), Some(Ok(_))),
            "complete empty is bound"
        );
        siblings[0].completion = CodeQueryCompletion::Incomplete {
            codes: vec![CodeQueryDiagnosticCode::NoEnclosingProcedure],
        };
        assert!(
            matches!(build(&siblings, true), Some(Ok(_))),
            "stable content gaps preserve returned keys"
        );
        assert!(
            build(&siblings, false).is_none(),
            "unstaged or suppressed sibling"
        );
        siblings[0].truncated = true;
        assert!(build(&siblings, true).is_none(), "truncated sibling");
        siblings[0].truncated = false;
        siblings[0].reuse = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
        assert!(build(&siblings, true).is_none(), "operational sibling");
        assert_eq!(memory.local_live_bytes(), 0);
    }
}

#[cfg(test)]
mod owner_receipt_budget_tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
    use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
    use brokk_bifrost_test_macros::hardwon;

    const SINGLE: &str = r#"(policy :id "test.owner-budget-single" :name "Single" :message "Proven" :severity warning
      :analysis (analysis :type assertion
        (bind :name branch :query (rql
          (filter :where ((verdict eq proven))
            (branch-relations :relation [identical-bodies] (language javascript (if))))))
        (group :name by-pair :by (branch.id) (aggregate :name n :op count))
        (assert :group by-pair :value n :cardinality (exactly 0))))"#;
    const JOIN: &str = r#"(policy :id "test.owner-budget-join" :name "Join" :message "Missing" :severity warning
      :analysis (analysis :type assertion
        (bind :name site :query (rql (language javascript (if))))
        (bind :name branch :query (rql
          (filter :where ((verdict eq proven))
            (branch-relations :relation [identical-bodies] (language javascript (if))))))
        (join :left site :right branch :kind left :on ((ast_id owner_id)))
        (group :name by-site :by (site.ast_id)
          (aggregate :name n :op count :where ((branch.verdict eq proven))))
        (assert :group by-site :value n :cardinality (at-least 1))))"#;

    fn rebind_charges(rows: &mut [ExecutedQueryRows], budget: &Arc<ExecutionMemoryBudget>) {
        for row in rows {
            for reservation in [&mut row._memory_reservation, &mut row._owner_reservation] {
                if let Some(old) = reservation.take() {
                    assert_eq!(Arc::strong_count(&old), 1, "fixture output is exclusive");
                    let bytes = old.bytes();
                    drop(old);
                    *reservation = Some(Arc::new(budget.try_reserve(bytes).unwrap()));
                }
            }
        }
    }

    #[test]
    #[hardwon("#16204: unusable owner receipts must not starve witnessed relational findings")]
    fn prepared_owner_receipts_respect_the_relational_memory_grant() {
        let open_source = (0..48)
            .map(|index| {
                format!(
                    "function open{index}(x) {{ if (x === 1) return () => x; else return () => x; }}\n"
                )
            })
            .collect::<String>();
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::JavaScript)
            .file(
                "good.js",
                "function distinct(x) { if (x === 1) return 7; else return 8; }\n\
                 function identical(x) { if (x === 1) return 7; else return 7; }\n",
            )
            .file("open.js", open_source.as_str())
            .build();
        let workspace = fixture.workspace_analyzer(AnalyzerConfig::default());
        let flow = brokk_bifrost_flow::FlowWorkspaceState::default();
        let context = PolicyEvaluationContext {
            acceptance_hint: None,
            analyzer: workspace.analyzer(),
            workspace: Some(&workspace),
            flow_state: &flow,
            root_memo: None,
            cancellation: None,
            cvss_overlays: &[],
            organizational_risk: &[],
            incremental: None,
            identifier_typos: None,
        };
        let budget = PolicyBudget::default();
        for (source, admitted) in [(SINGLE, false), (JOIN, true)] {
            let registry = crate::test_support::registry_with_policy(
                "test:owner-budget",
                source,
                "owner budget policy",
            );
            let policy = registry.policies().next().unwrap();
            let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis else {
                panic!("assertion policy");
            };
            let plan = spec.relational.as_ref().unwrap();
            let mut prepared = prepare_relational_binding_queries(policy, plan).unwrap();
            assert_eq!(prepared.owner_proof.is_some(), admitted);
            let indexes = plan
                .bindings
                .iter()
                .enumerate()
                .map(|(index, binding)| (&binding.name, index))
                .collect();
            let execution_memory = ExecutionMemoryBudget::unlimited();
            let mut rows = prepared
                .queries
                .iter_mut()
                .map(|query| {
                    query.limit = budget.query_limits().max_pipeline_rows;
                    ExecutedQueryRows::of_semantic(execute_code_query_unit_only_in_scope(
                        context.analyzer,
                        context.flow_resources(),
                        context.workspace,
                        query,
                        budget.query_limits(),
                        None,
                        CodeQueryExecutionScope::whole_workspace()
                            .with_execution_memory_budget(execution_memory.clone())
                            .with_depth_bound_status(false),
                    ))
                })
                .collect::<Vec<_>>();
            let owner_bytes: usize = rows
                .iter()
                .map(|row| row.gap_receipt.estimated_branch_owner_bytes())
                .sum();
            assert!(
                owner_bytes > 0,
                "the real query must produce owner evidence"
            );
            let owner_files = rows
                .iter()
                .find_map(|row| {
                    row.gap_receipt.affected_branch_owners()?;
                    row.gap_receipt
                        .file_paths()
                        .map(|paths| paths.paths().clone())
                })
                .expect("the branch gap has both owner and file evidence");
            let run = |rows: &[ExecutedQueryRows], memory: Arc<ExecutionMemoryBudget>| {
                relational_run_with_owner_proof(
                    policy,
                    plan,
                    &indexes,
                    rows,
                    &budget,
                    None,
                    memory,
                    None,
                    prepared.mode,
                    Some(context.analyzer),
                    &PolicySeedScope::Whole,
                    (&prepared.ir, &prepared.queries),
                    prepared
                        .owner_proof
                        .as_ref()
                        .map(|proof| (&prepared.ir, proof)),
                )
                .unwrap()
            };
            let measure = ExecutionMemoryBudget::unlimited();
            let peak = measure.begin_scope_peak();
            let baseline = run(&rows, measure.clone());
            let required = peak.additional_bytes();
            assert!(required > 0);
            assert_eq!(baseline.findings().len(), 1, "{baseline:?}");
            assert!(
                !baseline
                    .budget_refusals()
                    .contains(&"query/pipeline_bytes".to_string())
            );

            let retained: usize = rows
                .iter()
                .map(|row| {
                    row._memory_reservation.as_ref().map_or(0, |r| r.bytes())
                        + row._owner_reservation.as_ref().map_or(0, |r| r.bytes())
                })
                .sum();
            assert!(retained >= owner_bytes);
            // Give the single-binding evaluation enough room after releasing
            // the optional proof, but much less before release. The owner-join
            // control instead misses the measured peak by one byte.
            let shortfall = if admitted {
                1
            } else {
                owner_bytes.min(required.saturating_sub(1)).max(1)
            };
            let tight = ExecutionMemoryBudget::new(retained + required - shortfall, None);
            rebind_charges(&mut rows, &tight);
            let before = run(&rows, tight.clone());
            assert!(
                before
                    .budget_refusals()
                    .iter()
                    .any(|lane| lane == "query/pipeline_bytes"),
                "{before:?}"
            );

            discard_unusable_relational_owner_proofs(&mut rows, prepared.owner_proof.as_ref());
            if admitted {
                assert_eq!(tight.local_live_bytes(), retained);
                assert!(
                    rows.iter()
                        .any(|row| row.gap_receipt.affected_branch_owners().is_some())
                );
                let stopped = run(&rows, tight.clone());
                assert!(
                    stopped
                        .budget_refusals()
                        .iter()
                        .any(|lane| lane == "query/pipeline_bytes"),
                    "{stopped:?}"
                );
                assert!(!matches!(
                    stopped.completion(),
                    PolicyRunCompletion::Complete
                ));

                // Model the merged-unit shape: its owner charge is separate
                // from its row charge and may still have another holder.
                let index = rows
                    .iter()
                    .position(|row| row.gap_receipt.affected_branch_owners().is_some())
                    .unwrap();
                let owner_charge = rows[index].gap_receipt.estimated_branch_owner_bytes();
                assert!(rows[index]._memory_reservation.as_ref().unwrap().bytes() >= owner_charge);
                Arc::get_mut(rows[index]._memory_reservation.as_mut().unwrap())
                    .unwrap()
                    .release(owner_charge);
                rows[index]._owner_reservation =
                    Some(Arc::new(tight.try_reserve(owner_charge).unwrap()));
                let shared_owner = rows[index]._owner_reservation.as_ref().unwrap().clone();
                let live = tight.local_live_bytes();
                discard_unusable_relational_owner_proofs(&mut rows, None);
                assert!(rows[index]._owner_reservation.is_none());
                assert_eq!(
                    tight.local_live_bytes(),
                    live,
                    "another holder keeps its charge"
                );
                drop(shared_owner);
                assert_eq!(tight.local_live_bytes(), live - owner_charge);

                // A whole-query result combines the row and owner charges.
                // It cannot release a part while another holder owns the Arc.
                let combined_budget = ExecutionMemoryBudget::unlimited();
                let mut combined =
                    ExecutedQueryRows::of_semantic(execute_code_query_unit_only_in_scope(
                        context.analyzer,
                        context.flow_resources(),
                        context.workspace,
                        prepared.queries.last().unwrap(),
                        budget.query_limits(),
                        None,
                        CodeQueryExecutionScope::whole_workspace()
                            .with_execution_memory_budget(combined_budget.clone())
                            .with_depth_bound_status(false),
                    ));
                assert!(combined.gap_receipt.affected_branch_owners().is_some());
                let shared_combined = combined._memory_reservation.as_ref().unwrap().clone();
                let live = combined_budget.local_live_bytes();
                combined.truncated = true;
                discard_unusable_relational_owner_proofs(
                    std::slice::from_mut(&mut combined),
                    prepared.owner_proof.as_ref(),
                );
                assert!(combined.gap_receipt.affected_branch_owners().is_none());
                assert_eq!(combined_budget.local_live_bytes(), live);
                drop(combined);
                assert_eq!(combined_budget.local_live_bytes(), live);
                drop(shared_combined);
                assert_eq!(combined_budget.local_live_bytes(), 0);
            } else {
                assert_ne!(before.findings(), baseline.findings(), "{before:?}");
                assert_eq!(tight.local_live_bytes(), retained - owner_bytes);
                assert!(
                    rows.iter()
                        .all(|row| row.gap_receipt.affected_branch_owners().is_none())
                );
                assert!(rows.iter().any(|row| {
                    row.gap_receipt
                        .file_paths()
                        .is_some_and(|paths| paths.paths() == &owner_files)
                }));
                let after = run(&rows, tight.clone());
                assert_eq!(after.findings(), baseline.findings(), "{after:?}");
                assert_eq!(after.completion(), baseline.completion());
                assert!(
                    !after
                        .budget_refusals()
                        .iter()
                        .any(|lane| lane == "query/pipeline_bytes")
                );
            }
        }
    }
}

#[cfg(test)]
mod selected_statement_mode_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#16759: selected reachability admission must not change whole-workspace diagnostic routing"
    )]
    fn statement_reachability_only_changes_selected_preparation() {
        let source = include_str!(
            "../../tests/fixtures/selected-root-relational/unreachable-statement.rqlp"
        );
        let registry = crate::test_support::registry_with_policy(
            "unreachable.rqlp",
            source,
            "statement reachability",
        );
        let policy = registry.policies().next().unwrap();
        let PolicyAnalysis::Assertion { spec } = &policy.definition().analysis else {
            panic!("assertion")
        };
        let plan = spec.relational.as_ref().unwrap();
        assert_eq!(
            prepare_relational_binding_queries(policy, plan)
                .unwrap()
                .mode,
            RelationalResidentMode::Unsupported
        );
        assert_eq!(
            prepare_selected_roots_relational_binding_queries(policy, plan)
                .unwrap()
                .mode,
            RelationalResidentMode::PresenceOnlyOptionIii
        );
    }
}
