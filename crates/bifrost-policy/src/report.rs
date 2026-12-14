//! Canonical policy report descriptors and load/coordinator diagnostics.

use std::fmt;
use std::mem::size_of;

#[cfg(test)]
use brokk_bifrost_analysis::schema_version::SchemaVersionResolution;

use super::baseline::PolicyBaselineReview;
use super::budget::PolicyBatchBudget;
use super::definition::PolicyId;
#[cfg(test)]
use super::definition::PolicySelectorPath;
#[cfg(test)]
use super::definition::{
    CategoryPredicate, EndpointRole, EndpointTaintSemantics, PolicyAnalysisType,
    PolicyEndpointBinding, PolicyMessageSpec, PolicySeveritySpec,
};
#[cfg(test)]
use super::finding::PolicyDiagnostics;
#[cfg(test)]
use super::finding::RelatedLocationOmissions;
use super::finding::{
    CompletionReasonError, PolicyDiagnostic, PolicyDiagnosticSeverity, PolicyFinding,
    PolicyFindingError, PolicyIncompleteReason, PolicyRun, PolicyRunCompletion, PolicyRunError,
    completion_allows_diagnostic, normalize_policy_diagnostics_bounded,
};
use super::finding_identity::{FindingIdentityStability, PolicyFindingId};
// The reuse review is a report section, so it is re-exported here beside the
// other reviews; it lives with the units it describes.
use super::identity::PolicySemanticHash;
use super::resolved::LoadedPolicy;
#[cfg(test)]
use super::resolved::{
    EndpointDefinitionSchemaResolution, EndpointOrigin, ResolvedCatalogIdentity,
    ResolvedEndpointDependency, ResolvedEndpointIdentity, ResolvedEndpointManifestEntry,
    ResolvedEndpointModel, ResolvedEndpointSelectorSchemas, ResolvedMatchDirectoryManifest,
    ResolvedPrecedenceEdge,
};
use super::retained::{RetainedSize, retained_extra, retained_vec_size_from_parts};
use super::scope::{PolicyScopeReview, compare_scope_reviews};
#[cfg(test)]
use super::source::{PolicySourceIdentity, PolicySourceRelatedDiagnostic};
use super::suppression::{PolicyReportEvaluationContext, PolicySuppressionReview};
pub use super::units::PolicyIncrementalReview;
#[allow(unused_imports)] // Preserve the report-module re-export.
pub use super::units::PolicyIncrementalRun;
#[cfg(test)]
#[path = "report_wire_contract_tests.rs"]
mod report_wire_contract_tests;

#[cfg(test)]
use brokk_bifrost_policy_api::MAX_REPORT_TEXT_BYTES;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_policy_api::default_test_evaluation_context;
#[cfg(test)]
const MAX_POLICY_EXECUTION_PROGRESS_IDS: usize = brokk_bifrost_policy_api::MAX_POLICIES_PER_BATCH;

pub use brokk_bifrost_policy_api::SelectorSchemaVersionResolution;

#[cfg(test)]
#[path = "report/retention_tests.rs"]
mod retention_tests;

pub use brokk_bifrost_policy_api::PolicyRuleDescriptor;
use brokk_bifrost_policy_api::PolicyRuleDescriptorParts;

impl brokk_bifrost_policy_api::PolicyRuleDescriptorSource for LoadedPolicy {
    fn policy_rule_descriptor(&self) -> PolicyRuleDescriptor {
        let policy = self;
        let metadata = &policy.definition().metadata;
        let mut selector_schemas = policy
            .resolved_selectors()
            .iter()
            .map(|selector| {
                let (schema, _) = selector.as_query().expect("selectors are RQL queries");
                SelectorSchemaVersionResolution::new(selector.path.clone(), *schema)
            })
            .collect::<Vec<_>>();
        selector_schemas.sort_by(|left, right| left.path().cmp(right.path()));
        super::finding::tighten_vec(&mut selector_schemas);

        let mut endpoint_dependencies = policy.endpoint_dependencies().to_vec();
        endpoint_dependencies.sort_by(|left, right| left.identity().cmp(right.identity()));
        super::finding::tighten_vec(&mut endpoint_dependencies);

        let mut match_directory_manifests = policy.match_directory_manifests().to_vec();
        match_directory_manifests.sort_by(|left, right| left.path().cmp(right.path()));
        super::finding::tighten_vec(&mut match_directory_manifests);

        let mut endpoint_set_dependencies = policy.endpoint_set_dependencies().to_vec();
        endpoint_set_dependencies.sort_by(|left, right| left.source().cmp(right.source()));
        super::finding::tighten_vec(&mut endpoint_set_dependencies);

        let mut tags = metadata.tags.clone();
        tags.sort();
        tags.dedup();
        let mut tags = tags.into_iter().map(tight_string).collect::<Vec<_>>();
        super::finding::tighten_vec(&mut tags);

        PolicyRuleDescriptor::from_parts(PolicyRuleDescriptorParts {
            policy_id: metadata.id.clone(),
            policy_hash: policy.semantic_hash(),
            analysis_type: policy.definition().analysis.analysis_type(),
            policy_schema: policy.schema_resolution(),
            selector_schemas,
            endpoint_dependencies,
            match_directory_manifests,
            endpoint_set_dependencies,
            precedence_manifest: policy.precedence_manifest().clone(),
            name: tight_string(metadata.name.clone()),
            message: metadata.message.clone(),
            severity: metadata.severity.clone(),
            description: metadata.description.clone().map(tight_string),
            help_uri: metadata.help_uri.clone().map(tight_string),
            tags,
        })
    }
}

pub use brokk_bifrost_policy_api::{
    PolicyReportDiagnosticCode, PolicyReportValueError, PolicySourceRange,
};

pub use brokk_bifrost_policy_api::PolicyReportDiagnostic;

fn tight_string(value: String) -> String {
    let mut value = value;
    super::finding::tighten_string(&mut value);
    value
}

// Retained-size implementations for the exact loaded-policy structures that
// a report descriptor owns. These deliberately count the cloned typed values,
// not a serialized approximation.

pub use brokk_bifrost_policy_api::{
    PolicyExecutionStage, PolicyExecutionTermination, PolicyStageTiming,
};

pub use brokk_bifrost_policy_api::{
    PolicyExecutionMetadata, PolicyExecutionMetadataError, PolicyExecutionProgress,
};

pub use brokk_bifrost_policy_api::{
    MAX_DIFF_FIXED_FINDINGS, PolicyDiffCounts, PolicyDiffFixedFinding, PolicyDiffReview,
    PolicyDiffUnqualifiedPolicy,
};

pub use brokk_bifrost_policy_api::{
    MAX_PACK_ACTIVATION_DECISIONS, MAX_PACK_PROCEDURE_SUMMARY_EVIDENCE,
    PolicyDependencyPackActivationMode, PolicyPackActivationReview, PolicyPackDecision,
    PolicyPackDecisionStatus, PolicyPackProcedureSummaryEvidence,
};

pub use brokk_bifrost_policy_api::{PolicyIndexLanguage, PolicyIndexReview};

pub(crate) use brokk_bifrost_policy_api::PolicyOptionalReviews;

#[cfg(test)]
mod render_contract_tests;

pub use brokk_bifrost_policy_api::PolicyReportDocument;

pub use brokk_bifrost_policy_api::PolicyReportDocumentError;

const SKELETON_ALLOWANCE_PER_INPUT: usize = 8 * 1024;
const EMERGENCY_DIAGNOSTIC_ALLOWANCE: usize = 4 * 1024;
pub(crate) const PER_POLICY_INCOMPLETE_REASON_ALLOWANCE: usize = 256;

/// Incrementally bounded, transactionally retaining report assembler.
pub struct PolicyReportBuilder {
    budget: PolicyBatchBudget,
    evaluation: PolicyReportEvaluationContext,
    execution: PolicyExecutionMetadata,
    expected_inputs: usize,
    registered_inputs: usize,
    input_skeleton_allowance: usize,
    outstanding_skeleton_allowance: usize,
    emergency_allowance: usize,
    rules: Vec<PolicyRuleDescriptor>,
    runs: Vec<PolicyRun>,
    suppressions: Vec<PolicySuppressionReview>,
    scope: Vec<PolicyScopeReview>,
    reviews: PolicyOptionalReviews,
    diagnostics: Vec<PolicyReportDiagnostic>,
    diagnostics_truncated: bool,
    omitted_diagnostics_lower_bound: u64,
    worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
}

#[cfg(test)]
#[path = "report/baseline_budget_contract_tests.rs"]
mod baseline_budget_contract_tests;

#[path = "report/admission.rs"]
mod admission;

impl PolicyReportBuilder {
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(
        budget: PolicyBatchBudget,
        expected_inputs: usize,
    ) -> Result<Self, PolicyReportBuilderError> {
        Self::new_with_suppression_audit(
            budget,
            expected_inputs,
            default_test_evaluation_context(),
            Vec::new(),
            Vec::new(),
        )
    }

    pub fn new_with_suppression_audit(
        budget: PolicyBatchBudget,
        expected_inputs: usize,
        evaluation: PolicyReportEvaluationContext,
        mut suppressions: Vec<PolicySuppressionReview>,
        mut scope: Vec<PolicyScopeReview>,
    ) -> Result<Self, PolicyReportBuilderError> {
        if expected_inputs > budget.max_policies() {
            return Err(PolicyReportBuilderError::TooManyInputs {
                max: budget.max_policies(),
            });
        }
        let rules = Vec::with_capacity(expected_inputs);
        let runs = Vec::with_capacity(expected_inputs);
        Self::canonicalize_audits(&mut suppressions, &mut scope)?;
        let diagnostics = Vec::with_capacity(expected_inputs);
        let input_skeleton_allowance = expected_inputs
            .checked_mul(SKELETON_ALLOWANCE_PER_INPUT)
            .ok_or(PolicyReportBuilderError::RetainedSizeOverflow)?;
        let outstanding_skeleton_allowance = input_skeleton_allowance
            .checked_add(PolicyExecutionMetadata::maximum_retained_size(
                expected_inputs,
            ))
            .ok_or(PolicyReportBuilderError::RetainedSizeOverflow)?;
        let no_suppressions = Vec::new();
        let no_scope = Vec::new();
        let base_without_suppressions = report_storage_size(
            &evaluation,
            &rules,
            &runs,
            &no_suppressions,
            &no_scope,
            &diagnostics,
        );
        let base = report_storage_size(
            &evaluation,
            &rules,
            &runs,
            &suppressions,
            &scope,
            &diagnostics,
        );
        let preflight_without_suppressions = base_without_suppressions
            .checked_add(outstanding_skeleton_allowance)
            .and_then(|value| value.checked_add(EMERGENCY_DIAGNOSTIC_ALLOWANCE))
            .ok_or(PolicyReportBuilderError::RetainedSizeOverflow)?;
        let preflight = base
            .checked_add(outstanding_skeleton_allowance)
            .and_then(|value| value.checked_add(EMERGENCY_DIAGNOSTIC_ALLOWANCE))
            .ok_or(PolicyReportBuilderError::RetainedSizeOverflow)?;
        if !(suppressions.is_empty() && scope.is_empty())
            && preflight > budget.max_retained_report_bytes()
            && preflight_without_suppressions <= budget.max_retained_report_bytes()
        {
            return Err(
                PolicyReportBuilderError::SuppressionAuditPreflightExceeded {
                    required_bytes: preflight,
                    max_bytes: budget.max_retained_report_bytes(),
                },
            );
        }
        if preflight > budget.max_retained_report_bytes() {
            return Err(PolicyReportBuilderError::SkeletonPreflightExceeded {
                required_bytes: preflight,
                max_bytes: budget.max_retained_report_bytes(),
            });
        }
        Ok(Self {
            budget,
            evaluation,
            execution: PolicyExecutionMetadata::default(),
            expected_inputs,
            registered_inputs: 0,
            input_skeleton_allowance: SKELETON_ALLOWANCE_PER_INPUT,
            outstanding_skeleton_allowance,
            emergency_allowance: EMERGENCY_DIAGNOSTIC_ALLOWANCE,
            rules,
            runs,
            suppressions,
            scope,
            reviews: PolicyOptionalReviews::default(),
            diagnostics,
            diagnostics_truncated: false,
            omitted_diagnostics_lower_bound: 0,
            worst_omitted_diagnostic_severity: None,
        })
    }

    /// Stage audits for the resident transaction. Registration charges the
    /// actual inputs below; the conservative input allowance was checked in
    /// preflight before evaluation and is replaced by those known inputs here.
    pub(crate) fn new_resident_admission(
        budget: PolicyBatchBudget,
        expected_inputs: usize,
        evaluation: PolicyReportEvaluationContext,
        mut suppressions: Vec<PolicySuppressionReview>,
        mut scope: Vec<PolicyScopeReview>,
    ) -> Result<Self, PolicyReportBuilderError> {
        let mut builder = Self::new_with_suppression_audit(
            budget,
            expected_inputs,
            evaluation,
            Vec::new(),
            Vec::new(),
        )?;
        Self::canonicalize_audits(&mut suppressions, &mut scope)?;
        builder.input_skeleton_allowance = 0;
        builder.outstanding_skeleton_allowance =
            PolicyExecutionMetadata::maximum_retained_size(expected_inputs);
        builder.suppressions = suppressions;
        builder.scope = scope;
        Ok(builder)
    }

    fn canonicalize_audits(
        suppressions: &mut Vec<PolicySuppressionReview>,
        scope: &mut Vec<PolicyScopeReview>,
    ) -> Result<(), PolicyReportBuilderError> {
        suppressions.sort_by(compare_suppression_reviews);
        if suppressions
            .windows(2)
            .any(|reviews| compare_suppression_reviews(&reviews[0], &reviews[1]).is_eq())
        {
            return Err(PolicyReportBuilderError::DuplicateSuppressionReview);
        }
        super::finding::tighten_vec(suppressions);
        scope.sort_by(compare_scope_reviews);
        super::finding::tighten_vec(scope);
        Ok(())
    }

    /// Check the mandatory rule and scoped run with the same accounting as
    /// registration, including report metadata and outstanding input slots.
    pub(crate) fn reserve_mandatory_policy_scope(
        &mut self,
        policy: &LoadedPolicy,
        scope: &super::finding::PolicyRunScope,
    ) -> Result<(), PolicyReportBuilderError> {
        let budget = self.budget.per_policy();
        scope
            .validate_against_budget(budget)
            .map_err(PolicyReportBuilderError::RunBudgetViolation)?;
        let descriptor = PolicyRuleDescriptor::from_loaded(policy);
        let run = PolicyRun::try_new(
            None,
            descriptor.policy_id().clone(),
            descriptor.policy_hash(),
            descriptor.analysis_type(),
            PolicyRunCompletion::Complete,
            Vec::new(),
            Vec::new(),
            false,
            super::finding::PolicyWorkReport::default(),
            budget,
        )
        .and_then(|run| run.try_with_scope(Some(scope.clone()), budget))
        .map_err(PolicyReportBuilderError::RunBudgetViolation)?;
        self.register_policy(descriptor, run)
    }

    /// A later mandatory skeleton can displace subjects from an earlier run.
    pub(crate) fn register_resident_policy(
        &mut self,
        descriptor: PolicyRuleDescriptor,
        run: PolicyRun,
    ) -> Result<(), PolicyReportBuilderError> {
        self.register_resident_input(|builder| {
            builder.register_policy(descriptor.clone(), run.clone())
        })
    }

    pub(crate) fn register_resident_primary_diagnostic(
        &mut self,
        diagnostic: PolicyReportDiagnostic,
    ) -> Result<(), PolicyReportBuilderError> {
        self.register_resident_input(|builder| {
            builder.register_primary_diagnostic(diagnostic.clone())
        })
    }

    fn register_resident_input(
        &mut self,
        mut register: impl FnMut(&mut Self) -> Result<(), PolicyReportBuilderError>,
    ) -> Result<(), PolicyReportBuilderError> {
        self.with_sample_transaction(|builder, samples| {
            builder.register_resident_input_candidate(&mut register, samples)
        })
    }

    fn register_resident_input_candidate(
        &mut self,
        register: &mut impl FnMut(&mut Self) -> Result<(), PolicyReportBuilderError>,
        samples: &mut brokk_bifrost_policy_api::GapSiteTransaction,
    ) -> Result<(), PolicyReportBuilderError> {
        let mut trim_index = self.runs.len();
        loop {
            match register(self) {
                Err(error @ PolicyReportBuilderError::BatchRetentionExceeded { .. }) => {
                    if self.omit_batch_gap_site(samples) {
                        continue;
                    }
                    while trim_index > 0 && !self.omit_resident_subject(trim_index - 1, samples) {
                        trim_index -= 1;
                    }
                    if trim_index == 0 {
                        return Err(error);
                    }
                }
                result => return result,
            }
        }
    }

    /// Snapshot each run before its first admission mutation; restore on refusal.
    fn with_sample_transaction<T>(
        &mut self,
        admit: impl FnOnce(
            &mut Self,
            &mut brokk_bifrost_policy_api::GapSiteTransaction,
        ) -> Result<T, PolicyReportBuilderError>,
    ) -> Result<T, PolicyReportBuilderError> {
        let mut samples = brokk_bifrost_policy_api::GapSiteTransaction::default();
        match admit(self, &mut samples) {
            Ok(value) => Ok(value),
            Err(error) => {
                samples.rollback(&mut self.runs);
                Err(error)
            }
        }
    }

    /// Samples across the batch yield before any existing report content.
    fn omit_batch_gap_site(
        &mut self,
        samples: &mut brokk_bifrost_policy_api::GapSiteTransaction,
    ) -> bool {
        (0..self.runs.len()).any(|index| samples.omit(&mut self.runs, index))
    }

    fn omit_resident_subject(
        &mut self,
        index: usize,
        samples: &mut brokk_bifrost_policy_api::GapSiteTransaction,
    ) -> bool {
        if self.runs[index]
            .subjects()
            .is_none_or(|subjects| subjects.entries.is_empty())
        {
            return false;
        }
        samples.snapshot_run(&self.runs, index);
        if !self.runs[index].omit_last_subject() {
            return false;
        }
        let bytes = self.policy_retained_bytes(&self.runs, index);
        self.runs[index].set_retained_report_bytes(bytes);
        true
    }

    /// Atomically register the rule descriptor and its already bounded minimal run.
    pub fn register_policy(
        &mut self,
        descriptor: PolicyRuleDescriptor,
        mut run: PolicyRun,
    ) -> Result<(), PolicyReportBuilderError> {
        self.ensure_input_slot()?;
        if descriptor.policy_id() != run.policy_id()
            || descriptor.policy_hash() != run.policy_hash()
            || descriptor.analysis_type() != run.analysis_type()
        {
            return Err(PolicyReportBuilderError::RuleRunJoinMismatch);
        }
        if !run.findings().is_empty() {
            return Err(PolicyReportBuilderError::NonMinimalRunSkeleton);
        }
        run.fit_gap_sites_to_bytes(self.budget.per_policy().max_retained_report_bytes());
        run.validate_against_budget(self.budget.per_policy())
            .map_err(PolicyReportBuilderError::RunBudgetViolation)?;
        let key = (descriptor.policy_id(), descriptor.policy_hash());
        if self
            .rules
            .iter()
            .any(|rule| rule.policy_id() == key.0 && rule.policy_hash() == key.1)
            || self
                .runs
                .iter()
                .any(|existing| existing.policy_id() == key.0 && existing.policy_hash() == key.1)
        {
            return Err(PolicyReportBuilderError::DuplicatePolicySkeleton);
        }
        if self.rules.iter().any(|rule| rule.policy_id() == key.0)
            || self
                .runs
                .iter()
                .any(|existing| existing.policy_id() == key.0)
        {
            return Err(PolicyReportBuilderError::DuplicatePolicyId {
                policy_id: key.0.clone(),
            });
        }

        let mut rules = self.rules.clone();
        let mut runs = self.runs.clone();
        rules.push(descriptor);
        runs.push(run.clone());
        rules.sort_by(compare_rule_descriptors);
        runs.sort_by(compare_policy_runs);
        super::finding::tighten_vec(&mut rules);
        super::finding::tighten_vec(&mut runs);

        let policy_index = rules
            .iter()
            .position(|rule| {
                rule.policy_id() == run.policy_id() && rule.policy_hash() == run.policy_hash()
            })
            .expect("newly inserted descriptor exists");
        let run_index = runs
            .iter()
            .position(|candidate| {
                candidate.policy_id() == run.policy_id()
                    && candidate.policy_hash() == run.policy_hash()
            })
            .expect("newly inserted run exists");
        let next_reserved = self
            .outstanding_skeleton_allowance
            .saturating_sub(self.input_skeleton_allowance);
        loop {
            let policy_bytes = rules[policy_index]
                .retained_size()
                .saturating_add(runs[run_index].retained_size());
            let batch_bytes = report_storage_size(
                &self.evaluation,
                &rules,
                &runs,
                &self.suppressions,
                &self.scope,
                &self.diagnostics,
            )
            .saturating_add(self.reviews_extra())
            .saturating_add(next_reserved)
            .saturating_add(self.emergency_allowance);
            let policy_fits = policy_bytes.saturating_add(PER_POLICY_INCOMPLETE_REASON_ALLOWANCE)
                <= self.budget.per_policy().max_retained_report_bytes();
            let batch_fits = batch_bytes <= self.budget.max_retained_report_bytes();
            if policy_fits && batch_fits {
                break;
            }
            if runs[run_index].omit_last_gap_site() {
                continue;
            }
            if !batch_fits && runs.iter_mut().rev().any(PolicyRun::omit_last_gap_site) {
                continue;
            }
            if !runs[run_index].omit_last_subject() {
                break;
            }
        }
        run = runs[run_index].clone();
        let policy_bytes = rules[policy_index]
            .retained_size()
            .saturating_add(runs[run_index].retained_size());
        let reserved_policy_bytes = policy_bytes
            .checked_add(PER_POLICY_INCOMPLETE_REASON_ALLOWANCE)
            .ok_or(PolicyReportBuilderError::RetainedSizeOverflow)?;
        if reserved_policy_bytes > self.budget.per_policy().max_retained_report_bytes() {
            return Err(PolicyReportBuilderError::PolicySkeletonExceeded {
                retained_bytes: reserved_policy_bytes,
                max_bytes: self.budget.per_policy().max_retained_report_bytes(),
            });
        }
        run.set_retained_report_bytes(policy_bytes);
        runs[run_index] = run;
        let next_reserved = self
            .outstanding_skeleton_allowance
            .saturating_sub(self.input_skeleton_allowance);
        self.ensure_batch_fit(&rules, &runs, &self.diagnostics, next_reserved, true)?;
        self.rules = rules;
        self.runs = runs;
        self.consume_input_slot();
        Ok(())
    }

    /// Atomically register the guaranteed primary outcome for a failed input.
    pub fn register_primary_diagnostic(
        &mut self,
        diagnostic: PolicyReportDiagnostic,
    ) -> Result<(), PolicyReportBuilderError> {
        self.ensure_input_slot()?;
        if diagnostic.retained_size() > SKELETON_ALLOWANCE_PER_INPUT {
            return Err(
                PolicyReportBuilderError::PrimaryDiagnosticExceedsSkeletonAllowance {
                    retained_bytes: diagnostic.retained_size(),
                    max_bytes: SKELETON_ALLOWANCE_PER_INPUT,
                },
            );
        }
        let mut diagnostics = self.diagnostics.clone();
        diagnostics.push(diagnostic);
        diagnostics.sort_by(compare_report_diagnostics);
        super::finding::tighten_vec(&mut diagnostics);
        let next_reserved = self
            .outstanding_skeleton_allowance
            .saturating_sub(self.input_skeleton_allowance);
        self.with_sample_transaction(|builder, samples| {
            loop {
                match builder.ensure_batch_fit(
                    &builder.rules,
                    &builder.runs,
                    &diagnostics,
                    next_reserved,
                    true,
                ) {
                    Err(PolicyReportBuilderError::BatchRetentionExceeded { .. })
                        if (0..builder.runs.len())
                            .rev()
                            .any(|index| samples.omit(&mut builder.runs, index)) => {}
                    result => return result,
                }
            }
        })?;
        self.diagnostics = diagnostics;
        self.consume_input_slot();
        Ok(())
    }

    pub fn retain_run_diagnostic(
        &mut self,
        policy_id: &PolicyId,
        policy_hash: PolicySemanticHash,
        diagnostic: PolicyDiagnostic,
    ) -> Result<PolicyRetentionOutcome, PolicyReportBuilderError> {
        self.ensure_evaluation_ready()?;
        let run_index = self.find_run_index(policy_id, policy_hash)?;
        if !completion_allows_diagnostic(self.runs[run_index].completion(), &diagnostic) {
            return Err(PolicyReportBuilderError::DiagnosticCompletionMismatch);
        }
        let incoming_severity = diagnostic.severity();
        let mut candidate_runs = self.runs.clone();
        let mut diagnostics = candidate_runs[run_index].diagnostics_for_assembly();
        diagnostics.push(diagnostic);
        // Past the per-policy cap the list is folded to one entry per reason
        // family with the count of the diagnostics it covers, rather than
        // dropping the reasons that sort last (#2356).
        let condensed = normalize_policy_diagnostics_bounded(
            &mut diagnostics,
            self.budget.per_policy().max_diagnostics(),
        );
        candidate_runs[run_index].replace_diagnostics(diagnostics, condensed);
        if condensed {
            candidate_runs[run_index].record_budget_refusal("policy/diagnostics");
            candidate_runs[run_index].reflect_truncated_diagnostics();
        }
        let refused_dimensions = self.candidate_run_budget_refusals(&mut candidate_runs, run_index);
        if refused_dimensions.iter().any(Option::is_some) {
            let mut omitted_runs = self.runs.clone();
            for dimension in refused_dimensions.into_iter().flatten() {
                omitted_runs[run_index].record_budget_refusal(dimension);
            }
            omitted_runs[run_index].merge_diagnostic_inventory(&candidate_runs[run_index]);
            for lane in candidate_runs[run_index].budget_refusals() {
                omitted_runs[run_index].record_budget_refusal(lane);
            }
            omitted_runs[run_index].record_omitted_diagnostic_severity(incoming_severity);
            let mut retained = omitted_runs[run_index].diagnostics_for_assembly();
            normalize_policy_diagnostics_bounded(
                &mut retained,
                self.budget.per_policy().max_diagnostics(),
            );
            omitted_runs[run_index].replace_diagnostics(retained, true);
            omitted_runs[run_index]
                .mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
            self.refresh_candidate_policy_bytes(&mut omitted_runs, run_index);
            self.ensure_emergency_update_fits(&mut omitted_runs, run_index)?;
            self.runs = omitted_runs;
            return Ok(PolicyRetentionOutcome::DiagnosticOmitted);
        }
        self.runs = candidate_runs;
        if condensed {
            return Ok(PolicyRetentionOutcome::DiagnosticOmitted);
        }
        Ok(PolicyRetentionOutcome::Retained)
    }

    pub fn retain_report_diagnostic(
        &mut self,
        diagnostic: PolicyReportDiagnostic,
    ) -> Result<PolicyRetentionOutcome, PolicyReportBuilderError> {
        self.ensure_evaluation_ready()?;
        let severity = diagnostic.severity();
        let mut diagnostics = self.diagnostics.clone();
        diagnostics.push(diagnostic);
        diagnostics.sort_by(compare_report_diagnostics);
        super::finding::tighten_vec(&mut diagnostics);
        let fits = self
            .admit_with_sample_trim(|builder, runs| {
                report_storage_size(
                    &builder.evaluation,
                    &builder.rules,
                    runs,
                    &builder.suppressions,
                    &builder.scope,
                    &diagnostics,
                )
                .checked_add(builder.reviews_extra())
                .and_then(|bytes| bytes.checked_add(builder.emergency_allowance))
                .unwrap_or(usize::MAX)
            })
            .is_ok();
        if !fits {
            self.evaluation.record_batch_report_byte_refusal();
            self.diagnostics_truncated = true;
            self.omitted_diagnostics_lower_bound =
                self.omitted_diagnostics_lower_bound.saturating_add(1);
            self.worst_omitted_diagnostic_severity = Some(
                self.worst_omitted_diagnostic_severity
                    .map_or(severity, |current| current.max(severity)),
            );
            return Ok(PolicyRetentionOutcome::DiagnosticOmitted);
        }
        self.diagnostics = diagnostics;
        Ok(PolicyRetentionOutcome::Retained)
    }

    pub fn mark_suppression_result_omitted(
        &mut self,
        policy_id: &PolicyId,
        finding_id: PolicyFindingId,
    ) -> Result<(), PolicyReportBuilderError> {
        let mut matches = self.suppressions.iter().enumerate().filter(|(_, review)| {
            review.policy_id() == policy_id && review.finding_id() == finding_id
        });
        let (index, _) = matches
            .next()
            .ok_or(PolicyReportBuilderError::UnknownSuppressionReview)?;
        if matches.next().is_some() {
            return Err(PolicyReportBuilderError::AmbiguousSuppressionReview);
        }
        let review = &mut self.suppressions[index];
        if !review.applied() {
            return Err(PolicyReportBuilderError::SuppressionReviewNotApplied);
        }
        review.mark_result_omitted();
        Ok(())
    }

    pub fn mark_scope_result_omitted(
        &mut self,
        finding_scope: &super::scope::PolicyFindingScope,
    ) -> Result<(), PolicyReportBuilderError> {
        let mut marked = false;
        for review in self
            .scope
            .iter_mut()
            .filter(|review| review.covers(finding_scope))
        {
            review.mark_result_omitted();
            marked = true;
        }
        if !marked {
            return Err(PolicyReportBuilderError::UnknownScopeReview);
        }
        Ok(())
    }

    pub fn finish(self) -> Result<PolicyReportDocument, PolicyReportBuilderError> {
        if self.registered_inputs != self.expected_inputs {
            return Err(PolicyReportBuilderError::InputsNotFullyRegistered {
                expected: self.expected_inputs,
                registered: self.registered_inputs,
            });
        }
        let document = PolicyReportDocument::try_new_with_execution(
            self.evaluation,
            self.execution,
            self.rules,
            self.runs,
            self.suppressions,
            self.scope,
            self.reviews,
            self.diagnostics,
            self.diagnostics_truncated,
            self.omitted_diagnostics_lower_bound,
            self.worst_omitted_diagnostic_severity,
        )?;
        if document.retained_size() > self.budget.max_retained_report_bytes() {
            return Err(PolicyReportBuilderError::FinalDocumentExceedsBudget {
                retained_bytes: document.retained_size(),
                max_bytes: self.budget.max_retained_report_bytes(),
            });
        }
        Ok(document)
    }

    pub fn set_execution(
        &mut self,
        execution: PolicyExecutionMetadata,
    ) -> Result<(), PolicyReportBuilderError> {
        self.fit_metadata_with_optional_samples(
            self.reviews_extra()
                .saturating_add(retained_extra(&execution)),
        )?;
        self.execution = execution;
        Ok(())
    }

    /// Retain the diff review that classifies this report's findings.
    ///
    /// The review is bounded by construction; charging it against the batch
    /// budget keeps every later retention decision aware of its bytes.
    pub fn set_diff(&mut self, diff: PolicyDiffReview) -> Result<(), PolicyReportBuilderError> {
        self.set_review(
            diff,
            PolicyOptionalReviews::diff_slot,
            "diff review is set at most once",
        )
    }

    /// Retain the reuse review for this report.
    ///
    /// The review is bounded by the number of policies that ran; charging it
    /// against the batch budget keeps every later retention decision aware of
    /// its bytes, exactly as the diff review is charged.
    pub fn set_incremental(
        &mut self,
        incremental: PolicyIncrementalReview,
    ) -> Result<(), PolicyReportBuilderError> {
        self.set_review(
            incremental,
            PolicyOptionalReviews::incremental_slot,
            "incremental review is set at most once",
        )
    }

    /// Retain the pack-activation review for this report.
    ///
    /// The review is bounded by construction; charging it against the batch
    /// budget keeps every later retention decision aware of its bytes.
    pub fn set_packs(
        &mut self,
        packs: PolicyPackActivationReview,
    ) -> Result<(), PolicyReportBuilderError> {
        self.set_review(
            packs,
            PolicyOptionalReviews::packs_slot,
            "pack-activation review is set at most once",
        )
    }

    /// Retain the baseline review that audits this report's accepted findings.
    ///
    /// The review is bounded by construction; charging it against the batch
    /// budget keeps every later retention decision aware of its bytes.
    pub fn set_baseline(
        &mut self,
        baseline: PolicyBaselineReview,
    ) -> Result<(), PolicyReportBuilderError> {
        self.set_review(
            baseline,
            PolicyOptionalReviews::baseline_slot,
            "baseline review is set at most once",
        )
    }

    /// Retain the audit of inline comment directives.
    pub fn set_inline_suppressions(
        &mut self,
        review: super::inline_suppression::PolicyInlineSuppressionReview,
    ) -> Result<(), PolicyReportBuilderError> {
        self.set_review(
            review,
            PolicyOptionalReviews::inline_suppressions_slot,
            "inline suppression review is set at most once",
        )
    }

    /// Retain the size of the index the run read.
    pub fn set_index(&mut self, index: PolicyIndexReview) -> Result<(), PolicyReportBuilderError> {
        self.set_review(
            index,
            PolicyOptionalReviews::index_slot,
            "index review is set at most once",
        )
    }

    /// Record that a baselined finding's result was dropped by the retention
    /// budget. Only counts change, so no budget re-check is needed.
    pub fn mark_baseline_result_omitted(
        &mut self,
        policy_id: &PolicyId,
        finding_id: PolicyFindingId,
    ) -> Result<(), PolicyReportBuilderError> {
        let baseline = self
            .reviews
            .baseline_slot()
            .as_mut()
            .ok_or(PolicyReportBuilderError::UnknownBaselineReview)?;
        baseline.mark_result_omitted(policy_id, finding_id);
        Ok(())
    }

    /// Retained bytes contributed by whichever optional reviews are already
    /// attached. This is the single site every fit path charges for the
    /// diff, packs, and baseline reviews together (#1890): a new review type
    /// only needs a field on [`PolicyOptionalReviews`] plus one line in its
    /// `RetainedSize` impl, not a change here.
    fn reviews_extra(&self) -> usize {
        retained_extra(&self.reviews)
    }

    /// Install trimmed samples only when the proposed content fits.
    fn admit_with_sample_trim(
        &mut self,
        retained: impl Fn(&Self, &Vec<PolicyRun>) -> usize,
    ) -> Result<(), usize> {
        let original = retained(self, &self.runs);
        if original <= self.budget.max_retained_report_bytes() {
            return Ok(());
        }
        let mut samples = brokk_bifrost_policy_api::GapSiteTransaction::default();
        loop {
            if !(0..self.runs.len())
                .rev()
                .any(|index| samples.omit(&mut self.runs, index))
            {
                let bytes = retained(self, &self.runs);
                samples.rollback(&mut self.runs);
                return Err(bytes);
            }
            let bytes = retained(self, &self.runs);
            if bytes <= self.budget.max_retained_report_bytes() {
                return Ok(());
            }
        }
    }

    fn fit_metadata_with_optional_samples(
        &mut self,
        extra: usize,
    ) -> Result<(), PolicyReportBuilderError> {
        self.admit_with_sample_trim(|builder, runs| {
            report_storage_size(
                &builder.evaluation,
                &builder.rules,
                runs,
                &builder.suppressions,
                &builder.scope,
                &builder.diagnostics,
            )
            .saturating_add(extra)
        })
        .map_err(
            |retained_bytes| PolicyReportBuilderError::BatchRetentionExceeded {
                retained_bytes,
                max_bytes: self.budget.max_retained_report_bytes(),
            },
        )
    }

    fn set_review<T: RetainedSize>(
        &mut self,
        review: T,
        slot: fn(&mut PolicyOptionalReviews) -> &mut Option<T>,
        already_set: &'static str,
    ) -> Result<(), PolicyReportBuilderError> {
        assert!(slot(&mut self.reviews).is_none(), "{already_set}");
        let extra = retained_extra(&self.execution)
            .saturating_add(self.reviews_extra())
            .saturating_add(retained_extra(&review));
        self.fit_metadata_with_optional_samples(extra)?;
        *slot(&mut self.reviews) = Some(review);
        Ok(())
    }

    fn ensure_input_slot(&self) -> Result<(), PolicyReportBuilderError> {
        if self.registered_inputs >= self.expected_inputs {
            return Err(PolicyReportBuilderError::UnexpectedInputOutcome);
        }
        Ok(())
    }

    fn consume_input_slot(&mut self) {
        self.registered_inputs += 1;
        self.outstanding_skeleton_allowance = self
            .outstanding_skeleton_allowance
            .saturating_sub(self.input_skeleton_allowance);
    }

    fn ensure_evaluation_ready(&self) -> Result<(), PolicyReportBuilderError> {
        if self.registered_inputs != self.expected_inputs {
            return Err(PolicyReportBuilderError::EvaluationBeforeSkeletonsComplete);
        }
        Ok(())
    }

    fn ensure_batch_fit(
        &self,
        rules: &Vec<PolicyRuleDescriptor>,
        runs: &Vec<PolicyRun>,
        diagnostics: &Vec<PolicyReportDiagnostic>,
        outstanding_skeleton_allowance: usize,
        preserve_emergency: bool,
    ) -> Result<(), PolicyReportBuilderError> {
        let emergency = if preserve_emergency {
            self.emergency_allowance
        } else {
            0
        };
        let retained = report_storage_size(
            &self.evaluation,
            rules,
            runs,
            &self.suppressions,
            &self.scope,
            diagnostics,
        )
        .checked_add(self.reviews_extra())
        .and_then(|value| value.checked_add(outstanding_skeleton_allowance))
        .and_then(|value| value.checked_add(emergency))
        .ok_or(PolicyReportBuilderError::RetainedSizeOverflow)?;
        self.ensure_retained_report_fits(retained)
    }

    fn ensure_retained_report_fits(&self, retained: usize) -> Result<(), PolicyReportBuilderError> {
        if retained > self.budget.max_retained_report_bytes() {
            return Err(PolicyReportBuilderError::BatchRetentionExceeded {
                retained_bytes: retained,
                max_bytes: self.budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }

    fn find_run_index(
        &self,
        policy_id: &PolicyId,
        policy_hash: PolicySemanticHash,
    ) -> Result<usize, PolicyReportBuilderError> {
        let mut matches =
            self.runs.iter().enumerate().filter(|(_, run)| {
                run.policy_id() == policy_id && run.policy_hash() == policy_hash
            });
        let (index, _) = matches
            .next()
            .ok_or(PolicyReportBuilderError::UnknownPolicyRun)?;
        if matches.next().is_some() {
            return Err(PolicyReportBuilderError::AmbiguousPolicyRun);
        }
        Ok(index)
    }

    fn ensure_emergency_update_fits(
        &mut self,
        runs: &mut Vec<PolicyRun>,
        run_index: usize,
    ) -> Result<(), PolicyReportBuilderError> {
        while self.policy_retained_bytes(runs, run_index)
            > self.budget.per_policy().max_retained_report_bytes()
            && runs[run_index].omit_last_gap_site()
        {}
        while report_storage_size(
            &self.evaluation,
            &self.rules,
            runs,
            &self.suppressions,
            &self.scope,
            &self.diagnostics,
        )
        .saturating_add(self.reviews_extra())
            > self.budget.max_retained_report_bytes()
            && runs.iter_mut().rev().any(PolicyRun::omit_last_gap_site)
        {}
        self.refresh_candidate_policy_bytes(runs, run_index);
        let policy_bytes = self.policy_retained_bytes(runs, run_index);
        if policy_bytes > self.budget.per_policy().max_retained_report_bytes() {
            return Err(PolicyReportBuilderError::EmergencyReservationInvariant);
        }
        let actual = report_storage_size(
            &self.evaluation,
            &self.rules,
            runs,
            &self.suppressions,
            &self.scope,
            &self.diagnostics,
        )
        .saturating_add(self.reviews_extra());
        if actual > self.budget.max_retained_report_bytes() {
            return Err(PolicyReportBuilderError::EmergencyReservationInvariant);
        }
        self.emergency_allowance = self
            .budget
            .max_retained_report_bytes()
            .saturating_sub(actual)
            .min(self.emergency_allowance);
        Ok(())
    }

    fn policy_retained_bytes(&self, runs: &[PolicyRun], run_index: usize) -> usize {
        self.rules
            .iter()
            .find(|rule| {
                rule.policy_id() == runs[run_index].policy_id()
                    && rule.policy_hash() == runs[run_index].policy_hash()
            })
            .expect("every registered run has a descriptor")
            .retained_size()
            .saturating_add(runs[run_index].retained_size())
    }

    fn refresh_candidate_policy_bytes(&self, runs: &mut [PolicyRun], run_index: usize) {
        let bytes = self.policy_retained_bytes(runs, run_index);
        runs[run_index].set_retained_report_bytes(bytes);
    }

    fn candidate_run_budget_refusals(
        &self,
        runs: &mut Vec<PolicyRun>,
        run_index: usize,
    ) -> [Option<&'static str>; 2] {
        while self
            .policy_retained_bytes(runs, run_index)
            .saturating_add(PER_POLICY_INCOMPLETE_REASON_ALLOWANCE)
            > self.budget.per_policy().max_retained_report_bytes()
            && runs[run_index].omit_last_gap_site()
        {}
        while report_storage_size(
            &self.evaluation,
            &self.rules,
            runs,
            &self.suppressions,
            &self.scope,
            &self.diagnostics,
        )
        .saturating_add(self.reviews_extra())
        .saturating_add(self.emergency_allowance)
            > self.budget.max_retained_report_bytes()
            && runs.iter_mut().rev().any(PolicyRun::omit_last_gap_site)
        {}
        self.refresh_candidate_policy_bytes(runs, run_index);
        let policy_fits = self
            .policy_retained_bytes(runs, run_index)
            .checked_add(PER_POLICY_INCOMPLETE_REASON_ALLOWANCE)
            .is_some_and(|bytes| bytes <= self.budget.per_policy().max_retained_report_bytes());
        let batch_fits = report_storage_size(
            &self.evaluation,
            &self.rules,
            runs,
            &self.suppressions,
            &self.scope,
            &self.diagnostics,
        )
        .checked_add(self.reviews_extra())
        .and_then(|bytes| bytes.checked_add(self.emergency_allowance))
        .is_some_and(|bytes| bytes <= self.budget.max_retained_report_bytes());
        [
            (!policy_fits).then_some("policy/retained_report_bytes"),
            (!batch_fits).then_some("batch/retained_report_bytes"),
        ]
    }
}

pub use brokk_bifrost_policy_api::PolicyRetentionOutcome;

#[derive(Debug)]
pub enum PolicyReportBuilderError {
    TooManyInputs {
        max: usize,
    },
    RetainedSizeOverflow,
    SkeletonPreflightExceeded {
        required_bytes: usize,
        max_bytes: usize,
    },
    SuppressionAuditPreflightExceeded {
        required_bytes: usize,
        max_bytes: usize,
    },
    UnexpectedInputOutcome,
    InputsNotFullyRegistered {
        expected: usize,
        registered: usize,
    },
    EvaluationBeforeSkeletonsComplete,
    RuleRunJoinMismatch,
    FindingRunJoinMismatch,
    WeakFindingCompletionMismatch,
    DuplicatePolicyId {
        policy_id: PolicyId,
    },
    DuplicatePolicySkeleton,
    NonMinimalRunSkeleton,
    UnknownPolicyRun,
    AmbiguousPolicyRun,
    DuplicateSuppressionReview,
    UnknownSuppressionReview,
    AmbiguousSuppressionReview,
    SuppressionReviewNotApplied,
    UnknownScopeReview,
    UnknownBaselineReview,
    DiagnosticCompletionMismatch,
    RunBudgetViolation(PolicyRunError),
    FindingBudgetViolation(PolicyFindingError),
    PrimaryDiagnosticExceedsSkeletonAllowance {
        retained_bytes: usize,
        max_bytes: usize,
    },
    PolicySkeletonExceeded {
        retained_bytes: usize,
        max_bytes: usize,
    },
    BatchRetentionExceeded {
        retained_bytes: usize,
        max_bytes: usize,
    },
    EmergencyReservationInvariant,
    FinalDocumentExceedsBudget {
        retained_bytes: usize,
        max_bytes: usize,
    },
    Completion(CompletionReasonError),
    Document(PolicyReportDocumentError),
}

impl From<CompletionReasonError> for PolicyReportBuilderError {
    fn from(error: CompletionReasonError) -> Self {
        Self::Completion(error)
    }
}

impl From<PolicyReportDocumentError> for PolicyReportBuilderError {
    fn from(error: PolicyReportDocumentError) -> Self {
        Self::Document(error)
    }
}

impl fmt::Display for PolicyReportBuilderError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyInputs { max } => write!(formatter, "report accepts at most {max} inputs"),
            Self::RetainedSizeOverflow => {
                formatter.write_str("report retained-size arithmetic overflowed")
            }
            Self::SkeletonPreflightExceeded {
                required_bytes,
                max_bytes,
            } => write!(
                formatter,
                "report skeletons require {required_bytes} retained bytes, exceeding {max_bytes}"
            ),
            Self::SuppressionAuditPreflightExceeded {
                required_bytes,
                max_bytes,
            } => write!(
                formatter,
                "suppression audit and report skeletons require {required_bytes} retained bytes, exceeding {max_bytes}"
            ),
            Self::UnexpectedInputOutcome => {
                formatter.write_str("more input outcomes were registered than preflighted")
            }
            Self::InputsNotFullyRegistered {
                expected,
                registered,
            } => write!(
                formatter,
                "report expected {expected} input outcomes but registered {registered}"
            ),
            Self::EvaluationBeforeSkeletonsComplete => formatter.write_str(
                "findings and secondary diagnostics cannot be retained before every input skeleton",
            ),
            Self::RuleRunJoinMismatch => formatter
                .write_str("rule descriptor and run do not share a policy ID/hash/analysis type"),
            Self::FindingRunJoinMismatch => {
                formatter.write_str("finding does not share its run's policy ID/hash/type")
            }
            Self::WeakFindingCompletionMismatch => formatter.write_str(
                "a weak finding cannot be retained by an unsupported or failed policy run",
            ),
            Self::DuplicatePolicyId { policy_id } => {
                write!(
                    formatter,
                    "report policy ID {policy_id} is already registered"
                )
            }
            Self::DuplicatePolicySkeleton => {
                formatter.write_str("policy skeleton join is ambiguous")
            }
            Self::NonMinimalRunSkeleton => {
                formatter.write_str("a registered run skeleton must not already contain findings")
            }
            Self::UnknownPolicyRun => formatter.write_str("no policy run matches this ID/hash"),
            Self::AmbiguousPolicyRun => {
                formatter.write_str("multiple policy runs match this ID/hash")
            }
            Self::DuplicateSuppressionReview => {
                formatter.write_str("suppression review keys must be unique")
            }
            Self::UnknownSuppressionReview => {
                formatter.write_str("no suppression review matches this policy and finding")
            }
            Self::AmbiguousSuppressionReview => {
                formatter.write_str("multiple suppression reviews match this policy and finding")
            }
            Self::SuppressionReviewNotApplied => {
                formatter.write_str("only an applied suppression review can omit its result")
            }
            Self::UnknownScopeReview => {
                formatter.write_str("no scope review matches this finding's scope decision")
            }
            Self::UnknownBaselineReview => {
                formatter.write_str("no baseline review is set for this report")
            }
            Self::DiagnosticCompletionMismatch => {
                formatter.write_str("diagnostic impact is not reflected by run completion")
            }
            Self::RunBudgetViolation(error) => {
                write!(
                    formatter,
                    "run skeleton exceeds the builder budget: {error}"
                )
            }
            Self::FindingBudgetViolation(error) => {
                write!(formatter, "finding exceeds the builder budget: {error}")
            }
            Self::PrimaryDiagnosticExceedsSkeletonAllowance {
                retained_bytes,
                max_bytes,
            } => write!(
                formatter,
                "primary diagnostic retains {retained_bytes} bytes, exceeding its {max_bytes}-byte skeleton allowance"
            ),
            Self::PolicySkeletonExceeded {
                retained_bytes,
                max_bytes,
            } => write!(
                formatter,
                "policy skeleton retains {retained_bytes} bytes, exceeding {max_bytes}"
            ),
            Self::BatchRetentionExceeded {
                retained_bytes,
                max_bytes,
            } => write!(
                formatter,
                "report retains or reserves {retained_bytes} bytes, exceeding {max_bytes}"
            ),
            Self::EmergencyReservationInvariant => formatter
                .write_str("reserved emergency capacity could not record an incomplete outcome"),
            Self::FinalDocumentExceedsBudget {
                retained_bytes,
                max_bytes,
            } => write!(
                formatter,
                "final report retains {retained_bytes} bytes, exceeding {max_bytes}"
            ),
            Self::Completion(error) => error.fmt(formatter),
            Self::Document(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for PolicyReportBuilderError {}

use brokk_bifrost_policy_api::{
    compare_policy_runs, compare_report_diagnostics, compare_rule_descriptors,
    compare_suppression_reviews,
};

fn report_storage_size(
    evaluation: &PolicyReportEvaluationContext,
    rules: &Vec<PolicyRuleDescriptor>,
    runs: &Vec<PolicyRun>,
    suppressions: &Vec<PolicySuppressionReview>,
    scope: &Vec<PolicyScopeReview>,
    diagnostics: &Vec<PolicyReportDiagnostic>,
) -> usize {
    size_of::<PolicyReportDocument>()
        .saturating_add(retained_extra(evaluation))
        .saturating_add(
            retained_vec_size_from_parts(rules, rules.capacity())
                .saturating_sub(size_of::<Vec<PolicyRuleDescriptor>>()),
        )
        .saturating_add(
            retained_vec_size_from_parts(runs, runs.capacity())
                .saturating_sub(size_of::<Vec<PolicyRun>>()),
        )
        .saturating_add(
            retained_vec_size_from_parts(suppressions, suppressions.capacity())
                .saturating_sub(size_of::<Vec<PolicySuppressionReview>>()),
        )
        .saturating_add(
            retained_vec_size_from_parts(scope, scope.capacity())
                .saturating_sub(size_of::<Vec<PolicyScopeReview>>()),
        )
        .saturating_add(
            retained_vec_size_from_parts(diagnostics, diagnostics.capacity())
                .saturating_sub(size_of::<Vec<PolicyReportDiagnostic>>()),
        )
}

#[cfg(test)]
mod tests {
    #[path = "limit_contract_tests.rs"]
    mod limit_contract_tests;
    use super::*;

    #[path = "baseline_finding_budget.rs"]
    mod baseline_finding_budget;
    use crate::coordinator::PolicyEvaluationOptions;
    use crate::finding::{
        FindingCertainty, FindingCompleteness, FindingIncompleteReason, MatchFindingEvidence,
        PolicyByteSpan, PolicyCapability, PolicyDiagnosticCode, PolicyDiagnosticImpact,
        PolicyDisplayRegion, PolicyFailureReason, PolicyFindingEvidence, PolicyQueryProof,
        PolicyQueryProvenance, PolicyQueryResultRef, PolicySourceLocation, PolicyWorkReport,
        ProofMetadata, ProofReason, ProofState,
    };
    use crate::finding_identity::{
        MatchFindingAnchor, MatchResultDomain, OpaqueFindingKey, SourceSliceHash,
    };
    use crate::suppression::{
        PolicyEvaluationDate, PolicySuppressionDocumentState, PolicySuppressionMatchState,
        PolicySuppressionOrphanState, PolicySuppressionPolicyHashState,
        PolicySuppressionTemporalState, parse_policy_suppression_document,
    };
    use crate::test_support::load_match_policy;
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
    use serde_json::json;

    fn loaded_match_policy() -> LoadedPolicy {
        let source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ));
        load_match_policy(source)
    }

    fn report_skeleton() -> (PolicyRuleDescriptor, PolicyRun) {
        let loaded = loaded_match_policy();
        let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
        let run = report_run(
            &loaded,
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
        );
        (descriptor, run)
    }

    fn report_run(
        loaded: &LoadedPolicy,
        analysis_type: PolicyAnalysisType,
        completion: PolicyRunCompletion,
    ) -> PolicyRun {
        PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            analysis_type,
            completion,
            Vec::new(),
            Vec::new(),
            false,
            super::super::finding::PolicyWorkReport::default(),
            &super::super::budget::PolicyBudget::default(),
        )
        .unwrap()
    }

    fn report_finding_with_anchor(
        loaded: &LoadedPolicy,
        anchor: MatchFindingAnchor,
        completeness: FindingCompleteness,
    ) -> PolicyFinding {
        report_finding_with_anchor_and_provenance(loaded, anchor, completeness, Vec::new())
    }

    fn report_finding_with_anchor_and_provenance(
        loaded: &LoadedPolicy,
        anchor: MatchFindingAnchor,
        completeness: FindingCompleteness,
        provenance: Vec<PolicyQueryProvenance>,
    ) -> PolicyFinding {
        let path = WorkspaceRelativePath::new("src/app.rs").unwrap();
        PolicyFinding::try_new(
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            super::super::definition::FindingSeverity::Warning,
            "finding".to_string(),
            super::super::classification::FindingClassification::Unclassified,
            FindingCertainty::Definite,
            completeness,
            PolicySourceLocation::span(
                path,
                PolicyByteSpan::new(0, 1).unwrap(),
                PolicyDisplayRegion::new(1, 1, 1, 2).unwrap(),
            ),
            Vec::new(),
            false,
            0,
            PolicyFindingEvidence::Match {
                evidence: MatchFindingEvidence::try_new(
                    MatchResultDomain::CallSite,
                    anchor,
                    PolicyQueryResultRef::CallSite {
                        location: PolicySourceLocation::span(
                            WorkspaceRelativePath::new("src/app.rs").unwrap(),
                            PolicyByteSpan::new(0, 1).unwrap(),
                            PolicyDisplayRegion::new(1, 1, 1, 2).unwrap(),
                        ),
                        caller_fq_name: "crate::caller".to_string(),
                        caller_identity: None,
                        callee_fq_name: "crate::callee".to_string(),
                        callee_identity: None,
                        proof: PolicyQueryProof::Exact,
                    },
                    provenance,
                    false,
                )
                .unwrap(),
            },
            false,
            0,
            None,
            None,
            ProofMetadata::try_new(
                ProofState::Proven,
                vec![ProofReason::DirectStructuralMatch],
                Vec::new(),
            )
            .unwrap(),
            Vec::new(),
            false,
            0,
            &super::super::budget::PolicyBudget::default(),
        )
        .unwrap()
    }

    fn report_finding(loaded: &LoadedPolicy) -> PolicyFinding {
        let path = WorkspaceRelativePath::new("src/app.rs").unwrap();
        let anchor = MatchFindingAnchor::strong(
            MatchResultDomain::CallSite,
            path,
            None,
            Some(SourceSliceHash::from_bytes([4; 32])),
            0,
        )
        .unwrap();
        report_finding_with_anchor(loaded, anchor, FindingCompleteness::Complete)
    }

    fn weak_report_finding(loaded: &LoadedPolicy) -> PolicyFinding {
        let path = WorkspaceRelativePath::new("src/app.rs").unwrap();
        let anchor = MatchFindingAnchor::weak(
            MatchResultDomain::CallSite,
            path,
            OpaqueFindingKey::try_new("test", "weak-finding").unwrap(),
        );
        report_finding_with_anchor(
            loaded,
            anchor,
            FindingCompleteness::partial(vec![FindingIncompleteReason::StableAnchorWeak]).unwrap(),
        )
    }

    #[test]
    fn raw_document_assembly_rejects_missing_rule_run_joins() {
        let (descriptor, run) = report_skeleton();
        let error = PolicyReportDocument::try_new(
            vec![descriptor.clone()],
            Vec::new(),
            Vec::new(),
            false,
            0,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            PolicyReportDocumentError::MissingRun { .. }
        ));

        let error =
            PolicyReportDocument::try_new(Vec::new(), vec![run], Vec::new(), false, 0, None)
                .unwrap_err();
        assert!(matches!(
            error,
            PolicyReportDocumentError::MissingRule { .. }
        ));
    }

    #[test]
    fn rule_run_joins_reject_an_analysis_type_forged_under_a_real_policy_hash() {
        let loaded = loaded_match_policy();
        let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
        let mismatched_run = report_run(
            &loaded,
            PolicyAnalysisType::Taint,
            PolicyRunCompletion::Complete,
        );

        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        assert!(matches!(
            builder.register_policy(descriptor.clone(), mismatched_run.clone()),
            Err(PolicyReportBuilderError::RuleRunJoinMismatch)
        ));

        let error = PolicyReportDocument::try_new(
            vec![descriptor],
            vec![mismatched_run],
            Vec::new(),
            false,
            0,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            PolicyReportDocumentError::AnalysisTypeMismatch {
                rule_analysis_type: PolicyAnalysisType::Match,
                run_analysis_type: PolicyAnalysisType::Taint,
                ..
            }
        ));
    }

    #[test]
    fn canonical_reports_reject_duplicate_policy_ids_even_when_hashes_differ() {
        let first = loaded_match_policy();
        let changed_source = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/policies/dynamic-eval.rqlp"
        ))
        .replace(
            "Dynamic evaluation is forbidden",
            "Dynamic evaluation remains forbidden",
        );
        let second = load_match_policy(&changed_source);
        assert_eq!(
            first.definition().metadata.id,
            second.definition().metadata.id
        );
        assert_ne!(first.semantic_hash(), second.semantic_hash());

        let first_descriptor = PolicyRuleDescriptor::from_loaded(&first);
        let second_descriptor = PolicyRuleDescriptor::from_loaded(&second);
        let first_run = report_run(
            &first,
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
        );
        let second_run = report_run(
            &second,
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
        );

        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 2).unwrap();
        builder
            .register_policy(first_descriptor.clone(), first_run.clone())
            .unwrap();
        assert!(matches!(
            builder.register_policy(second_descriptor.clone(), second_run.clone()),
            Err(PolicyReportBuilderError::DuplicatePolicyId { policy_id })
                if policy_id.as_str() == first.definition().metadata.id.as_str()
        ));

        let error = PolicyReportDocument::try_new(
            vec![first_descriptor, second_descriptor],
            vec![first_run, second_run],
            Vec::new(),
            false,
            0,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            PolicyReportDocumentError::DuplicatePolicyId { policy_id }
                if policy_id.as_str() == first.definition().metadata.id.as_str()
        ));
    }

    #[test]
    fn schema_six_report_exposes_bounded_deadline_execution_metadata() {
        let first = PolicyId::new("test.first").unwrap();
        let second = PolicyId::new("test.second").unwrap();
        let execution = PolicyExecutionMetadata::try_new(
            5_000,
            vec![
                PolicyStageTiming::new(PolicyExecutionStage::WorkspaceSnapshot, 4_990),
                PolicyStageTiming::new(PolicyExecutionStage::PolicySelection, 10),
            ],
            Some(PolicyExecutionTermination::DeadlineExceeded),
            Some(PolicyExecutionStage::WorkspaceSnapshot),
            None,
            PolicyExecutionProgress {
                pending: vec![second.clone(), first.clone()],
                ..PolicyExecutionProgress::default()
            },
        )
        .unwrap();
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 0).unwrap();
        builder.set_execution(execution).unwrap();
        let document = builder.finish().unwrap();

        let json = serde_json::to_value(&document).unwrap();
        assert_eq!(json["schema_version"], PolicyReportDocument::SCHEMA_VERSION);
        assert_eq!(json["execution"]["termination"], "deadline_exceeded");
        assert_eq!(json["execution"]["terminal_stage"], "workspace_snapshot");
        assert_eq!(
            json["execution"]["stage_timings"][0]["stage"],
            "policy_selection"
        );
        assert_eq!(
            json["execution"]["pending_policy_ids"],
            serde_json::json!([first.as_str(), second.as_str()])
        );
        assert!(document.rules().is_empty());
        assert!(document.runs().is_empty());
    }

    #[test]
    fn exact_per_policy_reason_reservation_allows_first_finding_omission() {
        let loaded = loaded_match_policy();
        let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
        let run = PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            super::super::definition::PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            Vec::new(),
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &super::super::budget::PolicyBudget::default(),
        )
        .unwrap();
        let per_policy_limit = descriptor
            .retained_size()
            .saturating_add(run.retained_size())
            .saturating_add(PER_POLICY_INCOMPLETE_REASON_ALLOWANCE);
        let too_small_per_policy = super::super::budget::PolicyBudget::builder()
            .with_max_retained_report_bytes(per_policy_limit - 1)
            .unwrap()
            .build()
            .unwrap();
        let too_small_budget = PolicyBatchBudget::builder()
            .with_per_policy(too_small_per_policy)
            .unwrap()
            .build()
            .unwrap();
        let mut too_small_builder = PolicyReportBuilder::new(too_small_budget, 1).unwrap();
        assert!(matches!(
            too_small_builder.register_policy(descriptor.clone(), run.clone()),
            Err(PolicyReportBuilderError::PolicySkeletonExceeded {
                retained_bytes,
                max_bytes,
            }) if retained_bytes == per_policy_limit && max_bytes == per_policy_limit - 1
        ));

        let per_policy = super::super::budget::PolicyBudget::builder()
            .with_max_retained_report_bytes(per_policy_limit)
            .unwrap()
            .build()
            .unwrap();
        let budget = PolicyBatchBudget::builder()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        let mut builder = PolicyReportBuilder::new(budget, 1).unwrap();
        builder.register_policy(descriptor, run).unwrap();
        assert_eq!(
            builder
                .retain_policy_findings(vec![vec![report_finding(&loaded)]])
                .unwrap()
                .len(),
            1
        );
        let document = builder.finish().unwrap();
        let run = &document.runs()[0];
        assert!(run.findings().is_empty());
        assert_eq!(run.work().omitted_findings_lower_bound(), 1);
        assert!(matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::ReportRetentionBudget)
        ));
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { gap_sites: Some(sites), .. } if sites.items.is_empty() && sites.omitted_count > 0)
        );
    }

    #[test]
    fn gap_sites_do_not_displace_findings_at_a_tight_budget() {
        let loaded = loaded_match_policy();
        let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
        let completion = PolicyRunCompletion::inconclusive_with_gap_sites(
            vec![PolicyIncompleteReason::PartialDiscovery],
            brokk_bifrost_policy_api::InconclusiveScope::Run,
            (0..32)
                .map(|i| brokk_bifrost_policy_api::PolicyGapSite::Site {
                    reason: PolicyIncompleteReason::PartialDiscovery,
                    file: format!("src/{i:02}.rs"),
                    location: None,
                    cause: "x".repeat(240),
                    occurrences: 1,
                })
                .collect(),
            0,
        )
        .unwrap();
        let run = PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            super::super::definition::PolicyAnalysisType::Match,
            completion,
            Vec::new(),
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &super::super::budget::PolicyBudget::default(),
        )
        .unwrap();
        let mut no_sample = run.clone();
        assert!(no_sample.omit_last_gap_site());
        while no_sample.omit_last_gap_site() {}
        let finding = report_finding(&loaded);
        let minimum = descriptor.retained_size()
            + no_sample.retained_size()
            + PER_POLICY_INCOMPLETE_REASON_ALLOWANCE;
        let mut checked = false;
        for limit in minimum..minimum + 4096 {
            let policy_budget = super::super::budget::PolicyBudget::builder()
                .with_max_retained_report_bytes(limit)
                .unwrap()
                .build()
                .unwrap();
            let budget = PolicyBatchBudget::builder()
                .with_per_policy(policy_budget)
                .unwrap()
                .build()
                .unwrap();
            let evaluate = |run: PolicyRun| -> Result<PolicyRun, PolicyReportBuilderError> {
                let mut builder = PolicyReportBuilder::new(budget, 1)?;
                builder.register_policy(descriptor.clone(), run)?;
                builder.retain_policy_findings(vec![vec![finding.clone()]])?;
                Ok(builder.finish()?.runs()[0].clone())
            };
            let Ok(baseline) = evaluate(no_sample.clone()) else {
                continue;
            };
            if baseline.findings().is_empty() {
                continue;
            }
            let sampled = evaluate(run.clone()).expect("sample cannot cause a refusal");
            if matches!(sampled.completion(), PolicyRunCompletion::Inconclusive { gap_sites: Some(sites), .. } if sites.omitted_count > 0)
            {
                assert_eq!(sampled.findings(), baseline.findings());
                checked = true;
                break;
            }
        }
        assert!(
            checked,
            "a tight budget should retain the finding and trim the sample"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12105: successful incoming finding detail shedding had no typed cause"
    )]
    fn incoming_finding_detail_retention_has_a_typed_run_cause() {
        use crate::budget::PolicyBudget;
        use serde::de::DeserializeSeed;
        let loaded = loaded_match_policy();
        let finding = report_finding(&loaded);
        let expected_id = finding.id();
        let related = crate::finding::RelatedPolicyLocation::try_new(
            crate::finding::PolicyLocationRelationship::Evidence,
            finding.primary().clone(),
            Vec::new(),
        )
        .unwrap();
        let mut wire = serde_json::to_value(&finding).unwrap();
        wire["related"] = serde_json::json!([related]);
        let finding = crate::finding::PolicyFindingSeed::new(&PolicyBudget::default())
            .deserialize(wire)
            .unwrap();
        let per_policy = PolicyBudget::builder()
            .with_max_related_locations_per_finding(0)
            .unwrap()
            .build()
            .unwrap();
        let budget = PolicyBatchBudget::builder()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        let (descriptor, run) = report_skeleton();
        let mut builder = PolicyReportBuilder::new(budget, 1).unwrap();
        builder.register_policy(descriptor, run).unwrap();
        assert!(
            builder
                .retain_policy_findings(vec![vec![finding]])
                .unwrap()
                .is_empty()
        );
        let document = builder.finish().unwrap();
        let run = &document.runs()[0];
        assert_eq!(run.findings()[0].id(), expected_id);
        assert_eq!(run.findings()[0].omitted_related_locations_lower_bound(), 1);
        assert_eq!(run.work().omitted_findings_lower_bound(), 0);
        assert!(
            run.diagnostic_causes()
                .iter()
                .any(|cause| cause.execution_cause()
                    == crate::finding::PolicyDiagnosticExecutionCause::DetailRetention)
        );
        assert!(
            run.budget_refusals()
                .iter()
                .any(|lane| lane == "policy/retained_report_bytes")
        );
    }

    #[test]
    // Hard-won: #12089 interaction: a finding-ID collision crossed retention accounting.
    #[brokk_bifrost_test_macros::hardwon(
        "#12089: interaction: ID-keyed omission removed surviving subject links"
    )]
    fn refused_duplicate_keeps_subject_link_and_marks_further_findings_partial() {
        use crate::budget::PolicyBudget;
        use crate::finding::{
            FurtherFindingsAbsent, PolicySubjectVerdict, PolicySubjectVerdicts, SubjectEnumeration,
            SubjectSelectorEnumeration, SubjectVerdict,
        };
        use crate::finding_identity::AnalysisSubjectRef;
        let loaded = loaded_match_policy();
        let finding = report_finding(&loaded);
        let id = finding.id();
        let (descriptor, run) = report_skeleton();
        let budget = PolicyBatchBudget::builder()
            .with_per_policy(
                PolicyBudget::builder()
                    .with_max_findings(1)
                    .unwrap()
                    .build()
                    .unwrap(),
            )
            .unwrap()
            .build()
            .unwrap();
        let mut run = run;
        run.replace_findings(vec![finding.clone(), finding.clone()]);
        let subjects = PolicySubjectVerdicts::new(
            vec![SubjectSelectorEnumeration {
                selector: "src".to_owned(),
                enumeration: SubjectEnumeration::Certified,
            }],
            vec![PolicySubjectVerdict {
                selector: "src".to_owned(),
                location: finding.primary().clone(),
                verdict: SubjectVerdict::Selected {
                    bindings: 1,
                    subject_keys: vec![
                        AnalysisSubjectRef::try_new("bifrost", "test-subject").unwrap(),
                    ],
                    findings: vec![id],
                    further_findings_absent: FurtherFindingsAbsent::Complete,
                    finding_location_bound: None,
                },
            }],
        );
        run = run
            .with_subjects(subjects, &PolicyBudget::default())
            .unwrap();
        let findings = run.take_findings();
        let mut builder = PolicyReportBuilder::new(budget, 1).unwrap();
        builder.register_policy(descriptor, run).unwrap();
        assert_eq!(
            builder
                .retain_policy_findings(vec![findings])
                .unwrap()
                .len(),
            1
        );
        let document = builder.finish().unwrap();
        let run = &document.runs()[0];
        assert_eq!(
            serde_json::to_value(run.findings()).unwrap(),
            serde_json::json!([finding])
        );
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&PolicyIncompleteReason::BatchFindingLimit))
        );
        assert_eq!(run.validate_subjects(), Ok(()));
        assert!(matches!(
            &run.subjects().unwrap().entries[0].verdict,
            SubjectVerdict::Selected {
                findings, further_findings_absent: FurtherFindingsAbsent::Partial { reasons }, ..
            } if findings == &[id] && reasons == &["findings_truncated"]
        ));
        assert_eq!(run.work().retention_omitted_findings_lower_bound(), 1);
        assert_eq!(run.work().omitted_findings_lower_bound(), 1);
    }

    #[test]
    fn retaining_weak_finding_marks_complete_run_inconclusive() {
        let loaded = loaded_match_policy();
        let (descriptor, run) = report_skeleton();
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder.register_policy(descriptor, run).unwrap();

        assert!(
            builder
                .retain_policy_findings(vec![vec![weak_report_finding(&loaded)]])
                .unwrap()
                .is_empty()
        );
        let document = builder.finish().unwrap();
        let run = &document.runs()[0];
        assert_eq!(run.findings().len(), 1);
        assert_eq!(
            run.findings()[0].identity_stability(),
            FindingIdentityStability::Weak
        );
        assert!(matches!(
            run.completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons == &[PolicyIncompleteReason::StableAnchorUnavailable]
        ));
    }

    #[test]
    fn weak_findings_are_rejected_from_terminal_failure_runs_but_strong_findings_survive() {
        let loaded = loaded_match_policy();
        let completions = [
            PolicyRunCompletion::Unsupported {
                capability: PolicyCapability::query_feature(
                    "typescript",
                    "query.unsupported-feature",
                )
                .unwrap(),
            },
            PolicyRunCompletion::failed(vec![PolicyFailureReason::InternalInvariant]).unwrap(),
        ];

        for completion in completions {
            let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
            let run = report_run(&loaded, PolicyAnalysisType::Match, completion.clone());
            let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
            builder.register_policy(descriptor, run).unwrap();

            assert!(matches!(
                builder.retain_policy_findings(vec![vec![weak_report_finding(&loaded)]]),
                Err(PolicyReportBuilderError::WeakFindingCompletionMismatch)
            ));
            assert!(
                builder
                    .retain_policy_findings(vec![vec![report_finding(&loaded)]])
                    .unwrap()
                    .is_empty()
            );

            let document = builder.finish().unwrap();
            assert_eq!(document.runs()[0].completion(), &completion);
            assert_eq!(document.runs()[0].findings().len(), 1);
            assert_eq!(
                document.runs()[0].findings()[0].identity_stability(),
                FindingIdentityStability::Strong
            );
        }
    }

    #[test]
    fn baseline_decisions_require_their_review_at_document_assembly() {
        use super::super::baseline::{PolicyFindingBaseline, parse_policy_baseline_document};
        use super::super::suppression::PolicySuppressionPolicyHashState;

        let loaded = loaded_match_policy();
        let baseline_document = parse_policy_baseline_document(
            &json!({
                "schema_version": 1,
                "reason": "Onboarding acceptance",
                "accepted_at": "2026-08-08",
                "policies": [],
            })
            .to_string(),
        )
        .unwrap();
        let mut finding = report_finding(&loaded);
        finding
            .attach_baseline(PolicyFindingBaseline::new(
                &baseline_document,
                PolicySuppressionPolicyHashState::Matching,
            ))
            .unwrap();

        // A finding carrying a baseline decision without a top-level review
        // is rejected at assembly.
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder
            .register_policy(
                PolicyRuleDescriptor::from_loaded(&loaded),
                report_run(
                    &loaded,
                    PolicyAnalysisType::Match,
                    PolicyRunCompletion::Complete,
                ),
            )
            .unwrap();
        builder
            .retain_policy_findings(vec![vec![finding.clone()]])
            .unwrap();
        assert!(matches!(
            builder.finish(),
            Err(PolicyReportBuilderError::Document(
                PolicyReportDocumentError::BaselineFindingWithoutReview { .. }
            ))
        ));

        // Clearing the decision restores the invariant.
        finding.clear_baseline();
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder
            .register_policy(
                PolicyRuleDescriptor::from_loaded(&loaded),
                report_run(
                    &loaded,
                    PolicyAnalysisType::Match,
                    PolicyRunCompletion::Complete,
                ),
            )
            .unwrap();
        builder.retain_policy_findings(vec![vec![finding]]).unwrap();
        builder.finish().unwrap();
    }

    #[test]
    fn baseline_generation_excludes_weak_identities_with_an_exact_count() {
        let loaded = loaded_match_policy();
        let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
        let run = report_run(
            &loaded,
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
        );
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder.register_policy(descriptor, run).unwrap();
        let strong = report_finding(&loaded);
        let strong_id = strong.id();
        assert!(
            builder
                .retain_policy_findings(vec![vec![strong, weak_report_finding(&loaded)]])
                .unwrap()
                .is_empty()
        );
        let document = builder.finish().unwrap();

        let (baseline, weak_excluded) =
            super::super::baseline::PolicyBaselineDocument::from_completed_report(
                &document,
                "Onboarding acceptance",
                None,
                super::super::suppression::PolicyEvaluationDate::from_ymd(2026, 8, 8).unwrap(),
            )
            .unwrap();
        assert_eq!(weak_excluded, 1);
        assert_eq!(baseline.entry_count(), 1);
        assert_eq!(baseline.policies()[0].finding_ids(), [strong_id]);
        assert_eq!(
            baseline.policies()[0]
                .policy_hash_at_acceptance()
                .unwrap()
                .as_bytes(),
            loaded.semantic_hash().as_bytes(),
        );
    }

    #[test]
    fn secondary_diagnostic_omission_tracks_count_and_worst_severity() {
        // Large enough for the skeleton, small enough that one full-width
        // diagnostic does not fit: the omission is what this test is about.
        let per_policy = super::super::budget::PolicyBudget::builder()
            .with_max_retained_report_bytes(6_000)
            .unwrap()
            .build()
            .unwrap();
        let budget = PolicyBatchBudget::builder()
            .with_max_retained_report_bytes(6_000)
            .unwrap()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        let mut builder = PolicyReportBuilder::new(budget, 0).unwrap();
        for severity in [
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticSeverity::Error,
        ] {
            let diagnostic = PolicyReportDiagnostic::try_new(
                PolicyReportDiagnosticCode::PolicyLoadFailed,
                severity,
                "x".repeat(MAX_REPORT_TEXT_BYTES),
                Some(PolicySourceIdentity::new("secondary.rqlp")),
                None,
                Vec::new(),
                crate::RelatedLocationOmissions::Known(0),
            )
            .unwrap();
            assert_eq!(
                builder.retain_report_diagnostic(diagnostic).unwrap(),
                PolicyRetentionOutcome::DiagnosticOmitted
            );
        }
        let document = builder.finish().unwrap();
        assert!(document.diagnostics_truncated());
        assert_eq!(document.omitted_diagnostics_lower_bound(), 2);
        assert_eq!(
            document.worst_omitted_diagnostic_severity(),
            Some(PolicyDiagnosticSeverity::Error)
        );
    }

    #[test]
    fn refused_secondary_diagnostic_preserves_gap_sites() {
        let loaded = loaded_match_policy();
        let completion =
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PartialDiscovery])
                .unwrap();
        let run = report_run(&loaded, PolicyAnalysisType::Match, completion);
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder
            .register_policy(PolicyRuleDescriptor::from_loaded(&loaded), run)
            .unwrap();
        let before = builder.runs[0].completion().clone();
        let current = report_storage_size(
            &builder.evaluation,
            &builder.rules,
            &builder.runs,
            &builder.suppressions,
            &builder.scope,
            &builder.diagnostics,
        )
        .saturating_add(builder.reviews_extra())
        .saturating_add(builder.emergency_allowance);
        builder.budget = batch_budget_capped_at(current);
        let diagnostic = PolicyReportDiagnostic::try_new(
            PolicyReportDiagnosticCode::PolicyLoadFailed,
            PolicyDiagnosticSeverity::Error,
            "x".repeat(4_000),
            None,
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap();
        assert_eq!(
            builder.retain_report_diagnostic(diagnostic).unwrap(),
            PolicyRetentionOutcome::DiagnosticOmitted
        );
        assert_eq!(builder.runs[0].completion(), &before);
        assert!(builder.diagnostics_truncated);
        assert_eq!(builder.omitted_diagnostics_lower_bound, 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12029: two findings with one id aborted the run instead of keeping both"
    )]
    fn findings_sharing_an_id_are_kept_with_an_advisory() {
        let loaded = loaded_match_policy();
        let path = WorkspaceRelativePath::new("src/app.rs").unwrap();
        let anchor = MatchFindingAnchor::strong(
            MatchResultDomain::CallSite,
            path,
            None,
            Some(SourceSliceHash::from_bytes([4; 32])),
            0,
        )
        .unwrap();
        let finding =
            report_finding_with_anchor(&loaded, anchor.clone(), FindingCompleteness::Complete);
        let collision = |run: &PolicyRun| {
            run.diagnostics()
                .iter()
                .find(|diagnostic| diagnostic.code() == &PolicyDiagnosticCode::DuplicateFindingId)
                .cloned()
        };

        // An evaluator assembles the run directly.
        let run = PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            vec![finding.clone(), finding.clone()],
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &super::super::budget::PolicyBudget::default(),
        )
        .expect("a duplicate finding id never aborts the run");
        assert_eq!(run.findings().len(), 2);
        let diagnostic = collision(&run).expect("the collision is reported");
        assert_eq!(diagnostic.impact(), PolicyDiagnosticImpact::Advisory);
        assert!(
            diagnostic
                .message()
                .contains(loaded.definition().metadata.id.as_str()),
            "{diagnostic:?}"
        );
        assert!(diagnostic.message().contains(&finding.id().to_string()));
        assert!(diagnostic.message().contains(&format!("{anchor:?}")));

        // The batch retains both colliding records in one prefix.
        let mut builder =
            PolicyReportBuilder::new(PolicyBatchBudget::builder().build().unwrap(), 1).unwrap();
        builder
            .register_policy(
                PolicyRuleDescriptor::from_loaded(&loaded),
                report_run(
                    &loaded,
                    PolicyAnalysisType::Match,
                    PolicyRunCompletion::Complete,
                ),
            )
            .unwrap();
        assert!(
            builder
                .retain_policy_findings(vec![vec![finding.clone(), finding.clone()]])
                .unwrap()
                .is_empty()
        );
        let document = builder.finish().unwrap();
        let run = &document.runs()[0];
        assert_eq!(run.findings().len(), 2);
        assert!(collision(run).is_some());
        assert!(matches!(run.completion(), PolicyRunCompletion::Complete));
    }

    #[test]
    fn retaining_a_diagnostic_never_clears_prior_run_truncation() {
        let loaded = loaded_match_policy();
        let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
        let run = PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            super::super::definition::PolicyAnalysisType::Match,
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::ReportRetentionBudget])
                .unwrap(),
            Vec::new(),
            Vec::new(),
            true,
            PolicyWorkReport::default(),
            &super::super::budget::PolicyBudget::default(),
        )
        .unwrap();
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder.register_policy(descriptor, run).unwrap();
        let diagnostic = PolicyDiagnostic::try_new(
            PolicyDiagnosticCode::ReportRetentionBudget,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::RunIncomplete,
            "prior diagnostics were truncated",
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap();

        assert_eq!(
            builder
                .retain_run_diagnostic(
                    &loaded.definition().metadata.id,
                    loaded.semantic_hash(),
                    diagnostic,
                )
                .unwrap(),
            PolicyRetentionOutcome::Retained
        );
        let document = builder.finish().unwrap();
        assert!(document.runs()[0].diagnostics_truncated());
        assert!(matches!(
            document.runs()[0].completion(),
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::ReportRetentionBudget)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13204: the report builder downgraded a Complete run on detail-only diagnostic folding"
    )]
    fn builder_folding_advisory_diagnostics_keeps_a_complete_run_complete() {
        let loaded = loaded_match_policy();
        let run = PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            super::super::definition::PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            Vec::new(),
            Vec::new(),
            false,
            PolicyWorkReport::default(),
            &super::super::budget::PolicyBudget::default(),
        )
        .unwrap();
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder
            .register_policy(PolicyRuleDescriptor::from_loaded(&loaded), run)
            .unwrap();
        let max = super::super::budget::PolicyBudget::default().max_diagnostics();
        for site in 0..=u64::try_from(max).unwrap() {
            let family = ["alpha", "beta", "gamma"][usize::try_from(site % 3).unwrap()];
            let diagnostic = PolicyDiagnostic::try_new_in_family(
                PolicyDiagnosticCode::EvaluationFailure,
                PolicyDiagnosticSeverity::Note,
                PolicyDiagnosticImpact::Advisory,
                family,
                format!("{family} at site {site}"),
                None,
                Vec::new(),
                crate::RelatedLocationOmissions::Known(0),
            )
            .unwrap();
            builder
                .retain_run_diagnostic(
                    &loaded.definition().metadata.id,
                    loaded.semantic_hash(),
                    diagnostic,
                )
                .unwrap();
        }
        let document = builder.finish().unwrap();
        let run = &document.runs()[0];
        assert!(run.diagnostics_truncated());
        assert_eq!(run.diagnostics().len(), 3);
        assert!(matches!(run.completion(), PolicyRunCompletion::Complete));
    }

    // The next three tests pin the single-accounting-site property from
    // #1890: each optional review (diff, packs, baseline) is charged through
    // the same metadata admission and `reviews_extra` accounting, so a review whose
    // own bytes alone exceed the batch budget is rejected the same way -- a
    // `BatchRetentionExceeded` naming exactly the empty-report bytes plus the
    // review's own bytes -- regardless of which review kind pushed it over.
    // Each review is oversized only in one owned string, kept well above the
    // construction-time preflight floor so it, not that floor, is what trips
    // the budget.

    #[test]
    fn report_diagnostic_codes_use_the_fixed_kebab_case_wire() {
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::UnsupportedPolicySchemaVersion)
                .unwrap(),
            json!("unsupported-policy-schema-version")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::ExplicitRqlSchemaVersionRequired)
                .unwrap(),
            json!("explicit-rql-schema-version-required")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::WorkspaceSnapshotDeadlineExceeded)
                .unwrap(),
            json!("workspace-snapshot-deadline-exceeded")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::DiffBaseDeadlineExceeded).unwrap(),
            json!("diff-base-deadline-exceeded")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::PacksLoadFailed).unwrap(),
            json!("packs-load-failed")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::StdlibModelsUnavailable).unwrap(),
            json!("stdlib-models-unavailable")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::PackActivationFailed).unwrap(),
            json!("pack-activation-failed")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::BuiltinPolicyPackRejected).unwrap(),
            json!("builtin-policy-pack-rejected")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::BuiltinPolicyRejected).unwrap(),
            json!("builtin-policy-rejected")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::IdentifierTyposIncomplete).unwrap(),
            json!("identifier-typos-incomplete")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::PackCatalogsIncomplete).unwrap(),
            json!("pack-catalogs-incomplete")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::WorkspaceModelLoadFailed).unwrap(),
            json!("workspace-model-load-failed")
        );
        assert_eq!(
            serde_json::to_value(PolicyReportDiagnosticCode::WorkspaceModelInert).unwrap(),
            json!("workspace-model-inert")
        );
    }

    #[test]
    fn report_diagnostic_normalizes_related_and_requires_source_for_range() {
        assert!(matches!(
            PolicyReportDiagnostic::try_new(
                PolicyReportDiagnosticCode::PolicyLoadFailed,
                PolicyDiagnosticSeverity::Error,
                "failed",
                None,
                Some(PolicySourceRange::new(0, 1).unwrap()),
                Vec::new(),
                crate::RelatedLocationOmissions::Known(0),
            ),
            Err(PolicyReportValueError::RangeWithoutSource)
        ));

        let related = PolicySourceRelatedDiagnostic {
            source: PolicySourceIdentity::new("policy.rqlp"),
            range: 2..4,
            message: "detail".to_string(),
        };
        let diagnostic = PolicyReportDiagnostic::try_new(
            PolicyReportDiagnosticCode::PolicyValidationFailed,
            PolicyDiagnosticSeverity::Error,
            "invalid policy",
            Some(PolicySourceIdentity::new("policy.rqlp")),
            Some(PolicySourceRange::new(0, 1).unwrap()),
            vec![related.clone(), related],
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap();
        assert_eq!(diagnostic.related().len(), 1);
    }

    #[test]
    fn builder_preflights_skeletons_and_emits_current_schema_document() {
        let per_policy = super::super::budget::PolicyBudget::builder()
            .with_max_retained_report_bytes(1024)
            .unwrap()
            .build()
            .unwrap();
        let tiny = PolicyBatchBudget::builder()
            .with_max_retained_report_bytes(1024)
            .unwrap()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        assert!(matches!(
            PolicyReportBuilder::new(tiny, 1),
            Err(PolicyReportBuilderError::SkeletonPreflightExceeded { .. })
        ));

        let (descriptor, run) = report_skeleton();
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder.register_policy(descriptor, run).unwrap();
        let document = builder.finish().unwrap();
        assert_eq!(
            document.schema_version(),
            PolicyReportDocument::SCHEMA_VERSION
        );
        assert_eq!(document.rules().len(), 1);
        assert_eq!(document.runs().len(), 1);
        assert_eq!(
            document.rules()[0].analysis_type(),
            PolicyAnalysisType::Match
        );
        assert_eq!(
            serde_json::to_value(&document).unwrap()["schema_version"],
            PolicyReportDocument::SCHEMA_VERSION
        );
        assert_eq!(
            serde_json::to_value(&document).unwrap()["rules"][0]["analysis_type"],
            "match"
        );
    }

    #[test]
    fn execution_metadata_rejects_ambiguous_progress_and_stage_timings() {
        let policy_id = PolicyId::new("test.duplicate").unwrap();
        assert_eq!(
            PolicyExecutionMetadata::try_new(
                1,
                vec![
                    PolicyStageTiming::new(PolicyExecutionStage::PolicySelection, 1),
                    PolicyStageTiming::new(PolicyExecutionStage::PolicySelection, 1),
                ],
                None,
                None,
                None,
                PolicyExecutionProgress::default(),
            ),
            Err(PolicyExecutionMetadataError::DuplicateStageTiming)
        );
        assert_eq!(
            PolicyExecutionMetadata::try_new(
                1,
                Vec::new(),
                Some(PolicyExecutionTermination::DeadlineExceeded),
                Some(PolicyExecutionStage::PolicyEvaluation),
                Some(policy_id.clone()),
                PolicyExecutionProgress {
                    completed: vec![policy_id.clone()],
                    interrupted: vec![policy_id.clone()],
                    ..PolicyExecutionProgress::default()
                },
            ),
            Err(PolicyExecutionMetadataError::OverlappingPolicyProgress)
        );
        assert_eq!(
            PolicyExecutionMetadata::try_new(
                1,
                Vec::new(),
                Some(PolicyExecutionTermination::DeadlineExceeded),
                Some(PolicyExecutionStage::PolicyEvaluation),
                Some(policy_id.clone()),
                PolicyExecutionProgress {
                    timed_out: vec![policy_id.clone()],
                    ..PolicyExecutionProgress::default()
                },
            ),
            Err(PolicyExecutionMetadataError::ActivePolicyNotInterrupted)
        );
        // A policy its own deadline stopped is not a termination of the batch.
        assert_eq!(
            PolicyExecutionMetadata::try_new(
                1,
                Vec::new(),
                None,
                None,
                None,
                PolicyExecutionProgress {
                    interrupted: vec![policy_id],
                    ..PolicyExecutionProgress::default()
                },
            ),
            Err(PolicyExecutionMetadataError::IncompleteProgressWithoutTermination)
        );
    }

    #[test]
    fn execution_metadata_reservation_covers_maximum_policy_progress() {
        let interrupted = (0..MAX_POLICY_EXECUTION_PROGRESS_IDS)
            .map(|index| {
                PolicyId::new(format!("test.policy{index:03}.{}", "x".repeat(180))).unwrap()
            })
            .collect::<Vec<_>>();
        // The active policy repeats one interrupted policy, so the
        // reservation holds one id more than the progress lists do.
        let active = interrupted[0].clone();
        let execution = PolicyExecutionMetadata::try_new(
            6,
            vec![
                PolicyStageTiming::new(PolicyExecutionStage::PolicySelection, 1),
                PolicyStageTiming::new(PolicyExecutionStage::WorkspaceSnapshot, 1),
                PolicyStageTiming::new(PolicyExecutionStage::PolicyRegistration, 1),
                PolicyStageTiming::new(PolicyExecutionStage::PolicyPreparation, 1),
                PolicyStageTiming::new(PolicyExecutionStage::PolicyEvaluation, 1),
                PolicyStageTiming::new(PolicyExecutionStage::ReportConstruction, 1),
            ],
            Some(PolicyExecutionTermination::DeadlineExceeded),
            Some(PolicyExecutionStage::PolicyEvaluation),
            Some(active),
            PolicyExecutionProgress {
                interrupted,
                ..PolicyExecutionProgress::default()
            },
        )
        .unwrap();

        assert!(
            execution.retained_size()
                <= PolicyExecutionMetadata::maximum_retained_size(
                    MAX_POLICY_EXECUTION_PROGRESS_IDS
                )
        );
    }

    #[test]
    fn execution_metadata_admits_1024_progress_ids_across_all_lists_and_rejects_1025_or_overlap() {
        let max = MAX_POLICY_EXECUTION_PROGRESS_IDS;
        assert_eq!(max, 1_024);
        let id = |index: usize| PolicyId::new(format!("test.progress-{index:04}")).unwrap();
        let completed = (0..256).map(id).collect::<Vec<_>>();
        let interrupted = (256..512).map(id).collect::<Vec<_>>();
        let timed_out = (512..768).map(id).collect::<Vec<_>>();
        let pending = (768..max).map(id).collect::<Vec<_>>();
        let active = interrupted[0].clone();
        let execution = PolicyExecutionMetadata::try_new(
            42,
            Vec::new(),
            Some(PolicyExecutionTermination::DeadlineExceeded),
            Some(PolicyExecutionStage::PolicyEvaluation),
            Some(active.clone()),
            PolicyExecutionProgress {
                completed: completed.clone(),
                interrupted: interrupted.clone(),
                timed_out: timed_out.clone(),
                pending: pending.clone(),
            },
        )
        .expect("1,024 progress IDs distributed across all lists must be accepted");
        assert!(execution.retained_size() <= PolicyExecutionMetadata::maximum_retained_size(max));

        let mut too_many_pending = pending.clone();
        too_many_pending.push(id(max));
        assert_eq!(
            PolicyExecutionMetadata::try_new(
                42,
                Vec::new(),
                Some(PolicyExecutionTermination::DeadlineExceeded),
                Some(PolicyExecutionStage::PolicyEvaluation),
                Some(active.clone()),
                PolicyExecutionProgress {
                    completed: completed.clone(),
                    interrupted: interrupted.clone(),
                    timed_out: timed_out.clone(),
                    pending: too_many_pending,
                },
            ),
            Err(PolicyExecutionMetadataError::TooManyPolicyProgressIds { max })
        );

        let mut dup_completed = completed.clone();
        dup_completed[1] = dup_completed[0].clone();
        assert_eq!(
            PolicyExecutionMetadata::try_new(
                42,
                Vec::new(),
                Some(PolicyExecutionTermination::DeadlineExceeded),
                Some(PolicyExecutionStage::PolicyEvaluation),
                Some(active.clone()),
                PolicyExecutionProgress {
                    completed: dup_completed,
                    interrupted: interrupted.clone(),
                    timed_out: timed_out.clone(),
                    pending: pending.clone(),
                },
            ),
            Err(PolicyExecutionMetadataError::DuplicatePolicyProgress)
        );

        let mut overlap_pending = pending;
        overlap_pending[0] = completed[0].clone();
        assert_eq!(
            PolicyExecutionMetadata::try_new(
                42,
                Vec::new(),
                Some(PolicyExecutionTermination::DeadlineExceeded),
                Some(PolicyExecutionStage::PolicyEvaluation),
                Some(active),
                PolicyExecutionProgress {
                    completed,
                    interrupted,
                    timed_out,
                    pending: overlap_pending,
                },
            ),
            Err(PolicyExecutionMetadataError::OverlappingPolicyProgress)
        );
    }

    #[test]
    fn builder_distinguishes_suppression_audit_preflight_exhaustion() {
        let finding_id = "1".repeat(64);
        let source = format!(
            r#"{{
                "schema_version": 1,
                "suppressions": [{{
                    "policy_id": "test.dynamic-eval",
                    "finding_id": "{finding_id}",
                    "identity_stability": "strong",
                    "status": "accepted",
                    "reason": "Reviewed compatibility boundary",
                    "accepted_at": "2026-07-01"
                }}]
            }}"#
        );
        let document = parse_policy_suppression_document(&source).unwrap();
        let review = PolicySuppressionReview::new(
            &document.suppressions()[0],
            PolicySuppressionMatchState::StrongFinding,
            PolicySuppressionTemporalState::Current,
            PolicySuppressionPolicyHashState::Unknown,
            PolicySuppressionOrphanState::Resolved,
            Vec::new(),
        );
        let options = PolicyEvaluationOptions::new(
            PolicyEvaluationDate::from_ymd(2026, 7, 27).expect("fixed test date"),
        );
        let evaluation = PolicyReportEvaluationContext::new(
            options.evaluation_date(),
            options
                .suppressions()
                .source_states(PolicySuppressionDocumentState::Loaded),
            options.scope(),
            super::super::scope::PolicyScopeDocumentState::NotFound,
        );
        let rules = Vec::new();
        let runs = Vec::new();
        let suppressions = vec![review.clone()];
        let scope = Vec::new();
        let diagnostics = Vec::new();
        let without_audit = report_storage_size(
            &evaluation,
            &rules,
            &runs,
            &Vec::new(),
            &scope,
            &diagnostics,
        )
        .checked_add(PolicyExecutionMetadata::maximum_retained_size(0))
        .unwrap()
        .checked_add(EMERGENCY_DIAGNOSTIC_ALLOWANCE)
        .unwrap();
        let with_audit = report_storage_size(
            &evaluation,
            &rules,
            &runs,
            &suppressions,
            &scope,
            &diagnostics,
        )
        .checked_add(PolicyExecutionMetadata::maximum_retained_size(0))
        .unwrap()
        .checked_add(EMERGENCY_DIAGNOSTIC_ALLOWANCE)
        .unwrap();
        assert!(with_audit > without_audit);

        let per_policy = super::super::budget::PolicyBudget::builder()
            .with_max_retained_report_bytes(without_audit)
            .unwrap()
            .build()
            .unwrap();
        let budget = PolicyBatchBudget::builder()
            .with_max_retained_report_bytes(without_audit)
            .unwrap()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        assert!(matches!(
            PolicyReportBuilder::new_with_suppression_audit(
                budget,
                0,
                evaluation,
                vec![review],
                Vec::new(),
            ),
            Err(PolicyReportBuilderError::SuppressionAuditPreflightExceeded {
                required_bytes,
                max_bytes,
            }) if required_bytes == with_audit && max_bytes == without_audit
        ));
    }

    #[test]
    fn identical_failed_inputs_keep_one_primary_outcome_each() {
        let diagnostic = PolicyReportDiagnostic::try_new(
            PolicyReportDiagnosticCode::PolicyLoadFailed,
            PolicyDiagnosticSeverity::Error,
            "failed",
            Some(PolicySourceIdentity::new("same.rqlp")),
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap();
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 2).unwrap();
        builder
            .register_primary_diagnostic(diagnostic.clone())
            .unwrap();
        builder.register_primary_diagnostic(diagnostic).unwrap();
        let document = builder.finish().unwrap();
        assert_eq!(document.diagnostics().len(), 2);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13204: distinct execution causes need separate diagnostic representatives"
    )]
    fn exact_details_join_execution_causes_and_keep_inventory() {
        let loaded = loaded_match_policy();
        let descriptor = PolicyRuleDescriptor::from_loaded(&loaded);
        let diagnostic = PolicyDiagnostic::try_new(
            PolicyDiagnosticCode::StableAnchorUnavailable,
            PolicyDiagnosticSeverity::Note,
            PolicyDiagnosticImpact::Advisory,
            "advisory",
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        )
        .unwrap()
        .with_execution_cause(None);
        let per_policy = super::super::budget::PolicyBudget::builder()
            .with_max_diagnostics(2)
            .unwrap()
            .build()
            .unwrap();
        let run = PolicyRun::try_new(
            None,
            loaded.definition().metadata.id.clone(),
            loaded.semantic_hash(),
            PolicyAnalysisType::Match,
            PolicyRunCompletion::Complete,
            Vec::new(),
            vec![diagnostic.clone()],
            false,
            PolicyWorkReport::default(),
            &per_policy,
        )
        .unwrap();
        let budget = PolicyBatchBudget::builder()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap();
        let mut builder = PolicyReportBuilder::new(budget, 1).unwrap();
        builder.register_policy(descriptor, run).unwrap();

        assert_eq!(
            builder
                .retain_run_diagnostic(
                    &loaded.definition().metadata.id,
                    loaded.semantic_hash(),
                    diagnostic.with_execution_cause(Some(
                        brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider,
                    )),
                )
                .unwrap(),
            PolicyRetentionOutcome::Retained
        );
        let document = builder.finish().unwrap();
        let run = &document.runs()[0];
        assert_eq!(run.diagnostics().len(), 1);
        let causes = serde_json::to_value(run.diagnostic_causes()).unwrap();
        assert_eq!(causes.as_array().unwrap().len(), 2);
        assert!(
            causes
                .as_array()
                .unwrap()
                .iter()
                .any(|cause| cause["execution_cause"].is_null())
        );
        assert!(
            causes
                .as_array()
                .unwrap()
                .iter()
                .any(|cause| cause["execution_cause"] == "provider")
        );
        assert!(!run.diagnostics_truncated());
        assert!(matches!(run.completion(), PolicyRunCompletion::Complete));
    }

    /// Build a batch budget whose retained-bytes ceiling is exactly `bytes`,
    /// with a matching per-policy ceiling so the builder accepts it.
    fn batch_budget_capped_at(bytes: usize) -> PolicyBatchBudget {
        let per_policy = super::super::budget::PolicyBudget::builder()
            .with_max_retained_report_bytes(bytes)
            .unwrap()
            .build()
            .unwrap();
        PolicyBatchBudget::builder()
            .with_max_retained_report_bytes(bytes)
            .unwrap()
            .with_per_policy(per_policy)
            .unwrap()
            .build()
            .unwrap()
    }

    fn empty_document_retained_bytes() -> usize {
        PolicyReportBuilder::new(PolicyBatchBudget::default(), 0)
            .unwrap()
            .finish()
            .unwrap()
            .retained_size()
    }

    fn minimum_construction_budget() -> usize {
        match PolicyReportBuilder::new(batch_budget_capped_at(0), 0) {
            Err(PolicyReportBuilderError::SkeletonPreflightExceeded { required_bytes, .. }) => {
                required_bytes
            }
            Ok(_) => panic!("a zero-byte budget unexpectedly allowed builder construction"),
            Err(other) => panic!("expected a skeleton preflight floor, got: {other}"),
        }
    }

    fn assert_review_over_budget<T: RetainedSize>(
        review: T,
        set_review: impl FnOnce(&mut PolicyReportBuilder, T) -> Result<(), PolicyReportBuilderError>,
    ) {
        let review_extra = retained_extra(&review);
        assert!(review_extra > EMERGENCY_DIAGNOSTIC_ALLOWANCE);

        let empty_bytes = empty_document_retained_bytes();
        let max_bytes = minimum_construction_budget();
        let mut builder = PolicyReportBuilder::new(batch_budget_capped_at(max_bytes), 0).unwrap();
        assert!(matches!(
            set_review(&mut builder, review),
            Err(PolicyReportBuilderError::BatchRetentionExceeded {
                retained_bytes,
                max_bytes: reported_max,
            }) if retained_bytes == empty_bytes + review_extra && reported_max == max_bytes
        ));
    }

    #[test]
    fn set_packs_over_budget_hits_the_single_review_retention_treatment() {
        let review = PolicyPackActivationReview::new_with_mode(
            "x".repeat(10_000),
            PolicyDependencyPackActivationMode::Default,
            Vec::new(),
            true,
            Vec::new(),
        );
        assert_review_over_budget(review, |builder, review| builder.set_packs(review));
    }

    #[test]
    fn fitting_primary_diagnostic_preserves_run_and_sample_allocations() {
        use brokk_bifrost_policy_api::PolicyGapSite;

        let loaded = loaded_match_policy();
        let run = report_run(
            &loaded,
            PolicyAnalysisType::Match,
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PartialDiscovery])
                .unwrap(),
        );
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 2).unwrap();
        builder
            .register_policy(PolicyRuleDescriptor::from_loaded(&loaded), run)
            .unwrap();
        let sample_address = |run: &PolicyRun| match run.completion() {
            PolicyRunCompletion::Inconclusive {
                gap_sites: Some(sites),
                ..
            } => match &sites.items[0] {
                PolicyGapSite::Run { cause, .. } | PolicyGapSite::Site { cause, .. } => {
                    cause.as_ptr()
                }
            },
            _ => panic!("expected a gap sample"),
        };
        let runs_address = builder.runs.as_ptr();
        let cause_address = sample_address(&builder.runs[0]);
        let diagnostic = PolicyReportDiagnostic::try_new(
            PolicyReportDiagnosticCode::PolicyLoadFailed,
            PolicyDiagnosticSeverity::Error,
            "invalid policy",
            Some(PolicySourceIdentity::new("invalid.rqlp")),
            None,
            Vec::new(),
            RelatedLocationOmissions::Known(0),
        )
        .unwrap();
        builder
            .register_resident_primary_diagnostic(diagnostic)
            .unwrap();
        assert_eq!(builder.runs.as_ptr(), runs_address);
        assert_eq!(sample_address(&builder.runs[0]), cause_address);
    }

    #[test]
    fn refused_review_preserves_samples_before_a_smaller_review_trims_them() {
        use brokk_bifrost_policy_api::{InconclusiveScope, PolicyGapSite};
        let loaded = loaded_match_policy();
        let completion = PolicyRunCompletion::inconclusive_with_gap_sites(
            vec![PolicyIncompleteReason::PartialDiscovery],
            InconclusiveScope::Run,
            ["a.rs", "b.rs"]
                .into_iter()
                .map(|file| PolicyGapSite::Site {
                    reason: PolicyIncompleteReason::PartialDiscovery,
                    file: file.to_owned(),
                    location: None,
                    cause: "analysis stopped".to_owned(),
                    occurrences: 1,
                })
                .collect(),
            0,
        )
        .unwrap();
        let run = report_run(&loaded, PolicyAnalysisType::Match, completion);
        let mut builder = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        builder
            .register_policy(PolicyRuleDescriptor::from_loaded(&loaded), run)
            .unwrap();
        let review = |path: String| {
            PolicyPackActivationReview::new_with_mode(
                path,
                PolicyDependencyPackActivationMode::Default,
                Vec::new(),
                true,
                Vec::new(),
            )
        };
        let small = review("packs.json".to_owned());
        let current = report_storage_size(
            &builder.evaluation,
            &builder.rules,
            &builder.runs,
            &builder.suppressions,
            &builder.scope,
            &builder.diagnostics,
        )
        .saturating_add(builder.reviews_extra());
        builder.budget = batch_budget_capped_at(current + retained_extra(&small) - 1);
        let before = builder.runs[0].completion().clone();
        let execution = PolicyExecutionMetadata::try_new(
            1,
            Vec::new(),
            None,
            None,
            None,
            PolicyExecutionProgress {
                completed: (0..100)
                    .map(|i| {
                        PolicyId::new(format!("test.policy{i:03}.{}", "x".repeat(100))).unwrap()
                    })
                    .collect(),
                ..PolicyExecutionProgress::default()
            },
        )
        .unwrap();
        assert!(matches!(
            builder.set_execution(execution),
            Err(PolicyReportBuilderError::BatchRetentionExceeded { .. })
        ));
        assert_eq!(builder.runs[0].completion(), &before);
        assert!(matches!(
            builder.set_packs(review("x".repeat(10_000))),
            Err(PolicyReportBuilderError::BatchRetentionExceeded { .. })
        ));
        assert_eq!(builder.runs[0].completion(), &before);
        builder.set_packs(small).unwrap();
        assert!(
            matches!(builder.runs[0].completion(), PolicyRunCompletion::Inconclusive { gap_sites: Some(sites), .. } if sites.items.len() == 1 && sites.omitted_count == 1)
        );
    }

    #[test]
    fn set_baseline_over_budget_hits_the_single_review_retention_treatment() {
        use super::super::baseline::parse_policy_baseline_document;

        let document = parse_policy_baseline_document(
            &json!({
                "schema_version": 1,
                "reason": "Onboarding acceptance",
                "accepted_at": "2026-08-08",
                "policies": [],
            })
            .to_string(),
        )
        .unwrap();
        // `document_path` is a raw caller-supplied string, not JSON wire
        // content, so it carries no schema length cap and can stand in for
        // an oversized review here.
        let review = PolicyBaselineReview::new(&"x".repeat(10_000), &document, Vec::new());
        assert_review_over_budget(review, |builder, review| builder.set_baseline(review));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "212aa264d54f: audit admission could spend the finding omission envelope"
    )]
    fn resident_finding_omissions_fit_with_the_registered_reviews() {
        let (descriptor, mut run) = report_skeleton();
        let finding = report_finding(&loaded_match_policy());
        run.replace_findings(vec![finding]);
        let shell = run.report_skeleton();
        let review = PolicyPackActivationReview::new_with_mode(
            "x".repeat(10_000),
            PolicyDependencyPackActivationMode::Default,
            Vec::new(),
            true,
            Vec::new(),
        );
        let mut probe = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        probe.set_packs(review.clone()).unwrap();
        probe
            .register_resident_policy(descriptor.clone(), shell.clone())
            .unwrap();
        let shell_bytes = report_storage_size(
            &probe.evaluation,
            &probe.rules,
            &probe.runs,
            &probe.suppressions,
            &probe.scope,
            &probe.diagnostics,
        ) + probe.reviews_extra()
            + probe.outstanding_skeleton_allowance
            + probe.emergency_allowance;
        let mut envelope = shell.clone();
        envelope.reserve_admission_metadata(
            &run.findings().iter().collect::<Vec<_>>(),
            &[
                "policy/evaluator_retention",
                "policy/findings",
                "policy/retained_report_bytes",
                "batch/retained_report_bytes",
            ],
        );
        let metadata = envelope.retained_size() - shell.retained_size();
        let build = |bytes| {
            let mut builder = PolicyReportBuilder::new(batch_budget_capped_at(bytes), 1).unwrap();
            builder.set_packs(review.clone()).unwrap();
            builder
                .register_resident_policy(descriptor.clone(), shell.clone())
                .unwrap();
            builder
        };
        let mut runs = std::collections::HashMap::from([(run.policy_id().clone(), run)]);
        assert!(matches!(
            build(shell_bytes).fit_resident_finding_metadata(&runs),
            Err(PolicyReportBuilderError::BatchRetentionExceeded { .. })
        ));
        let mut builder = build(shell_bytes + metadata);
        builder.fit_resident_finding_metadata(&runs).unwrap();
        let findings = runs.values_mut().next().unwrap().take_findings();
        assert_eq!(
            builder
                .retain_policy_findings(vec![findings])
                .unwrap()
                .len(),
            1
        );
        let report = builder.finish().unwrap();
        assert_eq!(report.runs()[0].work().omitted_findings_lower_bound(), 1);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "212aa264d54f: typestate subject detail could crowd out a top-level review"
    )]
    fn resident_reviews_precede_typestate_subject_detail() {
        let (descriptor, run) = report_skeleton();
        let review = PolicyPackActivationReview::new_with_mode(
            "x".repeat(12_000),
            PolicyDependencyPackActivationMode::Default,
            Vec::new(),
            true,
            Vec::new(),
        );
        let mut probe = PolicyReportBuilder::new(PolicyBatchBudget::default(), 1).unwrap();
        probe
            .register_resident_policy(descriptor.clone(), run.clone())
            .unwrap();
        let mandatory = report_storage_size(
            &probe.evaluation,
            &probe.rules,
            &probe.runs,
            &probe.suppressions,
            &probe.scope,
            &probe.diagnostics,
        ) + probe.outstanding_skeleton_allowance
            + probe.emergency_allowance;
        let budget = batch_budget_capped_at(mandatory + retained_extra(&review) + 1_400);
        let run = resident_subject_fixture(run);
        let mut too_late = PolicyReportBuilder::new(budget, 1).unwrap();
        too_late
            .register_policy(descriptor.clone(), run.clone())
            .unwrap();
        assert!(matches!(
            too_late.set_packs(review.clone()),
            Err(PolicyReportBuilderError::BatchRetentionExceeded { .. })
        ));

        let mut builder = PolicyReportBuilder::new(budget, 1).unwrap();
        builder.set_packs(review).unwrap();
        builder.register_resident_policy(descriptor, run).unwrap();
        let report = builder.finish().unwrap();
        let run = &report.runs()[0];
        assert!(report.packs().is_some());
        assert!(
            matches!(run.completion(), PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&PolicyIncompleteReason::PartialDiscovery))
        );
        assert!((1..64).contains(&run.subjects().unwrap().entries.len()));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "400d74045b41: later primary diagnostics could not reclaim optional subjects"
    )]
    fn resident_primary_diagnostics_displace_earlier_subject_detail() {
        let (descriptor, run) = report_skeleton();
        let diagnostic = PolicyReportDiagnostic::try_new(
            PolicyReportDiagnosticCode::PolicyLoadFailed,
            PolicyDiagnosticSeverity::Error,
            "x".repeat(3800),
            Some(PolicySourceIdentity::new("invalid.rqlp")),
            None,
            Vec::new(),
            RelatedLocationOmissions::Known(0),
        )
        .unwrap();
        let review = PolicyPackActivationReview::new_with_mode(
            "x".repeat(15_000),
            PolicyDependencyPackActivationMode::Default,
            Vec::new(),
            true,
            Vec::new(),
        );
        let mut probe = PolicyReportBuilder::new_resident_admission(
            PolicyBatchBudget::default(),
            2,
            default_test_evaluation_context(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        probe.set_packs(review.clone()).unwrap();
        probe
            .register_resident_policy(descriptor.clone(), run.clone())
            .unwrap();
        probe
            .register_primary_diagnostic(diagnostic.clone())
            .unwrap();
        let mandatory = report_storage_size(
            &probe.evaluation,
            &probe.rules,
            &probe.runs,
            &probe.suppressions,
            &probe.scope,
            &probe.diagnostics,
        ) + probe.reviews_extra()
            + probe.outstanding_skeleton_allowance
            + probe.emergency_allowance;
        let mut builder = PolicyReportBuilder::new_resident_admission(
            batch_budget_capped_at(mandatory + 1_400),
            2,
            default_test_evaluation_context(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        builder.set_packs(review).unwrap();
        builder
            .register_resident_policy(descriptor, resident_subject_fixture(run))
            .unwrap();
        assert!(matches!(
            builder.register_primary_diagnostic(diagnostic.clone()),
            Err(PolicyReportBuilderError::BatchRetentionExceeded { .. })
        ));
        builder
            .register_resident_primary_diagnostic(diagnostic)
            .unwrap();
        let report = builder.finish().unwrap();
        assert_eq!(
            report.diagnostics()[0].code(),
            PolicyReportDiagnosticCode::PolicyLoadFailed
        );
        assert!(report.packs().is_some());
        assert!((1..64).contains(&report.runs()[0].subjects().unwrap().entries.len()));
    }

    fn resident_subject_fixture(run: PolicyRun) -> PolicyRun {
        use crate::budget::PolicyBudget;
        use crate::finding::{
            FurtherFindingsAbsent, PolicySubjectVerdict, PolicySubjectVerdicts, SubjectEnumeration,
            SubjectSelectorEnumeration, SubjectVerdict,
        };
        use crate::finding_identity::AnalysisSubjectRef;

        let entries = (0..64)
            .map(|i| {
                let path = format!("src/source_{i:02}.rs");
                PolicySubjectVerdict {
                    selector: "src".to_owned(),
                    location: PolicySourceLocation::span(
                        WorkspaceRelativePath::new(path).unwrap(),
                        PolicyByteSpan::new(0, 1).unwrap(),
                        PolicyDisplayRegion::new(1, 1, 1, 2).unwrap(),
                    ),
                    verdict: SubjectVerdict::Selected {
                        bindings: 1,
                        subject_keys: vec![
                            AnalysisSubjectRef::try_new("bifrost", format!("subject-{i}")).unwrap(),
                        ],
                        findings: Vec::new(),
                        further_findings_absent: FurtherFindingsAbsent::Complete,
                        finding_location_bound: None,
                    },
                }
            })
            .collect();
        run.with_subjects(
            PolicySubjectVerdicts::new(
                vec![SubjectSelectorEnumeration {
                    selector: "src".to_owned(),
                    enumeration: SubjectEnumeration::Certified,
                }],
                entries,
            ),
            &PolicyBudget::default(),
        )
        .unwrap()
    }

    #[path = "retained_size_contract_tests.rs"]
    mod retained_size_contract_tests;
}
