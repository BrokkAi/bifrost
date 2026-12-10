//! Validated policy runs and their bounded retention.

use crate::{
    AuthoredArmClosureEvidence, CompletionReasonError, FindingIdentityStability,
    FindingLocationBound, FurtherFindingsAbsent, MAX_FINDING_LOCATION_SITES, PolicyAnalysisType,
    PolicyBudget, PolicyDiagnostic, PolicyDiagnosticCauses, PolicyDiagnosticCode,
    PolicyDiagnosticExecutionCause, PolicyDiagnosticImpact, PolicyDiagnosticSeverity,
    PolicyDiagnostics, PolicyFailureReason, PolicyFinding, PolicyFindingEvidence, PolicyFindingId,
    PolicyId, PolicyIncompleteReason, PolicyObligation, PolicyRunCompletion, PolicyRunError,
    PolicyRunScope, PolicySemanticHash, PolicySubjectVerdicts, PolicyWorkReport, RetainedSize,
    SubjectVerdict, UnknownVerdict, compare_policy_diagnostics, merge_duplicate_policy_diagnostics,
    normalize_nonempty, retained_extra, serialize_unknown_verdict, tighten_vec,
    validate_truncation_pair,
};
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::mem::size_of;

impl PolicyWorkReport {
    #[doc(hidden)]
    pub fn record_diagnostic_refusals(&mut self, diagnostics: &[PolicyDiagnostic]) {
        for diagnostic in diagnostics {
            for lane in diagnostic.budget_refusals() {
                self.record_budget_refusal(lane);
            }
        }
    }

    #[doc(hidden)]
    pub fn record_finding_refusals(&mut self, findings: &[PolicyFinding]) {
        // Match projections also carry upstream source omissions. Their
        // assembly records the actual local budget cut before combining counts.
        // Other finding evidence still uses this flag for local projection cuts.
        if findings.iter().any(|finding| {
            finding.related_truncated()
                && !matches!(finding.evidence(), PolicyFindingEvidence::Match { .. })
        }) {
            self.record_budget_refusal("policy/related_locations_per_finding");
        }
    }
}

impl PolicyRunScope {
    /// Construct a `selected-roots` scope while reserving its mandatory roster
    /// against `budget` before execution or emission.
    ///
    /// Refuses with [`PolicyRunError::RetainedReportBytesExceeded`] if the
    /// mandatory roster plus minimal `PolicyRun` overhead does not fit; never
    /// omits, truncates, or leaves the roster unaccounted.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    #[doc(hidden)]
    pub fn try_selected_roots(
        seed_files: impl IntoIterator<Item = WorkspaceRelativePath>,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyRunError> {
        let scope = Self::selected_roots(seed_files);
        scope.validate_against_budget(budget)?;
        Ok(scope)
    }

    /// Reserve this scope's mandatory retained bytes against a single policy's
    /// report budget before execution or emission.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    #[doc(hidden)]
    pub fn validate_against_budget(&self, budget: &PolicyBudget) -> Result<(), PolicyRunError> {
        let required = size_of::<PolicyRun>()
            .checked_add(retained_extra(self))
            .ok_or(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            })?;
        if required > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }
}

/// Count records, preserving collisions that share a public finding ID.
#[doc(hidden)]
pub fn finding_record_counts(findings: &[PolicyFinding]) -> HashMap<PolicyFindingId, usize> {
    let mut counts = HashMap::new();
    for finding in findings {
        *counts.entry(finding.id()).or_default() += 1;
    }
    counts
}

impl PolicySubjectVerdicts {
    #[doc(hidden)]
    pub fn validate(&self, findings: &[PolicyFinding]) -> Result<(), PolicyRunError> {
        let invalid = || PolicyRunError::InvalidSubjectVerdicts;
        let selectors = self
            .selectors
            .iter()
            .map(|selector| selector.selector.as_str())
            .collect::<HashSet<_>>();
        if selectors.len() != self.selectors.len()
            || selectors.contains("")
            || self.entries.len() > crate::budget::MAX_SUBJECT_VERDICTS
            || self
                .entries
                .windows(2)
                .any(|pair| pair[0].sort_key() >= pair[1].sort_key())
        {
            return Err(invalid());
        }
        let ids = findings
            .iter()
            .map(PolicyFinding::id)
            .collect::<HashSet<_>>();
        let mut referenced = HashSet::new();
        let mut sites = HashSet::new();
        for entry in &self.entries {
            if !selectors.contains(entry.selector.as_str())
                || entry.location.byte_span().is_none()
                || !sites.insert((
                    &entry.selector,
                    entry.location.path(),
                    entry.location.byte_span(),
                ))
            {
                return Err(invalid());
            }
            match &entry.verdict {
                SubjectVerdict::Selected {
                    bindings,
                    subject_keys,
                    findings,
                    further_findings_absent,
                    finding_location_bound,
                } => {
                    if *bindings == 0
                        || usize::try_from(*bindings).ok() != Some(subject_keys.len())
                        || subject_keys.windows(2).any(|pair| pair[0] >= pair[1])
                        || matches!(
                            further_findings_absent,
                            FurtherFindingsAbsent::Partial { .. }
                        ) != finding_location_bound.is_some()
                    {
                        return Err(invalid());
                    }
                    if let FurtherFindingsAbsent::Partial { reasons } = further_findings_absent
                        && (reasons.is_empty()
                            || reasons.iter().any(String::is_empty)
                            || reasons.windows(2).any(|pair| pair[0] >= pair[1]))
                    {
                        return Err(invalid());
                    }
                    if let Some(FindingLocationBound::Sites { locations }) = finding_location_bound
                        && (locations.len() > MAX_FINDING_LOCATION_SITES
                            || locations
                                .iter()
                                .any(|location| location.byte_span().is_none())
                            || locations.windows(2).any(|pair| pair[0] >= pair[1]))
                    {
                        return Err(invalid());
                    }
                    for id in findings {
                        if !ids.contains(id) || !referenced.insert((&entry.selector, *id)) {
                            return Err(invalid());
                        }
                    }
                }
                SubjectVerdict::Undecided {
                    reasons,
                    finding_location_bound,
                } => {
                    if !matches!(finding_location_bound, FindingLocationBound::Unbounded)
                        || reasons.is_empty()
                        || reasons.iter().any(String::is_empty)
                        || reasons.windows(2).any(|pair| pair[0] >= pair[1])
                    {
                        return Err(invalid());
                    }
                }
            }
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn retain_findings(
        &mut self,
        original_counts: &HashMap<PolicyFindingId, usize>,
        retained_findings: &[PolicyFinding],
    ) {
        self.retain_finding_counts(original_counts, &finding_record_counts(retained_findings));
    }
}

/// The mutable admission state of one run. Finding records are never cloned:
/// if a candidate replaces the run, its original findings are moved here.
struct AdmissionSnapshot {
    completion: PolicyRunCompletion,
    subjects: Option<PolicySubjectVerdicts>,
    findings: Option<Vec<PolicyFinding>>,
    diagnostics: Vec<PolicyDiagnostic>,
    diagnostics_truncated: bool,
    worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
    diagnostic_entries_dropped: bool,
    diagnostics_folded: bool,
    projected_whole_omissions: Option<(bool, u64)>,
    diagnostic_causes: PolicyDiagnosticCauses,
    budget_refusals: Vec<String>,
    obligations: Vec<PolicyObligation>,
    obligations_truncated: bool,
    omitted_obligations_lower_bound: u64,
    work: PolicyWorkReport,
    unknown_verdict: Option<UnknownVerdict>,
}

impl AdmissionSnapshot {
    fn capture(run: &PolicyRun) -> Self {
        Self {
            completion: run.completion.clone(),
            subjects: run.subjects.clone(),
            findings: None,
            diagnostics: run.diagnostics.clone(),
            diagnostics_truncated: run.diagnostics_truncated,
            worst_omitted_diagnostic_severity: run.worst_omitted_diagnostic_severity,
            diagnostic_entries_dropped: run.diagnostic_entries_dropped,
            diagnostics_folded: run.diagnostics_folded,
            projected_whole_omissions: run.projected_whole_omissions,
            diagnostic_causes: run.diagnostic_causes.clone(),
            budget_refusals: run.budget_refusals.clone(),
            obligations: run.obligations.clone(),
            obligations_truncated: run.obligations_truncated,
            omitted_obligations_lower_bound: run.omitted_obligations_lower_bound,
            work: run.work.clone(),
            unknown_verdict: run.unknown_verdict,
        }
    }

    fn restore(self, run: &mut PolicyRun) {
        run.completion = self.completion;
        run.subjects = self.subjects;
        if let Some(findings) = self.findings {
            run.findings = findings;
        }
        run.diagnostics = self.diagnostics;
        run.diagnostics_truncated = self.diagnostics_truncated;
        run.worst_omitted_diagnostic_severity = self.worst_omitted_diagnostic_severity;
        run.diagnostic_entries_dropped = self.diagnostic_entries_dropped;
        run.diagnostics_folded = self.diagnostics_folded;
        run.projected_whole_omissions = self.projected_whole_omissions;
        run.diagnostic_causes = self.diagnostic_causes;
        run.budget_refusals = self.budget_refusals;
        run.obligations = self.obligations;
        run.obligations_truncated = self.obligations_truncated;
        run.omitted_obligations_lower_bound = self.omitted_obligations_lower_bound;
        run.work = self.work;
        run.unknown_verdict = self.unknown_verdict;
    }
}

enum SavedAdmissionRun {
    Fields(AdmissionSnapshot),
    Whole(PolicyRun),
}

/// One admission snapshot per mutated run; the fitting path takes none.
#[doc(hidden)]
#[derive(Default)]
pub struct GapSiteTransaction {
    runs: Vec<(usize, SavedAdmissionRun)>,
}

impl GapSiteTransaction {
    #[doc(hidden)]
    pub fn omit(&mut self, runs: &mut [PolicyRun], index: usize) -> bool {
        if !matches!(
            &runs[index].completion,
            PolicyRunCompletion::Inconclusive { gap_sites: Some(sites), .. }
                if !sites.items.is_empty()
        ) {
            return false;
        }
        self.snapshot_run(runs, index);
        runs[index].omit_last_gap_site()
    }

    /// Save admission-owned fields exactly once, before the first mutation.
    #[doc(hidden)]
    pub fn snapshot_run(&mut self, runs: &[PolicyRun], index: usize) {
        if !self.runs.iter().any(|(saved, _)| *saved == index) {
            self.runs.push((
                index,
                SavedAdmissionRun::Fields(AdmissionSnapshot::capture(&runs[index])),
            ));
        }
    }

    /// Move the original findings into the same rollback unit, without cloning.
    #[doc(hidden)]
    pub fn replace_run(&mut self, runs: &mut [PolicyRun], index: usize, run: PolicyRun) {
        let old = std::mem::replace(&mut runs[index], run);
        debug_assert_eq!(old.policy_id, runs[index].policy_id);
        debug_assert_eq!(old.policy_hash, runs[index].policy_hash);
        debug_assert_eq!(old.analysis_type, runs[index].analysis_type);
        debug_assert_eq!(old.authored_arm_closures, runs[index].authored_arm_closures);
        debug_assert_eq!(old.engine, runs[index].engine);
        debug_assert_eq!(old.scope, runs[index].scope);
        if let Some((_, saved)) = self.runs.iter_mut().find(|(saved, _)| *saved == index) {
            if let SavedAdmissionRun::Fields(snapshot) = saved
                && snapshot.findings.is_none()
            {
                snapshot.findings = Some(old.findings);
            }
        } else {
            self.runs.push((index, SavedAdmissionRun::Whole(old)));
        }
    }

    #[doc(hidden)]
    pub fn rollback(self, runs: &mut [PolicyRun]) {
        for (index, original) in self.runs {
            match original {
                SavedAdmissionRun::Fields(fields) => fields.restore(&mut runs[index]),
                SavedAdmissionRun::Whole(run) => runs[index] = run,
            }
        }
    }
}

/// One policy's complete, incomplete, unsupported, or failed evaluation run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PolicyRun {
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    completion: PolicyRunCompletion,
    findings: Vec<PolicyFinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subjects: Option<PolicySubjectVerdicts>,
    diagnostics: Vec<PolicyDiagnostic>,
    diagnostics_truncated: bool,
    worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
    /// Whether a whole diagnostic was lost; see `PolicyDiagnostics`.
    #[serde(skip)]
    diagnostic_entries_dropped: bool,
    #[serde(skip)]
    diagnostics_folded: bool,
    /// Whole-evaluation omissions remain evidence in diagnostics after the
    /// output's omission counters are projected.
    #[serde(skip)]
    projected_whole_omissions: Option<(bool, u64)>,
    diagnostic_causes: PolicyDiagnosticCauses,
    budget_refusals: Vec<String>,
    /// The negative-proof obligations this run could not meet, in the
    /// evaluation's own deterministic order. Always serialized, so a reader
    /// can tell "no obligation was unmet" from "this schema has no such
    /// field".
    obligations: Vec<PolicyObligation>,
    obligations_truncated: bool,
    omitted_obligations_lower_bound: u64,
    work: PolicyWorkReport,
    /// Authored identities that closed a residual dispatch arm when this run
    /// is `ProvenBySummary`. Empty for every other tier.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authored_arm_closures: Vec<AuthoredArmClosureEvidence>,
    /// The engine that answered a taint run. `None` for every
    /// other analysis, and for a taint run that failed before choosing one.
    #[serde(skip_serializing_if = "Option::is_none")]
    engine: Option<crate::TaintEngine>,
    /// How this run's endpoints were scoped against a requested changed range
    /// `None` when the request named no range.
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<PolicyRunScope>,
    /// The policy's declared non-default handling of a blocked verdict, set
    /// only once it actually applied: the run is `Inconclusive` and the policy
    /// authored something other than the default `abstain` (#2506). `None`
    /// therefore reads as "today's fail-safe behavior", and a present value is
    /// the typed marker a reader needs to know that these findings stand on an
    /// incomplete run the gate did not fail on.
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_unknown_verdict"
    )]
    unknown_verdict: Option<UnknownVerdict>,
}

fn validate_finding_for_run(
    finding: &PolicyFinding,
    policy_id: &PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    budget: &PolicyBudget,
) -> Result<(), PolicyRunError> {
    if finding.policy_id() != policy_id
        || finding.policy_hash() != policy_hash
        || finding.analysis_type() != analysis_type
    {
        return Err(PolicyRunError::FindingJoinMismatch);
    }
    finding
        .validate_against_budget(budget)
        .map_err(|_| PolicyRunError::FindingBudgetViolation)
}

impl PolicyRun {
    /// Measure the closed admission-metadata envelope from this policy's actual
    /// identities and subject sites. This clone is used only for reservation.
    #[doc(hidden)]
    pub fn reserve_admission_metadata(&mut self, findings: &[&PolicyFinding], dimensions: &[&str]) {
        self.replace_findings(findings.iter().map(|finding| (*finding).clone()).collect());
        self.take_findings();
        for dimension in dimensions {
            self.work
                .add_retention_omitted_findings_for_dimension(dimension, u64::MAX);
        }
        for dimension in [
            "policy/findings",
            "policy/retained_report_bytes",
            "batch/retained_report_bytes",
        ] {
            self.record_budget_refusal(dimension);
        }
        for reason in [
            PolicyIncompleteReason::BatchFindingLimit,
            PolicyIncompleteReason::ReportRetentionBudget,
            PolicyIncompleteReason::StableAnchorUnavailable,
            PolicyIncompleteReason::PartialDiscovery,
        ] {
            self.mark_inconclusive(reason);
        }
        self.record_detail_retention();
        if let Some(subjects) = &mut self.subjects {
            for finding in findings {
                subjects.mark_finding_incomplete(finding.id());
            }
        }
        self.refresh_retained_bytes();
    }

    /// Exhaust optional finding and diagnostic detail before any finding drop.
    #[doc(hidden)]
    pub fn omit_optional_detail(&mut self) -> bool {
        let mut changed = false;
        for finding in &mut self.findings {
            changed |= finding.omit_optional_detail();
        }
        if !self.diagnostics.is_empty() {
            changed = true;
            self.worst_omitted_diagnostic_severity = self.worst_omitted_diagnostic_severity.max(
                self.diagnostics
                    .iter()
                    .map(PolicyDiagnostic::severity)
                    .max(),
            );
            self.diagnostics = Vec::new();
            self.record_diagnostic_truncation();
            self.diagnostic_entries_dropped = true;
        }
        if changed {
            self.record_detail_retention();
            self.record_budget_refusal("policy/retained_report_bytes");
        }
        self.refresh_retained_bytes();
        changed
    }

    fn record_diagnostic_truncation(&mut self) {
        self.diagnostics_truncated = true;
        self.diagnostic_causes.insert_with_execution_cause(
            &PolicyDiagnosticCode::ReportRetentionBudget,
            PolicyDiagnosticImpact::RunIncomplete,
            PolicyDiagnosticExecutionCause::DetailRetention,
        );
    }

    /// Record detail incompleteness; the caller records its budget dimension.
    #[doc(hidden)]
    pub fn record_detail_retention(&mut self) {
        self.completion
            .mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
        self.diagnostic_causes.insert_with_execution_cause(
            &PolicyDiagnosticCode::ReportRetentionBudget,
            PolicyDiagnosticImpact::RunIncomplete,
            PolicyDiagnosticExecutionCause::DetailRetention,
        );
    }

    fn certify_retention_causes(&mut self) {
        let (whole_retention, whole_omitted) = self.projected_whole_omissions.unwrap_or_default();
        let cause = self.diagnostic_causes.certify_retention(
            whole_retention || self.work.retention_omitted_findings_lower_bound() > 0,
            whole_omitted.saturating_add(self.work.omitted_findings_lower_bound()),
        );
        for diagnostic in &mut self.diagnostics {
            if matches!(
                diagnostic.code(),
                PolicyDiagnosticCode::ReportRetentionBudget
            ) {
                diagnostic.set_policy_execution_cause(cause);
            }
        }
    }

    /// Attach the request-time subject projection after validating its finding joins.
    pub fn with_subjects(
        mut self,
        subjects: PolicySubjectVerdicts,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyRunError> {
        subjects.validate(&self.findings)?;
        if subjects.has_evaluation_uncertainty() {
            self.completion
                .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
        }
        self.subjects = Some(subjects);
        self.fit_subjects_to_budget(budget)?;
        Ok(self)
    }

    /// Drop optional display observations before refusing retained report content.
    #[doc(hidden)]
    pub fn omit_last_gap_site(&mut self) -> bool {
        let before = self.retained_size();
        let reported = self.work.retained_report_bytes();
        let PolicyRunCompletion::Inconclusive {
            gap_sites: Some(sites),
            ..
        } = &mut self.completion
        else {
            return false;
        };
        if !sites.omit_last_item() {
            return false;
        }
        self.refresh_retained_bytes();
        let released = before.saturating_sub(self.retained_size());
        self.work.set_retained_report_bytes(
            reported.saturating_sub(u64::try_from(released).unwrap_or(u64::MAX)),
        );
        true
    }

    /// Fit optional gap observations into the remaining retained-byte budget.
    #[doc(hidden)]
    pub fn fit_gap_sites_to_bytes(&mut self, max: usize) {
        while self.retained_size() > max && self.omit_last_gap_site() {}
    }

    fn fit_gap_sites_with_transaction(&mut self, max: usize, samples: &mut GapSiteTransaction) {
        while self.retained_size() > max && samples.omit(std::slice::from_mut(self), 0) {}
    }

    /// Heap charged for optional gap observations, excluding the inline carrier.
    #[doc(hidden)]
    pub fn gap_sites_heap_bytes(&self) -> usize {
        match &self.completion {
            PolicyRunCompletion::Inconclusive {
                gap_sites: Some(sites),
                ..
            } => sites.retained_heap_bytes(),
            _ => 0,
        }
    }

    /// Omit subject entries from the end until the run fits its retained-byte
    /// budget; every omission is counted and makes the run partial.
    fn fit_subjects_to_budget(&mut self, budget: &PolicyBudget) -> Result<(), PolicyRunError> {
        let mut samples = GapSiteTransaction::default();
        let result = self.fit_subjects_to_budget_candidate(budget, &mut samples);
        if result.is_err() {
            samples.rollback(std::slice::from_mut(self));
        }
        result
    }

    fn fit_subjects_to_budget_candidate(
        &mut self,
        budget: &PolicyBudget,
        samples: &mut GapSiteTransaction,
    ) -> Result<(), PolicyRunError> {
        while self.retained_size() > budget.max_retained_report_bytes() {
            if samples.omit(std::slice::from_mut(self), 0) {
                continue;
            }
            samples.snapshot_run(std::slice::from_ref(self), 0);
            self.record_budget_refusal("policy/retained_report_bytes");
            self.completion
                .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
            let subjects = self
                .subjects
                .as_mut()
                .expect("subject projection was attached");
            let Some(entry) = subjects.entries.pop() else {
                return Err(PolicyRunError::RetainedReportBytesExceeded {
                    max: budget.max_retained_report_bytes(),
                });
            };
            match entry.verdict {
                SubjectVerdict::Selected { .. } => subjects.omitted.selected += 1,
                SubjectVerdict::Undecided { .. } => subjects.omitted.undecided += 1,
            }
            tighten_vec(&mut subjects.entries);
        }
        if self
            .subjects
            .as_ref()
            .is_some_and(PolicySubjectVerdicts::has_evaluation_uncertainty)
        {
            if !matches!(
                &self.completion,
                PolicyRunCompletion::Inconclusive {
                    reasons,
                    scope: crate::InconclusiveScope::Run,
                    ..
                } if reasons.contains(&PolicyIncompleteReason::PartialDiscovery)
            ) {
                samples.snapshot_run(std::slice::from_ref(self), 0);
            }
            self.completion
                .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
        }
        self.fit_gap_sites_with_transaction(budget.max_retained_report_bytes(), samples);
        if self.work.retained_report_bytes() != self.retained_size() as u64 {
            samples.snapshot_run(std::slice::from_ref(self), 0);
        }
        self.refresh_retained_bytes();
        Ok(())
    }

    #[doc(hidden)]
    pub fn validate_subjects(&self) -> Result<(), PolicyRunError> {
        if let Some(subjects) = &self.subjects {
            subjects.validate(&self.findings)?;
            if subjects.has_evaluation_uncertainty()
                && !completion_has_incomplete_reason(
                    &self.completion,
                    PolicyIncompleteReason::PartialDiscovery,
                )
            {
                return Err(PolicyRunError::InvalidSubjectVerdicts);
            }
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn omit_last_subject(&mut self) -> bool {
        let Some(subjects) = &mut self.subjects else {
            return false;
        };
        let Some(entry) = subjects.entries.pop() else {
            return false;
        };
        match entry.verdict {
            SubjectVerdict::Selected { .. } => subjects.omitted.selected += 1,
            SubjectVerdict::Undecided { .. } => subjects.omitted.undecided += 1,
        }
        tighten_vec(&mut subjects.entries);
        self.completion
            .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
        self.refresh_retained_bytes();
        true
    }

    pub fn subjects(&self) -> Option<&PolicySubjectVerdicts> {
        self.subjects.as_ref()
    }

    pub fn drop_subject_finding(&mut self, id: PolicyFindingId) {
        if let Some(subjects) = &mut self.subjects {
            if self.findings.iter().any(|finding| finding.id() == id) {
                // Omission does not sever a surviving record's subject link.
                subjects.mark_finding_incomplete(id);
            } else {
                subjects.drop_finding(id);
            }
            if subjects.has_evaluation_uncertainty() {
                self.completion
                    .mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
            }
        }
        self.refresh_retained_bytes();
    }

    #[doc(hidden)]
    pub fn with_engine(mut self, engine: Option<crate::TaintEngine>) -> Self {
        self.engine = engine;
        self
    }

    /// The engine that answered this taint run, when a taint engine ran.
    #[doc(hidden)]
    pub fn engine(&self) -> Option<&crate::TaintEngine> {
        self.engine.as_ref()
    }

    /// Record how this run's roots or endpoints were scoped, refreshing the
    /// run's retained byte accounting to include the mandatory scope roster.
    #[doc(hidden)]
    pub fn with_scope(mut self, scope: Option<PolicyRunScope>) -> Self {
        self.scope = scope;
        self.refresh_retained_bytes();
        self
    }

    /// Record how this run's roots or endpoints were scoped and verify the
    /// combined run still fits `budget` before streaming or emission.
    #[allow(dead_code)] // Consumed by Slice B (coordinator.rs) on integration.
    #[doc(hidden)]
    pub fn try_with_scope(
        mut self,
        scope: Option<PolicyRunScope>,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyRunError> {
        self.scope = scope;
        self.refresh_retained_bytes();
        self.fit_gap_sites_to_bytes(budget.max_retained_report_bytes());
        self.validate_against_budget(budget)?;
        Ok(self)
    }

    /// How this run's roots or endpoints were scoped, when restricted or
    /// widened from a request restriction.
    pub fn scope(&self) -> Option<&PolicyRunScope> {
        self.scope.as_ref()
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn try_new(
        declared_certainty: Option<&str>,
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        analysis_type: PolicyAnalysisType,
        mut completion: PolicyRunCompletion,
        mut findings: Vec<PolicyFinding>,
        diagnostics: impl Into<PolicyDiagnostics>,
        diagnostics_truncated: bool,
        mut work: PolicyWorkReport,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyRunError> {
        let mut diagnostics = diagnostics.into();
        if diagnostics_truncated {
            // A bare flag does not certify that every diagnostic family survived.
            if !diagnostics.causes().truncation_is_detail_only(&completion) {
                diagnostics.entries_dropped = true;
            }
            diagnostics.record_detail_retention();
        }
        completion.validate()?;
        if findings.len() > budget.max_findings() {
            return Err(PolicyRunError::TooManyFindings {
                max: budget.max_findings(),
            });
        }
        for finding in &findings {
            if let Some(reason) = declared_certainty
                && !finding.certainty().reasons().iter().any(|item| {
                    matches!(
                        item,
                        crate::CertaintyReason::PolicyDeclared { reason: actual } if actual == reason
                    )
                })
            {
                return Err(PolicyRunError::DeclaredCertaintyMismatch);
            }
            validate_finding_for_run(finding, &policy_id, policy_hash, analysis_type, budget)?;
        }
        findings.sort_by(|left, right| left.report_order_key().cmp(&right.report_order_key()));
        tighten_vec(&mut findings);

        if let Some(duplicates) = duplicate_finding_id_diagnostic(&policy_id, &findings) {
            diagnostics.record_diagnostic(&duplicates);
            if diagnostics.len() < budget.max_diagnostics() {
                diagnostics.push(duplicates);
            } else {
                diagnostics.record_omitted_severity(duplicates.severity());
                completion.reflect_truncated_diagnostics(&diagnostics);
            }
        }
        let PolicyDiagnostics {
            entries: mut diagnostics,
            causes: diagnostic_causes,
            worst_omitted_diagnostic_severity,
            entries_dropped: diagnostic_entries_dropped,
            folded: diagnostics_folded,
        } = diagnostics;
        let diagnostics_truncated =
            diagnostics_truncated || worst_omitted_diagnostic_severity.is_some();
        diagnostics.sort_by(compare_policy_diagnostics);
        merge_duplicate_policy_diagnostics(&mut diagnostics);
        if diagnostics.len() > budget.max_diagnostics() {
            return Err(PolicyRunError::TooManyDiagnostics {
                max: budget.max_diagnostics(),
            });
        }
        tighten_vec(&mut diagnostics);

        if diagnostics_truncated
            && completion.is_reliable()
            && (diagnostic_entries_dropped
                || !diagnostic_causes.truncation_is_detail_only(&completion))
        {
            return Err(PolicyRunError::CompletionDoesNotReflectDiagnostics);
        }
        for diagnostic in &diagnostics {
            if !completion_allows_diagnostic(&completion, diagnostic) {
                return Err(PolicyRunError::CompletionDoesNotReflectDiagnostics);
            }
        }
        if findings
            .iter()
            .any(|finding| finding.identity_stability() == FindingIdentityStability::Weak)
            && !completion_has_incomplete_reason(
                &completion,
                PolicyIncompleteReason::StableAnchorUnavailable,
            )
        {
            return Err(PolicyRunError::WeakFindingRequiresIncompleteRun);
        }
        if work.omitted_findings_lower_bound() > 0 && completion.is_reliable() {
            return Err(PolicyRunError::OmittedFindingsRequireIncompleteRun);
        }
        // A run is constructed without obligations and receives them through
        // `set_obligations`, which applies the same rule. Stating it here too
        // keeps the invariant with the constructor even though it is vacuous
        // for an empty list.
        validate_obligation_retention(&completion, &[], false, 0, budget)?;
        work.set_retention(
            u64::try_from(findings.len()).unwrap_or(u64::MAX),
            work.omitted_findings_lower_bound(),
            0,
        );
        work.record_finding_refusals(&findings);
        let mut run = Self {
            policy_id,
            policy_hash,
            analysis_type,
            completion,
            findings,
            subjects: None,
            diagnostics,
            diagnostics_truncated: false,
            worst_omitted_diagnostic_severity,
            diagnostic_entries_dropped,
            diagnostics_folded,
            projected_whole_omissions: None,
            diagnostic_causes,
            budget_refusals: work.take_budget_refusals(),
            obligations: Vec::new(),
            obligations_truncated: false,
            omitted_obligations_lower_bound: 0,
            work,
            authored_arm_closures: Vec::new(),
            engine: None,
            scope: None,
            unknown_verdict: None,
        };
        if diagnostics_truncated {
            run.record_diagnostic_truncation();
        }
        for diagnostic in &run.diagnostics {
            for lane in diagnostic.budget_refusals() {
                if !run.budget_refusals.contains(lane) {
                    run.budget_refusals.push(lane.clone());
                }
            }
        }
        run.budget_refusals.sort();
        run.refresh_retained_bytes();
        run.fit_gap_sites_to_bytes(budget.max_retained_report_bytes());
        if run.retained_size() > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(run)
    }

    pub const fn worst_omitted_diagnostic_severity(&self) -> Option<PolicyDiagnosticSeverity> {
        self.worst_omitted_diagnostic_severity
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn diagnostic_entries_dropped_for_test(&self) -> bool {
        self.diagnostic_entries_dropped
    }
    #[doc(hidden)]
    pub fn record_omitted_diagnostic_severity(&mut self, severity: PolicyDiagnosticSeverity) {
        self.worst_omitted_diagnostic_severity =
            self.worst_omitted_diagnostic_severity.max(Some(severity));
        self.record_diagnostic_truncation();
        self.refresh_retained_bytes();
    }
    #[doc(hidden)]
    pub fn merge_diagnostic_summary(&mut self, summary: &PolicyDiagnostics) {
        debug_assert!(summary.is_empty());
        self.diagnostic_causes.union(summary.causes());
        self.diagnostics_folded |= summary.folded;
        if let Some(severity) = summary.worst_omitted_diagnostic_severity() {
            self.record_omitted_diagnostic_severity(severity);
        }
        self.refresh_retained_bytes();
    }
    pub fn diagnostic_causes(&self) -> &PolicyDiagnosticCauses {
        &self.diagnostic_causes
    }

    #[doc(hidden)]
    pub fn merge_diagnostic_inventory(&mut self, other: &Self) {
        self.diagnostic_causes.union(&other.diagnostic_causes);
        self.diagnostics_folded |= other.diagnostics_folded;
        self.refresh_retained_bytes();
    }

    pub fn budget_refusals(&self) -> &[String] {
        &self.budget_refusals
    }

    #[doc(hidden)]
    pub fn record_budget_refusal(&mut self, dimension: &str) {
        if !self.budget_refusals.iter().any(|known| known == dimension) {
            self.budget_refusals.push(dimension.to_string());
            self.budget_refusals.sort();
        }
        self.refresh_retained_bytes();
    }

    pub const fn policy_id(&self) -> &PolicyId {
        &self.policy_id
    }
    pub const fn policy_hash(&self) -> PolicySemanticHash {
        self.policy_hash
    }
    pub const fn analysis_type(&self) -> PolicyAnalysisType {
        self.analysis_type
    }
    pub const fn completion(&self) -> &PolicyRunCompletion {
        &self.completion
    }
    pub fn findings(&self) -> &[PolicyFinding] {
        &self.findings
    }

    #[doc(hidden)]
    pub fn findings_mut(&mut self) -> &mut [PolicyFinding] {
        &mut self.findings
    }

    /// Project the published findings without treating intentional exclusions as
    /// retention omissions. Subject verdicts referencing removed records become
    /// partial, even when another record with the same ID survives. Completion
    /// and diagnostics still describe the whole evaluation.
    #[doc(hidden)]
    pub fn project_findings(
        &mut self,
        mut keep: impl FnMut(&PolicyFinding) -> bool,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        let original_counts = self
            .subjects
            .as_ref()
            .map(|_| finding_record_counts(&self.findings));
        self.findings.retain(|finding| keep(finding));
        tighten_vec(&mut self.findings);
        self.work.set_retained_findings(self.findings.len() as u64);
        let (previous_retention, previous_omitted) =
            self.projected_whole_omissions.unwrap_or_default();
        self.projected_whole_omissions = Some((
            previous_retention || self.work.retention_omitted_findings_lower_bound() > 0,
            previous_omitted.saturating_add(self.work.omitted_findings_lower_bound()),
        ));
        self.work.clear_projected_finding_omissions();
        self.refresh_retained_bytes();
        if let Some(original_counts) = original_counts {
            let retained_counts = finding_record_counts(&self.findings);
            self.subjects
                .as_mut()
                .expect("subjects were present")
                .retain_projected_finding_counts(&original_counts, &retained_counts);
            self.fit_subjects_to_budget(budget)?;
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn work_mut(&mut self) -> &mut PolicyWorkReport {
        &mut self.work
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn into_report_parts_for_test(mut self) -> (Self, Vec<PolicyFinding>) {
        let findings = self.take_findings();
        (self, findings)
    }

    #[doc(hidden)]
    pub fn take_findings(&mut self) -> Vec<PolicyFinding> {
        let findings = std::mem::take(&mut self.findings);
        self.work.set_retained_findings(0);
        self.refresh_retained_bytes();
        findings
    }

    /// Copy the shell without cloning the findings that still need acceptance
    /// decisions from the coordinator.
    #[doc(hidden)]
    pub fn report_skeleton(&mut self) -> Self {
        let findings = std::mem::take(&mut self.findings);
        let mut skeleton = self.clone();
        self.findings = findings;
        skeleton.work.set_retained_findings(0);
        skeleton.refresh_retained_bytes();
        skeleton
    }

    pub fn diagnostics(&self) -> &[PolicyDiagnostic] {
        &self.diagnostics
    }
    pub const fn diagnostics_truncated(&self) -> bool {
        self.diagnostics_truncated
    }

    /// The unmet negative-proof obligations this run retained, in the
    /// evaluation's order. Met obligations are never listed.
    pub fn obligations(&self) -> &[PolicyObligation] {
        &self.obligations
    }
    pub const fn obligations_truncated(&self) -> bool {
        self.obligations_truncated
    }
    pub const fn omitted_obligations_lower_bound(&self) -> u64 {
        self.omitted_obligations_lower_bound
    }

    /// Attach the run's unmet obligations.
    ///
    /// Separate from `try_new` because a relational run is assembled through
    /// the shared retention ladder, which owns the constructor's argument
    /// list. The invariants are the constructor's: the truncation pair must
    /// agree, the list must fit the budget, and a non-empty list requires an
    /// `Inconclusive` completion.
    #[doc(hidden)]
    pub fn set_obligations(
        &mut self,
        obligations: &[PolicyObligation],
        obligations_truncated: bool,
        omitted_obligations_lower_bound: u64,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        let mut samples = GapSiteTransaction::default();
        let result = self.set_obligations_candidate(
            obligations,
            obligations_truncated,
            omitted_obligations_lower_bound,
            budget,
            &mut samples,
        );
        if result.is_err() {
            samples.rollback(std::slice::from_mut(self));
        }
        result
    }

    fn set_obligations_candidate(
        &mut self,
        obligations: &[PolicyObligation],
        obligations_truncated: bool,
        omitted_obligations_lower_bound: u64,
        budget: &PolicyBudget,
        samples: &mut GapSiteTransaction,
    ) -> Result<(), PolicyRunError> {
        validate_obligation_retention(
            &self.completion,
            obligations,
            obligations_truncated,
            omitted_obligations_lower_bound,
            budget,
        )?;
        samples.snapshot_run(std::slice::from_ref(self), 0);
        self.obligations = obligations.to_vec();
        self.obligations_truncated = obligations_truncated;
        self.omitted_obligations_lower_bound = omitted_obligations_lower_bound;
        tighten_vec(&mut self.obligations);
        self.refresh_retained_bytes();
        self.fit_gap_sites_with_transaction(budget.max_retained_report_bytes(), samples);
        if self.retained_size() > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }

    pub const fn work(&self) -> &PolicyWorkReport {
        &self.work
    }

    pub fn authored_arm_closures(&self) -> &[AuthoredArmClosureEvidence] {
        &self.authored_arm_closures
    }

    #[doc(hidden)]
    pub fn set_authored_arm_closures(&mut self, mut closures: Vec<AuthoredArmClosureEvidence>) {
        if !matches!(self.completion, PolicyRunCompletion::ProvenBySummary) {
            self.authored_arm_closures.clear();
            self.refresh_retained_bytes();
            return;
        }
        closures.sort();
        closures.dedup();
        tighten_vec(&mut closures);
        self.authored_arm_closures = closures;
        self.refresh_retained_bytes();
    }

    /// The policy's declared non-default handling of a blocked verdict, once
    /// it applied to this run.
    pub const fn unknown_verdict(&self) -> Option<UnknownVerdict> {
        self.unknown_verdict
    }

    /// Apply the policy's declared handling of a verdict blocked by unknown or
    /// incomplete evidence (#2506).
    ///
    /// This run-level marker only applies to an `Inconclusive` run. The
    /// evaluator handles explicit may publication before finalizing completion.
    ///
    /// A `Failed` or `Unsupported` run is an engine outcome rather than a policy verdict, and
    /// no authored preference may launder one into a gate the batch passes.
    #[doc(hidden)]
    pub fn apply_unknown_verdict(
        &mut self,
        verdict: UnknownVerdict,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        let mut samples = GapSiteTransaction::default();
        let result = self.apply_unknown_verdict_candidate(verdict, budget, &mut samples);
        if result.is_err() {
            samples.rollback(std::slice::from_mut(self));
        }
        result
    }

    fn apply_unknown_verdict_candidate(
        &mut self,
        verdict: UnknownVerdict,
        budget: &PolicyBudget,
        samples: &mut GapSiteTransaction,
    ) -> Result<(), PolicyRunError> {
        let PolicyRunCompletion::Inconclusive { reasons, .. } = &self.completion else {
            return Ok(());
        };
        match verdict {
            UnknownVerdict::Abstain => return Ok(()),
            UnknownVerdict::WarnUnreliable | UnknownVerdict::TreatMayAsFinding => {}
            UnknownVerdict::FailClosed => {
                let named = reasons
                    .iter()
                    .map(|reason| reason.label())
                    .collect::<Vec<_>>()
                    .join(", ");
                let diagnostic = PolicyDiagnostic::new_bounded(
                    PolicyDiagnosticCode::UnknownVerdictFailClosed,
                    PolicyDiagnosticSeverity::Error,
                    PolicyDiagnosticImpact::RunIncomplete,
                    format!(
                        "the policy declares (on-unknown :verdict fail-closed) and this run reached no verdict: {named}"
                    ),
                );
                samples.snapshot_run(std::slice::from_ref(self), 0);
                self.diagnostic_causes.insert_with_execution_cause(
                    diagnostic.code(),
                    diagnostic.impact(),
                    diagnostic.execution_cause(),
                );
                self.diagnostics.push(diagnostic);
                self.diagnostics.sort_by(compare_policy_diagnostics);
                merge_duplicate_policy_diagnostics(&mut self.diagnostics);
                if self.diagnostics.len() > budget.max_diagnostics() {
                    return Err(PolicyRunError::TooManyDiagnostics {
                        max: budget.max_diagnostics(),
                    });
                }
                tighten_vec(&mut self.diagnostics);
            }
        }
        samples.snapshot_run(std::slice::from_ref(self), 0);
        self.unknown_verdict = Some(verdict);
        self.refresh_retained_bytes();
        self.fit_gap_sites_with_transaction(budget.max_retained_report_bytes(), samples);
        if self.retained_size() > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }

    /// Retain per-root coverage details after the run-level verdict has
    /// claimed its slot. Keep causes and truncation even for omitted details.
    #[doc(hidden)]
    pub fn retain_selected_root_diagnostics(
        &mut self,
        diagnostics: impl IntoIterator<Item = PolicyDiagnostic>,
        budget: &PolicyBudget,
    ) {
        let original_count = self.diagnostics.len();
        let mut bytes = self.retained_size();
        let mut byte_truncated = false;
        let mut count_truncated = false;
        for diagnostic in diagnostics {
            self.diagnostic_causes.insert_with_execution_cause(
                diagnostic.code(),
                diagnostic.impact(),
                diagnostic.execution_cause(),
            );
            let mut next_bytes = bytes.saturating_add(diagnostic.retained_size());
            if self.diagnostics.len() < budget.max_diagnostics()
                && next_bytes > budget.max_retained_report_bytes()
            {
                // The final vector is compacted; spare slots are temporary
                // and must not force optional samples or diagnostics out.
                let spare = self
                    .diagnostics
                    .capacity()
                    .saturating_sub(self.diagnostics.len())
                    .saturating_mul(size_of::<PolicyDiagnostic>());
                let mut samples = GapSiteTransaction::default();
                self.fit_gap_sites_with_transaction(
                    budget
                        .max_retained_report_bytes()
                        .saturating_sub(diagnostic.retained_size())
                        .saturating_add(spare),
                    &mut samples,
                );
                let candidate_bytes = self
                    .retained_size()
                    .saturating_sub(spare)
                    .saturating_add(diagnostic.retained_size());
                if candidate_bytes <= budget.max_retained_report_bytes() {
                    bytes = self.retained_size().saturating_sub(spare);
                    next_bytes = candidate_bytes;
                } else {
                    samples.rollback(std::slice::from_mut(self));
                }
            }
            if self.diagnostics.len() < budget.max_diagnostics()
                && next_bytes <= budget.max_retained_report_bytes()
            {
                self.diagnostics.push(diagnostic);
                bytes = next_bytes;
            } else {
                byte_truncated |= next_bytes > budget.max_retained_report_bytes();
                count_truncated |= self.diagnostics.len() >= budget.max_diagnostics();
                self.diagnostic_entries_dropped = true;
                self.record_diagnostic_truncation();
                self.worst_omitted_diagnostic_severity = self
                    .worst_omitted_diagnostic_severity
                    .max(Some(diagnostic.severity()));
            }
        }
        tighten_vec(&mut self.diagnostics);
        // The refusal itself needs space. Preserve the original diagnostics
        // and count the refusal when there is space even without the details.
        for (refused, lane) in [
            (count_truncated, "policy/diagnostics"),
            (byte_truncated, "report/retained_bytes"),
        ] {
            if refused && !self.budget_refusals.iter().any(|existing| existing == lane) {
                let refusal = lane.to_owned();
                let refusal_bytes = refusal.retained_size();
                bytes = self.retained_size();
                while bytes.saturating_add(refusal_bytes) > budget.max_retained_report_bytes() {
                    let mut samples = GapSiteTransaction::default();
                    self.fit_gap_sites_with_transaction(
                        budget
                            .max_retained_report_bytes()
                            .saturating_sub(refusal_bytes),
                        &mut samples,
                    );
                    if self.retained_size().saturating_add(refusal_bytes)
                        <= budget.max_retained_report_bytes()
                    {
                        bytes = self.retained_size();
                        break;
                    }
                    samples.rollback(std::slice::from_mut(self));
                    if self.diagnostics.len() <= original_count {
                        break;
                    }
                    let dropped = self
                        .diagnostics
                        .pop()
                        .expect("an optional diagnostic remains");
                    bytes = bytes.saturating_sub(dropped.retained_size());
                    self.worst_omitted_diagnostic_severity = self
                        .worst_omitted_diagnostic_severity
                        .max(Some(dropped.severity()));
                }
                if bytes.saturating_add(refusal_bytes) <= budget.max_retained_report_bytes() {
                    self.budget_refusals.push(refusal);
                    tighten_vec(&mut self.budget_refusals);
                    self.budget_refusals.sort();
                }
            }
        }
        self.diagnostics.sort_by(compare_policy_diagnostics);
        merge_duplicate_policy_diagnostics(&mut self.diagnostics);
        tighten_vec(&mut self.diagnostics);
        self.refresh_retained_bytes();
    }

    #[doc(hidden)]
    pub fn replace_incomplete_reason(
        &mut self,
        from: PolicyIncompleteReason,
        to: PolicyIncompleteReason,
    ) -> Result<(), CompletionReasonError> {
        let PolicyRunCompletion::Inconclusive {
            reasons, gap_sites, ..
        } = &mut self.completion
        else {
            return Ok(());
        };
        for reason in reasons.iter_mut().filter(|reason| **reason == from) {
            *reason = to;
        }
        if let Some(sites) = gap_sites {
            sites.replace_reason(from, to);
        }
        normalize_nonempty(reasons)?;
        self.refresh_retained_bytes();
        Ok(())
    }

    #[doc(hidden)]
    pub fn validate_against_budget(&self, budget: &PolicyBudget) -> Result<(), PolicyRunError> {
        if self.findings.len() > budget.max_findings() {
            return Err(PolicyRunError::TooManyFindings {
                max: budget.max_findings(),
            });
        }
        if self.diagnostics.len() > budget.max_diagnostics() {
            return Err(PolicyRunError::TooManyDiagnostics {
                max: budget.max_diagnostics(),
            });
        }
        if self.diagnostics_truncated
            && self.completion.is_reliable()
            && (self.diagnostic_entries_dropped
                || !self
                    .diagnostic_causes
                    .truncation_is_detail_only(&self.completion))
        {
            return Err(PolicyRunError::CompletionDoesNotReflectDiagnostics);
        }
        validate_obligation_retention(
            &self.completion,
            &self.obligations,
            self.obligations_truncated,
            self.omitted_obligations_lower_bound,
            budget,
        )?;
        for finding in &self.findings {
            validate_finding_for_run(
                finding,
                &self.policy_id,
                self.policy_hash,
                self.analysis_type,
                budget,
            )?;
        }
        if self.retained_size() > budget.max_retained_report_bytes() {
            return Err(PolicyRunError::RetainedReportBytesExceeded {
                max: budget.max_retained_report_bytes(),
            });
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn mark_inconclusive(&mut self, reason: PolicyIncompleteReason) {
        self.completion.mark_inconclusive(reason);
        self.refresh_retained_bytes();
    }

    /// The run-level form of the one decision point: reflect the diagnostics
    /// this run has already truncated in its completion.
    #[doc(hidden)]
    pub fn reflect_truncated_diagnostics(&mut self) {
        let inventory = PolicyDiagnostics {
            causes: self.diagnostic_causes.clone(),
            entries_dropped: self.diagnostic_entries_dropped,
            ..PolicyDiagnostics::default()
        };
        self.completion.reflect_truncated_diagnostics(&inventory);
        self.refresh_retained_bytes();
    }

    /// Drop subject-verdict references to findings the run no longer holds,
    /// leaving those sites partial. Callers that rewrite a run's findings
    /// after its verdicts were attached call this once they are done; a
    /// partial list mid-rewrite would drop findings still to be restored.
    #[doc(hidden)]
    pub fn reconcile_subject_findings(
        &mut self,
        original_counts: &HashMap<PolicyFindingId, usize>,
        budget: &PolicyBudget,
    ) -> Result<(), PolicyRunError> {
        let Some(subjects) = &self.subjects else {
            return Ok(());
        };
        let mut candidate = subjects.clone();
        candidate.retain_findings(original_counts, &self.findings);
        let mut samples = GapSiteTransaction::default();
        if &candidate != subjects {
            samples.snapshot_run(std::slice::from_ref(self), 0);
            self.subjects = Some(candidate);
        }
        let result = self.fit_subjects_to_budget_candidate(budget, &mut samples);
        if result.is_err() {
            samples.rollback(std::slice::from_mut(self));
        }
        result
    }

    #[doc(hidden)]
    pub fn replace_findings(&mut self, mut findings: Vec<PolicyFinding>) {
        findings.sort_by(|left, right| left.report_order_key().cmp(&right.report_order_key()));
        tighten_vec(&mut findings);
        self.diagnostics
            .retain(|diagnostic| diagnostic.code() != &PolicyDiagnosticCode::DuplicateFindingId);
        if let Some(duplicates) = duplicate_finding_id_diagnostic(&self.policy_id, &findings) {
            self.diagnostic_causes.insert_with_execution_cause(
                duplicates.code(),
                duplicates.impact(),
                duplicates.execution_cause(),
            );
            self.diagnostics.push(duplicates);
            self.diagnostics.sort_by(compare_policy_diagnostics);
        }
        self.findings = findings;
        self.work
            .set_retained_findings(u64::try_from(self.findings.len()).unwrap_or(u64::MAX));
        self.refresh_retained_bytes();
    }

    #[doc(hidden)]
    pub fn add_retention_omitted_findings(&mut self, count: u64) {
        self.work.add_retention_omitted_findings(count);
        self.refresh_retained_bytes();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn add_omitted_findings(&mut self, count: u64) {
        self.work.add_omitted_findings(count);
        self.refresh_retained_bytes();
    }

    #[doc(hidden)]
    pub fn diagnostics_for_assembly(&self) -> PolicyDiagnostics {
        PolicyDiagnostics {
            entries: self.diagnostics.clone(),
            causes: self.diagnostic_causes.clone(),
            worst_omitted_diagnostic_severity: self.worst_omitted_diagnostic_severity,
            entries_dropped: self.diagnostic_entries_dropped,
            folded: self.diagnostics_folded,
        }
    }

    #[doc(hidden)]
    pub fn replace_diagnostics(
        &mut self,
        diagnostics: impl Into<PolicyDiagnostics>,
        truncated: bool,
    ) {
        let mut diagnostics = diagnostics.into();
        if truncated
            && !diagnostics
                .causes()
                .truncation_is_detail_only(&self.completion)
        {
            diagnostics.entries_dropped = true;
        }
        let PolicyDiagnostics {
            entries: mut diagnostics,
            causes,
            worst_omitted_diagnostic_severity,
            entries_dropped,
            folded,
        } = diagnostics;
        let replaced = self
            .diagnostics
            .iter()
            .filter(|old| !diagnostics.iter().any(|new| old.same_detail(new)))
            .map(PolicyDiagnostic::severity)
            .max();
        self.worst_omitted_diagnostic_severity = self
            .worst_omitted_diagnostic_severity
            .max(worst_omitted_diagnostic_severity)
            .max(replaced);
        self.diagnostic_entries_dropped |= entries_dropped;
        self.diagnostics_folded |= folded;
        self.diagnostic_causes.union(&causes);
        diagnostics.sort_by(compare_policy_diagnostics);
        merge_duplicate_policy_diagnostics(&mut diagnostics);
        tighten_vec(&mut diagnostics);
        for diagnostic in &diagnostics {
            for lane in diagnostic.budget_refusals() {
                if !self.budget_refusals.contains(lane) {
                    self.budget_refusals.push(lane.clone());
                }
            }
        }
        self.budget_refusals.sort();
        self.diagnostics = diagnostics;
        if truncated || self.worst_omitted_diagnostic_severity.is_some() {
            self.record_diagnostic_truncation();
        }
        self.refresh_retained_bytes();
    }

    #[doc(hidden)]
    pub fn set_retained_report_bytes(&mut self, retained_report_bytes: usize) {
        self.work
            .set_retained_report_bytes(u64::try_from(retained_report_bytes).unwrap_or(u64::MAX));
    }

    fn refresh_retained_bytes(&mut self) {
        self.certify_retention_causes();
        debug_assert!(
            self.diagnostics
                .iter()
                .all(|diagnostic| self.diagnostic_causes.contains(diagnostic)),
            "retained diagnostic missing from its producer cause set"
        );
        self.set_retained_report_bytes(self.retained_size());
    }
}

impl RetainedSize for PolicyRun {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.subjects.as_ref().map_or(0, retained_extra))
            .saturating_add(retained_extra(&self.policy_id))
            .saturating_add(retained_extra(&self.completion))
            .saturating_add(retained_extra(&self.findings))
            .saturating_add(retained_extra(&self.diagnostics))
            .saturating_add(retained_extra(&self.diagnostic_causes))
            .saturating_add(retained_extra(&self.budget_refusals))
            .saturating_add(retained_extra(&self.obligations))
            .saturating_add(retained_extra(&self.work))
            .saturating_add(retained_extra(&self.authored_arm_closures))
            .saturating_add(self.scope.as_ref().map_or(0, retained_extra))
    }
}

/// The rule that makes a false green unrepresentable: a run that lists a
/// blocked verdict cannot also claim a reliable one.
///
/// `Inconclusive` and nothing weaker is required. Every obligation folds its
/// typed reasons into the run's completion upstream, so an obligation on a
/// `Complete` or `ProvenSubset` run would mean that fold was skipped. The
/// stricter-than-`is_reliable` test also keeps obligations off a `Failed` or
/// `Unsupported` run, which published no verdict to block.
fn validate_obligation_retention(
    completion: &PolicyRunCompletion,
    obligations: &[PolicyObligation],
    obligations_truncated: bool,
    omitted_obligations_lower_bound: u64,
    budget: &PolicyBudget,
) -> Result<(), PolicyRunError> {
    validate_truncation_pair(
        "obligations",
        obligations_truncated,
        omitted_obligations_lower_bound,
    )
    .map_err(|_| PolicyRunError::InconsistentObligationTruncation)?;
    if obligations.len() > budget.max_obligations_per_run() {
        return Err(PolicyRunError::TooManyObligations {
            max: budget.max_obligations_per_run(),
        });
    }
    if (!obligations.is_empty() || obligations_truncated)
        && !matches!(completion, PolicyRunCompletion::Inconclusive { .. })
    {
        return Err(PolicyRunError::ObligationsRequireInconclusiveRun);
    }
    Ok(())
}

/// The advisory for findings of one run that share an id, or `None` when every
/// id in `findings` is distinct. `findings` may be in any order.
///
/// A collision is a defect in a finding anchor, not in the analyzed code, so
/// it never aborts the run or drops a finding: both findings are kept and this
/// names the rule, the id and every colliding anchor (#12029).
#[doc(hidden)]
pub fn duplicate_finding_id_diagnostic(
    policy_id: &PolicyId,
    findings: &[PolicyFinding],
) -> Option<PolicyDiagnostic> {
    let mut by_id = findings.iter().collect::<Vec<_>>();
    by_id.sort_by_key(|finding| finding.id());
    let mut collisions = Vec::new();
    for group in by_id.chunk_by(|left, right| left.id() == right.id()) {
        if group.len() < 2 {
            continue;
        }
        let anchors = group
            .iter()
            .map(|finding| match finding.evidence() {
                PolicyFindingEvidence::Match { evidence } => format!("{:?}", evidence.anchor()),
                PolicyFindingEvidence::Taint { evidence } => format!("{:?}", evidence.anchor()),
                PolicyFindingEvidence::Flow { evidence } => format!("{:?}", evidence.anchor()),
                PolicyFindingEvidence::Typestate { evidence } => {
                    format!("{:?}", evidence.anchor())
                }
                PolicyFindingEvidence::Assertion { evidence } => {
                    format!("{:?}", evidence.anchor())
                }
            })
            .collect::<Vec<_>>();
        collisions.push(format!(
            "{} from anchors [{}]",
            group[0].id(),
            anchors.join(", ")
        ));
    }
    (!collisions.is_empty()).then(|| {
        PolicyDiagnostic::new_bounded(
            PolicyDiagnosticCode::DuplicateFindingId,
            PolicyDiagnosticSeverity::Warning,
            PolicyDiagnosticImpact::Advisory,
            brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "policy {policy_id} gave more than one finding the same id; all are kept: {}",
                    collisions.join("; ")
                ),
                format_args!(
                    "policy {policy_id} gave more than one finding the same id; all are kept"
                ),
                collisions.iter(),
            )
            .into_string(),
        )
    })
}

#[doc(hidden)]
pub fn completion_allows_diagnostic(
    completion: &PolicyRunCompletion,
    diagnostic: &PolicyDiagnostic,
) -> bool {
    (matches!(completion, PolicyRunCompletion::Failed { .. })
        && diagnostic.impact() == PolicyDiagnosticImpact::RunIncomplete
        && (matches!(
            diagnostic.code(),
            PolicyDiagnosticCode::InternalError { .. }
        ) || matches!(completion, PolicyRunCompletion::Failed { reasons }
                if reasons.contains(&PolicyFailureReason::EndpointRoleUnresolved))))
        || completion_allows_diagnostic_impact(completion, diagnostic.impact())
}

#[doc(hidden)]
pub fn completion_allows_diagnostic_impact(
    completion: &PolicyRunCompletion,
    impact: PolicyDiagnosticImpact,
) -> bool {
    match impact {
        PolicyDiagnosticImpact::Advisory | PolicyDiagnosticImpact::FindingPartial => true,
        PolicyDiagnosticImpact::DeclaredNonExhaustive => {
            matches!(
                completion,
                PolicyRunCompletion::ProvenSubset { .. } | PolicyRunCompletion::Inconclusive { .. }
            )
        }
        PolicyDiagnosticImpact::RunIncomplete => {
            matches!(completion, PolicyRunCompletion::Inconclusive { .. })
        }
        PolicyDiagnosticImpact::RunUnsupported => {
            matches!(completion, PolicyRunCompletion::Unsupported { .. })
        }
        PolicyDiagnosticImpact::RunFailed => {
            matches!(completion, PolicyRunCompletion::Failed { .. })
        }
    }
}

fn completion_has_incomplete_reason(
    completion: &PolicyRunCompletion,
    reason: PolicyIncompleteReason,
) -> bool {
    matches!(completion, PolicyRunCompletion::Inconclusive { reasons, .. } if reasons.contains(&reason))
}
