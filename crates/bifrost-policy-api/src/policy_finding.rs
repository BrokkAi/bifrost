//! Validated policy findings and their bounded storage.

use crate::{
    BoundedWitness, ClassificationProvenance, CvssAssessmentSet, EvidenceRef, FindingCertainty,
    FindingClassification, FindingCompleteness, FindingIdentityStability, FindingIncompleteReason,
    FindingSeverity, MatchResultDomain, ModelAttribution, OrganizationalRiskAssessment,
    PolicyAnalysisType, PolicyBudget, PolicyFindingBaseline, PolicyFindingDiff, PolicyFindingError,
    PolicyFindingEvidence, PolicyFindingId, PolicyFindingIdExt, PolicyFindingScope,
    PolicyFindingSuppression, PolicyId, PolicySemanticHash, PolicySourceLocation, ProofMetadata,
    ProofState, RelatedPolicyLocation, ReportValueError, RetainedSize, VulnerabilityIdentity,
    WitnessId, ensure_truncation_consistency, retained_extra, tighten_string, tighten_vec,
    validate_report_prose,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::mem::size_of;

fn serialize_related_omissions<S: serde::Serializer>(
    omitted: &brokk_bifrost_core::omission::OmissionCount,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap as _;
    let mut fields = serializer.serialize_map(Some(3))?;
    fields.serialize_entry("related_truncated", &!omitted.is_empty())?;
    fields.serialize_entry("omitted_related_locations_lower_bound", &omitted.count())?;
    fields.serialize_entry("omitted_related_locations_exactness", &omitted.exactness())?;
    fields.end()
}

/// One normalized finding in the canonical policy report model.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PolicyFinding {
    #[serde(skip_serializing_if = "crate::ValueTypeBarrierNotes::is_empty")]
    value_type_barrier_notes: crate::ValueTypeBarrierNotes,
    id: PolicyFindingId,
    identity_stability: FindingIdentityStability,
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    severity: FindingSeverity,
    message: String,
    classification: FindingClassification,
    certainty: FindingCertainty,
    completeness: FindingCompleteness,
    primary: PolicySourceLocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    evaluation_location: Option<PolicySourceLocation>,
    related: Vec<RelatedPolicyLocation>,
    #[serde(flatten, serialize_with = "serialize_related_omissions")]
    related_omissions: brokk_bifrost_core::omission::OmissionCount,
    evidence: PolicyFindingEvidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    model_attribution: Option<ModelAttribution>,
    evidence_refs_truncated: bool,
    omitted_evidence_refs_lower_bound: u64,
    cvss: Option<CvssAssessmentSet>,
    organizational_risk: Option<OrganizationalRiskAssessment>,
    proof: ProofMetadata,
    witnesses: Vec<BoundedWitness>,
    witnesses_truncated: bool,
    omitted_witnesses_lower_bound: u64,
    #[serde(skip_serializing_if = "crate::TaintDisplayPathCache::is_empty")]
    display_path: crate::TaintDisplayPathCache,
    suppression: Option<PolicyFindingSuppression>,
    #[serde(skip_serializing_if = "Option::is_none")]
    inline_suppression: Option<crate::PolicyFindingInlineSuppression>,
    scope: Option<PolicyFindingScope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diff: Option<PolicyFindingDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline: Option<PolicyFindingBaseline>,
}

impl PolicyFinding {
    /// Release optional presentation detail without changing finding identity.
    #[doc(hidden)]
    pub fn omit_optional_detail(&mut self) -> bool {
        let mut changed =
            !self.related.is_empty() || !self.witnesses.is_empty() || !self.display_path.is_empty();
        let before_refs = distinct_evidence_ref_count(
            &self.classification,
            &self.related,
            &self.evidence,
            self.cvss.as_ref(),
            self.organizational_risk.as_ref(),
            &self.proof,
            &self.witnesses,
        );
        changed |= self.value_type_barrier_notes.omit_optional_detail();
        let related = self.related.len() as u64;
        self.related_omissions = self
            .related_omissions
            .combined(brokk_bifrost_core::omission::OmissionCount::exact(related));
        self.related = Vec::new();
        let witnesses = self.witnesses.len() as u64;
        self.witnesses_truncated |= witnesses > 0;
        self.omitted_witnesses_lower_bound =
            self.omitted_witnesses_lower_bound.saturating_add(witnesses);
        self.witnesses = Vec::new();
        self.display_path = Default::default();
        if let Some(attribution) = &mut self.model_attribution {
            let minimal = attribution.without_detail();
            changed |= *attribution != minimal;
            *attribution = minimal;
        }
        match &mut self.evidence {
            PolicyFindingEvidence::Match { evidence } => {
                changed |= evidence.omit_optional_detail();
            }
            PolicyFindingEvidence::Taint { evidence } => {
                changed |= evidence.omit_optional_detail();
            }
            PolicyFindingEvidence::Flow { evidence } => {
                changed |= evidence.omit_optional_detail();
            }
            PolicyFindingEvidence::Typestate { evidence } => {
                changed |= evidence.omit_optional_detail();
            }
            PolicyFindingEvidence::Assertion { evidence } => {
                changed |= evidence.omit_optional_detail();
            }
        }
        if let Some(cvss) = &mut self.cvss {
            changed |= cvss.omit_optional_detail();
        }
        let after_refs = distinct_evidence_ref_count(
            &self.classification,
            &self.related,
            &self.evidence,
            self.cvss.as_ref(),
            self.organizational_risk.as_ref(),
            &self.proof,
            &self.witnesses,
        );
        let removed_refs = before_refs.saturating_sub(after_refs) as u64;
        self.evidence_refs_truncated |= removed_refs > 0;
        self.omitted_evidence_refs_lower_bound = self
            .omitted_evidence_refs_lower_bound
            .saturating_add(removed_refs);
        // Preserve every existing reason, adding those required by omissions.
        while let Err(PolicyFindingError::MissingCompletenessReason { reason }) =
            validate_required_completeness_reasons(
                &self.completeness,
                &self.evidence,
                &self.related,
                !self.related_omissions.is_empty(),
                self.evidence_refs_truncated,
                &self.proof,
                &self.witnesses,
                self.witnesses_truncated,
                self.cvss.as_ref(),
            )
        {
            let mut reasons = self.completeness.reasons().to_vec();
            reasons.push(reason);
            reasons.sort();
            reasons.dedup();
            self.completeness = FindingCompleteness::Partial { reasons };
        }
        changed
    }

    /// Trusted producers may shed optional detail before applying the request
    /// budget. Readers continue using the strict constructor below.
    /// Shape validation precedes budget admission, so oversized optional detail
    /// can be removed without relaxing the final request limits.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn try_new_shedding_detail(
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        severity: FindingSeverity,
        message: String,
        classification: FindingClassification,
        certainty: FindingCertainty,
        completeness: FindingCompleteness,
        primary: PolicySourceLocation,
        related: Vec<RelatedPolicyLocation>,
        related_truncated: bool,
        omitted_related_locations_lower_bound: u64,
        evidence: PolicyFindingEvidence,
        evidence_refs_truncated: bool,
        omitted_evidence_refs_lower_bound: u64,
        cvss: Option<CvssAssessmentSet>,
        organizational_risk: Option<OrganizationalRiskAssessment>,
        proof: ProofMetadata,
        witnesses: Vec<BoundedWitness>,
        witnesses_truncated: bool,
        omitted_witnesses_lower_bound: u64,
        budget: &PolicyBudget,
    ) -> Result<(Self, bool), PolicyFindingError> {
        let mut finding = Self::try_new_shape(
            policy_id,
            policy_hash,
            severity,
            message,
            classification,
            certainty,
            completeness,
            primary,
            related,
            related_truncated,
            omitted_related_locations_lower_bound,
            evidence,
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            proof,
            witnesses,
            witnesses_truncated,
            omitted_witnesses_lower_bound,
        )?;
        let mut detail_omitted = false;
        if let Err(error) = finding.validate_against_budget(budget) {
            if !error.is_budget_limit_exceeded() {
                return Err(error);
            }
            detail_omitted = finding.omit_optional_detail();
            finding.validate_against_budget(budget)?;
        }
        Ok((finding, detail_omitted))
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn try_new(
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        severity: FindingSeverity,
        message: String,
        classification: FindingClassification,
        certainty: FindingCertainty,
        completeness: FindingCompleteness,
        primary: PolicySourceLocation,
        related: Vec<RelatedPolicyLocation>,
        related_truncated: bool,
        omitted_related_locations_lower_bound: u64,
        evidence: PolicyFindingEvidence,
        evidence_refs_truncated: bool,
        omitted_evidence_refs_lower_bound: u64,
        cvss: Option<CvssAssessmentSet>,
        organizational_risk: Option<OrganizationalRiskAssessment>,
        proof: ProofMetadata,
        witnesses: Vec<BoundedWitness>,
        witnesses_truncated: bool,
        omitted_witnesses_lower_bound: u64,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyFindingError> {
        let finding = Self::try_new_shape(
            policy_id,
            policy_hash,
            severity,
            message,
            classification,
            certainty,
            completeness,
            primary,
            related,
            related_truncated,
            omitted_related_locations_lower_bound,
            evidence,
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            proof,
            witnesses,
            witnesses_truncated,
            omitted_witnesses_lower_bound,
        )?;
        finding.validate_against_budget(budget)?;
        Ok(finding)
    }

    #[allow(clippy::too_many_arguments)]
    fn try_new_shape(
        policy_id: PolicyId,
        policy_hash: PolicySemanticHash,
        severity: FindingSeverity,
        mut message: String,
        classification: FindingClassification,
        certainty: FindingCertainty,
        completeness: FindingCompleteness,
        primary: PolicySourceLocation,
        mut related: Vec<RelatedPolicyLocation>,
        related_truncated: bool,
        omitted_related_locations_lower_bound: u64,
        evidence: PolicyFindingEvidence,
        evidence_refs_truncated: bool,
        omitted_evidence_refs_lower_bound: u64,
        cvss: Option<CvssAssessmentSet>,
        organizational_risk: Option<OrganizationalRiskAssessment>,
        proof: ProofMetadata,
        mut witnesses: Vec<BoundedWitness>,
        witnesses_truncated: bool,
        omitted_witnesses_lower_bound: u64,
    ) -> Result<Self, PolicyFindingError> {
        if message.is_empty() {
            return Err(PolicyFindingError::EmptyMessage);
        }
        validate_report_prose(&message)?;
        tighten_string(&mut message);
        validate_truncation_pair(
            "related_locations",
            related_truncated,
            omitted_related_locations_lower_bound,
        )?;
        validate_truncation_pair(
            "evidence_refs",
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
        )?;
        validate_truncation_pair(
            "witnesses",
            witnesses_truncated,
            omitted_witnesses_lower_bound,
        )?;

        related.sort();
        related.dedup();
        tighten_vec(&mut related);

        witnesses.sort_by(|left, right| left.id().cmp(right.id()));
        if witnesses
            .windows(2)
            .any(|pair| pair[0].id() == pair[1].id())
        {
            return Err(PolicyFindingError::DuplicateWitnessId);
        }
        tighten_vec(&mut witnesses);

        let analysis_type = evidence.analysis_type();
        let identity_stability = evidence.identity_stability();
        validate_primary_evidence_shape(&primary, &evidence)?;
        validate_required_completeness_reasons(
            &completeness,
            &evidence,
            &related,
            related_truncated,
            evidence_refs_truncated,
            &proof,
            &witnesses,
            witnesses_truncated,
            cvss.as_ref(),
        )?;
        certainty.validate()?;
        completeness.validate()?;

        let id = match &evidence {
            PolicyFindingEvidence::Match { evidence } => {
                PolicyFindingId::from_match_anchor(&policy_id, evidence.anchor())
            }
            PolicyFindingEvidence::Taint { evidence } => {
                PolicyFindingId::from_taint_anchor(&policy_id, evidence.anchor())
            }
            // A flow finding's identity is the same anchor digest: the anchor
            // states the exact origin/observation meeting, and the policy id --
            // which is in the digest -- already separates a flow policy from a
            // taint policy.
            PolicyFindingEvidence::Flow { evidence } => {
                PolicyFindingId::from_taint_anchor(&policy_id, evidence.anchor())
            }
            PolicyFindingEvidence::Typestate { evidence } => {
                PolicyFindingId::from_typestate_anchor(&policy_id, evidence.anchor())
            }
            PolicyFindingEvidence::Assertion { evidence } => {
                PolicyFindingId::from_assertion_anchor(&policy_id, evidence.anchor())
            }
        };
        let finding = Self {
            value_type_barrier_notes: Default::default(),
            id,
            identity_stability,
            policy_id,
            policy_hash,
            analysis_type,
            severity,
            message,
            classification,
            certainty,
            completeness,
            primary,
            related,
            related_omissions: if omitted_related_locations_lower_bound == 0 {
                brokk_bifrost_core::omission::OmissionCount::exact(0)
            } else {
                brokk_bifrost_core::omission::OmissionCount::lower_bound(
                    omitted_related_locations_lower_bound,
                )
            },
            evidence,
            model_attribution: None,
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
            cvss,
            organizational_risk,
            proof,
            witnesses,
            witnesses_truncated,
            omitted_witnesses_lower_bound,
            display_path: crate::TaintDisplayPathCache::default(),
            suppression: None,
            inline_suppression: None,
            evaluation_location: None,
            scope: None,
            diff: None,
            baseline: None,
        };
        validate_retained_witness_references(
            &finding.evidence,
            finding.cvss.as_ref(),
            &finding.witnesses,
        )?;
        validate_cvss_finding_join_optional(finding.cvss.as_ref(), &finding.evidence)?;
        Ok(finding)
    }

    pub fn value_type_barrier_notes(&self) -> &crate::ValueTypeBarrierNotes {
        &self.value_type_barrier_notes
    }

    #[doc(hidden)]
    pub fn with_value_type_barrier_notes(
        mut self,
        notes: crate::ValueTypeBarrierNotes,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyFindingError> {
        notes.validate()?;
        self.value_type_barrier_notes = notes;
        self.validate_against_budget(budget)?;
        Ok(self)
    }

    #[doc(hidden)]
    pub fn with_model_attribution(
        mut self,
        attribution: Option<ModelAttribution>,
        budget: &PolicyBudget,
    ) -> Result<Self, PolicyFindingError> {
        if let Some(value) = &attribution {
            value
                .validate()
                .map_err(PolicyFindingError::InvalidModelAttribution)?;
        }
        self.model_attribution = attribution;
        self.validate_against_budget(budget)?;
        Ok(self)
    }

    /// Attach attribution, shedding contributor detail before failing. The
    /// approximate marker is never dropped for want of room.
    #[doc(hidden)]
    pub fn with_model_attribution_shedding_detail(
        self,
        attribution: Option<ModelAttribution>,
        budget: &PolicyBudget,
    ) -> Result<(Self, bool), PolicyFindingError> {
        match self
            .clone()
            .with_model_attribution(attribution.clone(), budget)
        {
            Err(error) if error.is_budget_limit_exceeded() && attribution.is_some() => {
                let omitted = attribution
                    .as_ref()
                    .is_some_and(|value| !value.contributors.is_empty());
                self.with_model_attribution(attribution.map(|value| value.without_detail()), budget)
                    .map(|finding| (finding, omitted))
            }
            result => result.map(|finding| (finding, false)),
        }
    }

    pub const fn model_attribution(&self) -> Option<&ModelAttribution> {
        self.model_attribution.as_ref()
    }

    // All report renderers consume this canonical order. Semantic IDs can hash
    // adapter-derived AST identities; source coordinates keep unrelated lever
    // rotations from shuffling findings at distinct locations (#12026).
    #[doc(hidden)]
    pub fn report_order_key(&self) -> (&str, Option<(u64, u64)>, &str, PolicyFindingId) {
        (
            self.primary.path(),
            self.primary
                .region()
                .map(|region| (region.start_line(), region.start_column())),
            self.policy_id.as_str(),
            self.id,
        )
    }

    pub const fn id(&self) -> PolicyFindingId {
        self.id
    }
    pub const fn identity_stability(&self) -> FindingIdentityStability {
        self.identity_stability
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
    pub const fn severity(&self) -> FindingSeverity {
        self.severity
    }
    pub fn message(&self) -> &str {
        &self.message
    }
    pub const fn classification(&self) -> &FindingClassification {
        &self.classification
    }
    #[doc(hidden)]
    pub fn declare_possible(&mut self, reason: &str) {
        self.certainty.declare_possible(reason);
    }

    pub const fn certainty(&self) -> &FindingCertainty {
        &self.certainty
    }
    pub const fn completeness(&self) -> &FindingCompleteness {
        &self.completeness
    }
    /// The evaluation point when the rendered evidence has a different location.
    /// Absent means equal to primary, including when replaying older reports.
    pub const fn evaluation_location(&self) -> Option<&PolicySourceLocation> {
        self.evaluation_location.as_ref()
    }

    #[doc(hidden)]
    pub fn with_evaluation_location(mut self, location: Option<PolicySourceLocation>) -> Self {
        self.evaluation_location = location.filter(|location| location != &self.primary);
        self
    }

    pub const fn primary(&self) -> &PolicySourceLocation {
        &self.primary
    }
    pub fn related(&self) -> &[RelatedPolicyLocation] {
        &self.related
    }
    pub const fn related_truncated(&self) -> bool {
        !self.related_omissions.is_empty()
    }
    pub const fn omitted_related_locations_lower_bound(&self) -> u64 {
        self.related_omissions.count()
    }
    pub const fn related_locations_omitted(&self) -> brokk_bifrost_core::omission::OmissionCount {
        self.related_omissions
    }

    /// Refine the count guarantee without changing truncation or identity.
    #[doc(hidden)]
    pub fn with_related_locations_omitted(
        mut self,
        omitted: brokk_bifrost_core::omission::OmissionCount,
    ) -> Self {
        assert_eq!(
            self.related_omissions.count(),
            omitted.count(),
            "omission refinement keeps the validated count"
        );
        self.related_omissions = omitted;
        self
    }
    pub const fn evidence(&self) -> &PolicyFindingEvidence {
        &self.evidence
    }
    pub const fn evidence_refs_truncated(&self) -> bool {
        self.evidence_refs_truncated
    }
    pub const fn omitted_evidence_refs_lower_bound(&self) -> u64 {
        self.omitted_evidence_refs_lower_bound
    }
    pub const fn cvss(&self) -> Option<&CvssAssessmentSet> {
        self.cvss.as_ref()
    }
    pub const fn organizational_risk(&self) -> Option<&OrganizationalRiskAssessment> {
        self.organizational_risk.as_ref()
    }
    pub const fn proof(&self) -> &ProofMetadata {
        &self.proof
    }
    pub fn witnesses(&self) -> &[BoundedWitness] {
        &self.witnesses
    }
    pub const fn witnesses_truncated(&self) -> bool {
        self.witnesses_truncated
    }
    pub const fn omitted_witnesses_lower_bound(&self) -> u64 {
        self.omitted_witnesses_lower_bound
    }
    #[doc(hidden)]
    pub fn display_path(&self) -> Option<&crate::TaintDisplayPath> {
        self.display_path.get()
    }
    #[doc(hidden)]
    pub fn attach_display_path(&mut self, display_path: Option<crate::TaintDisplayPath>) {
        self.display_path.attach(display_path);
    }
    pub const fn suppression(&self) -> Option<&PolicyFindingSuppression> {
        self.suppression.as_ref()
    }

    #[doc(hidden)]
    pub fn attach_suppression(
        &mut self,
        suppression: PolicyFindingSuppression,
    ) -> Result<(), PolicyFindingError> {
        if self.identity_stability != FindingIdentityStability::Strong {
            return Err(PolicyFindingError::SuppressionRequiresStrongIdentity);
        }
        if self.suppression.is_some() {
            return Err(PolicyFindingError::DuplicateSuppressionAttachment);
        }
        self.suppression = Some(suppression);
        Ok(())
    }

    #[doc(hidden)]
    pub fn clear_suppression(&mut self) {
        self.suppression = None;
    }

    /// The inline comment directive that accepted this finding, if any.
    pub const fn inline_suppression(&self) -> Option<&crate::PolicyFindingInlineSuppression> {
        self.inline_suppression.as_ref()
    }

    #[doc(hidden)]
    pub fn attach_inline_suppression(
        &mut self,
        inline_suppression: crate::PolicyFindingInlineSuppression,
    ) {
        assert!(
            !self.is_explicitly_accepted(),
            "an inline directive must not claim an accepted finding"
        );
        self.inline_suppression = Some(inline_suppression);
    }

    #[doc(hidden)]
    pub fn clear_inline_suppression(&mut self) {
        self.inline_suppression = None;
    }

    /// Whether a suppression record, an inline directive or a scope entry
    /// accepted this finding. The baseline claims only findings none of these
    /// claimed.
    pub fn is_explicitly_accepted(&self) -> bool {
        self.suppression.is_some() || self.inline_suppression.is_some() || self.scope.is_some()
    }

    /// Whether any acceptance decision, the baseline included, claims this
    /// finding, so it no longer counts as active.
    pub fn is_accepted(&self) -> bool {
        self.is_explicitly_accepted() || self.baseline.is_some()
    }

    pub const fn scope(&self) -> Option<&PolicyFindingScope> {
        self.scope.as_ref()
    }

    #[doc(hidden)]
    pub fn attach_scope(&mut self, scope: PolicyFindingScope) -> Result<(), PolicyFindingError> {
        if self.scope.is_some() {
            return Err(PolicyFindingError::DuplicateScopeAttachment);
        }
        self.scope = Some(scope);
        Ok(())
    }

    #[doc(hidden)]
    pub fn clear_scope(&mut self) {
        self.scope = None;
    }

    pub const fn diff(&self) -> Option<&PolicyFindingDiff> {
        self.diff.as_ref()
    }

    #[doc(hidden)]
    pub fn attach_diff(&mut self, diff: PolicyFindingDiff) -> Result<(), PolicyFindingError> {
        if self.diff.is_some() {
            return Err(PolicyFindingError::DuplicateDiffAttachment);
        }
        self.diff = Some(diff);
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn clear_diff(&mut self) {
        self.diff = None;
    }

    pub const fn baseline(&self) -> Option<&PolicyFindingBaseline> {
        self.baseline.as_ref()
    }

    #[doc(hidden)]
    pub fn attach_baseline(
        &mut self,
        baseline: PolicyFindingBaseline,
    ) -> Result<(), PolicyFindingError> {
        if self.identity_stability != FindingIdentityStability::Strong {
            return Err(PolicyFindingError::BaselineRequiresStrongIdentity);
        }
        if self.baseline.is_some() {
            return Err(PolicyFindingError::DuplicateBaselineAttachment);
        }
        self.baseline = Some(baseline);
        Ok(())
    }

    #[doc(hidden)]
    pub fn clear_baseline(&mut self) {
        self.baseline = None;
    }

    #[doc(hidden)]
    pub fn validate_against_budget(&self, budget: &PolicyBudget) -> Result<(), PolicyFindingError> {
        self.value_type_barrier_notes.validate()?;
        if self.suppression.is_some() && self.identity_stability != FindingIdentityStability::Strong
        {
            return Err(PolicyFindingError::SuppressionRequiresStrongIdentity);
        }
        if self.related.len() > budget.max_related_locations_per_finding() {
            return Err(ReportValueError::TooManyItems {
                field: "finding_related_locations",
                max_items: budget.max_related_locations_per_finding(),
            }
            .into());
        }
        if self.witnesses.len() > budget.max_witnesses_per_finding() {
            return Err(ReportValueError::TooManyItems {
                field: "finding_witnesses",
                max_items: budget.max_witnesses_per_finding(),
            }
            .into());
        }
        for witness in &self.witnesses {
            if witness.steps().len() > budget.max_witness_steps() {
                return Err(ReportValueError::TooManyItems {
                    field: "witness_steps",
                    max_items: budget.max_witness_steps(),
                }
                .into());
            }
            if usize::try_from(witness.retained_bytes()).unwrap_or(usize::MAX)
                > budget.max_witness_bytes()
            {
                return Err(ReportValueError::TooManyBytes {
                    field: "witness",
                    max_bytes: u64::try_from(budget.max_witness_bytes()).unwrap_or(u64::MAX),
                }
                .into());
            }
        }
        let scenario_cap = budget.max_projection_scenario_memberships();
        let evidence_scenarios = match &self.evidence {
            PolicyFindingEvidence::Match { .. } => 0,
            PolicyFindingEvidence::Taint { evidence } => evidence.source_scenarios().len(),
            PolicyFindingEvidence::Typestate { evidence } => evidence.scenario_ids().len(),
            PolicyFindingEvidence::Flow { .. } | PolicyFindingEvidence::Assertion { .. } => 0,
        };
        if evidence_scenarios > scenario_cap
            || self.cvss.as_ref().is_some_and(|cvss| {
                cvss.variants()
                    .iter()
                    .any(|variant| variant.source_scenarios().len() > scenario_cap)
            })
        {
            return Err(ReportValueError::TooManyItems {
                field: "finding_scenario_memberships",
                max_items: scenario_cap,
            }
            .into());
        }
        if self
            .cvss
            .as_ref()
            .is_some_and(|cvss| cvss.variants().len() > budget.max_cvss_variants_per_finding())
        {
            return Err(ReportValueError::TooManyItems {
                field: "cvss_variants",
                max_items: budget.max_cvss_variants_per_finding(),
            }
            .into());
        }
        if self.cvss.as_ref().is_some_and(|cvss| {
            cvss.evidence_record_count() > budget.max_cvss_evidence_records_per_finding()
        }) {
            return Err(ReportValueError::TooManyItems {
                field: "cvss_evidence_records",
                max_items: budget.max_cvss_evidence_records_per_finding(),
            }
            .into());
        }
        let evidence_ref_count = distinct_evidence_ref_count(
            &self.classification,
            &self.related,
            &self.evidence,
            self.cvss.as_ref(),
            self.organizational_risk.as_ref(),
            &self.proof,
            &self.witnesses,
        );
        if evidence_ref_count > budget.max_evidence_refs_per_finding() {
            return Err(ReportValueError::TooManyItems {
                field: "finding_evidence_refs",
                max_items: budget.max_evidence_refs_per_finding(),
            }
            .into());
        }
        let evidence_bytes = self
            .evidence
            .retained_size()
            .saturating_add(
                self.model_attribution
                    .as_ref()
                    .map_or(0, RetainedSize::retained_size),
            )
            .saturating_add(self.classification.retained_size())
            .saturating_add(self.proof.retained_size())
            .saturating_add(self.cvss.as_ref().map_or(0, RetainedSize::retained_size))
            .saturating_add(
                self.organizational_risk
                    .as_ref()
                    .map_or(0, RetainedSize::retained_size),
            );
        if evidence_bytes > budget.max_evidence_bytes_per_finding() {
            return Err(ReportValueError::TooManyBytes {
                field: "finding_evidence",
                max_bytes: u64::try_from(budget.max_evidence_bytes_per_finding())
                    .unwrap_or(u64::MAX),
            }
            .into());
        }
        validate_cvss_finding_join_optional(self.cvss.as_ref(), &self.evidence)?;
        validate_retained_witness_references(&self.evidence, self.cvss.as_ref(), &self.witnesses)?;
        Ok(())
    }
}

impl RetainedSize for PolicyFinding {
    fn retained_size(&self) -> usize {
        // The optional display path is a non-canonical presentation cache. Do
        // not let it change canonical report-retention decisions.
        size_of::<Self>()
            .saturating_sub(size_of::<crate::TaintDisplayPathCache>())
            .saturating_sub(size_of::<Option<ModelAttribution>>())
            .saturating_add(retained_extra(&self.value_type_barrier_notes))
            .saturating_add(retained_extra(&self.policy_id))
            .saturating_add(self.message.capacity())
            .saturating_add(retained_extra(&self.classification))
            .saturating_add(retained_extra(&self.certainty))
            .saturating_add(retained_extra(&self.completeness))
            .saturating_add(retained_extra(&self.primary))
            .saturating_add(retained_extra(&self.related))
            .saturating_add(retained_extra(&self.evidence))
            .saturating_add(
                self.model_attribution
                    .as_ref()
                    .map_or(0, RetainedSize::retained_size),
            )
            .saturating_add(retained_extra(&self.cvss))
            .saturating_add(retained_extra(&self.organizational_risk))
            .saturating_add(retained_extra(&self.proof))
            .saturating_add(retained_extra(&self.witnesses))
            .saturating_add(retained_extra(&self.suppression))
            .saturating_add(retained_extra(&self.inline_suppression))
            .saturating_add(retained_extra(&self.evaluation_location))
            .saturating_add(retained_extra(&self.scope))
            .saturating_add(retained_extra(&self.diff))
            .saturating_add(retained_extra(&self.baseline))
    }
}

#[doc(hidden)]
pub fn validate_truncation_pair(
    field: &'static str,
    truncated: bool,
    omitted_lower_bound: u64,
) -> Result<(), ReportValueError> {
    ensure_truncation_consistency(
        truncated,
        omitted_lower_bound,
        ReportValueError::InconsistentTruncation { field },
    )
}

fn validate_primary_evidence_shape(
    primary: &PolicySourceLocation,
    evidence: &PolicyFindingEvidence,
) -> Result<(), PolicyFindingError> {
    let expected_path = match evidence {
        PolicyFindingEvidence::Match { evidence } => Some(evidence.anchor().path().as_str()),
        PolicyFindingEvidence::Taint { evidence } => evidence
            .anchor()
            .strong_fields()
            .map(|anchor| anchor.sink_identity().path().as_str()),
        PolicyFindingEvidence::Flow { evidence } => evidence
            .anchor()
            .strong_fields()
            .map(|anchor| anchor.sink_identity().path().as_str()),
        PolicyFindingEvidence::Typestate { evidence } => evidence
            .anchor()
            .strong_fields()
            .map(|anchor| anchor.violation_site_identity().path().as_str())
            .or_else(|| evidence.violation_site().map(|site| site.path().as_str())),
        PolicyFindingEvidence::Assertion { evidence } => Some(evidence.anchor().path().as_str()),
    };
    if expected_path.is_some_and(|path| path != primary.path()) {
        return Err(PolicyFindingError::PrimaryEvidencePathMismatch);
    }
    let artifact_expected = matches!(
        evidence,
        PolicyFindingEvidence::Match { evidence }
            if evidence.result_domain() == MatchResultDomain::File
    );
    if primary.is_artifact_only() != artifact_expected {
        return Err(PolicyFindingError::PrimaryLocationDomainMismatch);
    }
    if let PolicyFindingEvidence::Match { evidence } = evidence
        && let Some((_, _, Some(terminal_location))) = evidence.terminal().terminal_shape()
        && terminal_location != primary
    {
        return Err(PolicyFindingError::PrimaryTerminalLocationMismatch);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_required_completeness_reasons(
    completeness: &FindingCompleteness,
    evidence: &PolicyFindingEvidence,
    _related: &[RelatedPolicyLocation],
    related_truncated: bool,
    evidence_refs_truncated: bool,
    proof: &ProofMetadata,
    witnesses: &[BoundedWitness],
    witnesses_truncated: bool,
    cvss: Option<&CvssAssessmentSet>,
) -> Result<(), PolicyFindingError> {
    let mut required = Vec::new();
    if evidence.identity_stability() == FindingIdentityStability::Weak {
        required.push(FindingIncompleteReason::StableAnchorWeak);
    }
    if related_truncated {
        required.push(FindingIncompleteReason::RelatedLocationsTruncated);
    }
    if evidence_refs_truncated {
        required.push(FindingIncompleteReason::EvidenceTruncated);
    }
    if proof.state() != ProofState::Proven {
        required.push(FindingIncompleteReason::ProofPartial);
    }
    if witnesses_truncated
        || witnesses.iter().any(BoundedWitness::truncated)
        || cvss.is_some_and(CvssAssessmentSet::has_truncated_witness_refs)
    {
        required.push(FindingIncompleteReason::WitnessTruncated);
    }
    if cvss.is_some_and(CvssAssessmentSet::has_truncated_source_scenarios) {
        required.push(FindingIncompleteReason::SourceScenariosTruncated);
    }
    match evidence {
        PolicyFindingEvidence::Match { evidence } if evidence.provenance_truncated() => {
            required.push(FindingIncompleteReason::QueryProvenanceTruncated);
        }
        PolicyFindingEvidence::Taint { evidence } => {
            if evidence.origins_truncated() {
                required.push(FindingIncompleteReason::OriginsTruncated);
            }
            if evidence.source_scenarios_truncated() {
                required.push(FindingIncompleteReason::SourceScenariosTruncated);
            }
            if evidence.witness_refs_truncated() {
                required.push(FindingIncompleteReason::WitnessTruncated);
            }
        }
        PolicyFindingEvidence::Flow { evidence } => {
            if evidence.origins_truncated() {
                required.push(FindingIncompleteReason::OriginsTruncated);
            }
            if evidence.witness_refs_truncated() {
                required.push(FindingIncompleteReason::WitnessTruncated);
            }
        }
        PolicyFindingEvidence::Typestate { evidence } => {
            if evidence.scenarios_truncated() {
                required.push(FindingIncompleteReason::TypestateScenariosTruncated);
            }
            if evidence.witness_refs_truncated() {
                required.push(FindingIncompleteReason::WitnessTruncated);
            }
        }
        // An assertion finding's incompleteness lives in the run's diagnostics,
        // not in per-finding evidence: a violation is only ever assembled over a
        // complete joined row set.
        PolicyFindingEvidence::Match { .. } | PolicyFindingEvidence::Assertion { .. } => {}
    }
    required.sort();
    required.dedup();
    for reason in required {
        if !completeness.reasons().contains(&reason) {
            return Err(PolicyFindingError::MissingCompletenessReason { reason });
        }
    }
    Ok(())
}

fn append_witness_refs<'a>(evidence: &'a PolicyFindingEvidence, output: &mut Vec<&'a WitnessId>) {
    match evidence {
        PolicyFindingEvidence::Match { .. } | PolicyFindingEvidence::Assertion { .. } => {}
        PolicyFindingEvidence::Taint { evidence } => output.extend(evidence.witness_refs()),
        PolicyFindingEvidence::Flow { evidence } => output.extend(evidence.witness_refs()),
        PolicyFindingEvidence::Typestate { evidence } => output.extend(evidence.witness_refs()),
    }
}

fn validate_retained_witness_references(
    evidence: &PolicyFindingEvidence,
    cvss: Option<&CvssAssessmentSet>,
    witnesses: &[BoundedWitness],
) -> Result<(), PolicyFindingError> {
    let mut referenced_witnesses = Vec::new();
    append_witness_refs(evidence, &mut referenced_witnesses);
    if let Some(cvss) = cvss {
        cvss.append_witness_refs(&mut referenced_witnesses);
    }
    for referenced in referenced_witnesses {
        if witnesses
            .binary_search_by(|witness| witness.id().cmp(referenced))
            .is_err()
        {
            return Err(PolicyFindingError::DanglingWitnessReference {
                witness_id: referenced.clone(),
            });
        }
    }
    Ok(())
}

fn validate_cvss_finding_join_optional(
    cvss: Option<&CvssAssessmentSet>,
    evidence: &PolicyFindingEvidence,
) -> Result<(), PolicyFindingError> {
    if let Some(cvss) = cvss {
        validate_cvss_finding_join(cvss, evidence)?;
    }
    Ok(())
}

fn validate_cvss_finding_join(
    cvss: &CvssAssessmentSet,
    evidence: &PolicyFindingEvidence,
) -> Result<(), PolicyFindingError> {
    let vulnerability = VulnerabilityIdentity::from_bytes(match evidence {
        PolicyFindingEvidence::Match { evidence } => {
            crate::match_vulnerability_digest(evidence.anchor())
        }
        PolicyFindingEvidence::Taint { evidence } => {
            crate::taint_vulnerability_digest(evidence.anchor())
        }
        PolicyFindingEvidence::Flow { evidence } => {
            crate::taint_vulnerability_digest(evidence.anchor())
        }
        PolicyFindingEvidence::Typestate { evidence } => {
            crate::typestate_vulnerability_digest(evidence.anchor())
        }
        PolicyFindingEvidence::Assertion { evidence } => {
            crate::assertion_vulnerability_digest(evidence.anchor())
        }
    });
    let empty_scenario_hash = crate::empty_source_scenario_set_hash();
    for variant in cvss.variants() {
        if variant.vulnerability_identity() != vulnerability {
            return Err(PolicyFindingError::CvssVulnerabilityIdentityMismatch);
        }
        match evidence {
            PolicyFindingEvidence::Taint { evidence } => {
                if variant.source_scenario_set_hash() != evidence.source_scenario_set_hash()
                    || variant
                        .source_scenarios()
                        .iter()
                        .any(|scenario| !evidence.source_scenarios().contains(scenario))
                {
                    return Err(PolicyFindingError::CvssSourceScenarioJoinMismatch);
                }
            }
            PolicyFindingEvidence::Match { .. }
            | PolicyFindingEvidence::Typestate { .. }
            | PolicyFindingEvidence::Flow { .. }
            | PolicyFindingEvidence::Assertion { .. } => {
                if !variant.source_scenarios().is_empty()
                    || variant.source_scenarios_truncated()
                    || variant.omitted_source_scenarios_lower_bound() != 0
                    || variant.source_scenario_set_hash() != empty_scenario_hash
                {
                    return Err(PolicyFindingError::CvssSourceScenarioJoinMismatch);
                }
            }
        }
    }
    Ok(())
}

fn distinct_evidence_ref_count(
    classification: &FindingClassification,
    related: &[RelatedPolicyLocation],
    evidence: &PolicyFindingEvidence,
    cvss: Option<&CvssAssessmentSet>,
    organizational_risk: Option<&OrganizationalRiskAssessment>,
    proof: &ProofMetadata,
    witnesses: &[BoundedWitness],
) -> usize {
    let mut refs = Vec::new();
    if let Some(broad) = classification.broad() {
        append_classification_refs(broad.provenance(), &mut refs);
    }
    for refinement in classification.refinements() {
        append_classification_refs(refinement.provenance(), &mut refs);
    }
    for location in related {
        refs.extend(location.evidence_refs());
    }
    match evidence {
        PolicyFindingEvidence::Taint { evidence } => {
            for origin in evidence.origins() {
                refs.extend(origin.evidence_refs());
            }
        }
        PolicyFindingEvidence::Flow { evidence } => {
            for origin in evidence.origins() {
                refs.extend(origin.evidence_refs());
            }
        }
        PolicyFindingEvidence::Match { .. }
        | PolicyFindingEvidence::Typestate { .. }
        | PolicyFindingEvidence::Assertion { .. } => {}
    }
    if let Some(cvss) = cvss {
        cvss.append_evidence_refs(&mut refs);
    }
    if let Some(risk) = organizational_risk {
        refs.extend(risk.evidence_refs());
    }
    refs.extend(proof.evidence_refs());
    for witness in witnesses {
        for step in witness.steps() {
            refs.extend(step.evidence_refs());
        }
    }
    refs.sort();
    refs.dedup();
    refs.len()
}

fn append_classification_refs<'a>(
    provenance: &'a ClassificationProvenance,
    output: &mut Vec<&'a EvidenceRef>,
) {
    if let ClassificationProvenance::AnalysisEvidence { evidence_refs, .. } = provenance {
        output.extend(evidence_refs);
    }
}

#[doc(hidden)]
pub struct PolicyFindingSeed<'a> {
    budget: &'a PolicyBudget,
}

impl<'a> PolicyFindingSeed<'a> {
    #[doc(hidden)]
    pub const fn new(budget: &'a PolicyBudget) -> Self {
        Self { budget }
    }
}

impl<'de> de::DeserializeSeed<'de> for PolicyFindingSeed<'_> {
    type Value = PolicyFinding;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            value_type_barrier_notes: crate::ValueTypeBarrierNotes,
            id: PolicyFindingId,
            identity_stability: FindingIdentityStability,
            policy_id: PolicyId,
            policy_hash: PolicySemanticHash,
            analysis_type: PolicyAnalysisType,
            severity: FindingSeverity,
            message: String,
            classification: FindingClassification,
            certainty: FindingCertainty,
            completeness: FindingCompleteness,
            primary: PolicySourceLocation,
            #[serde(default)]
            evaluation_location: Option<PolicySourceLocation>,
            related: Vec<RelatedPolicyLocation>,
            related_truncated: bool,
            omitted_related_locations_lower_bound: u64,
            #[serde(default)]
            omitted_related_locations_exactness:
                Option<brokk_bifrost_core::omission::OmissionExactness>,
            evidence: PolicyFindingEvidence,
            #[serde(default)]
            model_attribution: Option<ModelAttribution>,
            evidence_refs_truncated: bool,
            omitted_evidence_refs_lower_bound: u64,
            cvss: Option<de::IgnoredAny>,
            organizational_risk: Option<de::IgnoredAny>,
            proof: ProofMetadata,
            witnesses: Vec<BoundedWitness>,
            witnesses_truncated: bool,
            omitted_witnesses_lower_bound: u64,
            #[serde(default)]
            display_path: Option<de::IgnoredAny>,
            suppression: Option<de::IgnoredAny>,
            scope: Option<de::IgnoredAny>,
            #[serde(default)]
            diff: Option<de::IgnoredAny>,
            #[serde(default)]
            baseline: Option<de::IgnoredAny>,
        }

        let wire = Wire::deserialize(deserializer)?;
        for (field, present) in [
            ("cvss", wire.cvss.is_some()),
            ("organizational_risk", wire.organizational_risk.is_some()),
            ("display_path", wire.display_path.is_some()),
            ("suppression", wire.suppression.is_some()),
            ("scope", wire.scope.is_some()),
            ("diff", wire.diff.is_some()),
            ("baseline", wire.baseline.is_some()),
        ] {
            if present {
                return Err(de::Error::custom(format!(
                    "a stored finding carries `{field}`, which is attached to a finding after the \
                     evaluation that produced it and is never part of what an evaluation unit \
                     published"
                )));
            }
        }

        let related_omissions = match wire.omitted_related_locations_exactness {
            Some(brokk_bifrost_core::omission::OmissionExactness::Exact) => {
                brokk_bifrost_core::omission::OmissionCount::exact(
                    wire.omitted_related_locations_lower_bound,
                )
            }
            Some(brokk_bifrost_core::omission::OmissionExactness::LowerBound) => {
                brokk_bifrost_core::omission::OmissionCount::lower_bound(
                    wire.omitted_related_locations_lower_bound,
                )
            }
            None if wire.omitted_related_locations_lower_bound == 0 => {
                brokk_bifrost_core::omission::OmissionCount::exact(0)
            }
            None => brokk_bifrost_core::omission::OmissionCount::lower_bound(
                wire.omitted_related_locations_lower_bound,
            ),
        };
        let finding = PolicyFinding::try_new(
            wire.policy_id,
            wire.policy_hash,
            wire.severity,
            wire.message,
            wire.classification,
            wire.certainty,
            wire.completeness,
            wire.primary,
            wire.related,
            wire.related_truncated,
            wire.omitted_related_locations_lower_bound,
            wire.evidence,
            wire.evidence_refs_truncated,
            wire.omitted_evidence_refs_lower_bound,
            None,
            None,
            wire.proof,
            wire.witnesses,
            wire.witnesses_truncated,
            wire.omitted_witnesses_lower_bound,
            self.budget,
        )
        .map_err(de::Error::custom)?
        .with_related_locations_omitted(related_omissions)
        .with_evaluation_location(wire.evaluation_location)
        .with_value_type_barrier_notes(wire.value_type_barrier_notes, self.budget)
        .map_err(de::Error::custom)?
        .with_model_attribution(wire.model_attribution, self.budget)
        .map_err(de::Error::custom)?;

        // The identity, the analysis type and the identity stability are
        // derived from the evidence rather than read, so a stored finding whose
        // recorded identity disagrees with the one its own content mints is a
        // load error. Nothing downstream could tell such a finding from a real
        // one: the identity is what a diff joins on.
        if finding.id() != wire.id {
            return Err(de::Error::custom(
                "a stored finding's identity is not the identity its evidence mints",
            ));
        }
        if finding.analysis_type() != wire.analysis_type {
            return Err(de::Error::custom(
                "a stored finding's analysis type is not the one its evidence names",
            ));
        }
        if finding.identity_stability() != wire.identity_stability {
            return Err(de::Error::custom(
                "a stored finding's identity stability is not the one its anchor states",
            ));
        }

        Ok(finding)
    }
}
