//! Crate-owned authority for diagnostic-neutral taint and typestate projections.
//!
//! Analysis adapters may claim solver exhaustion and emit raw projection facts,
//! but they cannot construct report findings or runs.  The evaluator mints an
//! authority from one exact [`LoadedPolicy`], passes it to an in-crate adapter,
//! and validates every returned fact against the captured resolved model before
//! any report-domain value is assembled.  The authority is a drift/forgery
//! boundary; it is deliberately not described as a proof that a solver really
//! exhausted its state space.

use crate::finding_identity::PolicyFindingIdExt;
use std::collections::{HashMap, HashSet};
use std::fmt;

use brokk_bifrost_analysis::analyzer::semantic::ids::{LengthDelimitedDigest, StableDigest};
use serde::{Deserialize, Deserializer, Serialize, de};

use super::budget::PolicyBudget;
use super::definition::{PolicyAnalysisType, PolicyId, PolicyReportOptions};
use super::finding::{
    BoundedWitness, FindingCertainty, FindingCompleteness, FindingIncompleteReason,
    MAX_MODEL_ATTRIBUTION_CONTRIBUTORS, ModelAttribution, PolicyDiagnostic, PolicyDiagnosticCode,
    PolicyDiagnosticImpact, PolicyDiagnosticSeverity, PolicyDiagnostics, PolicyFailureReason,
    PolicyIncompleteReason, PolicyLocationRelationship, PolicyRunCompletion, PolicySourceLocation,
    PolicyWorkReport, ProofMetadata, ProofState, RelatedPolicyLocation,
    insert_policy_diagnostic_bounded, normalize_policy_diagnostics_bounded,
};
use super::finding_identity::{
    AnalysisEventRef, AnalysisFindingId, AnalysisSubjectRef, EvidenceRef, FindingIdentityStability,
    PolicyFindingId, SourceScenarioId, WitnessId,
};
use super::future_evidence::{
    FutureEvidenceError, ResolvedTypestateTerminal, StoredTypestateFindingAnchor,
    TaintFindingAnchor, TaintOriginEvidence, TaintPolicyProjectionFacts, TaintProjectionFactsHash,
    TypestateBindingPlanHash, TypestateFindingAnchor, TypestatePolicyProjectionFacts,
    TypestateProjectionFactsHash, TypestateProjectionFactsSeed, TypestateProtocolHash,
    TypestateViolationEvidence, typestate_violation_hash,
};
use super::identity::{PolicySemanticHash, TypestateAuthoringProjectionHash};
use super::resolved::{
    LoadedPolicy, ResolvedEndpointIdentity, ResolvedTaintPolicySpec, ResolvedTypestateEventTrigger,
    ResolvedTypestatePolicySpec, ResolvedTypestateTerminalTrigger,
};
use super::retained::{RetainedSize, retained_extra, retained_size_with_extras};

pub(crate) fn retain_related_location(
    related: &mut Vec<RelatedPolicyLocation>,
    primary: &PolicySourceLocation,
    relationship: PolicyLocationRelationship,
    location: PolicySourceLocation,
    limit: usize,
    omitted: &mut u64,
) -> Result<(), String> {
    // Source attribution is a semantic role, even when a direct source and
    // sink share coordinates. Do not erase it through display deduplication.
    if (&location == primary && relationship != PolicyLocationRelationship::Source)
        || related.iter().any(|retained| {
            retained.location() == &location
                && (relationship != PolicyLocationRelationship::Source
                    || retained.relationship() == PolicyLocationRelationship::Source)
        })
    {
        return Ok(());
    }
    if related.len() >= limit {
        *omitted = omitted.saturating_add(1);
        return Ok(());
    }
    related.push(
        RelatedPolicyLocation::try_new(relationship, location, Vec::new())
            .map_err(|error| error.to_string())?,
    );
    Ok(())
}

pub(crate) fn failed_projection_diagnostic(message: &str) -> PolicyDiagnostic {
    PolicyDiagnostic::new_bounded(
        PolicyDiagnosticCode::EvaluationFailure,
        PolicyDiagnosticSeverity::Error,
        PolicyDiagnosticImpact::RunFailed,
        message,
    )
    .with_policy_execution_cause(crate::finding::PolicyDiagnosticExecutionCause::Other)
}

/// The sealing supertraits are crate-visible so #824 can implement an adapter,
/// but downstream crates cannot self-register as a trusted analysis producer.
pub(crate) mod sealed {
    pub trait TaintAdapter {}
    pub trait TypestateAdapter {}
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProjectionSeal {
    policy_id: PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    authoring_projection_hash: Option<TypestateAuthoringProjectionHash>,
    protocol_hash: Option<TypestateProtocolHash>,
    binding_plan_hash: Option<TypestateBindingPlanHash>,
}

/// Exact loaded taint model captured before invoking an adapter.
pub(crate) struct TaintProjectionAuthority<'a> {
    seal: ProjectionSeal,
    spec: &'a ResolvedTaintPolicySpec,
    report: &'a PolicyReportOptions,
}

impl<'a> TaintProjectionAuthority<'a> {
    pub(crate) fn from_loaded(policy: &'a LoadedPolicy) -> Result<Self, ProjectionAuthorityError> {
        // Taint and flow share this authority: they share one resolved model
        // and one adapter. The seal records which kind authored the model, so
        // a projection can never be assembled under the wrong analysis type.
        let analysis_type = policy.definition().analysis.analysis_type();
        if !matches!(
            analysis_type,
            PolicyAnalysisType::Taint | PolicyAnalysisType::Flow
        ) {
            return Err(ProjectionAuthorityError::MissingResolvedSpecification { analysis_type });
        }
        let spec = policy
            .resolved_taint()
            .ok_or(ProjectionAuthorityError::MissingResolvedSpecification { analysis_type })?;
        Ok(Self {
            seal: ProjectionSeal {
                policy_id: policy.definition().metadata.id.clone(),
                policy_hash: policy.semantic_hash(),
                analysis_type,
                authoring_projection_hash: None,
                protocol_hash: None,
                binding_plan_hash: None,
            },
            spec,
            report: &policy.definition().report,
        })
    }

    /// The analysis kind this authority was minted for: `Taint` or `Flow`.
    pub(crate) const fn analysis_type(&self) -> PolicyAnalysisType {
        self.seal.analysis_type
    }

    /// Seal one adapter result to this exact loaded-policy authority.
    ///
    /// Projection batch fields remain private so an in-crate adapter can only
    /// return a batch by using the authority supplied for the current run.
    pub(crate) fn seal_batch(&self, payload: TaintProjectionPayload) -> TaintProjectionBatch {
        let TaintProjectionPayload {
            engine,
            scope,
            projections,
            completion,
            diagnostics,
            diagnostics_truncated,
            work,
            authored_arm_closures,
            gap_sites,
        } = payload;
        TaintProjectionBatch {
            seal: self.seal.clone(),
            engine,
            scope,
            projections,
            completion,
            diagnostics,
            diagnostics_truncated,
            work,
            authored_arm_closures,
            gap_sites,
        }
    }
}

/// Exact loaded typestate model plus the hashes minted by the in-crate #824
/// compiler for that model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TypestateCompilationHashes {
    protocol_hash: TypestateProtocolHash,
    binding_plan_hash: TypestateBindingPlanHash,
}

impl TypestateCompilationHashes {
    /// Bind the two domain-separated compiler outputs into the typed claim
    /// accepted by the typestate evaluator seam.
    pub(crate) const fn new(
        protocol_hash: TypestateProtocolHash,
        binding_plan_hash: TypestateBindingPlanHash,
    ) -> Self {
        Self {
            protocol_hash,
            binding_plan_hash,
        }
    }

    pub(crate) const fn protocol_hash(self) -> TypestateProtocolHash {
        self.protocol_hash
    }

    pub(crate) const fn binding_plan_hash(self) -> TypestateBindingPlanHash {
        self.binding_plan_hash
    }

    /// This compile's identity as a unit key folds it.
    ///
    /// Every typestate projection is sealed to both hashes and
    /// [`TypestateProjectionAuthority`] drops a fact that names any other
    /// compile, so a root unit published under one compile answers a question
    /// no other compile asked. Folding this into the root's partition is what
    /// makes the store miss instead of serving projections the authority will
    /// then silently drop.
    pub(crate) fn unit_digest(self) -> StableDigest {
        let mut digest = LengthDelimitedDigest::new(b"bifrost-policy-typestate-compilation/v1");
        digest.push(self.protocol_hash.as_bytes());
        digest.push(self.binding_plan_hash.as_bytes());
        digest.finish()
    }
}

pub(crate) struct TypestateProjectionAuthority<'a> {
    seal: ProjectionSeal,
    spec: &'a ResolvedTypestatePolicySpec,
    report: &'a PolicyReportOptions,
}

impl<'a> TypestateProjectionAuthority<'a> {
    pub(crate) fn from_loaded_compilation(
        policy: &'a LoadedPolicy,
        protocol_hash: TypestateProtocolHash,
        binding_plan_hash: TypestateBindingPlanHash,
    ) -> Result<Self, ProjectionAuthorityError> {
        let compilation = TypestateCompilationHashes::new(protocol_hash, binding_plan_hash);
        let spec = policy.resolved_typestate().ok_or(
            ProjectionAuthorityError::MissingResolvedSpecification {
                analysis_type: PolicyAnalysisType::Typestate,
            },
        )?;
        Ok(Self {
            seal: ProjectionSeal {
                policy_id: policy.definition().metadata.id.clone(),
                policy_hash: policy.semantic_hash(),
                analysis_type: PolicyAnalysisType::Typestate,
                authoring_projection_hash: Some(spec.authoring_projection_hash),
                protocol_hash: Some(compilation.protocol_hash()),
                binding_plan_hash: Some(compilation.binding_plan_hash()),
            },
            spec,
            report: &policy.definition().report,
        })
    }

    pub(crate) fn protocol_hash(&self) -> TypestateProtocolHash {
        self.seal
            .protocol_hash
            .expect("typestate authority always captures a protocol hash")
    }

    pub(crate) fn binding_plan_hash(&self) -> TypestateBindingPlanHash {
        self.seal
            .binding_plan_hash
            .expect("typestate authority always captures a binding-plan hash")
    }

    /// Seal one adapter result to this exact loaded-policy and compilation
    /// authority.
    pub(crate) fn seal_batch(
        &self,
        payload: TypestateProjectionPayload,
    ) -> TypestateProjectionBatch {
        let TypestateProjectionPayload {
            projections,
            completion,
            diagnostics,
            diagnostics_truncated,
            work,
            subjects,
        } = payload;
        TypestateProjectionBatch {
            seal: self.seal.clone(),
            projections,
            completion,
            diagnostics,
            diagnostics_truncated,
            work,
            subjects,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EffectiveReportLimits {
    origins_per_finding: usize,
    witnesses_per_finding: usize,
    witness_steps: usize,
    witness_bytes: usize,
}

impl EffectiveReportLimits {
    fn new(report: &PolicyReportOptions, budget: &PolicyBudget) -> Self {
        Self {
            origins_per_finding: report
                .origins_per_finding
                .min(budget.max_origins_per_finding()),
            witnesses_per_finding: report
                .witnesses_per_finding
                .min(budget.max_witnesses_per_finding()),
            witness_steps: report.witness.max_steps.min(budget.max_witness_steps()),
            witness_bytes: report.witness.max_bytes.min(budget.max_witness_bytes()),
        }
    }
}

/// Diagnostic-neutral report facts which an analysis adapter must establish;
/// policy presentation, classification, CVSS, organizational risk, finding
/// identity, and run construction remain crate-owned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct ProjectedFindingReport {
    #[serde(skip_serializing_if = "crate::ValueTypeBarrierNotes::is_empty")]
    pub(crate) value_type_barrier_notes: crate::ValueTypeBarrierNotes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) evaluation_location: Option<PolicySourceLocation>,
    pub(crate) primary: PolicySourceLocation,
    pub(crate) certainty: FindingCertainty,
    pub(crate) completeness: FindingCompleteness,
    pub(crate) related: Vec<RelatedPolicyLocation>,
    pub(crate) related_truncated: bool,
    pub(crate) omitted_related_locations_lower_bound: u64,
    pub(crate) evidence_refs_truncated: bool,
    pub(crate) omitted_evidence_refs_lower_bound: u64,
    pub(crate) proof: ProofMetadata,
    pub(crate) witnesses: Vec<BoundedWitness>,
    pub(crate) witnesses_truncated: bool,
    pub(crate) omitted_witnesses_lower_bound: u64,
    pub(crate) display_path: Option<super::display_path::TaintDisplayPath>,
}

impl RetainedSize for ProjectedFindingReport {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.value_type_barrier_notes),
                retained_extra(&self.primary),
                retained_extra(&self.certainty),
                retained_extra(&self.completeness),
                retained_extra(&self.related),
                retained_extra(&self.proof),
                retained_extra(&self.witnesses),
                retained_extra(&self.display_path),
            ],
        )
    }
}

/// One adapter-established taint origin. It is intentionally not final report
/// evidence: authority validation still joins it to one exact pair-local source
/// fact before constructing [`TaintOriginEvidence`].
#[derive(Debug, Clone)]
pub(crate) struct TaintOriginProjection {
    pub(crate) source_endpoint: ResolvedEndpointIdentity,
    pub(crate) source_label: super::definition::TaintLabel,
    pub(crate) source_threat_model: Option<super::definition::TaintThreatModel>,
    pub(crate) source_evidence: Option<super::definition::TaintSourceEvidence>,
    pub(crate) primary: PolicySourceLocation,
    pub(crate) scenario_id: SourceScenarioId,
    pub(crate) evidence_refs: Vec<EvidenceRef>,
    pub(crate) certainty: FindingCertainty,
}

/// Analysis evidence for exactly one source endpoint at the aggregate sink
/// meeting. A taint envelope carries one such row for every source endpoint;
/// authority validation flattens these to one pair-local finding candidate.
#[derive(Debug, Clone)]
pub(crate) struct TaintPairProjection {
    pub(crate) source_endpoint: ResolvedEndpointIdentity,
    pub(crate) analysis_finding_id: AnalysisFindingId,
    pub(crate) anchor: TaintFindingAnchor,
    /// Opaque run-local event provenance. The sealed #824 adapter asserts that
    /// this ref and the strong anchor name the same sink event; #709 can verify
    /// the anchor path/common stable identity but cannot derive a semantic site
    /// from an opaque ref.
    pub(crate) sink: AnalysisEventRef,
    /// Labels carried by this source partition at the sink. They can differ
    /// from the origin labels when an authored transform rewrites them.
    pub(crate) reached_labels: Vec<super::definition::TaintLabel>,
    pub(crate) origins: Vec<TaintOriginProjection>,
    pub(crate) origins_truncated: bool,
    pub(crate) witness_refs: Vec<WitnessId>,
    pub(crate) witness_refs_truncated: bool,
    pub(crate) model_attribution: Option<ModelAttribution>,
    pub(crate) report: ProjectedFindingReport,
}

/// One dominance-resolved sink meeting and the exact analysis evidence needed
/// to turn each of its source endpoint partitions into a report finding.
#[derive(Debug, Clone)]
pub(crate) struct TaintProjectedFinding {
    pub(crate) facts: TaintPolicyProjectionFacts,
    pub(crate) pairs: Vec<TaintPairProjection>,
}

/// One diagnostic-neutral typestate violation plus every analysis-owned field
/// needed for final policy finding assembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TypestateProjectedFinding {
    pub(crate) facts: TypestatePolicyProjectionFacts,
    pub(crate) analysis_finding_id: AnalysisFindingId,
    pub(crate) anchor: TypestateFindingAnchor,
    /// Opaque run-local subject provenance. The sealed compiler/adapter binds
    /// it to `facts.source_endpoint` under the exact `binding_plan_hash`.
    /// #709 independently verifies that compiled hash, the resolved endpoint,
    /// and event/expectation applicability; the opaque ref itself has no
    /// semantic fields from which to reconstruct that binding.
    pub(crate) subject: AnalysisSubjectRef,
    pub(crate) witness_refs: Vec<WitnessId>,
    pub(crate) witness_refs_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) model_attribution: Option<ModelAttribution>,
    pub(crate) report: ProjectedFindingReport,
}

impl RetainedSize for TypestateProjectedFinding {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.facts),
                retained_extra(&self.analysis_finding_id),
                retained_extra(&self.anchor),
                retained_extra(&self.subject),
                retained_extra(&self.witness_refs),
                retained_extra(&self.model_attribution),
                retained_extra(&self.report),
            ],
        )
    }
}

// ---------------------------------------------------------------------------
// Reading a typestate root unit's projections back
// ---------------------------------------------------------------------------
//
// A persisted typestate root unit carries exactly the list of projections one
// per-root loop iteration appended. Every value below goes
// back through the constructor that minted it, and every digest a stored
// projection carries that this crate can derive locally is re-derived and
// compared: a stored value that no longer validates is a load error and the
// policy widens, never a projection that reaches finding assembly claiming an
// identity its own content does not mint.

impl<'de> Deserialize<'de> for ProjectedFindingReport {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            #[serde(default)]
            value_type_barrier_notes: crate::ValueTypeBarrierNotes,
            #[serde(default)]
            evaluation_location: Option<PolicySourceLocation>,
            primary: PolicySourceLocation,
            certainty: FindingCertainty,
            completeness: FindingCompleteness,
            related: Vec<RelatedPolicyLocation>,
            related_truncated: bool,
            omitted_related_locations_lower_bound: u64,
            evidence_refs_truncated: bool,
            omitted_evidence_refs_lower_bound: u64,
            proof: ProofMetadata,
            witnesses: Vec<BoundedWitness>,
            witnesses_truncated: bool,
            omitted_witnesses_lower_bound: u64,
            // A display path is a taint rendering, minted long after a
            // projection: no typestate projection has ever carried one, so a
            // stored one did not come from a typestate root unit and reading
            // it as if it had would admit a shape nothing produces.
            display_path: Option<de::IgnoredAny>,
        }

        let wire = Wire::deserialize(deserializer)?;
        if !wire.value_type_barrier_notes.is_empty() {
            return Err(de::Error::custom(
                "a stored typestate projection carries taint barrier notes",
            ));
        }
        if wire.display_path.is_some() {
            return Err(de::Error::custom(
                "a stored typestate projection carries a display path, which no typestate \
                 projection mints",
            ));
        }
        Ok(Self {
            value_type_barrier_notes: wire.value_type_barrier_notes,
            evaluation_location: wire.evaluation_location,
            primary: wire.primary,
            certainty: wire.certainty,
            completeness: wire.completeness,
            related: wire.related,
            related_truncated: wire.related_truncated,
            omitted_related_locations_lower_bound: wire.omitted_related_locations_lower_bound,
            evidence_refs_truncated: wire.evidence_refs_truncated,
            omitted_evidence_refs_lower_bound: wire.omitted_evidence_refs_lower_bound,
            proof: wire.proof,
            witnesses: wire.witnesses,
            witnesses_truncated: wire.witnesses_truncated,
            omitted_witnesses_lower_bound: wire.omitted_witnesses_lower_bound,
            display_path: None,
        })
    }
}

/// Read one stored typestate projection back under the budget its caps are
/// stated in.
///
/// A seed for the reason [`super::finding::PolicyFindingSeed`] is one: the
/// projection facts are normalized against a budget, and the budget that
/// matters is the reading run's, not whatever budget once allowed them.
pub(crate) struct TypestateProjectedFindingSeed<'a> {
    budget: &'a PolicyBudget,
}

impl<'a> TypestateProjectedFindingSeed<'a> {
    pub(crate) const fn new(budget: &'a PolicyBudget) -> Self {
        Self { budget }
    }
}

/// The field names a stored projection carries, named once so the visitor and
/// the error it raises for an unknown field cannot disagree.
const TYPESTATE_PROJECTION_FIELDS: &[&str] = &[
    "facts",
    "analysis_finding_id",
    "anchor",
    "subject",
    "witness_refs",
    "witness_refs_truncated",
    "model_attribution",
    "report",
];

impl<'de> de::DeserializeSeed<'de> for TypestateProjectedFindingSeed<'_> {
    type Value = TypestateProjectedFinding;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_struct(
            "TypestateProjectedFinding",
            TYPESTATE_PROJECTION_FIELDS,
            TypestateProjectedFindingVisitor {
                budget: self.budget,
            },
        )
    }
}

/// Reads a stored projection's fields, handing the budget to the facts.
///
/// Hand-written rather than derived because a derived struct cannot carry a
/// seed into one of its fields, and the facts are exactly the field that needs
/// one. The anchor is rebuilt after the whole map is read rather than while it
/// is being read, because rebuilding it needs the violation the facts carry
/// and a map states its fields in whatever order the writer chose.
struct TypestateProjectedFindingVisitor<'a> {
    budget: &'a PolicyBudget,
}

impl<'de> de::Visitor<'de> for TypestateProjectedFindingVisitor<'_> {
    type Value = TypestateProjectedFinding;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("one projected typestate violation")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: de::MapAccess<'de>,
    {
        let mut facts: Option<TypestatePolicyProjectionFacts> = None;
        let mut analysis_finding_id: Option<AnalysisFindingId> = None;
        let mut anchor: Option<StoredTypestateFindingAnchor> = None;
        let mut subject: Option<AnalysisSubjectRef> = None;
        let mut witness_refs: Option<Vec<WitnessId>> = None;
        let mut witness_refs_truncated: Option<bool> = None;
        let mut model_attribution: Option<Option<ModelAttribution>> = None;
        let mut report: Option<ProjectedFindingReport> = None;
        while let Some(field) = map.next_key::<String>()? {
            let duplicate = match field.as_str() {
                "facts" => facts
                    .replace(map.next_value_seed(TypestateProjectionFactsSeed::new(self.budget))?)
                    .is_some(),
                "analysis_finding_id" => analysis_finding_id.replace(map.next_value()?).is_some(),
                "anchor" => anchor.replace(map.next_value()?).is_some(),
                "subject" => subject.replace(map.next_value()?).is_some(),
                "witness_refs" => witness_refs.replace(map.next_value()?).is_some(),
                "witness_refs_truncated" => {
                    witness_refs_truncated.replace(map.next_value()?).is_some()
                }
                "model_attribution" => model_attribution.replace(map.next_value()?).is_some(),
                "report" => report.replace(map.next_value()?).is_some(),
                other => {
                    return Err(de::Error::unknown_field(other, TYPESTATE_PROJECTION_FIELDS));
                }
            };
            if duplicate {
                return Err(de::Error::duplicate_field("a projection field"));
            }
        }
        let facts = facts.ok_or_else(|| de::Error::missing_field("facts"))?;
        let anchor = anchor.ok_or_else(|| de::Error::missing_field("anchor"))?;
        let anchor = TypestateFindingAnchor::try_from_stored(anchor, &facts.violation)
            .map_err(de::Error::custom)?;
        Ok(TypestateProjectedFinding {
            facts,
            analysis_finding_id: analysis_finding_id
                .ok_or_else(|| de::Error::missing_field("analysis_finding_id"))?,
            anchor,
            subject: subject.ok_or_else(|| de::Error::missing_field("subject"))?,
            witness_refs: witness_refs.ok_or_else(|| de::Error::missing_field("witness_refs"))?,
            witness_refs_truncated: witness_refs_truncated
                .ok_or_else(|| de::Error::missing_field("witness_refs_truncated"))?,
            model_attribution: model_attribution
                .unwrap_or_default()
                .map(|attribution| {
                    attribution
                        .validate()
                        .map_err(de::Error::custom)
                        .map(|_| attribution)
                })
                .transpose()?,
            report: report.ok_or_else(|| de::Error::missing_field("report"))?,
        })
    }
}

/// Unsealed taint adapter output. The production evaluator binds this payload
/// to its freshly minted authority before validation and assembly.
pub(crate) struct TaintProjectionPayload {
    pub(crate) gap_sites: brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<
        crate::PolicyIncompleteReason,
    >,
    /// The engine that answered the policy, or `None` when the run failed or
    /// was refused before an engine was chosen.
    pub(crate) engine: Option<crate::taint_policy::TaintEngine>,
    /// How the endpoints were scoped against a changed range.
    pub(crate) scope: Option<crate::PolicyRunScope>,
    pub(crate) projections: Vec<TaintProjectedFinding>,
    pub(crate) completion: PolicyRunCompletion,
    pub(crate) diagnostics: PolicyDiagnostics,
    pub(crate) diagnostics_truncated: bool,
    pub(crate) work: PolicyWorkReport,
    pub(crate) authored_arm_closures: Vec<crate::AuthoredArmClosureEvidence>,
}

/// Unsealed typestate adapter output. It deliberately carries no policy or
/// compilation seal; only the evaluator-owned authority can add one.
pub(crate) struct TypestateProjectionPayload {
    pub(crate) projections: Vec<TypestateProjectedFinding>,
    pub(crate) completion: PolicyRunCompletion,
    pub(crate) diagnostics: PolicyDiagnostics,
    pub(crate) diagnostics_truncated: bool,
    pub(crate) work: PolicyWorkReport,
    /// Per-site subject verdicts, present only when the compile succeeded.
    /// Their finding references are final ids; the evaluator drops those it
    /// does not retain.
    pub(crate) subjects: Option<crate::finding::PolicySubjectVerdicts>,
}

/// Raw adapter output for one taint evaluation.
///
/// `completion` is the adapter's explicit exhaustion claim.  Bifrost still
/// downgrades it for every rejection, omission, weak anchor, truncation, and
/// report budget event observed during projection and retention.
pub(crate) struct TaintProjectionBatch {
    gap_sites: brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<
        crate::PolicyIncompleteReason,
    >,
    seal: ProjectionSeal,
    pub(crate) engine: Option<crate::taint_policy::TaintEngine>,
    pub(crate) scope: Option<crate::PolicyRunScope>,
    projections: Vec<TaintProjectedFinding>,
    completion: PolicyRunCompletion,
    diagnostics: PolicyDiagnostics,
    diagnostics_truncated: bool,
    work: PolicyWorkReport,
    authored_arm_closures: Vec<crate::AuthoredArmClosureEvidence>,
}

/// Raw adapter output for one typestate evaluation.
pub(crate) struct TypestateProjectionBatch {
    seal: ProjectionSeal,
    projections: Vec<TypestateProjectedFinding>,
    completion: PolicyRunCompletion,
    diagnostics: PolicyDiagnostics,
    diagnostics_truncated: bool,
    work: PolicyWorkReport,
    subjects: Option<crate::finding::PolicySubjectVerdicts>,
}

impl TaintProjectionBatch {
    pub(crate) fn omitted_diagnostic_summary(&self) -> PolicyDiagnostics {
        self.diagnostics.omitted_summary()
    }
}

impl TypestateProjectionBatch {
    pub(crate) fn omitted_diagnostic_summary(&self) -> PolicyDiagnostics {
        self.diagnostics.omitted_summary()
    }
}

pub(crate) struct ValidatedTaintProjectionBatch {
    pub(crate) projections: Vec<ValidatedTaintPairProjection>,
    pub(crate) completion: PolicyRunCompletion,
    pub(crate) diagnostics: PolicyDiagnostics,
    pub(crate) diagnostics_truncated: bool,
    pub(crate) work: PolicyWorkReport,
    pub(crate) authored_arm_closures: Vec<crate::AuthoredArmClosureEvidence>,
}

pub(crate) struct ValidatedTypestateProjectionBatch {
    pub(crate) projections: Vec<ValidatedTypestateProjection>,
    pub(crate) completion: PolicyRunCompletion,
    pub(crate) diagnostics: PolicyDiagnostics,
    pub(crate) diagnostics_truncated: bool,
    pub(crate) work: PolicyWorkReport,
    pub(crate) subjects: Option<crate::finding::PolicySubjectVerdicts>,
}

#[derive(Debug)]
pub(crate) struct ValidatedTaintPairProjection {
    report_detail_omitted: bool,
    pub(crate) facts: TaintPolicyProjectionFacts,
    pub(crate) analysis_finding_id: AnalysisFindingId,
    pub(crate) anchor: TaintFindingAnchor,
    pub(crate) sink: AnalysisEventRef,
    pub(crate) origins: Vec<TaintOriginEvidence>,
    pub(crate) origins_truncated: bool,
    pub(crate) witness_refs: Vec<WitnessId>,
    pub(crate) witness_refs_truncated: bool,
    pub(crate) model_attribution: Option<ModelAttribution>,
    pub(crate) report: ProjectedFindingReport,
}

#[derive(Debug)]
pub(crate) struct ValidatedTypestateProjection {
    report_detail_omitted: bool,
    pub(crate) facts: TypestatePolicyProjectionFacts,
    pub(crate) analysis_finding_id: AnalysisFindingId,
    pub(crate) anchor: TypestateFindingAnchor,
    pub(crate) subject: AnalysisSubjectRef,
    pub(crate) witness_refs: Vec<WitnessId>,
    pub(crate) witness_refs_truncated: bool,
    pub(crate) model_attribution: Option<ModelAttribution>,
    pub(crate) report: ProjectedFindingReport,
}

pub(crate) fn validate_taint_batch(
    authority: &TaintProjectionAuthority<'_>,
    mut batch: TaintProjectionBatch,
    budget: &PolicyBudget,
) -> Result<ValidatedTaintProjectionBatch, ProjectionAuthorityError> {
    if batch.seal != authority.seal {
        return Err(ProjectionAuthorityError::AuthorityMismatch);
    }
    let mut sites = batch.gap_sites;
    let mut completion = batch.completion;
    batch.work.record_diagnostic_refusals(&batch.diagnostics);
    let mut diagnostics = batch.diagnostics;
    let mut diagnostics_truncated = batch.diagnostics_truncated;
    if normalize_policy_diagnostics_bounded(&mut diagnostics, budget.max_diagnostics()) {
        batch.work.record_budget_refusal("policy/diagnostics");
        diagnostics_truncated = true;
        completion.reflect_truncated_diagnostics(&diagnostics);
    }
    for projection in &mut batch.projections {
        projection.pairs.sort_by(|left, right| {
            left.source_endpoint
                .cmp(&right.source_endpoint)
                .then_with(|| {
                    PolicyFindingId::from_taint_anchor(&authority.seal.policy_id, &left.anchor).cmp(
                        &PolicyFindingId::from_taint_anchor(
                            &authority.seal.policy_id,
                            &right.anchor,
                        ),
                    )
                })
        });
    }
    batch.projections.sort_by(|left, right| {
        taint_envelope_identity(&authority.seal.policy_id, left)
            .cmp(&taint_envelope_identity(&authority.seal.policy_id, right))
    });
    let raw_projection_count = batch.projections.len();
    let (unique_projections, duplicate_finding_ids, had_duplicate_projections) =
        reject_duplicate_taint_envelopes(authority, batch.projections);
    batch.projections = unique_projections;
    let processing_limit = budget.max_findings();
    let mut projections = Vec::with_capacity(raw_projection_count.min(processing_limit));
    let bounded_omissions = batch.projections.len() > processing_limit;
    let mut omitted_finding_ids = duplicate_finding_ids;
    let mut retention_omitted_finding_ids = HashSet::new();
    let mut retention_omitted_records = 0_u64;
    for projection in batch.projections.iter().skip(processing_limit) {
        let ids = taint_projection_finding_ids(authority, projection);
        retention_omitted_records = retention_omitted_records
            .saturating_add(u64::try_from(projection.pairs.len()).unwrap_or(u64::MAX));
        retention_omitted_finding_ids.extend(ids.iter().copied());
        omitted_finding_ids.extend(ids);
    }
    if had_duplicate_projections {
        record_rejection(
            ProjectionAuthorityError::DuplicateProjectionIdentity,
            &mut diagnostics,
            &mut diagnostics_truncated,
            &mut completion,
            budget,
        );
    }
    if bounded_omissions {
        record_rejection(
            ProjectionAuthorityError::ProjectionCountBudget {
                max_items: processing_limit,
            },
            &mut diagnostics,
            &mut diagnostics_truncated,
            &mut completion,
            budget,
        );
    }
    let report_limits = EffectiveReportLimits::new(authority.report, budget);
    for projection in batch.projections.into_iter().take(processing_limit) {
        let candidate_record_count = u64::try_from(projection.pairs.len()).unwrap_or(u64::MAX);
        let candidate_finding_ids = taint_projection_finding_ids(authority, &projection);
        match validate_taint_projection(authority, projection, budget, report_limits) {
            Ok(validated) => {
                retention_omitted_records =
                    retention_omitted_records.saturating_add(validated.retention_omitted_records);
                omitted_finding_ids.extend(validated.omitted_finding_ids);
                retention_omitted_finding_ids.extend(validated.retention_omitted_finding_ids);
                for error in validated.rejections {
                    record_rejection(
                        error,
                        &mut diagnostics,
                        &mut diagnostics_truncated,
                        &mut completion,
                        budget,
                    );
                }
                if let Some(mut pairs) = validated.value {
                    pairs.sort_by_key(|projection| {
                        super::finding_identity::PolicyFindingId::from_taint_anchor(
                            &authority.seal.policy_id,
                            &projection.anchor,
                        )
                    });
                    for projection in pairs {
                        let finding_id = PolicyFindingId::from_taint_anchor(
                            &authority.seal.policy_id,
                            &projection.anchor,
                        );
                        if projections.len() >= budget.max_findings() {
                            omitted_finding_ids.insert(finding_id);
                            retention_omitted_records = retention_omitted_records.saturating_add(1);
                            retention_omitted_finding_ids.insert(finding_id);
                            record_rejection(
                                ProjectionAuthorityError::ProjectionCountBudget {
                                    max_items: budget.max_findings(),
                                },
                                &mut diagnostics,
                                &mut diagnostics_truncated,
                                &mut completion,
                                budget,
                            );
                            continue;
                        }
                        if projection.report_detail_omitted {
                            completion
                                .mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
                            diagnostics.record_typed_cause(
                                &PolicyDiagnosticCode::ReportRetentionBudget,
                                PolicyDiagnosticImpact::RunIncomplete,
                                crate::finding::PolicyDiagnosticExecutionCause::DetailRetention,
                            );
                        }
                        if projection.anchor.stability() == FindingIdentityStability::Weak {
                            sites.record(
                                PolicyIncompleteReason::StableAnchorUnavailable,
                                weak_anchor_site(&projection.report.primary),
                            );
                            record_weak_anchor(
                                &mut diagnostics,
                                &mut diagnostics_truncated,
                                &mut completion,
                                budget,
                            );
                        }
                        projections.push(projection);
                    }
                }
            }
            Err(error) => {
                if error.is_retention_budget_loss() {
                    retention_omitted_records =
                        retention_omitted_records.saturating_add(candidate_record_count);
                    retention_omitted_finding_ids.extend(candidate_finding_ids.iter().copied());
                }
                omitted_finding_ids.extend(candidate_finding_ids);
                record_rejection(
                    error,
                    &mut diagnostics,
                    &mut diagnostics_truncated,
                    &mut completion,
                    budget,
                );
            }
        }
    }
    if diagnostics_truncated {
        completion.reflect_truncated_diagnostics(&diagnostics);
    }
    for projection in &projections {
        omitted_finding_ids.remove(&PolicyFindingId::from_taint_anchor(
            &authority.seal.policy_id,
            &projection.anchor,
        ));
    }
    retention_omitted_finding_ids.retain(|id| omitted_finding_ids.contains(id));
    let semantic_omitted = omitted_finding_ids
        .difference(&retention_omitted_finding_ids)
        .count();
    let mut work = batch.work;
    work.set_retention(
        0,
        work.omitted_findings_lower_bound()
            .saturating_add(u64::try_from(semantic_omitted).unwrap_or(u64::MAX)),
        0,
    );
    // A surviving sibling ID cannot cancel an actual refused record.
    work.add_retention_omitted_findings(retention_omitted_records);
    completion = completion_with_projection_sites(completion, sites);
    Ok(ValidatedTaintProjectionBatch {
        projections,
        completion,
        diagnostics,
        diagnostics_truncated,
        work,
        authored_arm_closures: batch.authored_arm_closures,
    })
}

pub(crate) fn validate_typestate_batch(
    authority: &TypestateProjectionAuthority<'_>,
    mut batch: TypestateProjectionBatch,
    budget: &PolicyBudget,
) -> Result<ValidatedTypestateProjectionBatch, ProjectionAuthorityError> {
    if batch.seal != authority.seal {
        return Err(ProjectionAuthorityError::AuthorityMismatch);
    }
    let mut sites = brokk_bifrost_rql_api::structural::results::GapSiteAccumulator::default();
    let mut completion = batch.completion;
    batch.work.record_diagnostic_refusals(&batch.diagnostics);
    let mut diagnostics = batch.diagnostics;
    let mut diagnostics_truncated = batch.diagnostics_truncated;
    if normalize_policy_diagnostics_bounded(&mut diagnostics, budget.max_diagnostics()) {
        batch.work.record_budget_refusal("policy/diagnostics");
        diagnostics_truncated = true;
        completion.reflect_truncated_diagnostics(&diagnostics);
    }
    let (unique_projections, conflicting_projections) =
        reject_duplicate_typestate_envelopes(authority, batch.projections);
    batch.projections = unique_projections;
    let mut original_counts = HashMap::new();
    if batch.subjects.is_some() {
        for projection in &batch.projections {
            *original_counts
                .entry(PolicyFindingId::from_typestate_anchor(
                    &authority.seal.policy_id,
                    &projection.anchor,
                ))
                .or_default() += 1;
        }
    }
    let processing_limit = budget.max_findings();
    let mut projections = Vec::with_capacity(batch.projections.len().min(processing_limit));
    let bounded_omissions = batch.projections.len() > processing_limit;
    let mut omitted_finding_ids = HashSet::new();
    let mut retention_omitted_finding_ids = HashSet::new();
    let mut retention_omitted_records = 0_u64;
    for projection in batch.projections.iter().skip(processing_limit) {
        let id =
            PolicyFindingId::from_typestate_anchor(&authority.seal.policy_id, &projection.anchor);
        omitted_finding_ids.insert(id);
        retention_omitted_records = retention_omitted_records.saturating_add(1);
        retention_omitted_finding_ids.insert(id);
    }
    for error in conflicting_projections {
        record_rejection(
            error,
            &mut diagnostics,
            &mut diagnostics_truncated,
            &mut completion,
            budget,
        );
    }
    if bounded_omissions {
        record_rejection(
            ProjectionAuthorityError::ProjectionCountBudget {
                max_items: processing_limit,
            },
            &mut diagnostics,
            &mut diagnostics_truncated,
            &mut completion,
            budget,
        );
    }
    let report_limits = EffectiveReportLimits::new(authority.report, budget);
    for projection in batch.projections.into_iter().take(processing_limit) {
        let candidate_finding_id =
            PolicyFindingId::from_typestate_anchor(&authority.seal.policy_id, &projection.anchor);
        match validate_typestate_projection_for_report(authority, projection, budget, report_limits)
        {
            Ok(projection) if projections.len() < budget.max_findings() => {
                if projection.report_detail_omitted {
                    completion.mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
                    diagnostics.record_typed_cause(
                        &PolicyDiagnosticCode::ReportRetentionBudget,
                        PolicyDiagnosticImpact::RunIncomplete,
                        crate::finding::PolicyDiagnosticExecutionCause::DetailRetention,
                    );
                }
                if projection.anchor.stability() == FindingIdentityStability::Weak {
                    sites.record(
                        PolicyIncompleteReason::StableAnchorUnavailable,
                        weak_anchor_site(&projection.report.primary),
                    );
                    record_weak_anchor(
                        &mut diagnostics,
                        &mut diagnostics_truncated,
                        &mut completion,
                        budget,
                    );
                }
                projections.push(projection);
            }
            Ok(_) => {
                omitted_finding_ids.insert(candidate_finding_id);
                retention_omitted_records = retention_omitted_records.saturating_add(1);
                retention_omitted_finding_ids.insert(candidate_finding_id);
                record_rejection(
                    ProjectionAuthorityError::ProjectionCountBudget {
                        max_items: budget.max_findings(),
                    },
                    &mut diagnostics,
                    &mut diagnostics_truncated,
                    &mut completion,
                    budget,
                );
            }
            Err(error) => {
                if error.is_retention_budget_loss() {
                    retention_omitted_records = retention_omitted_records.saturating_add(1);
                    retention_omitted_finding_ids.insert(candidate_finding_id);
                }
                omitted_finding_ids.insert(candidate_finding_id);
                record_rejection(
                    error,
                    &mut diagnostics,
                    &mut diagnostics_truncated,
                    &mut completion,
                    budget,
                );
            }
        }
    }
    if diagnostics_truncated {
        completion.reflect_truncated_diagnostics(&diagnostics);
    }
    for projection in &projections {
        omitted_finding_ids.remove(&PolicyFindingId::from_typestate_anchor(
            &authority.seal.policy_id,
            &projection.anchor,
        ));
    }
    retention_omitted_finding_ids.retain(|id| omitted_finding_ids.contains(id));
    let semantic_omitted = omitted_finding_ids
        .difference(&retention_omitted_finding_ids)
        .count();
    let mut work = batch.work;
    work.set_retention(
        0,
        work.omitted_findings_lower_bound()
            .saturating_add(u64::try_from(semantic_omitted).unwrap_or(u64::MAX)),
        0,
    );
    // Keep the ID-set semantic lower bound separate from counted record loss.
    work.add_retention_omitted_findings(retention_omitted_records);
    if let Some(subjects) = &mut batch.subjects {
        let mut retained_counts = HashMap::new();
        for projection in &projections {
            *retained_counts
                .entry(PolicyFindingId::from_typestate_anchor(
                    &authority.seal.policy_id,
                    &projection.anchor,
                ))
                .or_default() += 1;
        }
        subjects.retain_finding_counts(&original_counts, &retained_counts);
    }
    completion = completion_with_projection_sites(completion, sites);
    Ok(ValidatedTypestateProjectionBatch {
        projections,
        completion,
        diagnostics,
        diagnostics_truncated,
        work,
        subjects: batch.subjects,
    })
}

/// Identity of one taint envelope: the facts it was computed from, and the
/// finding ids of its pairs. Envelopes with one identity report one finding.
pub(crate) type TaintEnvelopeIdentity = (TaintProjectionFactsHash, Vec<PolicyFindingId>);

pub(crate) fn taint_envelope_identity(
    policy_id: &PolicyId,
    projection: &TaintProjectedFinding,
) -> TaintEnvelopeIdentity {
    let mut finding_ids = projection
        .pairs
        .iter()
        .map(|pair| PolicyFindingId::from_taint_anchor(policy_id, &pair.anchor))
        .collect::<Vec<_>>();
    finding_ids.sort();
    (projection.facts.semantic_hash, finding_ids)
}

fn taint_projection_finding_ids(
    authority: &TaintProjectionAuthority<'_>,
    projection: &TaintProjectedFinding,
) -> HashSet<PolicyFindingId> {
    projection
        .pairs
        .iter()
        .map(|pair| PolicyFindingId::from_taint_anchor(&authority.seal.policy_id, &pair.anchor))
        .collect()
}

fn typestate_envelope_sort_key(
    authority: &TypestateProjectionAuthority<'_>,
    projection: &TypestateProjectedFinding,
) -> (TypestateProjectionFactsHash, PolicyFindingId) {
    (
        projection.facts.semantic_hash,
        PolicyFindingId::from_typestate_anchor(&authority.seal.policy_id, &projection.anchor),
    )
}

fn typestate_envelope_payload_sort_key(projection: &TypestateProjectedFinding) -> Vec<u8> {
    serde_json::to_vec(projection).expect("typestate projection payload is serializable")
}

fn reject_duplicate_taint_envelopes(
    authority: &TaintProjectionAuthority<'_>,
    projections: Vec<TaintProjectedFinding>,
) -> (Vec<TaintProjectedFinding>, HashSet<PolicyFindingId>, bool) {
    let mut retained = Vec::with_capacity(projections.len());
    let mut rejected = HashSet::new();
    let mut rejected_duplicates = false;
    let mut projections = projections.into_iter().peekable();
    while let Some(projection) = projections.next() {
        let key = taint_envelope_identity(&authority.seal.policy_id, &projection);
        let mut has_duplicate = false;
        while projections
            .peek()
            .is_some_and(|next| taint_envelope_identity(&authority.seal.policy_id, next) == key)
        {
            projections.next();
            has_duplicate = true;
        }
        if has_duplicate {
            rejected_duplicates = true;
            rejected.extend(key.1);
        } else {
            retained.push(projection);
        }
    }
    (retained, rejected, rejected_duplicates)
}

fn reject_duplicate_typestate_envelopes(
    authority: &TypestateProjectionAuthority<'_>,
    projections: Vec<TypestateProjectedFinding>,
) -> (
    Vec<TypestateProjectedFinding>,
    Vec<ProjectionAuthorityError>,
) {
    let mut projections = projections;
    projections.sort_by(|left, right| {
        typestate_envelope_sort_key(authority, left)
            .cmp(&typestate_envelope_sort_key(authority, right))
            .then_with(|| right.report.primary.cmp(&left.report.primary))
            .then_with(|| {
                typestate_envelope_payload_sort_key(right)
                    .cmp(&typestate_envelope_payload_sort_key(left))
            })
    });
    let mut retained = Vec::with_capacity(projections.len());
    let mut conflicts = Vec::new();
    let mut projections = projections.into_iter().peekable();
    while let Some(mut projection) = projections.next() {
        let key = typestate_envelope_sort_key(authority, &projection);
        let mut has_conflicting_payload = false;
        while projections
            .peek()
            .is_some_and(|next| typestate_envelope_sort_key(authority, next) == key)
        {
            let duplicate = projections
                .next()
                .expect("peeked typestate duplicate projection exists");
            has_conflicting_payload |=
                typestate_envelopes_have_conflicting_semantics(&projection, &duplicate);
            projection.model_attribution = match (
                projection.model_attribution.take(),
                duplicate.model_attribution,
            ) {
                (Some(left), Some(right)) => {
                    Some(left.merge(&right, MAX_MODEL_ATTRIBUTION_CONTRIBUTORS))
                }
                (Some(left), None) => Some(left),
                (None, Some(right)) => Some(right),
                (None, None) => None,
            };
        }
        if has_conflicting_payload {
            conflicts
                .push(ProjectionAuthorityError::ConflictingProjectionPayload { finding_id: key.1 });
        }
        retained.push(projection);
    }
    (retained, conflicts)
}

fn typestate_envelopes_have_conflicting_semantics(
    left: &TypestateProjectedFinding,
    right: &TypestateProjectedFinding,
) -> bool {
    left.facts != right.facts
        || left.analysis_finding_id != right.analysis_finding_id
        || left.anchor != right.anchor
        || left.subject != right.subject
}

fn validate_taint_projection(
    authority: &TaintProjectionAuthority<'_>,
    mut projection: TaintProjectedFinding,
    budget: &PolicyBudget,
    report_limits: EffectiveReportLimits,
) -> Result<PartialProjection<Vec<ValidatedTaintPairProjection>>, ProjectionAuthorityError> {
    let normalized_facts = projection
        .facts
        .try_normalized(budget)
        .map_err(ProjectionAuthorityError::InvalidProjectionFacts)?;
    let mut expected_endpoints = normalized_facts
        .source_facts
        .iter()
        .map(|fact| fact.source_endpoint.clone())
        .collect::<Vec<_>>();
    expected_endpoints.sort();
    expected_endpoints.dedup();
    projection
        .pairs
        .sort_by(|left, right| left.source_endpoint.cmp(&right.source_endpoint));
    if projection.pairs.len() != expected_endpoints.len()
        || projection
            .pairs
            .iter()
            .map(|pair| &pair.source_endpoint)
            .ne(expected_endpoints.iter())
    {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "taint_pair_coverage",
        });
    }
    if let Some(first) = projection.pairs.first()
        && projection
            .pairs
            .iter()
            .skip(1)
            .any(|pair| pair.sink != first.sink || pair.report.primary != first.report.primary)
    {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "taint_common_sink",
        });
    }
    // One envelope is one sink site, so its pairs must agree on both halves of
    // the anchor's site identity: the declaration identity and the ordinal that
    // separates the sink calls written inside that declaration (#2544).
    let mut strong_sink_site = None;
    for pair in &projection.pairs {
        if let Some(strong) = pair.anchor.strong_fields() {
            if strong.sink_identity().path().as_str() != pair.report.primary.path() {
                return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                    field: "taint_sink_anchor_path",
                });
            }
            let site = (strong.sink_identity(), strong.sink_site_ordinal());
            match strong_sink_site {
                Some(expected) if expected != site => {
                    return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                        field: "taint_common_sink_identity",
                    });
                }
                None => strong_sink_site = Some(site),
                Some(_) => {}
            }
        }
    }

    let PartialTaintFacts {
        value: validated_facts,
        mut rejections,
        invalid_source_endpoints,
    } = validate_taint_facts(authority, normalized_facts, budget)?;
    let mut pairs_by_endpoint = projection
        .pairs
        .into_iter()
        .map(|pair| (pair.source_endpoint.clone(), pair))
        .collect::<HashMap<_, _>>();
    let mut omitted_finding_ids = HashSet::new();
    let mut retention_omitted_finding_ids = HashSet::new();
    let mut retention_omitted_records = 0_u64;
    for source_endpoint in invalid_source_endpoints {
        if let Some(pair) = pairs_by_endpoint.remove(&source_endpoint) {
            omitted_finding_ids.insert(PolicyFindingId::from_taint_anchor(
                &authority.seal.policy_id,
                &pair.anchor,
            ));
        }
    }
    let Some(validated_facts) = validated_facts else {
        return Ok(PartialProjection {
            value: None,
            rejections,
            omitted_finding_ids,
            retention_omitted_finding_ids,
            retention_omitted_records,
        });
    };
    let mut retained_endpoints = validated_facts
        .source_facts
        .iter()
        .map(|fact| fact.source_endpoint.clone())
        .collect::<Vec<_>>();
    retained_endpoints.sort();
    retained_endpoints.dedup();
    let mut validated_pairs =
        Vec::with_capacity(retained_endpoints.len().min(budget.max_findings()));
    for source_endpoint in retained_endpoints {
        let Some(pair) = pairs_by_endpoint.remove(&source_endpoint) else {
            rejections.push(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_pair_coverage_after_validation",
            });
            continue;
        };
        let finding_id =
            PolicyFindingId::from_taint_anchor(&authority.seal.policy_id, &pair.anchor);
        if (!pair.report.value_type_barrier_notes.is_empty() && authority.spec.barriers.is_empty())
            || pair
                .report
                .value_type_barrier_notes
                .entries()
                .iter()
                .any(|note| {
                    !authority.spec.barriers.iter().any(|barrier| {
                        barrier.id.as_str() == note.barrier_id()
                            && barrier.value_type == note.predicate()
                    })
                })
        {
            omitted_finding_ids.insert(finding_id);
            rejections.push(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "value_type_barrier_notes",
            });
            continue;
        }
        let source = authority
            .spec
            .sources
            .iter()
            .chain(authority.spec.entry_points.iter())
            .find(|source| source.identity == source_endpoint)
            .expect("validated source facts retain a resolved source endpoint");
        if pair.reached_labels.iter().any(|label| {
            !authority
                .spec
                .authorizes_reached_label(&source.definition, label)
        }) {
            omitted_finding_ids.insert(finding_id);
            rejections.push(ProjectionAuthorityError::EndpointModelMismatch {
                role: "taint transform",
            });
            continue;
        }
        let source_facts = validated_facts
            .source_facts
            .iter()
            .filter(|fact| fact.source_endpoint == source_endpoint)
            .cloned()
            .collect::<Vec<_>>();
        let reached_source_labels = pair.reached_labels.clone();
        let pair_facts = TaintPolicyProjectionFacts::try_new(
            validated_facts.sink_endpoint.clone(),
            validated_facts.sink_endpoint_semantic_hash,
            validated_facts.sink_endpoint_analysis_projection_hash,
            validated_facts.sink_display_name.clone(),
            validated_facts.sink_categories.clone(),
            validated_facts.sink_tags.clone(),
            validated_facts.sink_impacts.clone(),
            reached_source_labels,
            source_facts,
            budget,
        )
        .map_err(ProjectionAuthorityError::InvalidProjectionFacts)?;
        match validate_taint_pair_for_report(pair_facts, pair, budget, report_limits) {
            Ok(pair) => validated_pairs.push(pair),
            Err(error) => {
                if error.is_retention_budget_loss() {
                    retention_omitted_records = retention_omitted_records.saturating_add(1);
                    retention_omitted_finding_ids.insert(finding_id);
                }
                omitted_finding_ids.insert(finding_id);
                rejections.push(error);
            }
        }
    }
    Ok(PartialProjection {
        value: (!validated_pairs.is_empty()).then_some(validated_pairs),
        rejections,
        omitted_finding_ids,
        retention_omitted_finding_ids,
        retention_omitted_records,
    })
}

fn projected_evidence_refs(
    report: &ProjectedFindingReport,
    mut refs: HashSet<EvidenceRef>,
) -> HashSet<EvidenceRef> {
    refs.extend(report.proof.evidence_refs().iter().cloned());
    refs.extend(
        report
            .related
            .iter()
            .flat_map(|site| site.evidence_refs().iter().cloned()),
    );
    refs.extend(
        report
            .witnesses
            .iter()
            .flat_map(|witness| witness.steps())
            .flat_map(|step| step.evidence_refs().iter().cloned()),
    );
    refs
}

fn require_projected_reason(report: &mut ProjectedFindingReport, reason: FindingIncompleteReason) {
    let mut reasons = report.completeness.reasons().to_vec();
    reasons.push(reason);
    reasons.sort();
    reasons.dedup();
    report.completeness =
        FindingCompleteness::partial(reasons).expect("typed report detail omissions are canonical");
}

fn omit_projected_report_detail(report: &mut ProjectedFindingReport) -> bool {
    let refs_before = projected_evidence_refs(report, HashSet::new());
    let related = report.related.len() as u64;
    let witnesses = report.witnesses.len() as u64;
    let notes_omitted = report.value_type_barrier_notes.omit_optional_detail();
    let changed = related > 0 || witnesses > 0 || report.display_path.is_some() || notes_omitted;
    report.display_path = None;
    report.related = Vec::new();
    report.related_truncated |= related > 0;
    report.omitted_related_locations_lower_bound = report
        .omitted_related_locations_lower_bound
        .saturating_add(related);
    report.witnesses = Vec::new();
    report.witnesses_truncated |= witnesses > 0;
    report.omitted_witnesses_lower_bound = report
        .omitted_witnesses_lower_bound
        .saturating_add(witnesses);
    let after = projected_evidence_refs(report, HashSet::new());
    let refs = refs_before.difference(&after).count() as u64;
    report.evidence_refs_truncated |= refs > 0;
    report.omitted_evidence_refs_lower_bound = report
        .omitted_evidence_refs_lower_bound
        .saturating_add(refs);
    if related > 0 {
        require_projected_reason(report, FindingIncompleteReason::RelatedLocationsTruncated);
    }
    if witnesses > 0 {
        require_projected_reason(report, FindingIncompleteReason::WitnessTruncated);
    }
    if refs > 0 {
        require_projected_reason(report, FindingIncompleteReason::EvidenceTruncated);
    }
    changed
}

fn validate_taint_pair_budget(
    projection: &ValidatedTaintPairProjection,
    budget: &PolicyBudget,
    limits: EffectiveReportLimits,
) -> Result<(), ProjectionAuthorityError> {
    for (field, count, limit) in [
        (
            "origins",
            projection.origins.len(),
            limits.origins_per_finding,
        ),
        (
            "witness_references",
            projection.witness_refs.len(),
            limits.witnesses_per_finding,
        ),
    ] {
        if count > limit {
            return Err(ProjectionAuthorityError::ReportBudgetExceeded { field, limit });
        }
    }
    let mut refs = HashSet::new();
    for origin in &projection.origins {
        if origin.evidence_refs().len() > budget.max_evidence_refs_per_finding() {
            return Err(ProjectionAuthorityError::ReportBudgetExceeded {
                field: "origin_evidence_refs",
                limit: budget.max_evidence_refs_per_finding(),
            });
        }
        refs.extend(origin.evidence_refs().iter().cloned());
    }
    validate_projected_evidence_ref_budget(&projection.report, refs, budget, limits)
}

#[cfg(test)]
fn validate_taint_pair(
    facts: TaintPolicyProjectionFacts,
    pair: TaintPairProjection,
    budget: &PolicyBudget,
    limits: EffectiveReportLimits,
) -> Result<ValidatedTaintPairProjection, ProjectionAuthorityError> {
    let projection = validate_taint_pair_shape(facts, pair)?;
    validate_taint_pair_budget(&projection, budget, limits)?;
    Ok(projection)
}

fn validate_taint_pair_for_report(
    facts: TaintPolicyProjectionFacts,
    pair: TaintPairProjection,
    budget: &PolicyBudget,
    limits: EffectiveReportLimits,
) -> Result<ValidatedTaintPairProjection, ProjectionAuthorityError> {
    let mut projection = validate_taint_pair_shape(facts, pair)?;
    if let Err(error) = validate_taint_pair_budget(&projection, budget, limits) {
        if !error.is_retention_budget_loss() {
            return Err(error);
        }
        let refs_before = projected_evidence_refs(
            &projection.report,
            projection
                .origins
                .iter()
                .flat_map(|origin| origin.evidence_refs().iter().cloned())
                .collect(),
        );
        let prior_omitted_refs = projection.report.omitted_evidence_refs_lower_bound;
        let origins = projection.origins.len();
        projection.origins = Vec::new();
        projection.origins_truncated |= origins > 0;
        projection.witness_refs_truncated |= !projection.witness_refs.is_empty();
        projection.witness_refs = Vec::new();
        projection.model_attribution = projection
            .model_attribution
            .map(|value| value.without_detail());
        omit_projected_report_detail(&mut projection.report);
        if origins > 0 {
            require_projected_reason(
                &mut projection.report,
                FindingIncompleteReason::OriginsTruncated,
            );
        }
        let after = projected_evidence_refs(&projection.report, HashSet::new());
        let all_removed = refs_before.difference(&after).count() as u64;
        let already_removed = projection
            .report
            .omitted_evidence_refs_lower_bound
            .saturating_sub(prior_omitted_refs);
        let extra = all_removed.saturating_sub(already_removed);
        if extra > 0 {
            projection.report.evidence_refs_truncated = true;
            projection.report.omitted_evidence_refs_lower_bound = projection
                .report
                .omitted_evidence_refs_lower_bound
                .saturating_add(extra);
            require_projected_reason(
                &mut projection.report,
                FindingIncompleteReason::EvidenceTruncated,
            );
        }
        projection.report_detail_omitted = true;
        validate_taint_pair_budget(&projection, budget, limits)?;
    }
    Ok(projection)
}

fn validate_typestate_projection_budget(
    projection: &ValidatedTypestateProjection,
    budget: &PolicyBudget,
    limits: EffectiveReportLimits,
) -> Result<(), ProjectionAuthorityError> {
    if projection.witness_refs.len() > limits.witnesses_per_finding {
        return Err(ProjectionAuthorityError::ReportBudgetExceeded {
            field: "witness_references",
            limit: limits.witnesses_per_finding,
        });
    }
    validate_projected_evidence_ref_budget(&projection.report, HashSet::new(), budget, limits)
}

#[cfg(test)]
fn validate_typestate_projection(
    authority: &TypestateProjectionAuthority<'_>,
    projection: TypestateProjectedFinding,
    budget: &PolicyBudget,
    limits: EffectiveReportLimits,
) -> Result<ValidatedTypestateProjection, ProjectionAuthorityError> {
    let projection = validate_typestate_projection_shape(authority, projection, budget)?;
    validate_typestate_projection_budget(&projection, budget, limits)?;
    Ok(projection)
}

fn validate_typestate_projection_for_report(
    authority: &TypestateProjectionAuthority<'_>,
    projection: TypestateProjectedFinding,
    budget: &PolicyBudget,
    limits: EffectiveReportLimits,
) -> Result<ValidatedTypestateProjection, ProjectionAuthorityError> {
    let mut projection = validate_typestate_projection_shape(authority, projection, budget)?;
    if let Err(error) = validate_typestate_projection_budget(&projection, budget, limits) {
        if !error.is_retention_budget_loss() {
            return Err(error);
        }
        projection.witness_refs_truncated |= !projection.witness_refs.is_empty();
        projection.witness_refs = Vec::new();
        projection.model_attribution = projection
            .model_attribution
            .map(|value| value.without_detail());
        omit_projected_report_detail(&mut projection.report);
        projection.report_detail_omitted = true;
        validate_typestate_projection_budget(&projection, budget, limits)?;
    }
    Ok(projection)
}

#[cfg(test)]
fn validate_projected_report(
    report: ProjectedFindingReport,
    reasons: Vec<FindingIncompleteReason>,
    budget: &PolicyBudget,
    limits: EffectiveReportLimits,
) -> Result<ProjectedFindingReport, ProjectionAuthorityError> {
    let report = validate_projected_report_shape(report, reasons)?;
    validate_report_related_and_witness_budgets(&report, budget, limits)?;
    Ok(report)
}

fn validate_taint_pair_shape(
    facts: TaintPolicyProjectionFacts,
    mut pair: TaintPairProjection,
) -> Result<ValidatedTaintPairProjection, ProjectionAuthorityError> {
    if pair.source_endpoint != facts.source_facts[0].source_endpoint {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "taint_pair_source_endpoint",
        });
    }
    let mut scenarios = facts
        .source_facts
        .iter()
        .flat_map(|fact| fact.source_scenario_ids.iter().cloned())
        .collect::<Vec<_>>();
    scenarios.sort();
    scenarios.dedup();
    let scenario_set_hash =
        super::cvss::SourceScenarioSetHash::try_from_scenarios(scenarios.clone())
            .map_err(ProjectionAuthorityError::InvalidProjectionFacts)?;
    if let Some(anchor) = pair.anchor.strong_fields()
        && (anchor.source_endpoint_analysis_projection_hash()
            != facts.source_facts[0].source_endpoint_analysis_projection_hash
            || anchor.sink_endpoint_analysis_projection_hash()
                != facts.sink_endpoint_analysis_projection_hash
            || anchor.source_scenario_set_hash() != scenario_set_hash)
    {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "taint_anchor",
        });
    }

    let mut expected_origin_memberships = facts
        .source_facts
        .iter()
        .flat_map(|fact| {
            fact.source_scenario_ids
                .iter()
                .cloned()
                .map(|scenario| (fact.source_label.clone(), scenario))
        })
        .collect::<HashSet<_>>();
    let fact_by_membership = facts
        .source_facts
        .iter()
        .flat_map(|fact| {
            fact.source_scenario_ids
                .iter()
                .cloned()
                .map(move |scenario| ((fact.source_label.clone(), scenario), fact))
        })
        .collect::<HashMap<_, _>>();
    let mut origins = Vec::with_capacity(pair.origins.len());
    for origin in pair.origins {
        if origin.source_endpoint != pair.source_endpoint {
            return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_origin_source_endpoint",
            });
        }
        let membership = (origin.source_label.clone(), origin.scenario_id.clone());
        let Some(source_fact) = fact_by_membership.get(&membership).copied() else {
            return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_origin_scenario_label",
            });
        };
        if source_fact.source_evidence != origin.source_evidence {
            return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_origin_source_evidence",
            });
        }
        if source_fact.source_threat_model != origin.source_threat_model {
            return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_origin_threat_model",
            });
        }
        if !origin.evidence_refs.contains(&source_fact.evidence_ref) {
            return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_origin_evidence_reference",
            });
        }
        if !expected_origin_memberships.remove(&membership) {
            return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "duplicate_taint_origin_membership",
            });
        }
        origins.push(
            TaintOriginEvidence::try_new_with_threat_model(
                origin.source_endpoint,
                origin.source_label,
                origin.source_threat_model,
                origin.source_evidence,
                origin.primary,
                origin.scenario_id,
                origin.evidence_refs,
                origin.certainty,
            )
            .map_err(ProjectionAuthorityError::InvalidProjectionFacts)?,
        );
    }
    if !pair.origins_truncated && !expected_origin_memberships.is_empty() {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "taint_origin_coverage",
        });
    }
    validate_witness_references_shape(
        &pair.witness_refs,
        pair.witness_refs_truncated,
        &pair.report,
    )?;
    if pair
        .model_attribution
        .as_ref()
        .is_some_and(|attribution| attribution.validate().is_err())
    {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "model_attribution",
        });
    }
    let mut required_reasons = Vec::new();
    if pair.anchor.stability() == FindingIdentityStability::Weak {
        required_reasons.push(FindingIncompleteReason::StableAnchorWeak);
    }
    if pair.origins_truncated {
        required_reasons.push(FindingIncompleteReason::OriginsTruncated);
    }
    if pair.witness_refs_truncated {
        required_reasons.push(FindingIncompleteReason::WitnessTruncated);
    }
    pair.report = validate_projected_report_shape(pair.report, required_reasons)?;
    Ok(ValidatedTaintPairProjection {
        report_detail_omitted: false,
        facts,
        analysis_finding_id: pair.analysis_finding_id,
        anchor: pair.anchor,
        sink: pair.sink,
        origins,
        origins_truncated: pair.origins_truncated,
        witness_refs: pair.witness_refs,
        witness_refs_truncated: pair.witness_refs_truncated,
        model_attribution: pair.model_attribution,
        report: pair.report,
    })
}

fn validate_typestate_projection_shape(
    authority: &TypestateProjectionAuthority<'_>,
    mut projection: TypestateProjectedFinding,
    budget: &PolicyBudget,
) -> Result<ValidatedTypestateProjection, ProjectionAuthorityError> {
    if !projection.report.value_type_barrier_notes.is_empty() {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "value_type_barrier_notes",
        });
    }
    let facts = validate_typestate_facts(authority, projection.facts, budget)?;
    if let Some(anchor) = projection.anchor.strong_fields()
        && (anchor.protocol_hash() != facts.protocol_hash
            || anchor.scenario_set_hash() != facts.scenario_set_hash
            || facts.violation_site.as_ref() != Some(anchor.violation_site_identity())
            || anchor.violation_hash()
                != typestate_violation_hash(
                    &facts.violation,
                    anchor.violation_site_identity(),
                    facts.scenario_set_hash,
                ))
    {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "typestate_anchor",
        });
    }
    if let Some(site) = &facts.violation_site
        && site.path().as_str() != projection.report.primary.path()
    {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "typestate_primary_site",
        });
    }
    validate_witness_references_shape(
        &projection.witness_refs,
        projection.witness_refs_truncated,
        &projection.report,
    )?;
    if projection
        .model_attribution
        .as_ref()
        .is_some_and(|attribution| attribution.validate().is_err())
    {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "model_attribution",
        });
    }
    let mut required_reasons = Vec::new();
    if projection.anchor.stability() == FindingIdentityStability::Weak {
        required_reasons.push(FindingIncompleteReason::StableAnchorWeak);
    }
    if projection.witness_refs_truncated {
        required_reasons.push(FindingIncompleteReason::WitnessTruncated);
    }
    projection.report = validate_projected_report_shape(projection.report, required_reasons)?;
    Ok(ValidatedTypestateProjection {
        report_detail_omitted: false,
        facts,
        analysis_finding_id: projection.analysis_finding_id,
        anchor: projection.anchor,
        subject: projection.subject,
        witness_refs: projection.witness_refs,
        witness_refs_truncated: projection.witness_refs_truncated,
        model_attribution: projection.model_attribution,
        report: projection.report,
    })
}

fn validate_projected_evidence_ref_budget(
    report: &ProjectedFindingReport,
    mut distinct_refs: HashSet<EvidenceRef>,
    budget: &PolicyBudget,
    report_limits: EffectiveReportLimits,
) -> Result<(), ProjectionAuthorityError> {
    validate_report_related_and_witness_budgets(report, budget, report_limits)?;
    let limit = budget.max_evidence_refs_per_finding();
    if distinct_refs.len() > limit {
        return Err(ProjectionAuthorityError::ReportBudgetExceeded {
            field: "evidence_references",
            limit,
        });
    }
    let mut retain = |reference: &EvidenceRef| {
        distinct_refs.insert(reference.clone());
        if distinct_refs.len() > limit {
            return Err(ProjectionAuthorityError::ReportBudgetExceeded {
                field: "evidence_references",
                limit,
            });
        }
        Ok::<(), ProjectionAuthorityError>(())
    };
    for reference in report.proof.evidence_refs() {
        retain(reference)?;
    }
    for related in &report.related {
        for reference in related.evidence_refs() {
            retain(reference)?;
        }
    }
    for witness in &report.witnesses {
        for step in witness.steps() {
            for reference in step.evidence_refs() {
                retain(reference)?;
            }
        }
    }
    Ok(())
}

fn validate_report_related_and_witness_budgets(
    report: &ProjectedFindingReport,
    budget: &PolicyBudget,
    report_limits: EffectiveReportLimits,
) -> Result<(), ProjectionAuthorityError> {
    if report.related.len() > budget.max_related_locations_per_finding() {
        return Err(ProjectionAuthorityError::ReportBudgetExceeded {
            field: "related_locations",
            limit: budget.max_related_locations_per_finding(),
        });
    }
    if report.witnesses.len() > report_limits.witnesses_per_finding {
        return Err(ProjectionAuthorityError::ReportBudgetExceeded {
            field: "witnesses",
            limit: report_limits.witnesses_per_finding,
        });
    }
    if report
        .witnesses
        .iter()
        .any(|witness| witness.steps().len() > report_limits.witness_steps)
    {
        return Err(ProjectionAuthorityError::ReportBudgetExceeded {
            field: "witness_steps",
            limit: report_limits.witness_steps,
        });
    }
    if report.witnesses.iter().any(|witness| {
        usize::try_from(witness.retained_bytes()).unwrap_or(usize::MAX)
            > report_limits.witness_bytes
    }) {
        return Err(ProjectionAuthorityError::ReportBudgetExceeded {
            field: "witness_bytes",
            limit: report_limits.witness_bytes,
        });
    }
    Ok(())
}

fn validate_projected_report_shape(
    mut report: ProjectedFindingReport,
    mut required_reasons: Vec<FindingIncompleteReason>,
) -> Result<ProjectedFindingReport, ProjectionAuthorityError> {
    report.value_type_barrier_notes.validate().map_err(|_| {
        ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "value_type_barrier_notes",
        }
    })?;
    if report.related_truncated != (report.omitted_related_locations_lower_bound > 0) {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "related_location_truncation",
        });
    }
    if report.evidence_refs_truncated != (report.omitted_evidence_refs_lower_bound > 0) {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "evidence_reference_truncation",
        });
    }
    if report.witnesses_truncated != (report.omitted_witnesses_lower_bound > 0) {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "witness_truncation",
        });
    }
    let mut witness_ids = report
        .witnesses
        .iter()
        .map(|witness| witness.id().clone())
        .collect::<Vec<_>>();
    witness_ids.sort();
    if witness_ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "duplicate_witness_id",
        });
    }
    if report.related_truncated {
        required_reasons.push(FindingIncompleteReason::RelatedLocationsTruncated);
    }
    if report.evidence_refs_truncated {
        required_reasons.push(FindingIncompleteReason::EvidenceTruncated);
    }
    if report.proof.state() != ProofState::Proven {
        required_reasons.push(FindingIncompleteReason::ProofPartial);
    }
    if report.witnesses_truncated || report.witnesses.iter().any(BoundedWitness::truncated) {
        required_reasons.push(FindingIncompleteReason::WitnessTruncated);
    }
    required_reasons.extend_from_slice(report.completeness.reasons());
    required_reasons.sort();
    required_reasons.dedup();
    report.completeness = if required_reasons.is_empty() {
        FindingCompleteness::Complete
    } else {
        FindingCompleteness::partial(required_reasons).map_err(|_| {
            ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "finding_completeness",
            }
        })?
    };
    report.certainty = match report.certainty {
        FindingCertainty::Definite => FindingCertainty::Definite,
        FindingCertainty::Possible { reasons } => {
            FindingCertainty::possible(reasons).map_err(|_| {
                ProjectionAuthorityError::FindingEnvelopeMismatch {
                    field: "finding_certainty",
                }
            })?
        }
    };
    Ok(report)
}

fn validate_witness_references_shape(
    witness_refs: &[WitnessId],
    witness_refs_truncated: bool,
    report: &ProjectedFindingReport,
) -> Result<(), ProjectionAuthorityError> {
    let mut refs = witness_refs.to_vec();
    refs.sort();
    let mut retained = report
        .witnesses
        .iter()
        .map(|witness| witness.id().clone())
        .collect::<Vec<_>>();
    retained.sort();
    if refs.windows(2).any(|pair| pair[0] == pair[1])
        || retained.windows(2).any(|pair| pair[0] == pair[1])
        || refs != retained
        || witness_refs_truncated != report.witnesses_truncated
    {
        return Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
            field: "witness_references",
        });
    }
    Ok(())
}

struct PartialProjection<T> {
    value: Option<T>,
    rejections: Vec<ProjectionAuthorityError>,
    omitted_finding_ids: HashSet<PolicyFindingId>,
    retention_omitted_finding_ids: HashSet<PolicyFindingId>,
    retention_omitted_records: u64,
}

struct PartialTaintFacts {
    value: Option<TaintPolicyProjectionFacts>,
    rejections: Vec<ProjectionAuthorityError>,
    invalid_source_endpoints: HashSet<ResolvedEndpointIdentity>,
}

fn validate_taint_facts(
    authority: &TaintProjectionAuthority<'_>,
    facts: TaintPolicyProjectionFacts,
    budget: &PolicyBudget,
) -> Result<PartialTaintFacts, ProjectionAuthorityError> {
    let facts = facts
        .try_normalized(budget)
        .map_err(ProjectionAuthorityError::InvalidProjectionFacts)?;
    let sink = authority
        .spec
        .sinks
        .iter()
        .find(|sink| sink.identity == facts.sink_endpoint)
        .ok_or(ProjectionAuthorityError::UnknownTaintSink)?;
    if sink.semantic_hash != facts.sink_endpoint_semantic_hash
        || sink.analysis_projection_hash != facts.sink_endpoint_analysis_projection_hash
    {
        return Err(ProjectionAuthorityError::EndpointHashMismatch { role: "taint sink" });
    }
    if sink.definition.display_name != facts.sink_display_name
        || sink.definition.categories != facts.sink_categories
        || sink.definition.tags != facts.sink_tags
        || sink.definition.impacts != facts.sink_impacts
    {
        return Err(ProjectionAuthorityError::EndpointModelMismatch { role: "taint sink" });
    }
    if facts
        .reached_source_labels
        .iter()
        .any(|label| !sink.definition.accepts.contains(label))
    {
        return Err(ProjectionAuthorityError::SinkRejectedReachedLabel);
    }

    let mut scenario_owners = HashMap::new();
    for source_fact in &facts.source_facts {
        for scenario in &source_fact.source_scenario_ids {
            scenario_owners
                .entry(scenario.clone())
                .or_insert_with(Vec::new)
                .push(source_fact.source_endpoint.clone());
        }
    }
    let colliding_scenarios = scenario_owners
        .into_iter()
        .filter_map(|(scenario, mut owners)| {
            owners.sort();
            owners.dedup();
            (owners.len() > 1).then_some(scenario)
        })
        .collect::<HashSet<_>>();
    let mut valid_source_facts = Vec::with_capacity(facts.source_facts.len());
    let mut rejections = Vec::new();
    let mut invalid_source_endpoints = HashSet::new();
    for source_fact in facts.source_facts.iter().cloned() {
        let source_endpoint = source_fact.source_endpoint.clone();
        // A projected origin endpoint is either a declared source or a
        // declared parameter entry point; execution-only roots cannot mint facts.
        let source = authority
            .spec
            .sources
            .iter()
            .chain(authority.spec.entry_points.iter())
            .find(|source| source.identity == source_fact.source_endpoint)
            .ok_or(ProjectionAuthorityError::UnknownTaintSource);
        let source = match source {
            Ok(source) => source,
            Err(error) => {
                invalid_source_endpoints.insert(source_endpoint);
                rejections.push(error);
                continue;
            }
        };
        if source.semantic_hash != source_fact.source_endpoint_semantic_hash
            || source.analysis_projection_hash
                != source_fact.source_endpoint_analysis_projection_hash
        {
            invalid_source_endpoints.insert(source_endpoint);
            rejections.push(ProjectionAuthorityError::EndpointHashMismatch {
                role: "taint source",
            });
            continue;
        }
        if source.definition.display_name != source_fact.source_display_name
            || source.definition.categories != source_fact.source_categories
            || source.definition.threat_model != source_fact.source_threat_model
            || source.definition.evidence != source_fact.source_evidence
            || !source.definition.labels.contains(&source_fact.source_label)
        {
            invalid_source_endpoints.insert(source_endpoint);
            rejections.push(ProjectionAuthorityError::EndpointModelMismatch {
                role: "taint source",
            });
            continue;
        }
        let collides = source_fact
            .source_scenario_ids
            .iter()
            .any(|scenario| colliding_scenarios.contains(scenario));
        if collides {
            invalid_source_endpoints.insert(source_endpoint);
            rejections.push(ProjectionAuthorityError::SourceScenarioIdentityCollision);
            continue;
        }
        valid_source_facts.push(source_fact);
    }
    valid_source_facts.retain(|fact| !invalid_source_endpoints.contains(&fact.source_endpoint));
    if valid_source_facts.is_empty() {
        return Ok(PartialTaintFacts {
            value: None,
            rejections,
            invalid_source_endpoints,
        });
    }
    if rejections.is_empty() {
        return Ok(PartialTaintFacts {
            value: Some(facts),
            rejections,
            invalid_source_endpoints,
        });
    }
    let rebuilt = TaintPolicyProjectionFacts::try_new(
        facts.sink_endpoint,
        facts.sink_endpoint_semantic_hash,
        facts.sink_endpoint_analysis_projection_hash,
        facts.sink_display_name,
        facts.sink_categories,
        facts.sink_tags,
        facts.sink_impacts,
        facts.reached_source_labels,
        valid_source_facts,
        budget,
    )
    .map_err(ProjectionAuthorityError::InvalidProjectionFacts)?;
    Ok(PartialTaintFacts {
        value: Some(rebuilt),
        rejections,
        invalid_source_endpoints,
    })
}

fn validate_typestate_facts(
    authority: &TypestateProjectionAuthority<'_>,
    facts: TypestatePolicyProjectionFacts,
    budget: &PolicyBudget,
) -> Result<TypestatePolicyProjectionFacts, ProjectionAuthorityError> {
    let facts = facts
        .try_normalized(budget)
        .map_err(ProjectionAuthorityError::InvalidProjectionFacts)?;
    if facts.authoring_projection_hash != authority.spec.authoring_projection_hash
        || facts.protocol_hash != authority.protocol_hash()
        || facts.binding_plan_hash != authority.binding_plan_hash()
    {
        return Err(ProjectionAuthorityError::CompiledProjectionHashMismatch);
    }
    let subject = authority
        .spec
        .subjects
        .iter()
        .find(|subject| subject.identity == facts.source_endpoint)
        .ok_or(ProjectionAuthorityError::UnknownTypestateSubject)?;
    if subject.semantic_hash != facts.source_endpoint_hash
        || subject.analysis_projection_hash != facts.source_endpoint_analysis_projection_hash
    {
        return Err(ProjectionAuthorityError::EndpointHashMismatch {
            role: "typestate subject",
        });
    }
    let dependency = authority
        .spec
        .endpoint_dependencies
        .iter()
        .find(|dependency| dependency.identity() == &facts.source_endpoint)
        .ok_or(ProjectionAuthorityError::UnknownTypestateSubject)?;
    if dependency.model().display_name != facts.source_display_name
        || dependency.model().categories != facts.source_categories
    {
        return Err(ProjectionAuthorityError::EndpointModelMismatch {
            role: "typestate subject",
        });
    }
    validate_typestate_violation(authority.spec, &facts)?;
    Ok(facts)
}

fn validate_typestate_violation(
    spec: &ResolvedTypestatePolicySpec,
    facts: &TypestatePolicyProjectionFacts,
) -> Result<(), ProjectionAuthorityError> {
    match &facts.violation {
        TypestateViolationEvidence::ErrorTransition {
            event_id,
            endpoint,
            from,
            to,
        } => {
            let event = spec
                .automaton
                .events
                .iter()
                .find(|event| &event.id == event_id)
                .ok_or(ProjectionAuthorityError::UnknownTypestateEvent)?;
            if !event.applies_to_subjects.contains(&facts.source_endpoint) {
                return Err(ProjectionAuthorityError::TypestateSubjectJoinMismatch);
            }
            let trigger_matches = match &event.trigger {
                ResolvedTypestateEventTrigger::Calls { .. }
                | ResolvedTypestateEventTrigger::SemanticEvent { .. } => endpoint.is_none(),
                ResolvedTypestateEventTrigger::MatchEndpoints { endpoints, .. } => endpoint
                    .as_ref()
                    .is_some_and(|endpoint| endpoints.contains(endpoint)),
            };
            if !trigger_matches {
                return Err(ProjectionAuthorityError::TypestateEventJoinMismatch);
            }
            if !spec.automaton.transitions.iter().any(|transition| {
                &transition.from == from && &transition.on == event_id && &transition.to == to
            }) || !spec.automaton.error_states.contains(to)
            {
                return Err(ProjectionAuthorityError::TypestateTransitionJoinMismatch);
            }
        }
        TypestateViolationEvidence::TerminalExpectation {
            expectation_id,
            terminal,
            observed_state,
            expected_states,
        } => {
            let expectation = spec
                .automaton
                .terminal_expectations
                .iter()
                .find(|expectation| &expectation.id == expectation_id)
                .ok_or(ProjectionAuthorityError::UnknownTypestateExpectation)?;
            if !expectation
                .applies_to_subjects
                .contains(&facts.source_endpoint)
            {
                return Err(ProjectionAuthorityError::TypestateSubjectJoinMismatch);
            }
            let trigger_matches = match (&expectation.trigger, terminal) {
                (
                    ResolvedTypestateTerminalTrigger::MatchEndpoints { endpoints, phase },
                    ResolvedTypestateTerminal::Endpoint {
                        endpoint,
                        phase: actual_phase,
                    },
                ) => phase == actual_phase && endpoints.contains(endpoint),
                (
                    ResolvedTypestateTerminalTrigger::SemanticEvent { event },
                    ResolvedTypestateTerminal::SemanticEvent {
                        event: actual_event,
                    },
                ) => event == actual_event,
                _ => false,
            };
            if !trigger_matches
                || &expectation.expected_states != expected_states
                || !spec.automaton.states.contains(observed_state)
                || expected_states.contains(observed_state)
            {
                return Err(ProjectionAuthorityError::TypestateExpectationJoinMismatch);
            }
        }
    }
    Ok(())
}

fn record_rejection(
    error: ProjectionAuthorityError,
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    completion: &mut PolicyRunCompletion,
    budget: &PolicyBudget,
) {
    if matches!(
        error,
        ProjectionAuthorityError::DuplicateProjectionIdentity
            | ProjectionAuthorityError::ConflictingProjectionPayload { .. }
    ) {
        *completion = PolicyRunCompletion::Failed {
            reasons: vec![PolicyFailureReason::InternalInvariant],
        };
        diagnostics.record_typed_cause(
            &PolicyDiagnosticCode::EvaluationFailure,
            PolicyDiagnosticImpact::RunFailed,
            crate::finding::PolicyDiagnosticExecutionCause::Other,
        );
        let diagnostic = PolicyDiagnostic::try_new_in_family(
            PolicyDiagnosticCode::EvaluationFailure,
            PolicyDiagnosticSeverity::Error,
            PolicyDiagnosticImpact::RunFailed,
            format!("analysis projection rejected: {}", error.family()),
            format!("analysis projection rejected: {error}"),
            None,
            Vec::new(),
            crate::RelatedLocationOmissions::Known(0),
        );
        if let Ok(diagnostic) = diagnostic {
            let diagnostic = diagnostic
                .with_policy_execution_cause(crate::finding::PolicyDiagnosticExecutionCause::Other);
            *diagnostics_truncated |=
                insert_policy_diagnostic_bounded(diagnostics, diagnostic, budget.max_diagnostics());
        } else {
            diagnostics.record_omitted_severity(PolicyDiagnosticSeverity::Error);
            *diagnostics_truncated = true;
        }
        return;
    }
    if matches!(
        completion,
        PolicyRunCompletion::Unsupported { .. } | PolicyRunCompletion::Failed { .. }
    ) {
        return;
    }
    let incomplete_reason = match &error {
        ProjectionAuthorityError::ProjectionCountBudget { .. } => {
            PolicyIncompleteReason::BatchFindingLimit
        }
        ProjectionAuthorityError::ReportBudgetExceeded { .. } => {
            PolicyIncompleteReason::ReportRetentionBudget
        }
        ProjectionAuthorityError::InvalidProjectionFacts(
            FutureEvidenceError::ProjectionScenarioMembershipBudget { .. },
        ) => PolicyIncompleteReason::ProjectionScenarioMembershipBudget,
        _ => PolicyIncompleteReason::CapabilityIncomplete,
    };
    completion.mark_inconclusive(incomplete_reason);
    let code = match &error {
        ProjectionAuthorityError::ProjectionCountBudget { .. } => {
            PolicyDiagnosticCode::BatchFindingLimit
        }
        ProjectionAuthorityError::ReportBudgetExceeded { .. } => {
            PolicyDiagnosticCode::ReportRetentionBudget
        }
        ProjectionAuthorityError::InvalidProjectionFacts(
            FutureEvidenceError::ProjectionScenarioMembershipBudget { .. },
        ) => PolicyDiagnosticCode::ProjectionScenarioMembershipBudget,
        _ => PolicyDiagnosticCode::EvaluationFailure,
    };
    let execution_cause = match incomplete_reason {
        PolicyIncompleteReason::ReportRetentionBudget => {
            crate::finding::PolicyDiagnosticExecutionCause::FindingRetention
        }
        PolicyIncompleteReason::BatchFindingLimit
        | PolicyIncompleteReason::ProjectionScenarioMembershipBudget => {
            crate::finding::PolicyDiagnosticExecutionCause::Known(Some(
                brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
            ))
        }
        _ => crate::finding::PolicyDiagnosticExecutionCause::Other,
    };
    diagnostics.record_typed_cause(
        &code,
        PolicyDiagnosticImpact::RunIncomplete,
        execution_cause,
    );
    let diagnostic = PolicyDiagnostic::try_new_in_family(
        code,
        PolicyDiagnosticSeverity::Warning,
        PolicyDiagnosticImpact::RunIncomplete,
        format!("analysis projection rejected: {}", error.family()),
        format!("analysis projection rejected: {error}"),
        None,
        Vec::new(),
        crate::RelatedLocationOmissions::Known(0),
    );
    if let Ok(diagnostic) = diagnostic {
        let diagnostic = diagnostic.with_policy_execution_cause(execution_cause);
        *diagnostics_truncated |=
            insert_policy_diagnostic_bounded(diagnostics, diagnostic, budget.max_diagnostics());
    } else {
        diagnostics.record_omitted_severity(PolicyDiagnosticSeverity::Warning);
        *diagnostics_truncated = true;
    }
}

fn completion_with_projection_sites(
    completion: PolicyRunCompletion,
    sites: brokk_bifrost_rql_api::structural::results::GapSiteAccumulator<PolicyIncompleteReason>,
) -> PolicyRunCompletion {
    match completion {
        PolicyRunCompletion::Inconclusive { reasons, scope, .. } => {
            let sites = sites.map_groups(|reason| reasons.contains(reason).then_some(*reason));
            crate::evaluator::completion_with_policy_sites(reasons, scope, sites)
        }
        other => other,
    }
}

fn weak_anchor_site(
    location: &PolicySourceLocation,
) -> Option<brokk_bifrost_rql_api::structural::results::GapSite> {
    use brokk_bifrost_rql_api::structural::results::{GapSite, GapSiteLocation};
    let path =
        brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::new(location.path())
            .ok()?;
    let lines = location.region().and_then(|region| {
        let start = u32::try_from(region.start_line()).ok()?;
        let end = if region.end_column() == 1 && region.end_line() > region.start_line() {
            region.end_line() - 1
        } else {
            region.end_line()
        };
        Some((start, u32::try_from(end).ok()?))
    });
    GapSite::site(
        path,
        GapSiteLocation::new(None, lines),
        "A finding lacks an exact stable source anchor.",
    )
}

fn record_weak_anchor(
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    completion: &mut PolicyRunCompletion,
    budget: &PolicyBudget,
) {
    if matches!(
        completion,
        PolicyRunCompletion::Unsupported { .. } | PolicyRunCompletion::Failed { .. }
    ) {
        return;
    }
    completion.mark_inconclusive(PolicyIncompleteReason::StableAnchorUnavailable);
    record_projection_diagnostic(
        PolicyDiagnosticCode::StableAnchorUnavailable,
        "analysis projection has no stable semantic finding anchor",
        diagnostics,
        diagnostics_truncated,
        budget,
    );
}

fn record_projection_diagnostic(
    code: PolicyDiagnosticCode,
    message: &str,
    diagnostics: &mut PolicyDiagnostics,
    diagnostics_truncated: &mut bool,
    budget: &PolicyBudget,
) {
    diagnostics.record_typed_cause(
        &code,
        PolicyDiagnosticImpact::RunIncomplete,
        crate::finding::PolicyDiagnosticExecutionCause::Known(None),
    );
    *diagnostics_truncated |= insert_policy_diagnostic_bounded(
        diagnostics,
        super::evaluator::incomplete_run_diagnostic(code, message).with_execution_cause(None),
        budget.max_diagnostics(),
    );
}

#[derive(Debug)]
pub(crate) enum ProjectionAuthorityError {
    MissingResolvedSpecification { analysis_type: PolicyAnalysisType },
    AuthorityMismatch,
    InvalidProjectionFacts(FutureEvidenceError),
    FindingEnvelopeMismatch { field: &'static str },
    UnknownTaintSource,
    UnknownTaintSink,
    UnknownTypestateSubject,
    EndpointHashMismatch { role: &'static str },
    EndpointModelMismatch { role: &'static str },
    SinkRejectedReachedLabel,
    SourceScenarioIdentityCollision,
    DuplicateProjectionIdentity,
    ConflictingProjectionPayload { finding_id: PolicyFindingId },
    ProjectionCountBudget { max_items: usize },
    ReportBudgetExceeded { field: &'static str, limit: usize },
    CompiledProjectionHashMismatch,
    UnknownTypestateEvent,
    UnknownTypestateExpectation,
    TypestateSubjectJoinMismatch,
    TypestateEventJoinMismatch,
    TypestateTransitionJoinMismatch,
    TypestateExpectationJoinMismatch,
}

impl ProjectionAuthorityError {
    fn is_retention_budget_loss(&self) -> bool {
        matches!(
            self,
            Self::ProjectionCountBudget { .. }
                | Self::ReportBudgetExceeded { .. }
                | Self::InvalidProjectionFacts(
                    FutureEvidenceError::ProjectionScenarioMembershipBudget { .. }
                )
        )
    }

    /// The rejection's reason family: the part that repeats across findings,
    /// without the exact limit value or the analysis error text that makes one
    /// rejection unique. A capped diagnostic list is folded on this, so it must
    /// stay stable across sites (#2356).
    fn family(&self) -> String {
        match self {
            Self::MissingResolvedSpecification { .. } => {
                "loaded policy is missing its resolved specification".to_owned()
            }
            Self::AuthorityMismatch => "projection batch sealed for another authority".to_owned(),
            Self::InvalidProjectionFacts(_) => "invalid projection facts".to_owned(),
            Self::FindingEnvelopeMismatch { field } => {
                format!("projected finding envelope has an invalid {field} join")
            }
            Self::UnknownTaintSource => "projection names an unknown taint source".to_owned(),
            Self::UnknownTaintSink => "projection names an unknown taint sink".to_owned(),
            Self::UnknownTypestateSubject => {
                "projection names an unknown typestate subject".to_owned()
            }
            Self::EndpointHashMismatch { role } => format!("{role} projection hash mismatch"),
            Self::EndpointModelMismatch { role } => format!("{role} projection model mismatch"),
            Self::SinkRejectedReachedLabel => {
                "taint sink does not accept every reported reached label".to_owned()
            }
            Self::SourceScenarioIdentityCollision => {
                "source scenario identity collision".to_owned()
            }
            Self::DuplicateProjectionIdentity => "duplicate projection identity".to_owned(),
            Self::ConflictingProjectionPayload { .. } => {
                "conflicting projection payload for one finding identity".to_owned()
            }
            Self::ProjectionCountBudget { .. } => {
                "projection count exceeds the host limit".to_owned()
            }
            Self::ReportBudgetExceeded { field, .. } => {
                format!("projected {field} exceeds the effective report limit")
            }
            Self::CompiledProjectionHashMismatch => {
                "typestate projection is not bound to its compilation hashes".to_owned()
            }
            Self::UnknownTypestateEvent => "typestate event is unknown".to_owned(),
            Self::UnknownTypestateExpectation => "typestate expectation is unknown".to_owned(),
            Self::TypestateSubjectJoinMismatch => "typestate subject join mismatch".to_owned(),
            Self::TypestateEventJoinMismatch => "typestate event join mismatch".to_owned(),
            Self::TypestateTransitionJoinMismatch => {
                "typestate transition join mismatch".to_owned()
            }
            Self::TypestateExpectationJoinMismatch => {
                "typestate expectation join mismatch".to_owned()
            }
        }
    }
}

impl fmt::Display for ProjectionAuthorityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingResolvedSpecification { analysis_type } => {
                write!(formatter, "loaded {analysis_type:?} policy is missing its resolved specification")
            }
            Self::AuthorityMismatch => formatter.write_str(
                "analysis adapter returned a projection batch sealed for another policy or compilation",
            ),
            Self::InvalidProjectionFacts(error) => write!(formatter, "invalid projection facts: {error}"),
            Self::FindingEnvelopeMismatch { field } => {
                write!(formatter, "projected finding envelope has an invalid {field} join")
            }
            Self::UnknownTaintSource => formatter.write_str("projection names an unknown taint source"),
            Self::UnknownTaintSink => formatter.write_str("projection names an unknown taint sink"),
            Self::UnknownTypestateSubject => {
                formatter.write_str("projection names an unknown typestate subject")
            }
            Self::EndpointHashMismatch { role } => {
                write!(formatter, "{role} projection hashes do not match the loaded policy")
            }
            Self::EndpointModelMismatch { role } => {
                write!(formatter, "{role} projection model does not match the loaded policy")
            }
            Self::SinkRejectedReachedLabel => {
                formatter.write_str("taint sink does not accept every reported reached label")
            }
            Self::SourceScenarioIdentityCollision => formatter.write_str(
                "one source scenario identity is attributed to distinct source endpoints",
            ),
            Self::DuplicateProjectionIdentity => formatter.write_str(
                "multiple projection envelopes claim the same semantic finding identity",
            ),
            Self::ConflictingProjectionPayload { finding_id } => write!(
                formatter,
                "projection envelopes for finding identity {finding_id} carry conflicting payloads",
            ),
            Self::ProjectionCountBudget { max_items } => {
                write!(formatter, "projection count exceeds the host limit of {max_items}")
            }
            Self::ReportBudgetExceeded { field, limit } => {
                write!(formatter, "projected {field} exceeds the effective report limit of {limit}")
            }
            Self::CompiledProjectionHashMismatch => formatter.write_str(
                "typestate projection is not bound to the loaded authoring, protocol, and binding-plan hashes",
            ),
            Self::UnknownTypestateEvent => formatter.write_str("typestate event is unknown"),
            Self::UnknownTypestateExpectation => {
                formatter.write_str("typestate expectation is unknown")
            }
            Self::TypestateSubjectJoinMismatch => {
                formatter.write_str("typestate rule does not apply to the projected subject")
            }
            Self::TypestateEventJoinMismatch => {
                formatter.write_str("typestate event endpoint join does not match its trigger")
            }
            Self::TypestateTransitionJoinMismatch => formatter
                .write_str("typestate error transition does not match the loaded automaton"),
            Self::TypestateExpectationJoinMismatch => formatter
                .write_str("typestate terminal violation does not match the loaded expectation"),
        }
    }
}

impl std::error::Error for ProjectionAuthorityError {}

#[cfg(test)]
mod tests {
    mod contract_tests;
    use super::*;
    use crate::definition::{
        PolicySemanticEvent, TaintLabel, TypestateExitScope, TypestateExpectationId,
        TypestateStateId,
    };
    use crate::finding::{ProofReason, WitnessStep, WitnessStepKind};
    use crate::finding_identity::{
        AnalysisEventRef, AnalysisFindingId, AnalysisSubjectRef, EvidenceRef, SourceScenarioId,
        StableSemanticIdentity, TypestateScenarioId,
    };
    use crate::future_evidence::{
        ResolvedTypestateTerminal, TaintSourceProjectionFact, TypestatePolicyProjectionFacts,
    };
    use crate::registry::PolicyRegistry;
    use crate::resolved::{ResolvedTaintEndpoint, ResolvedTaintSourceDefinition};
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
    use brokk_bifrost_test_macros::hardwon;
    use sha2::Digest;

    fn taint_policy(id: &str) -> String {
        taint_policy_with_report(id, "")
    }

    fn taint_policy_with_report(id: &str, report: &str) -> String {
        format!(
            r#"(policy
              :id "{id}"
              :name "Taint authority"
              :message (generated-message :relation can-reach)
              :severity warning
              {report}
              :analysis (analysis
                :type taint
                :mode may
                :sources (endpoint-set :entries [
                  (source :id alpha :display-name "alpha input" :categories [input.alpha]
                    :selector (rql (name "alpha")) :bind return-value
                    :labels [untrusted confidential secret])
                  (source :id beta :display-name "beta input" :categories [input.beta]
                    :selector (rql (name "beta")) :bind return-value :labels [untrusted])
                  (source :id gamma :display-name "gamma input" :categories [input.gamma]
                    :selector (rql (name "gamma")) :bind return-value :labels [untrusted])])
                :sinks (endpoint-set :entries [
                  (sink :id store :display-name "sensitive store" :categories [data.sensitive]
                    :selector (rql (name "store")) :dangerous-operand matched-value
                    :accepts [untrusted confidential secret])])))"#
        )
    }

    fn registry(sources: &[(&str, String)]) -> PolicyRegistry {
        crate::test_support::registry_with_policies(sources, "test policy must load")
    }

    fn source_fact(
        source: &ResolvedTaintEndpoint<ResolvedTaintSourceDefinition>,
        scenario: &str,
    ) -> TaintSourceProjectionFact {
        source_fact_with_label(source, "untrusted", scenario)
    }

    fn source_fact_with_label(
        source: &ResolvedTaintEndpoint<ResolvedTaintSourceDefinition>,
        label: &str,
        scenario: &str,
    ) -> TaintSourceProjectionFact {
        crate::test_support::taint_source_projection_fact(
            source.identity.clone(),
            source.semantic_hash,
            source.analysis_projection_hash,
            source.definition.display_name.clone(),
            source.definition.categories.clone(),
            TaintLabel::new(label).unwrap(),
            source.definition.evidence.clone(),
            vec![SourceScenarioId::try_new("test", scenario).unwrap()],
            EvidenceRef::try_new("test", scenario).unwrap(),
        )
    }

    fn taint_meeting(
        spec: &ResolvedTaintPolicySpec,
        source_facts: Vec<TaintSourceProjectionFact>,
        sink_display_name: Option<&str>,
    ) -> TaintPolicyProjectionFacts {
        let sink = &spec.sinks[0];
        let mut labels = source_facts
            .iter()
            .map(|fact| fact.source_label.clone())
            .collect::<Vec<_>>();
        labels.sort();
        labels.dedup();
        TaintPolicyProjectionFacts::try_new(
            sink.identity.clone(),
            sink.semantic_hash,
            sink.analysis_projection_hash,
            sink_display_name
                .unwrap_or(&sink.definition.display_name)
                .to_string(),
            sink.definition.categories.clone(),
            sink.definition.tags.clone(),
            sink.definition.impacts.clone(),
            labels,
            source_facts,
            &PolicyBudget::default(),
        )
        .unwrap()
    }

    fn taint_projection_envelope(
        facts: TaintPolicyProjectionFacts,
        pairs: Vec<TaintPairProjection>,
    ) -> TaintProjectedFinding {
        TaintProjectedFinding { facts, pairs }
    }

    fn taint_batch(
        authority: &TaintProjectionAuthority<'_>,
        projections: Vec<TaintProjectedFinding>,
        completion: PolicyRunCompletion,
        diagnostics: PolicyDiagnostics,
        diagnostics_truncated: bool,
        work: PolicyWorkReport,
    ) -> TaintProjectionBatch {
        authority.seal_batch(TaintProjectionPayload {
            gap_sites: Default::default(),
            engine: None,
            scope: None,
            projections,
            completion,
            diagnostics,
            diagnostics_truncated,
            work,
            authored_arm_closures: Vec::new(),
        })
    }

    #[test]
    fn taint_seal_preserves_gap_site_in_completion() {
        use brokk_bifrost_rql_api::structural::results::{GapSite, GapSiteAccumulator};
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let authority =
            TaintProjectionAuthority::from_loaded(registry.policies().next().unwrap()).unwrap();
        let reason = crate::PolicyIncompleteReason::PartialDiscovery;
        let mut sites = GapSiteAccumulator::default();
        sites.record(
            reason,
            GapSite::site(
                WorkspaceRelativePath::new("src/test.rs").unwrap(),
                None,
                "A call could not be resolved.",
            ),
        );
        let batch = authority.seal_batch(TaintProjectionPayload {
            gap_sites: sites,
            engine: None,
            scope: None,
            projections: Vec::new(),
            completion: PolicyRunCompletion::inconclusive(vec![reason]).unwrap(),
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: PolicyWorkReport::default(),
            authored_arm_closures: Vec::new(),
        });
        let validated = validate_taint_batch(&authority, batch, &PolicyBudget::default()).unwrap();
        let value = serde_json::to_value(validated.completion).unwrap();
        assert_eq!(value["gap_sites"]["items"][0]["file"], "src/test.rs");
        assert_eq!(value["scope"]["type"], "run");
    }

    #[test]
    fn weak_anchor_site_uses_inclusive_last_line() {
        use brokk_bifrost_rql_api::structural::results::GapSite;
        let location = PolicySourceLocation::span_from_coordinates(
            WorkspaceRelativePath::new("src/test.rs").unwrap(),
            0,
            10,
            2,
            1,
            4,
            1,
        )
        .unwrap();
        let Some(GapSite::Site {
            location: Some(region),
            ..
        }) = weak_anchor_site(&location)
        else {
            panic!("placed weak anchor expected");
        };
        assert_eq!((region.start_line, region.end_line), (Some(2), Some(3)));
    }

    fn taint_pair(
        facts: &TaintPolicyProjectionFacts,
        source_index: usize,
        sink_key: &str,
    ) -> TaintPairProjection {
        let source_fact = &facts.source_facts[source_index];
        let scenarios = source_fact.source_scenario_ids.clone();
        let scenario_hash =
            super::super::cvss::SourceScenarioSetHash::try_from_scenarios(scenarios.clone())
                .unwrap();
        let sink_identity = StableSemanticIdentity::analyzer_declaration_id(
            "test",
            WorkspaceRelativePath::new("src/test.rs").unwrap(),
            format!(
                "decl:v1:{}",
                brokk_bifrost_analysis::analyzer::canonical_hash::lower_hex_string(
                    &sha2::Sha256::digest(sink_key.as_bytes()).into()
                )
            ),
        )
        .unwrap();
        let anchor = TaintFindingAnchor::strong(
            sink_identity,
            0,
            source_fact.source_endpoint_analysis_projection_hash,
            facts.sink_endpoint_analysis_projection_hash,
            scenario_hash,
        )
        .unwrap();
        let origins = scenarios
            .into_iter()
            .map(|scenario| TaintOriginProjection {
                source_endpoint: source_fact.source_endpoint.clone(),
                source_label: source_fact.source_label.clone(),
                source_threat_model: source_fact.source_threat_model,
                source_evidence: source_fact.source_evidence.clone(),
                primary: crate::test_support::policy_test_location("src/test.rs", 0, 1, 1),
                scenario_id: scenario,
                evidence_refs: vec![source_fact.evidence_ref.clone()],
                certainty: crate::FindingCertainty::Definite,
            })
            .collect();
        TaintPairProjection {
            source_endpoint: source_fact.source_endpoint.clone(),
            analysis_finding_id: AnalysisFindingId::try_new(
                "test",
                format!("finding-{source_index}"),
            )
            .unwrap(),
            anchor,
            sink: AnalysisEventRef::try_new("test", "sink-event").unwrap(),
            reached_labels: vec![source_fact.source_label.clone()],
            origins,
            origins_truncated: false,
            witness_refs: Vec::new(),
            witness_refs_truncated: false,
            model_attribution: None,
            report: crate::test_support::projected_finding_report(
                crate::test_support::policy_test_location("src/test.rs", 0, 1, 1),
                ProofReason::DataflowWitness,
            ),
        }
    }

    #[test]
    fn batch_seal_rejects_cross_policy_replay() {
        let registry = registry(&[
            ("test:target", taint_policy("test.target")),
            ("test:wrong", taint_policy("test.wrong")),
        ]);
        let target = registry
            .policies()
            .find(|policy| policy.definition().metadata.id.as_str() == "test.target")
            .unwrap();
        let wrong = registry
            .policies()
            .find(|policy| policy.definition().metadata.id.as_str() == "test.wrong")
            .unwrap();
        let target_authority = TaintProjectionAuthority::from_loaded(target).unwrap();
        let wrong_authority = TaintProjectionAuthority::from_loaded(wrong).unwrap();
        let batch = taint_batch(
            &wrong_authority,
            Vec::new(),
            PolicyRunCompletion::Complete,
            Vec::new().into(),
            false,
            PolicyWorkReport::default(),
        );

        assert!(matches!(
            validate_taint_batch(&target_authority, batch, &PolicyBudget::default()),
            Err(ProjectionAuthorityError::AuthorityMismatch)
        ));
    }

    #[test]
    fn self_consistent_presentation_spoof_is_rejected_without_forging_a_run() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let fact = source_fact(&authority.spec.sources[0], "alpha");
        let facts = taint_meeting(authority.spec, vec![fact], Some("forged sink"));
        assert!(matches!(
            validate_taint_facts(&authority, facts, &PolicyBudget::default()),
            Err(ProjectionAuthorityError::EndpointModelMismatch { role: "taint sink" })
        ));
    }

    #[test]
    fn scenario_collision_rejects_all_aliasing_sources_order_independently() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let sources = &authority.spec.sources;
        let forward = vec![
            source_fact(&sources[0], "shared"),
            source_fact(&sources[1], "shared"),
            source_fact(&sources[2], "unique"),
        ];
        let mut reverse = forward.clone();
        reverse.reverse();

        let validate = |facts| {
            let meeting = taint_meeting(authority.spec, facts, None);
            validate_taint_facts(&authority, meeting, &PolicyBudget::default()).unwrap()
        };
        let first = validate(forward);
        let second = validate(reverse);

        let first_facts = first.value.unwrap();
        let second_facts = second.value.unwrap();
        assert_eq!(first_facts.source_facts.len(), 1);
        assert_eq!(
            first_facts.source_facts[0].source_endpoint,
            sources[2].identity
        );
        assert_eq!(first_facts.semantic_hash, second_facts.semantic_hash);
        assert_eq!(first.rejections.len(), second.rejections.len());
    }

    #[test]
    fn multiple_invalid_facts_reject_one_source_pair_once_without_partial_retention() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let alpha = &authority.spec.sources[0];
        let beta = &authority.spec.sources[1];
        let valid_alpha = source_fact_with_label(alpha, "untrusted", "alpha-valid");
        let invalid_alpha_display = TaintSourceProjectionFact::try_new(
            alpha.identity.clone(),
            alpha.semantic_hash,
            alpha.analysis_projection_hash,
            "forged alpha display".to_string(),
            alpha.definition.categories.clone(),
            TaintLabel::new("confidential").unwrap(),
            alpha.definition.evidence.clone(),
            vec![SourceScenarioId::try_new("test", "alpha-bad-display").unwrap()],
            EvidenceRef::try_new("test", "alpha-bad-display").unwrap(),
        )
        .unwrap();
        let invalid_alpha_categories = TaintSourceProjectionFact::try_new(
            alpha.identity.clone(),
            alpha.semantic_hash,
            alpha.analysis_projection_hash,
            alpha.definition.display_name.clone(),
            Vec::new(),
            TaintLabel::new("secret").unwrap(),
            alpha.definition.evidence.clone(),
            vec![SourceScenarioId::try_new("test", "alpha-bad-categories").unwrap()],
            EvidenceRef::try_new("test", "alpha-bad-categories").unwrap(),
        )
        .unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![
                valid_alpha,
                invalid_alpha_display,
                invalid_alpha_categories,
                source_fact(beta, "beta-valid"),
            ],
            None,
        );
        let alpha_index = facts
            .source_facts
            .iter()
            .position(|fact| {
                fact.source_endpoint == alpha.identity
                    && fact.source_label == TaintLabel::new("untrusted").unwrap()
            })
            .unwrap();
        let beta_index = facts
            .source_facts
            .iter()
            .position(|fact| fact.source_endpoint == beta.identity)
            .unwrap();
        let mut alpha_pair = taint_pair(&facts, alpha_index, "call:sink");
        alpha_pair.origins_truncated = true;
        let beta_pair = taint_pair(&facts, beta_index, "call:sink");
        let batch = taint_batch(
            &authority,
            vec![taint_projection_envelope(
                facts,
                vec![alpha_pair, beta_pair],
            )],
            PolicyRunCompletion::Complete,
            Vec::new().into(),
            false,
            PolicyWorkReport::default(),
        );

        let validated = validate_taint_batch(&authority, batch, &PolicyBudget::default()).unwrap();

        assert_eq!(validated.projections.len(), 1);
        assert_eq!(
            validated.projections[0].facts.source_facts[0].source_endpoint,
            beta.identity
        );
        assert_eq!(validated.work.omitted_findings_lower_bound(), 1);
        assert!(matches!(
            validated.completion,
            PolicyRunCompletion::Inconclusive { reasons, .. }
                if reasons == vec![PolicyIncompleteReason::CapabilityIncomplete]
        ));
    }

    #[test]
    fn taint_envelope_requires_exact_pair_and_origin_coverage() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![
                source_fact(&authority.spec.sources[0], "alpha"),
                source_fact(&authority.spec.sources[1], "beta"),
            ],
            None,
        );
        let pairs = vec![
            taint_pair(&facts, 0, "call:sink"),
            taint_pair(&facts, 1, "call:sink"),
        ];
        let limits = EffectiveReportLimits::new(authority.report, &PolicyBudget::default());
        let validated = validate_taint_projection(
            &authority,
            taint_projection_envelope(facts.clone(), pairs.clone()),
            &PolicyBudget::default(),
            limits,
        )
        .unwrap();
        assert_eq!(validated.value.unwrap().len(), 2);

        let missing = validate_taint_projection(
            &authority,
            taint_projection_envelope(facts.clone(), vec![pairs[0].clone()]),
            &PolicyBudget::default(),
            limits,
        );
        assert!(matches!(
            missing,
            Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_pair_coverage"
            })
        ));

        let duplicate = validate_taint_projection(
            &authority,
            taint_projection_envelope(
                facts,
                vec![pairs[0].clone(), pairs[0].clone(), pairs[1].clone()],
            ),
            &PolicyBudget::default(),
            limits,
        );
        assert!(matches!(
            duplicate,
            Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_pair_coverage"
            })
        ));
    }

    #[test]
    fn duplicate_envelopes_are_rejected_before_the_deterministic_finding_prefix() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![source_fact(&authority.spec.sources[0], "alpha")],
            None,
        );
        let duplicate =
            taint_projection_envelope(facts.clone(), vec![taint_pair(&facts, 0, "call:duplicate")]);
        let unique =
            taint_projection_envelope(facts.clone(), vec![taint_pair(&facts, 0, "call:unique")]);
        let unique_id =
            PolicyFindingId::from_taint_anchor(&authority.seal.policy_id, &unique.pairs[0].anchor);
        let budget = PolicyBudget::builder()
            .with_max_findings(1)
            .unwrap()
            .build()
            .unwrap();
        let validate = |projections| {
            validate_taint_batch(
                &authority,
                taint_batch(
                    &authority,
                    projections,
                    PolicyRunCompletion::Complete,
                    Vec::new().into(),
                    false,
                    PolicyWorkReport::default(),
                ),
                &budget,
            )
            .unwrap()
        };

        let first = validate(vec![duplicate.clone(), unique.clone(), duplicate.clone()]);
        let second = validate(vec![duplicate.clone(), duplicate, unique]);
        for validated in [&first, &second] {
            assert_eq!(validated.projections.len(), 1);
            assert_eq!(
                PolicyFindingId::from_taint_anchor(
                    &authority.seal.policy_id,
                    &validated.projections[0].anchor,
                ),
                unique_id
            );
            assert_eq!(validated.work.omitted_findings_lower_bound(), 1);
            assert!(matches!(
                &validated.completion,
                PolicyRunCompletion::Failed { reasons }
                    if reasons == &[PolicyFailureReason::InternalInvariant]
            ));
            assert!(validated.diagnostics.iter().any(|diagnostic| {
                diagnostic.code() == &PolicyDiagnosticCode::EvaluationFailure
                    && diagnostic.severity() == PolicyDiagnosticSeverity::Error
                    && diagnostic.impact() == PolicyDiagnosticImpact::RunFailed
            }));
        }
    }

    #[test]
    fn duplicate_multi_pair_taint_envelopes_count_each_distinct_pair_once() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![
                source_fact(&authority.spec.sources[0], "alpha"),
                source_fact(&authority.spec.sources[1], "beta"),
            ],
            None,
        );
        let duplicate = taint_projection_envelope(
            facts.clone(),
            vec![
                taint_pair(&facts, 0, "call:duplicate"),
                taint_pair(&facts, 1, "call:duplicate"),
            ],
        );
        let batch = taint_batch(
            &authority,
            vec![duplicate.clone(), duplicate.clone(), duplicate],
            PolicyRunCompletion::Complete,
            Vec::new().into(),
            false,
            PolicyWorkReport::default(),
        );

        let validated = validate_taint_batch(&authority, batch, &PolicyBudget::default()).unwrap();

        assert!(validated.projections.is_empty());
        assert_eq!(validated.work.omitted_findings_lower_bound(), 2);
    }

    #[test]
    fn truncated_origins_only_lower_finding_completeness() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![source_fact(&authority.spec.sources[0], "alpha")],
            None,
        );
        let mut pair = taint_pair(&facts, 0, "call:sink");
        pair.origins.clear();
        pair.origins_truncated = true;
        let batch = taint_batch(
            &authority,
            vec![taint_projection_envelope(facts, vec![pair])],
            PolicyRunCompletion::Complete,
            Vec::new().into(),
            false,
            PolicyWorkReport::default(),
        );

        let validated = validate_taint_batch(&authority, batch, &PolicyBudget::default()).unwrap();
        assert!(matches!(
            validated.completion,
            PolicyRunCompletion::Complete
        ));
        assert_eq!(
            validated.projections[0].report.completeness.reasons(),
            &[FindingIncompleteReason::OriginsTruncated]
        );
    }

    #[test]
    fn taint_origin_membership_is_exact_and_evidence_backed() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![source_fact(&authority.spec.sources[0], "alpha")],
            None,
        );
        let limits = EffectiveReportLimits::new(authority.report, &PolicyBudget::default());

        let mut duplicate = taint_pair(&facts, 0, "call:sink");
        duplicate.origins.push(duplicate.origins[0].clone());
        assert!(matches!(
            validate_taint_pair(facts.clone(), duplicate, &PolicyBudget::default(), limits),
            Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "duplicate_taint_origin_membership"
            })
        ));

        let mut missing = taint_pair(&facts, 0, "call:sink");
        missing.origins.clear();
        assert!(matches!(
            validate_taint_pair(facts.clone(), missing, &PolicyBudget::default(), limits),
            Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_origin_coverage"
            })
        ));

        let mut unrelated = taint_pair(&facts, 0, "call:sink");
        unrelated.origins[0].evidence_refs =
            vec![EvidenceRef::try_new("test", "unrelated").unwrap()];
        assert!(matches!(
            validate_taint_pair(facts, unrelated, &PolicyBudget::default(), limits),
            Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "taint_origin_evidence_reference"
            })
        ));
    }

    fn typestate_facts(
        authority: &TypestateProjectionAuthority<'_>,
        protocol_hash: TypestateProtocolHash,
    ) -> TypestatePolicyProjectionFacts {
        typestate_projection_facts(authority, protocol_hash, None).0
    }

    fn typestate_projection_facts(
        authority: &TypestateProjectionAuthority<'_>,
        protocol_hash: TypestateProtocolHash,
        site: Option<StableSemanticIdentity>,
    ) -> (TypestatePolicyProjectionFacts, TypestateViolationEvidence) {
        let subject = &authority.spec.subjects[0];
        let dependency = authority
            .spec
            .endpoint_dependencies
            .iter()
            .find(|dependency| dependency.identity() == &subject.identity)
            .unwrap();
        let violation = TypestateViolationEvidence::try_terminal_expectation(
            TypestateExpectationId::new("normal-exit").unwrap(),
            ResolvedTypestateTerminal::SemanticEvent {
                event: PolicySemanticEvent::NormalProcedureExit {
                    scope: TypestateExitScope::AnalysisRoot,
                },
            },
            TypestateStateId::new("open").unwrap(),
            vec![TypestateStateId::new("closed").unwrap()],
        )
        .unwrap();
        let facts = TypestatePolicyProjectionFacts::try_new(
            authority.spec.authoring_projection_hash,
            protocol_hash,
            authority.binding_plan_hash(),
            subject.identity.clone(),
            subject.semantic_hash,
            subject.analysis_projection_hash,
            dependency.model().categories.clone(),
            dependency.model().display_name.clone(),
            site,
            violation.clone(),
            vec![TypestateScenarioId::try_new("test", "root").unwrap()],
            &PolicyBudget::default(),
        )
        .unwrap();
        (facts, violation)
    }

    fn typestate_projected_finding(
        authority: &TypestateProjectionAuthority<'_>,
    ) -> TypestateProjectedFinding {
        let site = StableSemanticIdentity::protocol_violation_site(
            "test",
            WorkspaceRelativePath::new("src/test.rs").unwrap(),
            "normal-exit",
        )
        .unwrap();
        let (facts, violation) =
            typestate_projection_facts(authority, authority.protocol_hash(), Some(site.clone()));
        let subject_identity = StableSemanticIdentity::protocol_subject(
            "test",
            WorkspaceRelativePath::new("src/test.rs").unwrap(),
            "resource-instance",
        )
        .unwrap();
        let anchor = TypestateFindingAnchor::strong(
            authority.protocol_hash(),
            subject_identity,
            site,
            facts.scenario_set_hash,
            &violation,
        )
        .unwrap();
        TypestateProjectedFinding {
            facts,
            analysis_finding_id: AnalysisFindingId::try_new("test", "typestate-finding").unwrap(),
            anchor,
            subject: AnalysisSubjectRef::try_new("test", "resource-instance").unwrap(),
            witness_refs: Vec::new(),
            witness_refs_truncated: false,
            model_attribution: None,
            report: crate::test_support::projected_finding_report(
                crate::test_support::policy_test_location("src/test.rs", 0, 1, 1),
                ProofReason::DataflowWitness,
            ),
        }
    }

    /// A stored typestate root unit's projection reads back as the projection
    /// that was written, and every digest it carries is re-derived rather than
    /// trusted.
    ///
    /// The round trip is what makes a typestate root unit publishable at all:
    /// its product is a list of these, and a projection that came back
    /// different would mint a different finding identity, which is what a
    /// `--diff-base` join is computed on.
    #[test]
    fn a_stored_typestate_projection_reads_back_as_itself() {
        let registry = registry(&[(
            "test:typestate",
            crate::test_support::typestate_policy_source(
                "test.typestate-authority",
                "Typestate authority",
            ),
        )]);
        let policy = registry.policies().next().unwrap();
        let protocol_hash = TypestateProtocolHash::from_canonical_bytes(b"protocol");
        let binding_plan_hash = TypestateBindingPlanHash::from_canonical_bytes(b"bindings");
        let authority = TypestateProjectionAuthority::from_loaded_compilation(
            policy,
            protocol_hash,
            binding_plan_hash,
        )
        .unwrap();
        let budget = PolicyBudget::default();
        let projection = typestate_projected_finding(&authority);

        let stored = serde_json::to_string(&projection).unwrap();
        let mut deserializer = serde_json::Deserializer::from_str(&stored);
        let read = serde::de::DeserializeSeed::deserialize(
            TypestateProjectedFindingSeed::new(&budget),
            &mut deserializer,
        )
        .expect("a stored projection reads back");
        assert_eq!(serde_json::to_string(&read).unwrap(), stored);
        assert_eq!(read.anchor, projection.anchor);
        assert_eq!(read.facts, projection.facts);

        let mut attributed = projection.clone();
        attributed.model_attribution = Some(crate::finding::ModelAttribution::from_full(
            vec![crate::finding::ModelAttributionContributor {
                role: crate::finding::ModelAttributionRole::Declaration,
                pack_digest: "a".repeat(64),
                record_id: "rust:decl:one".to_owned(),
                built_from: "0.8.1".to_owned(),
                resolved: "0.8.2".to_owned(),
                direction: "older_artifact".to_owned(),
                mismatch_kinds: vec!["version_nearby".to_owned()],
                selection_rule_id: "cargo-compatible-nearest".to_owned(),
                selection_rule_version: 1,
            }],
            8,
        ));
        let attributed_bytes = serde_json::to_string(&attributed).unwrap();
        let mut attributed_decoder = serde_json::Deserializer::from_str(&attributed_bytes);
        let replayed = serde::de::DeserializeSeed::deserialize(
            TypestateProjectedFindingSeed::new(&budget),
            &mut attributed_decoder,
        )
        .expect("a root unit replays attribution");
        assert_eq!(replayed.model_attribution, attributed.model_attribution);
        assert_eq!(serde_json::to_string(&replayed).unwrap(), attributed_bytes);

        // The scenario-set hash is derived from the scenario ids, so a stored
        // pair that disagrees is a load error rather than a fact set that
        // would anchor a finding under an identity nothing else mints.
        let forged = stored.replace(
            &projection.facts.scenario_set_hash.to_string(),
            &super::super::future_evidence::TypestateScenarioSetHash::from_bytes([7; 32])
                .to_string(),
        );
        assert_ne!(forged, stored, "the fixture must contain the hash it edits");
        let mut deserializer = serde_json::Deserializer::from_str(&forged);
        assert!(
            serde::de::DeserializeSeed::deserialize(
                TypestateProjectedFindingSeed::new(&budget),
                &mut deserializer,
            )
            .is_err(),
            "a stored projection whose scenario-set hash is not the one its scenarios mint is a \
             load error"
        );
    }

    #[test]
    fn typestate_rows_are_bound_to_compilation_and_exact_terminal_join() {
        let registry = registry(&[(
            "test:typestate",
            crate::test_support::typestate_policy_source(
                "test.typestate-authority",
                "Typestate authority",
            ),
        )]);
        let policy = registry.policies().next().unwrap();
        let protocol_hash = TypestateProtocolHash::from_canonical_bytes(b"protocol");
        let binding_plan_hash = TypestateBindingPlanHash::from_canonical_bytes(b"bindings");
        let authority = TypestateProjectionAuthority::from_loaded_compilation(
            policy,
            protocol_hash,
            binding_plan_hash,
        )
        .unwrap();

        let valid = typestate_facts(&authority, protocol_hash);
        let validated =
            validate_typestate_facts(&authority, valid, &PolicyBudget::default()).unwrap();
        assert_eq!(validated.protocol_hash, protocol_hash);

        let forged = typestate_facts(
            &authority,
            TypestateProtocolHash::from_canonical_bytes(b"other protocol"),
        );
        assert!(matches!(
            validate_typestate_facts(&authority, forged, &PolicyBudget::default()),
            Err(ProjectionAuthorityError::CompiledProjectionHashMismatch)
        ));

        let valid_projection = typestate_projected_finding(&authority);
        let limits = EffectiveReportLimits::new(authority.report, &PolicyBudget::default());
        assert!(
            validate_typestate_projection(
                &authority,
                valid_projection.clone(),
                &PolicyBudget::default(),
                limits,
            )
            .is_ok()
        );

        let mut wrong_hash = valid_projection;
        let strong = wrong_hash.anchor.strong_fields().unwrap();
        let alternate_violation = TypestateViolationEvidence::try_terminal_expectation(
            TypestateExpectationId::new("normal-exit").unwrap(),
            ResolvedTypestateTerminal::SemanticEvent {
                event: PolicySemanticEvent::NormalProcedureExit {
                    scope: TypestateExitScope::AnalysisRoot,
                },
            },
            TypestateStateId::new("violated").unwrap(),
            vec![TypestateStateId::new("closed").unwrap()],
        )
        .unwrap();
        wrong_hash.anchor = TypestateFindingAnchor::strong(
            strong.protocol_hash(),
            strong.subject_identity().clone(),
            strong.violation_site_identity().clone(),
            strong.scenario_set_hash(),
            &alternate_violation,
        )
        .unwrap();
        assert!(matches!(
            validate_typestate_projection(&authority, wrong_hash, &PolicyBudget::default(), limits,),
            Err(ProjectionAuthorityError::FindingEnvelopeMismatch {
                field: "typestate_anchor"
            })
        ));
    }

    #[test]
    fn duplicate_typestate_envelopes_retain_one_finding_without_rejection() {
        let registry = registry(&[(
            "test:typestate",
            crate::test_support::typestate_policy_source(
                "test.typestate-authority",
                "Typestate authority",
            ),
        )]);
        let policy = registry.policies().next().unwrap();
        let authority = TypestateProjectionAuthority::from_loaded_compilation(
            policy,
            TypestateProtocolHash::from_canonical_bytes(b"protocol"),
            TypestateBindingPlanHash::from_canonical_bytes(b"bindings"),
        )
        .unwrap();
        let duplicate = typestate_projected_finding(&authority);
        let batch = authority.seal_batch(TypestateProjectionPayload {
            projections: vec![duplicate.clone(), duplicate.clone(), duplicate],
            completion: PolicyRunCompletion::Complete,
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: PolicyWorkReport::default(),
            subjects: None,
        });

        let validated =
            validate_typestate_batch(&authority, batch, &PolicyBudget::default()).unwrap();

        assert_eq!(validated.projections.len(), 1);
        assert_eq!(validated.work.omitted_findings_lower_bound(), 0);
        assert_eq!(validated.completion, PolicyRunCompletion::Complete);
        assert!(validated.diagnostics.is_empty());
    }

    #[test]
    fn duplicate_typestate_envelopes_union_approximate_contributors() {
        let registry = registry(&[(
            "test:typestate",
            crate::test_support::typestate_policy_source(
                "test.typestate-authority",
                "Typestate authority",
            ),
        )]);
        let policy = registry.policies().next().unwrap();
        let authority = TypestateProjectionAuthority::from_loaded_compilation(
            policy,
            TypestateProtocolHash::from_canonical_bytes(b"protocol"),
            TypestateBindingPlanHash::from_canonical_bytes(b"bindings"),
        )
        .unwrap();
        let make = |record_id: &str| {
            let mut projection = typestate_projected_finding(&authority);
            projection.model_attribution = Some(crate::finding::ModelAttribution::from_full(
                vec![crate::finding::ModelAttributionContributor {
                    role: crate::finding::ModelAttributionRole::Declaration,
                    pack_digest: "a".repeat(64),
                    record_id: record_id.to_owned(),
                    built_from: "0.8.1".to_owned(),
                    resolved: "0.8.2".to_owned(),
                    direction: "older_artifact".to_owned(),
                    mismatch_kinds: vec!["version_nearby".to_owned()],
                    selection_rule_id: "cargo-compatible-nearest".to_owned(),
                    selection_rule_version: 1,
                }],
                MAX_MODEL_ATTRIBUTION_CONTRIBUTORS,
            ));
            projection
        };
        let batch = authority.seal_batch(TypestateProjectionPayload {
            projections: vec![make("second"), make("first")],
            completion: PolicyRunCompletion::Complete,
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: PolicyWorkReport::default(),
            subjects: None,
        });
        let validated = validate_typestate_batch(&authority, batch, &PolicyBudget::default())
            .expect("attribution does not conflict with finding identity");
        assert_eq!(validated.projections.len(), 1);
        let ids = validated.projections[0]
            .model_attribution
            .as_ref()
            .unwrap()
            .contributors
            .iter()
            .map(|contributor| contributor.record_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(ids, ["first", "second"]);
    }

    #[test]
    fn conflicting_typestate_envelopes_fail_with_typed_diagnostic() {
        let registry = registry(&[(
            "test:typestate",
            crate::test_support::typestate_policy_source(
                "test.typestate-authority",
                "Typestate authority",
            ),
        )]);
        let policy = registry.policies().next().unwrap();
        let authority = TypestateProjectionAuthority::from_loaded_compilation(
            policy,
            TypestateProtocolHash::from_canonical_bytes(b"protocol"),
            TypestateBindingPlanHash::from_canonical_bytes(b"bindings"),
        )
        .unwrap();
        let first = typestate_projected_finding(&authority);
        let mut conflicting = first.clone();
        conflicting.analysis_finding_id =
            AnalysisFindingId::try_new("test", "conflicting-typestate-finding").unwrap();
        let batch = authority.seal_batch(TypestateProjectionPayload {
            projections: vec![conflicting, first],
            completion: PolicyRunCompletion::Complete,
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: PolicyWorkReport::default(),
            subjects: None,
        });

        let validated =
            validate_typestate_batch(&authority, batch, &PolicyBudget::default()).unwrap();

        assert_eq!(validated.projections.len(), 1);
        assert!(matches!(
            validated.completion,
            PolicyRunCompletion::Failed { reasons }
                if reasons == vec![PolicyFailureReason::InternalInvariant]
        ));
        assert_eq!(validated.diagnostics.len(), 1);
        assert!(
            validated.diagnostics[0]
                .family()
                .contains("conflicting projection payload for one finding identity")
        );
    }

    #[test]
    fn finding_count_rejection_uses_the_typed_batch_limit_diagnostic() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![source_fact(&authority.spec.sources[0], "alpha")],
            None,
        );
        let budget = PolicyBudget::builder()
            .with_max_findings(1)
            .unwrap()
            .build()
            .unwrap();
        let batch = taint_batch(
            &authority,
            vec![
                taint_projection_envelope(facts.clone(), vec![taint_pair(&facts, 0, "call:first")]),
                taint_projection_envelope(
                    facts.clone(),
                    vec![taint_pair(&facts, 0, "call:second")],
                ),
            ],
            PolicyRunCompletion::Complete,
            Vec::new().into(),
            false,
            PolicyWorkReport::default(),
        );

        let validated = validate_taint_batch(&authority, batch, &budget).unwrap();
        assert_eq!(validated.projections.len(), 1);
        assert_eq!(validated.work.omitted_findings_lower_bound(), 1);
        assert!(
            validated
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code() == &PolicyDiagnosticCode::BatchFindingLimit)
        );
    }

    #[test]
    fn authored_and_host_report_caps_form_effective_minimums() {
        let registry = registry(&[(
            "test:target",
            taint_policy_with_report(
                "test.target",
                ":report (report :witness (witness :max-steps 3 :max-bytes 100) \
                 :witnesses-per-finding 2 :origins-per-finding 1)",
            ),
        )]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let authored = EffectiveReportLimits::new(authority.report, &PolicyBudget::default());
        assert_eq!(authored.origins_per_finding, 1);
        assert_eq!(authored.witnesses_per_finding, 2);
        assert_eq!(authored.witness_steps, 3);
        assert_eq!(authored.witness_bytes, 100);

        let host = PolicyBudget::builder()
            .with_max_origins_per_finding(0)
            .unwrap()
            .with_max_witnesses_per_finding(1)
            .unwrap()
            .with_max_witness_steps(2)
            .unwrap()
            .with_max_witness_bytes(50)
            .unwrap()
            .build()
            .unwrap();
        let effective = EffectiveReportLimits::new(authority.report, &host);
        assert_eq!(effective.origins_per_finding, 0);
        assert_eq!(effective.witnesses_per_finding, 1);
        assert_eq!(effective.witness_steps, 2);
        assert_eq!(effective.witness_bytes, 50);

        let facts = taint_meeting(
            authority.spec,
            vec![source_fact(&authority.spec.sources[0], "alpha")],
            None,
        );
        assert!(matches!(
            validate_taint_pair(
                facts.clone(),
                taint_pair(&facts, 0, "call:sink"),
                &host,
                effective
            ),
            Err(ProjectionAuthorityError::ReportBudgetExceeded {
                field: "origins",
                limit: 0
            })
        ));

        let witness = BoundedWitness::try_new(
            WitnessId::try_new("test", "witness").unwrap(),
            vec![
                WitnessStep::try_new(
                    WitnessStepKind::Propagation,
                    Some(crate::test_support::policy_test_location(
                        "src/test.rs",
                        0,
                        1,
                        1,
                    )),
                    "step",
                    Vec::new(),
                )
                .unwrap(),
            ],
            false,
            0,
        )
        .unwrap();
        let witness_host = PolicyBudget::builder()
            .with_max_witness_steps(0)
            .unwrap()
            .build()
            .unwrap();
        let witness_limits = EffectiveReportLimits::new(authority.report, &witness_host);
        let mut report = crate::test_support::projected_finding_report(
            crate::test_support::policy_test_location("src/test.rs", 0, 1, 1),
            ProofReason::DataflowWitness,
        );
        report.witnesses = vec![witness];
        assert!(matches!(
            validate_projected_report(report, Vec::new(), &witness_host, witness_limits),
            Err(ProjectionAuthorityError::ReportBudgetExceeded {
                field: "witness_steps",
                limit: 0
            })
        ));
    }

    #[test]
    #[hardwon("#12105: projection report limits dropped identities before optional evidence")]
    fn projection_sheds_optional_detail_before_dropping_a_finding() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![source_fact(&authority.spec.sources[0], "alpha")],
            None,
        );
        let pair = taint_pair(&facts, 0, "call:sink");
        let anchor_bytes = serde_json::to_vec(&pair.anchor).unwrap();
        let budget = PolicyBudget::builder()
            .with_max_origins_per_finding(0)
            .unwrap()
            .with_max_evidence_refs_per_finding(0)
            .unwrap()
            .build()
            .unwrap();
        let limits = EffectiveReportLimits::new(authority.report, &budget);
        let projected =
            validate_taint_pair_for_report(facts.clone(), pair, &budget, limits).unwrap();
        assert_eq!(serde_json::to_vec(&projected.anchor).unwrap(), anchor_bytes);
        assert!(projected.report_detail_omitted);
        assert!(projected.origins.is_empty());
        assert!(projected.origins_truncated);
        assert_eq!(projected.report.omitted_evidence_refs_lower_bound, 1);
        assert!(
            projected
                .report
                .completeness
                .reasons()
                .contains(&FindingIncompleteReason::OriginsTruncated)
        );

        let make_batch = |pair| {
            taint_batch(
                &authority,
                vec![taint_projection_envelope(facts.clone(), vec![pair])],
                PolicyRunCompletion::Complete,
                PolicyDiagnostics::default(),
                false,
                PolicyWorkReport::default(),
            )
        };
        let detail = validate_taint_batch(
            &authority,
            make_batch(taint_pair(&facts, 0, "call:sink")),
            &budget,
        )
        .unwrap();
        assert_eq!(detail.projections.len(), 1);
        assert_eq!(detail.work.omitted_findings_lower_bound(), 0);
        assert!(
            detail
                .diagnostics
                .causes()
                .iter()
                .any(|cause| cause.execution_cause()
                    == crate::finding::PolicyDiagnosticExecutionCause::DetailRetention)
        );

        // Proof references are required evidence. If those alone exceed the
        // host cap after all optional detail is gone, count a real finding loss.
        let mut pair = taint_pair(&facts, 0, "call:sink");
        pair.report.proof = crate::finding::ProofMetadata::try_new(
            ProofState::Proven,
            vec![ProofReason::DataflowWitness],
            vec![EvidenceRef::try_new("test", "required-proof").unwrap()],
        )
        .unwrap();
        let rejected = validate_taint_batch(&authority, make_batch(pair), &budget).unwrap();
        assert!(rejected.projections.is_empty());
        assert_eq!(rejected.work.retention_omitted_findings_lower_bound(), 1);
        assert_eq!(rejected.work.semantic_omitted_findings_lower_bound(), 0);
        assert!(
            rejected
                .diagnostics
                .causes()
                .iter()
                .any(|cause| cause.execution_cause()
                    == crate::finding::PolicyDiagnosticExecutionCause::FindingRetention)
        );

        // A malformed anchor cannot be laundered through the budget fallback.
        let mut pair = taint_pair(&facts, 0, "call:sink");
        pair.origins[0].source_label = TaintLabel::new("forged").unwrap();
        assert!(matches!(
            validate_taint_pair_for_report(facts, pair, &budget, limits),
            Err(ProjectionAuthorityError::FindingEnvelopeMismatch { .. })
        ));
    }
    #[test]
    // Hard-won: #12089 interaction: a finding-ID collision crossed retention accounting.
    #[brokk_bifrost_test_macros::hardwon(
        "#12089: interaction: a surviving projection ID cancelled a counted record omission"
    )]
    fn projection_retention_counts_refused_collision_despite_surviving_id() {
        let registry = registry(&[(
            "test:typestate",
            crate::test_support::typestate_policy_source(
                "test.typestate-authority",
                "Typestate authority",
            ),
        )]);
        let policy = registry.policies().next().unwrap();
        let authority = TypestateProjectionAuthority::from_loaded_compilation(
            policy,
            TypestateProtocolHash::from_canonical_bytes(b"protocol"),
            TypestateBindingPlanHash::from_canonical_bytes(b"bindings"),
        )
        .unwrap();
        let mut first = typestate_projected_finding(&authority);
        first.anchor = TypestateFindingAnchor::weak(
            crate::finding_identity::OpaqueFindingKey::try_new("test", "colliding").unwrap(),
        );
        let mut second = first.clone();
        let site = StableSemanticIdentity::protocol_violation_site(
            "test",
            WorkspaceRelativePath::new("src/test.rs").unwrap(),
            "another-exit",
        )
        .unwrap();
        second.facts =
            typestate_projection_facts(&authority, authority.protocol_hash(), Some(site)).0;
        assert_ne!(first.facts.semantic_hash, second.facts.semantic_hash);
        assert_eq!(
            typestate_envelope_sort_key(&authority, &first).1,
            typestate_envelope_sort_key(&authority, &second).1
        );
        use crate::finding::{
            FurtherFindingsAbsent, PolicySubjectVerdict, PolicySubjectVerdicts, SubjectEnumeration,
            SubjectSelectorEnumeration, SubjectVerdict,
        };
        let id = typestate_envelope_sort_key(&authority, &first).1;
        let subjects = PolicySubjectVerdicts::new(
            vec![SubjectSelectorEnumeration {
                selector: "src".to_owned(),
                enumeration: SubjectEnumeration::Certified,
            }],
            vec![PolicySubjectVerdict {
                selector: "src".to_owned(),
                location: first.report.primary.clone(),
                verdict: SubjectVerdict::Selected {
                    bindings: 1,
                    subject_keys: vec![first.subject.clone()],
                    findings: vec![id],
                    further_findings_absent: FurtherFindingsAbsent::Complete,
                    finding_location_bound: None,
                },
            }],
        );
        let batch = authority.seal_batch(TypestateProjectionPayload {
            projections: vec![first, second],
            completion: PolicyRunCompletion::Complete,
            diagnostics: Vec::new().into(),
            diagnostics_truncated: false,
            work: PolicyWorkReport::default(),
            subjects: Some(subjects),
        });
        let budget = PolicyBudget::builder()
            .with_max_findings(1)
            .unwrap()
            .build()
            .unwrap();
        let validated = validate_typestate_batch(&authority, batch, &budget).unwrap();
        assert_eq!(validated.projections.len(), 1);
        assert_eq!(validated.work.retention_omitted_findings_lower_bound(), 1);
        assert_eq!(validated.work.semantic_omitted_findings_lower_bound(), 0);
        assert_eq!(validated.work.omitted_findings_lower_bound(), 1);
        assert!(matches!(&validated.subjects.unwrap().entries[0].verdict,
            SubjectVerdict::Selected { findings,
                further_findings_absent: FurtherFindingsAbsent::Partial { reasons }, ..
            } if findings == &[id] && reasons == &["findings_truncated"]));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12089: interaction: whole-envelope refusal counted colliding pairs as one record"
    )]
    fn whole_taint_envelope_refusal_counts_each_colliding_pair() {
        let registry = registry(&[("test:target", taint_policy("test.target"))]);
        let policy = registry.policies().next().unwrap();
        let authority = TaintProjectionAuthority::from_loaded(policy).unwrap();
        let facts = taint_meeting(
            authority.spec,
            vec![
                source_fact(&authority.spec.sources[0], "alpha"),
                source_fact(&authority.spec.sources[1], "beta"),
            ],
            None,
        );
        let mut pairs = vec![
            taint_pair(&facts, 0, "call:sink"),
            taint_pair(&facts, 1, "call:sink"),
        ];
        for pair in &mut pairs {
            pair.anchor = TaintFindingAnchor::weak(
                crate::finding_identity::OpaqueFindingKey::try_new("test", "same-record-id")
                    .unwrap(),
            );
        }
        let envelope = taint_projection_envelope(facts, pairs);
        let run = |budget: &PolicyBudget| {
            validate_taint_batch(
                &authority,
                taint_batch(
                    &authority,
                    vec![envelope.clone()],
                    PolicyRunCompletion::Complete,
                    Vec::new().into(),
                    false,
                    PolicyWorkReport::default(),
                ),
                budget,
            )
            .unwrap()
        };
        let full = run(&PolicyBudget::default());
        assert_eq!(full.projections.len(), 2);
        let budget = PolicyBudget::builder()
            .with_max_findings(0)
            .unwrap()
            .build()
            .unwrap();
        let refused = run(&budget);
        assert_eq!(refused.projections.len(), 0);
        assert_eq!(refused.work.retention_omitted_findings_lower_bound(), 2);
        assert_eq!(refused.work.semantic_omitted_findings_lower_bound(), 0);
        assert_eq!(refused.work.omitted_findings_lower_bound(), 2);
    }
}
