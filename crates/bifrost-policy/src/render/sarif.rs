//! Deterministic, bounded SARIF 2.1.0 rendering for canonical policy reports.

use std::fmt;
use std::io::Write;

use serde::ser::{Error as _, SerializeSeq};
use serde::{Serialize, Serializer};

use super::{PolicyRenderError, ensure_supported_schema, write_canonical_json};
use crate::display_path::{TaintDisplayPath, TaintDisplayStep, TaintDisplayStepKind};
use crate::is_false;
use crate::{
    FindingCertainty, FindingCompleteness, FindingDiffDisposition, FindingIdentityStability,
    FindingSeverity, OrganizationalRiskAssessment, POLICY_EXIT_CLEAN, POLICY_EXIT_FINDING,
    POLICY_EXIT_UNRELIABLE, PolicyAnalysisType, PolicyBaselineReview, PolicyBatchOutcome,
    PolicyDiagnostic, PolicyDiagnosticSeverity, PolicyDiffReview, PolicyDisplayRegion,
    PolicyEvaluationDate, PolicyExecutionMetadata, PolicyFinding, PolicyFindingBaseline,
    PolicyFindingEvidence, PolicyFindingSuppression, PolicyIncrementalReview, PolicyLevel,
    PolicyObligationKind, PolicyOnInconclusive, PolicyPackActivationReview, PolicyReportDiagnostic,
    PolicyReportDiagnosticCode, PolicyReportDocument, PolicyReportEvaluationContext,
    PolicyRuleDescriptor, PolicyRun, PolicyRunCompletion, PolicyRunScope, PolicyRunScopeKind,
    PolicySemanticHash, PolicySeveritySpec, PolicySourceLocation, PolicySubjectVerdicts,
    PolicySuppressionPolicyHashState, PolicySuppressionReview, PolicyWorkReport, ProofMetadata,
    RelatedPolicyLocation, SubjectVerdict,
};

const SARIF_SCHEMA_URI: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";
const SOURCE_ROOT_ID: &str = "SRCROOT";

#[cfg(test)]
mod exit_contract_tests;

/// Stable producer metadata for one SARIF log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SarifToolIdentity {
    name: String,
    version: Option<String>,
    information_uri: Option<String>,
}

impl SarifToolIdentity {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            version: None,
            information_uri: None,
        }
    }

    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }

    pub fn with_information_uri(mut self, information_uri: impl Into<String>) -> Self {
        self.information_uri = Some(information_uri.into());
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    pub fn information_uri(&self) -> Option<&str> {
        self.information_uri.as_deref()
    }

    fn validate(&self) -> Result<(), PolicyRenderError> {
        if self.name.trim().is_empty() {
            return Err(PolicyRenderError::InvalidCanonicalReport {
                detail: "the SARIF tool name must not be empty",
            });
        }
        if self
            .version
            .as_ref()
            .is_some_and(|version| version.is_empty())
        {
            return Err(PolicyRenderError::InvalidCanonicalReport {
                detail: "the SARIF tool version must not be empty when present",
            });
        }
        if self
            .information_uri
            .as_deref()
            .is_some_and(|uri| normalize_absolute_uri(uri).is_none())
        {
            return Err(PolicyRenderError::InvalidCanonicalReport {
                detail: "the SARIF tool information URI must be an absolute URI",
            });
        }
        Ok(())
    }
}

impl Default for SarifToolIdentity {
    fn default() -> Self {
        Self::new("Bifrost")
            .with_version(env!("CARGO_PKG_VERSION"))
            .with_information_uri(env!("CARGO_PKG_HOMEPAGE"))
    }
}

/// Serialize one canonical policy report as a single bounded SARIF run.
///
/// A report alone has no resolved gate status, so invocation exit fields are
/// omitted. Use [`write_policy_sarif_for_outcome`] when a batch outcome is available.
pub fn write_policy_sarif<W: Write>(
    report: &PolicyReportDocument,
    tool: &SarifToolIdentity,
    output: W,
    max_serialized_bytes: usize,
) -> Result<u64, PolicyRenderError> {
    write_policy_sarif_internal(report, tool, output, max_serialized_bytes, None)
}

/// Serialize one canonical policy report and its resolved batch status as a
/// single bounded SARIF run.
pub fn write_policy_sarif_for_outcome<W: Write>(
    outcome: &PolicyBatchOutcome,
    tool: &SarifToolIdentity,
    output: W,
) -> Result<u64, PolicyRenderError> {
    write_policy_sarif_internal(
        outcome.report(),
        tool,
        output,
        outcome.max_serialized_report_bytes(),
        Some(outcome.exit_status()),
    )
}

fn write_policy_sarif_internal<W: Write>(
    report: &PolicyReportDocument,
    tool: &SarifToolIdentity,
    output: W,
    max_serialized_bytes: usize,
    exit_status: Option<u8>,
) -> Result<u64, PolicyRenderError> {
    ensure_supported_schema(report)?;
    tool.validate()?;
    let log = SarifLog::try_from_report(report, tool, exit_status)?;
    write_canonical_json(&log, output, max_serialized_bytes)
}

#[derive(Serialize)]
struct SarifLog<'a> {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: [SarifRun<'a>; 1],
}

impl<'a> SarifLog<'a> {
    fn try_from_report(
        report: &'a PolicyReportDocument,
        tool: &'a SarifToolIdentity,
        exit_status: Option<u8>,
    ) -> Result<Self, PolicyRenderError> {
        Ok(Self {
            schema: SARIF_SCHEMA_URI,
            version: SARIF_VERSION,
            runs: [SarifRun::try_from_report(report, tool, exit_status)?],
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun<'a> {
    tool: SarifTool<'a>,
    column_kind: &'static str,
    results: SarifResults<'a>,
    invocations: [SarifInvocation<'a>; 1],
    properties: SarifRunProperties<'a>,
}

impl<'a> SarifRun<'a> {
    fn try_from_report(
        report: &'a PolicyReportDocument,
        tool: &'a SarifToolIdentity,
        exit_status: Option<u8>,
    ) -> Result<Self, PolicyRenderError> {
        // Validate every join before the serializer can touch the destination,
        // but retain only borrowed views. Sequence serializers below visit the
        // report lazily after the bounded writer has accepted their prefixes.
        for run in report.runs() {
            report
                .rules()
                .iter()
                .position(|rule| {
                    rule.policy_id() == run.policy_id()
                        && rule.policy_hash() == run.policy_hash()
                        && rule.analysis_type() == run.analysis_type()
                })
                .ok_or(PolicyRenderError::InvalidCanonicalReport {
                    detail: "a policy run has no exact rule descriptor",
                })?;
        }

        Ok(Self {
            tool: SarifTool {
                driver: SarifDriver {
                    name: tool.name(),
                    version: tool.version(),
                    information_uri: tool.information_uri(),
                    rules: SarifRules(report.rules()),
                },
            },
            column_kind: "unicodeCodePoints",
            results: SarifResults { report },
            invocations: [SarifInvocation::from_report(report, exit_status)],
            properties: SarifRunProperties::from_report(report),
        })
    }
}

#[derive(Serialize)]
struct SarifTool<'a> {
    driver: SarifDriver<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver<'a> {
    name: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    information_uri: Option<&'a str>,
    rules: SarifRules<'a>,
}

struct SarifRules<'a>(&'a [PolicyRuleDescriptor]);

impl Serialize for SarifRules<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(SarifReportingDescriptor::from_rule),
        )
    }
}

struct SarifResults<'a> {
    report: &'a PolicyReportDocument,
}

impl Serialize for SarifResults<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let result_count = self
            .report
            .runs()
            .iter()
            .map(|run| run.findings().len())
            .try_fold(0_usize, usize::checked_add)
            .ok_or_else(|| S::Error::custom("SARIF result count overflow"))?;
        let mut sequence = serializer.serialize_seq(Some(result_count))?;
        for run in self.report.runs() {
            let rule_index = self
                .report
                .rules()
                .iter()
                .position(|rule| {
                    rule.policy_id() == run.policy_id()
                        && rule.policy_hash() == run.policy_hash()
                        && rule.analysis_type() == run.analysis_type()
                })
                .ok_or_else(|| S::Error::custom("a policy run has no exact rule descriptor"))?;
            for finding in run.findings() {
                sequence.serialize_element(&SarifResult::from_finding(finding, run, rule_index))?;
            }
        }
        sequence.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifReportingDescriptor<'a> {
    id: &'a str,
    name: &'a str,
    short_description: SarifMessage<'a>,
    full_description: SarifMessage<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    help_uri: Option<&'a str>,
    default_configuration: SarifReportingConfiguration,
    properties: SarifRuleProperties<'a>,
}

impl<'a> SarifReportingDescriptor<'a> {
    fn from_rule(rule: &'a PolicyRuleDescriptor) -> Self {
        let descriptor_text = match rule.message() {
            crate::PolicyMessageSpec::Static { text } => text,
            crate::PolicyMessageSpec::Generated { .. } => "Selected source can reach selected sink",
        };
        Self {
            id: rule.policy_id().as_str(),
            name: rule.name(),
            short_description: SarifMessage { text: rule.name() },
            full_description: SarifMessage {
                text: rule.description().unwrap_or(descriptor_text),
            },
            help_uri: rule.help_uri(),
            default_configuration: SarifReportingConfiguration {
                level: rule_default_level(rule.severity()),
            },
            properties: SarifRuleProperties {
                tags: rule.tags(),
                descriptor: rule,
            },
        }
    }
}

#[derive(Serialize)]
struct SarifReportingConfiguration {
    level: SarifLevel,
}

#[derive(Serialize)]
struct SarifRuleProperties<'a> {
    tags: &'a [String],
    #[serde(rename = "bifrost.ruleDescriptor")]
    descriptor: &'a PolicyRuleDescriptor,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult<'a> {
    rule_id: &'a str,
    rule_index: usize,
    message: SarifMessage<'a>,
    level: SarifLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<&'static str>,
    /// Standard SARIF baseline classification, present only in diff mode:
    /// `new` for a finding absent from the base, `unchanged` for a persisting
    /// one. Fixed base findings are not emitted as results, so `absent` never
    /// appears.
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_state: Option<&'static str>,
    locations: [SarifLocation<'a>; 1],
    #[serde(skip_serializing_if = "SarifRelatedLocations::is_empty")]
    related_locations: SarifRelatedLocations<'a>,
    #[serde(skip_serializing_if = "SarifCodeFlows::is_empty")]
    code_flows: SarifCodeFlows<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    partial_fingerprints: Option<SarifPartialFingerprints>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suppressions: Option<[SarifSuppression<'a>; 1]>,
    properties: SarifResultProperties<'a>,
}

impl<'a> SarifResult<'a> {
    fn from_finding(finding: &'a PolicyFinding, run: &'a PolicyRun, rule_index: usize) -> Self {
        let level = finding_level(finding.severity());
        let unrated = finding.severity() == FindingSeverity::Unrated;
        Self {
            rule_id: finding.policy_id().as_str(),
            rule_index,
            message: SarifMessage {
                text: finding.message(),
            },
            level,
            kind: if matches!(finding.certainty(), FindingCertainty::Possible { .. }) {
                Some("review")
            } else {
                unrated.then_some("informational")
            },
            baseline_state: finding.diff().map(|diff| match diff.disposition() {
                FindingDiffDisposition::New => "new",
                FindingDiffDisposition::Persisting => "unchanged",
            }),
            locations: [SarifLocation::primary(finding.primary())],
            related_locations: SarifRelatedLocations(finding.related()),
            code_flows: SarifCodeFlows(finding.display_path()),
            partial_fingerprints: (finding.identity_stability()
                == FindingIdentityStability::Strong)
                .then(|| SarifPartialFingerprints {
                    finding_id: finding.id(),
                }),
            // A finding is claimed by at most one mechanism (suppressions,
            // inline directives and scope claim before the baseline), so this
            // array stays one element.
            suppressions: finding
                .suppression()
                .map(|suppression| [SarifSuppression::from_suppression(suppression)])
                .or_else(|| {
                    finding
                        .inline_suppression()
                        .map(|inline| [SarifSuppression::from_inline(inline)])
                })
                .or_else(|| {
                    finding
                        .baseline()
                        .map(|baseline| [SarifSuppression::from_baseline(baseline)])
                }),
            properties: SarifResultProperties {
                value_type_barrier_notes: finding.value_type_barrier_notes(),
                finding_id: finding.id(),
                policy_hash: finding.policy_hash(),
                analysis_type: finding.analysis_type(),
                identity_stability: finding.identity_stability(),
                severity: finding.severity(),
                unrated,
                run_completion: run.completion(),
                finding_completeness: finding.completeness(),
                certainty: finding.certainty(),
                classification: finding.classification(),
                evidence: finding.evidence(),
                model_attribution: finding.model_attribution(),
                related_locations_truncated: finding.related_truncated(),
                omitted_related_locations_lower_bound: finding
                    .omitted_related_locations_lower_bound(),
                omitted_related_locations_exactness: finding
                    .related_locations_omitted()
                    .exactness(),
                evidence_refs_truncated: finding.evidence_refs_truncated(),
                omitted_evidence_refs_lower_bound: finding.omitted_evidence_refs_lower_bound(),
                cvss: finding.cvss(),
                organizational_risk: finding.organizational_risk(),
                proof: finding.proof(),
                witnesses_truncated: finding.witnesses_truncated(),
                omitted_witnesses_lower_bound: finding.omitted_witnesses_lower_bound(),
                diff_disposition: finding.diff().map(|diff| diff.disposition()),
            },
        }
    }
}

#[derive(Serialize)]
struct SarifSuppression<'a> {
    kind: &'static str,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    justification: Option<&'a str>,
    properties: SarifSuppressionPropertySet<'a>,
}

impl<'a> SarifSuppression<'a> {
    fn from_suppression(suppression: &'a PolicyFindingSuppression) -> Self {
        let decision = suppression.decision();
        Self {
            kind: "external",
            status: "accepted",
            justification: Some(decision.reason()),
            properties: SarifSuppressionPropertySet::Suppression(SarifSuppressionProperties {
                identity_stability: decision.identity_stability(),
                accepted_by: decision.accepted_by(),
                accepted_at: decision.accepted_at(),
                expires_at: decision.expires_at(),
                policy_hash_at_acceptance: decision.policy_hash_at_acceptance(),
                policy_hash_state: suppression.policy_hash_state(),
            }),
        }
    }

    /// A finding an inline comment directive accepted is an `inSource`
    /// suppression, the SARIF kind for a suppression written in the code.
    fn from_inline(inline: &'a crate::PolicyFindingInlineSuppression) -> Self {
        Self {
            kind: "inSource",
            status: "accepted",
            justification: inline.reason(),
            properties: SarifSuppressionPropertySet::Inline(SarifInlineProperties {
                decision: "inline",
                line: inline.line(),
                policies: inline.policies(),
            }),
        }
    }

    /// A baselined finding renders as the same suppressions-entry shape a
    /// reviewed suppression uses, because SARIF consumers exclude suppressed
    /// results from gating and that matches the baseline's semantics. The
    /// `bifrost.decision` property distinguishes the mechanism.
    fn from_baseline(baseline: &'a PolicyFindingBaseline) -> Self {
        Self {
            kind: "external",
            status: "accepted",
            justification: Some(baseline.reason()),
            properties: SarifSuppressionPropertySet::Baseline(SarifBaselineProperties {
                decision: "baseline",
                accepted_by: baseline.accepted_by(),
                accepted_at: baseline.accepted_at(),
                policy_hash_state: baseline.policy_hash_state(),
            }),
        }
    }
}

/// One-element `suppressions` entries share a struct type, so the property
/// bag is an untagged union of the two decision shapes.
#[derive(Serialize)]
#[serde(untagged)]
enum SarifSuppressionPropertySet<'a> {
    Suppression(SarifSuppressionProperties<'a>),
    Baseline(SarifBaselineProperties<'a>),
    Inline(SarifInlineProperties<'a>),
}

#[derive(Serialize)]
struct SarifInlineProperties<'a> {
    #[serde(rename = "bifrost.decision")]
    decision: &'static str,
    #[serde(rename = "bifrost.directiveLine")]
    line: u64,
    #[serde(rename = "bifrost.policies")]
    policies: &'a [crate::PolicyId],
}

#[derive(Serialize)]
struct SarifBaselineProperties<'a> {
    #[serde(rename = "bifrost.decision")]
    decision: &'static str,
    #[serde(rename = "bifrost.acceptedBy", skip_serializing_if = "Option::is_none")]
    accepted_by: Option<&'a str>,
    #[serde(rename = "bifrost.acceptedAt")]
    accepted_at: PolicyEvaluationDate,
    #[serde(rename = "bifrost.policyHashState")]
    policy_hash_state: PolicySuppressionPolicyHashState,
}

#[derive(Serialize)]
struct SarifSuppressionProperties<'a> {
    #[serde(rename = "bifrost.identityStability")]
    identity_stability: FindingIdentityStability,
    #[serde(rename = "bifrost.acceptedBy", skip_serializing_if = "Option::is_none")]
    accepted_by: Option<&'a str>,
    #[serde(rename = "bifrost.acceptedAt")]
    accepted_at: PolicyEvaluationDate,
    #[serde(rename = "bifrost.expiresAt", skip_serializing_if = "Option::is_none")]
    expires_at: Option<PolicyEvaluationDate>,
    #[serde(
        rename = "bifrost.policyHashAtAcceptance",
        skip_serializing_if = "Option::is_none"
    )]
    policy_hash_at_acceptance: Option<crate::AcceptedPolicyHash>,
    #[serde(rename = "bifrost.policyHashState")]
    policy_hash_state: PolicySuppressionPolicyHashState,
}

struct SarifRelatedLocations<'a>(&'a [RelatedPolicyLocation]);

impl SarifRelatedLocations<'_> {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Serialize for SarifRelatedLocations<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for (index, related) in self.0.iter().enumerate() {
            sequence.serialize_element(&SarifLocation::related(index + 1, related))?;
        }
        sequence.end()
    }
}

struct SarifCodeFlows<'a>(Option<&'a TaintDisplayPath>);

impl SarifCodeFlows<'_> {
    fn is_empty(&self) -> bool {
        self.0.is_none()
    }
}

impl Serialize for SarifCodeFlows<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(usize::from(self.0.is_some())))?;
        if let Some(path) = self.0 {
            sequence.serialize_element(&SarifCodeFlow::from_display_path(path))?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct SarifPartialFingerprints {
    #[serde(rename = "bifrostFinding/v1")]
    finding_id: crate::PolicyFindingId,
}

#[derive(Serialize)]
struct SarifResultProperties<'a> {
    #[serde(
        rename = "bifrost.valueTypeBarrierNotes",
        skip_serializing_if = "crate::ValueTypeBarrierNotes::is_empty"
    )]
    value_type_barrier_notes: &'a crate::ValueTypeBarrierNotes,
    #[serde(rename = "bifrost.findingId")]
    finding_id: crate::PolicyFindingId,
    #[serde(rename = "bifrost.policyHash")]
    policy_hash: PolicySemanticHash,
    #[serde(rename = "bifrost.analysisType")]
    analysis_type: PolicyAnalysisType,
    #[serde(rename = "bifrost.identityStability")]
    identity_stability: FindingIdentityStability,
    #[serde(rename = "bifrost.severity")]
    severity: FindingSeverity,
    #[serde(rename = "bifrost.unrated", skip_serializing_if = "is_false")]
    unrated: bool,
    #[serde(rename = "bifrost.runCompletion")]
    run_completion: &'a PolicyRunCompletion,
    #[serde(rename = "bifrost.findingCompleteness")]
    finding_completeness: &'a FindingCompleteness,
    #[serde(rename = "bifrost.certainty")]
    certainty: &'a FindingCertainty,
    #[serde(rename = "bifrost.classification")]
    classification: &'a crate::FindingClassification,
    #[serde(rename = "bifrost.evidence")]
    evidence: &'a PolicyFindingEvidence,
    #[serde(
        rename = "bifrost.modelAttribution",
        skip_serializing_if = "Option::is_none"
    )]
    model_attribution: Option<&'a crate::ModelAttribution>,
    #[serde(rename = "bifrost.relatedLocationsTruncated")]
    related_locations_truncated: bool,
    #[serde(rename = "bifrost.omittedRelatedLocationsLowerBound")]
    omitted_related_locations_lower_bound: u64,
    #[serde(rename = "bifrost.omittedRelatedLocationsExactness")]
    omitted_related_locations_exactness: brokk_bifrost_core::omission::OmissionExactness,
    #[serde(rename = "bifrost.evidenceRefsTruncated")]
    evidence_refs_truncated: bool,
    #[serde(rename = "bifrost.omittedEvidenceRefsLowerBound")]
    omitted_evidence_refs_lower_bound: u64,
    #[serde(rename = "bifrost.cvss", skip_serializing_if = "Option::is_none")]
    cvss: Option<&'a crate::CvssAssessmentSet>,
    #[serde(
        rename = "bifrost.organizationalRisk",
        skip_serializing_if = "Option::is_none"
    )]
    organizational_risk: Option<&'a OrganizationalRiskAssessment>,
    #[serde(rename = "bifrost.proof")]
    proof: &'a ProofMetadata,
    #[serde(rename = "bifrost.witnessesTruncated")]
    witnesses_truncated: bool,
    #[serde(rename = "bifrost.omittedWitnessesLowerBound")]
    omitted_witnesses_lower_bound: u64,
    #[serde(
        rename = "bifrost.diffDisposition",
        skip_serializing_if = "Option::is_none"
    )]
    diff_disposition: Option<FindingDiffDisposition>,
}

#[derive(Serialize)]
struct SarifMessage<'a> {
    text: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    physical_location: Option<SarifPhysicalLocation<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<SarifMessage<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    properties: Option<SarifLocationProperties<'a>>,
}

impl<'a> SarifLocation<'a> {
    fn primary(location: &'a PolicySourceLocation) -> Self {
        Self {
            id: None,
            physical_location: Some(SarifPhysicalLocation::from_policy(location)),
            message: None,
            properties: None,
        }
    }

    fn related(id: usize, related: &'a RelatedPolicyLocation) -> Self {
        let relationship = relationship_label(related);
        Self {
            id: Some(id),
            physical_location: Some(SarifPhysicalLocation::from_policy(related.location())),
            message: Some(SarifMessage { text: relationship }),
            properties: Some(SarifLocationProperties {
                relationship,
                evidence_refs: related.evidence_refs(),
            }),
        }
    }

    fn display_step(step: &'a TaintDisplayStep) -> Self {
        Self {
            id: None,
            physical_location: Some(SarifPhysicalLocation::from_policy(step.location())),
            message: Some(SarifMessage { text: step.label() }),
            properties: None,
        }
    }
}

#[derive(Serialize)]
struct SarifLocationProperties<'a> {
    #[serde(rename = "bifrost.relationship")]
    relationship: &'static str,
    #[serde(rename = "bifrost.evidenceRefs")]
    evidence_refs: &'a [crate::EvidenceRef],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation<'a> {
    artifact_location: SarifArtifactLocation<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    region: Option<SarifRegion>,
}

impl<'a> SarifPhysicalLocation<'a> {
    fn from_policy(location: &'a PolicySourceLocation) -> Self {
        Self {
            artifact_location: SarifArtifactLocation {
                uri: SarifArtifactUri(location.path()),
                uri_base_id: SOURCE_ROOT_ID,
            },
            region: location.region().map(SarifRegion::from_policy),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation<'a> {
    uri: SarifArtifactUri<'a>,
    uri_base_id: &'static str,
}

struct SarifArtifactUri<'a>(&'a str);

impl Serialize for SarifArtifactUri<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        crate::serialize_display_value(self, serializer)
    }
}

impl fmt::Display for SarifArtifactUri<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_artifact_uri(formatter, self.0)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: u64,
    start_column: u64,
    end_line: u64,
    end_column: u64,
}

impl SarifRegion {
    fn from_policy(region: PolicyDisplayRegion) -> Self {
        Self {
            start_line: region.start_line(),
            start_column: region.start_column(),
            end_line: region.end_line(),
            end_column: region.end_column(),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifCodeFlow<'a> {
    message: SarifMessage<'a>,
    thread_flows: [SarifThreadFlow<'a>; 1],
    properties: SarifDisplayPathProperties<'a>,
}

impl<'a> SarifCodeFlow<'a> {
    fn from_display_path(path: &'a TaintDisplayPath) -> Self {
        Self {
            message: SarifMessage {
                text: "Bifrost policy display path",
            },
            thread_flows: [SarifThreadFlow {
                id: path.witness_id().as_str(),
                locations: SarifThreadFlowLocations(path.steps()),
            }],
            properties: SarifDisplayPathProperties {
                schema_version: path.schema_version(),
                representative_witness_id: path.witness_id().as_str(),
                witness_ids: path.witness_ids(),
                canonical_incomplete: path.canonical_incomplete(),
                omitted_meaningful_steps: path.omitted_meaningful_steps(),
                alternatives_truncated: path.alternatives_truncated(),
                omitted_alternative_paths_lower_bound: path.omitted_alternative_paths_lower_bound(),
                omitted_witnesses_lower_bound: path.omitted_witnesses_lower_bound(),
            },
        }
    }
}

#[derive(Serialize)]
struct SarifDisplayPathProperties<'a> {
    #[serde(rename = "bifrost.displayPathSchemaVersion")]
    schema_version: u32,
    #[serde(rename = "bifrost.representativeWitnessId")]
    representative_witness_id: &'a str,
    #[serde(rename = "bifrost.witnessIds")]
    witness_ids: &'a [crate::WitnessId],
    #[serde(rename = "bifrost.canonicalIncomplete")]
    canonical_incomplete: bool,
    #[serde(rename = "bifrost.omittedMeaningfulSteps")]
    omitted_meaningful_steps: u64,
    #[serde(rename = "bifrost.alternativesTruncated")]
    alternatives_truncated: bool,
    #[serde(rename = "bifrost.omittedAlternativePathsLowerBound")]
    omitted_alternative_paths_lower_bound: u64,
    #[serde(rename = "bifrost.omittedWitnessesLowerBound")]
    omitted_witnesses_lower_bound: u64,
}

#[derive(Serialize)]
struct SarifThreadFlow<'a> {
    id: &'a str,
    locations: SarifThreadFlowLocations<'a>,
}

struct SarifThreadFlowLocations<'a>(&'a [TaintDisplayStep]);

impl Serialize for SarifThreadFlowLocations<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut sequence = serializer.serialize_seq(Some(self.0.len()))?;
        for step in self.0 {
            sequence.serialize_element(&SarifThreadFlowLocation::from_display_step(step))?;
        }
        sequence.end()
    }
}

#[derive(Serialize)]
struct SarifThreadFlowLocation<'a> {
    location: SarifLocation<'a>,
    properties: SarifDisplayStepProperties,
}

impl<'a> SarifThreadFlowLocation<'a> {
    fn from_display_step(step: &'a TaintDisplayStep) -> Self {
        Self {
            location: SarifLocation::display_step(step),
            properties: SarifDisplayStepProperties { kind: step.kind() },
        }
    }
}

#[derive(Serialize)]
struct SarifDisplayStepProperties {
    #[serde(rename = "bifrost.kind")]
    kind: TaintDisplayStepKind,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exit_code_description: Option<&'static str>,
    execution_successful: bool,
    tool_execution_notifications: SarifNotifications<'a>,
}

impl<'a> SarifInvocation<'a> {
    fn from_report(report: &'a PolicyReportDocument, exit_status: Option<u8>) -> Self {
        // An error report diagnostic means the run cannot be trusted, while an
        // advisory one states a fact the reader needs. Completion and execution
        // termination are independent reliability signals; an outcome's status
        // additionally records the resolved threshold/unreliable decision.
        // Bifrost's own inconclusive verdict is a verdict, so the execution
        // succeeded and the run's warning notification carries it (#8111); a
        // caller that reads it as unreliable says so through the exit status.
        let report_execution_successful = !crate::coordinator::report_lacks_verdict(
            report,
            report.diagnostics(),
            PolicyOnInconclusive::Pass,
        );
        let execution_successful =
            report_execution_successful && exit_status != Some(POLICY_EXIT_UNRELIABLE);

        Self {
            exit_code: exit_status,
            exit_code_description: exit_status.map(policy_exit_description),
            execution_successful,
            tool_execution_notifications: SarifNotifications(report),
        }
    }
}

struct SarifNotifications<'a>(&'a PolicyReportDocument);

impl Serialize for SarifNotifications<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let report = self.0;
        let completion_notifications = report
            .runs()
            .iter()
            .filter(|run| SarifNotification::policy_completion(run).is_some())
            .count();
        let subject_notifications = report
            .runs()
            .iter()
            .filter_map(PolicyRun::subjects)
            .flat_map(|subjects| &subjects.entries)
            .filter(|entry| matches!(entry.verdict, SubjectVerdict::Undecided { .. }))
            .count();
        let notification_count = report
            .diagnostics()
            .len()
            .checked_add(usize::from(report.diagnostics_truncated()))
            .and_then(|count| count.checked_add(completion_notifications))
            .and_then(|count| count.checked_add(subject_notifications))
            .ok_or_else(|| S::Error::custom("SARIF notification count overflow"))?;
        let mut sequence = serializer.serialize_seq(Some(notification_count))?;
        for diagnostic in report.diagnostics() {
            sequence.serialize_element(&SarifNotification::report_diagnostic(diagnostic))?;
        }
        if report.diagnostics_truncated() {
            sequence.serialize_element(&SarifNotification::truncated_report_diagnostics(report))?;
        }
        for run in report.runs() {
            if let Some(notification) = SarifNotification::policy_completion(run) {
                sequence.serialize_element(&notification)?;
            }
        }
        for run in report.runs() {
            if let Some(subjects) = run.subjects() {
                for entry in &subjects.entries {
                    if let SubjectVerdict::Undecided { reasons, .. } = &entry.verdict {
                        sequence.serialize_element(&SarifSubjectNotification::new(
                            &entry.selector,
                            reasons,
                            &entry.location,
                        ))?;
                    }
                }
            }
        }
        sequence.end()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifSubjectNotification<'a> {
    descriptor: SarifDescriptorReference,
    message: SarifMessage<'static>,
    level: SarifNotificationLevel,
    locations: [SarifLocation<'a>; 1],
    properties: SarifSubjectNotificationProperties<'a>,
}

#[derive(Serialize)]
struct SarifSubjectNotificationProperties<'a> {
    selector: &'a str,
    reasons: &'a [String],
}

impl<'a> SarifSubjectNotification<'a> {
    fn new(selector: &'a str, reasons: &'a [String], location: &'a PolicySourceLocation) -> Self {
        Self {
            descriptor: SarifDescriptorReference {
                id: SarifDescriptorId::Static("BIFROST_POLICY_SUBJECT_UNDECIDED"),
            },
            message: SarifMessage {
                text: "Policy subject selection is undecided",
            },
            level: SarifNotificationLevel::Warning,
            locations: [SarifLocation::primary(location)],
            properties: SarifSubjectNotificationProperties { selector, reasons },
        }
    }
}

#[derive(Serialize)]
struct SarifNotification<'a> {
    descriptor: SarifDescriptorReference,
    message: SarifMessage<'a>,
    level: SarifNotificationLevel,
    properties: SarifNotificationProperties<'a>,
}

impl<'a> SarifNotification<'a> {
    fn report_diagnostic(diagnostic: &'a PolicyReportDiagnostic) -> Self {
        Self {
            descriptor: SarifDescriptorReference {
                id: SarifDescriptorId::Report(diagnostic.code()),
            },
            message: SarifMessage {
                text: diagnostic.message(),
            },
            level: notification_level(diagnostic.severity()),
            properties: SarifNotificationProperties {
                policy_id: None,
                policy_hash: None,
                completion: None,
                report_diagnostic: Some(diagnostic),
                diagnostics_truncated: false,
                omitted_diagnostics_lower_bound: 0,
                authored_arm_closures: &[],
                obligations: None,
                scope: None,
            },
        }
    }

    fn truncated_report_diagnostics(report: &'a PolicyReportDocument) -> Self {
        Self {
            descriptor: SarifDescriptorReference {
                id: SarifDescriptorId::Static("BIFROST_REPORT_DIAGNOSTICS_TRUNCATED"),
            },
            message: SarifMessage {
                text: "Bifrost report diagnostics were truncated",
            },
            level: report
                .worst_omitted_diagnostic_severity()
                .map_or(SarifNotificationLevel::Warning, notification_level),
            properties: SarifNotificationProperties {
                policy_id: None,
                policy_hash: None,
                completion: None,
                report_diagnostic: None,
                diagnostics_truncated: true,
                omitted_diagnostics_lower_bound: report.omitted_diagnostics_lower_bound(),
                authored_arm_closures: &[],
                obligations: None,
                scope: None,
            },
        }
    }

    /// The notification a run owes its reader: its incomplete completion, or
    /// that it was range-scoped, which a complete run still says.
    fn policy_completion(run: &'a PolicyRun) -> Option<Self> {
        let (descriptor_id, text, level) = match run.completion() {
            PolicyRunCompletion::Complete => match run.scope() {
                Some(scope) if scope.kind() == PolicyRunScopeKind::ChangedRange => (
                    "BIFROST_POLICY_RANGE_SCOPED",
                    "Bifrost policy evaluation was range-scoped to the changed procedures: an empty \
                     result claims nothing about sinks outside them",
                    SarifNotificationLevel::Note,
                ),
                Some(scope) if scope.kind() == PolicyRunScopeKind::SelectedRoots => (
                    "BIFROST_POLICY_SELECTED_ROOTS",
                    "Bifrost reports findings whose primary location is in the selected files. \
                     Evaluation may read other files.",
                    SarifNotificationLevel::Note,
                ),
                Some(scope) if scope.is_resident_workspace_fallback() => (
                    "BIFROST_POLICY_RESIDENT_WORKSPACE_FALLBACK",
                    "Bifrost policy evaluation fell back from selected roots to whole-workspace \
                     evaluation",
                    SarifNotificationLevel::Note,
                ),
                _ => return None,
            },
            PolicyRunCompletion::ProvenSubset { .. } => (
                "BIFROST_POLICY_PROVEN_SUBSET",
                "Bifrost policy evaluation reported a proven subset, not an exhaustive result",
                SarifNotificationLevel::Warning,
            ),
            PolicyRunCompletion::ProvenBySummary => (
                "BIFROST_POLICY_PROVEN_BY_SUMMARY",
                "Bifrost policy evaluation was proven by authored external summaries, not \
                 exhaustive from analyzed code",
                SarifNotificationLevel::Warning,
            ),
            PolicyRunCompletion::Inconclusive { .. } => (
                "BIFROST_POLICY_INCONCLUSIVE",
                "Bifrost policy evaluation was inconclusive",
                SarifNotificationLevel::Warning,
            ),
            PolicyRunCompletion::NotRun { .. } => (
                "BIFROST_POLICY_NOT_RUN",
                "Bifrost policy was not run because a required capability was unavailable",
                SarifNotificationLevel::Note,
            ),
            PolicyRunCompletion::Unsupported { .. } => (
                "BIFROST_POLICY_UNSUPPORTED",
                "Bifrost policy evaluation was unsupported",
                SarifNotificationLevel::Warning,
            ),
            PolicyRunCompletion::Failed { .. } => (
                "BIFROST_POLICY_FAILED",
                "Bifrost policy evaluation failed",
                SarifNotificationLevel::Error,
            ),
        };
        Some(Self {
            descriptor: SarifDescriptorReference {
                id: SarifDescriptorId::Static(descriptor_id),
            },
            message: SarifMessage { text },
            level,
            properties: SarifNotificationProperties {
                policy_id: Some(run.policy_id().as_str()),
                policy_hash: Some(run.policy_hash()),
                completion: Some(run.completion()),
                report_diagnostic: None,
                diagnostics_truncated: run.diagnostics_truncated(),
                omitted_diagnostics_lower_bound: u64::from(run.diagnostics_truncated()),
                authored_arm_closures: run.authored_arm_closures(),
                obligations: SarifObligationSummary::from_run(run),
                scope: run.scope(),
            },
        })
    }
}

#[derive(Serialize)]
struct SarifDescriptorReference {
    id: SarifDescriptorId,
}

#[derive(Serialize)]
#[serde(untagged)]
enum SarifDescriptorId {
    Static(&'static str),
    Report(PolicyReportDiagnosticCode),
}

#[derive(Serialize)]
struct SarifNotificationProperties<'a> {
    #[serde(rename = "bifrost.policyId", skip_serializing_if = "Option::is_none")]
    policy_id: Option<&'a str>,
    #[serde(rename = "bifrost.policyHash", skip_serializing_if = "Option::is_none")]
    policy_hash: Option<PolicySemanticHash>,
    #[serde(rename = "bifrost.completion", skip_serializing_if = "Option::is_none")]
    completion: Option<&'a PolicyRunCompletion>,
    #[serde(rename = "bifrost.scope", skip_serializing_if = "Option::is_none")]
    scope: Option<&'a PolicyRunScope>,
    #[serde(
        rename = "bifrost.reportDiagnostic",
        skip_serializing_if = "Option::is_none"
    )]
    report_diagnostic: Option<&'a PolicyReportDiagnostic>,
    #[serde(rename = "bifrost.diagnosticsTruncated")]
    diagnostics_truncated: bool,
    #[serde(rename = "bifrost.omittedDiagnosticsLowerBound")]
    omitted_diagnostics_lower_bound: u64,
    #[serde(
        rename = "bifrost.authoredArmClosures",
        skip_serializing_if = "slice_is_empty"
    )]
    authored_arm_closures: &'a [crate::AuthoredArmClosureEvidence],
    /// Present only on a run that could not publish a verdict. The blocked
    /// verdicts are run-level unreliability, not source findings, so SARIF
    /// carries them here and mints no result entry for them.
    #[serde(
        rename = "bifrost.obligations",
        skip_serializing_if = "Option::is_none"
    )]
    obligations: Option<SarifObligationSummary>,
}

/// The run-level census of unmet negative-proof obligations.
///
/// The count is the whole census; the kinds are the leading distinct kinds, in
/// the evaluation's order, so a reader learns what sort of proof was missing
/// without the notification carrying every obligation's text.
#[derive(Serialize)]
struct SarifObligationSummary {
    count: u64,
    kinds: Vec<&'static str>,
    #[serde(skip_serializing_if = "is_false")]
    truncated: bool,
    #[serde(skip_serializing_if = "crate::is_zero")]
    omitted_lower_bound: u64,
}

/// How many distinct obligation kinds one notification names.
const MAX_SARIF_OBLIGATION_KINDS: usize = 4;

impl SarifObligationSummary {
    fn from_run(run: &PolicyRun) -> Option<Self> {
        if run.obligations().is_empty() && !run.obligations_truncated() {
            return None;
        }
        let mut kinds: Vec<&'static str> = Vec::new();
        for obligation in run.obligations() {
            let label = PolicyObligationKind::as_str(obligation.kind());
            if kinds.len() < MAX_SARIF_OBLIGATION_KINDS && !kinds.contains(&label) {
                kinds.push(label);
            }
        }
        Some(Self {
            count: u64::try_from(run.obligations().len()).unwrap_or(u64::MAX),
            kinds,
            truncated: run.obligations_truncated(),
            omitted_lower_bound: run.omitted_obligations_lower_bound(),
        })
    }
}

#[derive(Serialize)]
struct SarifRunProperties<'a> {
    #[serde(rename = "bifrost.execution")]
    execution: &'a PolicyExecutionMetadata,
    #[serde(
        rename = "bifrost.incremental",
        skip_serializing_if = "Option::is_none"
    )]
    incremental: Option<&'a PolicyIncrementalReview>,
    #[serde(rename = "bifrost.policyReportSchemaVersion")]
    schema_version: u32,
    #[serde(rename = "bifrost.policyEvaluation")]
    evaluation: &'a PolicyReportEvaluationContext,
    #[serde(rename = "bifrost.policyRuns")]
    policy_runs: SarifPolicyRuns<'a>,
    #[serde(skip_serializing_if = "SarifSubjectBlocks::is_empty")]
    subjects: SarifSubjectBlocks<'a>,
    #[serde(rename = "bifrost.suppressionReviews")]
    suppressions: &'a [PolicySuppressionReview],
    #[serde(rename = "bifrost.scopeReviews")]
    scope: &'a [crate::PolicyScopeReview],
    #[serde(
        rename = "bifrost.diffBaseline",
        skip_serializing_if = "Option::is_none"
    )]
    diff_baseline: Option<&'a PolicyDiffReview>,
    #[serde(
        rename = "bifrost.packActivation",
        skip_serializing_if = "Option::is_none"
    )]
    pack_activation: Option<&'a PolicyPackActivationReview>,
    #[serde(rename = "bifrost.baseline", skip_serializing_if = "Option::is_none")]
    baseline: Option<&'a PolicyBaselineReview>,
    #[serde(rename = "bifrost.reportDiagnostics")]
    report_diagnostics: &'a [PolicyReportDiagnostic],
    #[serde(rename = "bifrost.reportDiagnosticsTruncated")]
    diagnostics_truncated: bool,
    #[serde(rename = "bifrost.omittedReportDiagnosticsLowerBound")]
    omitted_diagnostics_lower_bound: u64,
    #[serde(
        rename = "bifrost.worstOmittedReportDiagnosticSeverity",
        skip_serializing_if = "Option::is_none"
    )]
    worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
}

impl<'a> SarifRunProperties<'a> {
    fn from_report(report: &'a PolicyReportDocument) -> Self {
        Self {
            execution: report.execution(),
            incremental: report.incremental(),
            schema_version: report.schema_version(),
            evaluation: report.evaluation(),
            policy_runs: SarifPolicyRuns(report.runs()),
            subjects: SarifSubjectBlocks(report.runs()),
            suppressions: report.suppressions(),
            scope: report.scope(),
            diff_baseline: report.diff(),
            pack_activation: report.packs(),
            baseline: report.baseline(),
            report_diagnostics: report.diagnostics(),
            diagnostics_truncated: report.diagnostics_truncated(),
            omitted_diagnostics_lower_bound: report.omitted_diagnostics_lower_bound(),
            worst_omitted_diagnostic_severity: report.worst_omitted_diagnostic_severity(),
        }
    }
}

struct SarifSubjectBlocks<'a>(&'a [PolicyRun]);

impl SarifSubjectBlocks<'_> {
    fn is_empty(&self) -> bool {
        !self.0.iter().any(|run| run.subjects().is_some())
    }
}

impl Serialize for SarifSubjectBlocks<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        struct Block<'a> {
            policy_id: &'a str,
            subjects: &'a PolicySubjectVerdicts,
        }
        let blocks = self.0.iter().filter_map(|run| {
            run.subjects().map(|subjects| Block {
                policy_id: run.policy_id().as_str(),
                subjects,
            })
        });
        let values = blocks.collect::<Vec<_>>();
        serialize_sequence(serializer, values.len(), values)
    }
}

struct SarifPolicyRuns<'a>(&'a [PolicyRun]);

impl Serialize for SarifPolicyRuns<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serialize_sequence(
            serializer,
            self.0.len(),
            self.0.iter().map(SarifPolicyRunSummary::from_run),
        )
    }
}

fn serialize_sequence<S, I>(serializer: S, length: usize, values: I) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    I: IntoIterator,
    I::Item: Serialize,
{
    let mut sequence = serializer.serialize_seq(Some(length))?;
    for value in values {
        sequence.serialize_element(&value)?;
    }
    sequence.end()
}

#[derive(Serialize)]
struct SarifPolicyRunSummary<'a> {
    policy_id: &'a crate::PolicyId,
    policy_hash: PolicySemanticHash,
    analysis_type: PolicyAnalysisType,
    completion: &'a PolicyRunCompletion,
    diagnostics: &'a [PolicyDiagnostic],
    diagnostics_truncated: bool,
    diagnostic_causes: &'a crate::finding::PolicyDiagnosticCauses,
    worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
    budget_refusals: &'a [String],
    work: &'a PolicyWorkReport,
}

impl<'a> SarifPolicyRunSummary<'a> {
    fn from_run(run: &'a PolicyRun) -> Self {
        Self {
            policy_id: run.policy_id(),
            policy_hash: run.policy_hash(),
            analysis_type: run.analysis_type(),
            completion: run.completion(),
            diagnostics: run.diagnostics(),
            diagnostics_truncated: run.diagnostics_truncated(),
            diagnostic_causes: run.diagnostic_causes(),
            worst_omitted_diagnostic_severity: run.worst_omitted_diagnostic_severity(),
            budget_refusals: run.budget_refusals(),
            work: run.work(),
        }
    }
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum SarifLevel {
    None,
    Note,
    Warning,
    Error,
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum SarifNotificationLevel {
    Note,
    Warning,
    Error,
}

fn rule_default_level(severity: &PolicySeveritySpec) -> SarifLevel {
    match severity {
        PolicySeveritySpec::Fixed { level } => policy_level(*level),
        PolicySeveritySpec::Unrated => SarifLevel::None,
        PolicySeveritySpec::Cvss { when_unscored } => finding_level(*when_unscored),
    }
}

fn policy_level(level: PolicyLevel) -> SarifLevel {
    match level {
        PolicyLevel::Note => SarifLevel::Note,
        PolicyLevel::Warning => SarifLevel::Warning,
        PolicyLevel::Error => SarifLevel::Error,
    }
}

fn finding_level(severity: FindingSeverity) -> SarifLevel {
    match severity {
        FindingSeverity::Unrated => SarifLevel::None,
        FindingSeverity::Note => SarifLevel::Note,
        FindingSeverity::Warning => SarifLevel::Warning,
        FindingSeverity::Error => SarifLevel::Error,
    }
}

fn notification_level(severity: PolicyDiagnosticSeverity) -> SarifNotificationLevel {
    match severity {
        PolicyDiagnosticSeverity::Note => SarifNotificationLevel::Note,
        PolicyDiagnosticSeverity::Warning => SarifNotificationLevel::Warning,
        PolicyDiagnosticSeverity::Error => SarifNotificationLevel::Error,
    }
}

fn policy_exit_description(status: u8) -> &'static str {
    match status {
        POLICY_EXIT_CLEAN => "Policy gate passed: no gated findings",
        POLICY_EXIT_FINDING => {
            "Policy gate failed: findings or policy obligations met the failure threshold"
        }
        POLICY_EXIT_UNRELIABLE => "Policy analysis was incomplete or invalid and is unreliable",
        _ => unreachable!("unknown policy exit status: {status}"),
    }
}

fn relationship_label(related: &RelatedPolicyLocation) -> &'static str {
    use crate::PolicyLocationRelationship;

    match related.relationship() {
        PolicyLocationRelationship::Source => "source",
        PolicyLocationRelationship::Sink => "sink",
        PolicyLocationRelationship::Origin => "origin",
        PolicyLocationRelationship::Evidence => "evidence",
        PolicyLocationRelationship::WitnessStep => "witness step",
        PolicyLocationRelationship::Declaration => "declaration",
        PolicyLocationRelationship::CallTarget => "call target",
        PolicyLocationRelationship::Subject => "subject",
        PolicyLocationRelationship::ExpectedOccurrence => "expected occurrence",
        PolicyLocationRelationship::AlsoFailsAt => "also fails at",
        PolicyLocationRelationship::SelectedCandidate => "selected candidate",
        PolicyLocationRelationship::ConsideredCandidate => "considered candidate",
        PolicyLocationRelationship::BindingOf => "binding of",
        PolicyLocationRelationship::GenerationSite => "generation site",
        PolicyLocationRelationship::GeneratedDeclaration => "generated declaration",
        PolicyLocationRelationship::DeclaringScope => "declaring scope",
        PolicyLocationRelationship::ActualOccurrence => "actual occurrence",
        PolicyLocationRelationship::StoreWrite => "store write",
    }
}

fn write_artifact_uri<W: fmt::Write + ?Sized>(output: &mut W, path: &str) -> fmt::Result {
    for byte in path.bytes() {
        if byte == b'/' || byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
        {
            fmt::Write::write_char(output, char::from(byte))?;
        } else {
            write!(output, "%{byte:02X}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
fn encode_artifact_uri(path: &str) -> String {
    let mut encoded = String::new();
    write_artifact_uri(&mut encoded, path).expect("writing to a string cannot fail");
    encoded
}

fn normalize_absolute_uri(uri: &str) -> Option<String> {
    let syntax_violation = std::cell::Cell::new(false);
    let record_violation = |_| syntax_violation.set(true);
    let parsed = url::Url::options()
        .syntax_violation_callback(Some(&record_violation))
        .parse(uri);
    parsed
        .ok()
        .filter(|parsed| !parsed.scheme().is_empty() && !syntax_violation.get())
        .map(|parsed| parsed.to_string())
}

const fn slice_is_empty<T>(value: &[T]) -> bool {
    value.is_empty()
}

#[cfg(test)]
#[path = "../../../../test-support/scratch_cache.rs"]
mod scratch_cache;

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn artifact_uri_preserves_only_segment_separators_and_unreserved_bytes() {
        assert_eq!(
            encode_artifact_uri("src/a b#%/café\n\u{202E}.py"),
            "src/a%20b%23%25/caf%C3%A9%0A%E2%80%AE.py"
        );
        assert!(!encode_artifact_uri("a/b").contains("%2F"));
    }

    #[test]
    #[hardwon(
        "f39fb41c170a: deadline termination must not turn an unreliable SARIF run into a successful execution"
    )]
    fn invocation_preserves_exit_status_without_promoting_incomplete_analysis() {
        let mut report =
            PolicyReportDocument::try_new(Vec::new(), Vec::new(), Vec::new(), false, 0, None)
                .unwrap();
        for status in [
            POLICY_EXIT_CLEAN,
            POLICY_EXIT_FINDING,
            POLICY_EXIT_UNRELIABLE,
        ] {
            let value =
                serde_json::to_value(SarifInvocation::from_report(&report, Some(status))).unwrap();
            assert_eq!(value["exitCode"], status);
            assert_eq!(
                value["executionSuccessful"],
                status != POLICY_EXIT_UNRELIABLE
            );
        }
        report.replace_execution(
            crate::PolicyExecutionMetadata::try_new(
                1,
                Vec::new(),
                Some(crate::PolicyExecutionTermination::DeadlineExceeded),
                Some(crate::PolicyExecutionStage::WorkspaceSnapshot),
                None,
                crate::PolicyExecutionProgress::default(),
            )
            .unwrap(),
        );
        for status in [
            None,
            Some(POLICY_EXIT_CLEAN),
            Some(POLICY_EXIT_FINDING),
            Some(POLICY_EXIT_UNRELIABLE),
        ] {
            let value =
                serde_json::to_value(SarifInvocation::from_report(&report, status)).unwrap();
            assert_eq!(value["executionSuccessful"], false);
            if let Some(status) = status {
                assert_eq!(value["exitCode"], status);
            } else {
                assert!(value.get("exitCode").is_none());
                assert!(value.get("exitCodeDescription").is_none());
            }
        }
    }

    #[test]
    #[hardwon(
        "#8111: an inconclusive verdict marked the SARIF execution unsuccessful although SlopCop reads it as clean"
    )]
    fn inconclusive_run_is_a_successful_execution_with_a_warning_notification() {
        let report = crate::test_support::report_with_run_completion(
            "test:inconclusive",
            r#"(policy
  :schema-version 1
  :id "test.inconclusive"
  :name "Inconclusive"
  :message "Avoid target"
  :severity warning
  :analysis (analysis :type match :selector
    (rql :schema-version 1 (language typescript (function :name "target")))))"#,
            PolicyRunCompletion::inconclusive(vec![
                crate::PolicyIncompleteReason::CapabilityIncomplete,
            ])
            .unwrap(),
        );
        for (status, successful) in [
            (None, true),
            (Some(POLICY_EXIT_CLEAN), true),
            (Some(POLICY_EXIT_UNRELIABLE), false),
        ] {
            let value =
                serde_json::to_value(SarifInvocation::from_report(&report, status)).unwrap();
            assert_eq!(value["executionSuccessful"], successful, "{status:?}");
            let notifications = value["toolExecutionNotifications"].as_array().unwrap();
            assert_eq!(notifications.len(), 1);
            assert_eq!(notifications[0]["level"], "warning");
            assert_eq!(
                notifications[0]["descriptor"]["id"],
                "BIFROST_POLICY_INCONCLUSIVE"
            );
        }
    }

    #[test]
    #[hardwon(
        "f39fb41c170a: policy report notifications must preserve typed stable SARIF descriptor IDs"
    )]
    fn report_diagnostic_notifications_use_their_typed_stable_descriptor_ids() {
        for (code, expected_id) in [
            (
                PolicyReportDiagnosticCode::StdlibModelsUnavailable,
                "stdlib-models-unavailable",
            ),
            (
                PolicyReportDiagnosticCode::PolicyParseFailed,
                "policy-parse-failed",
            ),
            (
                PolicyReportDiagnosticCode::PolicyLoadFailed,
                "policy-load-failed",
            ),
        ] {
            let diagnostic = PolicyReportDiagnostic::try_new(
                code,
                PolicyDiagnosticSeverity::Error,
                "diagnostic",
                None,
                None,
                Vec::new(),
                crate::RelatedLocationOmissions::Known(0),
            )
            .expect("valid report diagnostic");
            let value = serde_json::to_value(SarifNotification::report_diagnostic(&diagnostic))
                .expect("serialize report diagnostic notification");
            assert_eq!(value["descriptor"]["id"], expected_id, "{value}");
            assert_eq!(
                value["properties"]["bifrost.reportDiagnostic"]["code"], expected_id,
                "{value}"
            );
        }
    }

    #[test]
    fn tool_identity_rejects_empty_fields_and_non_absolute_uris() {
        assert!(SarifToolIdentity::new("").validate().is_err());
        assert!(
            SarifToolIdentity::new("Bifrost")
                .with_version("")
                .validate()
                .is_err()
        );
        for uri in [
            "relative/path",
            "https://",
            "https://exa mple.test/tool",
            "https://example.test/%1",
        ] {
            assert!(
                SarifToolIdentity::new("Bifrost")
                    .with_information_uri(uri)
                    .validate()
                    .is_err(),
                "unexpected valid URI: {uri}"
            );
        }
        for uri in ["https://example.test/tool?v=1#release", "urn:brokk:bifrost"] {
            SarifToolIdentity::new("Bifrost")
                .with_information_uri(uri)
                .validate()
                .unwrap();
        }
        assert_eq!(
            normalize_absolute_uri("HTTPS://Example.Test/tool"),
            Some("https://example.test/tool".to_string())
        );
    }

    #[test]
    fn related_locations_and_witness_steps_keep_their_semantic_order() {
        let source_location = PolicySourceLocation::span(
            WorkspaceRelativePath::new("src/source file.ts").unwrap(),
            crate::PolicyByteSpan::new(0, 1).unwrap(),
            PolicyDisplayRegion::new(1, 1, 1, 2).unwrap(),
        );
        let sink_location = PolicySourceLocation::span(
            WorkspaceRelativePath::new("src/sink.ts").unwrap(),
            crate::PolicyByteSpan::new(2, 3).unwrap(),
            PolicyDisplayRegion::new(2, 3, 2, 4).unwrap(),
        );
        let related = RelatedPolicyLocation::try_new(
            crate::PolicyLocationRelationship::Source,
            source_location.clone(),
            vec![crate::EvidenceRef::try_new("test", "source").unwrap()],
        )
        .unwrap();
        let related_wire = serde_json::to_value(SarifLocation::related(1, &related)).unwrap();
        assert_eq!(related_wire["id"], 1);
        assert_eq!(
            related_wire["physicalLocation"]["artifactLocation"]["uri"],
            "src/source%20file.ts"
        );
        assert_eq!(related_wire["properties"]["bifrost.relationship"], "source");

        let path = TaintDisplayPath::for_test(
            vec![
                TaintDisplayStep::new(TaintDisplayStepKind::Source, source_location, "source step"),
                TaintDisplayStep::new(TaintDisplayStepKind::Sink, sink_location, "sink step"),
            ],
            true,
            2,
        );
        let code_flow = serde_json::to_value(SarifCodeFlow::from_display_path(&path)).unwrap();
        assert_eq!(
            code_flow["properties"]["bifrost.displayPathSchemaVersion"],
            1
        );
        assert_eq!(
            code_flow["properties"]["bifrost.representativeWitnessId"],
            "test:display"
        );
        assert_eq!(
            code_flow["properties"]["bifrost.witnessIds"][0],
            "test:display"
        );
        assert_eq!(code_flow["properties"]["bifrost.canonicalIncomplete"], true);
        assert_eq!(code_flow["properties"]["bifrost.omittedMeaningfulSteps"], 2);
        let locations = code_flow["threadFlows"][0]["locations"].as_array().unwrap();
        assert_eq!(locations.len(), 2);
        assert_eq!(locations[0]["location"]["message"]["text"], "source step");
        assert_eq!(locations[1]["location"]["message"]["text"], "sink step");
        assert_eq!(locations[0]["properties"]["bifrost.kind"], "source");
        assert_eq!(locations[1]["properties"]["bifrost.kind"], "sink");
    }
}
