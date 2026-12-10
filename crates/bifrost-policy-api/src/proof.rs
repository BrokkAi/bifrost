//! Bounded proof metadata and authored closure evidence.

use crate::{
    EvidenceRef, MAX_EVIDENCE_BYTES, MAX_EVIDENCE_REFS, MAX_TYPED_REASONS, ReportValueError,
    RetainedSize, normalized_report_identifier, retained_extra, retained_size_with_extras,
    tighten_string, tighten_vec, validate_report_identifier, validate_report_prose,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::mem::size_of;

/// The authored identity that closed a residual dispatch arm (#2342).
///
/// A `ProvenBySummary` run trusts this claim to describe a call's target set,
/// not only that target's transfers. The model id, content hash, and contract
/// version are the same fields `AuthoredArmClosure` retains on the analysis
/// result.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct AuthoredArmClosureEvidence {
    model: String,
    content: String,
    contract_version: u32,
}

impl AuthoredArmClosureEvidence {
    pub fn try_new(
        model: impl Into<String>,
        content: impl Into<String>,
        contract_version: u32,
    ) -> Result<Self, ReportValueError> {
        let mut model = model.into();
        let mut content = content.into();
        validate_report_prose(&model)?;
        validate_report_identifier(&content)?;
        if model.is_empty() {
            return Err(ReportValueError::EmptyIdentifier);
        }
        if contract_version == 0 {
            return Err(ReportValueError::EmptyIdentifier);
        }
        tighten_string(&mut model);
        tighten_string(&mut content);
        Ok(Self {
            model,
            content,
            contract_version,
        })
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn content(&self) -> &str {
        &self.content
    }

    pub const fn contract_version(&self) -> u32 {
        self.contract_version
    }

    pub fn to_proof_reason(&self) -> ProofReason {
        ProofReason::AuthoredArmClosure {
            model: self.model.clone(),
            content: self.content.clone(),
            contract_version: self.contract_version,
        }
    }
}

impl RetainedSize for AuthoredArmClosureEvidence {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(self, [self.model.capacity(), self.content.capacity()])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProofMetadata {
    state: ProofState,
    reasons: Vec<ProofReason>,
    evidence_refs: Vec<EvidenceRef>,
}

impl ProofMetadata {
    pub fn try_new(
        state: ProofState,
        mut reasons: Vec<ProofReason>,
        mut evidence_refs: Vec<EvidenceRef>,
    ) -> Result<Self, ReportValueError> {
        if reasons.len() > MAX_TYPED_REASONS {
            return Err(ReportValueError::TooManyItems {
                field: "proof_reasons",
                max_items: MAX_TYPED_REASONS,
            });
        }
        if evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ReportValueError::TooManyItems {
                field: "proof_evidence_refs",
                max_items: MAX_EVIDENCE_REFS,
            });
        }
        for reason in &reasons {
            reason.validate()?;
        }
        reasons.sort();
        reasons.dedup();
        evidence_refs.sort();
        evidence_refs.dedup();
        tighten_vec(&mut reasons);
        tighten_vec(&mut evidence_refs);
        let proof = Self {
            state,
            reasons,
            evidence_refs,
        };
        if u64::try_from(proof.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "proof_metadata",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(proof)
    }

    pub const fn state(&self) -> ProofState {
        self.state
    }

    pub fn reasons(&self) -> &[ProofReason] {
        &self.reasons
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }
}

impl RetainedSize for ProofMetadata {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.reasons),
                retained_extra(&self.evidence_refs),
            ],
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofState {
    Proven,
    Unproven,
    Ambiguous,
}

impl ProofState {
    /// The stable snake_case tag, byte-identical to the serde serialization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Proven => "proven",
            Self::Unproven => "unproven",
            Self::Ambiguous => "ambiguous",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProofReason {
    DirectStructuralMatch,
    ResolvedDeclaration,
    ResolvedReference,
    ExactCallTarget,
    DataflowWitness,
    TypestateWitness,
    AmbiguousTarget,
    PartialWitness,
    AnalyzerEvidence {
        code: String,
    },
    /// An authored-complete external summary closed this run's residual
    /// dispatch arm. The fields name that claim (#2342).
    AuthoredArmClosure {
        model: String,
        content: String,
        contract_version: u32,
    },
}

impl ProofReason {
    /// The stable snake_case tag. Analyzer evidence carries its own code, which
    /// is the more specific answer, so the code is the label.
    pub fn label(&self) -> &str {
        match self {
            Self::DirectStructuralMatch => "direct_structural_match",
            Self::ResolvedDeclaration => "resolved_declaration",
            Self::ResolvedReference => "resolved_reference",
            Self::ExactCallTarget => "exact_call_target",
            Self::DataflowWitness => "dataflow_witness",
            Self::TypestateWitness => "typestate_witness",
            Self::AmbiguousTarget => "ambiguous_target",
            Self::PartialWitness => "partial_witness",
            Self::AnalyzerEvidence { code } => code.as_str(),
            Self::AuthoredArmClosure { .. } => "authored_arm_closure",
        }
    }

    pub fn analyzer_evidence(code: impl Into<String>) -> Result<Self, ReportValueError> {
        let code = normalized_report_identifier(code)?;
        Ok(Self::AnalyzerEvidence { code })
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::AnalyzerEvidence { code } => validate_report_identifier(code)?,
            Self::AuthoredArmClosure { model, content, .. } => {
                validate_report_prose(model)?;
                validate_report_identifier(content)?;
            }
            _ => {}
        }
        Ok(())
    }
}

impl RetainedSize for ProofReason {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::AnalyzerEvidence { code } => code.capacity(),
            Self::AuthoredArmClosure { model, content, .. } => {
                model.capacity().saturating_add(content.capacity())
            }
            _ => 0,
        })
    }
}

impl<'de> Deserialize<'de> for ProofMetadata {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            state: ProofState,
            reasons: Vec<ProofReason>,
            evidence_refs: Vec<EvidenceRef>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(wire.state, wire.reasons, wire.evidence_refs).map_err(de::Error::custom)
    }
}

impl RetainedSize for ProofState {}
