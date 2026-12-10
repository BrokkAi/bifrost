//! Schema-version-1 finding classification and organizational-risk values.

use crate::{
    EvidenceRef, FindingCombinationId, RetainedSize, TextValidationError,
    is_valid_namespaced_identifier, retain_sorted_evidence_refs, retained_extra,
    retained_size_with_extra, retained_size_with_extras, validate_required_text,
};
use brokk_bifrost_analysis::analyzer::canonical_hash::{
    write_length_prefixed as update_length_prefixed, write_lower_hex,
};
use serde::de;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fmt;

#[doc(hidden)]
pub const MAX_REPORT_NAME_BYTES: usize = 256;
#[doc(hidden)]
pub const MAX_REPORT_PROSE_BYTES: usize = 4_096;
#[doc(hidden)]
pub const MAX_REPORT_IDENTIFIER_BYTES: usize = 128;
#[doc(hidden)]
pub const MAX_REPORT_EVIDENCE_REFS: usize = 256;
const MAX_CLASSIFICATION_REFINEMENTS: usize = 128 * 64;
const ORGANIZATIONAL_RISK_HASH_DOMAIN: &[u8] = b"bifrost-organizational-risk/v1";

/// The explicit classification state of one finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FindingClassification {
    Unclassified,
    #[non_exhaustive]
    Classified {
        broad: TaxonomyClassification,
        refinements: Vec<TaxonomyClassification>,
    },
}

impl FindingClassification {
    /// Build a classified result with identity-sorted, duplicate-free
    /// refinements. The policy fallback owns the broad identity, so a
    /// refinement with that same taxonomy/identifier is discarded regardless
    /// of its presentation/provenance. Equal identities with equal names are
    /// deduplicated deterministically, preferring an exact finding-combination
    /// classification over a generic ordered refinement. Equal identities
    /// with different names are a closed-policy conflict rather than an
    /// order-dependent choice.
    pub fn classified(
        broad: TaxonomyClassification,
        mut refinements: Vec<TaxonomyClassification>,
    ) -> Result<Self, ClassificationError> {
        if !matches!(broad.provenance, ClassificationProvenance::PolicyFallback) {
            return Err(ClassificationError::BroadMustUsePolicyFallback);
        }
        if refinements.len() > MAX_CLASSIFICATION_REFINEMENTS {
            return Err(ClassificationError::TooManyRefinements {
                max: MAX_CLASSIFICATION_REFINEMENTS,
            });
        }
        for refinement in &refinements {
            refinement.validate()?;
            if matches!(
                refinement.provenance,
                ClassificationProvenance::PolicyFallback
            ) {
                return Err(ClassificationError::RefinementCannotUsePolicyFallback);
            }
        }

        refinements.retain(|refinement| refinement.identity_cmp(&broad) != Ordering::Equal);
        refinements.sort_by(TaxonomyClassification::canonical_cmp);
        let mut normalized = Vec::with_capacity(refinements.len());
        for refinement in refinements {
            if let Some(previous) = normalized.last_mut()
                && refinement.identity_cmp(previous) == Ordering::Equal
            {
                if refinement.name != previous.name {
                    return Err(ClassificationError::ConflictingDuplicateIdentity {
                        taxonomy: refinement.taxonomy.clone(),
                        identifier: refinement.identifier.clone(),
                    });
                }
                if classification_provenance_preference(&refinement.provenance)
                    < classification_provenance_preference(&previous.provenance)
                {
                    *previous = refinement;
                }
                continue;
            }
            normalized.push(refinement);
        }

        Ok(Self::Classified {
            broad,
            refinements: normalized,
        })
    }

    pub const fn broad(&self) -> Option<&TaxonomyClassification> {
        match self {
            Self::Unclassified => None,
            Self::Classified { broad, .. } => Some(broad),
        }
    }

    pub fn refinements(&self) -> &[TaxonomyClassification] {
        match self {
            Self::Unclassified => &[],
            Self::Classified { refinements, .. } => refinements,
        }
    }
}

fn classification_provenance_preference(provenance: &ClassificationProvenance) -> (u8, u32) {
    match provenance {
        ClassificationProvenance::FindingCombination { .. } => (0, 0),
        ClassificationProvenance::PolicyRefinement { refinement_index } => (1, *refinement_index),
        ClassificationProvenance::AnalysisEvidence { .. } => (2, 0),
        ClassificationProvenance::PolicyFallback => (3, 0),
    }
}

impl RetainedSize for FindingClassification {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Unclassified => 0,
                Self::Classified { broad, refinements } => {
                    retained_extra(broad).saturating_add(retained_extra(refinements))
                }
            },
        )
    }
}

/// One taxonomy classification retained in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TaxonomyClassification {
    taxonomy: String,
    identifier: String,
    name: Option<String>,
    provenance: ClassificationProvenance,
}

impl TaxonomyClassification {
    pub fn try_new(
        taxonomy: impl Into<String>,
        identifier: impl Into<String>,
        name: Option<String>,
        provenance: ClassificationProvenance,
    ) -> Result<Self, ClassificationError> {
        let value = Self {
            taxonomy: taxonomy.into(),
            identifier: identifier.into(),
            name,
            provenance,
        };
        value.validate()?;
        Ok(value)
    }

    pub fn taxonomy(&self) -> &str {
        &self.taxonomy
    }

    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    pub const fn provenance(&self) -> &ClassificationProvenance {
        &self.provenance
    }

    fn validate(&self) -> Result<(), ClassificationError> {
        validate_required_text(&self.taxonomy, MAX_REPORT_NAME_BYTES)
            .map_err(|reason| ClassificationError::InvalidTaxonomy { reason })?;
        validate_required_text(&self.identifier, MAX_REPORT_NAME_BYTES)
            .map_err(|reason| ClassificationError::InvalidIdentifier { reason })?;
        if let Some(name) = &self.name {
            validate_required_text(name, MAX_REPORT_NAME_BYTES)
                .map_err(|reason| ClassificationError::InvalidName { reason })?;
        }
        self.provenance.validate()
    }

    fn identity_cmp(&self, other: &Self) -> Ordering {
        (&self.taxonomy, &self.identifier).cmp(&(&other.taxonomy, &other.identifier))
    }

    fn canonical_cmp(left: &Self, right: &Self) -> Ordering {
        left.identity_cmp(right)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.provenance.cmp(&right.provenance))
    }
}

impl RetainedSize for TaxonomyClassification {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.taxonomy),
                retained_extra(&self.identifier),
                retained_extra(&self.name),
                retained_extra(&self.provenance),
            ],
        )
    }
}

/// Why a report classification was retained.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClassificationProvenance {
    PolicyFallback,
    PolicyRefinement {
        refinement_index: u32,
    },
    FindingCombination {
        combination_id: FindingCombinationId,
    },
    AnalysisEvidence {
        adapter: String,
        evidence_refs: Vec<EvidenceRef>,
    },
}

impl ClassificationProvenance {
    pub fn policy_refinement(refinement_index: u32) -> Result<Self, ClassificationError> {
        if usize::try_from(refinement_index).unwrap_or(usize::MAX) >= 128 {
            return Err(ClassificationError::RefinementIndexOutOfRange {
                index: refinement_index,
                max_exclusive: 128,
            });
        }
        Ok(Self::PolicyRefinement { refinement_index })
    }

    pub fn analysis_evidence(
        adapter: impl Into<String>,
        mut evidence_refs: Vec<EvidenceRef>,
    ) -> Result<Self, ClassificationError> {
        let adapter = adapter.into();
        validate_namespaced_identifier(&adapter)
            .map_err(|reason| ClassificationError::InvalidAnalysisAdapter { reason })?;
        normalize_evidence_refs(&mut evidence_refs, true)
            .map_err(ClassificationError::EvidenceReferences)?;
        Ok(Self::AnalysisEvidence {
            adapter,
            evidence_refs,
        })
    }

    fn validate(&self) -> Result<(), ClassificationError> {
        match self {
            Self::PolicyFallback | Self::FindingCombination { .. } => Ok(()),
            Self::PolicyRefinement { refinement_index } => {
                Self::policy_refinement(*refinement_index).map(|_| ())
            }
            Self::AnalysisEvidence {
                adapter,
                evidence_refs,
            } => {
                validate_namespaced_identifier(adapter)
                    .map_err(|reason| ClassificationError::InvalidAnalysisAdapter { reason })?;
                let mut normalized = evidence_refs.clone();
                normalize_evidence_refs(&mut normalized, true)
                    .map_err(ClassificationError::EvidenceReferences)?;
                if &normalized != evidence_refs {
                    return Err(ClassificationError::NonCanonicalEvidenceReferences);
                }
                Ok(())
            }
        }
    }
}

impl RetainedSize for ClassificationProvenance {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(match self {
            Self::PolicyFallback | Self::PolicyRefinement { .. } => 0,
            Self::FindingCombination { combination_id } => retained_extra(combination_id),
            Self::AnalysisEvidence {
                adapter,
                evidence_refs,
            } => retained_extra(adapter).saturating_add(retained_extra(evidence_refs)),
        })
    }
}

/// Read one classification back through the constructors that normalize it.
///
/// A stored classification was normalized when it was built -- refinements
/// sorted, deduplicated, and stripped of the broad identity -- so passing it
/// back through [`FindingClassification::classified`] must be the identity.
/// A stored value that is not is a load error, because a classification that
/// re-normalizes to something else would render differently from the one that
/// was published.
impl<'de> Deserialize<'de> for FindingClassification {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Wire {
            Unclassified,
            Classified {
                broad: TaxonomyClassification,
                refinements: Vec<TaxonomyClassification>,
            },
        }

        match Wire::deserialize(deserializer)? {
            Wire::Unclassified => Ok(Self::Unclassified),
            Wire::Classified { broad, refinements } => {
                let expected = refinements.clone();
                let classification =
                    Self::classified(broad, refinements).map_err(de::Error::custom)?;
                if classification.refinements() != expected {
                    return Err(de::Error::custom(
                        "a stored classification's refinements are not the normal form the \
                         reducer produces",
                    ));
                }
                Ok(classification)
            }
        }
    }
}

impl<'de> Deserialize<'de> for TaxonomyClassification {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            taxonomy: String,
            identifier: String,
            name: Option<String>,
            provenance: ClassificationProvenance,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new(wire.taxonomy, wire.identifier, wire.name, wire.provenance)
            .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for ClassificationProvenance {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
        enum Wire {
            PolicyFallback,
            PolicyRefinement {
                refinement_index: u32,
            },
            FindingCombination {
                combination_id: String,
            },
            AnalysisEvidence {
                adapter: String,
                evidence_refs: Vec<EvidenceRef>,
            },
        }

        match Wire::deserialize(deserializer)? {
            Wire::PolicyFallback => Ok(Self::PolicyFallback),
            Wire::PolicyRefinement { refinement_index } => {
                Self::policy_refinement(refinement_index).map_err(de::Error::custom)
            }
            Wire::FindingCombination { combination_id } => Ok(Self::FindingCombination {
                combination_id: FindingCombinationId::new(combination_id)
                    .map_err(de::Error::custom)?,
            }),
            Wire::AnalysisEvidence {
                adapter,
                evidence_refs,
            } => {
                let expected = evidence_refs.clone();
                let provenance =
                    Self::analysis_evidence(adapter, evidence_refs).map_err(de::Error::custom)?;
                let Self::AnalysisEvidence { evidence_refs, .. } = &provenance else {
                    unreachable!("analysis_evidence builds the analysis-evidence arm");
                };
                if evidence_refs != &expected {
                    return Err(de::Error::custom(
                        ClassificationError::NonCanonicalEvidenceReferences,
                    ));
                }
                Ok(provenance)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassificationError {
    InvalidTaxonomy {
        reason: TextValidationError,
    },
    InvalidIdentifier {
        reason: TextValidationError,
    },
    InvalidName {
        reason: TextValidationError,
    },
    InvalidAnalysisAdapter {
        reason: TextValidationError,
    },
    RefinementIndexOutOfRange {
        index: u32,
        max_exclusive: usize,
    },
    EvidenceReferences(EvidenceReferenceError),
    NonCanonicalEvidenceReferences,
    BroadMustUsePolicyFallback,
    RefinementCannotUsePolicyFallback,
    TooManyRefinements {
        max: usize,
    },
    ConflictingDuplicateIdentity {
        taxonomy: String,
        identifier: String,
    },
}

impl fmt::Display for ClassificationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTaxonomy { reason } => write!(formatter, "invalid taxonomy: {reason}"),
            Self::InvalidIdentifier { reason } => {
                write!(formatter, "invalid taxonomy identifier: {reason}")
            }
            Self::InvalidName { reason } => {
                write!(formatter, "invalid classification name: {reason}")
            }
            Self::InvalidAnalysisAdapter { reason } => {
                write!(formatter, "invalid analysis adapter: {reason}")
            }
            Self::RefinementIndexOutOfRange {
                index,
                max_exclusive,
            } => write!(
                formatter,
                "classification refinement index {index} must be below {max_exclusive}"
            ),
            Self::EvidenceReferences(error) => error.fmt(formatter),
            Self::NonCanonicalEvidenceReferences => formatter
                .write_str("classification evidence references must be sorted and duplicate-free"),
            Self::BroadMustUsePolicyFallback => {
                formatter.write_str("broad classification must use policy-fallback provenance")
            }
            Self::RefinementCannotUsePolicyFallback => formatter
                .write_str("classification refinement cannot use policy-fallback provenance"),
            Self::TooManyRefinements { max } => {
                write!(
                    formatter,
                    "finding accepts at most {max} classification refinements"
                )
            }
            Self::ConflictingDuplicateIdentity {
                taxonomy,
                identifier,
            } => write!(
                formatter,
                "classification {taxonomy}:{identifier} has conflicting duplicate records"
            ),
        }
    }
}

impl std::error::Error for ClassificationError {}

/// Deterministic organizational risk attached to one finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OrganizationalRiskAssessment {
    scheme: String,
    rating: String,
    rationale: String,
    evidence_refs: Vec<EvidenceRef>,
    assessor: Option<String>,
    content_hash: OrganizationalRiskAssessmentHash,
}

impl OrganizationalRiskAssessment {
    pub fn try_new(
        scheme: String,
        rating: String,
        rationale: String,
        mut evidence_refs: Vec<EvidenceRef>,
        assessor: Option<String>,
    ) -> Result<Self, OrganizationalRiskError> {
        validate_required_text(&scheme, MAX_REPORT_NAME_BYTES)
            .map_err(|reason| OrganizationalRiskError::InvalidScheme { reason })?;
        validate_required_text(&rating, MAX_REPORT_NAME_BYTES)
            .map_err(|reason| OrganizationalRiskError::InvalidRating { reason })?;
        validate_required_text(&rationale, MAX_REPORT_PROSE_BYTES)
            .map_err(|reason| OrganizationalRiskError::InvalidRationale { reason })?;
        if let Some(assessor) = &assessor {
            validate_required_text(assessor, MAX_REPORT_PROSE_BYTES)
                .map_err(|reason| OrganizationalRiskError::InvalidAssessor { reason })?;
        }
        normalize_evidence_refs(&mut evidence_refs, false)
            .map_err(OrganizationalRiskError::EvidenceReferences)?;
        let content_hash = organizational_risk_hash(
            &scheme,
            &rating,
            &rationale,
            &evidence_refs,
            assessor.as_deref(),
        );
        Ok(Self {
            scheme,
            rating,
            rationale,
            evidence_refs,
            assessor,
            content_hash,
        })
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn rating(&self) -> &str {
        &self.rating
    }

    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }

    pub fn assessor(&self) -> Option<&str> {
        self.assessor.as_deref()
    }

    pub const fn content_hash(&self) -> OrganizationalRiskAssessmentHash {
        self.content_hash
    }

    /// Apply report-only reference retention without changing the semantic
    /// hash, which identifies the complete normalized assessment rather than
    /// its bounded display projection.
    #[doc(hidden)]
    pub fn retain_evidence_refs(&mut self, retained: &[EvidenceRef]) {
        retain_sorted_evidence_refs(&mut self.evidence_refs, retained);
        self.evidence_refs.shrink_to_fit();
    }
}

impl RetainedSize for OrganizationalRiskAssessment {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.scheme),
                retained_extra(&self.rating),
                retained_extra(&self.rationale),
                retained_extra(&self.evidence_refs),
                retained_extra(&self.assessor),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrganizationalRiskError {
    InvalidScheme { reason: TextValidationError },
    InvalidRating { reason: TextValidationError },
    InvalidRationale { reason: TextValidationError },
    InvalidAssessor { reason: TextValidationError },
    EvidenceReferences(EvidenceReferenceError),
}

impl fmt::Display for OrganizationalRiskError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidScheme { reason } => {
                write!(formatter, "invalid organizational-risk scheme: {reason}")
            }
            Self::InvalidRating { reason } => {
                write!(formatter, "invalid organizational-risk rating: {reason}")
            }
            Self::InvalidRationale { reason } => {
                write!(formatter, "invalid organizational-risk rationale: {reason}")
            }
            Self::InvalidAssessor { reason } => {
                write!(formatter, "invalid organizational-risk assessor: {reason}")
            }
            Self::EvidenceReferences(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for OrganizationalRiskError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrganizationalRiskAssessmentHash([u8; 32]);

impl OrganizationalRiskAssessmentHash {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for OrganizationalRiskAssessmentHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_lower_hex(&self.0, formatter)
    }
}

impl Serialize for OrganizationalRiskAssessmentHash {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

fn organizational_risk_hash(
    scheme: &str,
    rating: &str,
    rationale: &str,
    evidence_refs: &[EvidenceRef],
    assessor: Option<&str>,
) -> OrganizationalRiskAssessmentHash {
    let mut hasher = Sha256::new();
    update_length_prefixed(&mut hasher, ORGANIZATIONAL_RISK_HASH_DOMAIN);
    update_length_prefixed(&mut hasher, scheme.as_bytes());
    update_length_prefixed(&mut hasher, rating.as_bytes());
    update_length_prefixed(&mut hasher, rationale.as_bytes());
    for evidence_ref in evidence_refs {
        update_length_prefixed(&mut hasher, evidence_ref.as_str().as_bytes());
    }
    update_length_prefixed(
        &mut hasher,
        assessor.map_or(&[][..], |value| value.as_bytes()),
    );
    OrganizationalRiskAssessmentHash(hasher.finalize().into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceReferenceError {
    Empty,
    TooMany { max: usize },
}

impl fmt::Display for EvidenceReferenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("at least one evidence reference is required"),
            Self::TooMany { max } => {
                write!(formatter, "at most {max} evidence references are allowed")
            }
        }
    }
}

#[doc(hidden)]
pub fn validate_namespaced_identifier(value: &str) -> Result<(), TextValidationError> {
    validate_required_text(value, MAX_REPORT_IDENTIFIER_BYTES)?;
    if !is_valid_namespaced_identifier(value) {
        return Err(TextValidationError::InvalidIdentifier);
    }
    Ok(())
}

#[doc(hidden)]
pub fn normalize_evidence_refs(
    values: &mut Vec<EvidenceRef>,
    require_nonempty: bool,
) -> Result<(), EvidenceReferenceError> {
    if values.len() > MAX_REPORT_EVIDENCE_REFS {
        return Err(EvidenceReferenceError::TooMany {
            max: MAX_REPORT_EVIDENCE_REFS,
        });
    }
    values.sort();
    values.dedup();
    if require_nonempty && values.is_empty() {
        return Err(EvidenceReferenceError::Empty);
    }
    Ok(())
}
