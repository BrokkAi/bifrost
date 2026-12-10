//! Bounded related locations in policy findings.

use crate::{
    EvidenceRef, MAX_EVIDENCE_BYTES, PolicySourceLocation, ReportValueError, RetainedSize,
    retained_extra, tighten_vec, validate_report_prose,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::mem::size_of;

#[doc(hidden)]
pub const MAX_EVIDENCE_REFS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct RelatedPolicyLocation {
    relationship: PolicyLocationRelationship,
    location: PolicySourceLocation,
    evidence_refs: Vec<EvidenceRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}

impl RelatedPolicyLocation {
    pub fn try_new(
        relationship: PolicyLocationRelationship,
        location: PolicySourceLocation,
        mut evidence_refs: Vec<EvidenceRef>,
    ) -> Result<Self, ReportValueError> {
        if evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ReportValueError::TooManyItems {
                field: "related_location_evidence_refs",
                max_items: MAX_EVIDENCE_REFS,
            });
        }
        evidence_refs.sort();
        evidence_refs.dedup();
        tighten_vec(&mut evidence_refs);
        let related = Self {
            label: None,
            relationship,
            location,
            evidence_refs,
        };
        if u64::try_from(related.retained_size()).unwrap_or(u64::MAX) > MAX_EVIDENCE_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "related_location",
                max_bytes: MAX_EVIDENCE_BYTES,
            });
        }
        Ok(related)
    }

    /// Attribute analyzer evidence without introducing another location type.
    pub fn with_label(mut self, label: String) -> Result<Self, ReportValueError> {
        validate_report_prose(&label)?;
        self.label = Some(label);
        Ok(self)
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    pub const fn relationship(&self) -> PolicyLocationRelationship {
        self.relationship
    }

    pub const fn location(&self) -> &PolicySourceLocation {
        &self.location
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }
}

impl RetainedSize for RelatedPolicyLocation {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.location))
            .saturating_add(retained_extra(&self.evidence_refs))
            .saturating_add(self.label.as_ref().map_or(0, String::capacity))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyLocationRelationship {
    Source,
    Sink,
    Origin,
    Evidence,
    WitnessStep,
    Declaration,
    CallTarget,
    /// The captured AST node an assertion was evaluated at.
    Subject,
    /// The occurrence an assertion required but did not find.
    ExpectedOccurrence,
    /// A later member access masked by the first access raising.
    AlsoFailsAt,
    /// One occurrence row that actually joined to the subject node.
    ActualOccurrence,
    /// The candidate the resolver selected for the asserted reference.
    SelectedCandidate,
    /// One further candidate the resolver considered for that reference.
    ConsideredCandidate,
    /// The binding in effect at the asserted reference.
    BindingOf,
    /// The lexical scope that binding is declared in.
    DeclaringScope,
    /// The generation site a generation assert fired on (#1476).
    GenerationSite,
    /// One declaration that site materialized, located at its naming argument.
    GeneratedDeclaration,
    /// The declared persistence-store write a store-fed finding crossed.
    StoreWrite,
}

impl<'de> Deserialize<'de> for RelatedPolicyLocation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            relationship: PolicyLocationRelationship,
            location: PolicySourceLocation,
            evidence_refs: Vec<EvidenceRef>,
            #[serde(default)]
            label: Option<String>,
        }

        let wire = Wire::deserialize(deserializer)?;
        let related = Self::try_new(wire.relationship, wire.location, wire.evidence_refs)
            .map_err(de::Error::custom)?;
        match wire.label {
            Some(label) => related.with_label(label).map_err(de::Error::custom),
            None => Ok(related),
        }
    }
}

impl RetainedSize for PolicyLocationRelationship {}
