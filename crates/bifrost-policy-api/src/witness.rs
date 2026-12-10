//! Validated bounded witnesses and their provenance.

use crate::{
    EvidenceRef, MAX_EVIDENCE_REFS, MAX_REPORT_IDENTIFIER_BYTES, PolicySourceLocation,
    ReportValueError, ResolvedEndpointIdentity, RetainedSize, WitnessId, retained_extra,
    retained_size_with_extra, retained_size_with_extras, tighten_string, tighten_vec,
    validate_report_identifier, validate_report_prose,
};
use serde::{Deserialize, Deserializer, Serialize, de};
use std::mem::size_of;

const MAX_WITNESS_STEPS: usize = 1_024;
const MAX_WITNESS_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BoundedWitness {
    id: WitnessId,
    steps: Vec<WitnessStep>,
    truncated: bool,
    omitted_steps_lower_bound: u64,
    retained_bytes: u64,
}

impl BoundedWitness {
    pub fn try_new(
        id: WitnessId,
        mut steps: Vec<WitnessStep>,
        truncated: bool,
        omitted_steps_lower_bound: u64,
    ) -> Result<Self, ReportValueError> {
        if steps.is_empty() {
            return Err(ReportValueError::EmptyCollection {
                field: "witness_steps",
            });
        }
        if steps.len() > MAX_WITNESS_STEPS {
            return Err(ReportValueError::TooManyItems {
                field: "witness_steps",
                max_items: MAX_WITNESS_STEPS,
            });
        }
        if truncated != (omitted_steps_lower_bound > 0) {
            return Err(ReportValueError::InconsistentTruncation {
                field: "witness_steps",
            });
        }
        for step in &steps {
            step.validate()?;
        }
        tighten_vec(&mut steps);
        let mut witness = Self {
            id,
            steps,
            truncated,
            omitted_steps_lower_bound,
            retained_bytes: 0,
        };
        witness.retained_bytes = u64::try_from(witness.retained_size()).unwrap_or(u64::MAX);
        if witness.retained_bytes > MAX_WITNESS_BYTES {
            return Err(ReportValueError::TooManyBytes {
                field: "witness",
                max_bytes: MAX_WITNESS_BYTES,
            });
        }
        Ok(witness)
    }

    pub const fn id(&self) -> &WitnessId {
        &self.id
    }

    pub fn steps(&self) -> &[WitnessStep] {
        &self.steps
    }

    pub const fn truncated(&self) -> bool {
        self.truncated
    }

    pub const fn omitted_steps_lower_bound(&self) -> u64 {
        self.omitted_steps_lower_bound
    }

    pub const fn retained_bytes(&self) -> u64 {
        self.retained_bytes
    }
}

impl RetainedSize for BoundedWitness {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [retained_extra(&self.id), retained_extra(&self.steps)],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WitnessStep {
    kind: WitnessStepKind,
    location: Option<PolicySourceLocation>,
    label: String,
    evidence_refs: Vec<EvidenceRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<Box<WitnessStepProvenance>>,
}

impl WitnessStep {
    pub fn try_new(
        kind: WitnessStepKind,
        location: Option<PolicySourceLocation>,
        label: impl Into<String>,
        evidence_refs: Vec<EvidenceRef>,
    ) -> Result<Self, ReportValueError> {
        Self::try_new_with_provenance(kind, location, label, evidence_refs, None)
    }

    pub fn try_new_with_provenance(
        kind: WitnessStepKind,
        location: Option<PolicySourceLocation>,
        label: impl Into<String>,
        mut evidence_refs: Vec<EvidenceRef>,
        provenance: Option<WitnessStepProvenance>,
    ) -> Result<Self, ReportValueError> {
        if evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ReportValueError::TooManyItems {
                field: "witness_step_evidence_refs",
                max_items: MAX_EVIDENCE_REFS,
            });
        }
        evidence_refs.sort();
        evidence_refs.dedup();
        tighten_vec(&mut evidence_refs);
        let mut label = label.into();
        tighten_string(&mut label);
        let step = Self {
            kind,
            location,
            label,
            evidence_refs,
            provenance: provenance.map(Box::new),
        };
        step.validate()?;
        Ok(step)
    }

    fn validate(&self) -> Result<(), ReportValueError> {
        validate_report_prose(&self.label)?;
        if self.evidence_refs.len() > MAX_EVIDENCE_REFS {
            return Err(ReportValueError::TooManyItems {
                field: "witness_step_evidence_refs",
                max_items: MAX_EVIDENCE_REFS,
            });
        }
        if let Some(WitnessStepProvenance::DeclaredStore {
            store,
            write_instance,
            write_key,
            read_instance,
            read_key,
            ..
        }) = self.provenance.as_deref()
        {
            validate_report_identifier(store)?;
            write_instance.validate()?;
            write_key.validate()?;
            read_instance.validate()?;
            read_key.validate()?;
        }
        if let Some(WitnessStepProvenance::ProcedureSummary { fingerprint }) =
            self.provenance.as_deref()
        {
            validate_report_identifier(fingerprint)?;
        }
        if let Some(provenance @ WitnessStepProvenance::AdmittedPatternProjection { binder, .. }) =
            self.provenance.as_deref()
            && (self.kind != WitnessStepKind::Source
                || self.location.as_ref() != Some(binder)
                || !admitted_pattern_provenance_is_valid(provenance))
        {
            return Err(ReportValueError::InvalidPatternProvenance);
        }
        Ok(())
    }

    pub const fn kind(&self) -> WitnessStepKind {
        self.kind
    }

    pub const fn location(&self) -> Option<&PolicySourceLocation> {
        self.location.as_ref()
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }

    pub fn provenance(&self) -> Option<&WitnessStepProvenance> {
        self.provenance.as_deref()
    }
}

impl RetainedSize for WitnessStep {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.location))
            .saturating_add(self.label.capacity())
            .saturating_add(retained_extra(&self.evidence_refs))
            .saturating_add(
                self.provenance
                    .as_deref()
                    .map_or(0, RetainedSize::retained_size),
            )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
// Keep the existing DeclaredStore public fields and serialized shape intact.
#[allow(clippy::large_enum_variant)]
pub enum WitnessStepProvenance {
    /// Exact selected procedure-summary key for a modeled transfer.
    ProcedureSummary { fingerprint: String },
    /// Selected external tuple field and the reads that admitted its binder.
    AdmittedPatternProjection {
        pack_digest: String,
        record_id: String,
        constructor: String,
        import_chain: Vec<String>,
        /// A written alias or a long route was shortened to fit the report's
        /// bounded-evidence limits. It says only that something was shortened.
        import_chain_truncated: bool,
        /// Whether the chain shows every hop the resolver followed. A name
        /// reached through a re-export in another module, a namespace alias or
        /// a glob is not fully shown, whether or not anything was shortened.
        import_route_complete: bool,
        position: u32,
        layout_arity: u32,
        field_id: String,
        binder: PolicySourceLocation,
        receipt_digest: [u8; 32],
    },
    DeclaredStore {
        write_model: ResolvedEndpointIdentity,
        read_model: ResolvedEndpointIdentity,
        store: String,
        write_instance: StoreDimensionEvidence,
        write_key: StoreDimensionEvidence,
        read_instance: StoreDimensionEvidence,
        read_key: StoreDimensionEvidence,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum StoreDimensionEvidence {
    Undeclared,
    Unproven,
    Proven { identities: Vec<String> },
}

impl StoreDimensionEvidence {
    fn validate(&self) -> Result<(), ReportValueError> {
        if let Self::Proven { identities } = self {
            if identities.is_empty() || identities.len() > MAX_EVIDENCE_REFS {
                return Err(ReportValueError::TooManyItems {
                    field: "store_dimension_identities",
                    max_items: MAX_EVIDENCE_REFS,
                });
            }
            for identity in identities {
                validate_report_identifier(identity)?;
            }
        }
        Ok(())
    }
}

/// Whether an admitted-pattern provenance satisfies the report's evidence
/// bounds. The record and field IDs take the pack format's stable-ID limit; the
/// constructor and the declaration entry that ends the route are qualified
/// names, which the pack bounds as text, so they take that larger limit and
/// every name a pack accepts is reportable. The written route entries before the
/// declaration take the report's shorter identifier limit, which
/// `bound_import_chain` enforces. Anything else is not provenance this report
/// can carry.
#[doc(hidden)]
pub fn admitted_pattern_provenance_is_valid(provenance: &WitnessStepProvenance) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        DEFAULT_MAX_TEXT_BYTES, MAX_STABLE_ID_BYTES,
    };
    let WitnessStepProvenance::AdmittedPatternProjection {
        pack_digest,
        record_id,
        constructor,
        import_chain,
        position,
        layout_arity,
        field_id,
        binder,
        receipt_digest,
        ..
    } = provenance
    else {
        return false;
    };
    let id_ok = [record_id, field_id]
        .into_iter()
        .all(|value| !value.is_empty() && value.len() <= MAX_STABLE_ID_BYTES);
    let name_ok = !constructor.is_empty() && constructor.len() <= DEFAULT_MAX_TEXT_BYTES;
    let declaration_ok = id_ok && name_ok;
    let route_ok = import_chain.iter().enumerate().all(|(index, value)| {
        let limit = if index + 1 == import_chain.len() {
            DEFAULT_MAX_TEXT_BYTES
        } else {
            MAX_REPORT_IDENTIFIER_BYTES
        };
        !value.is_empty() && value.len() <= limit
    });
    binder.byte_span().is_some()
        && *layout_arity != 0
        && *position < *layout_arity
        && (2..=8).contains(&import_chain.len())
        && import_chain.last() == Some(constructor)
        && pack_digest.len() == 64
        && pack_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        && *receipt_digest != [0; 32]
        && declaration_ok
        && route_ok
}

impl RetainedSize for WitnessStepProvenance {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::ProcedureSummary { fingerprint } => fingerprint.capacity(),
            Self::AdmittedPatternProjection {
                pack_digest,
                record_id,
                constructor,
                import_chain,
                field_id,
                binder,
                ..
            } => pack_digest
                .capacity()
                .saturating_add(record_id.capacity())
                .saturating_add(constructor.capacity())
                .saturating_add(retained_extra(import_chain))
                .saturating_add(field_id.capacity())
                .saturating_add(retained_extra(binder)),
            Self::DeclaredStore {
                write_model,
                read_model,
                store,
                write_instance,
                write_key,
                read_instance,
                read_key,
            } => retained_extra(write_model)
                .saturating_add(retained_extra(read_model))
                .saturating_add(store.capacity())
                .saturating_add(retained_extra(write_instance))
                .saturating_add(retained_extra(write_key))
                .saturating_add(retained_extra(read_instance))
                .saturating_add(retained_extra(read_key)),
        })
    }
}

impl RetainedSize for StoreDimensionEvidence {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Proven { identities } => retained_extra(identities),
                Self::Undeclared | Self::Unproven => 0,
            },
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessStepKind {
    Source,
    Propagation,
    Call,
    Return,
    Sanitizer,
    Transform,
    StoreWrite,
    DeclaredStore,
    StoreRead,
    Transition,
    Violation,
}

impl WitnessStepKind {
    /// The stable snake_case tag, byte-identical to the serde serialization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Propagation => "propagation",
            Self::Call => "call",
            Self::Return => "return",
            Self::Sanitizer => "sanitizer",
            Self::Transform => "transform",
            Self::StoreWrite => "store_write",
            Self::DeclaredStore => "declared_store",
            Self::StoreRead => "store_read",
            Self::Transition => "transition",
            Self::Violation => "violation",
        }
    }
}

impl<'de> Deserialize<'de> for WitnessStep {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            kind: WitnessStepKind,
            location: Option<PolicySourceLocation>,
            label: String,
            evidence_refs: Vec<EvidenceRef>,
            #[serde(default)]
            provenance: Option<WitnessStepProvenance>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::try_new_with_provenance(
            wire.kind,
            wire.location,
            wire.label,
            wire.evidence_refs,
            wire.provenance,
        )
        .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for BoundedWitness {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // `retained_bytes` is recomputed by the constructor rather than trusted,
        // so a row that claimed a smaller size than its steps occupy cannot buy
        // itself past the witness byte cap.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            id: WitnessId,
            steps: Vec<WitnessStep>,
            truncated: bool,
            omitted_steps_lower_bound: u64,
            retained_bytes: u64,
        }

        let wire = Wire::deserialize(deserializer)?;
        let witness = Self::try_new(
            wire.id,
            wire.steps,
            wire.truncated,
            wire.omitted_steps_lower_bound,
        )
        .map_err(de::Error::custom)?;
        if witness.retained_bytes() != wire.retained_bytes {
            return Err(de::Error::custom(
                "a stored witness declares a retained size its steps do not occupy",
            ));
        }
        Ok(witness)
    }
}

impl RetainedSize for WitnessStepKind {}
