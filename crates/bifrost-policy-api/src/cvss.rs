//! CVSS report-domain values.

use crate::RetainedSize;
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::fmt;

/// The provenance family of one established metric fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CvssEvidenceBasis {
    StaticWitness,
    PolicyAssertion,
    EnvironmentProfile,
    ThreatFeed,
    AnalystOverride,
}

impl CvssEvidenceBasis {
    #[doc(hidden)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::StaticWitness => "static_witness",
            Self::PolicyAssertion => "policy_assertion",
            Self::EnvironmentProfile => "environment_profile",
            Self::ThreatFeed => "threat_feed",
            Self::AnalystOverride => "analyst_override",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CvssNomenclature {
    B,
    BT,
    BE,
    BTE,
}

impl Serialize for CvssNomenclature {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(match self {
            Self::B => "b",
            Self::BT => "bt",
            Self::BE => "be",
            Self::BTE => "bte",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CvssSeverity {
    None,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CvssVersion {
    V4_0,
}

impl CvssVersion {
    pub const fn wire_label(self) -> &'static str {
        match self {
            Self::V4_0 => "4.0",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CvssSystemScope {
    VulnerableSystem,
    SubsequentSystem,
}

impl CvssSystemScope {
    #[doc(hidden)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::VulnerableSystem => "vulnerable_system",
            Self::SubsequentSystem => "subsequent_system",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CvssEvidenceScope {
    Global,
    System { system: CvssSystemScope },
}

impl CvssEvidenceScope {
    #[doc(hidden)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::System { system } => system.label(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CvssBaseMetric {
    Av,
    Ac,
    At,
    Pr,
    Ui,
    Vc,
    Vi,
    Va,
    Sc,
    Si,
    Sa,
}

impl CvssBaseMetric {
    pub const fn first_label(self) -> &'static str {
        match self {
            Self::Av => "AV",
            Self::Ac => "AC",
            Self::At => "AT",
            Self::Pr => "PR",
            Self::Ui => "UI",
            Self::Vc => "VC",
            Self::Vi => "VI",
            Self::Va => "VA",
            Self::Sc => "SC",
            Self::Si => "SI",
            Self::Sa => "SA",
        }
    }

    pub const fn required_scope(self) -> CvssEvidenceScope {
        match self {
            Self::Av
            | Self::Ac
            | Self::At
            | Self::Pr
            | Self::Ui
            | Self::Vc
            | Self::Vi
            | Self::Va => CvssEvidenceScope::System {
                system: CvssSystemScope::VulnerableSystem,
            },
            Self::Sc | Self::Si | Self::Sa => CvssEvidenceScope::System {
                system: CvssSystemScope::SubsequentSystem,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CvssThreatMetric {
    E,
}

impl CvssThreatMetric {
    pub const fn first_label(self) -> &'static str {
        match self {
            Self::E => "E",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CvssEnvironmentalOrSupplementalMetric {
    Cr,
    Ir,
    Ar,
    Mav,
    Mac,
    Mat,
    Mpr,
    Mui,
    Mvc,
    Mvi,
    Mva,
    Msc,
    Msi,
    Msa,
    S,
    Au,
    R,
    V,
    Re,
    U,
}

impl CvssEnvironmentalOrSupplementalMetric {
    pub const fn first_label(self) -> &'static str {
        match self {
            Self::Cr => "CR",
            Self::Ir => "IR",
            Self::Ar => "AR",
            Self::Mav => "MAV",
            Self::Mac => "MAC",
            Self::Mat => "MAT",
            Self::Mpr => "MPR",
            Self::Mui => "MUI",
            Self::Mvc => "MVC",
            Self::Mvi => "MVI",
            Self::Mva => "MVA",
            Self::Msc => "MSC",
            Self::Msi => "MSI",
            Self::Msa => "MSA",
            Self::S => "S",
            Self::Au => "AU",
            Self::R => "R",
            Self::V => "V",
            Self::Re => "RE",
            Self::U => "U",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CvssMetric {
    Base {
        metric: CvssBaseMetric,
    },
    Threat {
        metric: CvssThreatMetric,
    },
    EnvironmentalOrSupplemental {
        metric: CvssEnvironmentalOrSupplementalMetric,
    },
}

impl CvssMetric {
    pub const fn first_label(self) -> &'static str {
        match self {
            Self::Base { metric } => metric.first_label(),
            Self::Threat { metric } => metric.first_label(),
            Self::EnvironmentalOrSupplemental { metric } => metric.first_label(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CvssMetricValueToken {
    X,
    N,
    A,
    L,
    P,
    H,
    M,
    U,
    S,
    Y,
    I,
    D,
    C,
    Clear,
    Green,
    Amber,
    Red,
}

impl CvssMetricValueToken {
    pub const fn first_label(self) -> &'static str {
        match self {
            Self::X => "X",
            Self::N => "N",
            Self::A => "A",
            Self::L => "L",
            Self::P => "P",
            Self::H => "H",
            Self::M => "M",
            Self::U => "U",
            Self::S => "S",
            Self::Y => "Y",
            Self::I => "I",
            Self::D => "D",
            Self::C => "C",
            Self::Clear => "Clear",
            Self::Green => "Green",
            Self::Amber => "Amber",
            Self::Red => "Red",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CvssMetricValue {
    metric: CvssMetric,
    token: CvssMetricValueToken,
}

impl CvssMetricValue {
    pub fn try_new(
        metric: CvssMetric,
        token: CvssMetricValueToken,
    ) -> Result<Self, InvalidCvssMetricValue> {
        if cvss_token_is_legal(metric, token) {
            Ok(Self { metric, token })
        } else {
            Err(InvalidCvssMetricValue { metric, token })
        }
    }

    pub const fn metric(self) -> CvssMetric {
        self.metric
    }

    pub const fn token(self) -> CvssMetricValueToken {
        self.token
    }

    pub const fn first_label(self) -> &'static str {
        self.token.first_label()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCvssMetricValue {
    pub metric: CvssMetric,
    pub token: CvssMetricValueToken,
}

impl fmt::Display for InvalidCvssMetricValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "CVSS value {:?} is not legal for metric {:?}",
            self.token, self.metric
        )
    }
}

impl std::error::Error for InvalidCvssMetricValue {}

const fn cvss_token_is_legal(metric: CvssMetric, token: CvssMetricValueToken) -> bool {
    use CvssBaseMetric as B;
    use CvssEnvironmentalOrSupplementalMetric as ES;
    use CvssMetric::{Base, EnvironmentalOrSupplemental, Threat};
    use CvssMetricValueToken as T;

    match metric {
        Base { metric: B::Av } => matches!(token, T::N | T::A | T::L | T::P),
        Base { metric: B::Ac } => matches!(token, T::L | T::H),
        Base { metric: B::At } => matches!(token, T::N | T::P),
        Base { metric: B::Pr } => matches!(token, T::N | T::L | T::H),
        Base { metric: B::Ui } => matches!(token, T::N | T::P | T::A),
        Base {
            metric: B::Vc | B::Vi | B::Va | B::Sc | B::Si | B::Sa,
        } => matches!(token, T::H | T::L | T::N),
        Threat { .. } => matches!(token, T::X | T::A | T::P | T::U),
        EnvironmentalOrSupplemental {
            metric: ES::Cr | ES::Ir | ES::Ar,
        } => matches!(token, T::X | T::H | T::M | T::L),
        EnvironmentalOrSupplemental { metric: ES::Mav } => {
            matches!(token, T::X | T::N | T::A | T::L | T::P)
        }
        EnvironmentalOrSupplemental { metric: ES::Mac } => {
            matches!(token, T::X | T::L | T::H)
        }
        EnvironmentalOrSupplemental { metric: ES::Mat } => {
            matches!(token, T::X | T::N | T::P)
        }
        EnvironmentalOrSupplemental { metric: ES::Mpr } => {
            matches!(token, T::X | T::N | T::L | T::H)
        }
        EnvironmentalOrSupplemental { metric: ES::Mui } => {
            matches!(token, T::X | T::N | T::P | T::A)
        }
        EnvironmentalOrSupplemental {
            metric: ES::Mvc | ES::Mvi | ES::Mva | ES::Msc,
        } => matches!(token, T::X | T::H | T::L | T::N),
        EnvironmentalOrSupplemental {
            metric: ES::Msi | ES::Msa,
        } => matches!(token, T::X | T::S | T::H | T::L | T::N),
        EnvironmentalOrSupplemental { metric: ES::S } => {
            matches!(token, T::X | T::N | T::P)
        }
        EnvironmentalOrSupplemental { metric: ES::Au } => {
            matches!(token, T::X | T::N | T::Y)
        }
        EnvironmentalOrSupplemental { metric: ES::R } => {
            matches!(token, T::X | T::A | T::U | T::I)
        }
        EnvironmentalOrSupplemental { metric: ES::V } => {
            matches!(token, T::X | T::D | T::C)
        }
        EnvironmentalOrSupplemental { metric: ES::Re } => {
            matches!(token, T::X | T::L | T::M | T::H)
        }
        EnvironmentalOrSupplemental { metric: ES::U } => {
            matches!(token, T::X | T::Clear | T::Green | T::Amber | T::Red)
        }
    }
}

impl Serialize for CvssVersion {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.wire_label())
    }
}

impl Serialize for CvssBaseMetric {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.first_label())
    }
}

impl RetainedSize for CvssBaseMetric {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
    }
}

impl Serialize for CvssThreatMetric {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.first_label())
    }
}

impl Serialize for CvssEnvironmentalOrSupplementalMetric {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.first_label())
    }
}

impl Serialize for CvssMetric {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.first_label())
    }
}

impl Serialize for CvssMetricValueToken {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.first_label())
    }
}

impl Serialize for CvssMetricValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.first_label())
    }
}

impl Serialize for CvssSystemScope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(match self {
            Self::VulnerableSystem => "vulnerable_system",
            Self::SubsequentSystem => "subsequent_system",
        })
    }
}

impl Serialize for CvssEvidenceScope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Global => {
                let mut state = serializer.serialize_struct("CvssEvidenceScope", 1)?;
                state.serialize_field("type", "global")?;
                state.end()
            }
            Self::System { system } => {
                let mut state = serializer.serialize_struct("CvssEvidenceScope", 2)?;
                state.serialize_field("type", "system")?;
                state.serialize_field("system", system)?;
                state.end()
            }
        }
    }
}

use crate::{
    EvidenceRef, EvidenceReferenceError, MAX_REPORT_PROSE_BYTES, PolicyFindingId, PolicyId,
    PolicyIncompleteReason, SourceScenarioId, TextValidationError, WitnessId,
    ensure_truncation_consistency, normalize_evidence_refs, retain_sorted_evidence_refs,
    retained_extra, retained_size_with_extra, retained_size_with_extras,
    retained_size_with_field_extra, validate_namespaced_identifier, validate_required_text,
};
use brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex;
use chrono::{DateTime, SecondsFormat};
use std::cmp::Ordering;

mod identity;
mod vector;
#[doc(hidden)]
pub use identity::{evidence_set_hash, update_field, variant_id};
#[doc(hidden)]
pub use vector::{
    MetricGroup, ScoredVectors, metric_group, score_metrics, validate_component_values,
    validate_scored_vectors,
};

const MAX_CVSS_ASSUMPTIONS: usize = 64;
const MAX_CVSS_EVIDENCE_RECORDS: usize = 256;
#[doc(hidden)]
pub const MAX_CVSS_OVERLAYS: usize = 256;
const MAX_CVSS_COMPONENTS: usize = 4;
const MAX_CVSS_VARIANTS: usize = 32;
#[doc(hidden)]
pub const MAX_SOURCE_SCENARIOS: usize = 16_384;
#[doc(hidden)]
pub const MAX_WITNESS_REFS: usize = 64;
const MAX_CVSS_VECTOR_BYTES: usize = 4_096;
const MAX_ASSESSED_AT_BYTES: usize = 128;

const SELECTED_VARIANT_RATIONALE: &str =
    "selected highest scored coherent variant; ties use canonical vector then variant id";
const UNSCORED_VARIANT_RATIONALE: &str = "no complete scored variant";

macro_rules! define_digest {
    ($name:ident, $constructor_visibility:vis, $constructor_name:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);

        impl $name {
            /// Wrap a digest produced by the corresponding domain-separated
            /// identity/evidence builder. This shape layer deliberately does
            /// not derive semantic digests itself.
            #[doc(hidden)]
            $constructor_visibility const fn $constructor_name(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_lower_hex(&self.0, formatter)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: Serializer,
            {
                serializer.collect_str(self)
            }
        }

        impl RetainedSize for $name {
            fn retained_size(&self) -> usize {
                std::mem::size_of::<Self>()
            }
        }
    };
}

// Adapter-supplied hashes stay publicly constructible because the projection
// DTOs verify them in `try_normalized` before reduction. Reducer-owned report
// identities deliberately do not expose a public byte-wrapping authority.
define_digest!(CvssEvidenceContentHash, pub, from_bytes);
define_digest!(CvssEvidenceSetHash, pub(crate), from_digest);
define_digest!(VulnerabilityIdentity, pub, from_bytes);
define_digest!(CvssAssessmentVariantId, pub(self), from_bytes);
define_digest!(SourceScenarioSetHash, pub, from_bytes);

impl CvssEvidenceSetHash {
    /// Construct a synthetic digest for backend contract tests.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self::from_digest(bytes)
    }
}

/// One validated CVSS metric fact retained in a report variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CvssMetricEvidence {
    metric: CvssMetric,
    value: CvssMetricValue,
    basis: CvssEvidenceBasis,
    evidence_refs: Vec<EvidenceRef>,
    #[serde(skip)]
    evidence_refs_truncated: bool,
    rationale: String,
    assumptions: Vec<String>,
    assessor_or_tool: String,
    assessed_at: Option<String>,
    system_scope: CvssEvidenceScope,
    content_hash: CvssEvidenceContentHash,
}

impl CvssMetricEvidence {
    /// Construct an already hashed evidence record. The final hash remains
    /// crate-owned: public embeddings create basis-specific overlay inputs,
    /// and the future reducer supplies the semantic content hash here.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn try_new(
        metric: CvssMetric,
        value: CvssMetricValue,
        basis: CvssEvidenceBasis,
        evidence_refs: Vec<EvidenceRef>,
        rationale: String,
        assumptions: Vec<String>,
        assessor_or_tool: String,
        assessed_at: Option<String>,
        system_scope: CvssEvidenceScope,
        content_hash: CvssEvidenceContentHash,
    ) -> Result<Self, CvssValidationError> {
        Self::try_new_retained(
            metric,
            value,
            basis,
            evidence_refs,
            false,
            rationale,
            assumptions,
            assessor_or_tool,
            assessed_at,
            system_scope,
            content_hash,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn try_new_retained(
        metric: CvssMetric,
        value: CvssMetricValue,
        basis: CvssEvidenceBasis,
        mut evidence_refs: Vec<EvidenceRef>,
        evidence_refs_truncated: bool,
        rationale: String,
        mut assumptions: Vec<String>,
        assessor_or_tool: String,
        mut assessed_at: Option<String>,
        system_scope: CvssEvidenceScope,
        content_hash: CvssEvidenceContentHash,
    ) -> Result<Self, CvssValidationError> {
        if value.metric() != metric {
            return Err(CvssValidationError::MetricValueMismatch {
                metric,
                value_metric: value.metric(),
            });
        }
        if !basis_allows_metric(basis, metric) {
            return Err(CvssValidationError::BasisMetricMismatch { basis, metric });
        }
        let expected_scope = required_scope(metric);
        if system_scope != expected_scope {
            return Err(CvssValidationError::ScopeMetricMismatch {
                metric,
                expected: expected_scope,
                actual: system_scope,
            });
        }
        normalize_evidence_refs(&mut evidence_refs, !evidence_refs_truncated)
            .map_err(CvssValidationError::EvidenceReferences)?;
        validate_required_text(&rationale, MAX_REPORT_PROSE_BYTES)
            .map_err(|reason| CvssValidationError::InvalidRationale { reason })?;
        normalize_assumptions(&mut assumptions)?;
        validate_required_text(&assessor_or_tool, MAX_REPORT_PROSE_BYTES)
            .map_err(|reason| CvssValidationError::InvalidAssessorOrTool { reason })?;
        if let Some(value) = &mut assessed_at {
            validate_required_text(value, MAX_ASSESSED_AT_BYTES)
                .map_err(|reason| CvssValidationError::InvalidAssessedAt { reason })?;
            let parsed = DateTime::parse_from_rfc3339(value)
                .map_err(|_| CvssValidationError::AssessedAtNotRfc3339)?;
            *value = parsed.to_utc().to_rfc3339_opts(SecondsFormat::AutoSi, true);
        }
        Ok(Self {
            metric,
            value,
            basis,
            evidence_refs,
            evidence_refs_truncated,
            rationale,
            assumptions,
            assessor_or_tool,
            assessed_at,
            system_scope,
            content_hash,
        })
    }

    pub const fn metric(&self) -> CvssMetric {
        self.metric
    }

    pub const fn value(&self) -> CvssMetricValue {
        self.value
    }

    pub const fn basis(&self) -> CvssEvidenceBasis {
        self.basis
    }

    #[doc(hidden)]
    pub const fn evidence_refs_truncated(&self) -> bool {
        self.evidence_refs_truncated
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }

    #[doc(hidden)]
    pub fn retain_evidence_refs(&mut self, retained: &[EvidenceRef]) {
        self.evidence_refs_truncated |=
            retain_sorted_evidence_refs(&mut self.evidence_refs, retained);
    }

    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    pub fn assumptions(&self) -> &[String] {
        &self.assumptions
    }

    pub fn assessor_or_tool(&self) -> &str {
        &self.assessor_or_tool
    }

    pub fn assessed_at(&self) -> Option<&str> {
        self.assessed_at.as_deref()
    }

    pub const fn system_scope(&self) -> CvssEvidenceScope {
        self.system_scope
    }

    pub const fn content_hash(&self) -> CvssEvidenceContentHash {
        self.content_hash
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), CvssValidationError> {
        Self::try_new_retained(
            self.metric,
            self.value,
            self.basis,
            self.evidence_refs.clone(),
            self.evidence_refs_truncated,
            self.rationale.clone(),
            self.assumptions.clone(),
            self.assessor_or_tool.clone(),
            self.assessed_at.clone(),
            self.system_scope,
            self.content_hash,
        )
        .and_then(|normalized| {
            ensure_canonical(self, normalized, CvssValidationError::NonCanonicalEvidence)
        })
    }

    #[doc(hidden)]
    pub fn canonical_cmp(left: &Self, right: &Self) -> Ordering {
        metric_rank(left.metric)
            .cmp(&metric_rank(right.metric))
            .then_with(|| left.value.first_label().cmp(right.value.first_label()))
            .then_with(|| left.basis.cmp(&right.basis))
            .then_with(|| left.content_hash.cmp(&right.content_hash))
    }
}

impl RetainedSize for CvssMetricEvidence {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.evidence_refs),
                retained_extra(&self.rationale),
                retained_extra(&self.assumptions),
                retained_extra(&self.assessor_or_tool),
                retained_extra(&self.assessed_at),
            ],
        )
    }
}

/// Why a coherent CVSS variant could not be scored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CvssUnscoredReason {
    MissingBaseEvidence,
    ConflictingMetricEvidence {
        metric: CvssMetric,
        evidence_set_hash: CvssEvidenceSetHash,
        evidence_refs: Vec<EvidenceRef>,
        evidence_refs_truncated: bool,
        omitted_evidence_refs_lower_bound: u64,
    },
    IncoherentScenario {
        scenario_set_hash: SourceScenarioSetHash,
        scenario_ids: Vec<SourceScenarioId>,
        scenario_ids_truncated: bool,
        omitted_scenario_ids_lower_bound: u64,
        rationale: String,
    },
    RunIncomplete {
        reason: PolicyIncompleteReason,
    },
}

impl CvssUnscoredReason {
    #[doc(hidden)]
    pub fn conflicting_metric_evidence(
        metric: CvssMetric,
        evidence_set_hash: CvssEvidenceSetHash,
        mut evidence_refs: Vec<EvidenceRef>,
        evidence_refs_truncated: bool,
        omitted_evidence_refs_lower_bound: u64,
    ) -> Result<Self, CvssValidationError> {
        normalize_evidence_refs(&mut evidence_refs, !evidence_refs_truncated)
            .map_err(CvssValidationError::EvidenceReferences)?;
        validate_truncation(
            "conflicting_metric_evidence.evidence_refs",
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
        )?;
        Ok(Self::ConflictingMetricEvidence {
            metric,
            evidence_set_hash,
            evidence_refs,
            evidence_refs_truncated,
            omitted_evidence_refs_lower_bound,
        })
    }

    #[doc(hidden)]
    pub fn incoherent_scenario(
        scenario_set_hash: SourceScenarioSetHash,
        mut scenario_ids: Vec<SourceScenarioId>,
        scenario_ids_truncated: bool,
        omitted_scenario_ids_lower_bound: u64,
        rationale: String,
    ) -> Result<Self, CvssValidationError> {
        normalize_scenario_ids(&mut scenario_ids, true)?;
        validate_truncation(
            "incoherent_scenario.scenario_ids",
            scenario_ids_truncated,
            omitted_scenario_ids_lower_bound,
        )?;
        validate_required_text(&rationale, MAX_REPORT_PROSE_BYTES)
            .map_err(|reason| CvssValidationError::InvalidRationale { reason })?;
        Ok(Self::IncoherentScenario {
            scenario_set_hash,
            scenario_ids,
            scenario_ids_truncated,
            omitted_scenario_ids_lower_bound,
            rationale,
        })
    }

    fn normalize(self) -> Result<Self, CvssValidationError> {
        match self {
            Self::MissingBaseEvidence => Ok(Self::MissingBaseEvidence),
            Self::ConflictingMetricEvidence {
                metric,
                evidence_set_hash,
                evidence_refs,
                evidence_refs_truncated,
                omitted_evidence_refs_lower_bound,
            } => Self::conflicting_metric_evidence(
                metric,
                evidence_set_hash,
                evidence_refs,
                evidence_refs_truncated,
                omitted_evidence_refs_lower_bound,
            ),
            Self::IncoherentScenario {
                scenario_set_hash,
                scenario_ids,
                scenario_ids_truncated,
                omitted_scenario_ids_lower_bound,
                rationale,
            } => Self::incoherent_scenario(
                scenario_set_hash,
                scenario_ids,
                scenario_ids_truncated,
                omitted_scenario_ids_lower_bound,
                rationale,
            ),
            Self::RunIncomplete { reason } => Ok(Self::RunIncomplete { reason }),
        }
    }

    fn canonical_cmp(left: &Self, right: &Self) -> Ordering {
        unscored_reason_key(left).cmp(&unscored_reason_key(right))
    }
}

impl RetainedSize for CvssUnscoredReason {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(match self {
            Self::MissingBaseEvidence | Self::RunIncomplete { .. } => 0,
            Self::ConflictingMetricEvidence { evidence_refs, .. } => retained_extra(evidence_refs),
            Self::IncoherentScenario {
                scenario_ids,
                rationale,
                ..
            } => retained_extra(scenario_ids).saturating_add(retained_extra(rationale)),
        })
    }
}

/// One independently scored CVSS component.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CvssComponentResult {
    nomenclature: CvssNomenclature,
    vector: String,
    score: f64,
    severity: CvssSeverity,
}

impl CvssComponentResult {
    #[doc(hidden)]
    pub fn try_new(
        nomenclature: CvssNomenclature,
        vector: String,
        score: f64,
        severity: CvssSeverity,
    ) -> Result<Self, CvssValidationError> {
        vector::validate_component_values(nomenclature, &vector, score, severity)?;
        Ok(Self {
            nomenclature,
            vector,
            score,
            severity,
        })
    }

    pub const fn nomenclature(&self) -> CvssNomenclature {
        self.nomenclature
    }

    pub fn vector(&self) -> &str {
        &self.vector
    }

    pub const fn score(&self) -> f64 {
        self.score
    }

    pub const fn severity(&self) -> CvssSeverity {
        self.severity
    }
}

impl RetainedSize for CvssComponentResult {
    fn retained_size(&self) -> usize {
        retained_size_with_field_extra(self, &self.vector)
    }
}

/// Canonical provenance shared by scored and unscored assessments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CvssAssessmentProvenance {
    reducer: String,
    evidence_refs: Vec<EvidenceRef>,
    overlay_scopes: Vec<PolicyOverlayScope>,
    content_hashes: Vec<CvssEvidenceContentHash>,
}

impl CvssAssessmentProvenance {
    #[doc(hidden)]
    pub fn try_new(
        reducer: String,
        mut evidence_refs: Vec<EvidenceRef>,
        mut overlay_scopes: Vec<PolicyOverlayScope>,
        mut content_hashes: Vec<CvssEvidenceContentHash>,
    ) -> Result<Self, CvssValidationError> {
        validate_namespaced_identifier(&reducer)
            .map_err(|reason| CvssValidationError::InvalidReducer { reason })?;
        normalize_evidence_refs(&mut evidence_refs, false)
            .map_err(CvssValidationError::EvidenceReferences)?;
        overlay_scopes.sort();
        overlay_scopes.dedup();
        if overlay_scopes.len() > MAX_CVSS_OVERLAYS {
            return Err(CvssValidationError::TooManyItems {
                field: "cvss_provenance.overlay_scopes",
                max: MAX_CVSS_OVERLAYS,
            });
        }
        content_hashes.sort();
        content_hashes.dedup();
        if content_hashes.len() > MAX_CVSS_EVIDENCE_RECORDS {
            return Err(CvssValidationError::TooManyItems {
                field: "cvss_provenance.content_hashes",
                max: MAX_CVSS_EVIDENCE_RECORDS,
            });
        }
        Ok(Self {
            reducer,
            evidence_refs,
            overlay_scopes,
            content_hashes,
        })
    }

    pub fn reducer(&self) -> &str {
        &self.reducer
    }

    pub fn evidence_refs(&self) -> &[EvidenceRef] {
        &self.evidence_refs
    }

    pub fn overlay_scopes(&self) -> &[PolicyOverlayScope] {
        &self.overlay_scopes
    }

    pub fn content_hashes(&self) -> &[CvssEvidenceContentHash] {
        &self.content_hashes
    }
}

impl RetainedSize for CvssAssessmentProvenance {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.reducer),
                retained_extra(&self.evidence_refs),
                retained_extra(&self.overlay_scopes),
                retained_extra(&self.content_hashes),
            ],
        )
    }
}

/// One normalized coherent set of CVSS variants.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CvssAssessmentSet {
    variants: Vec<CvssAssessmentVariant>,
    selected_for_display: Option<CvssAssessmentVariantId>,
    selection_rationale: Option<String>,
}

impl CvssAssessmentSet {
    /// Consume the set to rebuild bounded report projections.
    #[doc(hidden)]
    pub fn into_variants(self) -> Vec<CvssAssessmentVariant> {
        self.variants
    }

    #[doc(hidden)]
    pub fn omit_optional_detail(&mut self) -> bool {
        let mut changed = false;
        for variant in &mut self.variants {
            changed |= !variant.witness_refs.is_empty() || !variant.source_scenarios.is_empty();
            variant.witness_refs_truncated |= !variant.witness_refs.is_empty();
            variant.witness_refs = Vec::new();
            if !variant.source_scenarios.is_empty() {
                variant.source_scenarios_truncated = true;
                variant.omitted_source_scenarios_lower_bound = variant
                    .omitted_source_scenarios_lower_bound
                    .saturating_add(variant.source_scenarios.len() as u64);
                variant.source_scenarios = Vec::new();
            }
        }
        changed
    }

    #[doc(hidden)]
    pub fn try_new(
        mut variants: Vec<CvssAssessmentVariant>,
        selected_for_display: Option<CvssAssessmentVariantId>,
    ) -> Result<Self, CvssValidationError> {
        if variants.is_empty() {
            return Err(CvssValidationError::EmptyVariants);
        }
        if variants.len() > MAX_CVSS_VARIANTS {
            return Err(CvssValidationError::TooManyItems {
                field: "cvss.variants",
                max: MAX_CVSS_VARIANTS,
            });
        }
        for variant in &variants {
            variant.validate()?;
        }
        variants.sort_by_key(|variant| variant.id);
        if variants.windows(2).any(|pair| pair[0].id == pair[1].id) {
            return Err(CvssValidationError::DuplicateVariantId);
        }

        let has_scored = variants
            .iter()
            .any(|variant| matches!(variant.assessment, CvssAssessment::Scored { .. }));
        let expected_selection = deterministic_display_selection(&variants);
        if selected_for_display != expected_selection {
            return Err(CvssValidationError::IncorrectSelection);
        }
        let selection_rationale = if has_scored {
            let selected = selected_for_display.ok_or(CvssValidationError::MissingSelection)?;
            let selected_variant = variants
                .iter()
                .find(|variant| variant.id == selected)
                .ok_or(CvssValidationError::DanglingSelection)?;
            if !matches!(selected_variant.assessment, CvssAssessment::Scored { .. }) {
                return Err(CvssValidationError::SelectedVariantIsUnscored);
            }
            Some(SELECTED_VARIANT_RATIONALE.to_string())
        } else {
            if selected_for_display.is_some() {
                return Err(CvssValidationError::UnexpectedUnscoredSelection);
            }
            Some(UNSCORED_VARIANT_RATIONALE.to_string())
        };

        Ok(Self {
            variants,
            selected_for_display,
            selection_rationale,
        })
    }

    pub fn variants(&self) -> &[CvssAssessmentVariant] {
        &self.variants
    }

    pub const fn selected_for_display(&self) -> Option<CvssAssessmentVariantId> {
        self.selected_for_display
    }

    pub fn selection_rationale(&self) -> Option<&str> {
        self.selection_rationale.as_deref()
    }

    /// Severity of the deterministic scored display winner. All-unscored
    /// assessment sets deliberately return `None` so policy severity can use
    /// its authored fallback without treating missing evidence as a score.
    #[doc(hidden)]
    pub fn selected_severity(&self) -> Option<CvssSeverity> {
        let selected = self.selected_for_display?;
        let variant = self
            .variants
            .iter()
            .find(|variant| variant.id == selected)?;
        let CvssAssessment::Scored {
            nomenclature,
            components,
            ..
        } = &variant.assessment
        else {
            return None;
        };
        components
            .iter()
            .find(|component| component.nomenclature == *nomenclature)
            .map(|component| component.severity)
    }

    #[doc(hidden)]
    pub fn append_evidence_refs<'a>(&'a self, output: &mut Vec<&'a EvidenceRef>) {
        for variant in &self.variants {
            variant.assessment.append_evidence_refs(output);
        }
    }

    #[doc(hidden)]
    pub fn append_witness_refs<'a>(&'a self, output: &mut Vec<&'a WitnessId>) {
        for variant in &self.variants {
            output.extend(variant.witness_refs.iter());
        }
    }

    #[doc(hidden)]
    pub fn has_truncated_witness_refs(&self) -> bool {
        self.variants
            .iter()
            .any(|variant| variant.witness_refs_truncated)
    }

    #[doc(hidden)]
    pub fn has_truncated_source_scenarios(&self) -> bool {
        self.variants
            .iter()
            .any(|variant| variant.source_scenarios_truncated)
    }

    #[doc(hidden)]
    pub fn evidence_record_count(&self) -> usize {
        self.variants.iter().fold(0_usize, |total, variant| {
            total.saturating_add(variant.assessment.evidence_record_count())
        })
    }
}

impl RetainedSize for CvssAssessmentSet {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.variants),
                retained_extra(&self.selection_rationale),
            ],
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CvssAssessmentVariant {
    id: CvssAssessmentVariantId,
    vulnerability_identity: VulnerabilityIdentity,
    source_scenarios: Vec<SourceScenarioId>,
    source_scenarios_truncated: bool,
    omitted_source_scenarios_lower_bound: u64,
    source_scenario_set_hash: SourceScenarioSetHash,
    witness_refs: Vec<WitnessId>,
    witness_refs_truncated: bool,
    assessment: CvssAssessment,
}

impl CvssAssessmentVariant {
    /// Consume the variant to rebuild its bounded display provenance.
    #[doc(hidden)]
    pub fn into_parts(
        self,
    ) -> (
        CvssAssessmentVariantId,
        VulnerabilityIdentity,
        Vec<SourceScenarioId>,
        bool,
        u64,
        SourceScenarioSetHash,
        Vec<WitnessId>,
        bool,
        CvssAssessment,
    ) {
        (
            self.id,
            self.vulnerability_identity,
            self.source_scenarios,
            self.source_scenarios_truncated,
            self.omitted_source_scenarios_lower_bound,
            self.source_scenario_set_hash,
            self.witness_refs,
            self.witness_refs_truncated,
            self.assessment,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub fn try_new(
        vulnerability_identity: VulnerabilityIdentity,
        mut source_scenarios: Vec<SourceScenarioId>,
        source_scenarios_truncated: bool,
        omitted_source_scenarios_lower_bound: u64,
        source_scenario_set_hash: SourceScenarioSetHash,
        mut witness_refs: Vec<WitnessId>,
        witness_refs_truncated: bool,
        assessment: CvssAssessment,
    ) -> Result<Self, CvssValidationError> {
        normalize_scenario_ids(&mut source_scenarios, false)?;
        validate_truncation(
            "cvss_variant.source_scenarios",
            source_scenarios_truncated,
            omitted_source_scenarios_lower_bound,
        )?;
        if witness_refs.len() > MAX_WITNESS_REFS {
            return Err(CvssValidationError::TooManyItems {
                field: "cvss_variant.witness_refs",
                max: MAX_WITNESS_REFS,
            });
        }
        witness_refs.sort();
        witness_refs.dedup();
        assessment.validate()?;
        let id = identity::variant_id(
            vulnerability_identity,
            source_scenario_set_hash,
            &assessment,
        );
        Ok(Self {
            id,
            vulnerability_identity,
            source_scenarios,
            source_scenarios_truncated,
            omitted_source_scenarios_lower_bound,
            source_scenario_set_hash,
            witness_refs,
            witness_refs_truncated,
            assessment,
        })
    }

    pub const fn id(&self) -> CvssAssessmentVariantId {
        self.id
    }

    pub const fn vulnerability_identity(&self) -> VulnerabilityIdentity {
        self.vulnerability_identity
    }

    pub fn source_scenarios(&self) -> &[SourceScenarioId] {
        &self.source_scenarios
    }

    pub const fn source_scenarios_truncated(&self) -> bool {
        self.source_scenarios_truncated
    }

    pub const fn omitted_source_scenarios_lower_bound(&self) -> u64 {
        self.omitted_source_scenarios_lower_bound
    }

    pub const fn source_scenario_set_hash(&self) -> SourceScenarioSetHash {
        self.source_scenario_set_hash
    }

    pub fn witness_refs(&self) -> &[WitnessId] {
        &self.witness_refs
    }

    pub const fn witness_refs_truncated(&self) -> bool {
        self.witness_refs_truncated
    }

    pub const fn assessment(&self) -> &CvssAssessment {
        &self.assessment
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), CvssValidationError> {
        Self::try_new(
            self.vulnerability_identity,
            self.source_scenarios.clone(),
            self.source_scenarios_truncated,
            self.omitted_source_scenarios_lower_bound,
            self.source_scenario_set_hash,
            self.witness_refs.clone(),
            self.witness_refs_truncated,
            self.assessment.clone(),
        )
        .and_then(|normalized| {
            ensure_canonical(self, normalized, CvssValidationError::NonCanonicalVariant)
        })
    }
}

impl RetainedSize for CvssAssessmentVariant {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(
            self,
            [
                retained_extra(&self.source_scenarios),
                retained_extra(&self.witness_refs),
                retained_extra(&self.assessment),
            ],
        )
    }
}

/// A complete or explicitly unscored CVSS assessment.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CvssAssessment {
    #[non_exhaustive]
    Scored {
        version: CvssVersion,
        nomenclature: CvssNomenclature,
        vector: String,
        components: Vec<CvssComponentResult>,
        metrics: Vec<CvssMetricEvidence>,
        provenance: CvssAssessmentProvenance,
    },
    #[non_exhaustive]
    Unscored {
        version: CvssVersion,
        established: Vec<CvssMetricEvidence>,
        missing_base_metrics: Vec<CvssBaseMetric>,
        reasons: Vec<CvssUnscoredReason>,
        provenance: CvssAssessmentProvenance,
    },
}

impl CvssAssessment {
    /// Accept a score only from the future crate-owned RustSec reducer. This
    /// shape checkpoint validates structural coherence but never treats a
    /// caller-supplied numeric value as an assessment.
    #[doc(hidden)]
    pub fn scored(
        version: CvssVersion,
        nomenclature: CvssNomenclature,
        vector: String,
        mut components: Vec<CvssComponentResult>,
        mut metrics: Vec<CvssMetricEvidence>,
        provenance: CvssAssessmentProvenance,
    ) -> Result<Self, CvssValidationError> {
        validate_cvss_vector(&vector)?;
        if components.is_empty() || components.len() > MAX_CVSS_COMPONENTS {
            return Err(CvssValidationError::InvalidComponentCount {
                max: MAX_CVSS_COMPONENTS,
            });
        }
        components.sort_by_key(|component| component.nomenclature);
        if components
            .windows(2)
            .any(|pair| pair[0].nomenclature == pair[1].nomenclature)
        {
            return Err(CvssValidationError::DuplicateComponent);
        }
        if !components
            .iter()
            .any(|component| component.nomenclature == CvssNomenclature::B)
        {
            return Err(CvssValidationError::MissingBaseComponent);
        }
        if !components
            .iter()
            .any(|component| component.nomenclature == nomenclature)
        {
            return Err(CvssValidationError::MissingNamedComponent { nomenclature });
        }
        for component in &components {
            let normalized = CvssComponentResult::try_new(
                component.nomenclature,
                component.vector.clone(),
                component.score,
                component.severity,
            )?;
            if normalized != *component {
                return Err(CvssValidationError::NonCanonicalAssessment);
            }
        }
        normalize_metric_evidence(&mut metrics, true)?;
        if !all_base_metrics_established(&metrics) {
            return Err(CvssValidationError::IncompleteScoredBaseMetrics);
        }
        let expected_nomenclature =
            vector::validate_scored_vectors(&vector, &components, &metrics)?;
        if nomenclature != expected_nomenclature {
            return Err(CvssValidationError::MissingNamedComponent { nomenclature });
        }
        Ok(Self::Scored {
            version,
            nomenclature,
            vector,
            components,
            metrics,
            provenance,
        })
    }

    #[doc(hidden)]
    pub fn unscored(
        version: CvssVersion,
        mut established: Vec<CvssMetricEvidence>,
        mut missing_base_metrics: Vec<CvssBaseMetric>,
        reasons: Vec<CvssUnscoredReason>,
        provenance: CvssAssessmentProvenance,
    ) -> Result<Self, CvssValidationError> {
        normalize_metric_evidence(&mut established, false)?;
        missing_base_metrics
            .sort_by_key(|metric| metric_rank(CvssMetric::Base { metric: *metric }));
        missing_base_metrics.dedup();
        let mut normalized_reasons = Vec::with_capacity(reasons.len());
        for reason in reasons {
            normalized_reasons.push(reason.normalize()?);
        }
        normalized_reasons.sort_by(CvssUnscoredReason::canonical_cmp);
        normalized_reasons.dedup();
        if normalized_reasons.is_empty() {
            return Err(CvssValidationError::EmptyUnscoredReasons);
        }
        let has_missing_reason = normalized_reasons
            .iter()
            .any(|reason| matches!(reason, CvssUnscoredReason::MissingBaseEvidence));
        if has_missing_reason == missing_base_metrics.is_empty() {
            return Err(CvssValidationError::MissingBaseReasonMismatch);
        }
        Ok(Self::Unscored {
            version,
            established,
            missing_base_metrics,
            reasons: normalized_reasons,
            provenance,
        })
    }

    pub const fn is_scored(&self) -> bool {
        matches!(self, Self::Scored { .. })
    }

    fn metric_evidence(&self) -> impl Iterator<Item = &CvssMetricEvidence> {
        let values = match self {
            Self::Scored { metrics, .. } => metrics,
            Self::Unscored { established, .. } => established,
        };
        values.iter()
    }

    #[doc(hidden)]
    pub fn append_evidence_refs<'a>(&'a self, output: &mut Vec<&'a EvidenceRef>) {
        match self {
            Self::Scored {
                metrics,
                provenance,
                ..
            } => {
                for metric in metrics {
                    output.extend(metric.evidence_refs.iter());
                }
                output.extend(provenance.evidence_refs.iter());
            }
            Self::Unscored {
                established,
                reasons,
                provenance,
                ..
            } => {
                for metric in established {
                    output.extend(metric.evidence_refs.iter());
                }
                for reason in reasons {
                    if let CvssUnscoredReason::ConflictingMetricEvidence { evidence_refs, .. } =
                        reason
                    {
                        output.extend(evidence_refs.iter());
                    }
                }
                output.extend(provenance.evidence_refs.iter());
            }
        }
    }

    fn evidence_record_count(&self) -> usize {
        match self {
            Self::Scored { metrics, .. } => metrics.len(),
            Self::Unscored {
                established,
                reasons,
                ..
            } => established.len().saturating_add(
                reasons
                    .iter()
                    .filter(|reason| {
                        matches!(reason, CvssUnscoredReason::ConflictingMetricEvidence { .. })
                    })
                    .count(),
            ),
        }
    }

    fn validate(&self) -> Result<(), CvssValidationError> {
        let normalized = match self {
            Self::Scored {
                version,
                nomenclature,
                vector,
                components,
                metrics,
                provenance,
            } => Self::scored(
                *version,
                *nomenclature,
                vector.clone(),
                components.clone(),
                metrics.clone(),
                provenance.clone(),
            )?,
            Self::Unscored {
                version,
                established,
                missing_base_metrics,
                reasons,
                provenance,
            } => Self::unscored(
                *version,
                established.clone(),
                missing_base_metrics.clone(),
                reasons.clone(),
                provenance.clone(),
            )?,
        };
        ensure_canonical(
            self,
            normalized,
            CvssValidationError::NonCanonicalAssessment,
        )
    }
}

impl RetainedSize for CvssAssessment {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Scored {
                    vector,
                    components,
                    metrics,
                    provenance,
                    ..
                } => retained_extra(vector)
                    .saturating_add(retained_extra(components))
                    .saturating_add(retained_extra(metrics))
                    .saturating_add(retained_extra(provenance)),
                Self::Unscored {
                    established,
                    missing_base_metrics,
                    reasons,
                    provenance,
                    ..
                } => retained_extra(established)
                    .saturating_add(retained_extra(missing_base_metrics))
                    .saturating_add(retained_extra(reasons))
                    .saturating_add(retained_extra(provenance)),
            },
        )
    }
}

/// Scope used by CVSS and organizational-risk evaluation overlays.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyOverlayScope {
    AllFindings,
    Policy {
        policy_id: PolicyId,
    },
    Finding {
        finding_id: PolicyFindingId,
    },
    SourceScenario {
        scenario_id: SourceScenarioId,
    },
    FindingScenario {
        finding: PolicyFindingId,
        scenario: SourceScenarioId,
    },
}

impl PolicyOverlayScope {
    #[doc(hidden)]
    pub fn applies_to(
        &self,
        policy_id: &PolicyId,
        finding_id: &PolicyFindingId,
        source_scenarios: &[SourceScenarioId],
    ) -> bool {
        match self {
            Self::AllFindings => true,
            Self::Policy {
                policy_id: expected,
            } => expected == policy_id,
            Self::Finding {
                finding_id: expected,
            } => expected == finding_id,
            Self::SourceScenario { scenario_id } => source_scenarios.contains(scenario_id),
            Self::FindingScenario { finding, scenario } => {
                finding == finding_id && source_scenarios.contains(scenario)
            }
        }
    }

    #[doc(hidden)]
    pub fn strictly_refines(&self, broader: &Self) -> bool {
        use PolicyOverlayScope as Scope;
        match (self, broader) {
            (Scope::Policy { .. }, Scope::AllFindings) => true,
            (
                Scope::Finding { .. } | Scope::SourceScenario { .. },
                Scope::AllFindings | Scope::Policy { .. },
            ) => true,
            (
                Scope::FindingScenario {
                    finding: left_finding,
                    ..
                },
                Scope::Finding {
                    finding_id: right_finding,
                },
            ) => left_finding == right_finding,
            (
                Scope::FindingScenario {
                    scenario: left_scenario,
                    ..
                },
                Scope::SourceScenario {
                    scenario_id: right_scenario,
                },
            ) => left_scenario == right_scenario,
            (Scope::FindingScenario { .. }, Scope::AllFindings | Scope::Policy { .. }) => true,
            _ => false,
        }
    }
}

impl Serialize for PolicyOverlayScope {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::AllFindings => {
                let mut state = serializer.serialize_struct("PolicyOverlayScope", 1)?;
                state.serialize_field("type", "all_findings")?;
                state.end()
            }
            Self::Policy { policy_id } => {
                let mut state = serializer.serialize_struct("PolicyOverlayScope", 2)?;
                state.serialize_field("type", "policy")?;
                state.serialize_field("policy_id", policy_id.as_str())?;
                state.end()
            }
            Self::Finding { finding_id } => {
                let mut state = serializer.serialize_struct("PolicyOverlayScope", 2)?;
                state.serialize_field("type", "finding")?;
                state.serialize_field("finding_id", finding_id)?;
                state.end()
            }
            Self::SourceScenario { scenario_id } => {
                let mut state = serializer.serialize_struct("PolicyOverlayScope", 2)?;
                state.serialize_field("type", "source_scenario")?;
                state.serialize_field("scenario_id", scenario_id)?;
                state.end()
            }
            Self::FindingScenario { finding, scenario } => {
                let mut state = serializer.serialize_struct("PolicyOverlayScope", 3)?;
                state.serialize_field("type", "finding_scenario")?;
                state.serialize_field("finding", finding)?;
                state.serialize_field("scenario", scenario)?;
                state.end()
            }
        }
    }
}

impl RetainedSize for PolicyOverlayScope {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(match self {
            Self::AllFindings | Self::Finding { .. } => 0,
            Self::Policy { policy_id } => policy_id.as_str().len(),
            Self::SourceScenario { scenario_id } => retained_extra(scenario_id),
            Self::FindingScenario { scenario, .. } => retained_extra(scenario),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum CvssValidationError {
    MetricValueMismatch {
        metric: CvssMetric,
        value_metric: CvssMetric,
    },
    BasisMetricMismatch {
        basis: CvssEvidenceBasis,
        metric: CvssMetric,
    },
    ScopeMetricMismatch {
        metric: CvssMetric,
        expected: CvssEvidenceScope,
        actual: CvssEvidenceScope,
    },
    EvidenceReferences(EvidenceReferenceError),
    InvalidRationale {
        reason: TextValidationError,
    },
    InvalidAssumption {
        index: usize,
        reason: TextValidationError,
    },
    TooManyAssumptions {
        max: usize,
    },
    InvalidAssessorOrTool {
        reason: TextValidationError,
    },
    InvalidAssessedAt {
        reason: TextValidationError,
    },
    AssessedAtNotRfc3339,
    InvalidReducer {
        reason: TextValidationError,
    },
    InvalidVector,
    InvalidScore,
    ScoreSeverityMismatch {
        score: f64,
        severity: CvssSeverity,
    },
    TooManyItems {
        field: &'static str,
        max: usize,
    },
    EmptyScenarioIds,
    InvalidTruncation {
        field: &'static str,
    },
    NonCanonicalEvidence,
    ConflictingEvidenceContentHash,
    InvalidComponentCount {
        max: usize,
    },
    DuplicateComponent,
    MissingBaseComponent,
    MissingNamedComponent {
        nomenclature: CvssNomenclature,
    },
    IncompleteScoredBaseMetrics,
    EmptyUnscoredReasons,
    MissingBaseReasonMismatch,
    NonCanonicalAssessment,
    NonCanonicalVariant,
    EmptyVariants,
    DuplicateVariantId,
    MissingSelection,
    DanglingSelection,
    SelectedVariantIsUnscored,
    UnexpectedUnscoredSelection,
    IncorrectSelection,
}

impl fmt::Display for CvssValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MetricValueMismatch {
                metric,
                value_metric,
            } => write!(
                formatter,
                "CVSS value for {} cannot establish {}",
                value_metric.first_label(),
                metric.first_label()
            ),
            Self::BasisMetricMismatch { basis, metric } => write!(
                formatter,
                "CVSS basis {basis:?} cannot establish {}",
                metric.first_label()
            ),
            Self::ScopeMetricMismatch {
                metric,
                expected,
                actual,
            } => write!(
                formatter,
                "CVSS metric {} requires scope {expected:?}, found {actual:?}",
                metric.first_label()
            ),
            Self::EvidenceReferences(error) => error.fmt(formatter),
            Self::InvalidRationale { reason } => write!(formatter, "invalid rationale: {reason}"),
            Self::InvalidAssumption { index, reason } => {
                write!(formatter, "invalid assumption {index}: {reason}")
            }
            Self::TooManyAssumptions { max } => {
                write!(formatter, "CVSS evidence accepts at most {max} assumptions")
            }
            Self::InvalidAssessorOrTool { reason } => {
                write!(formatter, "invalid assessor or tool: {reason}")
            }
            Self::InvalidAssessedAt { reason } => {
                write!(formatter, "invalid assessment time: {reason}")
            }
            Self::AssessedAtNotRfc3339 => formatter.write_str("assessment time must be RFC 3339"),
            Self::InvalidReducer { reason } => write!(formatter, "invalid reducer: {reason}"),
            Self::InvalidVector => formatter.write_str("invalid canonical CVSS v4 vector"),
            Self::InvalidScore => formatter.write_str(
                "CVSS score must be finite, 0.0 through 10.0, and use one decimal place",
            ),
            Self::ScoreSeverityMismatch { score, severity } => write!(
                formatter,
                "CVSS score {score:.1} is inconsistent with severity {severity:?}"
            ),
            Self::TooManyItems { field, max } => {
                write!(formatter, "{field} accepts at most {max} items")
            }
            Self::EmptyScenarioIds => {
                formatter.write_str("at least one source scenario is required")
            }
            Self::InvalidTruncation { field } => write!(
                formatter,
                "{field} truncation flag and omitted lower bound are inconsistent"
            ),
            Self::NonCanonicalEvidence => {
                formatter.write_str("CVSS metric evidence is not canonically normalized")
            }
            Self::ConflictingEvidenceContentHash => formatter
                .write_str("one CVSS evidence content hash cannot identify different records"),
            Self::InvalidComponentCount { max } => write!(
                formatter,
                "scored CVSS assessment requires one through {max} components"
            ),
            Self::DuplicateComponent => {
                formatter.write_str("CVSS components must have unique nomenclatures")
            }
            Self::MissingBaseComponent => {
                formatter.write_str("every scored CVSS assessment requires a base component")
            }
            Self::MissingNamedComponent { nomenclature } => write!(
                formatter,
                "scored CVSS assessment has no {nomenclature:?} component"
            ),
            Self::IncompleteScoredBaseMetrics => {
                formatter.write_str("scored CVSS assessment requires all eleven base metrics")
            }
            Self::EmptyUnscoredReasons => {
                formatter.write_str("unscored CVSS assessment requires at least one typed reason")
            }
            Self::MissingBaseReasonMismatch => {
                formatter.write_str("missing-base metrics and missing-base reason must agree")
            }
            Self::NonCanonicalAssessment => {
                formatter.write_str("CVSS assessment is not canonically normalized")
            }
            Self::NonCanonicalVariant => {
                formatter.write_str("CVSS assessment variant is not canonically normalized")
            }
            Self::EmptyVariants => {
                formatter.write_str("CVSS assessment set requires at least one variant")
            }
            Self::DuplicateVariantId => {
                formatter.write_str("CVSS assessment variant IDs must be unique")
            }
            Self::MissingSelection => {
                formatter.write_str("a scored CVSS assessment set requires a display selection")
            }
            Self::DanglingSelection => {
                formatter.write_str("CVSS display selection does not name a retained variant")
            }
            Self::SelectedVariantIsUnscored => {
                formatter.write_str("CVSS display selection must name a scored variant")
            }
            Self::UnexpectedUnscoredSelection => {
                formatter.write_str("an all-unscored CVSS set cannot select a display variant")
            }
            Self::IncorrectSelection => formatter.write_str(
                "CVSS display selection does not match the deterministic score/vector/id winner",
            ),
        }
    }
}

impl std::error::Error for CvssValidationError {}

fn normalize_assumptions(values: &mut Vec<String>) -> Result<(), CvssValidationError> {
    if values.len() > MAX_CVSS_ASSUMPTIONS {
        return Err(CvssValidationError::TooManyAssumptions {
            max: MAX_CVSS_ASSUMPTIONS,
        });
    }
    for (index, value) in values.iter().enumerate() {
        validate_required_text(value, MAX_REPORT_PROSE_BYTES)
            .map_err(|reason| CvssValidationError::InvalidAssumption { index, reason })?;
    }
    values.sort();
    values.dedup();
    Ok(())
}

fn normalize_scenario_ids(
    values: &mut Vec<SourceScenarioId>,
    require_nonempty: bool,
) -> Result<(), CvssValidationError> {
    if values.len() > MAX_SOURCE_SCENARIOS {
        return Err(CvssValidationError::TooManyItems {
            field: "source_scenarios",
            max: MAX_SOURCE_SCENARIOS,
        });
    }
    values.sort();
    values.dedup();
    if require_nonempty && values.is_empty() {
        return Err(CvssValidationError::EmptyScenarioIds);
    }
    Ok(())
}

#[doc(hidden)]
pub fn normalize_metric_evidence(
    values: &mut Vec<CvssMetricEvidence>,
    require_nonempty: bool,
) -> Result<(), CvssValidationError> {
    if values.len() > MAX_CVSS_EVIDENCE_RECORDS {
        return Err(CvssValidationError::TooManyItems {
            field: "cvss.metric_evidence",
            max: MAX_CVSS_EVIDENCE_RECORDS,
        });
    }
    for value in values.iter() {
        value.validate()?;
    }
    let mut by_hash = values.iter().collect::<Vec<_>>();
    by_hash.sort_by_key(|value| value.content_hash);
    if by_hash
        .windows(2)
        .any(|pair| pair[0].content_hash == pair[1].content_hash && pair[0] != pair[1])
    {
        return Err(CvssValidationError::ConflictingEvidenceContentHash);
    }
    values.sort_by(CvssMetricEvidence::canonical_cmp);
    values.dedup();
    if require_nonempty && values.is_empty() {
        return Err(CvssValidationError::IncompleteScoredBaseMetrics);
    }
    Ok(())
}

fn validate_truncation(
    field: &'static str,
    truncated: bool,
    omitted_lower_bound: u64,
) -> Result<(), CvssValidationError> {
    ensure_truncation_consistency(
        truncated,
        omitted_lower_bound,
        CvssValidationError::InvalidTruncation { field },
    )
}

fn ensure_canonical<T: PartialEq, E>(
    original: &T,
    normalized: T,
    noncanonical: E,
) -> Result<(), E> {
    if normalized == *original {
        Ok(())
    } else {
        Err(noncanonical)
    }
}

fn validate_cvss_vector(vector: &str) -> Result<(), CvssValidationError> {
    validate_required_text(vector, MAX_CVSS_VECTOR_BYTES)
        .map_err(|_| CvssValidationError::InvalidVector)?;
    if !vector.starts_with("CVSS:4.0/") || !vector.is_ascii() {
        return Err(CvssValidationError::InvalidVector);
    }
    Ok(())
}

fn validate_score(score: f64, severity: CvssSeverity) -> Result<(), CvssValidationError> {
    if !score.is_finite()
        || !(0.0..=10.0).contains(&score)
        || (score * 10.0 - (score * 10.0).round()).abs() > f64::EPSILON
    {
        return Err(CvssValidationError::InvalidScore);
    }
    let expected = if score == 0.0 {
        CvssSeverity::None
    } else if score < 4.0 {
        CvssSeverity::Low
    } else if score < 7.0 {
        CvssSeverity::Medium
    } else if score < 9.0 {
        CvssSeverity::High
    } else {
        CvssSeverity::Critical
    };
    if severity != expected {
        return Err(CvssValidationError::ScoreSeverityMismatch { score, severity });
    }
    Ok(())
}

#[doc(hidden)]
pub fn deterministic_display_selection(
    variants: &[CvssAssessmentVariant],
) -> Option<CvssAssessmentVariantId> {
    variants
        .iter()
        .filter_map(|variant| {
            let CvssAssessment::Scored {
                vector, components, ..
            } = variant.assessment()
            else {
                return None;
            };
            let component = components
                .iter()
                .max_by_key(|component| nomenclature_completeness(component.nomenclature()))?;
            Some((variant, component.score(), vector))
        })
        .min_by(
            |(left, left_score, left_vector), (right, right_score, right_vector)| {
                right_score
                    .total_cmp(left_score)
                    .then_with(|| left_vector.cmp(right_vector))
                    .then_with(|| left.id().cmp(&right.id()))
            },
        )
        .map(|(variant, _, _)| variant.id())
}

const fn nomenclature_completeness(value: CvssNomenclature) -> u8 {
    match value {
        CvssNomenclature::B => 0,
        CvssNomenclature::BT | CvssNomenclature::BE => 1,
        CvssNomenclature::BTE => 2,
    }
}

const fn basis_allows_metric(basis: CvssEvidenceBasis, metric: CvssMetric) -> bool {
    matches!(
        (basis, metric),
        (
            CvssEvidenceBasis::PolicyAssertion | CvssEvidenceBasis::StaticWitness,
            CvssMetric::Base { .. }
        ) | (CvssEvidenceBasis::ThreatFeed, CvssMetric::Threat { .. })
            | (
                CvssEvidenceBasis::EnvironmentProfile,
                CvssMetric::EnvironmentalOrSupplemental { .. }
            )
            | (CvssEvidenceBasis::AnalystOverride, _)
    )
}

#[doc(hidden)]
pub const fn required_scope(metric: CvssMetric) -> CvssEvidenceScope {
    match metric {
        CvssMetric::Base { metric } => metric.required_scope(),
        CvssMetric::Threat { .. } => CvssEvidenceScope::Global,
        CvssMetric::EnvironmentalOrSupplemental { metric } => {
            use CvssEnvironmentalOrSupplementalMetric as M;
            match metric {
                M::Mav | M::Mac | M::Mat | M::Mpr | M::Mui | M::Mvc | M::Mvi | M::Mva => {
                    CvssEvidenceScope::System {
                        system: CvssSystemScope::VulnerableSystem,
                    }
                }
                M::Msc | M::Msi | M::Msa => CvssEvidenceScope::System {
                    system: CvssSystemScope::SubsequentSystem,
                },
                M::Cr | M::Ir | M::Ar | M::S | M::Au | M::R | M::V | M::Re | M::U => {
                    CvssEvidenceScope::Global
                }
            }
        }
    }
}

#[doc(hidden)]
pub const fn metric_rank(metric: CvssMetric) -> u8 {
    use CvssBaseMetric as B;
    use CvssEnvironmentalOrSupplementalMetric as E;
    match metric {
        CvssMetric::Base { metric } => match metric {
            B::Av => 0,
            B::Ac => 1,
            B::At => 2,
            B::Pr => 3,
            B::Ui => 4,
            B::Vc => 5,
            B::Vi => 6,
            B::Va => 7,
            B::Sc => 8,
            B::Si => 9,
            B::Sa => 10,
        },
        CvssMetric::Threat { .. } => 11,
        CvssMetric::EnvironmentalOrSupplemental { metric } => match metric {
            E::Cr => 12,
            E::Ir => 13,
            E::Ar => 14,
            E::Mav => 15,
            E::Mac => 16,
            E::Mat => 17,
            E::Mpr => 18,
            E::Mui => 19,
            E::Mvc => 20,
            E::Mvi => 21,
            E::Mva => 22,
            E::Msc => 23,
            E::Msi => 24,
            E::Msa => 25,
            E::S => 26,
            E::Au => 27,
            E::R => 28,
            E::V => 29,
            E::Re => 30,
            E::U => 31,
        },
    }
}

fn all_base_metrics_established(values: &[CvssMetricEvidence]) -> bool {
    let mut present = [false; 11];
    for value in values {
        if let CvssMetric::Base { .. } = value.metric {
            present[usize::from(metric_rank(value.metric))] = true;
        }
    }
    present.into_iter().all(|value| value)
}

fn unscored_reason_key(reason: &CvssUnscoredReason) -> (u8, u8, [u8; 32], String) {
    match reason {
        CvssUnscoredReason::MissingBaseEvidence => (0, 0, [0; 32], String::new()),
        CvssUnscoredReason::ConflictingMetricEvidence {
            metric,
            evidence_set_hash,
            ..
        } => (
            1,
            metric_rank(*metric),
            *evidence_set_hash.as_bytes(),
            String::new(),
        ),
        CvssUnscoredReason::IncoherentScenario {
            scenario_set_hash,
            rationale,
            ..
        } => (2, 0, *scenario_set_hash.as_bytes(), rationale.clone()),
        CvssUnscoredReason::RunIncomplete { reason } => (3, *reason as u8, [0; 32], String::new()),
    }
}

#[cfg(test)]
mod moved_contract_tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn retained_bytes_and_variant_identity_are_checked() {
        let evidence = CvssMetricEvidence::try_new(
            CvssMetric::Base {
                metric: CvssBaseMetric::Av,
            },
            CvssMetricValue::try_new(
                CvssMetric::Base {
                    metric: CvssBaseMetric::Av,
                },
                CvssMetricValueToken::N,
            )
            .unwrap(),
            CvssEvidenceBasis::PolicyAssertion,
            vec![EvidenceRef::try_new("cvss", "evidence").unwrap()],
            "reason".to_string(),
            vec!["assumption".to_string()],
            "bifrost-test".to_string(),
            None,
            CvssBaseMetric::Av.required_scope(),
            CvssEvidenceContentHash::from_bytes([1; 32]),
        )
        .unwrap();
        let expected = size_of::<CvssMetricEvidence>()
            + retained_extra(&evidence.evidence_refs)
            + retained_extra(&evidence.rationale)
            + retained_extra(&evidence.assumptions)
            + retained_extra(&evidence.assessor_or_tool)
            + retained_extra(&evidence.assessed_at);
        assert_eq!(evidence.retained_size(), expected);
        let provenance = CvssAssessmentProvenance::try_new(
            "bifrost.test".to_string(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let expected = size_of::<CvssAssessmentProvenance>()
            + retained_extra(&provenance.reducer)
            + retained_extra(&provenance.evidence_refs)
            + retained_extra(&provenance.overlay_scopes)
            + retained_extra(&provenance.content_hashes);
        assert_eq!(provenance.retained_size(), expected);
        let assessment = CvssAssessment::unscored(
            CvssVersion::V4_0,
            vec![evidence],
            vec![CvssBaseMetric::Sa],
            vec![CvssUnscoredReason::MissingBaseEvidence],
            provenance,
        )
        .unwrap();
        let variant = CvssAssessmentVariant::try_new(
            VulnerabilityIdentity::from_bytes([3; 32]),
            Vec::new(),
            false,
            0,
            SourceScenarioSetHash::from_bytes([4; 32]),
            vec![WitnessId::try_new("cvss", "witness").unwrap()],
            false,
            assessment,
        )
        .unwrap();
        let expected = size_of::<CvssAssessmentVariant>()
            + retained_extra(&variant.source_scenarios)
            + retained_extra(&variant.witness_refs)
            + retained_extra(&variant.assessment);
        assert_eq!(variant.retained_size(), expected);
        let mut tampered = variant.clone();
        tampered.id = CvssAssessmentVariantId::from_bytes([99; 32]);
        assert!(matches!(
            tampered.validate(),
            Err(CvssValidationError::NonCanonicalVariant)
        ));
        let set = CvssAssessmentSet::try_new(vec![variant], None).unwrap();
        let expected = size_of::<CvssAssessmentSet>()
            + retained_extra(&set.variants)
            + retained_extra(&set.selection_rationale);
        assert_eq!(set.retained_size(), expected);
    }
}
