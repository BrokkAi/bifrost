//! Validated policy diagnostics and bounded cause accounting.

use crate::{
    AnalysisSubjectRef, PolicyDiagnosticSeverity, PolicyId, PolicyRunCompletion,
    PolicySourceLocation, RelatedLocationOmissions, RelatedPolicyLocation, ReportValueError,
    RetainedSize, completion_allows_diagnostic_impact, retained_extra, tighten_string, tighten_vec,
    validate_report_prose,
};
use brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode;
use serde::{Deserialize, Serialize, Serializer};
use std::mem::size_of;

const MAX_RELATED_LOCATIONS: usize = 64;
const MAX_REPORT_PROSE_BYTES: usize =
    brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES;

/// Exact rendered omissions for a refused call. Native non-UTF-8 sites are
/// excluded from both counts and declared separately by the flag.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallBindingRefusalOmissions {
    pub bound_trimmed: u64,
    pub unrepresentable_path: u64,
    pub has_non_utf8_refusal: bool,
}

#[derive(Clone, Serialize)]
pub struct PolicyDiagnostic {
    code: PolicyDiagnosticCode,
    severity: PolicyDiagnosticSeverity,
    impact: PolicyDiagnosticImpact,
    #[serde(skip)]
    execution_cause: PolicyDiagnosticExecutionCause,
    family: String,
    message: String,
    /// Number of produced occurrences represented. An exact repeat of a query
    /// diagnostic is one occurrence, however many seed units raised it.
    #[serde(skip)]
    family_count: u64,
    /// Keep producer display intact; exact repeats gain a visible count only
    /// when their distinct presentation details are folded.
    #[serde(rename = "family_count")]
    rendered_family_count: u64,
    #[serde(skip)]
    merged_distinct_details: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exhausted_roots: Vec<brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot>,
    // Request-local lane metadata survives bounded witness sampling and folding.
    // The complete set is serialized on PolicyRun, not on each diagnostic.
    #[serde(skip)]
    budget_refusals: Vec<String>,
    primary: Option<PolicySourceLocation>,
    related: Vec<RelatedPolicyLocation>,
    /// Exact for call-binding refusals, excluding native non-UTF-8 sites;
    /// those are declared by refusal_omissions.has_non_utf8_refusal.
    omitted_related_locations_lower_bound: RelatedLocationOmissions,
    /// Exact refusal inventory, absent when family folding loses exact
    /// location knowledge. Unknown public omissions never carry exact counts.
    #[serde(skip_serializing_if = "Option::is_none")]
    refusal_omissions: Option<CallBindingRefusalOmissions>,
    /// The structured account of an incomplete selector discovery, for the
    /// concise human view. The message keeps the complete diagnostic list, so
    /// JSON and SARIF need nothing from this.
    #[serde(skip)]
    selector_gap: Option<PolicySelectorGapSummary>,
}

impl std::fmt::Debug for PolicyDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyDiagnostic")
            .field("code", &self.code)
            .field("severity", &self.severity)
            .field("impact", &self.impact)
            .field("execution_cause", &self.execution_cause)
            .field("family", &self.family)
            .field("message", &self.message)
            .field("family_count", &self.family_count)
            .field("rendered_family_count", &self.rendered_family_count)
            .field("exhausted_roots", &self.exhausted_roots)
            .field("budget_refusals", &self.budget_refusals)
            .field("primary", &self.primary)
            .field("related", &self.related)
            .field(
                "omitted_related_locations_lower_bound",
                &self.omitted_related_locations_lower_bound,
            )
            .field("refusal_omissions", &self.refusal_omissions)
            .field("selector_gap", &self.selector_gap)
            .finish()
    }
}

// Execution cause is part of diagnostic identity as well as the lossless
// inventory: a retained representative must describe its own members' cause.
impl PolicyDiagnostic {
    #[doc(hidden)]
    pub fn same_detail(&self, other: &Self) -> bool {
        let Self {
            execution_cause: _,
            code,
            severity,
            impact,
            family,
            message,
            family_count: _,
            rendered_family_count: _,
            merged_distinct_details: _,
            exhausted_roots,
            budget_refusals,
            primary,
            related,
            omitted_related_locations_lower_bound,
            refusal_omissions,
            selector_gap,
        } = self;
        let Self {
            execution_cause: _,
            code: other_code,
            severity: other_severity,
            impact: other_impact,
            family: other_family,
            message: other_message,
            family_count: _,
            rendered_family_count: _,
            merged_distinct_details: _,
            exhausted_roots: other_exhausted_roots,
            budget_refusals: other_budget_refusals,
            primary: other_primary,
            related: other_related,
            omitted_related_locations_lower_bound: other_omitted_related_locations_lower_bound,
            refusal_omissions: other_refusal_omissions,
            selector_gap: other_selector_gap,
        } = other;
        refusal_omissions == other_refusal_omissions
            && (
                code,
                severity,
                impact,
                family,
                message,
                exhausted_roots,
                budget_refusals,
                primary,
                related,
                omitted_related_locations_lower_bound,
                selector_gap,
            ) == (
                other_code,
                other_severity,
                other_impact,
                other_family,
                other_message,
                other_exhausted_roots,
                other_budget_refusals,
                other_primary,
                other_related,
                other_omitted_related_locations_lower_bound,
                other_selector_gap,
            )
    }
}
impl PartialEq for PolicyDiagnostic {
    fn eq(&self, other: &Self) -> bool {
        self.same_detail(other)
            && self.family_count == other.family_count
            && self.rendered_family_count == other.rendered_family_count
    }
}
impl Eq for PolicyDiagnostic {}

/// A finite diagnostic discriminator, without site or scope payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PolicyDiagnosticCause {
    code: &'static str,
    impact: PolicyDiagnosticImpact,
    execution_cause: PolicyDiagnosticExecutionCause,
}
impl PolicyDiagnosticCause {
    pub const fn code(&self) -> &'static str {
        self.code
    }
    pub const fn impact(&self) -> PolicyDiagnosticImpact {
        self.impact
    }
    pub const fn execution_cause(&self) -> PolicyDiagnosticExecutionCause {
        self.execution_cause
    }
}

/// Product admission metadata, with unknown distinct from proven content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyDiagnosticExecutionCause {
    Known(Option<brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause>),
    /// Existing ExecutionCause::Other: known execution dependence without a
    /// finer category (core/analyzer/reuse_verdict.rs).
    Other,
    Unknown,
    DetailRetention,
    FindingRetention,
}

impl PolicyDiagnosticExecutionCause {
    fn index(self) -> usize {
        use brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause;
        match self {
            Self::Known(None) => 0,
            Self::Known(Some(DiagnosticExecutionCause::Cancelled)) => 1,
            Self::Known(Some(DiagnosticExecutionCause::Budget)) => 2,
            Self::Known(Some(DiagnosticExecutionCause::Snapshot)) => 3,
            Self::Known(Some(DiagnosticExecutionCause::Provider)) => 4,
            Self::Other => 5,
            Self::Unknown => 6,
            Self::DetailRetention => 7,
            Self::FindingRetention => 8,
        }
    }
}

impl Serialize for PolicyDiagnosticExecutionCause {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Known(cause) => cause.serialize(serializer),
            Self::Other => serializer.serialize_str("other"),
            Self::Unknown => serializer.serialize_str("unknown"),
            Self::DetailRetention => serializer.serialize_str("detail_retention"),
            Self::FindingRetention => serializer.serialize_str("finding_retention"),
        }
    }
}

#[doc(hidden)]
pub const DIAGNOSTIC_EXECUTION_CAUSES: &[PolicyDiagnosticExecutionCause] = &[
    PolicyDiagnosticExecutionCause::Known(None),
    PolicyDiagnosticExecutionCause::Known(Some(
        brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Cancelled,
    )),
    PolicyDiagnosticExecutionCause::Known(Some(
        brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Budget,
    )),
    PolicyDiagnosticExecutionCause::Known(Some(
        brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Snapshot,
    )),
    PolicyDiagnosticExecutionCause::Known(Some(
        brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause::Provider,
    )),
    PolicyDiagnosticExecutionCause::Other,
    PolicyDiagnosticExecutionCause::Unknown,
    PolicyDiagnosticExecutionCause::DetailRetention,
    PolicyDiagnosticExecutionCause::FindingRetention,
];

// This is the existing policy vocabulary, not an additional cause vocabulary.
// Query labels come directly from their single declared enum table.
const ROOT_DIAGNOSTIC_LABELS: &[&str] = &[
    "unsupported_analysis",
    "stable_anchor_unavailable",
    "endpoint_dominance_undecidable",
    "evaluation_failure",
    "empty_selection",
    "guard_removal_vocabulary_note",
    "unknown_verdict_fail_closed",
    "batch_finding_limit",
    "report_retention_budget",
    "cvss_variant_budget",
    "projection_scenario_membership_budget",
    "organizational_risk_overlay_budget",
    "duplicate_finding_id",
    "internal_error",
];
const DIAGNOSTIC_IMPACTS: &[PolicyDiagnosticImpact] = &[
    PolicyDiagnosticImpact::Advisory,
    PolicyDiagnosticImpact::DeclaredNonExhaustive,
    PolicyDiagnosticImpact::FindingPartial,
    PolicyDiagnosticImpact::RunIncomplete,
    PolicyDiagnosticImpact::RunUnsupported,
    PolicyDiagnosticImpact::RunFailed,
];
const DIAGNOSTIC_CODE_COUNT: usize =
    CodeQueryDiagnosticCode::LABELS.len() + ROOT_DIAGNOSTIC_LABELS.len();
const DIAGNOSTIC_CAUSE_WORDS: usize =
    (DIAGNOSTIC_CODE_COUNT * DIAGNOSTIC_EXECUTION_CAUSES.len() * DIAGNOSTIC_IMPACTS.len())
        .div_ceil(64);

/// Closed, structured evidence for a diagnostic cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum OriginEvidence {
    DiagnosticCode(&'static str),
    Reason(crate::PolicyIncompleteReason),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct PolicyCauseOrigin(OriginEvidence);
impl PolicyCauseOrigin {
    pub fn diagnostic(diagnostic: &PolicyDiagnostic) -> Self {
        Self::from_code(diagnostic.code())
    }
    pub fn from_code(code: &PolicyDiagnosticCode) -> Self {
        Self(OriginEvidence::DiagnosticCode(code.cause_label()))
    }
}
const CAUSE_PAIRS: usize = DIAGNOSTIC_CODE_COUNT * DIAGNOSTIC_EXECUTION_CAUSES.len();
const ORIGIN_LIMIT: usize = 4;
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct CauseOrigins {
    entries: [Option<PolicyCauseOrigin>; ORIGIN_LIMIT],
    len: u8,
    truncated: bool,
}
impl CauseOrigins {
    fn add(&mut self, origin: PolicyCauseOrigin) {
        let len = usize::from(self.len);
        let index = match self.entries[..len].binary_search(&Some(origin)) {
            Ok(_) => return,
            Err(index) => index,
        };
        if len == ORIGIN_LIMIT {
            self.truncated = true;
            if index == ORIGIN_LIMIT {
                return;
            }
            self.entries.copy_within(index..ORIGIN_LIMIT - 1, index + 1);
        } else {
            self.entries.copy_within(index..len, index + 1);
            self.len += 1;
        }
        self.entries[index] = Some(origin);
    }
    fn union(&mut self, other: &Self) {
        self.truncated |= other.truncated;
        for origin in other.entries[..usize::from(other.len)].iter().flatten() {
            self.add(*origin);
        }
    }
}
/// A sparse origin table, outside retained-report accounting. It stores at
/// most CAUSE_PAIRS entries, each with four inline origins, plus the vector and
/// boxed-word overhead. No origin contains an owned or open-ended value.
#[derive(Clone, Default, PartialEq, Eq)]
struct OriginStore {
    last_word: u64,
    pairs: Vec<(u16, CauseOrigins)>,
}
const _: () = assert!(CAUSE_PAIRS <= u16::MAX as usize + 1);
/// The finite cause bitset and independently bounded structured origin evidence.
/// The last bitset word is boxed with the bounded origin storage, so the pointer
/// occupies that word's original inline slot. This preserves the base size of
/// PolicyRun, which budget code in taint and typestate computes with size_of.
#[derive(Clone, PartialEq, Eq)]
pub struct PolicyDiagnosticCauses {
    words: [u64; DIAGNOSTIC_CAUSE_WORDS - 1],
    store: Option<Box<OriginStore>>,
}
const _: () =
    assert!(size_of::<PolicyDiagnosticCauses>() == size_of::<[u64; DIAGNOSTIC_CAUSE_WORDS]>());
impl Default for PolicyDiagnosticCauses {
    fn default() -> Self {
        Self {
            words: [0; DIAGNOSTIC_CAUSE_WORDS - 1],
            store: None,
        }
    }
}
impl PolicyDiagnosticCauses {
    // All bitset accesses go through these helpers; the last word is boxed.
    fn word(&self, index: usize) -> u64 {
        if index == DIAGNOSTIC_CAUSE_WORDS - 1 {
            self.store.as_ref().map_or(0, |s| s.last_word)
        } else {
            self.words[index]
        }
    }
    fn set_word(&mut self, index: usize, value: u64) {
        if index == DIAGNOSTIC_CAUSE_WORDS - 1 {
            self.store
                .get_or_insert_with(|| Box::new(OriginStore::default()))
                .last_word = value;
        } else {
            self.words[index] = value;
        }
    }
    fn origins_mut(&mut self, pair: usize) -> &mut CauseOrigins {
        let key = u16::try_from(pair).expect("registered cause pair fits u16");
        let pairs = &mut self
            .store
            .get_or_insert_with(|| Box::new(OriginStore::default()))
            .pairs;
        let index = match pairs.binary_search_by_key(&key, |(key, _)| *key) {
            Ok(index) => index,
            Err(index) => {
                if pairs.len() == pairs.capacity() {
                    pairs.reserve_exact(1);
                }
                pairs.insert(index, (key, CauseOrigins::default()));
                index
            }
        };
        &mut pairs[index].1
    }
    fn origins_for(&self, pair: usize) -> &CauseOrigins {
        let key = u16::try_from(pair).expect("registered cause pair fits u16");
        let pairs = &self.store.as_ref().expect("every cause has origins").pairs;
        &pairs[pairs
            .binary_search_by_key(&key, |(key, _)| *key)
            .expect("every cause has origins")]
        .1
    }
    #[doc(hidden)]
    pub fn certify_retention(
        &mut self,
        omitted: bool,
        omitted_findings: u64,
    ) -> PolicyDiagnosticExecutionCause {
        let mut impacts = Vec::new();
        let index = CodeQueryDiagnosticCode::LABELS.len()
            + ROOT_DIAGNOSTIC_LABELS
                .iter()
                .position(|label| *label == "report_retention_budget")
                .expect("registered retention code");
        for cause in self.iter() {
            if cause.code == "report_retention_budget" {
                impacts.push(cause.impact);
            }
        }
        let mut retained = CauseOrigins::default();
        for cause in 0..DIAGNOSTIC_EXECUTION_CAUSES.len() {
            let pair = index * DIAGNOSTIC_EXECUTION_CAUSES.len() + cause;
            if let Some(store) = &mut self.store {
                let key = u16::try_from(pair).expect("registered cause pair fits u16");
                if let Ok(index) = store.pairs.binary_search_by_key(&key, |(key, _)| *key) {
                    retained.union(&store.pairs.remove(index).1);
                }
            }
            for impact in 0..DIAGNOSTIC_IMPACTS.len() {
                let bit = pair * DIAGNOSTIC_IMPACTS.len() + impact;
                let word = self.word(bit / 64) & !(1u64 << (bit % 64));
                if self.store.is_some() {
                    self.set_word(bit / 64, word);
                }
            }
        }
        let cause = if omitted {
            PolicyDiagnosticExecutionCause::FindingRetention
        } else if omitted_findings == 0 {
            PolicyDiagnosticExecutionCause::DetailRetention
        } else {
            PolicyDiagnosticExecutionCause::Unknown
        };
        if omitted {
            impacts.push(PolicyDiagnosticImpact::RunIncomplete);
        }
        for impact in impacts {
            self.insert_with_execution_cause(
                &PolicyDiagnosticCode::ReportRetentionBudget,
                impact,
                cause,
            );
            let pair = index * DIAGNOSTIC_EXECUTION_CAUSES.len() + cause.index();
            self.origins_mut(pair).union(&retained);
        }
        cause
    }
    fn insert_index(
        &mut self,
        code: usize,
        impact: PolicyDiagnosticImpact,
        execution_cause: PolicyDiagnosticExecutionCause,
        origin: PolicyCauseOrigin,
    ) {
        self.origins_mut(code * DIAGNOSTIC_EXECUTION_CAUSES.len() + execution_cause.index())
            .add(origin);
        let impact = DIAGNOSTIC_IMPACTS
            .iter()
            .position(|value| *value == impact)
            .expect("registered impact");
        let bit = (code * DIAGNOSTIC_EXECUTION_CAUSES.len() + execution_cause.index())
            * DIAGNOSTIC_IMPACTS.len()
            + impact;
        self.set_word(bit / 64, self.word(bit / 64) | (1u64 << (bit % 64)));
    }
    #[doc(hidden)]
    pub fn insert(&mut self, code: &PolicyDiagnosticCode, impact: PolicyDiagnosticImpact) {
        self.insert_with_execution_cause(code, impact, PolicyDiagnosticExecutionCause::Unknown);
    }
    #[doc(hidden)]
    pub fn insert_with_execution_cause(
        &mut self,
        code: &PolicyDiagnosticCode,
        impact: PolicyDiagnosticImpact,
        execution_cause: PolicyDiagnosticExecutionCause,
    ) {
        self.insert_with_origin(
            code,
            impact,
            execution_cause,
            PolicyCauseOrigin::from_code(code),
        );
    }
    fn insert_with_origin(
        &mut self,
        code: &PolicyDiagnosticCode,
        impact: PolicyDiagnosticImpact,
        execution_cause: PolicyDiagnosticExecutionCause,
        origin: PolicyCauseOrigin,
    ) {
        if matches!(code, PolicyDiagnosticCode::InternalError { .. }) {
            assert_eq!(impact, PolicyDiagnosticImpact::RunFailed);
            assert_ne!(execution_cause, PolicyDiagnosticExecutionCause::Known(None));
        }
        self.insert_index(Self::code_index(code), impact, execution_cause, origin);
    }
    fn insert_query(&mut self, code: CodeQueryDiagnosticCode, impact: PolicyDiagnosticImpact) {
        self.insert_index(
            code as usize,
            impact,
            PolicyDiagnosticExecutionCause::Unknown,
            PolicyCauseOrigin(OriginEvidence::DiagnosticCode(code.as_str())),
        );
    }
    fn code_index(code: &PolicyDiagnosticCode) -> usize {
        match code {
            PolicyDiagnosticCode::CodeQuery { code } => code.raw_code() as usize,
            code => {
                CodeQueryDiagnosticCode::LABELS.len()
                    + ROOT_DIAGNOSTIC_LABELS
                        .iter()
                        .position(|value| *value == code.cause_label())
                        .expect("registered code")
            }
        }
    }
    #[doc(hidden)]
    pub fn contains(&self, diagnostic: &PolicyDiagnostic) -> bool {
        let impact = DIAGNOSTIC_IMPACTS
            .iter()
            .position(|value| *value == diagnostic.impact())
            .expect("registered impact");
        let pair = Self::code_index(diagnostic.code()) * DIAGNOSTIC_EXECUTION_CAUSES.len()
            + diagnostic.execution_cause.index();
        let bit = pair * DIAGNOSTIC_IMPACTS.len() + impact;
        self.word(bit / 64) & (1u64 << (bit % 64)) != 0
    }
    #[doc(hidden)]
    pub fn union(&mut self, other: &Self) {
        if let Some(store) = &other.store {
            for (pair, origins) in &store.pairs {
                self.origins_mut(usize::from(*pair)).union(origins);
            }
            for index in 0..DIAGNOSTIC_CAUSE_WORDS {
                self.set_word(index, self.word(index) | other.word(index));
            }
        }
    }
    /// Carry upstream origins unchanged to the corresponding summary causes.
    #[doc(hidden)]
    pub fn carry_origins_into(
        &self,
        target: &mut PolicyDiagnosticCauses,
        summary: &PolicyDiagnosticCode,
    ) {
        let summary_code = Self::code_index(summary);
        for cause in self.iter().filter(|c| {
            c.impact != PolicyDiagnosticImpact::Advisory && c.code != "report_retention_budget"
        }) {
            let source_code = CodeQueryDiagnosticCode::LABELS
                .iter()
                .chain(ROOT_DIAGNOSTIC_LABELS)
                .position(|label| *label == cause.code)
                .unwrap();
            let execution = cause.execution_cause.index();
            let pair = source_code * DIAGNOSTIC_EXECUTION_CAUSES.len() + execution;
            let evidence = self.origins_for(pair);
            for origin in evidence.entries[..usize::from(evidence.len)]
                .iter()
                .flatten()
            {
                target.insert_index(
                    summary_code,
                    PolicyDiagnosticImpact::RunIncomplete,
                    cause.execution_cause,
                    *origin,
                );
            }
            let summary_pair = summary_code * DIAGNOSTIC_EXECUTION_CAUSES.len() + execution;
            target.origins_mut(summary_pair).truncated |= evidence.truncated;
        }
    }
    pub(crate) fn truncation_is_detail_only(&self, completion: &PolicyRunCompletion) -> bool {
        let mut retention = false;
        for cause in self.iter() {
            if cause.code == "report_retention_budget" {
                if cause.execution_cause != PolicyDiagnosticExecutionCause::DetailRetention {
                    return false;
                }
                retention = true;
            } else if !completion_allows_diagnostic_impact(completion, cause.impact) {
                return false;
            }
        }
        retention
    }
    pub fn iter(&self) -> impl Iterator<Item = PolicyDiagnosticCause> + '_ {
        (0..CAUSE_PAIRS).filter_map(|pair| {
            let impact = (0..DIAGNOSTIC_IMPACTS.len()).rev().find(|impact| {
                let bit = pair * DIAGNOSTIC_IMPACTS.len() + impact;
                self.word(bit / 64) & (1u64 << (bit % 64)) != 0
            })?;
            let code = pair / DIAGNOSTIC_EXECUTION_CAUSES.len();
            let code = if code < CodeQueryDiagnosticCode::LABELS.len() {
                CodeQueryDiagnosticCode::LABELS[code]
            } else {
                ROOT_DIAGNOSTIC_LABELS[code - CodeQueryDiagnosticCode::LABELS.len()]
            };
            Some(PolicyDiagnosticCause {
                code,
                impact: DIAGNOSTIC_IMPACTS[impact],
                execution_cause: DIAGNOSTIC_EXECUTION_CAUSES
                    [pair % DIAGNOSTIC_EXECUTION_CAUSES.len()],
            })
        })
    }
}
impl std::fmt::Debug for PolicyDiagnosticCauses {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_set().entries(self.iter()).finish()
    }
}
impl Serialize for PolicyDiagnosticCauses {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Entry<'a> {
            #[serde(flatten)]
            cause: PolicyDiagnosticCause,
            #[serde(skip_serializing_if = "<[Option<PolicyCauseOrigin>]>::is_empty")]
            origins: &'a [Option<PolicyCauseOrigin>],
            #[serde(skip_serializing_if = "std::ops::Not::not")]
            origins_truncated: bool,
        }
        serializer.collect_seq(self.iter().map(|cause| {
            let code = CodeQueryDiagnosticCode::LABELS
                .iter()
                .chain(ROOT_DIAGNOSTIC_LABELS)
                .position(|label| *label == cause.code)
                .expect("registered code");
            let origins = self.origins_for(
                code * DIAGNOSTIC_EXECUTION_CAUSES.len() + cause.execution_cause.index(),
            );
            Entry {
                cause,
                origins: &origins.entries[..usize::from(origins.len)],
                origins_truncated: origins.truncated,
            }
        }))
    }
}
impl RetainedSize for PolicyDiagnosticCauses {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
    }
}

/// One producer stream: detail retention never removes its cause inventory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct PolicyDiagnostics {
    pub(crate) entries: Vec<PolicyDiagnostic>,
    pub(crate) causes: PolicyDiagnosticCauses,
    pub(crate) worst_omitted_diagnostic_severity: Option<PolicyDiagnosticSeverity>,
    /// Whether any whole diagnostic was lost, as opposed to folded into its
    /// family or stripped of per-site detail. Only this loss can make a
    /// reliable completion untrue (#13204).
    pub(crate) entries_dropped: bool,
    /// Sticky assembly state, entered only when distinct entries exceed the cap.
    pub(crate) folded: bool,
}
impl PolicyDiagnostics {
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn from_causes_for_test(causes: PolicyDiagnosticCauses) -> Self {
        Self {
            entries: Vec::new(),
            causes,
            worst_omitted_diagnostic_severity: None,
            entries_dropped: false,
            folded: false,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn clear_refusal_omissions_for_test(&mut self) {
        for entry in &mut self.entries {
            entry.refusal_omissions = None;
        }
    }

    #[doc(hidden)]
    pub fn into_parts(
        self,
    ) -> (
        Vec<PolicyDiagnostic>,
        PolicyDiagnosticCauses,
        Option<PolicyDiagnosticSeverity>,
    ) {
        (
            self.entries,
            self.causes,
            self.worst_omitted_diagnostic_severity,
        )
    }

    #[doc(hidden)]
    pub fn new() -> Self {
        Self::default()
    }
    #[doc(hidden)]
    pub fn causes(&self) -> &PolicyDiagnosticCauses {
        &self.causes
    }
    /// Whether this stream has entered family folding, so later inserts
    /// continue to fold instead of returning to verbatim entries.
    #[doc(hidden)]
    pub const fn folded(&self) -> bool {
        self.folded
    }
    #[doc(hidden)]
    pub fn record_omitted_severity(&mut self, severity: PolicyDiagnosticSeverity) {
        self.entries_dropped = true;
        self.record_folded_severity(severity);
    }
    /// A diagnostic folded into a retained family of the same severity:
    /// the severity is reported, but no family is lost.
    fn record_folded_severity(&mut self, severity: PolicyDiagnosticSeverity) {
        self.worst_omitted_diagnostic_severity =
            self.worst_omitted_diagnostic_severity.max(Some(severity));
        self.record_detail_retention();
    }
    #[doc(hidden)]
    pub fn record_detail_retention(&mut self) {
        self.record_typed_cause(
            &PolicyDiagnosticCode::ReportRetentionBudget,
            PolicyDiagnosticImpact::RunIncomplete,
            PolicyDiagnosticExecutionCause::DetailRetention,
        );
    }
    pub const fn entries_dropped(&self) -> bool {
        self.entries_dropped
    }
    #[doc(hidden)]
    pub fn omitted_summary(&self) -> Self {
        let mut summary = Self {
            entries: Vec::new(),
            causes: self.causes.clone(),
            worst_omitted_diagnostic_severity: self.worst_omitted_diagnostic_severity,
            entries_dropped: self.entries_dropped,
            folded: self.folded,
        };
        if let Some(severity) = self.entries.iter().map(PolicyDiagnostic::severity).max() {
            summary.record_omitted_severity(severity);
        }
        summary
    }
    #[doc(hidden)]
    pub fn merge_omitted_summary(&mut self, summary: &Self) {
        debug_assert!(summary.entries.is_empty());
        self.causes.union(&summary.causes);
        self.entries_dropped |= summary.entries_dropped;
        self.folded |= summary.folded;
        self.worst_omitted_diagnostic_severity = self
            .worst_omitted_diagnostic_severity
            .max(summary.worst_omitted_diagnostic_severity);
    }
    #[doc(hidden)]
    pub fn merge(&mut self, other: Self) {
        self.causes.union(&other.causes);
        self.entries_dropped |= other.entries_dropped;
        self.folded |= other.folded;
        self.worst_omitted_diagnostic_severity = self
            .worst_omitted_diagnostic_severity
            .max(other.worst_omitted_diagnostic_severity);
        self.extend(other.entries);
    }
    #[doc(hidden)]
    pub fn worst_omitted_diagnostic_severity(&self) -> Option<PolicyDiagnosticSeverity> {
        self.worst_omitted_diagnostic_severity
    }
    #[doc(hidden)]
    pub fn carry_upstream_origins(
        &mut self,
        upstream: &PolicyDiagnosticCauses,
        summary: &PolicyDiagnosticCode,
    ) {
        upstream.carry_origins_into(&mut self.causes, summary);
    }
    #[doc(hidden)]
    pub fn record_cause(&mut self, code: &PolicyDiagnosticCode, impact: PolicyDiagnosticImpact) {
        self.causes.insert(code, impact);
    }
    #[doc(hidden)]
    pub fn record_typed_cause(
        &mut self,
        code: &PolicyDiagnosticCode,
        impact: PolicyDiagnosticImpact,
        cause: PolicyDiagnosticExecutionCause,
    ) {
        self.causes.insert_with_execution_cause(code, impact, cause);
    }
    #[doc(hidden)]
    pub fn record_reason_cause(
        &mut self,
        code: &PolicyDiagnosticCode,
        cause: PolicyDiagnosticExecutionCause,
        reason: crate::PolicyIncompleteReason,
    ) {
        self.causes.insert_with_origin(
            code,
            PolicyDiagnosticImpact::RunIncomplete,
            cause,
            PolicyCauseOrigin(OriginEvidence::Reason(reason)),
        );
    }
    #[doc(hidden)]
    pub fn record_query_cause(
        &mut self,
        code: CodeQueryDiagnosticCode,
        impact: PolicyDiagnosticImpact,
    ) {
        self.causes.insert_query(code, impact);
    }
    #[doc(hidden)]
    pub fn record_query_diagnostic(
        &mut self,
        diagnostic: &brokk_bifrost_rql_api::structural::results::CodeQueryDiagnostic,
        impact: PolicyDiagnosticImpact,
    ) {
        self.causes.insert_index(
            diagnostic.code as usize,
            impact,
            PolicyDiagnosticExecutionCause::Known(diagnostic.incompleteness.execution_cause()),
            PolicyCauseOrigin(OriginEvidence::DiagnosticCode(diagnostic.code.as_str())),
        );
    }
    #[doc(hidden)]
    pub fn push(&mut self, diagnostic: PolicyDiagnostic) {
        self.record_diagnostic(&diagnostic);
        self.entries.push(diagnostic);
    }
    /// Append an admitted detail whose exact typed cause was already recorded.
    #[doc(hidden)]
    pub fn push_recorded(&mut self, diagnostic: PolicyDiagnostic) {
        assert!(
            self.causes.contains(&diagnostic),
            "recorded detail must have its exact cause"
        );
        self.entries.push(diagnostic);
    }
    #[doc(hidden)]
    pub fn record_diagnostic(&mut self, diagnostic: &PolicyDiagnostic) {
        self.causes.insert_with_execution_cause(
            &diagnostic.code,
            diagnostic.impact,
            diagnostic.execution_cause,
        );
    }
    #[doc(hidden)]
    pub fn replace(&mut self, index: usize, diagnostic: PolicyDiagnostic) {
        self.record_diagnostic(&diagnostic);
        self.entries[index] = diagnostic;
    }
    #[doc(hidden)]
    pub fn extend(&mut self, diagnostics: impl IntoIterator<Item = PolicyDiagnostic>) {
        for diagnostic in diagnostics {
            self.push(diagnostic);
        }
    }
    #[doc(hidden)]
    pub fn pop(&mut self) -> Option<PolicyDiagnostic> {
        let diagnostic = self.entries.pop();
        if let Some(diagnostic) = &diagnostic {
            self.record_omitted_severity(diagnostic.severity());
        }
        diagnostic
    }
    #[doc(hidden)]
    pub fn truncate(&mut self, len: usize) {
        if let Some(severity) = self
            .entries
            .iter()
            .skip(len)
            .map(PolicyDiagnostic::severity)
            .max()
        {
            self.record_omitted_severity(severity);
        }
        self.entries.truncate(len);
    }
    #[doc(hidden)]
    pub fn clear(&mut self) {
        self.truncate(0);
    }
    #[doc(hidden)]
    pub fn dedup(&mut self) {
        merge_duplicate_policy_diagnostics(&mut self.entries);
    }
    #[doc(hidden)]
    pub fn sort_by(
        &mut self,
        compare: impl FnMut(&PolicyDiagnostic, &PolicyDiagnostic) -> std::cmp::Ordering,
    ) {
        self.entries.sort_by(compare);
    }
    /// Remove diagnostics superseded by semantic evidence, without claiming
    /// any loss to a retention budget.
    #[doc(hidden)]
    pub fn retain_semantic_diagnostics(&mut self, f: impl FnMut(&PolicyDiagnostic) -> bool) {
        self.entries.retain(f);
    }
    /// These diagnostics describe semantic incompleteness superseded by a
    /// failure. Selecting the failed-run presentation is not a retention cut.
    #[doc(hidden)]
    pub fn retain_failed_run_diagnostics(&mut self) {
        self.entries.retain(|diagnostic| {
            !matches!(
                diagnostic.impact(),
                PolicyDiagnosticImpact::RunIncomplete
                    | PolicyDiagnosticImpact::DeclaredNonExhaustive
            )
        });
    }
    #[doc(hidden)]
    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }
    #[doc(hidden)]
    pub fn reserve_exact(&mut self, additional: usize) {
        self.entries.reserve_exact(additional);
    }
}
impl RetainedSize for PolicyDiagnostics {
    fn retained_size(&self) -> usize {
        size_of::<Self>() + retained_extra(&self.entries)
    }
}
impl std::ops::Deref for PolicyDiagnostics {
    type Target = [PolicyDiagnostic];
    fn deref(&self) -> &Self::Target {
        &self.entries
    }
}
impl From<Vec<PolicyDiagnostic>> for PolicyDiagnostics {
    fn from(entries: Vec<PolicyDiagnostic>) -> Self {
        entries.into_iter().collect()
    }
}
impl FromIterator<PolicyDiagnostic> for PolicyDiagnostics {
    fn from_iter<T: IntoIterator<Item = PolicyDiagnostic>>(iter: T) -> Self {
        let mut result = Self::new();
        result.extend(iter);
        result
    }
}
impl<'a> IntoIterator for &'a PolicyDiagnostics {
    type Item = &'a PolicyDiagnostic;
    type IntoIter = std::slice::Iter<'a, PolicyDiagnostic>;
    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

/// One endpoint selector whose discovery did not finish, summarized for a
/// person: which endpoint, how many diagnostics of each code, and the source
/// sites those diagnostics named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySelectorGapSummary {
    endpoint: String,
    codes: Vec<(String, u64)>,
    sites: Vec<(String, Option<usize>)>,
}

impl PolicySelectorGapSummary {
    /// `codes` and `sites` may repeat; they are counted and deduplicated here.
    pub fn new(
        endpoint: impl Into<String>,
        codes: impl IntoIterator<Item = String>,
        sites: impl IntoIterator<Item = (String, Option<usize>)>,
    ) -> Self {
        let mut counts = Vec::<(String, u64)>::new();
        for code in codes {
            match counts.iter_mut().find(|(known, _)| *known == code) {
                Some((_, count)) => *count = count.saturating_add(1),
                None => counts.push((code, 1)),
            }
        }
        counts.sort();
        let mut sites = sites.into_iter().collect::<Vec<_>>();
        sites.sort();
        sites.dedup();
        Self {
            endpoint: endpoint.into(),
            codes: counts,
            sites,
        }
    }

    /// The endpoint's role and display name, such as `source Foo.bar()`.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Each diagnostic code with the number of diagnostics that carried it,
    /// sorted by code.
    pub fn codes(&self) -> &[(String, u64)] {
        &self.codes
    }

    /// Distinct workspace-relative paths, each with its one-based line when
    /// the diagnostic named an exact site rather than only a file; sorted.
    pub fn sites(&self) -> &[(String, Option<usize>)] {
        &self.sites
    }
}

impl PolicyDiagnostic {
    #[doc(hidden)]
    pub fn budget_refusals(&self) -> &[String] {
        &self.budget_refusals
    }
    #[doc(hidden)]
    pub const fn execution_cause(&self) -> PolicyDiagnosticExecutionCause {
        self.execution_cause
    }
    #[doc(hidden)]
    pub fn set_policy_execution_cause(&mut self, cause: PolicyDiagnosticExecutionCause) {
        assert!(
            !matches!(self.code, PolicyDiagnosticCode::InternalError { .. })
                || cause != PolicyDiagnosticExecutionCause::Known(None),
            "an internal error cannot be deterministic"
        );
        self.execution_cause = cause;
    }

    /// One diagnostic whose reason family is its code.
    ///
    /// Use [`PolicyDiagnostic::try_new_in_family`] when the message repeats one
    /// named reason across many sites and only the site differs; the family is
    /// what a capped report keeps a count of.
    pub fn try_new(
        code: PolicyDiagnosticCode,
        severity: PolicyDiagnosticSeverity,
        impact: PolicyDiagnosticImpact,
        message: impl Into<String>,
        primary: Option<PolicySourceLocation>,
        related: Vec<RelatedPolicyLocation>,
        omitted_related_locations_lower_bound: RelatedLocationOmissions,
    ) -> Result<Self, ReportValueError> {
        let family = code.stable_label();
        Self::try_new_in_family(
            code,
            severity,
            impact,
            family,
            message,
            primary,
            related,
            omitted_related_locations_lower_bound,
        )
    }

    /// One diagnostic that declares the reason family its message belongs to.
    ///
    /// `family` must name only the repeating reason, never the per-site
    /// procedure, path, or count: a corpus-scale run produces one diagnostic
    /// per site, and the per-policy diagnostic cap then drops all but the first
    /// `max_diagnostics` of them. Folding the capped list by family is what
    /// keeps every reason visible with its count (#2356).
    #[allow(clippy::too_many_arguments)]
    pub fn try_new_in_family(
        code: PolicyDiagnosticCode,
        severity: PolicyDiagnosticSeverity,
        impact: PolicyDiagnosticImpact,
        family: impl Into<String>,
        message: impl Into<String>,
        primary: Option<PolicySourceLocation>,
        mut related: Vec<RelatedPolicyLocation>,
        omitted_related_locations_lower_bound: RelatedLocationOmissions,
    ) -> Result<Self, ReportValueError> {
        let mut message = message.into();
        let mut family = family.into();
        validate_report_prose(&message)?;
        validate_report_prose(&family)?;
        tighten_string(&mut message);
        tighten_string(&mut family);
        if related.len() > MAX_RELATED_LOCATIONS {
            return Err(ReportValueError::TooManyItems {
                field: "diagnostic_related_locations",
                max_items: MAX_RELATED_LOCATIONS,
            });
        }
        related.sort();
        related.dedup();
        tighten_vec(&mut related);
        // A typed store failure is known execution dependence. Its producer
        // supplies no finer derivation cause, so retain the existing core
        // ExecutionCause::Other meaning (reuse_verdict.rs:14-18).
        let execution_cause = if matches!(&code, PolicyDiagnosticCode::InternalError { .. }) {
            assert_eq!(impact, PolicyDiagnosticImpact::RunFailed);
            PolicyDiagnosticExecutionCause::Other
        } else {
            PolicyDiagnosticExecutionCause::Unknown
        };
        Ok(Self {
            code,
            severity,
            impact,
            execution_cause,
            family,
            message,
            family_count: 1,
            rendered_family_count: 1,
            merged_distinct_details: false,
            exhausted_roots: Vec::new(),
            budget_refusals: Vec::new(),
            primary,
            related,
            omitted_related_locations_lower_bound,
            refusal_omissions: None,
            selector_gap: None,
        })
    }

    #[doc(hidden)]
    pub fn with_execution_cause(
        self,
        cause: Option<brokk_bifrost_rql_api::structural::results::DiagnosticExecutionCause>,
    ) -> Self {
        self.with_policy_execution_cause(PolicyDiagnosticExecutionCause::Known(cause))
    }

    #[doc(hidden)]
    pub fn with_policy_execution_cause(mut self, cause: PolicyDiagnosticExecutionCause) -> Self {
        assert!(
            !matches!(self.code, PolicyDiagnosticCode::InternalError { .. })
                || cause != PolicyDiagnosticExecutionCause::Known(None),
            "an internal error cannot be deterministic"
        );
        self.execution_cause = cause;
        self
    }

    /// Representative admission witnesses; the run retains every refused lane.
    pub fn exhausted_roots(
        &self,
    ) -> &[brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot] {
        &self.exhausted_roots
    }

    #[doc(hidden)]
    pub fn with_exhausted_roots(
        mut self,
        roots: Vec<brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot>,
    ) -> Self {
        self.budget_refusals = roots
            .iter()
            .filter(|root| root.is_budget_refusal())
            .map(|root| root.lane.clone())
            .collect();
        self.budget_refusals.sort();
        self.budget_refusals.dedup();
        tighten_vec(&mut self.budget_refusals);
        self.exhausted_roots.clear();
        for root in roots {
            self.retain_exhausted_root_witness(root);
        }
        tighten_vec(&mut self.exhausted_roots);
        self
    }

    fn retain_exhausted_root_witness(
        &mut self,
        mut root: brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot,
    ) {
        // Match report prose normalization: spare producer capacity must not
        // decide which otherwise identical witness fits the retained bytes.
        tighten_string(&mut root.path);
        tighten_string(&mut root.lane);
        if let Some(procedure) = &mut root.procedure {
            tighten_string(procedure);
        }
        if let Some(stage) = &mut root.stage {
            tighten_string(stage);
        }
        // A family can cover arbitrarily many sites. Retain one witness per
        // lane, bounded in both count and owned bytes, independently of the
        // complete refused-lane set carried into the run.
        if let Some(index) = self
            .exhausted_roots
            .iter()
            .position(|known| known.lane == root.lane)
        {
            if exhausted_root_detail_key(&root)
                < exhausted_root_detail_key(&self.exhausted_roots[index])
            {
                let other_bytes = self
                    .exhausted_roots
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != index)
                    .map(|(_, value)| value.retained_size())
                    .sum::<usize>();
                if other_bytes.saturating_add(root.retained_size()) <= MAX_REPORT_PROSE_BYTES {
                    self.exhausted_roots[index] = root;
                }
            }
            return;
        }
        let retained_bytes = self
            .exhausted_roots
            .iter()
            .map(RetainedSize::retained_size)
            .sum::<usize>();
        if self.exhausted_roots.len() < MAX_RELATED_LOCATIONS
            && !self
                .exhausted_roots
                .iter()
                .any(|known| known.lane == root.lane)
            && retained_bytes.saturating_add(root.retained_size()) <= MAX_REPORT_PROSE_BYTES
        {
            self.exhausted_roots.push(root);
        }
    }

    pub fn with_selector_gap(mut self, summary: PolicySelectorGapSummary) -> Self {
        self.selector_gap = Some(summary);
        self
    }

    /// The advisory a policy publishes when one of its own selections matched
    /// nothing in the scanned workspace.
    ///
    /// Nothing about such a run is incomplete: zero findings over an empty
    /// selection is the correct answer, and downgrading the completion would
    /// make an honest negative unusable. What the run must not do is look like
    /// a run that proved something about rows it did find, so the note is
    /// advisory and the verdict stays clean and complete (#2659).
    ///
    /// The taint evaluator states this for an endpoint set that bound nothing,
    /// and the relational evaluator for an assertion whose group relation held
    /// no group at all. The code, severity and impact are the contract, so they
    /// live here and neither side restates them.
    pub fn empty_selection(message: impl Into<String>) -> Result<Self, ReportValueError> {
        Self::try_new(
            PolicyDiagnosticCode::EmptySelection,
            PolicyDiagnosticSeverity::Note,
            PolicyDiagnosticImpact::Advisory,
            message,
            None,
            Vec::new(),
            RelatedLocationOmissions::Known(0),
        )
        .map(|diagnostic| diagnostic.with_execution_cause(None))
    }

    /// One location-free diagnostic whose message is bounded, never rejected.
    ///
    /// A run-level failure explanation must not be dropped for being too
    /// long: the refusal it explains is often the only account of a whole
    /// run's outcome (#2779 shipped a 455-case category refusal with an
    /// empty diagnostics list exactly this way). Oversized prose is cut at a
    /// char boundary and marked, and construction cannot fail.
    pub fn new_bounded(
        code: PolicyDiagnosticCode,
        severity: PolicyDiagnosticSeverity,
        impact: PolicyDiagnosticImpact,
        message: impl Into<String>,
    ) -> Self {
        let message = bounded_report_prose(message);
        Self::try_new(
            code,
            severity,
            impact,
            message,
            None,
            Vec::new(),
            RelatedLocationOmissions::Known(0),
        )
        .expect("a bounded location-free diagnostic must construct")
    }

    pub const fn code(&self) -> &PolicyDiagnosticCode {
        &self.code
    }

    pub fn family(&self) -> &str {
        &self.family
    }

    /// Aggregate losses without allocating one diagnostic per lost candidate.
    #[doc(hidden)]
    pub fn with_family_count(mut self, count: u64) -> Self {
        assert!(count > 0, "a diagnostic represents at least one occurrence");
        self.family_count = count;
        self.rendered_family_count = count;
        self
    }

    pub const fn merged_distinct_details(&self) -> bool {
        self.merged_distinct_details
    }

    pub const fn rendered_family_count(&self) -> u64 {
        self.rendered_family_count
    }

    fn add_occurrences(&mut self, other: &Self) {
        self.execution_cause = match (self.execution_cause, other.execution_cause) {
            (
                known @ PolicyDiagnosticExecutionCause::Known(_),
                PolicyDiagnosticExecutionCause::Unknown,
            )
            | (
                PolicyDiagnosticExecutionCause::Unknown,
                known @ PolicyDiagnosticExecutionCause::Known(_),
            ) => known,
            (left, right) => left.max(right),
        };
        self.merged_distinct_details |= other.merged_distinct_details;
        self.family_count = self.family_count.saturating_add(other.family_count);
        if self.rendered_family_count > 1 || other.rendered_family_count > 1 {
            self.rendered_family_count = self.family_count;
        }
    }

    pub const fn family_count(&self) -> u64 {
        self.family_count
    }

    pub const fn severity(&self) -> PolicyDiagnosticSeverity {
        self.severity
    }

    pub const fn impact(&self) -> PolicyDiagnosticImpact {
        self.impact
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    #[doc(hidden)]
    pub fn with_refusal_subjects(
        mut self,
        primary: Option<PolicySourceLocation>,
        related: Vec<RelatedPolicyLocation>,
        omissions: CallBindingRefusalOmissions,
        reason: &str,
    ) -> Self {
        self.primary = primary;
        self.related = related;
        self.omitted_related_locations_lower_bound = RelatedLocationOmissions::Known(
            omissions
                .bound_trimmed
                .saturating_add(omissions.unrepresentable_path),
        );
        self.refusal_omissions = Some(omissions);
        self.message = bounded_report_prose(format!("{}\n{}", self.message, reason));
        self
    }

    pub const fn refusal_omissions(&self) -> Option<&CallBindingRefusalOmissions> {
        self.refusal_omissions.as_ref()
    }

    pub const fn primary(&self) -> Option<&PolicySourceLocation> {
        self.primary.as_ref()
    }

    pub fn related(&self) -> &[RelatedPolicyLocation] {
        &self.related
    }

    pub const fn omitted_related_locations_lower_bound(&self) -> RelatedLocationOmissions {
        self.omitted_related_locations_lower_bound
    }

    pub const fn selector_gap(&self) -> Option<&PolicySelectorGapSummary> {
        self.selector_gap.as_ref()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub const fn execution_cause_for_test(&self) -> PolicyDiagnosticExecutionCause {
        self.execution_cause
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_message_for_test(&mut self, message: String) {
        self.message = message;
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_primary_for_test(&mut self, primary: Option<PolicySourceLocation>) {
        self.primary = primary;
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_execution_cause_for_test(&mut self, cause: PolicyDiagnosticExecutionCause) {
        self.execution_cause = cause;
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_exhausted_roots_for_test(
        &mut self,
        roots: Vec<brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot>,
    ) {
        self.exhausted_roots = roots;
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn set_omitted_related_locations_lower_bound_for_test(
        &mut self,
        omissions: RelatedLocationOmissions,
    ) {
        self.omitted_related_locations_lower_bound = omissions;
    }
}

/// Attribution is mandatory only for a policy typestate-partial diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TypestatePartialScope {
    Evaluation,
    Root { subject_key: AnalysisSubjectRef },
}

/// A raw RQL partial cannot cross the policy boundary without attribution.
/// Other codes use a private validated payload and cannot carry a scope.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "code")]
pub enum PolicyCodeQueryDiagnostic {
    #[serde(rename = "typestate_analysis_partial")]
    TypestatePartial { scope: TypestatePartialScope },
    #[serde(untagged)]
    Other(OtherPolicyCodeQueryDiagnostic),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct OtherPolicyCodeQueryDiagnostic {
    code: CodeQueryDiagnosticCode,
}

impl TryFrom<CodeQueryDiagnosticCode> for PolicyCodeQueryDiagnostic {
    type Error = ReportValueError;

    fn try_from(code: CodeQueryDiagnosticCode) -> Result<Self, Self::Error> {
        if code == CodeQueryDiagnosticCode::TypestateAnalysisPartial {
            return Err(ReportValueError::TypestatePartialScopeRequired);
        }
        Ok(Self::Other(OtherPolicyCodeQueryDiagnostic { code }))
    }
}

impl PolicyCodeQueryDiagnostic {
    pub fn raw_code(&self) -> CodeQueryDiagnosticCode {
        match self {
            Self::TypestatePartial { .. } => CodeQueryDiagnosticCode::TypestateAnalysisPartial,
            Self::Other(other) => other.code,
        }
    }

    pub fn as_str(&self) -> &'static str {
        self.raw_code().as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyDiagnosticCode {
    CodeQuery {
        #[serde(flatten)]
        code: PolicyCodeQueryDiagnostic,
    },
    UnsupportedAnalysis,
    StableAnchorUnavailable,
    EndpointDominanceUndecidable,
    EvaluationFailure,
    InternalError {
        cause: PolicyInternalErrorCause,
        policy_id: PolicyId,
        error: String,
    },
    /// A declared selection bound no location in the scanned workspace, so the
    /// verdict it participates in is vacuous rather than proven (#2659). The
    /// run stays honest about what it did -- zero findings over an empty
    /// selection is still a correct verdict -- but the report says the
    /// selection was empty instead of looking identical to a proven-clean run.
    EmptySelection,
    /// A Match `:guard-barriers` entry referenced a relation without a
    /// registered removal vocabulary or an unknown removal kind at load time.
    GuardRemovalVocabularyNote,
    /// The policy declared `(on-unknown :verdict fail-closed)` and its run
    /// could not reach a verdict, so the blocked verdict gates as a failure
    /// and this diagnostic names the unknowns that blocked it (#2506).
    UnknownVerdictFailClosed,
    BatchFindingLimit,
    ReportRetentionBudget,
    CvssVariantBudget,
    ProjectionScenarioMembershipBudget,
    OrganizationalRiskOverlayBudget,
    /// Two or more findings of one run share a finding id. Both are kept and
    /// the run goes on; this advisory names the rule and their anchors so the
    /// collision can be fixed (#12029).
    DuplicateFindingId,
}

impl PolicyDiagnosticCode {
    /// The stable rendering label and default diagnostic reason family.
    pub fn stable_label(&self) -> String {
        match self {
            Self::CodeQuery { code } => format!("code_query/{}", code.as_str()),
            code => code.cause_label().to_owned(),
        }
    }
    fn cause_label(&self) -> &'static str {
        match self {
            Self::CodeQuery { code } => code.as_str(),
            Self::UnsupportedAnalysis => "unsupported_analysis",
            Self::StableAnchorUnavailable => "stable_anchor_unavailable",
            Self::EndpointDominanceUndecidable => "endpoint_dominance_undecidable",
            Self::InternalError { .. } => "internal_error",
            Self::EvaluationFailure => "evaluation_failure",
            Self::EmptySelection => "empty_selection",
            Self::GuardRemovalVocabularyNote => "guard_removal_vocabulary_note",
            Self::UnknownVerdictFailClosed => "unknown_verdict_fail_closed",
            Self::BatchFindingLimit => "batch_finding_limit",
            Self::ReportRetentionBudget => "report_retention_budget",
            Self::CvssVariantBudget => "cvss_variant_budget",
            Self::ProjectionScenarioMembershipBudget => "projection_scenario_membership_budget",
            Self::OrganizationalRiskOverlayBudget => "organizational_risk_overlay_budget",
            Self::DuplicateFindingId => "duplicate_finding_id",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyInternalErrorCause {
    StoreRead,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDiagnosticImpact {
    Advisory,
    DeclaredNonExhaustive,
    FindingPartial,
    RunIncomplete,
    RunUnsupported,
    RunFailed,
}

#[doc(hidden)]
pub fn insert_policy_diagnostic_bounded(
    diagnostics: &mut PolicyDiagnostics,
    diagnostic: PolicyDiagnostic,
    max_diagnostics: usize,
) -> bool {
    let truncated = normalize_policy_diagnostics_bounded(diagnostics, max_diagnostics);
    if let Some(index) = diagnostics
        .iter()
        .position(|current| current.same_detail(&diagnostic))
    {
        diagnostics.record_diagnostic(&diagnostic);
        diagnostics.entries[index].add_occurrences(&diagnostic);
        if diagnostics.folded {
            diagnostics.entries[index].rendered_family_count =
                diagnostics.entries[index].family_count;
        }
        return truncated;
    }
    diagnostics.push(diagnostic);
    truncated | normalize_policy_diagnostics_bounded(diagnostics, max_diagnostics)
}

#[doc(hidden)]
pub fn normalize_policy_diagnostics_bounded(
    diagnostics: &mut PolicyDiagnostics,
    max_diagnostics: usize,
) -> bool {
    diagnostics.sort_by(compare_policy_diagnostics);
    diagnostics.dedup();
    diagnostics.folded |= diagnostics.len() > max_diagnostics;
    if !diagnostics.folded {
        return false;
    }
    // A corpus produces one diagnostic per site, so a plain truncation here
    // kept whichever reasons sorted first and silently dropped every later
    // one: the report then named some abstention causes and hid the rest
    // (#2356). Folding by declared reason family keeps every cause with the
    // count of the sites it covers, and only then does the cap apply.
    if let Some(severity) = fold_policy_diagnostics_by_family(&mut diagnostics.entries) {
        diagnostics.record_folded_severity(severity);
    }
    if diagnostics.len() > max_diagnostics {
        diagnostics.truncate(max_diagnostics);
    }
    true
}

/// Collapse a diagnostic list to one entry per reason family, summing how many
/// produced diagnostics each family covers.
///
/// A family is (`family`, `code`, `severity`, `impact`, `execution_cause`). `family`
/// names the repeating reason, never a site (see `try_new_in_family`), so the
/// number of families is bounded by the producers' declared reasons and does
/// not grow with repository size; only `family_count` does, and it is exact.
///
/// A family whose distinct entries are merged gets the family label as its
/// message and loses its related locations and per-site message, because those
/// named one site and cannot stand for many. It keeps one representative
/// primary location: the minimum real primary over every diagnostic it covers
/// (a missing primary never wins over a location), which
/// is independent of production order, folding order and warm or fresh
/// evaluation. A one-member family stays verbatim, including a producer-supplied
/// summary that already represents multiple occurrences.
fn fold_policy_diagnostics_by_family(
    diagnostics: &mut Vec<PolicyDiagnostic>,
) -> Option<PolicyDiagnosticSeverity> {
    let mut worst = None;
    let mut folded = Vec::<(PolicyDiagnostic, bool)>::new();
    for diagnostic in std::mem::take(diagnostics) {
        // A folded entry already carries its omission knowledge, so refolding
        // it must not change it: the result is the same whether a list is
        // folded at once or one diagnostic at a time (#13204).
        match folded.iter_mut().find(|(candidate, _)| {
            candidate.family == diagnostic.family
                && candidate.code == diagnostic.code
                && candidate.severity == diagnostic.severity
                && candidate.impact == diagnostic.impact
                && candidate.execution_cause == diagnostic.execution_cause
        }) {
            Some((existing, merged)) => {
                *merged = true;
                existing.merged_distinct_details = true;
                worst = worst.max(Some(diagnostic.severity()));
                existing.add_occurrences(&diagnostic);
                existing.rendered_family_count = existing.family_count;
                existing.budget_refusals.extend(diagnostic.budget_refusals);
                existing.budget_refusals.sort();
                existing.budget_refusals.dedup();
                tighten_vec(&mut existing.budget_refusals);
                for root in diagnostic.exhausted_roots {
                    existing.retain_exhausted_root_witness(root);
                }
                tighten_vec(&mut existing.exhausted_roots);
                let merged_omissions = match (
                    existing.omitted_related_locations_lower_bound,
                    diagnostic.omitted_related_locations_lower_bound,
                ) {
                    (RelatedLocationOmissions::Known(0), RelatedLocationOmissions::Known(0))
                        if existing.related.is_empty() && diagnostic.related.is_empty() =>
                    {
                        RelatedLocationOmissions::Known(0)
                    }
                    _ => RelatedLocationOmissions::Unknown,
                };
                existing.related.clear();
                existing.primary = match (existing.primary.take(), diagnostic.primary) {
                    (Some(left), Some(right)) => Some(left.min(right)),
                    (left, right) => left.or(right),
                };
                existing.omitted_related_locations_lower_bound = merged_omissions;
                let has_non_utf8_refusal = existing
                    .refusal_omissions
                    .is_some_and(|omissions| omissions.has_non_utf8_refusal)
                    || diagnostic
                        .refusal_omissions
                        .is_some_and(|omissions| omissions.has_non_utf8_refusal);
                existing.refusal_omissions =
                    if merged_omissions == RelatedLocationOmissions::Known(0) {
                        // Keep an already rendered zero inventory; only the
                        // native-name presence flag needs to be joined.
                        existing
                            .refusal_omissions
                            .or(diagnostic.refusal_omissions)
                            .map(|mut omissions| {
                                omissions.has_non_utf8_refusal = has_non_utf8_refusal;
                                omissions
                            })
                    } else {
                        None
                    };
            }
            None => folded.push((diagnostic, false)),
        }
    }
    for (entry, merged) in &mut folded {
        entry.rendered_family_count = entry.family_count;
        if *merged {
            entry.message = entry.family.clone();
            if !entry.related.is_empty()
                && entry.omitted_related_locations_lower_bound == RelatedLocationOmissions::Known(0)
            {
                entry.omitted_related_locations_lower_bound = RelatedLocationOmissions::Unknown;
            }
            entry.related = Vec::new();
            if entry.omitted_related_locations_lower_bound == RelatedLocationOmissions::Unknown {
                entry.refusal_omissions = None;
            }
            entry.selector_gap = None;
        }
    }
    let mut entries: Vec<_> = folded.into_iter().map(|(entry, _)| entry).collect();
    entries.sort_by(compare_policy_diagnostics);
    *diagnostics = entries;
    worst
}

pub(crate) fn merge_duplicate_policy_diagnostics(diagnostics: &mut Vec<PolicyDiagnostic>) {
    diagnostics.dedup_by(|incoming, retained| {
        if retained.same_detail(incoming) {
            retained.add_occurrences(incoming);
            true
        } else {
            false
        }
    });
}

#[doc(hidden)]
pub fn compare_policy_diagnostics(
    left: &PolicyDiagnostic,
    right: &PolicyDiagnostic,
) -> std::cmp::Ordering {
    (
        &left.code,
        left.severity,
        left.impact,
        &left.family,
        &left.message,
        &left.primary,
        &left.related,
    )
        .cmp(&(
            &right.code,
            right.severity,
            right.impact,
            &right.family,
            &right.message,
            &right.primary,
            &right.related,
        ))
        .then_with(|| {
            left.exhausted_roots
                .iter()
                .map(exhausted_root_detail_key)
                .cmp(right.exhausted_roots.iter().map(exhausted_root_detail_key))
        })
        .then_with(|| left.budget_refusals.cmp(&right.budget_refusals))
        .then_with(|| {
            omission_detail_key(left.omitted_related_locations_lower_bound).cmp(
                &omission_detail_key(right.omitted_related_locations_lower_bound),
            )
        })
        .then_with(|| {
            left.refusal_omissions
                .map(|value| {
                    (
                        value.bound_trimmed,
                        value.unrepresentable_path,
                        value.has_non_utf8_refusal,
                    )
                })
                .cmp(&right.refusal_omissions.map(|value| {
                    (
                        value.bound_trimmed,
                        value.unrepresentable_path,
                        value.has_non_utf8_refusal,
                    )
                }))
        })
        .then_with(|| {
            left.selector_gap
                .as_ref()
                .map(|gap| (&gap.endpoint, &gap.codes, &gap.sites))
                .cmp(
                    &right
                        .selector_gap
                        .as_ref()
                        .map(|gap| (&gap.endpoint, &gap.codes, &gap.sites)),
                )
        })
        .then_with(|| left.execution_cause.cmp(&right.execution_cause))
}

// These keys cover the remaining same_detail fields without allocating a
// serialized key or retaining per-site history. Multiplicity is not detail.
fn exhausted_root_detail_key(
    root: &brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot,
) -> impl Ord + '_ {
    (
        &root.path,
        &root.procedure,
        &root.lane,
        &root.stage,
        root.budget.map(|value| (value.consumed, value.limit)),
        root.charge.map(|value| (value.attempted, value.limit)),
        root.feedback_iteration,
    )
}

fn omission_detail_key(omissions: RelatedLocationOmissions) -> Option<u64> {
    match omissions {
        RelatedLocationOmissions::Known(count) => Some(count),
        RelatedLocationOmissions::Unknown => None,
    }
}

#[doc(hidden)]
pub fn bounded_report_prose(message: impl Into<String>) -> String {
    const TRUNCATION_MARKER: &str = " [truncated]";
    let mut message = message.into();
    if message.len() > MAX_REPORT_PROSE_BYTES {
        let mut boundary = MAX_REPORT_PROSE_BYTES - TRUNCATION_MARKER.len();
        while boundary > 0 && !message.is_char_boundary(boundary) {
            boundary -= 1;
        }
        message.truncate(boundary);
        message.push_str(TRUNCATION_MARKER);
    }
    message
}

impl RetainedSize for PolicyDiagnosticCode {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::CodeQuery {
                code:
                    PolicyCodeQueryDiagnostic::TypestatePartial {
                        scope: TypestatePartialScope::Root { subject_key },
                    },
            } => retained_extra(subject_key),
            Self::InternalError {
                policy_id, error, ..
            } => retained_extra(policy_id).saturating_add(error.capacity()),
            _ => 0,
        })
    }
}

impl RetainedSize for PolicySelectorGapSummary {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.endpoint.capacity())
            .saturating_add(
                self.codes
                    .capacity()
                    .saturating_mul(size_of::<(String, u64)>())
                    .saturating_add(
                        self.codes
                            .iter()
                            .map(|(code, _)| code.capacity())
                            .sum::<usize>(),
                    ),
            )
            .saturating_add(
                self.sites
                    .capacity()
                    .saturating_mul(size_of::<(String, Option<usize>)>())
                    .saturating_add(
                        self.sites
                            .iter()
                            .map(|(site, _)| site.capacity())
                            .sum::<usize>(),
                    ),
            )
    }
}

impl RetainedSize for PolicyDiagnostic {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.code))
            .saturating_add(self.family.capacity())
            .saturating_add(self.message.capacity())
            .saturating_add(retained_extra(&self.exhausted_roots))
            .saturating_add(retained_extra(&self.budget_refusals))
            .saturating_add(retained_extra(&self.primary))
            .saturating_add(retained_extra(&self.related))
            .saturating_add(retained_extra(&self.selector_gap))
    }
}

impl RetainedSize for PolicyDiagnosticImpact {}

#[cfg(test)]
mod origin_tests {
    use super::*;

    #[test]
    fn bounded_origin_merge_is_order_independent() {
        let producers = [
            PolicyCauseOrigin(OriginEvidence::DiagnosticCode("evaluation_failure")),
            PolicyCauseOrigin(OriginEvidence::DiagnosticCode("empty_selection")),
            PolicyCauseOrigin(OriginEvidence::Reason(
                crate::PolicyIncompleteReason::Cancelled,
            )),
            PolicyCauseOrigin(OriginEvidence::Reason(
                crate::PolicyIncompleteReason::DeadlineExceeded,
            )),
            PolicyCauseOrigin(OriginEvidence::Reason(
                crate::PolicyIncompleteReason::FactNodeBudget,
            )),
        ];
        let mut left = PolicyDiagnosticCauses::default();
        let mut right = PolicyDiagnosticCauses::default();
        for producer in producers {
            left.insert_with_origin(
                &PolicyDiagnosticCode::EvaluationFailure,
                PolicyDiagnosticImpact::RunIncomplete,
                PolicyDiagnosticExecutionCause::Unknown,
                producer,
            );
        }
        for producer in producers.into_iter().rev() {
            let mut singleton = PolicyDiagnosticCauses::default();
            singleton.insert_with_origin(
                &PolicyDiagnosticCode::EvaluationFailure,
                PolicyDiagnosticImpact::RunIncomplete,
                PolicyDiagnosticExecutionCause::Unknown,
                producer,
            );
            right.union(&singleton);
        }
        assert_eq!(
            serde_json::to_vec(&left).unwrap(),
            serde_json::to_vec(&right).unwrap()
        );
        assert_eq!(
            left.store.as_ref().unwrap().pairs.len(),
            1,
            "one cause key uses one sparse entry"
        );
        assert_eq!(right.store.as_ref().unwrap().pairs.len(), 1);
        assert_eq!(left.retained_size(), right.retained_size());
        assert_eq!(left.retained_size(), left.clone().retained_size());
        assert_eq!(right.retained_size(), right.clone().retained_size());
        let value = serde_json::to_value(left).unwrap();
        assert_eq!(value[0]["origins"].as_array().unwrap().len(), 4);
        assert_eq!(value[0]["origins_truncated"], true);
        let mut last = PolicyDiagnosticCauses::default();
        let last_pair = CAUSE_PAIRS - 1;
        let bit = last_pair * DIAGNOSTIC_IMPACTS.len() + DIAGNOSTIC_IMPACTS.len() - 1;
        assert_eq!(bit / 64, DIAGNOSTIC_CAUSE_WORDS - 1);
        last.insert_index(
            DIAGNOSTIC_CODE_COUNT - 1,
            PolicyDiagnosticImpact::RunFailed,
            DIAGNOSTIC_EXECUTION_CAUSES[DIAGNOSTIC_EXECUTION_CAUSES.len() - 1],
            PolicyCauseOrigin(OriginEvidence::DiagnosticCode("evaluation_failure")),
        );
        let mut merged = PolicyDiagnosticCauses::default();
        merged.union(&last);
        assert_eq!(last, merged);
        assert_eq!(
            serde_json::to_vec(&last).unwrap(),
            serde_json::to_vec(&merged.clone()).unwrap()
        );
    }

    #[test]
    fn full_origin_store_has_constant_bound() {
        let producers = [
            PolicyCauseOrigin(OriginEvidence::DiagnosticCode("evaluation_failure")),
            PolicyCauseOrigin(OriginEvidence::DiagnosticCode("empty_selection")),
            PolicyCauseOrigin(OriginEvidence::Reason(
                crate::PolicyIncompleteReason::Cancelled,
            )),
            PolicyCauseOrigin(OriginEvidence::Reason(
                crate::PolicyIncompleteReason::FactNodeBudget,
            )),
        ];
        let mut causes = PolicyDiagnosticCauses::default();
        assert!(causes.store.is_none(), "healthy sets allocate nothing");
        for code in 0..DIAGNOSTIC_CODE_COUNT {
            for &cause in DIAGNOSTIC_EXECUTION_CAUSES {
                for producer in producers {
                    causes.insert_index(code, PolicyDiagnosticImpact::RunFailed, cause, producer);
                }
            }
        }
        let store = causes.store.as_ref().unwrap();
        assert!(
            store
                .pairs
                .iter()
                .all(|(_, origins)| origins.len == 4 && !origins.truncated)
        );
        assert_eq!(store.pairs.len(), CAUSE_PAIRS);
        assert!(store.pairs.capacity() <= CAUSE_PAIRS);
        assert_eq!(
            store.pairs.len() * size_of::<(u16, CauseOrigins)>(),
            CAUSE_PAIRS * size_of::<(u16, CauseOrigins)>()
        );
        assert_eq!(
            size_of::<PolicyDiagnosticCauses>(),
            size_of::<[u64; DIAGNOSTIC_CAUSE_WORDS]>()
        );
        assert_eq!(
            causes.retained_size(),
            size_of::<[u64; DIAGNOSTIC_CAUSE_WORDS]>()
        );
    }
}
