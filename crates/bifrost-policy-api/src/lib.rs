//! Policy contracts shared by host and backend.

// The unit-test executable links objects that reference the language-registry,
// flow-backend and RQL-backend seams. MSVC fails the link on those references
// even when no test reaches them (LNK2019). Link the registry; this API crate
// takes no engine dependency, so the engine seams get stand-ins at the end of
// this file.
#[cfg(test)]
use brokk_bifrost_language_registry as _;

mod assertion_evidence;
mod batch_outcome;
mod budget;
mod catalog_contracts;
mod classification;
mod completion;
mod cvss;
mod diagnostic;
mod display_path;
mod evidence_identity;
mod execution_metadata;
mod explain;
mod finding_anchors;
mod finding_contracts;
mod finding_digest;
mod finding_errors;
mod finding_identity;
mod finding_retained;
mod future_evidence;
mod location;
mod model_attribution;
mod obligation;
#[cfg(any(test, feature = "test-support"))]
mod output_probe;
mod policy_finding;
mod policy_run;
mod proof;
mod query_evidence;
mod related_location;
mod report_contracts;
mod report_document;
mod report_values;
mod retained;
mod run_metadata;
mod run_scope;
mod scope;
mod source_options;
mod stable_semantic_identity;
mod subject_verdict;
mod suppression;
pub mod units;
mod value_type_barrier_notes;
mod witness;
mod work_metric;
mod work_report;
pub use assertion_evidence::*;
pub use batch_outcome::*;
pub use brokk_bifrost_flow_lib::taint::ProductionTaintAnalysisResult;
pub use budget::*;
pub use catalog_contracts::*;
pub use classification::*;
pub use completion::*;
pub use cvss::*;
pub use diagnostic::*;
pub use display_path::*;
pub use evidence_identity::*;
pub use execution_metadata::*;
pub use explain::*;
pub use finding_anchors::*;
pub use finding_contracts::*;
pub use finding_digest::*;
pub use finding_errors::*;
pub use finding_identity::*;
pub use future_evidence::*;
pub use location::*;
pub use model_attribution::*;
pub use obligation::*;
#[cfg(any(test, feature = "test-support"))]
pub use output_probe::*;
pub use policy_finding::*;
pub use policy_run::*;
pub use proof::*;
pub use query_evidence::*;
pub use related_location::*;
pub use report_contracts::*;
pub use report_document::*;
pub use report_values::*;
pub use retained::*;
pub use run_metadata::*;
pub use run_scope::*;
pub use scope::*;
pub use source_options::*;
pub use stable_semantic_identity::*;
pub use subject_verdict::*;
pub use suppression::*;
pub use units::*;
pub use value_type_barrier_notes::*;
pub use witness::*;
pub use work_metric::*;
pub use work_report::*;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use brokk_bifrost_analysis::analyzer::packs_document::{
    WorkspacePacksActivation, WorkspacePacksConfig,
};
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_analysis::analyzer::{ChangedDelta, DependencyPackEcosystem};
use brokk_bifrost_rql_api::structural::identifier_typos::IdentifierTypoTable;
use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use brokk_bifrost_rql_api::structural::terminal_text::{
    escape_single_line, is_bidi_control, push_terminal_safe_char,
};

fn should_escape_text_character(character: char) -> bool {
    character.is_control() || is_bidi_control(character)
}

/// Render untrusted analyzer, filesystem, or operational text without letting
/// control or bidirectional-control characters affect terminal output.
pub fn escape_terminal_text(value: &str) -> EscapedTerminalText<'_> {
    EscapedTerminalText(value)
}

/// Display wrapper returned by [`escape_terminal_text`].
pub struct EscapedTerminalText<'a>(&'a str);

impl fmt::Display for EscapedTerminalText<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut run_start = 0;
        for (index, character) in self.0.char_indices() {
            if should_escape_text_character(character) {
                formatter.write_str(&self.0[run_start..index])?;
                write!(formatter, "\\u{{{:X}}}", u32::from(character))?;
                run_start = index + character.len_utf8();
            }
        }
        formatter.write_str(&self.0[run_start..])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyCoordinatorErrorKind {
    Other,
    InternalDispatchMismatch,
    /// A semantic policy evaluation reached its request deadline while the
    /// workspace was still preparing persisted semantic IR. The preparation
    /// continues and commits durably; the caller may retry.
    SemanticIrStillPreparing {
        completed: usize,
        total: usize,
    },
    /// A semantic policy evaluation cannot write this view's semantic IR (a
    /// read-only or hosted resident view), and evaluated files lack it. The
    /// evaluation fails closed instead of answering without the rows.
    SemanticIrNotPrepared {
        missing_count: usize,
    },
    ResolutionStillPreparing {
        completed: usize,
        total: usize,
    },
    ResolutionNotPrepared {
        cause: brokk_bifrost_analysis::analyzer::ResolutionNotPreparedCause,
        missing_count: usize,
    },
    ResolutionCancelled,
}

#[derive(Debug)]
pub struct PolicyCoordinatorError {
    kind: PolicyCoordinatorErrorKind,
    message: String,
    store_error: Option<brokk_bifrost_core::analyzer::store_error::StoreError>,
}

impl PolicyCoordinatorError {
    #[doc(hidden)]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            store_error: None,
            kind: PolicyCoordinatorErrorKind::Other,
            message: message.into(),
        }
    }

    #[doc(hidden)]
    pub fn internal_dispatch_mismatch(message: impl Into<String>) -> Self {
        Self {
            store_error: None,
            kind: PolicyCoordinatorErrorKind::InternalDispatchMismatch,
            message: format!("internal_dispatch_mismatch: {}", message.into()),
        }
    }

    #[doc(hidden)]
    pub fn semantic_ir_still_preparing(completed: usize, total: usize) -> Self {
        Self {
            store_error: None,
            kind: PolicyCoordinatorErrorKind::SemanticIrStillPreparing { completed, total },
            message: "semantic IR is still being prepared".to_owned(),
        }
    }

    #[doc(hidden)]
    pub fn semantic_ir_not_prepared(missing_count: usize) -> Self {
        Self {
            store_error: None,
            kind: PolicyCoordinatorErrorKind::SemanticIrNotPrepared { missing_count },
            message: "semantic IR is not prepared for this snapshot".to_owned(),
        }
    }

    #[doc(hidden)]
    pub fn resolution_still_preparing(completed: usize, total: usize) -> Self {
        Self {
            store_error: None,
            kind: PolicyCoordinatorErrorKind::ResolutionStillPreparing { completed, total },
            message: "resolution is still being prepared".to_owned(),
        }
    }

    #[doc(hidden)]
    pub fn resolution_not_prepared(
        missing_count: usize,
        cause: brokk_bifrost_analysis::analyzer::ResolutionNotPreparedCause,
    ) -> Self {
        Self {
            store_error: None,
            message: cause.snapshot_message(),
            kind: PolicyCoordinatorErrorKind::ResolutionNotPrepared {
                cause,
                missing_count,
            },
        }
    }

    #[doc(hidden)]
    pub fn resolution_cancelled() -> Self {
        Self {
            store_error: None,
            kind: PolicyCoordinatorErrorKind::ResolutionCancelled,
            message: "resolution preparation was cancelled".to_owned(),
        }
    }

    #[doc(hidden)]
    pub fn from_store_error(
        message: impl Into<String>,
        error: brokk_bifrost_core::analyzer::store_error::StoreError,
    ) -> Self {
        Self {
            kind: PolicyCoordinatorErrorKind::Other,
            message: message.into(),
            store_error: Some(error),
        }
    }

    pub fn store_error(&self) -> Option<&brokk_bifrost_core::analyzer::store_error::StoreError> {
        self.store_error.as_ref()
    }

    pub fn kind(&self) -> PolicyCoordinatorErrorKind {
        self.kind.clone()
    }
}

impl fmt::Display for PolicyCoordinatorError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for PolicyCoordinatorError {}

pub const POLICY_EXIT_CLEAN: u8 = 0;
pub const POLICY_EXIT_FINDING: u8 = 1;
pub const POLICY_EXIT_UNRELIABLE: u8 = 2;

/// What the batch exit status makes of a run whose completion is Bifrost's own
/// `inconclusive` verdict: it ran, and could not prove there is nothing more
/// to find (#8111).
///
/// A policy's own `(on-unknown :verdict ...)` declaration (#2506) outranks
/// this caller choice where it says something: `warn-unreliable` keeps the run
/// advisory and `fail-closed` gates it as a finding, under either value.
/// `abstain`, the default, and `treat-may-as-finding`, which changes only what
/// is published, leave the run to this choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PolicyOnInconclusive {
    /// Advisory: the run is reported, never gates, and the batch exits clean
    /// when no finding crosses the threshold. This is how SlopCop reads the
    /// same verdict, so the two never disagree on one report.
    #[default]
    Pass,
    /// The run is unreliable and the batch exits 2, whatever else it found.
    Unreliable,
}

impl PolicyOnInconclusive {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Unreliable => "unreliable",
        }
    }
}

/// Which changed range a run asks about.
///
/// The range narrows only the taint composition's sinks. Every
/// other run, and every run of the ICFG engine, names the range it did not
/// narrow instead.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PolicyRangeRequest {
    /// Every endpoint of the workspace.
    #[default]
    Workspace,
    /// The changed hunks of the diff base comparison. Sink procedures must
    /// overlap a hunk. Needs a diff base and incremental reuse.
    DiffBase,
    /// Exactly these workspace-relative files.
    Files(Vec<String>),
}

pub const MAX_POLICY_SOURCE_IDENTITY_BYTES: usize = 1_024;

/// Stable identity supplied by the embedding for source diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicySourceIdentity(Box<str>);

impl PolicySourceIdentity {
    pub fn new(identity: impl AsRef<str>) -> Self {
        Self(identity.as_ref().into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for PolicySourceIdentity {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for PolicySourceIdentity {
    fn from(value: String) -> Self {
        Self(value.into_boxed_str())
    }
}

impl fmt::Display for PolicySourceIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validation failures for embedding- and workspace-supplied source labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicySourceIdentityError {
    Empty,
    TooLong,
    ControlCharacter,
}

impl fmt::Display for PolicySourceIdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "policy source identity must not be empty",
            Self::TooLong => "policy source identity must be at most 1024 bytes",
            Self::ControlCharacter => "policy source identity must not contain control characters",
        })
    }
}

impl std::error::Error for PolicySourceIdentityError {}

impl serde::Serialize for PolicySourceIdentity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

/// How one selected policy entered the batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySelectionProvenance {
    ExplicitPolicyId,
    PackCategoryOrDefault,
}

/// One explicit UTC calendar date supplied by a policy-evaluation host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyEvaluationDate(NaiveDate);

impl PolicyEvaluationDate {
    pub fn from_ymd(year: i32, month: u32, day: u32) -> Result<Self, PolicyDateError> {
        if !(0..=9_999).contains(&year) {
            return Err(PolicyDateError::YearOutOfRange);
        }
        NaiveDate::from_ymd_opt(year, month, day)
            .map(Self)
            .ok_or(PolicyDateError::InvalidDate)
    }

    pub fn year(self) -> i32 {
        self.0.year()
    }

    pub fn month(self) -> u32 {
        self.0.month()
    }

    pub fn day(self) -> u32 {
        self.0.day()
    }
}

impl fmt::Display for PolicyEvaluationDate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:04}-{:02}-{:02}",
            self.year(),
            self.month(),
            self.day()
        )
    }
}

impl FromStr for PolicyEvaluationDate {
    type Err = PolicyDateError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let bytes = value.as_bytes();
        if bytes.len() != 10
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes
                .iter()
                .enumerate()
                .any(|(index, byte)| !matches!(index, 4 | 7) && !byte.is_ascii_digit())
        {
            return Err(PolicyDateError::InvalidFormat);
        }
        NaiveDate::parse_from_str(value, "%Y-%m-%d")
            .map(Self)
            .map_err(|_| PolicyDateError::InvalidDate)
    }
}

impl Serialize for PolicyEvaluationDate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PolicyEvaluationDate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDateError {
    InvalidFormat,
    YearOutOfRange,
    InvalidDate,
}

impl fmt::Display for PolicyDateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => formatter.write_str("date must use exact YYYY-MM-DD syntax"),
            Self::YearOutOfRange => formatter.write_str("date year must be between 0000 and 9999"),
            Self::InvalidDate => formatter.write_str("date is not a valid calendar day"),
        }
    }
}

impl std::error::Error for PolicyDateError {}

pub const MAX_INLINE_SUPPRESSION_PREFIX_BYTES: usize = 32;
pub const MAX_POLICY_BASELINE_PATH_BYTES: usize = 1_024;
pub const MAX_POLICY_SCOPE_PATH_BYTES: usize = 1_024;
pub const MAX_POLICY_SUPPRESSION_PATH_BYTES: usize = 1_024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyAnalysisType {
    Match,
    Taint,
    Typestate,
    Assertion,
    Flow,
}

impl PolicyAnalysisType {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Taint => "taint",
            Self::Typestate => "typestate",
            Self::Assertion => "assertion",
            Self::Flow => "flow",
        }
    }
}

impl Serialize for PolicyAnalysisType {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.label())
    }
}

/// The analysis families `explain_finding` can answer `why` for.
///
/// Published as data so a caller -- and the adapter-unavailable error itself --
/// can state what *is* supported instead of only what is not.
pub const WHY_ADAPTER_ANALYSIS_TYPES: &[PolicyAnalysisType] = &[
    PolicyAnalysisType::Match,
    PolicyAnalysisType::Taint,
    PolicyAnalysisType::Typestate,
    PolicyAnalysisType::Assertion,
    PolicyAnalysisType::Flow,
];

/// The analysis families `why-not` can answer for: `explain_candidate`
/// for `match` and `assertion`, and `explain_flow_candidate` for
/// `flow` and `taint`.
pub const WHY_NOT_ADAPTER_ANALYSIS_TYPES: &[PolicyAnalysisType] = &[
    PolicyAnalysisType::Match,
    PolicyAnalysisType::Assertion,
    PolicyAnalysisType::Flow,
    PolicyAnalysisType::Taint,
];

/// The analysis families `rank_near_misses` can rank candidates for.
///
/// The same two families `why-not` serves, and for the same reason: a ranking
/// relaxes the policy's own declared predicates and re-executes them, so it
/// needs a selector plan to relax. A flow, taint or typestate policy has none.
pub const NEAR_MISS_ADAPTER_ANALYSIS_TYPES: &[PolicyAnalysisType] =
    &[PolicyAnalysisType::Match, PolicyAnalysisType::Assertion];

impl<'de> Deserialize<'de> for PolicyAnalysisType {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = String::deserialize(deserializer)?;
        match wire.as_str() {
            "match" => Ok(Self::Match),
            "taint" => Ok(Self::Taint),
            "typestate" => Ok(Self::Typestate),
            "assertion" => Ok(Self::Assertion),
            "flow" => Ok(Self::Flow),
            other => Err(serde::de::Error::custom(format!(
                "`{other}` is not a policy analysis type"
            ))),
        }
    }
}

pub const POLICY_EXPLANATION_FORMAT: &str = "bifrost_policy_explanation/v2";
pub const POLICY_NEAR_MISS_FORMAT: &str = "bifrost_policy_near_miss/v1";

brokk_bifrost_analysis::analyzer::identifier::define_identifier! {
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PolicyId {
        max_bytes: 200,
        allow_dot: true,
        error: brokk_bifrost_analysis::analyzer::identifier::IdentifierError,
    }
}

impl Serialize for PolicyId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PolicyId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = String::deserialize(deserializer)?;
        Self::new(wire).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingSeverity {
    Unrated,
    Note,
    Warning,
    Error,
}

impl FindingSeverity {
    #[doc(hidden)]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unrated => "unrated",
            Self::Note => "note",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

impl Serialize for FindingSeverity {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.label())
    }
}

impl<'de> Deserialize<'de> for FindingSeverity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = String::deserialize(deserializer)?;
        match wire.as_str() {
            "unrated" => Ok(Self::Unrated),
            "note" => Ok(Self::Note),
            "warning" => Ok(Self::Warning),
            "error" => Ok(Self::Error),
            other => Err(serde::de::Error::custom(format!(
                "`{other}` is not a finding severity"
            ))),
        }
    }
}

/// Finding threshold used only after every requested policy ran completely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyFailOn {
    Never,
    Finding,
    Note,
    Warning,
    Error,
}

impl PolicyFailOn {
    #[doc(hidden)]
    pub fn matches(self, severity: FindingSeverity) -> bool {
        match self {
            Self::Never => false,
            Self::Finding => true,
            Self::Note => matches!(
                severity,
                FindingSeverity::Note | FindingSeverity::Warning | FindingSeverity::Error
            ),
            Self::Warning => {
                matches!(severity, FindingSeverity::Warning | FindingSeverity::Error)
            }
            Self::Error => severity == FindingSeverity::Error,
        }
    }
}

/// A catalog selection that can provide its source and provenance to a batch.
pub trait SelectedPolicyInput {
    fn into_policy_input(self) -> PolicyEvaluationInput;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEvaluationInput {
    WorkspaceFile(PathBuf),
    Embedded {
        identity: PolicySourceIdentity,
        source: String,
        required_capabilities: Vec<String>,
        selection_provenance: Option<PolicySelectionProvenance>,
    },
}

impl PolicyEvaluationInput {
    pub fn workspace_file(path: impl Into<PathBuf>) -> Self {
        Self::WorkspaceFile(path.into())
    }

    pub fn embedded(identity: PolicySourceIdentity, source: impl Into<String>) -> Self {
        Self::Embedded {
            identity,
            source: source.into(),
            required_capabilities: Vec::new(),
            selection_provenance: None,
        }
    }

    /// A policy source the caller named by ID outside the catalog, such as a
    /// verified policy-bundle entry. Like a policy file, it declares no
    /// catalog capabilities.
    pub fn explicitly_selected(identity: PolicySourceIdentity, source: String) -> Self {
        Self::Embedded {
            identity,
            source,
            required_capabilities: Vec::new(),
            selection_provenance: Some(PolicySelectionProvenance::ExplicitPolicyId),
        }
    }

    pub fn selected_builtin(policy: impl SelectedPolicyInput) -> Self {
        policy.into_policy_input()
    }

    #[doc(hidden)]
    pub fn embedded_with_selection(
        identity: PolicySourceIdentity,
        source: impl Into<String>,
        required_capabilities: Vec<String>,
        selection_provenance: Option<PolicySelectionProvenance>,
    ) -> Self {
        Self::Embedded {
            identity,
            source: source.into(),
            required_capabilities,
            selection_provenance,
        }
    }
}

pub const DEFAULT_INLINE_SUPPRESSION_PREFIX: &str = "bifrost";

/// The word before the colon of a directive, for example `bifrost` in
/// `// bifrost: ignore`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct InlineSuppressionPrefix(Cow<'static, str>);

impl InlineSuppressionPrefix {
    pub fn new(word: &str) -> Result<Self, InlineSuppressionPrefixError> {
        if word.is_empty() || word.len() > MAX_INLINE_SUPPRESSION_PREFIX_BYTES {
            return Err(InlineSuppressionPrefixError::Length {
                max_bytes: MAX_INLINE_SUPPRESSION_PREFIX_BYTES,
            });
        }
        if !word
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(InlineSuppressionPrefixError::Character);
        }
        Ok(Self(Cow::Owned(word.to_owned())))
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        match &self.0 {
            Cow::Borrowed(_) => 0,
            Cow::Owned(word) => word.capacity(),
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl InlineSuppressionPrefix {
    pub const DEFAULT: Self = Self(Cow::Borrowed(DEFAULT_INLINE_SUPPRESSION_PREFIX));
}

impl Default for InlineSuppressionPrefix {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl fmt::Display for InlineSuppressionPrefix {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineSuppressionPrefixError {
    Length { max_bytes: usize },
    Character,
}

impl fmt::Display for InlineSuppressionPrefixError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { max_bytes } => write!(
                formatter,
                "an inline suppression prefix must be 1 to {max_bytes} bytes"
            ),
            Self::Character => formatter.write_str(
                "an inline suppression prefix may contain only ASCII letters, digits, `-` and `_`",
            ),
        }
    }
}

impl std::error::Error for InlineSuppressionPrefixError {}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PolicyInlineSuppressionOptions {
    prefix: InlineSuppressionPrefix,
}

impl PolicyInlineSuppressionOptions {
    pub const DEFAULT: Self = Self::new(InlineSuppressionPrefix::DEFAULT);

    pub const fn new(prefix: InlineSuppressionPrefix) -> Self {
        Self { prefix }
    }

    pub const fn prefix(&self) -> &InlineSuppressionPrefix {
        &self.prefix
    }
}

#[doc(hidden)]
pub fn is_valid_namespaced_identifier(value: &str) -> bool {
    use brokk_bifrost_analysis::analyzer::identifier::is_lower_alphanumeric;
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && is_lower_alphanumeric(bytes[0])
        && is_lower_alphanumeric(bytes[bytes.len() - 1])
        && bytes
            .iter()
            .copied()
            .all(|byte| is_lower_alphanumeric(byte) || matches!(byte, b'.' | b'-' | b'_'))
}

/// A snapshot a long-lived host last published policy units on, with what
/// moved since, for a run that names no diff base (#10493).
///
/// Units a previous run published carry that run's snapshot. A full scan's own
/// head only proves the index reads of units published on the head itself, so
/// after any content edit every unit with index reads is recomputed. A host
/// that watched the edits can state the snapshot it last published on
/// (`snapshot`), the snapshot its delta runs up to (`tracked_head`), and the
/// delta from the first to the second. The coordinator then verifies units
/// published on `snapshot` against that delta exactly as it verifies a diff
/// run against its base.
///
/// The host owns the claim that `delta` covers everything that moved from
/// `snapshot` to `tracked_head`; build it from [`ChangedDelta::between`] steps
/// joined with [`ChangedDelta::union`], so an input that moved without a file
/// moving leaves it incomplete. The coordinator checks the rest: that
/// `tracked_head` is the snapshot of the workspace it was handed, and that the
/// delta is complete. When either fails, the run is an ordinary full scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmBase {
    pub snapshot: StableDigest,
    pub tracked_head: StableDigest,
    pub delta: ChangedDelta,
}

#[doc(hidden)]
pub const MAX_POLICIES_PER_BATCH: usize = 1_024;

/// Advisory expected policy evaluation times, in milliseconds.
///
/// An ordered map permits empty hints in the const options constructor.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(try_from = "BTreeMap<String, u64>")]
pub struct PolicyCostHints(BTreeMap<String, u64>);

impl TryFrom<BTreeMap<String, u64>> for PolicyCostHints {
    type Error = String;

    fn try_from(hints: BTreeMap<String, u64>) -> Result<Self, Self::Error> {
        validate_policy_id_map("policy_cost_hints", &hints)?;
        Ok(Self(hints))
    }
}

/// Caller-owned deadlines for single policies, in milliseconds.
///
/// A policy's deadline is the time the batch may spend working on that policy:
/// preparing it (a taint policy's compile and the flow batches it takes part
/// in) and evaluating it. The clock runs only while the policy is being
/// worked on, so time it waits for a pool worker is not counted. When the
/// allowance is spent, that policy ends inconclusive with
/// `rule_deadline_exceeded` and the rest of the batch goes on; a policy
/// without an entry runs until the batch deadline.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(try_from = "BTreeMap<String, u64>")]
pub struct PolicyDeadlines(BTreeMap<String, u64>);

impl PolicyCostHints {
    pub const fn empty() -> Self {
        Self(BTreeMap::new())
    }
    #[doc(hidden)]
    pub fn as_map(&self) -> &BTreeMap<String, u64> {
        &self.0
    }
}

impl PolicyDeadlines {
    pub const fn empty() -> Self {
        Self(BTreeMap::new())
    }
    #[doc(hidden)]
    pub fn as_map(&self) -> &BTreeMap<String, u64> {
        &self.0
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn from_unchecked(values: BTreeMap<String, u64>) -> Self {
        Self(values)
    }

    #[doc(hidden)]
    pub fn of(&self, policy_id: &PolicyId) -> Option<Duration> {
        self.0
            .get(policy_id.as_str())
            .copied()
            .map(Duration::from_millis)
    }
}

impl TryFrom<BTreeMap<String, u64>> for PolicyDeadlines {
    type Error = String;

    fn try_from(deadlines: BTreeMap<String, u64>) -> Result<Self, Self::Error> {
        validate_policy_id_map("policy_deadlines_ms", &deadlines)?;
        if deadlines.values().any(|&deadline| deadline == 0) {
            return Err("policy_deadlines_ms deadlines must be at least 1 ms".to_string());
        }
        Ok(Self(deadlines))
    }
}

fn validate_policy_id_map(name: &str, map: &BTreeMap<String, u64>) -> Result<(), String> {
    let max_policies = MAX_POLICIES_PER_BATCH;
    if map.len() > max_policies {
        return Err(format!("{name} accepts at most {max_policies} entries"));
    }
    if map.contains_key("") {
        return Err(format!("{name} policy ids must be non-empty"));
    }
    Ok(())
}

/// A run's exit status.
///
/// The report verdict and its numeric gate, resolved together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyReportStatus {
    Clean,
    Inconclusive,
    Finding,
    Unreliable,
}

impl PolicyReportStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Inconclusive => "inconclusive",
            Self::Finding => "finding",
            Self::Unreliable => "unreliable",
        }
    }

    pub const fn exit_status(self) -> u8 {
        match self {
            Self::Clean | Self::Inconclusive => POLICY_EXIT_CLEAN,
            Self::Finding => POLICY_EXIT_FINDING,
            Self::Unreliable => POLICY_EXIT_UNRELIABLE,
        }
    }
}

brokk_bifrost_analysis::analyzer::identifier::define_identifier! {
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PolicyCategoryId {
        max_bytes: 128,
        allow_dot: true,
        error: brokk_bifrost_analysis::analyzer::identifier::IdentifierError,
    }
}

/// Identifier validation error used by policy identifiers.
pub type PolicyIdentifierError = brokk_bifrost_analysis::analyzer::identifier::IdentifierError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextValidationError {
    Empty,
    TooLong { max_bytes: usize },
    UnsafeCharacter,
    InvalidIdentifier,
}

impl fmt::Display for TextValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => formatter.write_str("value must not be empty"),
            Self::TooLong { max_bytes } => {
                write!(formatter, "value must be at most {max_bytes} bytes")
            }
            Self::UnsafeCharacter => formatter
                .write_str("value must not contain control or bidirectional-control characters"),
            Self::InvalidIdentifier => formatter.write_str(
                "value must be a lowercase namespaced identifier with ASCII alphanumeric ends",
            ),
        }
    }
}

impl std::error::Error for TextValidationError {}

#[doc(hidden)]
pub fn validate_required_text(value: &str, max_bytes: usize) -> Result<(), TextValidationError> {
    if value.is_empty() {
        return Err(TextValidationError::Empty);
    }
    validate_single_line_text(value, max_bytes)
}

#[doc(hidden)]
pub fn validate_single_line_text(value: &str, max_bytes: usize) -> Result<(), TextValidationError> {
    if value.len() > max_bytes {
        return Err(TextValidationError::TooLong { max_bytes });
    }
    if value.chars().any(should_escape_text_character) {
        return Err(TextValidationError::UnsafeCharacter);
    }
    Ok(())
}

impl Serialize for PolicyCategoryId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PolicyCategoryId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// Activation state already owned by a protocol host for one analyzer
/// snapshot. Policy evaluation borrows this context and never activates packs
/// itself when it is supplied.
#[derive(Clone, Copy, Debug)]
pub struct PolicyHostActivationContext<'a> {
    pub config: Option<&'a WorkspacePacksConfig>,
    pub activation: Option<&'a WorkspacePacksActivation>,
    pub attempted_ecosystems: &'a [DependencyPackEcosystem],
    pub failure: Option<&'a str>,
}

impl<'a> PolicyHostActivationContext<'a> {
    pub const fn new(
        config: Option<&'a WorkspacePacksConfig>,
        activation: Option<&'a WorkspacePacksActivation>,
        attempted_ecosystems: &'a [DependencyPackEcosystem],
        failure: Option<&'a str>,
    ) -> Self {
        Self {
            config,
            activation,
            attempted_ecosystems,
            failure,
        }
    }
}

/// Backend operations supplied by the linked policy implementation.
pub trait PolicyEngine: Send + Sync + 'static {
    fn evaluate_policy_inputs_for_host_session(
        &self,
        root: &std::path::Path,
        policy_inputs: &[PolicyEvaluationInput],
        session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        options: &PolicyEvaluationOptions,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError>;
    #[allow(clippy::too_many_arguments)]
    fn evaluate_policy_inputs_for_host_session_with_build_cancellation(
        &self,
        root: &std::path::Path,
        policy_inputs: &[PolicyEvaluationInput],
        session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        options: &PolicyEvaluationOptions,
        semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError>;
    #[allow(clippy::too_many_arguments)]
    fn evaluate_policy_inputs_for_host_session_with_suppression_preflight(
        &self,
        root: &std::path::Path,
        policy_inputs: &[PolicyEvaluationInput],
        session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        options: &PolicyEvaluationOptions,
        suppression_preflight: PolicySuppressionPreflight,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError>;
    #[allow(clippy::too_many_arguments)]
    fn evaluate_policy_inputs_for_host_session_with_suppression_preflight_and_build_cancellation(
        &self,
        root: &std::path::Path,
        policy_inputs: &[PolicyEvaluationInput],
        session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        options: &PolicyEvaluationOptions,
        suppression_preflight: PolicySuppressionPreflight,
        semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError>;
    fn suppression_preflight_failure_outcome(
        &self,
        options: &PolicyEvaluationOptions,
        preflight: PolicySuppressionPreflight,
        selection_elapsed: std::time::Duration,
        suppression_preflight_elapsed: std::time::Duration,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError>;
    fn workspace_snapshot_deadline_outcome_with_preflight(
        &self,
        options: &PolicyEvaluationOptions,
        selected_policy_ids: Vec<PolicyId>,
        selection_elapsed: std::time::Duration,
        suppression_preflight: &PolicySuppressionPreflight,
        suppression_preflight_elapsed: std::time::Duration,
        snapshot_elapsed: std::time::Duration,
    ) -> Result<PolicyBatchOutcome, PolicyCoordinatorError>;
    fn preflight_policy_suppressions(
        &self,
        root: &std::path::Path,
        options: &PolicyEvaluationOptions,
    ) -> Result<PolicySuppressionPreflight, PolicyCoordinatorError>;
    #[allow(clippy::too_many_arguments)]
    fn explain_policy_inputs_with_semantic_models(
        &self,
        root: &std::path::Path,
        policy_inputs: &[PolicyEvaluationInput],
        target: &ExplanationTarget,
        generation: Option<ExplanationGeneration>,
        workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
        semantic_models: Option<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
        >,
        flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        limits: &ExplanationLimits,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyExplanation, ExplainError>;
    #[allow(clippy::too_many_arguments)]
    fn explain_policy_inputs_with_semantic_models_and_build_cancellation(
        &self,
        root: &std::path::Path,
        policy_inputs: &[PolicyEvaluationInput],
        target: &ExplanationTarget,
        generation: Option<ExplanationGeneration>,
        workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
        semantic_models: Option<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
        >,
        flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
        semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        limits: &ExplanationLimits,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyExplanation, ExplainError>;
    #[allow(clippy::too_many_arguments)]
    fn rank_policy_near_misses_with_semantic_models(
        &self,
        root: &std::path::Path,
        policy_inputs: &[PolicyEvaluationInput],
        candidates: &NearMissCandidates,
        generation: Option<ExplanationGeneration>,
        workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
        semantic_models: Option<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
        >,
        flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        limits: &ExplanationLimits,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyNearMissRanking, ExplainError>;
    #[allow(clippy::too_many_arguments)]
    fn rank_policy_near_misses_with_semantic_models_and_build_cancellation(
        &self,
        root: &std::path::Path,
        policy_inputs: &[PolicyEvaluationInput],
        candidates: &NearMissCandidates,
        generation: Option<ExplanationGeneration>,
        workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
        semantic_models: Option<
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
        >,
        flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
        semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
        limits: &ExplanationLimits,
        retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
    ) -> Result<PolicyNearMissRanking, ExplainError>;
    fn workspace_scaled_query_limits(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    ) -> brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits;
    fn built_in_policy_catalog(
        &self,
    ) -> Result<&'static dyn BuiltInPolicyCatalogHandle, BuiltInPolicyError>;
    fn policy_bundles(&self) -> Result<&'static dyn PolicyBundlesHandle, BuiltInPolicyError>;
    fn catalog_identifier_typos(
        &self,
    ) -> Option<
        &'static std::sync::Arc<
            brokk_bifrost_rql_api::structural::identifier_typos::IdentifierTypoTable,
        >,
    >;
}

unsafe extern "Rust" {
    safe fn __brokk_bifrost_policy_backend_v1() -> &'static dyn PolicyEngine;
}

fn policy_engine() -> &'static dyn PolicyEngine {
    __brokk_bifrost_policy_backend_v1()
}

/// Complete deterministic host contract for one policy-evaluation batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEvaluationOptions {
    evaluation_date: PolicyEvaluationDate,
    suppressions: PolicySuppressionOptions,
    inline_suppressions: PolicyInlineSuppressionOptions,
    scope: PolicyScopeOptions,
    // The diff base uses the head's normalized execution domain, including no scope.
    scope_override: Option<Option<PolicyScopeDocument>>,
    baseline: PolicyBaselineOptions,
    require_explicit_schema_versions: bool,
    fail_on: PolicyFailOn,
    on_inconclusive: PolicyOnInconclusive,
    diff_base: Option<String>,
    /// Whether this batch may publish or reuse complete policy units in the
    /// repository's analyzer cache. Either kind of scan verifies a unit's
    /// inputs before reuse and publishes the units it recomputes. `false`
    /// evaluates in full and skips policy-unit cache access on either path.
    incremental: bool,
    /// Record each policy's evaluation wall time as the
    /// [`EVALUATION_ELAPSED_METRIC`] work metric of its run. Off by default:
    /// a timing changes from run to run, and the canonical report is
    /// byte-identical across successful runs unless the caller asks for
    /// timings (`run_policy` asks with `include_stage_timings`).
    policy_timings: bool,
    /// Request-owned scheduling advice, excluded from the report and its context.
    policy_cost_hints: PolicyCostHints,
    /// Request-owned time limits for single policies; see [`PolicyDeadlines`].
    policy_deadlines: PolicyDeadlines,
    /// Publish each policy's run on the request's cancellation token as soon
    /// as it finishes; see [`PolicyEvaluationOptions::with_run_streaming`].
    stream_runs: bool,
    /// The built-in selection this batch was resolved from, recorded in the
    /// report's evaluation context. Absent when no built-in policy was selected.
    builtin_selection: Option<BuiltInPolicySelectionRecord>,
    /// The packs the built-in catalog rejected, as this batch's built-in
    /// selection reports them; one report diagnostic each.
    builtin_pack_rejections: Vec<CatalogRejectionNotice>,
    /// The changed range the runs are scoped to.
    range: PolicyRangeRequest,
    /// Resident selected seed roots, distinct from authored
    /// `PolicyScopeDocument` root exclusions and changed-range requests.
    /// `None` means absent (whole workspace); `Some(vec![])` means present-empty
    /// (zero seed roots for eligible policies).
    resident_selected_roots: Option<Vec<WorkspaceRelativePath>>,
    /// The known identifier misspellings the active rules packs supply. Part
    /// of every unit key, so a different table never reuses a stale answer.
    identifier_typos: Option<Arc<IdentifierTypoTable>>,
    /// The host's last published snapshot and what moved since; see
    /// [`WarmBase`]. Used only by a full scan that names no diff base.
    warm_base: Option<Arc<WarmBase>>,
    #[cfg(any(test, feature = "test-support"))]
    store_error_probe: Option<PolicyId>,
    /// Test-only: reorders and reports the Output anchors of this evaluation
    /// alone; see [`crate::OutputOrderProbe`].
    #[cfg(any(test, feature = "test-support"))]
    output_order_probe: Option<crate::OutputOrderProbe>,
}

impl PolicyEvaluationOptions {
    pub fn new(evaluation_date: PolicyEvaluationDate) -> Self {
        Self::with_suppressions(evaluation_date, PolicySuppressionOptions::default())
    }

    pub const fn with_suppressions(
        evaluation_date: PolicyEvaluationDate,
        suppressions: PolicySuppressionOptions,
    ) -> Self {
        Self {
            evaluation_date,
            suppressions,
            inline_suppressions: PolicyInlineSuppressionOptions::DEFAULT,
            scope: PolicyScopeOptions::new(PolicyScopeSource::Conventional),
            scope_override: None,
            baseline: PolicyBaselineOptions::new(PolicyBaselineSource::Conventional),
            require_explicit_schema_versions: false,
            fail_on: PolicyFailOn::Never,
            on_inconclusive: PolicyOnInconclusive::Pass,
            diff_base: None,
            incremental: true,
            policy_timings: false,
            policy_cost_hints: PolicyCostHints::empty(),
            policy_deadlines: PolicyDeadlines::empty(),
            stream_runs: false,
            builtin_selection: None,
            builtin_pack_rejections: Vec::new(),
            range: PolicyRangeRequest::Workspace,
            resident_selected_roots: None,
            identifier_typos: None,
            warm_base: None,
            #[cfg(any(test, feature = "test-support"))]
            store_error_probe: None,
            #[cfg(any(test, feature = "test-support"))]
            output_order_probe: None,
        }
    }

    /// Inject a recorded store failure after the named policy has evaluated.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_store_error_probe(mut self, policy: PolicyId) -> Self {
        self.store_error_probe = Some(policy);
        self
    }

    /// Verify units published on `base.snapshot` against `base.delta` when
    /// this run names no diff base and the workspace is the one the delta
    /// leads to; see [`WarmBase`].
    pub fn with_warm_base(mut self, base: Arc<WarmBase>) -> Self {
        self.warm_base = Some(base);
        self
    }

    pub fn warm_base(&self) -> Option<&WarmBase> {
        self.warm_base.as_deref()
    }

    /// Reorder and report the Output anchors of the evaluations these options
    /// drive, and no other evaluation. Compiled only for tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_output_order_probe(mut self, probe: crate::OutputOrderProbe) -> Self {
        self.output_order_probe = Some(probe);
        self
    }

    /// Report the misspellings `typos` lists instead of those the loaded
    /// rules packs supply.
    pub fn with_identifier_typos(mut self, typos: Arc<IdentifierTypoTable>) -> Self {
        self.identifier_typos = Some(typos);
        self
    }

    /// The known identifier misspellings this batch reports against: the
    /// table set with [`Self::with_identifier_typos`], or else the union of
    /// the tables the loaded rules packs ship. Every host that runs packs
    /// therefore activates their table without naming it (#10386).
    pub fn identifier_typos(&self) -> Option<&IdentifierTypoTable> {
        self.identifier_typos_shared().map(Arc::as_ref)
    }

    #[doc(hidden)]
    pub fn identifier_typos_shared(&self) -> Option<&Arc<IdentifierTypoTable>> {
        match self.identifier_typos.as_ref() {
            Some(typos) => Some(typos),
            // A catalog that failed to load supplies no table here; every
            // policy that reads typos gets the batch's
            // identifier-typos-incomplete diagnostic instead.
            None => policy_engine().catalog_identifier_typos(),
        }
    }

    /// Record the built-in selection this batch was resolved from.
    pub fn with_builtin_selection(mut self, selection: BuiltInPolicySelectionRecord) -> Self {
        self.builtin_selection = Some(selection);
        self
    }

    /// Report the packs the built-in catalog rejected, as
    /// `BuiltInPolicyCatalog::rejection_notices` gives them
    /// for this batch's built-in selection.
    pub fn with_builtin_pack_rejections<R: Into<CatalogRejectionNotice>>(
        mut self,
        rejections: Vec<R>,
    ) -> Self {
        self.builtin_pack_rejections = rejections.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_inline_suppressions(
        mut self,
        inline_suppressions: PolicyInlineSuppressionOptions,
    ) -> Self {
        self.inline_suppressions = inline_suppressions;
        self
    }

    pub const fn inline_suppressions(&self) -> &PolicyInlineSuppressionOptions {
        &self.inline_suppressions
    }

    pub fn with_scope(mut self, scope: PolicyScopeOptions) -> Self {
        self.scope = scope;
        self
    }

    pub fn with_baseline(mut self, baseline: PolicyBaselineOptions) -> Self {
        self.baseline = baseline;
        self
    }

    /// Evaluate the same policies against `revision` too, classify every head
    /// finding as new or persisting, and gate only on the new ones.
    ///
    /// `revision` is any spelling `git rev-parse` accepts; it must peel to a
    /// commit in the repository that contains the workspace root.
    pub fn with_diff_base(mut self, revision: String) -> Self {
        self.diff_base = Some(revision);
        self
    }

    pub const fn with_required_schema_versions(mut self, required: bool) -> Self {
        self.require_explicit_schema_versions = required;
        self
    }

    pub const fn with_fail_on(mut self, fail_on: PolicyFailOn) -> Self {
        self.fail_on = fail_on;
        self
    }

    pub const fn with_on_inconclusive(mut self, on_inconclusive: PolicyOnInconclusive) -> Self {
        self.on_inconclusive = on_inconclusive;
        self
    }

    /// Allow policy-unit publication and verified reuse, or force full
    /// evaluation without policy-unit cache access.
    pub const fn with_incremental(mut self, incremental: bool) -> Self {
        self.incremental = incremental;
        self
    }

    /// Record each policy's evaluation wall time in its run; see the field.
    pub const fn with_policy_timings(mut self, policy_timings: bool) -> Self {
        self.policy_timings = policy_timings;
        self
    }

    /// Start unknown policies first, then policies with the largest expected cost.
    pub fn with_policy_cost_hints(mut self, hints: PolicyCostHints) -> Self {
        self.policy_cost_hints = hints;
        self
    }

    /// Stop each listed policy at its own deadline; see [`PolicyDeadlines`].
    pub fn with_policy_deadlines(mut self, deadlines: PolicyDeadlines) -> Self {
        self.policy_deadlines = deadlines;
        self
    }

    /// Publish each head policy's run, as [`POLICY_RUN_RESULT_KIND`], on the
    /// request's cancellation token as soon as that policy finishes, so a host
    /// can hand it to the caller before the batch ends (#7557).
    ///
    /// A published run is evaluated but not yet reviewed: suppressions, the
    /// scope document, the baseline and the diff classification apply to the
    /// whole batch once every policy has finished, so they appear only in the
    /// final report, which stays the authoritative result. The diff base's
    /// runs are never published.
    pub const fn with_run_streaming(mut self, stream_runs: bool) -> Self {
        self.stream_runs = stream_runs;
        self
    }

    pub const fn policy_timings(&self) -> bool {
        self.policy_timings
    }

    pub const fn evaluation_date(&self) -> PolicyEvaluationDate {
        self.evaluation_date
    }

    pub const fn suppressions(&self) -> &PolicySuppressionOptions {
        &self.suppressions
    }

    pub const fn scope(&self) -> &PolicyScopeOptions {
        &self.scope
    }

    pub const fn baseline(&self) -> &PolicyBaselineOptions {
        &self.baseline
    }

    pub const fn require_explicit_schema_versions(&self) -> bool {
        self.require_explicit_schema_versions
    }

    pub const fn fail_on(&self) -> PolicyFailOn {
        self.fail_on
    }

    pub const fn on_inconclusive(&self) -> PolicyOnInconclusive {
        self.on_inconclusive
    }

    pub fn diff_base(&self) -> Option<&str> {
        self.diff_base.as_deref()
    }

    pub const fn incremental(&self) -> bool {
        self.incremental
    }

    /// Scope the taint runs to a changed range.
    pub fn with_range(mut self, range: PolicyRangeRequest) -> Self {
        self.range = range;
        self
    }

    pub const fn range(&self) -> &PolicyRangeRequest {
        &self.range
    }

    /// Restrict eligible queries' seed files to `seed_files`, including each
    /// operand of an eligible file-local set. The resident analyzer,
    /// dependencies, and workspace preparation see the whole workspace.
    ///
    /// Canonicalizes `seed_files` into sorted, deduplicated order. Passing an
    /// empty iterator sets `Some(&[])`, which is distinct from an absent
    /// selection (`None`). Authored policy-scope root exclusions still apply.
    /// Cannot be combined with `diff_base` or changed-range requests.
    pub fn with_resident_selected_roots(
        mut self,
        seed_files: impl IntoIterator<Item = WorkspaceRelativePath>,
    ) -> Self {
        let mut roots: Vec<WorkspaceRelativePath> = seed_files.into_iter().collect();
        roots.sort();
        roots.dedup();
        self.resident_selected_roots = Some(roots);
        self
    }

    /// Selected workspace-relative seed roots for a resident
    /// evaluation, or `None` when no resident selection was requested.
    pub fn resident_selected_roots(&self) -> Option<&[WorkspaceRelativePath]> {
        self.resident_selected_roots.as_deref()
    }
    #[doc(hidden)]
    pub fn builtin_selection(&self) -> Option<&BuiltInPolicySelectionRecord> {
        self.builtin_selection.as_ref()
    }
    #[doc(hidden)]
    pub fn builtin_pack_rejections(&self) -> &[CatalogRejectionNotice] {
        &self.builtin_pack_rejections
    }
    #[doc(hidden)]
    pub fn scope_override(&self) -> Option<&Option<PolicyScopeDocument>> {
        self.scope_override.as_ref()
    }
    #[doc(hidden)]
    pub fn set_scope_override(&mut self, value: Option<Option<PolicyScopeDocument>>) {
        self.scope_override = value;
    }
    #[doc(hidden)]
    pub fn identifier_typos_override(&self) -> Option<&Arc<IdentifierTypoTable>> {
        self.identifier_typos.as_ref()
    }
    #[doc(hidden)]
    pub fn set_identifier_typos_override(&mut self, value: Option<Arc<IdentifierTypoTable>>) {
        self.identifier_typos = value;
    }
    #[doc(hidden)]
    pub fn policy_deadlines(&self) -> &PolicyDeadlines {
        &self.policy_deadlines
    }
    #[doc(hidden)]
    pub fn policy_cost_hints(&self) -> &PolicyCostHints {
        &self.policy_cost_hints
    }
    #[doc(hidden)]
    pub fn stream_runs(&self) -> bool {
        self.stream_runs
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn output_order_probe(&self) -> Option<&OutputOrderProbe> {
        self.output_order_probe.as_ref()
    }
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn store_error_probe(&self) -> Option<&PolicyId> {
        self.store_error_probe.as_ref()
    }
}

/// Read the policy catalog supplied by the linked backend.
pub fn built_in_policy_catalog()
-> Result<&'static dyn BuiltInPolicyCatalogHandle, BuiltInPolicyError> {
    policy_engine().built_in_policy_catalog()
}

/// Read the policy bundles supplied by the linked backend.
pub fn policy_bundles() -> Result<&'static dyn PolicyBundlesHandle, BuiltInPolicyError> {
    policy_engine().policy_bundles()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sha256ValueError {
    InvalidLength,
    Uppercase,
    InvalidCharacter { index: usize },
}

impl fmt::Display for Sha256ValueError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => formatter.write_str("SHA-256 value must contain 64 hex digits"),
            Self::Uppercase => formatter.write_str("SHA-256 value must use lowercase hex digits"),
            Self::InvalidCharacter { index } => {
                write!(
                    formatter,
                    "SHA-256 value has an invalid character at byte {index}"
                )
            }
        }
    }
}

impl std::error::Error for Sha256ValueError {}

#[doc(hidden)]
pub fn parse_lower_sha256(value: &str) -> Result<[u8; 32], Sha256ValueError> {
    if let Some(digest) =
        brokk_bifrost_analysis::analyzer::canonical_hash::parse_lower_sha256(value)
    {
        return Ok(digest);
    }
    if value.len() != 64 {
        return Err(Sha256ValueError::InvalidLength);
    }
    let index = value
        .bytes()
        .position(|byte| !(byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .expect("a rejected SHA-256 value has a non-lowercase-hex byte");
    if matches!(value.as_bytes()[index], b'A'..=b'F') {
        Err(Sha256ValueError::Uppercase)
    } else {
        Err(Sha256ValueError::InvalidCharacter { index })
    }
}

/// Scale policy query limits for an analyzer snapshot.
pub fn workspace_scaled_query_limits(
    workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
) -> brokk_bifrost_rql_api::structural::results::CodeQueryExecutionLimits {
    policy_engine().workspace_scaled_query_limits(workspace)
}

/// Semantic identity for a validated policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicySemanticHash([u8; 32]);

impl PolicySemanticHash {
    #[doc(hidden)]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    #[doc(hidden)]
    pub fn from_lower_hex(value: &str) -> Result<Self, Sha256ValueError> {
        parse_lower_sha256(value).map(Self)
    }
}

impl fmt::Display for PolicySemanticHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        brokk_bifrost_analysis::analyzer::canonical_hash::write_lower_hex(&self.0, formatter)
    }
}

impl Serialize for PolicySemanticHash {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PolicySemanticHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_lower_hex(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[doc(hidden)]
pub fn fmt_policy_json_decode_error(
    formatter: &mut std::fmt::Formatter<'_>,
    document: &str,
    message: &str,
    line: usize,
    column: usize,
) -> std::fmt::Result {
    write!(
        formatter,
        "invalid {document} JSON at line {line}, column {column}: {message}"
    )
}

/// Evaluate policy inputs using a host-owned analyzer session.
///
/// Incremental units persist across calls only when the session uses a
/// persisted store; an ephemeral session creates a fresh unit store per batch.
/// Execution-dependent results cannot be published and count as unbounded,
/// including PartialDiscovery when its cause is execution-dependent.
pub fn evaluate_policy_inputs_for_host_session(
    root: impl AsRef<std::path::Path>,
    policy_inputs: &[PolicyEvaluationInput],
    session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    options: &PolicyEvaluationOptions,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
    policy_engine().evaluate_policy_inputs_for_host_session(
        root.as_ref(),
        policy_inputs,
        session,
        options,
        cancellation,
        retention_budget,
    )
}

/// [`evaluate_policy_inputs_for_host_session`] with the host's build-phase
/// cancellation token for semantic IR preparation.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_policy_inputs_for_host_session_with_build_cancellation(
    root: impl AsRef<std::path::Path>,
    policy_inputs: &[PolicyEvaluationInput],
    session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    options: &PolicyEvaluationOptions,
    semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
    policy_engine().evaluate_policy_inputs_for_host_session_with_build_cancellation(
        root.as_ref(),
        policy_inputs,
        session,
        options,
        semantic_ir_build_cancellation,
        cancellation,
        retention_budget,
    )
}

/// Evaluate policy inputs after loading suppression sources.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_policy_inputs_for_host_session_with_suppression_preflight(
    root: impl AsRef<std::path::Path>,
    policy_inputs: &[PolicyEvaluationInput],
    session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    options: &PolicyEvaluationOptions,
    suppression_preflight: PolicySuppressionPreflight,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
    policy_engine().evaluate_policy_inputs_for_host_session_with_suppression_preflight(
        root.as_ref(),
        policy_inputs,
        session,
        options,
        suppression_preflight,
        cancellation,
        retention_budget,
    )
}

/// [`evaluate_policy_inputs_for_host_session_with_suppression_preflight`] with
/// the host's build-phase cancellation token for semantic IR preparation.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_policy_inputs_for_host_session_with_suppression_preflight_and_build_cancellation(
    root: impl AsRef<std::path::Path>,
    policy_inputs: &[PolicyEvaluationInput],
    session: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    options: &PolicyEvaluationOptions,
    suppression_preflight: PolicySuppressionPreflight,
    semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
    policy_engine()
        .evaluate_policy_inputs_for_host_session_with_suppression_preflight_and_build_cancellation(
            root.as_ref(),
            policy_inputs,
            session,
            options,
            suppression_preflight,
            semantic_ir_build_cancellation,
            cancellation,
            retention_budget,
        )
}

/// Construct the outcome for a failed suppression preflight.
pub fn suppression_preflight_failure_outcome(
    options: &PolicyEvaluationOptions,
    preflight: PolicySuppressionPreflight,
    selection_elapsed: std::time::Duration,
    suppression_preflight_elapsed: std::time::Duration,
) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
    policy_engine().suppression_preflight_failure_outcome(
        options,
        preflight,
        selection_elapsed,
        suppression_preflight_elapsed,
    )
}

/// Construct the outcome when the workspace snapshot misses its deadline.
pub fn workspace_snapshot_deadline_outcome_with_preflight(
    options: &PolicyEvaluationOptions,
    selected_policy_ids: Vec<PolicyId>,
    selection_elapsed: std::time::Duration,
    suppression_preflight: &PolicySuppressionPreflight,
    suppression_preflight_elapsed: std::time::Duration,
    snapshot_elapsed: std::time::Duration,
) -> Result<PolicyBatchOutcome, PolicyCoordinatorError> {
    policy_engine().workspace_snapshot_deadline_outcome_with_preflight(
        options,
        selected_policy_ids,
        selection_elapsed,
        suppression_preflight,
        suppression_preflight_elapsed,
        snapshot_elapsed,
    )
}

/// Load configured suppression sources before analyzer readiness.
pub fn preflight_policy_suppressions(
    root: impl AsRef<std::path::Path>,
    options: &PolicyEvaluationOptions,
) -> Result<PolicySuppressionPreflight, PolicyCoordinatorError> {
    policy_engine().preflight_policy_suppressions(root.as_ref(), options)
}

#[allow(clippy::too_many_arguments)]
pub fn explain_policy_inputs_with_semantic_models(
    root: &std::path::Path,
    policy_inputs: &[PolicyEvaluationInput],
    target: &ExplanationTarget,
    generation: Option<ExplanationGeneration>,
    workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
    semantic_models: Option<
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
    >,
    flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    limits: &ExplanationLimits,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<PolicyExplanation, ExplainError> {
    policy_engine().explain_policy_inputs_with_semantic_models(
        root,
        policy_inputs,
        target,
        generation,
        workspace,
        semantic_models,
        flow_state,
        cancellation,
        limits,
        retention_budget,
    )
}

/// [`explain_policy_inputs_with_semantic_models`] with the host's build-phase
/// cancellation token for semantic IR preparation.
#[allow(clippy::too_many_arguments)]
pub fn explain_policy_inputs_with_semantic_models_and_build_cancellation(
    root: &std::path::Path,
    policy_inputs: &[PolicyEvaluationInput],
    target: &ExplanationTarget,
    generation: Option<ExplanationGeneration>,
    workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
    semantic_models: Option<
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
    >,
    flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
    semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    limits: &ExplanationLimits,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<PolicyExplanation, ExplainError> {
    policy_engine().explain_policy_inputs_with_semantic_models_and_build_cancellation(
        root,
        policy_inputs,
        target,
        generation,
        workspace,
        semantic_models,
        flow_state,
        semantic_ir_build_cancellation,
        cancellation,
        limits,
        retention_budget,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn rank_policy_near_misses_with_semantic_models(
    root: &std::path::Path,
    policy_inputs: &[PolicyEvaluationInput],
    candidates: &NearMissCandidates,
    generation: Option<ExplanationGeneration>,
    workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
    semantic_models: Option<
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
    >,
    flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    limits: &ExplanationLimits,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<PolicyNearMissRanking, ExplainError> {
    policy_engine().rank_policy_near_misses_with_semantic_models(
        root,
        policy_inputs,
        candidates,
        generation,
        workspace,
        semantic_models,
        flow_state,
        cancellation,
        limits,
        retention_budget,
    )
}

/// [`rank_policy_near_misses_with_semantic_models`] with the host's build-phase
/// cancellation token for semantic IR preparation.
#[allow(clippy::too_many_arguments)]
pub fn rank_policy_near_misses_with_semantic_models_and_build_cancellation(
    root: &std::path::Path,
    policy_inputs: &[PolicyEvaluationInput],
    candidates: &NearMissCandidates,
    generation: Option<ExplanationGeneration>,
    workspace: Option<&brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer>,
    semantic_models: Option<
        brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelActivationRead,
    >,
    flow_state: Option<&brokk_bifrost_flow_lib::engine::FlowWorkspaceState>,
    semantic_ir_build_cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    cancellation: Option<&brokk_bifrost_analysis::CancellationToken>,
    limits: &ExplanationLimits,
    retention_budget: &brokk_bifrost_analysis::retention_budget::RetentionBudget,
) -> Result<PolicyNearMissRanking, ExplainError> {
    policy_engine().rank_policy_near_misses_with_semantic_models_and_build_cancellation(
        root,
        policy_inputs,
        candidates,
        generation,
        workspace,
        semantic_models,
        flow_state,
        semantic_ir_build_cancellation,
        cancellation,
        limits,
        retention_budget,
    )
}

macro_rules! define_shared_policy_identifier {
    ($name:ident, $max_bytes:expr, $allow_dot:expr) => {
        brokk_bifrost_analysis::analyzer::identifier::define_identifier! {
            #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
            pub struct $name {
                max_bytes: $max_bytes,
                allow_dot: $allow_dot,
                error: PolicyIdentifierError,
            }
        }
    };
}

define_shared_policy_identifier!(EndpointId, 200, true);
define_shared_policy_identifier!(TaintEntryId, 128, false);
define_shared_policy_identifier!(TaintStoreName, 128, false);
define_shared_policy_identifier!(FindingCombinationId, 128, false);
define_shared_policy_identifier!(TaintLabel, 128, false);
define_shared_policy_identifier!(TaintTag, 128, false);
define_shared_policy_identifier!(TaintImpact, 128, false);
define_shared_policy_identifier!(TypestateStateId, 128, false);
define_shared_policy_identifier!(TypestateEventId, 128, false);
define_shared_policy_identifier!(TypestateExpectationId, 128, false);
define_shared_policy_identifier!(PolicyAssertId, 128, false);
define_shared_policy_identifier!(RowBindingName, 128, false);
define_shared_policy_identifier!(RowGroupName, 128, false);
define_shared_policy_identifier!(RowAggregateName, 128, false);

macro_rules! serialize_shared_identifier {
    ($($name:ty),+ $(,)?) => { $(
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> { serializer.serialize_str(self.as_str()) }
        }
    )+ };
}
macro_rules! deserialize_shared_identifier {
    ($($name:ty),+ $(,)?) => { $(
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
            }
        }
    )+ };
}
serialize_shared_identifier!(
    EndpointId,
    TaintEntryId,
    FindingCombinationId,
    TaintLabel,
    TaintTag,
    TaintImpact,
    TypestateStateId,
    TypestateEventId,
    TypestateExpectationId
);
deserialize_shared_identifier!(
    EndpointId,
    TaintEntryId,
    TypestateStateId,
    TypestateEventId,
    TypestateExpectationId
);

/// SHA-256 identity for an authored taint catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintCatalogHash([u8; 32]);
impl TaintCatalogHash {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn from_lower_hex(value: &str) -> Result<Self, Sha256ValueError> {
        parse_lower_sha256(value).map(Self)
    }
}
impl fmt::Display for TaintCatalogHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}
impl FromStr for TaintCatalogHash {
    type Err = Sha256ValueError;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::from_lower_hex(value)
    }
}
impl<'de> Deserialize<'de> for TaintCatalogHash {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::from_lower_hex(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[doc(hidden)]
pub const fn is_false(value: &bool) -> bool {
    !*value
}

macro_rules! impl_finding_anchor_stability {
    ($anchor:ident) => {
        impl $anchor {
            pub const fn stability(&self) -> $crate::finding_identity::FindingIdentityStability {
                match self {
                    Self::Strong(_) => $crate::finding_identity::FindingIdentityStability::Strong,
                    Self::Weak(_) => $crate::finding_identity::FindingIdentityStability::Weak,
                }
            }
        }
    };
}

pub(crate) use impl_finding_anchor_stability;

#[doc(hidden)]
pub fn serialize_display_value<T, S>(value: &T, serializer: S) -> Result<S::Ok, S::Error>
where
    T: std::fmt::Display,
    S: serde::Serializer,
{
    serializer.collect_str(value)
}

#[cfg(test)]
mod standalone_engine_seams {
    #[unsafe(no_mangle)]
    fn __brokk_bifrost_flow_backend_v1() -> &'static dyn brokk_bifrost_flow_lib::engine::FlowEngine
    {
        unreachable!("brokk-bifrost-policy-api unit tests link no flow engine")
    }

    #[unsafe(no_mangle)]
    extern "C" fn __brokk_bifrost_rql_backend_v1(
        _expected_contract: *const std::sync::atomic::AtomicU8,
    ) -> *const () {
        unreachable!("brokk-bifrost-policy-api unit tests link no RQL engine")
    }
}
