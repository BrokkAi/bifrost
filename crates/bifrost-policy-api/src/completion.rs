//! Validated policy completion, scope, and finding certainty contracts.

use crate::{
    PolicyDiagnostics, PolicyIncompleteReason, PolicySelectionProvenance, ReportValueError,
    tighten_vec, validate_report_identifier, validate_report_prose, validate_single_line_text,
};

/// Bound on the authored reason of a policy `:certainty` declaration.
pub const MAX_DECLARED_CERTAINTY_REASON_BYTES: usize = 512;

/// The rule shared by the policy decoder and the report reader: nonblank,
/// single-line, bounded text.
pub fn valid_declared_certainty_reason(reason: &str) -> bool {
    !reason.trim().is_empty()
        && validate_single_line_text(reason, MAX_DECLARED_CERTAINTY_REASON_BYTES).is_ok()
}
use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;
use brokk_bifrost_rql_api::query::{CapabilityEvaluation, QueryInputDomain, UnsupportedReason};
use brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode;
use serde::{Deserialize, Deserializer, Serialize, de};
use std::fmt;

#[doc(hidden)]
pub const MAX_TYPED_REASONS: usize = 256;
#[doc(hidden)]
pub const MAX_CAPABILITIES: usize = 64;
#[doc(hidden)]
pub const MAX_INCONCLUSIVE_FILES: usize = 256;

#[doc(hidden)]
pub fn normalized_report_identifier(value: impl Into<String>) -> Result<String, ReportValueError> {
    let mut value = value.into();
    validate_report_identifier(&value)?;
    tighten_string(&mut value);
    Ok(value)
}

fn has_canonical_typed_reasons<T: Ord>(reasons: &[T]) -> bool {
    !reasons.is_empty()
        && reasons.len() <= MAX_TYPED_REASONS
        && reasons.windows(2).all(|pair| pair[0] < pair[1])
}
#[doc(hidden)]
pub fn tighten_string(value: &mut String) {
    *value = std::mem::take(value).into_boxed_str().into_string();
}

pub use brokk_bifrost_rql_api::structural::results::{
    GAP_SITE_CAUSE_MAX_BYTES, GAP_SITE_ITEM_CAP,
    GAP_SITE_NAME_MAX_BYTES as GAP_SITE_CALLABLE_MAX_BYTES,
    GAP_SITE_NAME_MAX_BYTES as GAP_SITE_PATH_MAX_BYTES,
};

/// An optional callable and inclusive, one-based source line range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PolicyGapLocation {
    pub callable: Option<String>,
    pub start_line: Option<u64>,
    pub end_line: Option<u64>,
}

/// A grouped producer observation. Run entries have no source location and
/// always have one occurrence for each distinct run-wide condition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
pub enum PolicyGapSite {
    Site {
        reason: PolicyIncompleteReason,
        file: String,
        location: Option<PolicyGapLocation>,
        cause: String,
        occurrences: u64,
    },
    Run {
        reason: PolicyIncompleteReason,
        cause: String,
        occurrences: u64,
    },
}

type GapSiteKey<'a> = (
    PolicyIncompleteReason,
    Option<&'a str>,
    Option<u64>,
    Option<u64>,
    Option<&'a str>,
    &'a str,
);

impl PolicyGapSite {
    fn key(&self) -> GapSiteKey<'_> {
        match self {
            Self::Run { reason, cause, .. } => (*reason, None, None, None, None, cause),
            Self::Site {
                reason,
                file,
                location,
                cause,
                ..
            } => (
                *reason,
                Some(file),
                location.as_ref().and_then(|l| l.start_line),
                location.as_ref().and_then(|l| l.end_line),
                location.as_ref().and_then(|l| l.callable.as_deref()),
                cause,
            ),
        }
    }
    fn valid(&self) -> bool {
        let (cause, occurrences) = match self {
            Self::Run {
                cause, occurrences, ..
            } => {
                if *occurrences != 1 {
                    return false;
                }
                (cause, occurrences)
            }
            Self::Site {
                file,
                location,
                cause,
                occurrences,
                ..
            } => {
                if file.len() > GAP_SITE_PATH_MAX_BYTES || WorkspaceRelativePath::new(file).is_err()
                {
                    return false;
                }
                if let Some(l) = location {
                    if l.callable.as_ref().is_some_and(|s| {
                        !brokk_bifrost_rql_api::structural::results::valid_gap_site_callable(s)
                    }) {
                        return false;
                    }
                    if !matches!(
                        (l.start_line, l.end_line),
                        (None, None) | (Some(1..), Some(1..))
                    ) || matches!((l.start_line, l.end_line), (Some(a), Some(b)) if a > b)
                        || (l.callable.is_none() && l.start_line.is_none())
                    {
                        return false;
                    }
                }
                (cause, occurrences)
            }
        };
        *occurrences > 0
            && cause.len() <= GAP_SITE_CAUSE_MAX_BYTES
            && !cause.chars().any(char::is_control)
    }
}

/// Bounded grouped observations. Omitted count includes placed observations
/// and distinct run-wide conditions not shown. Identical placed tuples are
/// grouped with their observed multiplicity; run conditions count once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PolicyGapSites {
    pub items: Vec<PolicyGapSite>,
    pub omitted_count: u64,
}
impl PolicyGapSites {
    pub fn new(
        items: Vec<PolicyGapSite>,
        omitted_count: u64,
        reasons: &[PolicyIncompleteReason],
    ) -> Result<Self, CompletionReasonError> {
        let result = Self {
            items,
            omitted_count,
        };
        result.validate(reasons)?;
        Ok(result)
    }
    // Remove the last non-representative first, then the last representative.
    // This preserves one location for each reason for as long as space permits.
    pub(crate) fn omit_last_item(&mut self) -> bool {
        let Some(last) = self.items.len().checked_sub(1) else {
            return false;
        };
        let index = (0..=last)
            .rev()
            .find(|&i| {
                self.items[..i]
                    .iter()
                    .any(|item| item.key().0 == self.items[i].key().0)
            })
            .unwrap_or(last);
        let item = self.items.remove(index);
        let occurrences = match item {
            PolicyGapSite::Site { occurrences, .. } | PolicyGapSite::Run { occurrences, .. } => {
                occurrences
            }
        };
        self.omitted_count = self.omitted_count.saturating_add(occurrences);
        self.items.shrink_to_fit();
        true
    }
    fn validate(&self, reasons: &[PolicyIncompleteReason]) -> Result<(), CompletionReasonError> {
        if self.items.len() > GAP_SITE_ITEM_CAP
            || self
                .items
                .iter()
                .any(|i| !i.valid() || !reasons.contains(&i.key().0))
            || !self.items.windows(2).all(|w| w[0].key() < w[1].key())
            || (self.omitted_count == 0
                && reasons
                    .iter()
                    .any(|reason| !self.items.iter().any(|item| item.key().0 == *reason)))
        {
            return Err(CompletionReasonError::InvalidGapSites);
        }
        Ok(())
    }

    fn add_fallback(&mut self, reason: PolicyIncompleteReason) {
        if self.items.iter().any(|item| item.key().0 == reason) {
            return;
        }
        if self.items.len() == GAP_SITE_ITEM_CAP {
            self.omitted_count = self.omitted_count.saturating_add(1);
            return;
        }
        self.items.push(PolicyGapSite::Run {
            reason,
            cause: reason.fallback_gap_cause().to_owned(),
            occurrences: 1,
        });
        self.items.sort_by(|a, b| a.key().cmp(&b.key()));
    }

    pub(crate) fn replace_reason(
        &mut self,
        from: PolicyIncompleteReason,
        to: PolicyIncompleteReason,
    ) {
        for item in &mut self.items {
            match item {
                PolicyGapSite::Run { reason, cause, .. } if *reason == from => {
                    *reason = to;
                    if cause == from.fallback_gap_cause() {
                        *cause = to.fallback_gap_cause().to_owned();
                    }
                }
                PolicyGapSite::Site { reason, .. } if *reason == from => *reason = to,
                _ => {}
            }
        }
        self.items.sort_by(|a, b| a.key().cmp(&b.key()));
        let mut merged: Vec<PolicyGapSite> = Vec::with_capacity(self.items.len());
        for item in self.items.drain(..) {
            if let Some(last) = merged.last_mut().filter(|last| last.key() == item.key()) {
                let count = match &item {
                    PolicyGapSite::Run { occurrences, .. }
                    | PolicyGapSite::Site { occurrences, .. } => *occurrences,
                };
                match last {
                    PolicyGapSite::Run { .. } => {}
                    PolicyGapSite::Site { occurrences, .. } => {
                        *occurrences = occurrences.saturating_add(count)
                    }
                }
            } else {
                merged.push(item);
            }
        }
        self.items = merged;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyRunCompletion {
    Complete,
    ProvenSubset {
        codes: Vec<CodeQueryDiagnosticCode>,
    },
    /// The run is precise and terminating, but its precision rests on
    /// authored-complete external procedure summaries rather than on code
    /// Bifrost analyzed (#1916). It ranks below `Complete`, which stays reserved
    /// for a result proven exhaustively from analyzed code, and above
    /// `Inconclusive`. A summary-backed conclusion never launders authored trust
    /// into `Complete`.
    ProvenBySummary,
    Inconclusive {
        reasons: Vec<PolicyIncompleteReason>,
        /// Which files the blocked verdict concerns (#5433).
        scope: InconclusiveScope,
        #[serde(skip_serializing_if = "Option::is_none")]
        gap_sites: Option<PolicyGapSites>,
    },
    /// The selected policy could not run because its required workspace
    /// capability was unavailable. An implicit catalog selection does not
    /// affect the batch exit status; an explicit policy ID request does.
    NotRun {
        unavailable_capabilities: Vec<UnavailablePolicyCapability>,
        selected_by: PolicySelectionProvenance,
    },
    Unsupported {
        capability: PolicyCapability,
    },
    Failed {
        reasons: Vec<PolicyFailureReason>,
    },
}

impl PolicyRunCompletion {
    #[doc(hidden)]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::ProvenSubset { .. } => "proven_subset",
            Self::ProvenBySummary => "proven_by_summary",
            Self::Inconclusive { .. } => "inconclusive",
            Self::NotRun { .. } => "not_run",
            Self::Unsupported { .. } => "unsupported",
            Self::Failed { .. } => "failed",
        }
    }

    /// Map the canonical query-domain support decision without re-evaluating
    /// it or laundering unavailable coverage into a clean policy run.
    pub fn from_query_capability_evaluation(evaluation: &CapabilityEvaluation) -> Self {
        match evaluation {
            CapabilityEvaluation::Supported { .. } => Self::Complete,
            CapabilityEvaluation::Unsupported { evidence, reason } => Self::Unsupported {
                capability: PolicyCapability::QueryDomain {
                    domain: match evidence.selected_input() {
                        QueryInputDomain::Single(domain) => domain.kind().label().to_owned(),
                        QueryInputDomain::CrossDomain { .. } => "cross_domain".to_owned(),
                    },
                    capability: evidence.capability().map(|value| value.as_str().to_owned()),
                    reason: match reason {
                        UnsupportedReason::CapabilityUnavailable => "capability_unavailable",
                        UnsupportedReason::ProviderUnavailable => "provider_unavailable",
                        UnsupportedReason::PackUnavailable => "pack_unavailable",
                        UnsupportedReason::CrossDomainOperatorUnavailable => {
                            "cross_domain_operator_unavailable"
                        }
                    }
                    .to_owned(),
                },
            },
            CapabilityEvaluation::Incomplete { .. } => {
                Self::inconclusive(vec![PolicyIncompleteReason::CapabilityIncomplete])
                    .expect("one typed incomplete reason is canonical")
            }
            CapabilityEvaluation::Invalid { .. } => {
                Self::failed(vec![PolicyFailureReason::InvalidExecutionPlan])
                    .expect("one typed failure reason is canonical")
            }
        }
    }

    /// An inconclusive completion whose causes are not tied to files, so its
    /// verdict concerns the whole run.
    pub fn inconclusive(
        reasons: Vec<PolicyIncompleteReason>,
    ) -> Result<Self, CompletionReasonError> {
        Self::inconclusive_in(reasons, InconclusiveScope::Run)
    }

    /// An inconclusive completion whose every cause lies in `scope`.
    #[doc(hidden)]
    pub fn inconclusive_in(
        mut reasons: Vec<PolicyIncompleteReason>,
        scope: InconclusiveScope,
    ) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        let omitted_count = reasons.len().saturating_sub(GAP_SITE_ITEM_CAP) as u64;
        let items = reasons
            .iter()
            .take(GAP_SITE_ITEM_CAP)
            .map(|reason| PolicyGapSite::Run {
                reason: *reason,
                cause: reason.fallback_gap_cause().to_owned(),
                occurrences: 1,
            })
            .collect();
        Ok(Self::Inconclusive {
            reasons,
            scope,
            gap_sites: Some(PolicyGapSites {
                items,
                omitted_count,
            }),
        })
    }

    /// Build a completion from already selected, canonical observations.
    pub fn inconclusive_with_gap_sites(
        mut reasons: Vec<PolicyIncompleteReason>,
        scope: InconclusiveScope,
        items: Vec<PolicyGapSite>,
        omitted_count: u64,
    ) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        scope.validate()?;
        let gap_sites = PolicyGapSites::new(items, omitted_count, &reasons)?;
        Ok(Self::Inconclusive {
            reasons,
            scope,
            gap_sites: Some(gap_sites),
        })
    }

    /// Which files an inconclusive verdict concerns. `None` for every other
    /// completion.
    pub const fn inconclusive_scope(&self) -> Option<&InconclusiveScope> {
        match self {
            Self::Inconclusive { scope, .. } => Some(scope),
            _ => None,
        }
    }

    /// Whether the caller's deadline for this one policy stopped it, so the
    /// run is a timeout rather than Bifrost's own inconclusive verdict.
    pub fn stopped_by_rule_deadline(&self) -> bool {
        matches!(
            self,
            Self::Inconclusive { reasons, .. }
                if reasons.contains(&PolicyIncompleteReason::RuleDeadlineExceeded)
        )
    }

    /// Add one incomplete reason that is not tied to files.
    ///
    /// A reliable completion becomes inconclusive for the whole run, and an
    /// inconclusive one keeps its reasons and widens its scope to the whole
    /// run. A run that failed, was unsupported or did not run published no
    /// verdict to block and is left as it is; the return value says whether
    /// the reason was recorded.
    /// Reflect truncated diagnostic detail in this completion.
    ///
    /// This is the one decision point (#13204). A reliable completion stays
    /// as it is when the truncation is detail-only: the typed
    /// `report_retention_budget`/`detail_retention` cause is certified and
    /// every other cause in the lossless inventory is one this completion
    /// admits, so nothing but per-site detail was dropped. Every other
    /// truncation makes the run inconclusive, as before.
    #[doc(hidden)]
    pub fn reflect_truncated_diagnostics(&mut self, diagnostics: &PolicyDiagnostics) {
        if self.is_reliable()
            && !diagnostics.entries_dropped()
            && diagnostics.causes().truncation_is_detail_only(self)
        {
            return;
        }
        if !diagnostics.entries_dropped()
            && diagnostics.causes().truncation_is_detail_only(self)
            && let Self::Inconclusive {
                reasons, gap_sites, ..
            } = self
        {
            let new_reason = !reasons.contains(&PolicyIncompleteReason::ReportRetentionBudget);
            reasons.push(PolicyIncompleteReason::ReportRetentionBudget);
            if new_reason && let Some(sites) = gap_sites {
                sites.add_fallback(PolicyIncompleteReason::ReportRetentionBudget);
            }
            normalize_nonempty(reasons).expect("typed retention reason remains canonical");
            return;
        }
        self.mark_inconclusive(PolicyIncompleteReason::ReportRetentionBudget);
    }

    #[doc(hidden)]
    pub fn mark_inconclusive(&mut self, reason: PolicyIncompleteReason) -> bool {
        match self {
            Self::Complete | Self::ProvenSubset { .. } | Self::ProvenBySummary => {
                *self = Self::inconclusive(vec![reason])
                    .expect("one typed incomplete reason is canonical");
                true
            }
            Self::Inconclusive {
                reasons,
                scope,
                gap_sites,
            } => {
                let new_reason = !reasons.contains(&reason);
                reasons.push(reason);
                if new_reason && let Some(sites) = gap_sites {
                    sites.add_fallback(reason);
                }
                normalize_nonempty(reasons).expect("one more typed reason stays canonical");
                *scope = InconclusiveScope::Run;
                true
            }
            Self::NotRun { .. } | Self::Unsupported { .. } | Self::Failed { .. } => false,
        }
    }

    pub fn failed(mut reasons: Vec<PolicyFailureReason>) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        Ok(Self::Failed { reasons })
    }

    pub fn proven_subset(
        mut codes: Vec<CodeQueryDiagnosticCode>,
    ) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut codes)?;
        Ok(Self::ProvenSubset { codes })
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    /// Whether this run is reliable enough for the policy batch exit status.
    pub const fn is_reliable(&self) -> bool {
        matches!(
            self,
            Self::Complete | Self::ProvenSubset { .. } | Self::ProvenBySummary
        ) || matches!(
            self,
            Self::NotRun {
                selected_by: PolicySelectionProvenance::PackCategoryOrDefault,
                ..
            }
        )
    }

    /// Whether a negative result proves that all applicable matches were found
    /// from analyzed code. Only `Complete` qualifies: a summary-backed run
    /// proves absence only under authored trust, which this predicate never
    /// grants.
    pub const fn is_exhaustive(&self) -> bool {
        matches!(self, Self::Complete)
    }

    /// Whether a run with no findings may still exit clean rather than
    /// unreliable. Exhaustive analysis qualifies; so does a run closed entirely
    /// by authored-complete external summaries, because the `require-model`
    /// contract trusts those models. A proven subset does not: it never searched
    /// the whole program.
    pub const fn permits_clean_negative(&self) -> bool {
        matches!(self, Self::Complete | Self::ProvenBySummary)
            || matches!(
                self,
                Self::NotRun {
                    selected_by: PolicySelectionProvenance::PackCategoryOrDefault,
                    ..
                }
            )
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), CompletionReasonError> {
        match self {
            Self::Complete | Self::ProvenBySummary => Ok(()),
            Self::ProvenSubset { codes } => {
                let mut normalized = codes.clone();
                normalize_nonempty(&mut normalized)?;
                if &normalized != codes {
                    return Err(CompletionReasonError::NonCanonical);
                }
                Ok(())
            }
            Self::Inconclusive {
                reasons,
                scope,
                gap_sites,
            } => {
                let mut normalized = reasons.clone();
                normalize_nonempty(&mut normalized)?;
                if &normalized != reasons {
                    return Err(CompletionReasonError::NonCanonical);
                }
                scope.validate()?;
                if let Some(sites) = gap_sites {
                    sites.validate(reasons)?;
                }
                Ok(())
            }
            Self::NotRun {
                unavailable_capabilities,
                ..
            } => {
                if unavailable_capabilities.is_empty() {
                    return Err(CompletionReasonError::Empty);
                }
                if unavailable_capabilities.len() > MAX_CAPABILITIES {
                    return Err(CompletionReasonError::TooMany {
                        max_items: MAX_CAPABILITIES,
                    });
                }
                let mut normalized = unavailable_capabilities.clone();
                normalized.sort();
                normalized.dedup();
                if &normalized != unavailable_capabilities {
                    return Err(CompletionReasonError::NonCanonical);
                }
                Ok(())
            }
            Self::Unsupported { capability } => capability.validate().map_err(Into::into),
            Self::Failed { reasons } => {
                let mut normalized = reasons.clone();
                normalize_nonempty(&mut normalized)?;
                if &normalized != reasons {
                    return Err(CompletionReasonError::NonCanonical);
                }
                Ok(())
            }
        }
    }
}

/// Which files an inconclusive verdict concerns (#5433).
///
/// `Files` is a promise: every finding the run could have missed lies in one
/// of the listed files, so its verdict on any other file is as reliable as a
/// complete run's. A cause that cannot keep that promise makes the scope
/// `Run`. So does every constructor that is not told otherwise, which keeps a
/// new inconclusive cause fail-closed until someone attributes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InconclusiveScope {
    /// The verdict concerns the run as a whole and names no file.
    Run,
    /// The verdict concerns only these files.
    Files {
        /// Workspace-relative paths, sorted and distinct, as a finding's
        /// `primary.path` spells them.
        files: Vec<String>,
        /// Whether the bound left files out. A truncated list does not keep
        /// the promise, so a reader treats it as `Run`.
        truncated: bool,
    },
}

impl InconclusiveScope {
    /// The scope of causes that lie in `files`. No file at all is not a
    /// promise about any file, so it is the whole run.
    #[doc(hidden)]
    pub fn of_files<'a>(files: impl IntoIterator<Item = &'a WorkspaceRelativePath>) -> Self {
        let mut files = files
            .into_iter()
            .map(|path| path.as_str().to_owned())
            .collect::<Vec<_>>();
        if files.is_empty() {
            return Self::Run;
        }
        files.sort();
        files.dedup();
        let truncated = files.len() > MAX_INCONCLUSIVE_FILES;
        files.truncate(MAX_INCONCLUSIVE_FILES);
        tighten_vec(&mut files);
        Self::Files { files, truncated }
    }

    /// The scope of a verdict blocked by the causes of both scopes.
    #[doc(hidden)]
    pub fn union(self, other: Self) -> Self {
        match (self, other) {
            (
                Self::Files {
                    mut files,
                    truncated,
                },
                Self::Files {
                    files: other_files,
                    truncated: other_truncated,
                },
            ) => {
                files.extend(other_files);
                files.sort();
                files.dedup();
                let truncated =
                    truncated || other_truncated || files.len() > MAX_INCONCLUSIVE_FILES;
                files.truncate(MAX_INCONCLUSIVE_FILES);
                tighten_vec(&mut files);
                Self::Files { files, truncated }
            }
            _ => Self::Run,
        }
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), CompletionReasonError> {
        let Self::Files { files, .. } = self else {
            return Ok(());
        };
        if files.is_empty() {
            return Err(CompletionReasonError::Empty);
        }
        if files.len() > MAX_INCONCLUSIVE_FILES {
            return Err(CompletionReasonError::TooMany {
                max_items: MAX_INCONCLUSIVE_FILES,
            });
        }
        if files.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(CompletionReasonError::NonCanonical);
        }
        Ok(())
    }
}

/// A required capability that prevented a policy from running.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UnavailablePolicyCapability {
    pub label: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyCapability {
    TaintEvaluation,
    TypestateEvaluation,
    QueryFeature {
        language: String,
        feature: String,
    },
    QueryDomain {
        domain: String,
        capability: Option<String>,
        reason: String,
    },
}

impl PolicyCapability {
    pub fn query_feature(
        language: impl Into<String>,
        feature: impl Into<String>,
    ) -> Result<Self, ReportValueError> {
        let mut language = language.into();
        let mut feature = feature.into();
        validate_report_identifier(&language)?;
        validate_report_identifier(&feature)?;
        tighten_string(&mut language);
        tighten_string(&mut feature);
        Ok(Self::QueryFeature { language, feature })
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::QueryFeature { language, feature } => {
                validate_report_identifier(language)?;
                validate_report_identifier(feature)?;
            }
            Self::QueryDomain {
                domain,
                capability,
                reason,
            } => {
                validate_report_identifier(domain)?;
                if let Some(capability) = capability {
                    validate_report_identifier(capability)?;
                }
                validate_report_identifier(reason)?;
            }
            Self::TaintEvaluation | Self::TypestateEvaluation => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FindingCertainty {
    Definite,
    Possible { reasons: Vec<CertaintyReason> },
}

impl FindingCertainty {
    /// The stable snake_case tag, byte-identical to the serde tag.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Definite => "definite",
            Self::Possible { .. } => "possible",
        }
    }

    pub fn possible(mut reasons: Vec<CertaintyReason>) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        for reason in &reasons {
            reason.validate()?;
        }
        Ok(Self::Possible { reasons })
    }

    /// Apply a declared ceiling, preserving it at the cap by discarding the last existing reason.
    pub fn declare_possible(&mut self, reason: &str) {
        let declared = CertaintyReason::PolicyDeclared {
            reason: reason.to_owned(),
        };
        // Policy decode admits only reasons the report reader accepts.
        assert!(
            declared.validate().is_ok(),
            "declared certainty reason violates the report contract: {reason:?}"
        );
        let reasons = match self {
            Self::Definite => {
                *self = Self::Possible {
                    reasons: vec![declared],
                };
                return;
            }
            Self::Possible { reasons } => reasons,
        };
        if reasons.contains(&declared) {
            return;
        }
        if reasons.len() == MAX_TYPED_REASONS {
            reasons.pop();
        }
        reasons.push(declared);
        reasons.sort();
        reasons.dedup();
        tighten_vec(reasons);
    }

    pub fn reasons(&self) -> &[CertaintyReason] {
        match self {
            Self::Definite => &[],
            Self::Possible { reasons } => reasons,
        }
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), ReportValueError> {
        if let Self::Possible { reasons } = self {
            if !has_canonical_typed_reasons(reasons) {
                return Err(ReportValueError::NonCanonicalSet {
                    field: "certainty_reasons",
                });
            }
            for reason in reasons {
                reason.validate()?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FindingCompleteness {
    Complete,
    Partial {
        reasons: Vec<FindingIncompleteReason>,
    },
}

impl FindingCompleteness {
    /// The stable snake_case tag, byte-identical to the serde tag.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial { .. } => "partial",
        }
    }

    pub fn partial(
        mut reasons: Vec<FindingIncompleteReason>,
    ) -> Result<Self, CompletionReasonError> {
        normalize_nonempty(&mut reasons)?;
        Ok(Self::Partial { reasons })
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    pub fn reasons(&self) -> &[FindingIncompleteReason] {
        match self {
            Self::Complete => &[],
            Self::Partial { reasons } => reasons,
        }
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), ReportValueError> {
        if let Self::Partial { reasons } = self
            && !has_canonical_typed_reasons(reasons)
        {
            return Err(ReportValueError::NonCanonicalSet {
                field: "finding_incomplete_reasons",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletionReasonError {
    Empty,
    TooMany { max_items: usize },
    NonCanonical,
    InvalidReason { source: ReportValueError },
    InvalidGapSites,
}

impl fmt::Display for CompletionReasonError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => {
                formatter.write_str("a non-complete state requires at least one typed reason")
            }
            Self::TooMany { max_items } => {
                write!(
                    formatter,
                    "a typed reason set may contain at most {max_items} items"
                )
            }
            Self::NonCanonical => formatter.write_str(
                "typed completion reasons must be sorted, unique, and tightly normalized",
            ),
            Self::InvalidGapSites => {
                formatter.write_str("invalid or non-canonical policy gap sites")
            }
            Self::InvalidReason { source } => write!(formatter, "invalid typed reason: {source}"),
        }
    }
}

impl std::error::Error for CompletionReasonError {}

impl From<ReportValueError> for CompletionReasonError {
    fn from(source: ReportValueError) -> Self {
        Self::InvalidReason { source }
    }
}

#[doc(hidden)]
pub fn normalize_nonempty<T: Ord>(values: &mut Vec<T>) -> Result<(), CompletionReasonError> {
    if values.len() > MAX_TYPED_REASONS {
        return Err(CompletionReasonError::TooMany {
            max_items: MAX_TYPED_REASONS,
        });
    }
    values.sort();
    values.dedup();
    if values.is_empty() {
        return Err(CompletionReasonError::Empty);
    }
    tighten_vec(values);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CertaintyReason {
    AmbiguousReceiver,
    AmbiguousDispatch,
    NameBasedResolution,
    MultipleCandidateDeclarations,
    AnalyzerAmbiguity {
        code: String,
    },
    /// The row explicitly models a may relation, with its producer's reason.
    MayEvidence {
        reason: String,
    },
    /// The policy author declares its findings to be review prompts.
    PolicyDeclared {
        reason: String,
    },
}

impl CertaintyReason {
    /// The stable snake_case tag. An analyzer ambiguity carries its own code,
    /// which is the more specific answer, so the code is the label.
    pub fn label(&self) -> &str {
        match self {
            Self::AmbiguousReceiver => "ambiguous_receiver",
            Self::AmbiguousDispatch => "ambiguous_dispatch",
            Self::NameBasedResolution => "name_based_resolution",
            Self::MultipleCandidateDeclarations => "multiple_candidate_declarations",
            Self::AnalyzerAmbiguity { code } => code.as_str(),
            Self::MayEvidence { reason } => reason.as_str(),
            Self::PolicyDeclared { .. } => "policy_declared",
        }
    }

    pub fn analyzer_ambiguity(code: impl Into<String>) -> Result<Self, ReportValueError> {
        let code = normalized_report_identifier(code)?;
        Ok(Self::AnalyzerAmbiguity { code })
    }

    #[doc(hidden)]
    pub fn validate(&self) -> Result<(), ReportValueError> {
        match self {
            Self::AnalyzerAmbiguity { code } => validate_report_identifier(code)?,
            Self::MayEvidence { reason } => validate_report_prose(reason)?,
            Self::PolicyDeclared { reason } if !valid_declared_certainty_reason(reason) => {
                return Err(ReportValueError::InvalidDeclaredCertaintyReason);
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingIncompleteReason {
    QueryProvenanceTruncated,
    RelatedLocationsTruncated,
    OriginsTruncated,
    SourceScenariosTruncated,
    TypestateScenariosTruncated,
    WitnessTruncated,
    EvidenceTruncated,
    DeclaredNonExhaustive,
    ProofPartial,
    StableAnchorWeak,
}

impl FindingIncompleteReason {
    /// The stable snake_case tag, byte-identical to the serde serialization.
    pub const fn label(self) -> &'static str {
        match self {
            Self::QueryProvenanceTruncated => "query_provenance_truncated",
            Self::RelatedLocationsTruncated => "related_locations_truncated",
            Self::OriginsTruncated => "origins_truncated",
            Self::SourceScenariosTruncated => "source_scenarios_truncated",
            Self::TypestateScenariosTruncated => "typestate_scenarios_truncated",
            Self::WitnessTruncated => "witness_truncated",
            Self::EvidenceTruncated => "evidence_truncated",
            Self::DeclaredNonExhaustive => "declared_non_exhaustive",
            Self::ProofPartial => "proof_partial",
            Self::StableAnchorWeak => "stable_anchor_weak",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyFailureReason {
    /// Retained to parse reports written before #17476; no current producer emits this reason.
    EndpointRoleUnresolved,
    InvalidExecutionPlan,
    WorkspaceSnapshotUnavailable,
    SourceReadFailed,
    WorkspaceIo,
    AmbiguousEndpointDominance,
    AmbiguousTypestateBinding,
    ConflictingOrganizationalRiskOverlay,
    InternalInvariant,
}

const fn whole_run_scope() -> InconclusiveScope {
    InconclusiveScope::Run
}

impl<'de> Deserialize<'de> for PolicyRunCompletion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Wire {
            Complete,
            ProvenSubset {
                codes: Vec<CodeQueryDiagnosticCode>,
            },
            ProvenBySummary,
            Inconclusive {
                reasons: Vec<PolicyIncompleteReason>,
                /// A report written before #5433 names no scope, which is the
                /// whole run.
                #[serde(default = "whole_run_scope")]
                scope: InconclusiveScope,
                #[serde(default)]
                gap_sites: Option<PolicyGapSites>,
            },
            NotRun {
                unavailable_capabilities: Vec<UnavailablePolicyCapability>,
                selected_by: PolicySelectionProvenance,
            },
            Unsupported {
                capability: PolicyCapability,
            },
            Failed {
                reasons: Vec<PolicyFailureReason>,
            },
        }

        let completion = match Wire::deserialize(deserializer)? {
            Wire::Complete => Self::Complete,
            Wire::ProvenSubset { codes } => Self::ProvenSubset { codes },
            Wire::ProvenBySummary => Self::ProvenBySummary,
            Wire::Inconclusive {
                reasons,
                scope,
                gap_sites,
            } => Self::Inconclusive {
                reasons,
                scope,
                gap_sites,
            },
            Wire::NotRun {
                unavailable_capabilities,
                selected_by,
            } => Self::NotRun {
                unavailable_capabilities,
                selected_by,
            },
            Wire::Unsupported { capability } => Self::Unsupported { capability },
            Wire::Failed { reasons } => Self::Failed { reasons },
        };
        completion.validate().map_err(de::Error::custom)?;
        Ok(completion)
    }
}

#[cfg(test)]
mod gap_site_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn budget_omission_keeps_reason_representatives_and_counts_occurrences() {
        let mut sites = PolicyGapSites {
            items: vec![
                PolicyGapSite::Site {
                    reason: PolicyIncompleteReason::PartialDiscovery,
                    file: "a.rs".into(),
                    location: None,
                    cause: "a".into(),
                    occurrences: 1,
                },
                PolicyGapSite::Site {
                    reason: PolicyIncompleteReason::PartialDiscovery,
                    file: "b.rs".into(),
                    location: None,
                    cause: "b".into(),
                    occurrences: 4,
                },
                PolicyGapSite::Run {
                    reason: PolicyIncompleteReason::DeadlineExceeded,
                    cause: "deadline".into(),
                    occurrences: 1,
                },
            ],
            omitted_count: 0,
        };
        sites.items.sort_by(|a, b| a.key().cmp(&b.key()));
        assert!(sites.omit_last_item());
        assert_eq!(sites.omitted_count, 4);
        assert_eq!(sites.items.len(), 2);
        assert!(
            sites
                .items
                .iter()
                .any(|item| item.key().0 == PolicyIncompleteReason::PartialDiscovery)
        );
        assert!(
            sites
                .items
                .iter()
                .any(|item| item.key().0 == PolicyIncompleteReason::DeadlineExceeded)
        );
        assert!(sites.omit_last_item());
        assert!(sites.omit_last_item());
        assert_eq!(sites.omitted_count, 6);
        assert!(!sites.omit_last_item());
    }

    #[test]
    fn new_reasons_have_observations_and_missing_reason_is_rejected() {
        let mut completion =
            PolicyRunCompletion::inconclusive(vec![PolicyIncompleteReason::PartialDiscovery])
                .unwrap();
        completion.mark_inconclusive(PolicyIncompleteReason::DeadlineExceeded);
        completion.validate().unwrap();
        let value = serde_json::to_value(&completion).unwrap();
        assert_eq!(value["gap_sites"]["items"].as_array().unwrap().len(), 2);
        let mut missing = value;
        missing["gap_sites"]["items"] = json!([]);
        assert!(serde_json::from_value::<PolicyRunCompletion>(missing).is_err());

        let mut omitted: PolicyRunCompletion = serde_json::from_value(json!({
            "type": "inconclusive", "reasons": ["partial_discovery"],
            "gap_sites": {"items": [], "omitted_count": 1}
        }))
        .unwrap();
        omitted.mark_inconclusive(PolicyIncompleteReason::PartialDiscovery);
        let value = serde_json::to_value(omitted).unwrap();
        assert_eq!(value["gap_sites"]["items"], json!([]));
        assert_eq!(value["gap_sites"]["omitted_count"], 1);
    }

    #[test]
    fn replacing_reason_unions_identical_run_conditions() {
        let mut sites = PolicyGapSites::new(
            vec![
                PolicyGapSite::Run {
                    reason: PolicyIncompleteReason::DeadlineExceeded,
                    cause: "same".into(),
                    occurrences: 1,
                },
                PolicyGapSite::Run {
                    reason: PolicyIncompleteReason::PartialDiscovery,
                    cause: "same".into(),
                    occurrences: 1,
                },
            ],
            0,
            &[
                PolicyIncompleteReason::DeadlineExceeded,
                PolicyIncompleteReason::PartialDiscovery,
            ],
        )
        .unwrap();
        sites.replace_reason(
            PolicyIncompleteReason::DeadlineExceeded,
            PolicyIncompleteReason::PartialDiscovery,
        );
        assert_eq!(sites.items.len(), 1);
        assert!(matches!(
            &sites.items[0],
            PolicyGapSite::Run { occurrences: 1, .. }
        ));
        sites
            .validate(&[PolicyIncompleteReason::PartialDiscovery])
            .unwrap();
        let invalid = json!({"type":"inconclusive","reasons":["partial_discovery"],"gap_sites":{"items":[{"scope":"run","reason":"partial_discovery","cause":"same","occurrences":2}],"omitted_count":0}});
        assert!(serde_json::from_value::<PolicyRunCompletion>(invalid).is_err());
    }

    #[test]
    fn legacy_and_gap_validation() {
        let old = json!({"type":"inconclusive","reasons":["partial_discovery"]});
        let completion: PolicyRunCompletion = serde_json::from_value(old).unwrap();
        assert!(matches!(
            completion,
            PolicyRunCompletion::Inconclusive {
                gap_sites: None,
                ..
            }
        ));
        let base = json!({"type":"inconclusive","reasons":["partial_discovery"],"gap_sites":{"items":[{"scope":"site","reason":"partial_discovery","file":"src/é.rs","location":{"callable":"C.f","start_line":1,"end_line":2},"cause":"missing","occurrences":2}],"omitted_count":3}});
        assert!(serde_json::from_value::<PolicyRunCompletion>(base.clone()).is_ok());
        for (field, value) in [
            ("file", json!("../bad")),
            ("cause", json!("bad\nline")),
            ("occurrences", json!(0)),
            ("reason", json!("cancelled")),
        ] {
            let mut bad = base.clone();
            bad["gap_sites"]["items"][0][field] = value;
            assert!(
                serde_json::from_value::<PolicyRunCompletion>(bad).is_err(),
                "{field}"
            );
        }
        let mut bad = base.clone();
        bad["gap_sites"]["items"][0]["location"]["start_line"] = json!(3);
        assert!(serde_json::from_value::<PolicyRunCompletion>(bad).is_err());
        let mut bad = base.clone();
        bad["gap_sites"]["items"] = json!(vec![base["gap_sites"]["items"][0].clone(); 33]);
        assert!(serde_json::from_value::<PolicyRunCompletion>(bad).is_err());
    }
}

#[cfg(test)]
mod policy_declared_tests {
    use super::*;

    #[test]
    fn declaration_retains_itself_at_the_reason_limit() {
        let reasons = (0..MAX_TYPED_REASONS)
            .map(|i| CertaintyReason::AnalyzerAmbiguity {
                code: format!("reason-{i:03}"),
            })
            .collect::<Vec<_>>();
        let last = reasons.last().unwrap().clone();
        let mut certainty = FindingCertainty::possible(reasons).unwrap();
        certainty.declare_possible("review");
        assert_eq!(certainty.reasons().len(), MAX_TYPED_REASONS);
        assert!(!certainty.reasons().contains(&last));
        assert_eq!(
            certainty.reasons().last(),
            Some(&CertaintyReason::PolicyDeclared {
                reason: "review".into()
            })
        );
        assert!(certainty.validate().is_ok());
    }

    #[test]
    fn report_reader_applies_the_declaration_text_rule() {
        let long = "a".repeat(MAX_DECLARED_CERTAINTY_REASON_BYTES + 1);
        for invalid in ["", "   ", "line\nnext", long.as_str()] {
            let reason = CertaintyReason::PolicyDeclared {
                reason: invalid.to_owned(),
            };
            assert_eq!(
                reason.validate(),
                Err(ReportValueError::InvalidDeclaredCertaintyReason),
                "{invalid:?}"
            );
        }
    }
}
