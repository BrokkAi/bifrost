//! Bounded unmet policy obligations and their coverage partitions.

use crate::{
    MAX_TYPED_REASONS, PolicyIncompleteReason, ReportValueError, RetainedSize, is_false,
    retained_extra, retained_size_with_extras, tighten_vec, validate_report_identifier,
};
use serde::Serialize;
use std::mem::size_of;

#[doc(hidden)]
pub const MAX_OBLIGATION_GROUP_KEY_BYTES: usize = 512;

impl RetainedSize for PolicyObligationKind {}

/// Why one assertion could not publish the verdict its rows suggested.
///
/// This is the published spelling of the evaluator's typed obligation kind
/// (`crate::relational::RelationalObligationKind`). The wire strings are a
/// report contract: a renamed or added kind is a schema change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyObligationKind {
    /// The verdict is a claim about rows that were not observed -- a clean
    /// pass of an upper bound, or a violation of a lower bound. Only an
    /// exhaustively covered derivation can support it.
    AbsenceRequiresExhaustiveCoverage,
    /// The contributing rows are not witness-sound, so the aggregate value
    /// itself is not established and neither verdict may be published.
    VerdictRequiresWitnessedRows,
}

impl PolicyObligationKind {
    /// The wire spelling, which the human and SARIF renderers print verbatim
    /// so one obligation reads the same in all three outputs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AbsenceRequiresExhaustiveCoverage => "absence_requires_exhaustive_coverage",
            Self::VerdictRequiresWitnessedRows => "verdict_requires_witnessed_rows",
        }
    }
}

/// One negative-proof obligation a run could **not** meet.
///
/// A run lists unmet obligations only. A met obligation is never reported and
/// there can be one per observed group key, so retaining them would be an
/// unbounded list nothing reads (issue #2435). Because every obligation folds
/// at least one typed reason into the run before this list is built, a
/// non-empty list means the run published no verdict for at least one
/// assertion -- which is why [`PolicyRun`] admits obligations only under an
/// `Inconclusive` completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyObligation {
    /// The authored assertion whose verdict is blocked.
    assertion: String,
    kind: PolicyObligationKind,
    /// The authored group whose derived relation the assertion read.
    group: String,
    /// The group key the obligation is about, rendered the way the matching
    /// diagnostic renders it. Absent when the obligation is about the group
    /// relation as a whole rather than one observed group.
    group_key: Option<String>,
    /// The analysis partitions the blocked claim is about: the value-flow
    /// plans, typestate protocols, taint sinks, class sets or call sites whose
    /// coverage did not support the verdict (#3205). Empty when the blocked
    /// claim is about the executed query's own scope rather than about one
    /// solver root, which is the case for a row set that was simply short.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    partitions: Vec<PolicyCoveragePartition>,
    /// Whether the partition list dropped a name against its bound. The extent
    /// and the reasons are complete either way; only the attribution is
    /// shortened.
    #[serde(skip_serializing_if = "is_false")]
    partitions_truncated: bool,
    reasons: Vec<PolicyIncompleteReason>,
}

/// One analysis partition named on an unmet obligation.
///
/// `family` is the published row-domain label of the analysis that enumerated
/// the partition; `root` is that family's own published identity for it. Both
/// are display and correlation text for a blocked verdict, not an identity that
/// anything joins on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct PolicyCoveragePartition {
    family: String,
    root: String,
}

impl PolicyCoveragePartition {
    #[doc(hidden)]
    pub fn new(family: &str, root: &str) -> Self {
        Self {
            family: family.to_owned(),
            root: bound_obligation_group_key(root),
        }
    }

    pub fn family(&self) -> &str {
        &self.family
    }

    pub fn root(&self) -> &str {
        &self.root
    }
}

impl RetainedSize for PolicyCoveragePartition {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(self, [self.family.capacity(), self.root.capacity()])
    }
}

impl PolicyObligation {
    #[doc(hidden)]
    pub fn try_new(
        assertion: &str,
        kind: PolicyObligationKind,
        group: &str,
        group_key: Option<&str>,
        partitions: Vec<PolicyCoveragePartition>,
        partitions_truncated: bool,
        mut reasons: Vec<PolicyIncompleteReason>,
    ) -> Result<Self, ReportValueError> {
        validate_report_identifier(assertion)?;
        validate_report_identifier(group)?;
        if reasons.len() > MAX_TYPED_REASONS {
            return Err(ReportValueError::TooManyItems {
                field: "obligation_reasons",
                max_items: MAX_TYPED_REASONS,
            });
        }
        reasons.sort();
        reasons.dedup();
        // An obligation with no reason would say a verdict was blocked without
        // saying by what, which is the one thing this list exists to state.
        if reasons.is_empty() {
            return Err(ReportValueError::EmptyCollection {
                field: "obligation_reasons",
            });
        }
        tighten_vec(&mut reasons);
        let mut partitions = partitions;
        partitions.sort();
        partitions.dedup();
        tighten_vec(&mut partitions);
        Ok(Self {
            assertion: assertion.to_owned(),
            kind,
            group: group.to_owned(),
            group_key: group_key.map(bound_obligation_group_key),
            partitions,
            partitions_truncated,
            reasons,
        })
    }

    pub fn assertion(&self) -> &str {
        &self.assertion
    }
    pub const fn kind(&self) -> PolicyObligationKind {
        self.kind
    }
    pub fn group(&self) -> &str {
        &self.group
    }
    pub fn group_key(&self) -> Option<&str> {
        self.group_key.as_deref()
    }
    /// The analysis partitions the blocked claim is about.
    pub fn partitions(&self) -> &[PolicyCoveragePartition] {
        &self.partitions
    }
    pub const fn partitions_truncated(&self) -> bool {
        self.partitions_truncated
    }
    pub fn reasons(&self) -> &[PolicyIncompleteReason] {
        &self.reasons
    }
}

impl RetainedSize for PolicyObligation {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.assertion.capacity())
            .saturating_add(self.group.capacity())
            .saturating_add(self.group_key.as_ref().map_or(0, String::capacity))
            .saturating_add(retained_extra(&self.partitions))
            .saturating_add(retained_extra(&self.reasons))
    }
}

/// Bound one obligation's rendered group key on a UTF-8 boundary.
///
/// The key is display text for a blocked verdict, not an identity: nothing
/// joins on it, so an over-long key costs detail rather than the obligation.
fn bound_obligation_group_key(value: &str) -> String {
    if value.len() <= MAX_OBLIGATION_GROUP_KEY_BYTES {
        return value.to_owned();
    }
    let mut end = MAX_OBLIGATION_GROUP_KEY_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}
