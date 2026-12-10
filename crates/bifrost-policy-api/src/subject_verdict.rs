//! Policy subject and finding-location verdict contracts.

use crate::{
    AnalysisSubjectRef, PolicyByteSpan, PolicyFindingId, PolicySourceLocation, RetainedSize,
    retained_extra, tighten_vec,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::mem::size_of;

/// How a subject selector established its candidate universe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectEnumeration {
    /// The structural candidate universe is proven complete and every
    /// candidate classified: with no omissions, a site with no entry was
    /// ruled out as a subject. Rejected candidates have no report entry.
    Certified,
    /// No completeness proof: the selection may be a proven subset of an
    /// incomplete query, so a site with no entry proves nothing.
    Uncertified,
}

impl SubjectEnumeration {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Certified => "certified",
            Self::Uncertified => "uncertified",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SubjectSelectorEnumeration {
    pub selector: String,
    pub enumeration: SubjectEnumeration,
}

/// The complete domain of possible primary locations under the compiled
/// subject association, not a claim about event discovery or solve completion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FindingLocationBound {
    Unbounded,
    Sites {
        locations: Vec<PolicySourceLocation>,
    },
}

pub const MAX_FINDING_LOCATION_SITES: usize = 256;

impl RetainedSize for FindingLocationBound {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Unbounded => 0,
            Self::Sites { locations } => retained_extra(locations),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum FurtherFindingsAbsent {
    Complete,
    Partial { reasons: Vec<String> },
}

/// A deliberate output selection removed findings; it says nothing about
/// whether evaluation discovered all findings in its execution domain.
pub(crate) const FINDINGS_OUTSIDE_SELECTION: &str = "findings_outside_selection";

impl FurtherFindingsAbsent {
    pub fn partial(mut reasons: Vec<String>) -> Self {
        reasons.sort();
        reasons.dedup();
        assert!(!reasons.is_empty() && reasons.iter().all(|reason| !reason.is_empty()));
        Self::Partial { reasons }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SubjectVerdict {
    Selected {
        bindings: u32,
        subject_keys: Vec<AnalysisSubjectRef>,
        findings: Vec<PolicyFindingId>,
        further_findings_absent: FurtherFindingsAbsent,
        finding_location_bound: Option<FindingLocationBound>,
    },
    Undecided {
        reasons: Vec<String>,
        finding_location_bound: FindingLocationBound,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySubjectVerdict {
    pub selector: String,
    pub location: PolicySourceLocation,
    pub verdict: SubjectVerdict,
}

impl PolicySubjectVerdict {
    #[doc(hidden)]
    pub fn sort_key(&self) -> (bool, &str, Option<PolicyByteSpan>, &str) {
        (
            matches!(self.verdict, SubjectVerdict::Selected { .. }),
            self.location.path(),
            self.location.byte_span(),
            &self.selector,
        )
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SubjectVerdictOmissions {
    pub selected: u64,
    pub undecided: u64,
}

impl RetainedSize for SubjectSelectorEnumeration {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(retained_extra(&self.selector))
    }
}

impl RetainedSize for PolicySubjectVerdict {
    fn retained_size(&self) -> usize {
        let extra = match &self.verdict {
            SubjectVerdict::Selected {
                findings,
                subject_keys,
                further_findings_absent,
                finding_location_bound,
                ..
            } => {
                let reasons = match further_findings_absent {
                    FurtherFindingsAbsent::Complete => 0,
                    FurtherFindingsAbsent::Partial { reasons } => retained_extra(reasons),
                };
                retained_extra(findings)
                    .saturating_add(reasons)
                    .saturating_add(retained_extra(subject_keys))
                    .saturating_add(retained_extra(finding_location_bound))
            }
            SubjectVerdict::Undecided { reasons, .. } => retained_extra(reasons),
        };
        size_of::<Self>()
            .saturating_add(retained_extra(&self.selector))
            .saturating_add(retained_extra(&self.location))
            .saturating_add(extra)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicySubjectVerdicts {
    pub selectors: Vec<SubjectSelectorEnumeration>,
    pub entries: Vec<PolicySubjectVerdict>,
    pub omitted: SubjectVerdictOmissions,
}

impl PolicySubjectVerdicts {
    /// Whether the subject evidence leaves evaluation incomplete. A finding
    /// excluded only by output selection does not imply a discovery failure.
    #[doc(hidden)]
    pub fn has_evaluation_uncertainty(&self) -> bool {
        self.omitted.selected > 0
            || self.omitted.undecided > 0
            || self.entries.iter().any(|entry| match &entry.verdict {
                SubjectVerdict::Undecided { .. } => true,
                SubjectVerdict::Selected {
                    further_findings_absent: FurtherFindingsAbsent::Partial { reasons },
                    ..
                } => reasons
                    .iter()
                    .any(|reason| reason != FINDINGS_OUTSIDE_SELECTION),
                SubjectVerdict::Selected { .. } => false,
            })
    }

    pub fn new(
        selectors: Vec<SubjectSelectorEnumeration>,
        mut entries: Vec<PolicySubjectVerdict>,
    ) -> Self {
        entries.sort_by(|left, right| left.sort_key().cmp(&right.sort_key()));
        let mut omitted = SubjectVerdictOmissions::default();
        for entry in entries.drain(entries.len().min(crate::budget::MAX_SUBJECT_VERDICTS)..) {
            match entry.verdict {
                SubjectVerdict::Selected { .. } => omitted.selected += 1,
                SubjectVerdict::Undecided { .. } => omitted.undecided += 1,
            }
        }
        tighten_vec(&mut entries);
        Self {
            selectors,
            entries,
            omitted,
        }
    }

    #[doc(hidden)]
    pub fn retain_finding_counts(
        &mut self,
        original_counts: &HashMap<PolicyFindingId, usize>,
        retained_counts: &HashMap<PolicyFindingId, usize>,
    ) {
        self.retain_finding_counts_with_reason(
            original_counts,
            retained_counts,
            "findings_truncated",
        );
    }

    pub(crate) fn retain_projected_finding_counts(
        &mut self,
        original_counts: &HashMap<PolicyFindingId, usize>,
        retained_counts: &HashMap<PolicyFindingId, usize>,
    ) {
        self.retain_finding_counts_with_reason(
            original_counts,
            retained_counts,
            FINDINGS_OUTSIDE_SELECTION,
        );
    }

    fn retain_finding_counts_with_reason(
        &mut self,
        original_counts: &HashMap<PolicyFindingId, usize>,
        retained_counts: &HashMap<PolicyFindingId, usize>,
        reason: &str,
    ) {
        let reduced = original_counts
            .iter()
            .filter_map(|(id, count)| {
                (retained_counts.get(id).copied().unwrap_or(0) < *count).then_some(*id)
            })
            .collect::<HashSet<_>>();
        for entry in &mut self.entries {
            if let SubjectVerdict::Selected {
                findings,
                further_findings_absent,
                finding_location_bound,
                ..
            } = &mut entry.verdict
            {
                let mut affected = false;
                findings.retain(|id| {
                    let retained = retained_counts.contains_key(id);
                    affected |= !retained || reduced.contains(id);
                    retained
                });
                if affected {
                    mark_incomplete(further_findings_absent, finding_location_bound, reason);
                }
            }
        }
    }

    #[doc(hidden)]
    pub fn drop_finding(&mut self, id: PolicyFindingId) {
        self.mark_finding_incomplete(id);
        for entry in &mut self.entries {
            if let SubjectVerdict::Selected { findings, .. } = &mut entry.verdict {
                findings.retain(|finding| *finding != id);
            }
        }
    }

    #[doc(hidden)]
    pub fn mark_finding_incomplete(&mut self, id: PolicyFindingId) {
        self.mark_finding_incomplete_with_reason(id, "findings_truncated");
    }

    fn mark_finding_incomplete_with_reason(&mut self, id: PolicyFindingId, reason: &str) {
        for entry in &mut self.entries {
            if let SubjectVerdict::Selected {
                findings,
                further_findings_absent,
                finding_location_bound,
                ..
            } = &mut entry.verdict
                && findings.contains(&id)
            {
                mark_incomplete(further_findings_absent, finding_location_bound, reason);
            }
        }
    }
}

fn mark_incomplete(
    further_findings_absent: &mut FurtherFindingsAbsent,
    finding_location_bound: &mut Option<FindingLocationBound>,
    reason: &str,
) {
    let mut reasons = match further_findings_absent {
        FurtherFindingsAbsent::Complete => Vec::new(),
        FurtherFindingsAbsent::Partial { reasons } => std::mem::take(reasons),
    };
    reasons.push(reason.to_string());
    *further_findings_absent = FurtherFindingsAbsent::partial(reasons);
    *finding_location_bound = Some(FindingLocationBound::Unbounded);
}

impl RetainedSize for PolicySubjectVerdicts {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(retained_extra(&self.selectors))
            .saturating_add(retained_extra(&self.entries))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath;

    // Hard-won: #16935: linear link reconciliation must preserve surviving duplicates and prior uncertainty.
    #[test]
    fn reconciliation_preserves_duplicate_links_and_existing_reasons() {
        let reduced = PolicyFindingId::from_bytes([1; 32]);
        let missing = PolicyFindingId::from_bytes([2; 32]);
        let zero = PolicyFindingId::from_bytes([3; 32]);
        let unchanged = PolicyFindingId::from_bytes([4; 32]);
        let entry = |findings, further_findings_absent| PolicySubjectVerdict {
            selector: "test".into(),
            location: PolicySourceLocation::artifact(
                WorkspaceRelativePath::new("test.rs").unwrap(),
            ),
            verdict: SubjectVerdict::Selected {
                bindings: 1,
                subject_keys: vec![],
                findings,
                further_findings_absent,
                finding_location_bound: None,
            },
        };
        let subjects = PolicySubjectVerdicts::new(
            vec![],
            vec![
                entry(
                    vec![reduced, missing, reduced, zero],
                    FurtherFindingsAbsent::partial(vec!["source_incomplete".into()]),
                ),
                entry(vec![unchanged], FurtherFindingsAbsent::Complete),
            ],
        );
        let original = HashMap::from([(reduced, 2), (zero, 0), (unchanged, 1)]);
        let retained = HashMap::from([(reduced, 1), (zero, 0), (unchanged, 1)]);
        for projection in [false, true] {
            let mut actual = subjects.clone();
            if projection {
                actual.retain_projected_finding_counts(&original, &retained);
            } else {
                actual.retain_finding_counts(&original, &retained);
            }
            let reason = if projection {
                FINDINGS_OUTSIDE_SELECTION
            } else {
                "findings_truncated"
            };
            assert!(matches!(
                &actual.entries[0].verdict,
                SubjectVerdict::Selected { findings, further_findings_absent, finding_location_bound, .. }
                    if findings == &[reduced, reduced, zero]
                        && *further_findings_absent == FurtherFindingsAbsent::partial(vec![reason.into(), "source_incomplete".into()])
                        && *finding_location_bound == Some(FindingLocationBound::Unbounded)
            ));
            assert_eq!(actual.entries[1], subjects.entries[1]);
        }
    }
}
