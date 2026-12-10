//! Retained storage accounting for shared policy finding contracts.

use crate::{
    AcceptedPolicyHash, CertaintyReason, FindingCertainty, FindingCompleteness,
    FindingIncompleteReason, FindingSeverity, InconclusiveScope, PolicyAnalysisType,
    PolicyCapability, PolicyEvaluationDate, PolicyFailureReason, PolicyFindingId,
    PolicyFindingScope, PolicyIncompleteReason, PolicyRunCompletion, PolicyScopeEntry,
    PolicySourceLocation, PolicySuppressionSourceState, RetainedSize, UnavailablePolicyCapability,
    ValueTypeBarrierNote, ValueTypeBarrierNotes, retained_extra, retained_size_with_extra,
    retained_size_with_extras,
};
use brokk_bifrost_rql_api::structural::results::CodeQueryDiagnosticCode;
use std::mem::size_of;

impl RetainedSize for InconclusiveScope {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Run => 0,
            Self::Files { files, .. } => retained_extra(files),
        })
    }
}

impl RetainedSize for PolicySourceLocation {
    fn retained_size(&self) -> usize {
        retained_size_with_extras(self, [self.path().len()])
    }
}

impl RetainedSize for PolicyFindingId {}

impl crate::PolicyGapSites {
    pub(crate) fn retained_heap_bytes(&self) -> usize {
        self.items
            .capacity()
            .saturating_mul(size_of::<crate::PolicyGapSite>())
            .saturating_add(
                self.items
                    .iter()
                    .map(|item| match item {
                        crate::PolicyGapSite::Run { cause, .. } => cause.capacity(),
                        crate::PolicyGapSite::Site {
                            file,
                            location,
                            cause,
                            ..
                        } => file
                            .capacity()
                            .saturating_add(cause.capacity())
                            .saturating_add(
                                location
                                    .as_ref()
                                    .and_then(|l| l.callable.as_ref())
                                    .map_or(0, String::capacity),
                            ),
                    })
                    .sum::<usize>(),
            )
    }
}

impl RetainedSize for PolicyRunCompletion {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::Complete | Self::ProvenBySummary => 0,
            Self::ProvenSubset { codes } => codes
                .capacity()
                .saturating_mul(size_of::<CodeQueryDiagnosticCode>()),
            Self::Inconclusive {
                reasons,
                scope,
                gap_sites,
            } => {
                let sites = gap_sites
                    .as_ref()
                    .map_or(0, crate::PolicyGapSites::retained_heap_bytes);
                retained_extra(reasons)
                    .saturating_add(retained_extra(scope))
                    .saturating_add(sites)
            }
            Self::NotRun {
                unavailable_capabilities,
                ..
            } => retained_extra(unavailable_capabilities),
            Self::Unsupported { capability } => retained_extra(capability),
            Self::Failed { reasons } => retained_extra(reasons),
        })
    }
}

impl RetainedSize for UnavailablePolicyCapability {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.label.capacity())
            .saturating_add(self.reason.capacity())
    }
}

impl RetainedSize for PolicyCapability {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::TaintEvaluation | Self::TypestateEvaluation => 0,
            Self::QueryFeature { language, feature } => {
                language.capacity().saturating_add(feature.capacity())
            }
            Self::QueryDomain {
                domain,
                capability,
                reason,
            } => domain
                .capacity()
                .saturating_add(capability.as_ref().map_or(0, String::capacity))
                .saturating_add(reason.capacity()),
        })
    }
}

impl RetainedSize for FindingCertainty {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Definite => 0,
                Self::Possible { reasons } => retained_extra(reasons),
            },
        )
    }
}

impl RetainedSize for FindingCompleteness {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(
            self,
            match self {
                Self::Complete => 0,
                Self::Partial { reasons } => retained_extra(reasons),
            },
        )
    }
}

impl RetainedSize for CertaintyReason {
    fn retained_size(&self) -> usize {
        size_of::<Self>().saturating_add(match self {
            Self::AnalyzerAmbiguity { code } => code.capacity(),
            Self::MayEvidence { reason } | Self::PolicyDeclared { reason } => reason.capacity(),
            _ => 0,
        })
    }
}

impl RetainedSize for brokk_bifrost_rql_api::structural::results::CodeQueryExhaustedRoot {
    fn retained_size(&self) -> usize {
        size_of::<Self>()
            .saturating_add(self.path.capacity())
            .saturating_add(self.lane.capacity())
            .saturating_add(self.procedure.as_ref().map_or(0, String::capacity))
            .saturating_add(self.stage.as_ref().map_or(0, String::capacity))
    }
}

impl RetainedSize for PolicyScopeEntry {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.path().len())
            .saturating_add(self.reason().len())
            .saturating_add(std::mem::size_of_val(self.policy_ids()))
            .saturating_add(std::mem::size_of_val(self.policy_categories()))
            .saturating_add(
                self.policy_ids()
                    .iter()
                    .fold(0usize, |bytes, id| bytes.saturating_add(retained_extra(id))),
            )
            .saturating_add(
                self.policy_categories()
                    .iter()
                    .fold(0usize, |bytes, id| bytes.saturating_add(retained_extra(id))),
            )
    }
}

impl RetainedSize for PolicyFindingScope {
    fn retained_size(&self) -> usize {
        std::mem::size_of::<Self>()
            .saturating_add(self.path().len())
            .saturating_add(self.reason().len())
    }
}

impl RetainedSize for PolicyEvaluationDate {}

impl RetainedSize for AcceptedPolicyHash {}

impl RetainedSize for PolicySuppressionSourceState {
    fn retained_size(&self) -> usize {
        retained_size_with_extra(self, self.path().len())
    }
}

impl RetainedSize for ValueTypeBarrierNote {
    fn retained_size(&self) -> usize {
        ValueTypeBarrierNote::retained_size(self)
    }
}

impl RetainedSize for ValueTypeBarrierNotes {
    fn retained_size(&self) -> usize {
        ValueTypeBarrierNotes::retained_size(self)
    }
}

impl RetainedSize for PolicyIncompleteReason {}
impl RetainedSize for FindingIncompleteReason {}
impl RetainedSize for PolicyFailureReason {}
impl RetainedSize for PolicyAnalysisType {}
impl RetainedSize for FindingSeverity {}
