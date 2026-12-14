//! Product projections of an unproved impl header.
//!
//! Every channel that renders a [`HeaderGap`] reads it through here, so one gap
//! has one meaning on every surface. Exactly one path records the typed stop of
//! an operational gap: the reader (`HierarchyContext::read`) calls
//! [`record_header_stop`] once per cause per request. The projections below
//! only format or return; none of them records a stop.

use crate::analyzer::rust::RustAnalyzer;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason;
use brokk_bifrost_analysis::analyzer::usages::member_family::MemberOwnerInventoryReason;
use brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause;
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
use brokk_bifrost_core::analyzer::structural::resolution::MemberFamilyReason;
use brokk_bifrost_rust::graph_support::{IMPL_TRAIT_HEADER_NOT_PROVED, RustImplHeaderOpen};
use brokk_bifrost_rust::header_evidence::{HeaderGap, HeaderGapClass};

/// Where an unproved header is written.
pub(crate) struct HeaderSite<'a> {
    pub file: &'a ProjectFile,
    pub start: usize,
    pub end: usize,
}

/// Record an operational gap's typed stop on the current query contexts. The
/// only recorder; structural gaps record nothing here.
pub(crate) fn record_header_stop(rust: &RustAnalyzer, gap: HeaderGap) {
    if let Some(stop) = gap.proof_stop() {
        rust.record_query_incomplete(QueryReadIncomplete::ProofStopped {
            stop,
            scope: QueryReadIncomplete::GLOBAL_STOP,
        });
    }
}

/// The site-specific evidence of a gap (the typed stop is the reader's).
pub(crate) fn query_evidence(gap: HeaderGap, site: &HeaderSite<'_>) -> QueryReadIncomplete {
    QueryReadIncomplete::SemanticEvidenceGap(
        format!(
            "{IMPL_TRAIT_HEADER_NOT_PROVED}: {}:{}..{} ({})",
            brokk_bifrost_core::path_utils::rel_path_string(site.file),
            site.start,
            site.end,
            gap.cause.label()
        )
        .into(),
    )
}

pub(crate) fn edge_reason(gap: HeaderGap) -> EdgeIncompleteReason {
    match gap.cause {
        RustImplHeaderOpen::BudgetExceeded => EdgeIncompleteReason::TimeBudgetExceeded,
        _ => EdgeIncompleteReason::ForwardResolutionIncomplete,
    }
}

pub(crate) fn member_family_reason(gap: HeaderGap) -> MemberFamilyReason {
    match gap.class() {
        HeaderGapClass::Structural => MemberFamilyReason::HierarchyTruncated,
        HeaderGapClass::Operational => MemberFamilyReason::ProviderUnavailable,
    }
}

pub(crate) fn owner_inventory_reason(gap: HeaderGap) -> MemberOwnerInventoryReason {
    match gap.class() {
        HeaderGapClass::Structural => MemberOwnerInventoryReason::ContractUnavailable,
        HeaderGapClass::Operational => MemberOwnerInventoryReason::FactsUnavailable,
    }
}

/// The usage diagnostic kind and execution cause of a gap.
pub(crate) fn usage_diagnostic(gap: HeaderGap) -> (&'static str, Option<DerivationExecutionCause>) {
    ("impl_trait_header_not_proved", gap.cause.execution_cause())
}
