//! The executor's detailed result envelope: the public result plus the work,
//! evidence and reuse state a coordinator needs to merge several executions.
//!
//! The candidate-site census and the execution profile are keyed by executor
//! internals, so they travel as opaque backend handles; the backend reads them
//! back through its own accessors.

use crate::engine::{engine, handle::BackendBox};
use crate::structural::results::*;
use brokk_bifrost_core::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};

#[derive(Debug)]
pub struct DetailedQueryResult<I> {
    pub result: QueryResult<I>,
    /// Execution evidence independent of presentation diagnostics.
    pub gap_receipt: GapReceipt,
    /// Producer observations, independent of proof and presentation.
    pub gap_sites: GapSiteAccumulator<CodeQueryDiagnosticCode>,
    /// Exhaustive request-local producer events, unavailable on replay or loss.
    pub terminal_event_certificate: Option<TerminalEventCertificate>,
    /// Exclusive audited call-binding gaps, independent of terminal rejection.
    pub dispatch_event_certificate: Option<DispatchEventCertificate>,
    pub work: CodeQueryExecutionWork,
    /// The budgeted lanes `work` does not publish, for a caller that merges
    /// several executions and must see every cumulative cap.
    pub budgeted_work: CodeQueryBudgetedWork,
    /// The sites behind `budgeted_work.candidate_sites`. A caller that unions
    /// several executions of different leaves of one union needs the sites
    /// themselves, because the sum of their counts counts a shared site twice.
    /// `None` is the empty census.
    #[doc(hidden)]
    pub candidate_site_set: Option<BackendBox>,
    pub evidence: Vec<DetailedCodeQueryEvidence>,
    /// The output-byte reservation and rendering state of an interactive
    /// request that carried a rendered-output cap.
    #[doc(hidden)]
    pub output_admission: Option<BackendBox>,
    /// The structured execution profile of a profiled run.
    #[doc(hidden)]
    pub profile: Option<BackendBox>,
    #[doc(hidden)]
    pub depth_answers: Vec<super::unit_rows::BoundedCallAnswer>,
    #[doc(hidden)]
    pub semantic_receipt: Option<CodeQuerySemanticReceipt>,
    /// Whether these rows may be kept: `Content`, or the least stable
    /// execution dependence the execution marked. Until the ambient channel is
    /// deleted, the marks themselves still decide and this verdict is never
    /// stricter than them.
    pub reuse: ReuseVerdict,
}

pub type DetailedCodeQueryResult = DetailedQueryResult<CodeQueryResultItem>;
pub type DetailedSelectorResult = DetailedQueryResult<SelectorResultItem>;

impl<I> DetailedQueryResult<I> {
    /// Drop per-step no-rows advisories and clear step attribution on the
    /// remaining diagnostics. A policy run reports on the meaning of its rows,
    /// not on how an interactive query behaved, and step attribution differs
    /// between whole and unit-sliced executions of the same query.
    pub fn strip_step_attribution(&mut self) {
        CodeQueryDiagnostic::strip_step_attribution(self.result.diagnostics.semantic_mut());
    }

    pub fn take_semantic_receipt(&mut self) -> Option<CodeQuerySemanticReceipt> {
        self.semantic_receipt.take()
    }
}

impl<I> CarriesReuseVerdict for DetailedQueryResult<I> {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse
    }
}

impl DetailedCodeQueryResult {
    pub fn assert_invariants(&self) {
        if let Some(profile) = &self.profile {
            engine().assert_query_profile_invariants(profile);
        }
        assert_eq!(
            self.result.results.len(),
            self.evidence.len(),
            "detailed CodeQuery evidence must stay aligned with public results"
        );
        assert!(
            self.work.pipeline_rows
                >= u64::try_from(self.evidence.len())
                    .expect("usize fits in u64 on supported targets"),
            "retained CodeQuery results cannot exceed directly tracked pipeline rows"
        );
        assert_detailed_evidence_invariants(&self.result.results, &self.evidence);
    }
}
