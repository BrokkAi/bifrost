//! Demand-driven reverse queries sharing one selected inventory and fact session.

use super::rust_reverse_rows::RustReverseCandidateSet;
use super::*;
use crate::analyzer::resolution::FactReverseReferenceBinding;

#[derive(Debug)]
#[doc(hidden)]
pub struct SelectedRustTargetReferences {
    #[doc(hidden)]
    pub target: CodeUnit,
    #[doc(hidden)]
    pub search: SelectedReferenceSearchAnswer,
    #[doc(hidden)]
    pub bindings: Box<[FactReverseReferenceBinding]>,
    /// The persisted gap sites that keep the search's inventory open.
    #[doc(hidden)]
    pub open_sites: Box<[crate::analyzer::resolution::reference_vocabulary::OpenInventorySite]>,
    /// Set when the target itself is inactive under a satisfiable Rust `#[cfg(...)]`.
    #[doc(hidden)]
    pub inactive_cfg_target:
        Option<crate::analyzer::resolution::reference_vocabulary::InactiveCfgSite>,
    /// Candidate caller sites excluded because their Rust `#[cfg(...)]` is inactive (and satisfiable).
    #[doc(hidden)]
    pub inactive_cfg_sites:
        Box<[crate::analyzer::resolution::reference_vocabulary::InactiveCfgSite]>,
    #[doc(hidden)]
    pub metrics: FactReverseResolutionMetrics,
}

#[doc(hidden)]
pub enum SelectedRustReverseBatchOutcome {
    Ready(Vec<SelectedRustTargetReferences>),
    Unavailable(SelectedResolutionUnavailable),
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum RustReverseRequest {
    References,
    CallSites,
}

#[cfg(any(test, feature = "test-support"))]
fn test_reverse_source_does_not_own_sql_reader() -> ! {
    unreachable!("test reverse source does not own a selected SQL reader")
}

/// One requested reference retains all of its selected root answers.
#[doc(hidden)]
pub enum ReferenceResolution {
    Answered(Vec<SelectedRustCallAnswer>),
    Omitted(ReferenceOmission),
}

/// The call recheck needs the fact answer and its original producer evidence.
#[doc(hidden)]
pub struct SelectedRustCallAnswer {
    pub resolution: FactResolutionAnswer,
    pub reasons: Vec<native_units::SelectedCallReason>,
}

#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub enum ReferenceOmission {
    ReceiverBudget(brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit),
    TimeBudgetExceeded,
}

/// Values returned inside this callback are provisional. Only the enclosing
/// selected operation can authorize publication after its final authority check.
#[doc(hidden)]
pub trait SelectedRustReverseQueries {
    /// Project each raw producer reason before public identities collapse.
    fn diagnostic_read_causes(
        &mut self,
        reasons: &[native_units::SelectedCallReason],
        sources: &dyn native_units::SelectedCallDiagnosticSources,
    ) -> Result<
        Option<
            Vec<(
                SemanticId,
                brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete,
            )>,
        >,
    >;

    /// Canonical declarations and intrinsic names, in input order. None stops
    /// publication; a missing per-item projection remains explicit evidence.
    fn diagnostic_definitions(
        &mut self,
        definitions: &[SemanticId],
    ) -> Result<Option<Vec<native_units::SelectedDiagnosticIdentity>>>;

    /// Whether an implementation member has callers outside the named inverse.
    fn unenumerable_member_dispatch(&mut self, target: &CodeUnit) -> Result<Option<bool>>;
    /// The project's analysis generation, as this operation captured it when
    /// it opened. `finish` checks it again before authorizing publication.
    fn analysis_generation(&self) -> u64;

    /// Enumerate each target's reverse candidates, one set per target in
    /// order. None stops the query; a target without a selected definition
    /// becomes this operation's unavailable outcome.
    fn candidate_sets(
        &mut self,
        targets: &[CodeUnit],
    ) -> Result<Option<Vec<RustReverseCandidateSet>>>;

    /// Query one batch of targets with the sets `candidate_sets` returned for
    /// them. A set is consumed here without being enumerated again, and may
    /// come from an earlier selected operation.
    fn references_to(
        &mut self,
        targets: &[CodeUnit],
        candidates: &[RustReverseCandidateSet],
        request: RustReverseRequest,
    ) -> Result<SelectedRustReverseBatchOutcome>;

    fn rust_cfg_activation_for_caller_under_site_cfg(
        &mut self,
        caller: &std::path::Path,
        condition: &brokk_bifrost_core::analyzer::rust_facts::RustCfgCondition,
        cancellation: &CancellationToken,
    ) -> Result<
        Option<(
            brokk_bifrost_rust::selected_context::RustSelectedActivation,
            bool,
        )>,
    >;

    /// The value-namespace reference at a call's callee range in this
    /// selected inventory: the one a forward call edge at that range resolved.
    /// None stops publication.
    fn call_reference_in_file(
        &mut self,
        file: &ProjectFile,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<Option<SemanticId>>;

    /// Resolve canonical occurrences in request order, one slot per reference.
    /// None stops publication; the enclosing operation retains its terminal.
    fn resolve_references(
        &mut self,
        references: &[SemanticId],
    ) -> Result<Option<Vec<ReferenceResolution>>>;

    #[cfg(any(test, feature = "test-support"))]
    /// Actual persisted definition-map loads in this selected operation. This
    /// excludes transient lookups and is not a count of queried definitions.
    fn definition_mount_read_count(&self) -> usize;

    #[cfg(any(test, feature = "test-support"))]
    fn begin_sql_work_trace(&self) {
        test_reverse_source_does_not_own_sql_reader()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn finish_sql_work_trace(&self) -> (usize, usize) {
        test_reverse_source_does_not_own_sql_reader()
    }
}
