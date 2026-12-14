/// Structured cause of one failed summary unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum UnitSummaryFailureCause {
    /// The language refused because required source facts are missing.
    MissingRequiredSourceFacts,
    /// The bounded fixpoint limit stranded the unit and withdrew it.
    FixpointExhausted,
    /// Any other error, carrying its registered kind.
    Other(brokk_bifrost_core::analyzer::store_error::StoreErrorKind),
}

/// The two persisted scalar products of one publication.
#[doc(hidden)]
pub struct PublicationDigests {
    pub output: [u8; 32],
    pub interface: [u8; 32],
}

/// Whether the selected summary inputs are ready for staging.
#[doc(hidden)]
pub enum UnitSummaryDiscovery {
    Ready,
    Required,
}

/// What one reconcile pass did, for profiling and for the caller to report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[doc(hidden)]
pub struct UnitSummaryReconciliation {
    pub units: usize,
    /// Distinct units admitted to inputs/validation, including fixpoint visits.
    pub admitted: usize,
    #[doc(hidden)]
    pub admitted_units: std::collections::HashSet<i64>,
    #[doc(hidden)]
    pub rust_carried_proof_owners: std::collections::BTreeSet<[u8; 32]>,
    #[doc(hidden)]
    pub rust_topology_reuse_owners: std::collections::BTreeSet<[u8; 32]>,
    #[doc(hidden)]
    pub rust_produced_owners: std::collections::BTreeSet<[u8; 32]>,
    /// Units whose live version row already pointed at the digest's summary.
    pub unchanged: usize,
    /// Units rebound to an existing summary, without derivation.
    pub rebound_count: usize,
    /// The pass's net effect on live units, as (language, unit key): for each
    /// unit the pass published or closed, its live output before the pass
    /// compared with its live output after it, so a unit that a fixpoint round
    /// republished several times, or published back to its original output,
    /// is reported once or not at all. Units the pass left alone cost nothing.
    /// Units live both before and after the pass whose output digest differs.
    pub output_changed: Vec<(String, [u8; 32])>,
    /// Units live after the pass and not before it.
    pub added: Vec<(String, [u8; 32])>,
    /// Units live before the pass and not after it.
    pub closed: Vec<(String, [u8; 32])>,
    /// The live output before the pass of every unit the pass published or
    /// closed, by unit key, until the pass classifies them.
    #[doc(hidden)]
    pub touched: std::collections::HashMap<[u8; 32], Option<Vec<u8>>>,
    /// Interface before the first publication, for Rust topology propagation.
    #[doc(hidden)]
    pub interface_touched: std::collections::HashMap<[u8; 32], Option<Vec<u8>>>,
    pub derived: usize,
    /// Rows written by derived units (header, children and version rows).
    pub rows_written: usize,
    /// Output digest changes among derived units that already had a live summary.
    pub output_changes: usize,
    pub closed_versions: usize,
    /// Fixpoint rounds that derived units again, and the units the round limit
    /// stranded: those still queued after the last round and every unit that
    /// consumes one, transitively. They are unsettled, so their version rows are
    /// closed with the pass and readers see them as unavailable, and each is also
    /// listed in `failed`. Zero when the pass settled.
    pub fixpoint_rounds: usize,
    pub fixpoint_unsettled: usize,
    /// Units whose summary a fixpoint round replaced or rebound.
    pub rederived: usize,
    /// Units whose derivation failed and so publish nothing, with the error.
    pub failed: Vec<(String, String)>,
    /// Keys of terminally failed units in a completed reconciliation.
    pub failed_unit_keys: Vec<[u8; 32]>,
    /// Structured cause of each failure, by the same label as `failed`. A
    /// canonical oracle compares the cause class without free evidence text.
    #[doc(hidden)]
    pub failed_causes: Vec<(String, UnitSummaryFailureCause)>,
    pub cancelled: bool,
    /// The Rust candidate's final publication is staged for its fence commit.
    #[doc(hidden)]
    pub candidate_final_publication_staged: bool,
    /// Wall time of the whole pass: the time the writer job holds the writer.
    pub elapsed: std::time::Duration,
    /// Time inside unit transactions, in total and for the longest one: the
    /// time another process's writer can be held off.
    pub transaction_total: std::time::Duration,
    pub transaction_max: std::time::Duration,
    /// The most rows one derived unit wrote.
    pub max_unit_rows: usize,
    /// Statements the writer connection ran for the pass and for the busiest
    /// unit. Counted only when the store carries a statement counter, which is
    /// test and measurement builds; zero otherwise.
    pub statements: usize,
    pub max_unit_statements: usize,
    /// Pre-wave-view summary loads performed by the batch driver. A chain of N
    /// packages must load each settled key once, not once per later wave.
    #[doc(hidden)]
    pub batch_view_loads: usize,
    /// Per-unit retained-certificate checks performed by the batch driver.
    #[doc(hidden)]
    pub certificate_checks: usize,
    /// Recorded dependency rows decoded by those checks.
    #[doc(hidden)]
    pub certificate_dependency_rows: usize,
    /// Window width the batch driver chose for this pass.
    #[doc(hidden)]
    pub batch_window_units: usize,
}

impl UnitSummaryReconciliation {
    /// Whether a Rust attempt completed with only terminal unit failures.
    pub fn rust_attempt_is_terminal(&self) -> bool {
        use brokk_bifrost_core::analyzer::store_error::StoreErrorKind;
        !self.cancelled
            && self.failed.len() == self.failed_causes.len()
            && self.failed_causes.iter().all(|(_, cause)| {
                matches!(
                    cause,
                    UnitSummaryFailureCause::FixpointExhausted
                        | UnitSummaryFailureCause::Other(
                            StoreErrorKind::Corrupt
                                | StoreErrorKind::ValueTooLarge
                                | StoreErrorKind::RustDerivationVerifyMismatch
                                | StoreErrorKind::UnsupportedReadKey
                                | StoreErrorKind::IncompatibleEpoch
                        )
                )
            })
    }
}
