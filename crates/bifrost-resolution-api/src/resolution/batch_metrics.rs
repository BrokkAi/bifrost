//! Deterministic work evidence shared by batch executors and API consumers.

/// Deterministic work evidence for one batch operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResolutionBatchMetrics {
    reference_seeds: usize,
    batches: usize,
    distinct_candidate_matches: usize,
    distinct_path_hydrations: usize,
    distinct_endpoint_classifications: usize,
    composition_attempts: usize,
    successful_stitches: usize,
    worklist_rounds: usize,
    peak_frontier_paths: usize,
    peak_candidate_matches: usize,
    peak_hydrated_paths: usize,
    peak_classified_endpoints: usize,
}

impl ResolutionBatchMetrics {
    pub fn for_batch(reference_seeds: usize) -> Self {
        Self {
            reference_seeds,
            batches: 1,
            ..Self::default()
        }
    }
    pub fn add_distinct_candidate_matches(&mut self, value: usize) {
        self.distinct_candidate_matches += value;
    }
    pub fn add_distinct_path_hydrations(&mut self, value: usize) {
        self.distinct_path_hydrations += value;
    }
    pub fn add_distinct_endpoint_classifications(&mut self, value: usize) {
        self.distinct_endpoint_classifications += value;
    }
    pub fn add_composition_attempts(&mut self, value: usize) {
        self.composition_attempts += value;
    }
    pub fn add_successful_stitches(&mut self, value: usize) {
        self.successful_stitches += value;
    }
    pub fn add_worklist_rounds(&mut self, value: usize) {
        self.worklist_rounds += value;
    }
    pub fn observe_peak_frontier_paths(&mut self, value: usize) {
        self.peak_frontier_paths = self.peak_frontier_paths.max(value);
    }
    pub fn observe_peak_candidate_matches(&mut self, value: usize) {
        self.peak_candidate_matches = self.peak_candidate_matches.max(value);
    }
    pub fn observe_peak_hydrated_paths(&mut self, value: usize) {
        self.peak_hydrated_paths = self.peak_hydrated_paths.max(value);
    }
    pub fn observe_peak_classified_endpoints(&mut self, value: usize) {
        self.peak_classified_endpoints = self.peak_classified_endpoints.max(value);
    }

    pub fn assert_fresh(&self) {
        super::assert_fresh_metrics_sink(
            self,
            "resolution batch metrics sink must be fresh and default-valued",
        );
    }

    pub const fn reference_seeds(self) -> usize {
        self.reference_seeds
    }

    pub const fn batches(self) -> usize {
        self.batches
    }

    pub const fn distinct_candidate_matches(self) -> usize {
        self.distinct_candidate_matches
    }

    pub const fn distinct_path_hydrations(self) -> usize {
        self.distinct_path_hydrations
    }

    pub const fn distinct_endpoint_classifications(self) -> usize {
        self.distinct_endpoint_classifications
    }

    pub const fn composition_attempts(self) -> usize {
        self.composition_attempts
    }

    /// Exact path concatenations accepted by structural composition.
    ///
    /// This is intentionally narrower than [`Self::composition_attempts`]
    /// and broader than successor publication: later canonicalization,
    /// saturation, or cancellation may still prevent an accepted stitch from
    /// entering the next frontier.
    pub const fn successful_stitches(self) -> usize {
        self.successful_stitches
    }

    pub const fn worklist_rounds(self) -> usize {
        self.worklist_rounds
    }

    pub const fn peak_frontier_paths(self) -> usize {
        self.peak_frontier_paths
    }

    pub const fn peak_candidate_matches(self) -> usize {
        self.peak_candidate_matches
    }

    pub const fn peak_hydrated_paths(self) -> usize {
        self.peak_hydrated_paths
    }

    pub const fn peak_classified_endpoints(self) -> usize {
        self.peak_classified_endpoints
    }

    #[doc(hidden)]
    pub fn accumulate(&mut self, other: Self) {
        self.reference_seeds += other.reference_seeds;
        self.batches += other.batches;
        self.distinct_candidate_matches += other.distinct_candidate_matches;
        self.distinct_path_hydrations += other.distinct_path_hydrations;
        self.distinct_endpoint_classifications += other.distinct_endpoint_classifications;
        self.composition_attempts += other.composition_attempts;
        self.successful_stitches += other.successful_stitches;
        self.worklist_rounds += other.worklist_rounds;
        self.peak_frontier_paths = self.peak_frontier_paths.max(other.peak_frontier_paths);
        self.peak_candidate_matches = self
            .peak_candidate_matches
            .max(other.peak_candidate_matches);
        self.peak_hydrated_paths = self.peak_hydrated_paths.max(other.peak_hydrated_paths);
        self.peak_classified_endpoints = self
            .peak_classified_endpoints
            .max(other.peak_classified_endpoints);
    }
}
