//! Reusable class-set summary profile counters.

/// Diagnostic attribution for reusable class-set summary work.
///
/// These counters describe why a reusable relation could not be prepared,
/// consumed, or published. They are deliberately separate from the solver's
/// hit/miss totals: one preparation rejection can explain many later entry
/// misses, while one publication attempt can reject several projected rows.
/// Counts are attempt events accumulated across feedback and selective-retry
/// plans, not a unique-procedure inventory.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(default)]
pub struct TypeFlowSummaryProfile {
    pub preparation_call_contract: u64,
    pub preparation_dependency: u64,
    pub preparation_source_limit: u64,
    pub preparation_recursive_dependency: u64,
    pub preparation_repository_failure: u64,
    pub preparation_surface: u64,
    pub lookup_procedure: u64,
    pub lookup_source_behavior: u64,
    pub lookup_source_partition: u64,
    pub lookup_entry: u64,
    pub lookup_relation: u64,
    /// Rejected restore attempts for invalid derived class-set summary rows.
    #[serde(skip_serializing_if = "TypeFlowSummaryProfile::is_zero_count")]
    pub lookup_validation: u64,
    pub lookup_live_remap: u64,
    pub publication_incomplete_result: u64,
    pub publication_projection: u64,
    pub publication_entry: u64,
    pub publication_relation_shape: u64,
    pub publication_dispatch_reads: u64,
    pub publication_reused_conflict: u64,
    pub publication_transfer: u64,
    pub publication_dependency: u64,
}

impl TypeFlowSummaryProfile {
    const fn is_zero_count(value: &u64) -> bool {
        *value == 0
    }

    pub const fn is_empty(&self) -> bool {
        self.preparation_call_contract == 0
            && self.preparation_dependency == 0
            && self.preparation_source_limit == 0
            && self.preparation_recursive_dependency == 0
            && self.preparation_repository_failure == 0
            && self.preparation_surface == 0
            && self.lookup_procedure == 0
            && self.lookup_source_behavior == 0
            && self.lookup_source_partition == 0
            && self.lookup_entry == 0
            && self.lookup_relation == 0
            && self.lookup_validation == 0
            && self.lookup_live_remap == 0
            && self.publication_incomplete_result == 0
            && self.publication_projection == 0
            && self.publication_entry == 0
            && self.publication_relation_shape == 0
            && self.publication_dispatch_reads == 0
            && self.publication_reused_conflict == 0
            && self.publication_transfer == 0
            && self.publication_dependency == 0
    }

    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            preparation_call_contract: self
                .preparation_call_contract
                .saturating_add(other.preparation_call_contract),
            preparation_dependency: self
                .preparation_dependency
                .saturating_add(other.preparation_dependency),
            preparation_source_limit: self
                .preparation_source_limit
                .saturating_add(other.preparation_source_limit),
            preparation_recursive_dependency: self
                .preparation_recursive_dependency
                .saturating_add(other.preparation_recursive_dependency),
            preparation_repository_failure: self
                .preparation_repository_failure
                .saturating_add(other.preparation_repository_failure),
            preparation_surface: self
                .preparation_surface
                .saturating_add(other.preparation_surface),
            lookup_procedure: self.lookup_procedure.saturating_add(other.lookup_procedure),
            lookup_source_behavior: self
                .lookup_source_behavior
                .saturating_add(other.lookup_source_behavior),
            lookup_source_partition: self
                .lookup_source_partition
                .saturating_add(other.lookup_source_partition),
            lookup_entry: self.lookup_entry.saturating_add(other.lookup_entry),
            lookup_relation: self.lookup_relation.saturating_add(other.lookup_relation),
            lookup_validation: self
                .lookup_validation
                .saturating_add(other.lookup_validation),
            lookup_live_remap: self
                .lookup_live_remap
                .saturating_add(other.lookup_live_remap),
            publication_incomplete_result: self
                .publication_incomplete_result
                .saturating_add(other.publication_incomplete_result),
            publication_projection: self
                .publication_projection
                .saturating_add(other.publication_projection),
            publication_entry: self
                .publication_entry
                .saturating_add(other.publication_entry),
            publication_relation_shape: self
                .publication_relation_shape
                .saturating_add(other.publication_relation_shape),
            publication_dispatch_reads: self
                .publication_dispatch_reads
                .saturating_add(other.publication_dispatch_reads),
            publication_reused_conflict: self
                .publication_reused_conflict
                .saturating_add(other.publication_reused_conflict),
            publication_transfer: self
                .publication_transfer
                .saturating_add(other.publication_transfer),
            publication_dependency: self
                .publication_dependency
                .saturating_add(other.publication_dependency),
        }
    }

    pub const fn saturating_sub(self, earlier: Self) -> Self {
        Self {
            preparation_call_contract: self
                .preparation_call_contract
                .saturating_sub(earlier.preparation_call_contract),
            preparation_dependency: self
                .preparation_dependency
                .saturating_sub(earlier.preparation_dependency),
            preparation_source_limit: self
                .preparation_source_limit
                .saturating_sub(earlier.preparation_source_limit),
            preparation_recursive_dependency: self
                .preparation_recursive_dependency
                .saturating_sub(earlier.preparation_recursive_dependency),
            preparation_repository_failure: self
                .preparation_repository_failure
                .saturating_sub(earlier.preparation_repository_failure),
            preparation_surface: self
                .preparation_surface
                .saturating_sub(earlier.preparation_surface),
            lookup_procedure: self
                .lookup_procedure
                .saturating_sub(earlier.lookup_procedure),
            lookup_source_behavior: self
                .lookup_source_behavior
                .saturating_sub(earlier.lookup_source_behavior),
            lookup_source_partition: self
                .lookup_source_partition
                .saturating_sub(earlier.lookup_source_partition),
            lookup_entry: self.lookup_entry.saturating_sub(earlier.lookup_entry),
            lookup_relation: self.lookup_relation.saturating_sub(earlier.lookup_relation),
            lookup_validation: self
                .lookup_validation
                .saturating_sub(earlier.lookup_validation),
            lookup_live_remap: self
                .lookup_live_remap
                .saturating_sub(earlier.lookup_live_remap),
            publication_incomplete_result: self
                .publication_incomplete_result
                .saturating_sub(earlier.publication_incomplete_result),
            publication_projection: self
                .publication_projection
                .saturating_sub(earlier.publication_projection),
            publication_entry: self
                .publication_entry
                .saturating_sub(earlier.publication_entry),
            publication_relation_shape: self
                .publication_relation_shape
                .saturating_sub(earlier.publication_relation_shape),
            publication_dispatch_reads: self
                .publication_dispatch_reads
                .saturating_sub(earlier.publication_dispatch_reads),
            publication_reused_conflict: self
                .publication_reused_conflict
                .saturating_sub(earlier.publication_reused_conflict),
            publication_transfer: self
                .publication_transfer
                .saturating_sub(earlier.publication_transfer),
            publication_dependency: self
                .publication_dependency
                .saturating_sub(earlier.publication_dependency),
        }
    }
}
