use super::ids::{AdapterSemanticsVersion, ConfigurationFingerprint, DependencyFingerprint};

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct SemanticAdapterIdentity {
    #[doc(hidden)]
    pub adapter: AdapterSemanticsVersion,
    #[doc(hidden)]
    pub configuration: ConfigurationFingerprint,
    #[doc(hidden)]
    pub dependencies: DependencyFingerprint,
}

impl SemanticAdapterIdentity {
    #[doc(hidden)]
    pub fn for_adapter(
        adapter_name: &str,
        adapter_version: &[u8],
        configuration: &[u8],
        dependencies: DependencyFingerprint,
    ) -> Self {
        Self {
            adapter: AdapterSemanticsVersion::hash_bytes(adapter_name, adapter_version)
                .expect("adapter name is non-empty"),
            configuration: ConfigurationFingerprint::hash_bytes(configuration),
            dependencies,
        }
    }
}

/// Shared retained-byte model for a concrete standard-library hash table.
/// Census scratch itself uses exact boxed slots instead of this payload model.
pub fn retained_hash_table_bytes<T>(capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    let Some(buckets) = capacity
        .saturating_mul(8)
        .div_ceil(7)
        .checked_next_power_of_two()
    else {
        return usize::MAX;
    };
    buckets
        .saturating_mul(std::mem::size_of::<T>() + 1)
        .saturating_add(16)
}

/// Allocation and temporary traversal storage share the caller's existing
/// retention allowance. Refusal is terminal for the lifetime of this census.
pub trait RetentionCensusSink {
    fn allocation(&mut self, identity: usize, bytes: usize) -> bool;
    /// Record an already charged allocation and expand its children once.
    fn visit_credited_allocation(&mut self, identity: usize) -> bool;
    fn exclusive(&mut self, bytes: usize);
    fn reserve_scratch(&mut self, bytes: usize) -> bool;
    fn release_scratch(&mut self, bytes: usize);
    fn is_refused(&self) -> bool;
    fn refuse(&mut self);
    fn weak_allocation(&mut self, identity: usize, bytes: usize);
}
