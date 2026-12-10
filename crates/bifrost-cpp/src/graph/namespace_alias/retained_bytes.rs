use super::*;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::mem::size_of;

impl RetainedBytes for NamespaceAliasSite {
    fn retained_bytes(&self) -> usize {
        let Self {
            source,
            start: _,
            end: _,
            target,
            target_global: _,
            namespace,
            block: _,
            guards,
        } = self;
        fn heap<T: RetainedBytes>(v: &T) -> usize {
            v.retained_bytes().saturating_sub(size_of::<T>())
        }
        size_of::<Self>() + heap(source) + heap(target) + heap(namespace) + heap(guards)
    }
}
// NamespaceAliasCell's Arc and VisibilityCell are weighed by the integrator.
