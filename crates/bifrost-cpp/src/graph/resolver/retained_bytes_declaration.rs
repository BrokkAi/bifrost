//! Allocation weights for retained C++ visibility state (declaration payloads).
use super::*;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::mem::size_of;

fn heap<T: RetainedBytes>(value: &T) -> usize {
    value.retained_bytes().saturating_sub(size_of::<T>())
}
impl RetainedBytes for LogicalSymbolKey {
    fn retained_bytes(&self) -> usize {
        let Self {
            kind: _,
            fq_name,
            signature,
        } = self;
        size_of::<Self>() + heap(fq_name) + heap(signature)
    }
}
impl RetainedBytes for ExtractedComparable {
    fn retained_bytes(&self) -> usize {
        let Self {
            shapes,
            suffix,
            template,
        } = self;
        size_of::<Self>() + heap(shapes) + heap(suffix) + heap(template)
    }
}
impl RetainedBytes for CppCTagKind {
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Struct | Self::Union => size_of::<Self>(),
        }
    }
}
