use super::*;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::mem::size_of;

fn heap<T: RetainedBytes>(value: &T) -> usize {
    value.retained_bytes().saturating_sub(size_of::<T>())
}

impl RetainedBytes for BodyBinding {
    fn retained_bytes(&self) -> usize {
        let Self {
            name,
            binding,
            type_name,
            pointer_depth: _,
        } = self;
        size_of::<Self>() + heap(name) + heap(binding) + heap(type_name)
    }
}
fn pairs_heap(pairs: &Vec<(Range<usize>, MacroLexicalBinding)>) -> usize {
    pairs.capacity() * size_of::<(Range<usize>, MacroLexicalBinding)>()
        + pairs
            .iter()
            .map(|(_, binding)| heap(binding))
            .sum::<usize>()
}
impl RetainedBytes for MacroTemplate {
    fn retained_bytes(&self) -> usize {
        let Self {
            parameters,
            references,
            formal_locals,
            escaped_locals,
            declarations,
        } = self;
        size_of::<Self>()
            + heap(parameters)
            + pairs_heap(references)
            + heap(formal_locals)
            + heap(escaped_locals)
            + pairs_heap(declarations)
    }
}
impl RetainedBytes for MacroLexicalIndex {
    fn retained_bytes(&self) -> usize {
        let Self {
            source_len: _,
            references,
            declarations,
        } = self;
        size_of::<Self>() + heap(references) + pairs_heap(declarations)
    }
}
