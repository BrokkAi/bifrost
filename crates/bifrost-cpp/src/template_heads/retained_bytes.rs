use super::*;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::mem::size_of;

fn heap<T: RetainedBytes>(value: &T) -> usize {
    value.retained_bytes().saturating_sub(size_of::<T>())
}
impl RetainedBytes for CppTemplateContext {
    fn retained_bytes(&self) -> usize {
        let Self { levels } = self;
        size_of::<Self>() + heap(levels)
    }
}
impl RetainedBytes for CppTemplateLevel {
    fn retained_bytes(&self) -> usize {
        let Self {
            name,
            head,
            arguments,
        } = self;
        size_of::<Self>() + heap(name) + heap(head) + heap(arguments)
    }
}
impl RetainedBytes for CppTemplateHead {
    fn retained_bytes(&self) -> usize {
        let Self {
            parameters,
            requires,
        } = self;
        size_of::<Self>() + heap(parameters) + heap(requires)
    }
}
impl RetainedBytes for CppTemplateParameter {
    fn retained_bytes(&self) -> usize {
        let Self {
            name,
            variadic: _,
            shape,
        } = self;
        size_of::<Self>() + heap(name) + heap(shape)
    }
}
impl RetainedBytes for CppTemplateParameterShape {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Type => 0,
                Self::Value {
                    type_term,
                    declarator,
                } => heap(type_term) + heap(declarator),
                Self::Template(parameters) => brokk_bifrost_core::allocation_size::allocation_size(
                    parameters.capacity() * size_of::<(CppTemplateParameterKind, bool)>(),
                ),
            }
    }
}
