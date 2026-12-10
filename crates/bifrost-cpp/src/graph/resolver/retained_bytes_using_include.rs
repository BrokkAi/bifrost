//! Allocation weights for retained C++ visibility state (using/include payloads).
use super::*;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::mem::size_of;

fn heap<T: RetainedBytes>(value: &T) -> usize {
    value.retained_bytes().saturating_sub(size_of::<T>())
}

impl RetainedBytes for CppAlias {
    fn retained_bytes(&self) -> usize {
        let Self {
            name,
            target,
            namespace,
        } = self;
        size_of::<Self>() + heap(name) + heap(target) + heap(namespace)
    }
}
impl RetainedBytes for StructuredIncludeFact {
    fn retained_bytes(&self) -> usize {
        let Self {
            start_byte: _,
            end_byte: _,
            path,
        } = self;
        size_of::<Self>() + heap(path)
    }
}
impl RetainedBytes for EffectiveUsingTarget {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Ordinary {
                    name,
                    target_components,
                    global: _,
                } => heap(name) + heap(target_components),
                Self::Namespace {
                    namespace_components,
                    global: _,
                } => heap(namespace_components),
            }
    }
}
impl RetainedBytes for OrdinaryTypeImport {
    fn retained_bytes(&self) -> usize {
        let Self {
            target,
            source,
            declaration_byte: _,
            scope_start: _,
            scope_end: _,
            scope_depth: _,
            block_scope: _,
            lexical_depth: _,
            declaration_namespace,
            namespace_scope,
            resolved_target_components,
            required_guards,
        } = self;
        size_of::<Self>()
            + heap(target)
            + heap(source)
            + heap(declaration_namespace)
            + heap(namespace_scope)
            + heap(resolved_target_components)
            + heap(required_guards)
    }
}
impl RetainedBytes for ProjectUsingIndex {
    fn retained_bytes(&self) -> usize {
        let Self {
            ordinary_by_name,
            directives,
        } = self;
        size_of::<Self>() + heap(ordinary_by_name) + heap(directives)
    }
}
impl RetainedBytes for ConditionalIncludeProjection {
    fn retained_bytes(&self) -> usize {
        let Self {
            activation_byte: _,
            required_guards,
            partial_guards,
        } = self;
        size_of::<Self>() + heap(required_guards) + heap(partial_guards)
    }
}
impl RetainedBytes for IncludePathAdmission {
    fn retained_bytes(&self) -> usize {
        match self {
            Self::Proven | Self::Compatible => size_of::<Self>(),
        }
    }
}
impl RetainedBytes for PreprocessorGuard {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Defined(s)
                | Self::Undefined(s)
                | Self::Expression(s)
                | Self::NegatedExpression(s) => heap(s),
                Self::Boolean(expr) => heap(expr),
                Self::Constant(_) => 0,
            }
    }
}
impl RetainedBytes for BooleanGuardExpression {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Defined(s)
                | Self::Undefined(s)
                | Self::Truthy(s)
                | Self::Falsy(s)
                | Self::Opaque(s)
                | Self::NegatedOpaque(s) => heap(s),
                Self::All(items) | Self::Any(items) => heap(items),
                Self::Constant(_) => 0,
            }
    }
}
impl RetainedBytes for TargetSpec {
    fn retained_bytes(&self) -> usize {
        let Self {
            target,
            kind: _,
            owner,
            member_name,
            callable_arity: _,
            activated_callable_arities,
            param_types,
            enum_owner_kind: _,
            owner_is_forward_declaration: _,
            callable_has_definition_body: _,
        } = self;
        size_of::<Self>()
            + heap(target)
            + heap(owner)
            + heap(member_name)
            + heap(activated_callable_arities)
            + heap(param_types)
    }
}
impl RetainedBytes for ActivatedCallableArity {
    fn retained_bytes(&self) -> usize {
        let Self {
            activation_byte: _,
            arity: _,
        } = self;
        size_of::<Self>()
    }
}
// AliasCell and the conditional projection index contain Arc/cell wrappers;
// their pointees are weighed by the integrator at the owning projections.
