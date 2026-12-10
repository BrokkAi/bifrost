//! Allocation weights for retained C++ visibility state (macro payloads).
use super::*;
use brokk_bifrost_core::retention_budget::RetainedBytes;
use std::mem::size_of;

fn heap<T: RetainedBytes>(value: &T) -> usize {
    value.retained_bytes().saturating_sub(size_of::<T>())
}

// MacroEventCell and MacroEnvironmentCheckpointCell are weighed by the
// integrator through their VisibilityCell wrappers.
impl RetainedBytes for MacroEnvironment {
    fn retained_bytes(&self) -> usize {
        let Self {
            bindings,
            known_undefined_names,
            build_proven_defines,
            unknown_names: _,
            applied_pragma_once_files,
            maybe_applied_pragma_once_files,
        } = self;
        size_of::<Self>()
            + heap(bindings)
            + heap(known_undefined_names)
            + heap(build_proven_defines)
            + heap(applied_pragma_once_files)
            + heap(maybe_applied_pragma_once_files)
    }
}
impl RetainedBytes for MacroEnvironmentCheckpoint {
    fn retained_bytes(&self) -> usize {
        let Self {
            frontier: _,
            environment,
            conditional_values,
        } = self;
        // Charge the Arc pointee to this owner; checkpoints may share it.
        size_of::<Self>() + environment.retained_bytes() + heap(conditional_values)
    }
}
impl RetainedBytes for MacroEnvironmentCheckpoints {
    fn retained_bytes(&self) -> usize {
        let Self { checkpoints } = self;
        size_of::<Self>() + heap(checkpoints)
    }
}
impl RetainedBytes for MacroDefinition {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Object { replacement } => heap(replacement),
                Self::Function {
                    parameters,
                    replacement,
                }
                | Self::VariadicFunction {
                    parameters,
                    replacement,
                } => heap(parameters) + heap(replacement),
                Self::Unsupported => 0,
            }
    }
}
impl RetainedBytes for MacroBinding {
    fn retained_bytes(&self) -> usize {
        let Self {
            source,
            declaration_byte: _,
            definition,
            exact: _,
        } = self;
        size_of::<Self>() + heap(source) + heap(definition)
    }
}
impl RetainedBytes for MacroEvent {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Define {
                    name,
                    binding,
                    byte: _,
                    conditionals,
                } => heap(name) + heap(binding) + std::mem::size_of_val(conditionals.as_ref()),
                Self::Undef {
                    name,
                    byte: _,
                    conditionals,
                } => heap(name) + std::mem::size_of_val(conditionals.as_ref()),
                Self::Include {
                    targets,
                    byte: _,
                    conditionals,
                } => heap(targets) + std::mem::size_of_val(conditionals.as_ref()),
                Self::Invalidate { byte: _ } => 0,
            }
    }
}
impl RetainedBytes for MacroIncludeProtection {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::MacroGuard(name) => heap(name),
                Self::PragmaOnce | Self::None => 0,
            }
    }
}
impl RetainedBytes for ParsedMacroReplacement {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Parsed { source, tree: _ } => heap(source)
                    + brokk_bifrost_core::analyzer::prepared_syntax::prepared_syntax_retained_bytes(
                        source.len(),
                    ),
                Self::Unsupported => 0,
            }
    }
}
impl RetainedBytes for ParsedReplacementBody {
    fn retained_bytes(&self) -> usize {
        let Self {
            source,
            tree: _,
            body_offset: _,
            parameters,
            original_offsets,
        } = self;
        size_of::<Self>()
            + heap(source)
            + brokk_bifrost_core::analyzer::prepared_syntax::prepared_syntax_retained_bytes(
                source.len(),
            )
            + heap(parameters)
            + std::mem::size_of_val(original_offsets.as_ref())
    }
}
impl RetainedBytes for MacroLocalBindingTypeTemplate {
    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + match self {
                Self::Parameter(_) => 0,
                Self::Fixed(name) => heap(name),
            }
    }
}
impl RetainedBytes for MacroLocalBindingTemplate {
    fn retained_bytes(&self) -> usize {
        let Self {
            name,
            declared_type,
            pointer_depth: _,
        } = self;
        size_of::<Self>() + heap(name) + heap(declared_type)
    }
}
impl RetainedBytes for MacroLexicalBinding {
    fn retained_bytes(&self) -> usize {
        let Self {
            definition,
            kind: _,
            name,
            name_range: _,
            declaration_range: _,
        } = self;
        size_of::<Self>() + heap(definition) + heap(name)
    }
}
impl RetainedBytes for MacroLexicalReferences {
    fn retained_bytes(&self) -> usize {
        let Self {
            references,
            truncated: _,
            cancelled: _,
        } = self;
        size_of::<Self>()
            + references.capacity() * size_of::<(std::ops::Range<usize>, MacroLexicalBinding)>()
            + lexical_pairs_heap(references)
    }
}
pub(super) fn lexical_pairs_heap(pairs: &[(std::ops::Range<usize>, MacroLexicalBinding)]) -> usize {
    pairs.iter().map(|(_, binding)| heap(binding)).sum()
}
