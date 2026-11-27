//! Fixed language universe entry contracts.
use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::resolution_facts::{IntrinsicTypeKind, ResolutionNamespace};
use brokk_bifrost_core::analyzer::structural::resolution::PrecedenceTier;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum UniverseIdentityKind {
    Type(IntrinsicTypeKind),
    Callable,
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoRangeType {
    String,
    Integer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UniverseEntry {
    #[doc(hidden)]
    pub language: Language,
    /// The name as it is written in source.
    #[doc(hidden)]
    pub spelling: &'static str,
    /// The name that the identity digest and the intrinsic seeds use. It is
    /// `spelling` unless the written name is a shorthand for a qualified one
    /// (`Int` names `kotlin.Int`, the identity a literal of that type seeds).
    #[doc(hidden)]
    pub identity_spelling: &'static str,
    #[doc(hidden)]
    pub namespace: ResolutionNamespace,
    #[doc(hidden)]
    pub identity_kind: UniverseIdentityKind,
    #[doc(hidden)]
    pub range_type: Option<GoRangeType>,
    /// Source-free definition projection for this language's universe rule.
    /// None retains the existing predeclared or external-boundary surface.
    #[doc(hidden)]
    pub definition_tier: Option<PrecedenceTier>,
    /// Whether a selected binding has the runtime-provided definition disposition.
    #[doc(hidden)]
    pub predeclared: bool,
}
