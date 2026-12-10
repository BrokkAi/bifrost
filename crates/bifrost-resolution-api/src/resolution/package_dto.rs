//! Immutable package membership rows.
use super::model::{BindingNodeId, SemanticId};
use brokk_bifrost_core::analyzer::resolution_facts::{ResolutionNamespace, ResolutionSiteId};
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct LoweredPackageReference {
    #[doc(hidden)]
    pub token: SemanticId,
    #[doc(hidden)]
    pub domain: SemanticId,
    #[doc(hidden)]
    pub reference: SemanticId,
    #[doc(hidden)]
    pub source_site: ResolutionSiteId,
    #[doc(hidden)]
    pub root_scope: BindingNodeId,
    #[doc(hidden)]
    pub choice: Option<SemanticId>,
    #[doc(hidden)]
    pub namespace: ResolutionNamespace,
    #[doc(hidden)]
    pub lookup: SemanticId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct LoweredPackageMember {
    #[doc(hidden)]
    pub token: SemanticId,
    #[doc(hidden)]
    pub domain: SemanticId,
    #[doc(hidden)]
    pub definition: SemanticId,
    #[doc(hidden)]
    pub source_site: ResolutionSiteId,
    #[doc(hidden)]
    pub root_scope: BindingNodeId,
    #[doc(hidden)]
    pub namespace: ResolutionNamespace,
    #[doc(hidden)]
    pub lookup: SemanticId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct LoweredGoPackageImport {
    #[doc(hidden)]
    pub definition: SemanticId,
    #[doc(hidden)]
    pub source_site: ResolutionSiteId,
    #[doc(hidden)]
    pub file_scope: BindingNodeId,
    #[doc(hidden)]
    pub spelling_choice: SemanticId,
    #[doc(hidden)]
    pub start_byte: usize,
    #[doc(hidden)]
    pub end_byte: usize,
    #[doc(hidden)]
    pub kind: brokk_bifrost_core::analyzer::resolution_facts::ResolutionGoPackageImportKind,
}
