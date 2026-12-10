//! Shared verification infrastructure for incremental Rust crate derivation
//! (#15039 S1).
//!
//! `input_spec` lists the persistent inputs of an attempt and `recorder`
//! checks actual reads in test builds. `id_registry` describes identifiers in
//! output families for the fresh-attempt comparison in `verify` and `parity`.
use std::fmt;

pub mod id_registry;
pub mod input_spec;
pub mod parity;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod recorder;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod rename;
pub mod verify;

#[cfg(any(test, feature = "test-support"))]
mod test_hooks {
    use std::collections::BTreeSet;

    use super::recorder::ReadEvent;
    use crate::analyzer::store::AnalyzerStore;

    /// Every `main` read that any `derive_exports` of the store made.
    #[doc(hidden)]
    pub fn take_reads_for_test(store: &AnalyzerStore) -> BTreeSet<ReadEvent> {
        std::mem::take(
            &mut *store
                .cache_budget
                .rust_derivation_reads
                .lock()
                .expect("derivation reads"),
        )
    }
}
#[cfg(any(test, feature = "test-support"))]
pub use test_hooks::take_reads_for_test;

/// An id allocation space: values of one space are comparable and are
/// renumbered together when an edit shifts first-use allocation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdSpace {
    /// `blobs.id`, the content row of a source file.
    Blob,
    /// `source_declarations.declaration_id`, per blob.
    Declaration,
    /// A source occurrence id, per blob.
    Occurrence,
    /// A resolution semantic site, per blob.
    Site,
    /// `source_imports.import_id`, per blob.
    ImportId,
    /// The native import ordinal, per blob.
    ImportOrdinal,
    /// A native lexical scope, per blob.
    NativeScope,
    /// A module scope ordinal, per blob.
    ModuleScopeOrdinal,
    RouteOrdinal,
    GateOrdinal,
    /// The position of a row in a per-blob array: include edges, item
    /// contexts, item macros, macro definitions, module inventory entries,
    /// inner attributes.
    IncludeOrdinal,
    ItemContextOrdinal,
    ItemMacroOrdinal,
    MacroDefinitionOrdinal,
    ModuleInventoryOrdinal,
    InnerAttributeOrdinal,
    /// A relation key of an impl relation, per blob.
    RelationKey,
    /// A resolution node local key (catalog, scope head, path ends), per blob.
    ResolutionNode,
    /// A resolution path id, per blob.
    ResolutionPath,
    /// A semantic key of a definition, per blob.
    SemanticKey,
    ActivationOrdinal,
    /// `surface_ids.surface_ordinal`: the dense id of a surface set member,
    /// lazily ensured and retired with its set.
    SurfaceOrdinal,
    /// `code_units.unit_key`, per blob.
    CodeUnit,
    TopLevelOrdinal,
}

/// An allocation that has no meaning outside one derivation attempt or one
/// store: it is translated to a natural key before two attempts are compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Surrogate {
    /// `cr_binding_owners.owner`: natural key (crate, module path, blob, scope).
    BindingOwner,
    /// `cr_binding_nodes.node`: natural key (owner, namespace, name).
    BindingNode,
    /// A strongly connected component number of the binding graph.
    BindingComponent,
    /// The rowid of a `cr_gaps` row.
    GapRowid,
    /// The row number of a distinct blocker key.
    BlockerRank,
    /// `resolution_unit_summaries.summary_id`: natural key the summary digest.
    Summary,
}

impl fmt::Display for IdSpace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[cfg(test)]
mod tests;
