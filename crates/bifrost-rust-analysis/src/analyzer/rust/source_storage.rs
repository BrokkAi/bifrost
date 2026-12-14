//! Single-snapshot readback for canonical Rust hierarchy inputs.
//!
//! This reader deliberately hydrates only the normalized rows.  It does not
//! load source text or the complete occurrence arena, and it never rebuilds
//! identity from names or ranges.
use brokk_bifrost_analysis::analyzer::store::{GenerationId, Result};
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_rust::hierarchy::RustHierarchySourceFacts;
use git2::Oid;

#[doc(hidden)]
pub trait RustSourceStorage {
    /// Hydrate source-owned items, types, imports, and declarations together
    /// with their mounted CodeUnit links for one current published blob.
    /// The item marker is part of the publication witness: a
    /// complete legacy Rust blob without schema54's marker is an error, never
    /// an empty item inventory.
    fn rust_hierarchy_source_facts<A: LanguageAdapter>(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<RustHierarchySourceFacts>>;
}

impl<T: brokk_bifrost_analysis::analyzer::store::StoreApi + ?Sized> RustSourceStorage for T {
    fn rust_hierarchy_source_facts<A: LanguageAdapter>(
        &self,
        oid: Oid,
        generation: GenerationId,
        adapter: &A,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Option<RustHierarchySourceFacts>> {
        Ok(
            brokk_bifrost_analysis::analyzer::store::source_facts::storage_contracts::RustSourceStorage::rust_hierarchy_source_facts(
                self, oid, generation, adapter, file, keep_going,
            )?
            .map(|stored| RustHierarchySourceFacts {
                items: stored.items,
                types: stored.types,
                declarations: stored.declarations,
                lexical_identifiers: stored.lexical_identifiers,
                declaration_spans: stored.declaration_spans,
                declaration_units: stored.declaration_units,
                module_names: stored.module_names,
                imports: stored.imports,
                impl_spans: stored.impl_spans,
                blob_oid: Some(oid),
            }),
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use brokk_bifrost_analysis::analyzer::store::source_facts::rust::read_rust_macro_input_rows;
