//! Storage-neutral workspace identities, selected-resolution read contracts and
//! the resolution vocabulary that analysis consumes without a database.

#[doc(hidden)]
pub mod diagnostic_kinds;
pub mod error;
pub mod file_set_identity;
#[doc(hidden)]
pub mod lexical_definition;
pub mod read_ledger;
pub mod reader_binding;
#[doc(hidden)]
pub mod reference_vocabulary;
#[doc(hidden)]
pub mod registry_vocabulary;
pub mod selection;
pub mod snapshot;
#[doc(hidden)]
pub mod trace_vocabulary;
pub mod unit_summary;

pub mod cache_budget;
pub mod model_catalog;
pub mod semantic_composition;

/// The git object id the store keys blobs by, for engine crates that name it in
/// trait signatures without owning a `git2` dependency.
#[doc(hidden)]
pub use git2::{ObjectType, Oid};

#[derive(Debug, Clone, Copy)]
#[doc(hidden)]
pub enum PersistedLookupKey {
    ExactFqn,
    NormalizedFqn,
}

#[doc(hidden)]
pub type IndexEntryDigest = (
    read_ledger::IndexFamily,
    Box<[u8]>,
    brokk_bifrost_semantic_api::analyzer::semantic::StableDigest,
);

pub mod python_runtime;

pub mod resolution;

pub mod python_unit_summaries;
pub mod structural_vocabulary;

pub mod ruby_signatures;
pub mod source_storage;

pub mod jvm_inventory;

pub mod blob_declaration;
pub mod bounded_listing;
pub mod declaration;
pub mod file_state;

pub mod language_adapter;

pub mod csharp_compilation;
pub mod import_graph;
pub mod semantic_ir;
pub mod workspace_inputs;

pub mod class_set_summaries;

pub mod class_set_field_slots;

pub mod class_set_procedure_surfaces;

pub mod class_set_root_results;

pub mod policy_units;

pub mod rust_unit_summaries;

pub mod rust_drop_inventory;

pub mod rust_copy_absence;

pub mod rust_inventory;

pub mod rust_macro_invocations;

pub mod go_package_context;

pub mod jvm_external_publication;

pub mod xml_name;

pub mod jvm_external_inventory;

pub mod rust_crates;

pub mod unit_summaries;

#[doc(hidden)]
pub mod traits;

pub mod prepared;

pub mod gc;

pub mod candidate_fq_memo;
pub mod declaration_candidates;
pub mod revision_pins;
pub mod writer_attribution;

pub mod liveness;
pub mod query;

// Only the standalone unit-test executable supplies this partial registry.
#[cfg(test)]
#[unsafe(no_mangle)]
fn __brokk_bifrost_language_knowledge_v1(
    language: brokk_bifrost_core::analyzer::Language,
) -> Option<&'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge> {
    use brokk_bifrost_core::analyzer::Language;
    match language {
        Language::None => None,
        other => panic!(
            "standalone test registry for brokk-bifrost-store-api does not register language knowledge for {other:?}"
        ),
    }
}
