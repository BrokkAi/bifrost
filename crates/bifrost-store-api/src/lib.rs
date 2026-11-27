//! Storage-neutral workspace identities, selected-resolution read contracts and
//! the resolution vocabulary that analysis consumes without a database.

#[doc(hidden)]
pub mod diagnostic_kinds;
pub mod error;
pub mod file_set_identity;
#[doc(hidden)]
pub mod lexical_definition;
pub mod read_ledger;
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
    brokk_bifrost_semantic::analyzer::semantic::StableDigest,
);

pub mod python_runtime;

pub mod resolution;

pub mod python_unit_summaries;
pub mod structural_vocabulary;

pub mod source_storage;
