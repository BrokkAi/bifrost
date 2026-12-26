//! The analyzer's language-blind model layer.
//!
//! Only the four names every module here needs are re-exported at this root;
//! `brokk-bifrost-analysis` re-exports the full historical surface from its own
//! `analyzer` module, which is where the analyzer registry, the store, the
//! usages framework and the language implementations live.

pub mod canonical_hash;
pub mod capabilities;
pub mod carried_context;
pub mod changed_paths;
pub mod code_unit_index;
pub mod cognitive_complexity;
pub mod common;
pub mod config;
pub mod configuration;
pub mod cpp_class_facts;
pub mod cpp_expression_facts;
pub mod cpp_facts;
pub mod cpp_initializer_facts;
mod cpp_provenance;
pub mod cpp_range_facts;
pub mod definition_lookup;
pub mod dense_id;
pub mod exception_handling;
pub mod execution_census;
pub mod external_selection;
pub mod fq_name;
pub mod go_facts;
pub mod identifier;
pub mod java_facts;
pub mod language_knowledge;
pub mod model;
pub mod outer_request;
pub mod parsed_file;
pub mod php_facts;
pub mod pinned_reads;
pub mod pool_memo;
pub mod prepared_syntax;
pub mod project;
pub mod python_facts;
pub mod query_batch;
pub mod query_token;
pub mod resolution_facts;
pub mod reuse_verdict;
pub mod ruby_facts;
pub mod rust_facts;
pub mod scala_facts;
pub mod scope_regions;
pub mod semantic_diagnostics;
pub mod source_content;
pub mod source_facts;
pub mod statement_facts;
pub mod structural;
pub mod symbol_path;
pub mod test_assertions;
pub mod test_detection;
pub mod test_paths;
pub mod tree_identity;
pub mod tree_walk;
pub mod type_layers;
pub mod type_relations;
pub mod usages;
pub mod version_range;
pub mod weighted_cache;
pub mod work_budget;

pub use code_unit_index::{CodeUnitIndex, default_parent_fq_name};
pub use definition_lookup::{
    BoundedDefinitionLookup, DefinitionLanguageScope, DefinitionLookupAccess, PackageRelationKind,
    PackageRelationValue, RelationalBatchError, RelationalBatchOutcome, RelationalCallableFact,
    RelationalDefinitionFrontier, RelationalDefinitionLookup, RelationalDefinitionQuery,
    RelationalDefinitionQuestion, RelationalDefinitionRequest, RelationalDefinitionResult,
    RelationalDefinitionValue, RelationalFrontierOutcome, RelationalName, RelationalPointOutcome,
};
pub use model::{
    CodeUnit, DeclarationId, Language, PackageAnchor, PhysicalDeclarationKey, ProjectFile, Range,
    SYNTHETIC_LOCATOR_NAMESPACE, SemanticAbsenceProof, SemanticDiagnostic,
    SemanticDiagnosticDomain, SemanticDiagnosticIncompleteReason, SemanticDiagnosticOutcome,
    SemanticDiagnosticReport, SemanticDiagnosticReportStatus, is_synthetic_locator_path,
};

pub mod js_ts_facts;

#[doc(hidden)]
pub mod internal_memo_partitions;

pub mod memo_attribution;

pub mod project_reads;

pub mod derivation_cause;
pub mod query_read_incomplete;
pub mod store_error;
