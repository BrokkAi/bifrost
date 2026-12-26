//! Table-driven forwarding for language wrappers around [`TreeSitterAnalyzer`].
//!
//! Every language analyzer wraps a `TreeSitterAnalyzer<Adapter>` in a field
//! named `inner` and forwards a large, mostly identical set of
//! `CodeUnitIndex`, `IAnalyzer` and `AnalyzerTestHooks` methods to it.
//! [`forward_tree_sitter_wrapper!`] emits those forwards from one table, in
//! impl-item position inside the wrapper's own hand-written impl block:
//!
//! ```text
//! impl CodeUnitIndex for RubyAnalyzer {
//!     brokk_bifrost_analysis::forward_tree_sitter_wrapper!(CodeUnitIndex {
//!         class_range_index, enclosing_code_unit,
//!     });
//!     fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<CodeUnit> {
//!         /* wrapper-specific */
//!     }
//! }
//! ```
//!
//! The list is an explicit opt-in by method name: a wrapper that overrides a
//! method simply does not list it and writes it by hand. A name without a
//! table entry is a compile error naming the trait and method. The existing
//! fragment macros (`forward_query_read_ledger!` and friends) stay separate
//! invocations beside this one.

/// Emit the listed forwarding methods of one trait; see the module docs.
///
/// `$trait` is `CodeUnitIndex`, `IAnalyzer` or `AnalyzerTestHooks`. Each
/// method name must have an arm in `__forward_tree_sitter_wrapper_method!`.
#[doc(hidden)]
#[macro_export]
macro_rules! forward_tree_sitter_wrapper {
    ($trait:ident { $($method:ident),* $(,)? }) => {
        $( $crate::__forward_tree_sitter_wrapper_method!($trait $method); )*
    };
}
#[doc(hidden)]
pub use crate::forward_tree_sitter_wrapper;

/// The forwarding table: one arm per (trait, method). Canonical
/// `self.inner.method(args)` arms reuse `delegate_inner_methods!` or
/// `delegate_inner_test_hook_methods!`; the others carry their exact body.
#[doc(hidden)]
#[macro_export]
macro_rules! __forward_tree_sitter_wrapper_method {
    (CodeUnitIndex all_declarations) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn all_declarations(&self) -> Box<dyn Iterator<Item = brokk_bifrost_core::analyzer::model::CodeUnit> + '_>;
        }
    };
    (CodeUnitIndex analyzed_files) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn analyzed_files(&self) -> Vec<brokk_bifrost_core::analyzer::model::ProjectFile>;
        }
    };
    (CodeUnitIndex class_range_index) => {
        // Forwarded so the request-scoped memo on the inner analyzer answers
        // (#2679); the trait default would rebuild uncached per call.
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn class_range_index(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> std::sync::Arc<brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex>;
        }
    };
    (CodeUnitIndex declarations) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn declarations(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex declarations_for_files_answer) => {
        // Declaration identity uses the selected file's facts and the inner
        // package/name authority check. No sibling declaration inventory is read.
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn declarations_for_files_answer(&self, files: &[brokk_bifrost_core::analyzer::model::ProjectFile]) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<brokk_bifrost_core::analyzer::code_unit_index::FileDeclarationsInventory>;
        }
    };
    (CodeUnitIndex declarations_sharing_name) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn declarations_sharing_name(&self, unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Vec<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex declares) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn declares(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> bool;
        }
    };
    (CodeUnitIndex definitions) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = brokk_bifrost_core::analyzer::model::CodeUnit> + '_>;
        }
    };
    (CodeUnitIndex direct_children) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn direct_children(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Vec<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex enclosing_code_unit) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn enclosing_code_unit(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, range: &brokk_bifrost_core::analyzer::model::Range) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex enclosing_code_unit_for_lines) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn enclosing_code_unit_for_lines(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, start_line: usize, end_line: usize) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex get_skeleton) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn get_skeleton(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Option<String>;
        }
    };
    (CodeUnitIndex get_skeleton_header) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn get_skeleton_header(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Option<String>;
        }
    };
    (CodeUnitIndex get_source) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn get_source(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit, include_comments: bool) -> Option<String>;
        }
    };
    (CodeUnitIndex get_sources) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn get_sources(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit, include_comments: bool) -> std::collections::BTreeSet<String>;
        }
    };
    (CodeUnitIndex has_complete_symbol_lookup_index) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn has_complete_symbol_lookup_index(&self) -> bool;
        }
    };
    (CodeUnitIndex indexed_blob_oid) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn indexed_blob_oid(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Option<$crate::analyzer::Oid>;
        }
    };
    (CodeUnitIndex indexed_source) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn indexed_source(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Option<String>;
        }
    };
    (CodeUnitIndex indexed_source_files) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn indexed_source_files(&self) -> $crate::analyzer::QueryBatch<brokk_bifrost_core::analyzer::model::ProjectFile>;
        }
    };
    (CodeUnitIndex indexed_source_matches) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn indexed_source_matches(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, source: &str) -> bool;
        }
    };
    (CodeUnitIndex known_refused_sources) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn known_refused_sources(&self) -> Vec<(brokk_bifrost_core::analyzer::model::Language, brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile)>;
        }
    };
    (CodeUnitIndex languages) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn languages(&self) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::Language>;
        }
    };
    (CodeUnitIndex location_declarations) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn location_declarations(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex location_ranges) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn location_ranges(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Vec<brokk_bifrost_core::analyzer::model::Range>;
        }
    };
    (CodeUnitIndex lookup_candidates_by_identifier) => {
        // Forwards to the inner analyzer's differently named lookup.
        fn lookup_candidates_by_identifier(
            &self,
            identifier: &str,
        ) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.inner.lookup_declarations_by_identifier(identifier)
        }
    };
    (CodeUnitIndex lookup_candidates_by_identifiers_for_language) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn lookup_candidates_by_identifiers_for_language(&self, language: brokk_bifrost_core::analyzer::model::Language, identifiers: &brokk_bifrost_core::hash::HashSet<String>, cancellation: Option<&brokk_bifrost_core::CancellationToken>) -> brokk_bifrost_core::hash::HashMap<String, std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit>>;
        }
    };
    (CodeUnitIndex lookup_candidates_by_short_name) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn lookup_candidates_by_short_name(&self, symbol: &str) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex materialization_records) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn materialization_records(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Vec<brokk_bifrost_core::analyzer::structural::materialization::MaterializationRecord>;
        }
    };
    (CodeUnitIndex owns_source_file) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn owns_source_file(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> bool;
        }
    };
    (CodeUnitIndex project) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn project(&self) -> &dyn brokk_bifrost_core::analyzer::project::Project;
        }
    };
    (CodeUnitIndex ranges) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn ranges(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Vec<brokk_bifrost_core::analyzer::model::Range>;
        }
    };
    (CodeUnitIndex ranges_with_body_normalized_token_counts) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn ranges_with_body_normalized_token_counts(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Vec<(brokk_bifrost_core::analyzer::model::Range, Option<u32>)>;
        }
    };
    (CodeUnitIndex ranges_with_limit) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn ranges_with_limit(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit, max_ranges: usize, cancellation: &brokk_bifrost_core::cancellation::CancellationToken) -> (Vec<brokk_bifrost_core::analyzer::model::Range>, usize, bool);
        }
    };
    (CodeUnitIndex retain_analyzed) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn retain_analyzed(&self, candidates: &[brokk_bifrost_core::analyzer::model::ProjectFile]) -> Vec<brokk_bifrost_core::analyzer::model::ProjectFile>;
        }
    };
    (CodeUnitIndex search_definitions) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn search_definitions(&self, pattern: &str, auto_quote: bool) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex search_definitions_by_suffix_pattern) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn search_definitions_by_suffix_pattern(&self, pattern: &str, terminal_identifiers: &[String], language: brokk_bifrost_core::analyzer::model::Language) -> std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex shared_usage_parse) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn shared_usage_parse(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, source: std::borrow::Cow<'_, str>, spec_id: &'static str, spec: brokk_bifrost_core::analyzer::usages::parsed_tree::ParseSpec<'_>, cancellation: &brokk_bifrost_core::cancellation::CancellationToken) -> Result<std::sync::Arc<dyn brokk_bifrost_core::analyzer::usages::parsed_tree::ParsedTreeHandle>, brokk_bifrost_core::analyzer::usages::parsed_tree::UsageParseFailure>;
        }
    };
    (CodeUnitIndex signature_metadata) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn signature_metadata(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Vec<brokk_bifrost_core::analyzer::model::SignatureMetadata>;
        }
    };
    (CodeUnitIndex signatures) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn signatures(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Vec<String>;
        }
    };
    (CodeUnitIndex summary_file_projection) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn summary_file_projection(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Option<std::sync::Arc<$crate::analyzer::SummaryFileProjection>>;
        }
    };
    (CodeUnitIndex top_level_declarations) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn top_level_declarations(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Vec<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (IAnalyzer begin_query) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn begin_query(&self, context: &std::sync::Arc<$crate::analyzer::i_analyzer::AnalyzerQueryContext>);
        }
    };
    (IAnalyzer compute_cognitive_complexities) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn compute_cognitive_complexities(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Vec<(brokk_bifrost_core::analyzer::model::CodeUnit, u32)>;
        }
    };
    (IAnalyzer contains_tests) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn contains_tests(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> bool;
        }
    };
    (IAnalyzer definition_lookup_memo) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn definition_lookup_memo(&self) -> Option<std::sync::Arc<$crate::analyzer::DefinitionLookupMemo>>;
        }
    };
    (IAnalyzer dependency_file_evidence_for_ecosystems) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn dependency_file_evidence_for_ecosystems(&self, ecosystems: &[String]) -> $crate::analyzer::store::Result<$crate::analyzer::semantic_model::DependencyFileEvidence>;
        }
    };
    (IAnalyzer dependency_file_locations_for_ecosystems) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn dependency_file_locations_for_ecosystems(&self, ecosystems: &[String]) -> $crate::analyzer::store::Result<Vec<(String, $crate::analyzer::semantic_model::DependencyEvidenceLocation)>>;
        }
    };
    (IAnalyzer dependency_file_evidence) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn dependency_file_evidence(&self) -> $crate::analyzer::store::Result<$crate::analyzer::semantic_model::DependencyFileEvidence>;
        }
    };
    (IAnalyzer dependency_file_locations) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn dependency_file_locations(&self) -> $crate::analyzer::store::Result<Vec<(String, $crate::analyzer::semantic_model::DependencyEvidenceLocation)>>;
        }
    };
    (IAnalyzer end_query) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn end_query(&self, context: &std::sync::Arc<$crate::analyzer::i_analyzer::AnalyzerQueryContext>);
        }
    };
    (IAnalyzer ensure_resolution_for_tool) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn ensure_resolution_for_tool(&self, build: &$crate::CancellationToken, wait: &$crate::CancellationToken) -> Result<$crate::analyzer::ResolutionEnsureOutcome, $crate::analyzer::store::StoreError>;
        }
    };
    (IAnalyzer find_nearest_declaration) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn find_nearest_declaration(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, start_byte: usize, end_byte: usize, ident: &str) -> Option<$crate::analyzer::DeclarationInfo>;
        }
    };
    (IAnalyzer generation_membership) => {
        // Qualified call: the inner analyzer's own trait method, not a deref'd
        // inherent one.
        fn generation_membership(
            &self,
        ) -> &std::sync::Arc<$crate::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>
        {
            $crate::analyzer::IAnalyzer::generation_membership(&self.inner)
        }
    };
    (IAnalyzer import_statements) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn import_statements(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Vec<String>;
        }
    };
    (IAnalyzer in_test_region) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn in_test_region(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Result<bool, $crate::analyzer::QueryReadIncomplete>;
        }
    };
    (IAnalyzer is_access_expression) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn is_access_expression(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, start_byte: usize, end_byte: usize) -> bool;
        }
    };
    (IAnalyzer parse_errors) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn parse_errors(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Option<Vec<brokk_bifrost_core::analyzer::model::ParseError>>;
        }
    };
    (IAnalyzer prefetch_definitions) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn prefetch_definitions(&self, fq_names: &[String]);
        }
    };
    (IAnalyzer search_symbol_candidates) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn search_symbol_candidates(&self, patterns: &$crate::analyzer::i_analyzer::SearchSymbolPatternBatch, cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>) -> $crate::analyzer::i_analyzer::SearchSymbolCandidates;
        }
    };
    (IAnalyzer snapshot_caches) => {
        // The inner analyzer always owns snapshot caches.
        fn snapshot_caches(
            &self,
        ) -> Option<&$crate::analyzer::i_analyzer::AnalyzerSnapshotCaches> {
            Some(self.inner.snapshot_caches())
        }
    };
    (IAnalyzer test_hooks) => {
        // The wrapper implements `AnalyzerTestHooks` itself (see the
        // `AnalyzerTestHooks` table entries).
        #[cfg(any(test, feature = "test-support"))]
        fn test_hooks(&self) -> &dyn $crate::analyzer::i_analyzer::AnalyzerTestHooks {
            self
        }
    };
    (IAnalyzer update_with_listing) => {
        // Delegates through the wrapper's own `update_with_listing_report`.
        fn update_with_listing(
            &self,
            changed_files: &std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::ProjectFile>,
            listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
        ) -> Self {
            $crate::analyzer::IAnalyzer::update_with_listing_report(self, changed_files, listing).0
        }
    };
    (IAnalyzer working_tree_identity) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn working_tree_identity(&self) -> Option<std::sync::Arc<brokk_bifrost_core::gitblob::WorkingTreeIdentity>>;
        }
    };
    (IAnalyzer workspace_content_identities) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn workspace_content_identities(&self) -> Option<$crate::analyzer::content_identity::WorkspaceContentIdentities>;
        }
    };
    (IAnalyzer workspace_fact_indexes) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn workspace_fact_indexes(&self) -> Vec<&dyn $crate::analyzer::read_verification::WorkspaceFactIndex>;
        }
    };
    (IAnalyzer workspace_file_index_cell) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn workspace_file_index_cell(&self) -> Option<$crate::analyzer::WorkspaceFileIndexCell>;
        }
    };
    (IAnalyzer workspace_file_inventory_cell) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn workspace_file_inventory_cell(&self) -> Option<$crate::analyzer::WorkspaceFileInventoryCell>;
        }
    };
    (IAnalyzer structural_fact_providers) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn structural_fact_providers(&self) -> Vec<&dyn $crate::analyzer::structural::StructuralFactProvider>;
        }
    };
    (AnalyzerTestHooks reset_relational_definition_batch_call_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_relational_definition_batch_call_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks relational_definition_batch_call_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn relational_definition_batch_call_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks reset_definition_candidates_query_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_definition_candidates_query_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks definition_candidates_query_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn definition_candidates_query_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks reset_definition_prefetch_batch_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_definition_prefetch_batch_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks definition_prefetch_batch_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn definition_prefetch_batch_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks reset_full_declaration_scan_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_full_declaration_scan_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks full_declaration_scan_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn full_declaration_scan_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks full_candidate_hydration_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn full_candidate_hydration_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks bulk_candidate_hydration_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn bulk_candidate_hydration_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks reset_candidate_hydration_count_for_test) => {
        // Resets the inner analyzer's differently named full-hydration counter.
        fn reset_candidate_hydration_count_for_test(&self) {
            self.inner.reset_full_hydration_count_for_test();
        }
    };
    (CodeUnitIndex analyzed_files_for_language) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn analyzed_files_for_language(&self, language: brokk_bifrost_core::analyzer::model::Language) -> Vec<brokk_bifrost_core::analyzer::model::ProjectFile>;
        }
    };
    (CodeUnitIndex analyzed_files_for_languages) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn analyzed_files_for_languages(&self, languages: &[brokk_bifrost_core::analyzer::model::Language]) -> Vec<brokk_bifrost_core::analyzer::model::ProjectFile>;
        }
    };
    (CodeUnitIndex get_all_declarations) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn get_all_declarations(&self) -> Vec<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex is_analyzed) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn is_analyzed(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> bool;
        }
    };
    (CodeUnitIndex parse_completeness) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn parse_completeness(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> brokk_bifrost_core::analyzer::model::ParseCompleteness;
        }
    };
    (CodeUnitIndex parent_of) => {
        // Forwards to the inner analyzer's differently named structural parent lookup.
        fn parent_of(&self, code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit) -> Option<brokk_bifrost_core::analyzer::model::CodeUnit> {
            self.inner.structural_parent_of(code_unit)
        }
    };
    (IAnalyzer active_query_cancellation) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn active_query_cancellation(&self) -> Option<$crate::CancellationToken>;
        }
    };
    (IAnalyzer active_query_semantic_model_input) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn active_query_semantic_model_input(&self) -> Option<$crate::analyzer::semantic_model::SemanticModelInput>;
        }
    };
    (IAnalyzer active_query_semantic_model_overlay) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn active_query_semantic_model_overlay(&self) -> Option<Option<std::sync::Arc<$crate::analyzer::semantic_model::SemanticModelOverlay>>>;
        }
    };
    (IAnalyzer active_query_semantic_model_overlay_read) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn active_query_semantic_model_overlay_read(&self) -> Option<$crate::analyzer::semantic_model::runtime::SemanticModelOverlayRead>;
        }
    };
    (IAnalyzer active_query_semantic_model_snapshot) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn active_query_semantic_model_snapshot(&self) -> Option<Option<std::sync::Arc<$crate::analyzer::semantic_model::ActiveSemanticModelSnapshot>>>;
        }
    };
    (IAnalyzer begin_streaming_file_read) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn begin_streaming_file_read(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile);
        }
    };
    (IAnalyzer certify_selected_source_file) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn certify_selected_source_file(&self, expected: &$crate::analyzer::store::resolution_operation::SelectedSourceFileCertificate<'_>) -> bool;
        }
    };
    (IAnalyzer claimed_files) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn claimed_files(&self) -> Vec<brokk_bifrost_core::analyzer::model::ProjectFile>;
        }
    };
    (IAnalyzer end_streaming_file_read) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn end_streaming_file_read(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile);
        }
    };
    (IAnalyzer prefetch_parse_variants) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn prefetch_parse_variants(&self, files: &[brokk_bifrost_core::analyzer::model::ProjectFile]);
        }
    };
    (IAnalyzer indexed_source_files_of) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn indexed_source_files_of(&self, language: $crate::analyzer::Language) -> $crate::analyzer::QueryBatch<brokk_bifrost_core::analyzer::model::ProjectFile>;
        }
    };
    (IAnalyzer selected_generation_ignore_rules) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn selected_generation_ignore_rules(&self, language: $crate::analyzer::Language) -> Option<[u8; 32]>;
        }
    };
    (IAnalyzer selected_generation_source) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn selected_generation_source(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, max_source_bytes: Option<usize>) -> Result<Option<(git2::Oid, brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot)>, $crate::analyzer::tree_sitter_analyzer::PreparedSourceFailure>;
        }
    };
    (IAnalyzer selected_parse_variant) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn selected_parse_variant(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Option<brokk_bifrost_core::gitblob::ParseVariant>;
        }
    };
    (IAnalyzer source_file_inventory) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn source_file_inventory(&self) -> $crate::analyzer::QueryBatch<brokk_bifrost_core::analyzer::model::ProjectFile>;
        }
    };
    (IAnalyzer workspace_declarations_with_primary_ranges) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn workspace_declarations_with_primary_ranges(&self, cancellation: &$crate::CancellationToken) -> Option<$crate::analyzer::i_analyzer::DeclarationRangeInventory>;
        }
    };
    (AnalyzerTestHooks mark_workspace_inventory_unaccounted_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn mark_workspace_inventory_unaccounted_for_test(&self);
        }
    };
    (AnalyzerTestHooks override_claim_receipt_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn override_claim_receipt_for_test(&self, language: brokk_bifrost_core::analyzer::model::Language, receipt: Option<bool>);
        }
    };
    (AnalyzerTestHooks package_declaration_scan_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn package_declaration_scan_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks reset_package_declaration_scan_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_package_declaration_scan_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks blob_hash_count_for_test) => {
        // Called on the inner analyzer directly, not through its `test_hooks()`.
        fn blob_hash_count_for_test(&self) -> usize {
            self.inner.blob_hash_count_for_test()
        }
    };
    (AnalyzerTestHooks reset_blob_hash_count_for_test) => {
        // Called on the inner analyzer directly, not through its `test_hooks()`.
        fn reset_blob_hash_count_for_test(&self) {
            self.inner.reset_blob_hash_count_for_test();
        }
    };
    (CodeUnitIndex declarations_named) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn declarations_named(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, identifier: &str) -> Vec<brokk_bifrost_core::analyzer::model::CodeUnit>;
        }
    };
    (CodeUnitIndex prefetch_definitions) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn prefetch_definitions(&self, fq_names: &[String]);
        }
    };
    (IAnalyzer indexed_source_read_identity) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            #[cfg(any(test, feature = "test-support"))]
            fn indexed_source_read_identity(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile) -> Option<$crate::analyzer::Oid>;
        }
    };
    (IAnalyzer record_indexed_source_read) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn record_indexed_source_read(&self, file: &brokk_bifrost_core::analyzer::model::ProjectFile, expected: $crate::analyzer::Oid) -> Option<$crate::analyzer::Oid>;
        }
    };
    (IAnalyzer configuration_external_inputs_unchanged) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_methods! {
            fn configuration_external_inputs_unchanged(&self) -> bool;
        }
    };
    (AnalyzerTestHooks reset_analyzed_listing_cold_derivation_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_analyzed_listing_cold_derivation_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks analyzed_listing_cold_derivation_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn analyzed_listing_cold_derivation_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks reset_workspace_path_scan_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_workspace_path_scan_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks workspace_path_scan_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn workspace_path_scan_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks reset_definition_candidate_row_read_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_definition_candidate_row_read_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks definition_candidate_row_read_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn definition_candidate_row_read_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks reset_search_candidate_hydration_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn reset_search_candidate_hydration_count_for_test(&self);
        }
    };
    (AnalyzerTestHooks search_candidate_hydration_count_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn search_candidate_hydration_count_for_test(&self) -> usize;
        }
    };
    (AnalyzerTestHooks semantic_materialization_census_for_test) => {
        $crate::analyzer::tree_sitter_analyzer::delegate_inner_test_hook_methods! {
            fn semantic_materialization_census_for_test(&self) -> Vec<($crate::analyzer::semantic::WorkspaceRelativePath, $crate::analyzer::semantic::SemanticMaterializationCensus)>;
        }
    };
    ($trait:ident $method:ident) => {
        compile_error!(concat!(
            "forward_tree_sitter_wrapper!: no table entry for ",
            stringify!($trait),
            "::",
            stringify!($method),
            "; add an arm to __forward_tree_sitter_wrapper_method! or write the method by hand"
        ));
    };
}

#[cfg(test)]
mod tests {
    //! Drift guards for the forwarding table. The compile probe type-checks
    //! every table arm inside this crate, so an arm no wrapper uses yet cannot
    //! rot; the syn tests keep the table, the probe and the real
    //! `TreeSitterAnalyzer` trait impls in step.

    use crate::analyzer::tree_sitter_analyzer::{LanguageAdapter, TreeSitterAnalyzer};
    use crate::analyzer::{AnalyzerTestHooks, CodeUnitIndex, IAnalyzer};
    use proc_macro2::{TokenStream, TokenTree};
    use std::collections::{BTreeMap, BTreeSet};
    use syn::visit::Visit;

    /// A wrapper shaped like the language analyzers: one `inner` field and
    /// every table entry forwarded. Generic so that no language adapter is
    /// needed; it is never constructed, only type-checked.
    #[allow(dead_code)]
    struct ForwardProbe<A: LanguageAdapter> {
        inner: TreeSitterAnalyzer<A>,
    }

    impl<A: LanguageAdapter> CodeUnitIndex for ForwardProbe<A> {
        crate::forward_tree_sitter_wrapper!(CodeUnitIndex {
            all_declarations,
            analyzed_files,
            analyzed_files_for_language,
            analyzed_files_for_languages,
            class_range_index,
            declarations,
            declarations_for_files_answer,
            declarations_named,
            declarations_sharing_name,
            declares,
            definitions,
            direct_children,
            enclosing_code_unit,
            enclosing_code_unit_for_lines,
            get_all_declarations,
            get_skeleton,
            get_skeleton_header,
            get_source,
            get_sources,
            has_complete_symbol_lookup_index,
            indexed_blob_oid,
            indexed_source,
            indexed_source_files,
            indexed_source_matches,
            is_analyzed,
            known_refused_sources,
            languages,
            location_declarations,
            location_ranges,
            lookup_candidates_by_identifier,
            lookup_candidates_by_identifiers_for_language,
            lookup_candidates_by_short_name,
            materialization_records,
            owns_source_file,
            parent_of,
            parse_completeness,
            prefetch_definitions,
            project,
            ranges,
            ranges_with_body_normalized_token_counts,
            ranges_with_limit,
            retain_analyzed,
            search_definitions,
            search_definitions_by_suffix_pattern,
            shared_usage_parse,
            signature_metadata,
            signatures,
            summary_file_projection,
            top_level_declarations,
        });
    }

    impl<A: LanguageAdapter> IAnalyzer for ForwardProbe<A> {
        crate::forward_tree_sitter_wrapper!(IAnalyzer {
            active_query_cancellation,
            active_query_semantic_model_input,
            active_query_semantic_model_overlay,
            active_query_semantic_model_overlay_read,
            active_query_semantic_model_snapshot,
            begin_query,
            begin_streaming_file_read,
            certify_selected_source_file,
            claimed_files,
            compute_cognitive_complexities,
            configuration_external_inputs_unchanged,
            contains_tests,
            definition_lookup_memo,
            dependency_file_evidence,
            dependency_file_evidence_for_ecosystems,
            dependency_file_locations,
            dependency_file_locations_for_ecosystems,
            end_query,
            end_streaming_file_read,
            ensure_resolution_for_tool,
            find_nearest_declaration,
            generation_membership,
            import_statements,
            in_test_region,
            indexed_source_files_of,
            indexed_source_read_identity,
            is_access_expression,
            parse_errors,
            prefetch_definitions,
            prefetch_parse_variants,
            record_indexed_source_read,
            search_symbol_candidates,
            selected_generation_ignore_rules,
            selected_generation_source,
            selected_parse_variant,
            snapshot_caches,
            source_file_inventory,
            structural_fact_providers,
            test_hooks,
            update_with_listing,
            working_tree_identity,
            workspace_content_identities,
            workspace_declarations_with_primary_ranges,
            workspace_fact_indexes,
            workspace_file_index_cell,
            workspace_file_inventory_cell,
        });

        fn update_all(&self) -> Self {
            unimplemented!()
        }
    }

    impl<A: LanguageAdapter> AnalyzerTestHooks for ForwardProbe<A> {
        crate::forward_tree_sitter_wrapper!(AnalyzerTestHooks {
            analyzed_listing_cold_derivation_count_for_test,
            blob_hash_count_for_test,
            bulk_candidate_hydration_count_for_test,
            definition_candidate_row_read_count_for_test,
            definition_candidates_query_count_for_test,
            definition_prefetch_batch_count_for_test,
            full_candidate_hydration_count_for_test,
            full_declaration_scan_count_for_test,
            mark_workspace_inventory_unaccounted_for_test,
            override_claim_receipt_for_test,
            package_declaration_scan_count_for_test,
            relational_definition_batch_call_count_for_test,
            reset_analyzed_listing_cold_derivation_count_for_test,
            reset_blob_hash_count_for_test,
            reset_candidate_hydration_count_for_test,
            reset_definition_candidate_row_read_count_for_test,
            reset_definition_candidates_query_count_for_test,
            reset_definition_prefetch_batch_count_for_test,
            reset_full_declaration_scan_count_for_test,
            reset_package_declaration_scan_count_for_test,
            reset_relational_definition_batch_call_count_for_test,
            reset_search_candidate_hydration_count_for_test,
            reset_workspace_path_scan_count_for_test,
            search_candidate_hydration_count_for_test,
            semantic_materialization_census_for_test,
            workspace_path_scan_count_for_test,
        });
    }

    const PR2_TABLES: &str =
        "forwarded by unmigrated wrappers; PR2 tables it or keeps it hand-written";
    const WRAPPER_SPECIFIC: &str = "wrapper-specific behavior: every wrapper rebuilds Self";
    const NOT_FORWARDED: &str = "not forwarded by any wrapper";

    /// `TreeSitterAnalyzer<A>` trait methods that the table does not cover and
    /// no fragment macro forwards. Each is either left to a later migration
    /// step or deliberately not forwarded; the reason says which.
    const NOT_TABLED: &[(&str, &str, &str)] = &[
        (
            "CodeUnitIndex",
            "all_declarations_with_primary_ranges",
            PR2_TABLES,
        ),
        ("CodeUnitIndex", "declarations_of_files", PR2_TABLES),
        ("CodeUnitIndex", "direct_children_in_file", PR2_TABLES),
        ("CodeUnitIndex", "location_children_in_file", PR2_TABLES),
        ("IAnalyzer", "declaration_syntax_kind", PR2_TABLES),
        ("IAnalyzer", "update_with_listing_report", WRAPPER_SPECIFIC),
        ("IAnalyzer", "update_all", WRAPPER_SPECIFIC),
        ("IAnalyzer", "workspace_scope_read_key", PR2_TABLES),
        ("IAnalyzer", "metrics", NOT_FORWARDED),
        (
            "AnalyzerTestHooks",
            "arm_selector_continuation_semantic_cache_invalidation_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "invalidate_selector_continuation_semantic_cache_if_armed_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "selector_continuation_semantic_cache_revival_census_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "arm_evaluation_root_continuation_semantic_cache_invalidation_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "invalidate_evaluation_root_continuation_semantic_cache_if_armed_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "evaluation_root_continuation_semantic_cache_revival_census_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "relational_definition_batch_callback_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "record_resolve_definition_batch_with_source_call_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "reset_resolve_definition_batch_with_source_call_count_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "resolve_definition_batch_with_source_call_count_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "csharp_unseen_branch_query_count_for_test",
            NOT_FORWARDED,
        ),
        (
            "AnalyzerTestHooks",
            "reset_usage_evidence_cache_stats_for_test",
            PR2_TABLES,
        ),
        (
            "AnalyzerTestHooks",
            "usage_evidence_cache_stats_for_test",
            PR2_TABLES,
        ),
    ];

    /// Fragment macros whose `fn` items count as `IAnalyzer` forwarding
    /// coverage.
    const FRAGMENT_MACROS: &[&str] = &[
        "forward_query_read_ledger",
        "forward_retention_census",
        "forward_relational_definition_batch",
        "forward_file_identity_invalidation",
        "delegate_inner_procedure_fact_methods",
    ];

    const TRAITS: &[&str] = &["CodeUnitIndex", "IAnalyzer", "AnalyzerTestHooks"];

    type MethodSets = BTreeMap<String, BTreeSet<String>>;

    // The scanned sources are embedded at compile time so the guard checks
    // the revision it was built from, also when a test archive runs from a
    // relocated checkout.
    const I_ANALYZER_SOURCE: (&str, &str) = ("i_analyzer.rs", include_str!("i_analyzer.rs"));
    const TREE_SITTER_ANALYZER_SOURCE: (&str, &str) = (
        "tree_sitter_analyzer.rs",
        include_str!("tree_sitter_analyzer.rs"),
    );
    const WRAPPER_FORWARD_SOURCE: (&str, &str) =
        ("wrapper_forward.rs", include_str!("wrapper_forward.rs"));

    fn parse_source((name, text): (&str, &str)) -> syn::File {
        syn::parse_file(text).unwrap_or_else(|error| panic!("{name}: {error}"))
    }

    /// Names following a `fn` keyword anywhere in `tokens`, descending into
    /// groups. Used for macro bodies and invocations, whose items are not
    /// parsed by syn.
    fn collect_fn_names(tokens: TokenStream, names: &mut BTreeSet<String>) {
        let mut after_fn = false;
        for tree in tokens {
            match tree {
                TokenTree::Group(group) => {
                    after_fn = false;
                    collect_fn_names(group.stream(), names);
                }
                TokenTree::Ident(ident) => {
                    if after_fn {
                        names.insert(ident.to_string());
                    }
                    after_fn = ident == "fn";
                }
                _ => after_fn = false,
            }
        }
    }

    fn last_segment(path: &syn::Path) -> String {
        path.segments
            .last()
            .map(|segment| segment.ident.to_string())
            .unwrap_or_default()
    }

    /// `fn` names inside the `macro_rules!` definitions named in `wanted`,
    /// from every file given.
    #[derive(Default)]
    struct FragmentScan {
        wanted: BTreeSet<String>,
        found_macros: BTreeSet<String>,
        names: BTreeSet<String>,
    }

    impl<'ast> Visit<'ast> for FragmentScan {
        fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
            if item.mac.path.is_ident("macro_rules")
                && let Some(name) = &item.ident
                && self.wanted.contains(&name.to_string())
            {
                self.found_macros.insert(name.to_string());
                collect_fn_names(item.mac.tokens.clone(), &mut self.names);
            }
        }
    }

    fn fragment_methods() -> BTreeSet<String> {
        let mut scan = FragmentScan {
            wanted: FRAGMENT_MACROS
                .iter()
                .map(|name| name.to_string())
                .collect(),
            ..FragmentScan::default()
        };
        for file in [I_ANALYZER_SOURCE, TREE_SITTER_ANALYZER_SOURCE] {
            scan.visit_file(&parse_source(file));
        }
        assert_eq!(
            scan.found_macros, scan.wanted,
            "fragment macro definitions not found; update FRAGMENT_MACROS"
        );
        scan.names
    }

    /// Methods of every `impl <Trait> for TreeSitterAnalyzer<A>` block
    /// (generic wrapper target; `TreeSitterAnalyzerCore` is ignored).
    #[derive(Default)]
    struct TsaImpls {
        methods: MethodSets,
    }

    impl<'ast> Visit<'ast> for TsaImpls {
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            let Some((_, trait_path, _)) = &item.trait_ else {
                return;
            };
            let trait_name = last_segment(trait_path);
            let syn::Type::Path(self_type) = &*item.self_ty else {
                return;
            };
            if !TRAITS.contains(&trait_name.as_str())
                || last_segment(&self_type.path) != "TreeSitterAnalyzer"
            {
                return;
            }
            let names = self.methods.entry(trait_name).or_default();
            for impl_item in &item.items {
                match impl_item {
                    syn::ImplItem::Fn(method) => {
                        names.insert(method.sig.ident.to_string());
                    }
                    // Macro-emitted methods: their `fn` items are in the
                    // invocation tokens. No impl uses this today.
                    syn::ImplItem::Macro(invocation) => {
                        collect_fn_names(invocation.mac.tokens.clone(), names)
                    }
                    _ => {}
                }
            }
        }
    }

    fn tsa_methods() -> MethodSets {
        let mut scan = TsaImpls::default();
        scan.visit_file(&parse_source(TREE_SITTER_ANALYZER_SOURCE));
        for name in TRAITS {
            assert!(
                scan.methods.get(*name).is_some_and(|set| !set.is_empty()),
                "no `impl {name} for TreeSitterAnalyzer<A>` found: {:?}",
                scan.methods
            );
        }
        scan.methods
    }

    /// The (trait, method) arms of `__forward_tree_sitter_wrapper_method!`
    /// and the per-trait name lists of every probe invocation in this file.
    #[derive(Default)]
    struct WrapperForwardFile {
        table: Vec<(String, String)>,
        probe: Vec<(String, String)>,
    }

    impl<'ast> Visit<'ast> for WrapperForwardFile {
        fn visit_item_macro(&mut self, item: &'ast syn::ItemMacro) {
            if item.mac.path.is_ident("macro_rules")
                && item
                    .ident
                    .as_ref()
                    .is_some_and(|name| name == "__forward_tree_sitter_wrapper_method")
            {
                self.table = table_arms(item.mac.tokens.clone());
            }
        }

        fn visit_impl_item_macro(&mut self, item: &'ast syn::ImplItemMacro) {
            if last_segment(&item.mac.path) != "forward_tree_sitter_wrapper" {
                return;
            }
            let mut trees = item.mac.tokens.clone().into_iter();
            let Some(TokenTree::Ident(trait_name)) = trees.next() else {
                panic!("probe invocation must start with a trait name");
            };
            let Some(TokenTree::Group(list)) = trees.next() else {
                panic!("probe invocation must have a braced method list");
            };
            for tree in list.stream() {
                if let TokenTree::Ident(method) = tree {
                    self.probe
                        .push((trait_name.to_string(), method.to_string()));
                }
            }
        }
    }

    /// `(Trait method) => { ... };` arms; the trailing fallback arm, whose
    /// matcher uses `$` variables, is skipped.
    fn table_arms(tokens: TokenStream) -> Vec<(String, String)> {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        let mut arms = Vec::new();
        let mut index = 0;
        while index < trees.len() {
            let TokenTree::Group(matcher) = &trees[index] else {
                panic!(
                    "expected a macro arm matcher at token {index}: {:?}",
                    trees[index]
                );
            };
            // matcher, `=`, `>`, body, optional `;`
            assert!(
                matches!(&trees[index + 1], TokenTree::Punct(punct) if punct.as_char() == '=')
                    && matches!(&trees[index + 2], TokenTree::Punct(punct) if punct.as_char() == '>')
                    && matches!(&trees[index + 3], TokenTree::Group(_)),
                "malformed macro arm at token {index}"
            );
            index += 4;
            if matches!(trees.get(index), Some(TokenTree::Punct(punct)) if punct.as_char() == ';') {
                index += 1;
            }
            let parts: Vec<TokenTree> = matcher.stream().into_iter().collect();
            if parts.iter().any(|part| matches!(part, TokenTree::Punct(_))) {
                continue;
            }
            let [TokenTree::Ident(trait_name), TokenTree::Ident(method)] = parts.as_slice() else {
                panic!(
                    "table arm matcher must be `Trait method`: {:?}",
                    matcher.stream()
                );
            };
            arms.push((trait_name.to_string(), method.to_string()));
        }
        arms
    }

    fn wrapper_forward_file() -> WrapperForwardFile {
        let mut scan = WrapperForwardFile::default();
        scan.visit_file(&parse_source(WRAPPER_FORWARD_SOURCE));
        scan
    }

    fn group_by_trait(pairs: &[(String, String)]) -> MethodSets {
        let mut sets = MethodSets::new();
        for (trait_name, method) in pairs {
            sets.entry(trait_name.clone())
                .or_default()
                .insert(method.clone());
        }
        sets
    }

    fn sorted_duplicates(pairs: &[(String, String)]) -> Vec<(String, String)> {
        let mut seen = BTreeSet::new();
        let mut duplicates = BTreeSet::new();
        for pair in pairs {
            if !seen.insert(pair.clone()) {
                duplicates.insert(pair.clone());
            }
        }
        duplicates.into_iter().collect()
    }

    #[test]
    fn table_covers_every_tree_sitter_analyzer_trait_method() {
        let file = wrapper_forward_file();
        assert!(
            !file.table.is_empty(),
            "no table arms parsed from wrapper_forward.rs"
        );
        assert_eq!(
            sorted_duplicates(&file.table),
            Vec::<(String, String)>::new(),
            "duplicate table arms"
        );
        let table = group_by_trait(&file.table);
        let tsa = tsa_methods();
        let fragments = fragment_methods();

        let not_tabled_pairs: Vec<(String, String)> = NOT_TABLED
            .iter()
            .map(|(trait_name, method, _)| (trait_name.to_string(), method.to_string()))
            .collect();
        assert_eq!(
            sorted_duplicates(&not_tabled_pairs),
            Vec::<(String, String)>::new(),
            "duplicate NOT_TABLED entries"
        );
        let not_tabled = group_by_trait(&not_tabled_pairs);

        let empty = BTreeSet::new();
        let mut uncovered = Vec::new();
        let mut stale = Vec::new();
        for trait_name in TRAITS {
            let tabled = table.get(*trait_name).unwrap_or(&empty);
            let excused = not_tabled.get(*trait_name).unwrap_or(&empty);
            let forwarded_by_fragment = if *trait_name == "IAnalyzer" {
                &fragments
            } else {
                &empty
            };
            for method in &tsa[*trait_name] {
                if !tabled.contains(method)
                    && !forwarded_by_fragment.contains(method)
                    && !excused.contains(method)
                {
                    uncovered.push((trait_name.to_string(), method.clone()));
                }
            }
            for method in excused {
                if !tsa[*trait_name].contains(method)
                    || tabled.contains(method)
                    || forwarded_by_fragment.contains(method)
                {
                    stale.push((trait_name.to_string(), method.clone()));
                }
            }
        }
        assert!(
            uncovered.is_empty(),
            "TreeSitterAnalyzer trait methods neither tabled, forwarded by a fragment macro, \
             nor listed in NOT_TABLED: {uncovered:?}"
        );
        assert!(
            stale.is_empty(),
            "stale NOT_TABLED entries (absent from the TreeSitterAnalyzer impl, now tabled, or \
             now forwarded by a fragment macro): {stale:?}"
        );
    }

    #[test]
    fn probe_lists_exactly_the_table_arms() {
        let file = wrapper_forward_file();
        assert_eq!(
            sorted_duplicates(&file.probe),
            Vec::<(String, String)>::new(),
            "duplicate probe entries"
        );
        let table = group_by_trait(&file.table);
        let probe = group_by_trait(&file.probe);
        assert_eq!(
            probe, table,
            "the compile probe must invoke forward_tree_sitter_wrapper! with every table arm"
        );
    }
}
