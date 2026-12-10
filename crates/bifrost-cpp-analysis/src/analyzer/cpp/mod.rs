pub(crate) use crate::analyzer::cpp::adapter::CppAdapter;
use crate::analyzer::cpp::clones::build_clone_candidate_data;
pub(crate) use crate::analyzer::cpp::identity::cpp_callable_definitions_share_identity_evidence;
pub(crate) use crate::analyzer::cpp::identity::cpp_callable_definitions_share_identity_evidence_with_visibility;
pub(crate) use crate::analyzer::cpp::identity::cpp_header_body_files_are_related;
pub(crate) use crate::analyzer::cpp::imports::HeaderLanguageAttribution;
use crate::analyzer::cpp::imports::TransitiveReverseTuIndex;
pub use crate::analyzer::cpp::native_obligation::CppNativeObligationProof;
pub use crate::analyzer::cpp::native_obligation::cpp_native_result_obligation;
use crate::analyzer::cpp::source_storage::CanonicalCppSourceFacts;
use crate::analyzer::usages::cpp_graph::CppDeadCodeBulkEligibility;
use crate::analyzer::usages::cpp_graph::CppUsageGraphStrategy;
use crate::analyzer::usages::cpp_graph::build_cpp_usage_edge_weights;
use crate::analyzer::usages::cpp_graph::build_cpp_usage_edges;
use crate::analyzer::usages::cpp_graph::build_rooted_cpp_usage_edges;
use crate::analyzer::usages::cpp_graph::dead_code_bulk_eligibility;
use crate::analyzer::usages::get_definition::cpp::resolve_cpp_bounded;
use crate::analyzer::usages::get_type::resolve_cpp_type_bounded;
use brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::ForwardQueryProvider;
use brokk_bifrost_analysis::analyzer::assignment_facts::OverwrittenLocalCandidates;
use brokk_bifrost_analysis::analyzer::capture_query_reads;
use brokk_bifrost_analysis::analyzer::clone_detection::detect_structural_clone_smells_for_corpus;
use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::languages::BoundedReceiverQuery;
use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkEdges;
use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkPreflight;
use brokk_bifrost_analysis::analyzer::languages::DeadCodeBulkProof;
use brokk_bifrost_analysis::analyzer::languages::DeadCodeRouting;
use brokk_bifrost_analysis::analyzer::languages::DeadCodeSupport;
use brokk_bifrost_analysis::analyzer::languages::EdgePassId;
use brokk_bifrost_analysis::analyzer::languages::EdgeSiteScanCtx;
use brokk_bifrost_analysis::analyzer::languages::EdgeWeightScanCtx;
use brokk_bifrost_analysis::analyzer::languages::LanguageEdgePass;
use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeSites;
use brokk_bifrost_analysis::analyzer::languages::LanguageEdgeWeights;
use brokk_bifrost_analysis::analyzer::languages::LanguageSupport;
use brokk_bifrost_analysis::analyzer::languages::StructuralReceiverResolver;
use brokk_bifrost_analysis::analyzer::languages::analyzable_file_count;
use brokk_bifrost_analysis::analyzer::languages::fqn_bulk_nodes;
use brokk_bifrost_analysis::analyzer::languages::overloaded_function_fqns;
use brokk_bifrost_analysis::analyzer::languages::ready_preflight;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::read_ledger::{FactSubject, ReadKey, WorkspaceFactFamily};
use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
use brokk_bifrost_analysis::analyzer::structural::identity::wrapper_content;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BulkFileStateSource;
use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer;
use brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupOutcome;
use brokk_bifrost_analysis::analyzer::usages::get_type::TypeLookupOutcome;
use brokk_bifrost_analysis::analyzer::usages::workspace_graph::UsageEcosystem;
use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
use brokk_bifrost_analysis::analyzer::workspace_authority::{
    AuthorityInputs, CaptureScopedMemo, WorkspaceAuthorityMemo, memo_attribution,
    workspace_authority_file_input,
};
use brokk_bifrost_core::analyzer::capabilities::ImportAnalysisProvider;
use brokk_bifrost_core::analyzer::capabilities::TestDetectionProvider;
use brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider;
use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::common::language_for_file as file_language;
use brokk_bifrost_core::analyzer::config::AnalyzerConfig;
use brokk_bifrost_core::analyzer::memo_attribution::ReadChannels;
use brokk_bifrost_core::analyzer::model::CloneSmell;
use brokk_bifrost_core::analyzer::model::CloneSmellWeights;
use brokk_bifrost_core::analyzer::model::CodeUnit;
use brokk_bifrost_core::analyzer::model::CppFieldLinkage;
use brokk_bifrost_core::analyzer::model::ImportInfo;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_core::analyzer::model::Range;
use brokk_bifrost_core::analyzer::model::SignatureMetadata;
use brokk_bifrost_core::analyzer::model::TestAssertionSmell;
use brokk_bifrost_core::analyzer::model::TestAssertionWeights;
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows;
use brokk_bifrost_core::analyzer::query_token::QueryScope;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching;
use brokk_bifrost_core::analyzer::usages::resolution_session::BoundedResolution;
use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_cpp::adapter::parse_cpp_file_with_object_macro_fields;
use brokk_bifrost_cpp::clones::cpp_clone_parser;
use brokk_bifrost_cpp::compile_context::CppCompileContexts;
pub(crate) use brokk_bifrost_cpp::declarations::CppRecoveredExportClassIndex;
pub(crate) use brokk_bifrost_cpp::declarations::{
    ObjectMacroFieldEvent, collect_cpp_object_macro_field_events,
};
use brokk_bifrost_cpp::graph::CppWorkspaceSource;
use brokk_bifrost_cpp::graph::extractor::{
    build_source_using_index, cpp_member_is_spelled_at_references, cpp_syntax_may_spell_member,
};
use brokk_bifrost_cpp::graph::resolver::{
    CppClassDeclarationStrength, OrphanedNamespaceScopeIndex, SourceUsingIndex,
    is_declaration_name as cpp_is_declaration_name,
};
use brokk_bifrost_cpp::graph::syntax::ObjectMacroReplacement;
use brokk_bifrost_cpp::graph_support::CppSource;
use brokk_bifrost_cpp::identity::cpp_callable_unit_role;
pub(crate) use brokk_bifrost_cpp::identity::{CppCallableUnitRole, CppOccurrenceRole};
use brokk_bifrost_cpp::identity::{
    CppReconcileCandidates, CppReconcileGroupKey, CppReconciledDefinitionIndex, CppReconciledGroup,
    cpp_reconcile_candidates_from_units, cpp_reconcile_group, cpp_reconcile_group_key,
    cpp_reconcile_group_key_for_fq,
};
pub use brokk_bifrost_cpp::identity::{
    cpp_is_constructor_or_destructor_declarator_name, cpp_is_conversion_operator_target_type,
    cpp_is_recovered_macro_character_token_type,
};
use brokk_bifrost_cpp::imports::{IncludeTargetIndex, resolve_include_targets_with_index};
pub use brokk_bifrost_cpp::structural::{CppCallResultUseIndex, cpp_call_result_use};
use brokk_bifrost_cpp::test_detection::detect_cpp_test_assertion_smells;
use rayon::prelude::*;
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, OnceLock};
#[doc(hidden)]
pub mod adapter;
mod cache;
mod clones;

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageSupport for CppSupport {}

#[cfg(test)]
mod diagnostics;
pub mod expression_branch_facts;
pub(crate) mod external;
mod hierarchy;
#[doc(hidden)]
pub mod identity;
mod imports;
pub mod initializer_facts;
mod native_obligation;
mod projection;
pub mod provenance_facts;
pub mod range_facts;
mod semantic;
#[doc(hidden)]
pub mod source_storage;
mod structural;
#[cfg(test)]
mod tests;

type IncludeTargetSnapshot = (
    Arc<brokk_bifrost_core::retention_budget::Accounted<IncludeTargetIndex>>,
    Option<StableDigest>,
);
type ReverseIncludeIndex = HashMap<ProjectFile, Arc<HashSet<ProjectFile>>>;

type CallMacroHazards = HashMap<(usize, usize), bool>;

struct BudgetedFileRead<T> {
    value: Arc<brokk_bifrost_core::retention_budget::Accounted<T>>,
    reads: Arc<[ReadKey]>,
    channels: ReadChannels,
    incompleteness: Box<[brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete]>,
}

impl<T> BudgetedFileRead<T> {
    fn replay(
        &self,
        analyzer: &CppAnalyzer,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<T>> {
        brokk_bifrost_analysis::analyzer::replay_query_read_receipt(
            analyzer,
            self.reads.iter().cloned(),
            self.channels,
        );
        for reason in &self.incompleteness {
            analyzer.record_query_incomplete(reason.clone());
        }
        Arc::clone(&self.value)
    }

    fn allocated_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::retention_budget::SelfCharged;
        let mut bytes = usize::try_from(self.value.allocation_charge().bytes())
            .unwrap_or(usize::MAX)
            .saturating_add(allocation_size(
                self.reads
                    .len()
                    .saturating_mul(std::mem::size_of::<ReadKey>())
                    + 2 * std::mem::size_of::<usize>(),
            ))
            .saturating_add(allocation_size(self.incompleteness.len().saturating_mul(
                std::mem::size_of::<
                    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete,
                >(),
            )));
        for key in self.reads.iter() {
            bytes = bytes.saturating_add(
                brokk_bifrost_analysis::analyzer::common::allocated_read_key_bytes(key),
            );
        }
        for reason in &self.incompleteness {
            bytes = bytes.saturating_add(reason.allocated_payload_bytes());
        }
        bytes
    }
}
type CAssignmentCandidateKey = (
    brokk_bifrost_analysis::analyzer::semantic::SemanticArtifactMaterializationId,
    brokk_bifrost_analysis::analyzer::semantic::ProcedureId,
);

#[derive(Clone)]
struct MacroComposedField {
    unit: CodeUnit,
    owner: CodeUnit,
    ranges: Vec<Range>,
    source: Arc<brokk_bifrost_cpp::source_facts::CppFileSourceFacts>,
}

struct ReconciledDefinitionView {
    _group: Arc<brokk_bifrost_core::retention_budget::Accounted<CppReconciledGroup>>,
    index: Arc<CppReconciledDefinitionIndex>,
}

impl std::ops::Deref for ReconciledDefinitionView {
    type Target = CppReconciledDefinitionIndex;
    fn deref(&self) -> &Self::Target {
        &self.index
    }
}

#[derive(Clone)]
pub struct CppAnalyzer {
    inner: TreeSitterAnalyzer<CppAdapter>,
    memo_budget: u64,
    canonical_source_facts: source_storage::CanonicalCppSourceCache,
    imported_code_units: brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache<
        ProjectFile,
        HashSet<CodeUnit>,
    >,
    /// Owner-specific fields materialized from object-like macros in the
    /// owner's include closure. This remains an analyzer overlay because the
    /// donor macro and consuming aggregate live in different parsed blobs.
    macro_composed_fields_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        BudgetedFileRead<Vec<MacroComposedField>>,
    >,
    /// Structured facts shared by C++ semantic lowering and assignment
    /// candidates. The cache is per file and byte bounded so a policy query
    /// does not re-walk the translation unit for every procedure.
    file_facts_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        BudgetedFileRead<semantic::CppFileFacts>,
    >,
    /// Structured call-resolution macro hazards, computed once over a
    /// translation unit and reused by every procedure candidate in it.
    call_macro_hazards_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        BudgetedFileRead<CallMacroHazards>,
    >,
    /// Query-lifetime statement rows are retained per file so a policy with
    /// several structural seeds parses each translation unit only once. The
    /// weighted cap keeps this file-derived cache bounded by the analyzer
    /// memo budget.
    statement_facts_by_file: brokk_bifrost_core::retention_budget::BudgetRegion<
        brokk_bifrost_analysis::analyzer::common::BudgetedKey<ProjectFile>,
        brokk_bifrost_core::retention_budget::SharedAllocation<
            brokk_bifrost_core::analyzer::statement_facts::StatementFactRows,
        >,
    >,
    /// C assignment syntax candidates are requested by more than one
    /// relation binding. Retain one completed answer per immutable procedure
    /// artifact so the prepared tree and semantic joins are not repeated.
    c_assignment_candidates_by_procedure:
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            CAssignmentCandidateKey,
            BudgetedFileRead<expression_branch_facts::CAssignmentCandidates>,
        >,
    cpp_overwritten_candidates_by_procedure: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            CAssignmentCandidateKey,
            OverwrittenLocalCandidates,
        >,
    >,
    referencing_files: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            ProjectFile,
            HashSet<ProjectFile>,
        >,
    >,
    direct_ancestors: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        CodeUnit,
        BudgetedFileRead<Vec<CodeUnit>>,
    >,
    visible_type_units_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        BudgetedFileRead<Vec<CodeUnit>>,
    >,
    /// The per-file structured using index behind
    /// [`CppSource::source_using_index`]. Memoized here rather than on
    /// `VisibilityIndex` because a fresh visibility index is built per usage
    /// query, and rebuilding this index per query re-walked a 9.5 MB
    /// amalgamation's AST once per candidate (issue #1927).
    source_using_index_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        BudgetedFileRead<SourceUsingIndex>,
    >,
    /// The immutable analyzer generation and reference root determine the
    /// language and source-only guard proof without evaluating that proof
    /// before a cache lookup.
    unconditional_include_reachability: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            (ProjectFile, ProjectFile, ProjectFile),
            bool,
        >,
    >,
    /// The declaration-strength answer behind
    /// [`CppSource::cached_class_declaration_strength`]. Memoized here rather
    /// than per query for the same reason as `source_using_index_by_file`: the
    /// C++ inverse scan asks it once per declaration seed, and on a translation
    /// unit the parser could not fully recover each ask re-derives the
    /// export-macro recovery shapes from the file's `ERROR` subtrees (#1496).
    class_declaration_strength: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            CodeUnit,
            CppClassDeclarationStrength,
        >,
    >,
    /// The per-file embedded export-macro class recovery behind
    /// [`CppSource::recovered_export_class_index`], memoized here for the same
    /// reason as `source_using_index_by_file` (#1496).
    recovered_export_class_index_by_file:
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            ProjectFile,
            BudgetedFileRead<CppRecoveredExportClassIndex>,
        >,
    /// The per-file namespaces parse recovery dropped, behind
    /// [`CppSource::orphaned_namespace_scopes`]. Both lookup directions derive
    /// every lexical scope in a file through it, so it is memoized here for
    /// the same reason as `source_using_index_by_file` (#1537).
    orphaned_namespace_scopes_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        BudgetedFileRead<OrphanedNamespaceScopeIndex>,
    >,
    /// The C reading of a header blob, when the store holds one (#1970). See
    /// [`projection::CppCReading`]. `None` is a real, memoized answer: it says
    /// the two readings of that blob agree, so every question about the C view
    /// is answered from the file's own row-set.
    c_readings_by_file: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            ProjectFile,
            Option<Arc<brokk_bifrost_core::retention_budget::Accounted<projection::CppCReading>>>,
        >,
    >,
    /// The per-file answer behind [`Self::header_language_attribution`].
    ///
    /// The attribution reads only the compile database and the transitive
    /// reverse translation-unit index, both of which live for this analyzer,
    /// so the answer is a per-file constant here. It is memoized because the
    /// C++ inverse scan asks it through `reference_uses_c_semantics` once per
    /// visited AST node, and each ask normalized the path of the file and of
    /// every translation unit reaching it: 9.6 percent of the BehaviorTree
    /// `integer_sequence` query was this one per-file question (#1496).
    header_language_attribution_by_file: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            ProjectFile,
            HeaderLanguageAttribution,
        >,
    >,
    /// The object-like field-list macro events of one file, in source order.
    ///
    /// [`Self::build_macro_composed_fields`] collects these for every file in
    /// an owner's include closure, so before this memo the same header's AST
    /// was walked, and each of its macro replacements re-parsed, once per
    /// owner whose closure reached it: 11.6 percent of the BehaviorTree
    /// `integer_sequence` query, for 161 distinct files (#1496).
    object_macro_field_events_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
        ProjectFile,
        BudgetedFileRead<Vec<ObjectMacroFieldEvent>>,
    >,
    /// Every callable declaration sharing one member identifier, bucketed by
    /// owner terminal. The identifier-index store read and the bucketing pass
    /// that produce it are what #1908 stopped repeating per queried fq name.
    reconcile_candidates_by_identifier: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            String,
            CppReconcileCandidates,
        >,
    >,
    /// #1134 resolution-time identity-reconciliation overlay. Maps the canonical
    /// `fq_name` a header declaration carries to the provisional out-of-line
    /// member definition `CodeUnit`s whose per-file identity extraction could not
    /// reconcile with it (the file-scope-under-using-directive shape and the
    /// template-specialization twin), keyed on the include-visible class table.
    ///
    /// Keyed by [`CppReconcileGroupKey`] -- the member identifier and the owner
    /// terminal -- not by the queried fq name. Reconciliation is a function of
    /// exactly that pair, so the old per-fq key never hit for a bare identifier
    /// whose namesakes have distinct owners: 1,277 distinct keys, 1,277
    /// identical rebuilds (#1908). See `reconciled_definitions`.
    reconciled_definitions_by_group: WorkspaceAuthorityMemo<
        brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            CppReconcileGroupKey,
            CppReconciledGroup,
        >,
    >,
    include_target_index: Arc<
        WorkspaceAuthorityMemo<
            brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<
                brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<
                    IncludeTargetSnapshot,
                >,
            >,
        >,
    >,
    reverse_include_index: WorkspaceAuthorityMemo<
        Arc<brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<ReverseIncludeIndex>>,
    >,
    /// The transitive answer over [`Self::reverse_include_index`]: for a
    /// header, every workspace translation unit (`.c`/`.cc`/`.cpp`/`.cxx`)
    /// whose include closure reaches it. Built once over the whole include
    /// graph (`imports::build_transitive_reverse_tu_index`), not per-header
    /// BFS, so this memo holds the whole relation exactly like
    /// `reverse_include_index` does -- as bitsets over the graph's SCC
    /// condensation, which is what took envoy's build from 1,362 s to seconds
    /// (#2899). Backs [`Self::header_language_attribution`].
    transitive_reverse_tu_index: WorkspaceAuthorityMemo<
        Arc<brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<TransitiveReverseTuIndex>>,
    >,
    /// Byte-bounded outcomes and read receipts, separated by test-filter
    /// variant (#1748). Cold builds do not wait behind another query's deadline.
    direct_descendant_index: WorkspaceAuthorityMemo<
        Arc<brokk_bifrost_analysis::analyzer::common::ReplayableDescendantMemo>,
    >,
    pinned_compile_probe: std::sync::OnceLock<
        brokk_bifrost_analysis::analyzer::workspace_authority::PinnedInputProbe,
    >,
    #[cfg(test)]
    pinned_probe_count: Arc<std::sync::atomic::AtomicUsize>,
    compile_contexts: WorkspaceAuthorityMemo<
        Arc<brokk_bifrost_analysis::analyzer::common::BudgetedArcCell<CppCompileContexts>>,
    >,
    external_header_closures: WorkspaceAuthorityMemo<
        brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache<
            brokk_bifrost_analysis::analyzer::common::BudgetedKey<ProjectFile>,
            brokk_bifrost_core::retention_budget::SharedAllocation<
                brokk_bifrost_core::retention_budget::Accounted<external::ReachedExternalHeaders>,
            >,
        >,
    >,
    #[cfg(any(test, feature = "test-support"))]
    authoritative_visibility_build_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    type_alias_classification_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    target_spec_scan_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    cpp_parent_resolution_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    visible_type_units_build_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    source_using_index_build_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    using_guard_context_inspection_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    macro_composed_fields_build_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(any(test, feature = "test-support"))]
    cpp_class_strength_parse_count: Arc<std::sync::atomic::AtomicUsize>,
    /// Identifier-index scans issued for reconciliation. One per member
    /// identifier after #1908; one per queried fq name before it.
    #[cfg(any(test, feature = "test-support"))]
    reconcile_candidate_scan_count: Arc<std::sync::atomic::AtomicUsize>,
    /// Candidates one reconcile group examined. The unit the #1908 trace
    /// counted 11.0M of.
    #[cfg(any(test, feature = "test-support"))]
    reconcile_candidate_evaluation_count: Arc<std::sync::atomic::AtomicUsize>,
    /// Raw signature-fact reads performed by the reconciliation builder. This
    /// is distinct from the public overlay-aware metadata surface so cache
    /// initialization cannot recursively request itself.
    #[cfg(any(test, feature = "test-support"))]
    reconcile_stored_signature_metadata_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    external_header_closure_build_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    external_header_parse_count: Arc<std::sync::atomic::AtomicUsize>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExternalHeaderClosureWorkCounts {
    pub builds: usize,
    pub external_header_parses: usize,
}

impl ForwardQueryProvider for CppAnalyzer {
    fn normalize_rendered_name(&self, fqn: &str) -> String {
        self.inner.normalize_rendered_name(fqn)
    }

    fn forward_rendered_name(
        &self,
        rendered: &str,
    ) -> Option<brokk_bifrost_core::analyzer::RelationalName> {
        let name = brokk_bifrost_cpp::declarations::cpp_rendered_name_fq(rendered);
        (!name.is_empty()).then(|| brokk_bifrost_core::analyzer::RelationalName::stable(name))
    }

    fn forward_source_spelling_names(
        &self,
        rendered: &str,
    ) -> Vec<brokk_bifrost_core::analyzer::fq_name::FqName> {
        brokk_bifrost_cpp::declarations::cpp_colon_source_aliases(rendered)
    }

    fn forward_definition_fqn(&self, fqn: &str) -> Vec<CodeUnit> {
        self.relational_definitions_for_rendered_name(fqn)
    }

    fn forward_relational_name(
        &self,
        unit: &CodeUnit,
    ) -> brokk_bifrost_core::analyzer::RelationalName {
        self.inner.relational_name_for_unit(unit)
    }

    fn forward_definition_candidate_identifiers(&self, rendered: &str) -> Vec<String> {
        self.inner.definition_candidate_identifiers(rendered)
    }

    fn forward_definition_sources_may_exist(&self) -> bool {
        self.inner.definition_sources_may_exist()
    }

    fn forward_package_exists(&self, package: &str) -> bool {
        self.inner.forward_package_exists(package)
    }

    fn forward_fqn_prefix_exists(&self, prefix: &str) -> bool {
        self.inner.forward_fqn_prefix_exists(prefix)
    }
}

impl CppAnalyzer {
    pub(crate) fn retention_budget(
        &self,
    ) -> &brokk_bifrost_core::retention_budget::RetentionBudget {
        self.inner.analyzer_store().retention_budget()
    }
    #[doc(hidden)]
    pub fn inner(&self) -> &TreeSitterAnalyzer<CppAdapter> {
        &self.inner
    }

    pub fn read_capability(&self) -> brokk_bifrost_core::analyzer::project_reads::ReadCapability {
        self.inner.read_capability()
    }

    pub(crate) fn update_all_with_progress(
        &self,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Self {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            self.with_updated_inner(self.inner.update_all_with_progress(progress))
        })
    }

    fn cached_budgeted_read<K, T>(
        &self,
        cache: &brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache<
            K,
            BudgetedFileRead<T>,
        >,
        key: &K,
        read: impl FnOnce() -> T,
        weigh: impl FnOnce(&T) -> usize,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<T>>
    where
        K: Eq + std::hash::Hash + Clone + Send + Sync + 'static,
        T: Default + Send + Sync + 'static,
    {
        use brokk_bifrost_core::retention_budget::{Accounted, SelfCharged};
        if let Some(hit) = cache.get(key) {
            return hit.replay(self);
        }
        let filled =
            brokk_bifrost_analysis::analyzer::common::replayable_query_cache_fill(self, || {
                let scope = AnalyzerQueryScope::capturing_read_incompleteness(self);
                let (value, reads) = capture_query_reads(self, read);
                let bytes = brokk_bifrost_core::allocation_size::allocation_size(
                    std::mem::size_of::<Accounted<T>>() + 2 * std::mem::size_of::<usize>(),
                )
                .saturating_add(weigh(&value));
                BudgetedFileRead {
                    value: Arc::new(Accounted::charged_with_bytes(
                        self.retention_budget(),
                        value,
                        bytes,
                    )),
                    reads: reads.keys().into(),
                    channels: reads.channels(),
                    incompleteness: scope.captured_read_incompleteness().into_boxed_slice(),
                }
            });
        match filled {
            Ok(entry) => {
                if entry.value.allocation_charge().is_charged() {
                    cache.insert(key.clone(), entry).replay(self)
                } else {
                    entry.replay(self)
                }
            }
            Err(entry) => {
                if let Some(reason) = entry
                    .incompleteness
                    .iter()
                    .find(|reason| reason.is_execution_dependent())
                {
                    self.record_query_incomplete(reason.clone());
                    Arc::new(Accounted::charged_with_bytes(
                        self.retention_budget(),
                        T::default(),
                        std::mem::size_of::<Accounted<T>>().saturating_add(128),
                    ))
                } else {
                    entry.replay(self)
                }
            }
        }
    }

    fn macro_composed_fields(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<MacroComposedField>>> {
        self.cached_budgeted_read(
            &self.macro_composed_fields_by_file,
            file,
            || self.build_macro_composed_fields(file),
            cache::macro_composed_fields_bytes,
        )
    }

    pub(crate) fn file_facts_for(
        &self,
        file: &ProjectFile,
        source: &str,
        root: tree_sitter::Node<'_>,
        is_c_source: bool,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<semantic::CppFileFacts>> {
        self.cached_budgeted_read(
            &self.file_facts_by_file,
            file,
            || semantic::CppFileFacts::build(source, root, is_c_source),
            semantic::CppFileFacts::estimated_retained_bytes,
        )
    }

    pub(crate) fn c_assignment_candidates_for(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Arc<
        brokk_bifrost_core::retention_budget::Accounted<
            expression_branch_facts::CAssignmentCandidates,
        >,
    > {
        let key = (procedure.artifact().materialization_id(), procedure.id());
        self.cached_budgeted_read(&self.c_assignment_candidates_by_procedure, &key, || {
            let value = expression_branch_facts::build_c_assignment_candidates(
                workspace,
                procedure,
                cancellation,
            );
            // The candidates carry their verdict by their stop reason. The fill
            // runs inside the cache's capture, so the verdict joins it beside
            // the ambient mark.
            if !brokk_bifrost_analysis::analyzer::reuse_verdict::CarriesReuseVerdict::reuse_verdict(
                &value,
            )
            .is_content()
            {
                brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(self);
            }
            value
        }, |value| brokk_bifrost_core::allocation_size::allocation_size(value.rows.capacity().saturating_mul(std::mem::size_of::<expression_branch_facts::CAssignmentCandidate>())))
    }

    pub(crate) fn cpp_overwritten_candidates_for(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<OverwrittenLocalCandidates>> {
        let key = (procedure.artifact().materialization_id(), procedure.id());
        self.cpp_overwritten_candidates_by_procedure.read(
            &memo_attribution(self),
            |memo| {
                if let Some(value) = memo.get(&key) { return value; }
                let result = brokk_bifrost_analysis::analyzer::common::complete_query_cache_fill(
                    self,
                    || {
                        let scope = AnalyzerQueryScope::new(self);
                        let value =
                            expression_branch_facts::build_cpp_overwritten_local_candidates(
                                workspace,
                                procedure,
                                cancellation,
                            );
                        // The candidates carry their verdict by their
                        // stop reason. The fill runs inside the cache's
                        // capture, so the verdict joins it beside the
                        // ambient mark.
                        if !expression_branch_facts::candidate_reason_reuse_verdict(value.reason)
                            .is_content()
                        {
                            brokk_bifrost_analysis::analyzer::i_analyzer::join_execution_dependence(
                                self,
                            );
                        }
                        scope.read_completion().map(|()| value)
                    },
                );
                let (value, retain) = match result {
                    Ok(Ok(value)) => (value, true),
                    Err(Ok(value)) => (value, false),
                    Ok(Err(reason)) | Err(Err(reason)) => {
                        self.record_query_incomplete(reason);
                        (OverwrittenLocalCandidates { rows: Vec::new(), complete: false, reason: Some(brokk_bifrost_analysis::analyzer::read_ledger::reason::QUERY_INCOMPLETE) }, false)
                    }
                };
                if retain { memo.insert(key, value) } else {
                    let bytes = cache::overwritten_candidates_bytes(&value).saturating_add(128);
                    Arc::new(brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(memo.budget(), value, bytes))
                }
            },
            |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn call_macro_hazards_for(
        &self,
        file: &ProjectFile,
        source: &str,
        root: tree_sitter::Node<'_>,
        is_c_source: bool,
        function_like_macros: &HashSet<Box<str>>,
        artifact: &brokk_bifrost_analysis::analyzer::semantic::SemanticArtifact,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<CallMacroHazards>> {
        self.cached_budgeted_read(
            &self.call_macro_hazards_by_file,
            file,
            || {
                expression_branch_facts::build_file_call_macro_hazards(
                    self,
                    source,
                    root,
                    is_c_source,
                    function_like_macros,
                    artifact,
                    cancellation,
                )
            },
            |value| {
                brokk_bifrost_core::allocation_size::allocation_size(
                    value
                        .capacity()
                        .saturating_mul(2 * std::mem::size_of::<((usize, usize), bool)>() + 1),
                )
            },
        )
    }

    pub(crate) fn statement_facts_for(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> Arc<brokk_bifrost_core::analyzer::statement_facts::StatementFactRows> {
        use brokk_bifrost_analysis::analyzer::common::BudgetedKey;
        use brokk_bifrost_core::retention_budget::SharedAllocation;
        let lookup = BudgetedKey::lookup(file.clone());
        if let Some(hit) = self
            .statement_facts_by_file
            .get(&lookup)
            .or_else(|| self.statement_facts_by_file.revive(&lookup))
        {
            return Arc::clone(hit.arc());
        }
        let result =
            brokk_bifrost_analysis::analyzer::common::replayable_query_cache_fill(self, || {
                Arc::new(brokk_bifrost_cpp::source_facts::parse_statement_fact_rows(
                    source,
                ))
            });
        match result {
            Ok(value) => {
                if value.charge_to_budget(self.retention_budget()) {
                    let key = BudgetedKey::new(
                        file.clone(),
                        file.allocated_heap_bytes().saturating_add(128),
                    );
                    drop(
                        self.statement_facts_by_file
                            .insert_shared(key, SharedAllocation::new(Arc::clone(&value))),
                    );
                }
                value
            }
            Err(value) => value,
        }
    }

    /// Return the exact scalar types the C/C++ producer can prove for one
    /// procedure. File-wide typedef facts are read from the same bounded cache
    /// used by semantic lowering and assignment candidates.
    pub fn declared_scalar_types(
        &self,
        file: &ProjectFile,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Vec<(
        brokk_bifrost_analysis::analyzer::semantic::ValueId,
        brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType,
    )> {
        let is_c_source = file
            .rel_path()
            .extension()
            .and_then(|extension| extension.to_str())
            == Some("c");
        let facts = self.file_facts_for(
            file,
            prepared.source(),
            prepared.tree().root_node(),
            is_c_source,
        );
        semantic::cpp_declared_scalar_types(procedure, prepared, &facts.scalar_types)
    }

    fn all_macro_composed_fields(&self) -> Vec<MacroComposedField> {
        self.with_cpp_import_walk(None, || {
            self.inner
                .get_analyzed_files()
                .into_iter()
                .flat_map(|file| (**self.macro_composed_fields(&file)).clone().into_iter())
                .collect()
        })
    }

    fn extend_with_macro_composed_fields(
        &self,
        units: &mut BTreeSet<CodeUnit>,
        mut matches: impl FnMut(&CodeUnit) -> bool,
    ) {
        units.extend(
            self.all_macro_composed_fields()
                .into_iter()
                .filter(|field| matches(&field.unit))
                .map(|field| field.unit),
        );
    }

    fn all_macro_composed_fields_while(
        &self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<Vec<MacroComposedField>> {
        self.with_cpp_import_walk(Some(cancellation), || {
            let mut fields = Vec::new();
            for file in self.inner.get_analyzed_files() {
                if cancellation.is_cancelled() {
                    return None;
                }
                fields.extend(self.macro_composed_fields(&file).iter().cloned());
            }
            Some(fields)
        })
    }

    fn macro_composed_fields_for_owner_name(
        &self,
        owner_name: brokk_bifrost_core::analyzer::RelationalName,
        owner_query: brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<
        Vec<MacroComposedField>,
        brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome,
    > {
        let owner_request = brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionRequest {
            ordinal: 0,
            language_scope: brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Language(Language::Cpp),
            name: owner_name,
            query: owner_query,
        };
        let mut results = match brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionLookup::batch(
            &self.inner,
            &[owner_request],
            cancellation,
        ) {
            brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Complete(results) => results,
            outcome => return Err(outcome),
        };
        let result = results
            .pop()
            .expect("one owner definition request returns one result");
        let brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue::Definitions(
            owners,
        ) = result.value
        else {
            panic!("an owner definition request returned the wrong relational value shape");
        };
        let mut owner_files = owners
            .into_iter()
            .filter(|owner| owner.is_class())
            .map(|owner| owner.source().clone())
            .collect::<Vec<_>>();
        owner_files.sort();
        owner_files.dedup();

        self.with_cpp_import_walk(Some(cancellation), || {
        let mut fields = Vec::new();
        for file in owner_files {
            if cancellation.is_cancelled() {
                return Err(brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled);
            }
            fields.extend(self.macro_composed_fields(&file).iter().cloned());
        }
        Ok(fields)
        })
    }

    /// The object-like field-list macro events `file` declares, in source
    /// order.
    ///
    /// Macro events need only the exact source and AST. Indexed syntax also
    /// hydrates every declaration in this include closure, undoing the
    /// visibility resolver's target-directed declaration reads, so the read
    /// stays on `prepared_syntax_limited`. A file whose source cannot be
    /// prepared returns an empty compatibility value with a query-incomplete
    /// reason; cached readers must retain that incompleteness.
    fn object_macro_field_events(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<ObjectMacroFieldEvent>>> {
        self.cached_budgeted_read(
            &self.object_macro_field_events_by_file,
            file,
            || {
                let (prepared, cause) =
                    brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause(
                        self,
                        || {
                            match self.inner.prepared_syntax_limited(token, file, usize::MAX) {
                                Ok(prepared) => prepared,
                                Err(brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedStop::Exceeded(_)) => {
                                    unreachable!("an unbounded syntax read cannot exceed its source limit")
                                }
                                Err(brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::PreparedSyntaxLimitedStop::Stopped(_)) => None,
                            }
                        },
                    );
                let Some((_, prepared)) = prepared else {
                    self.record_query_incomplete(match cause {
                    Some(cause) => {
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CppSourceUnavailable, cause),
                            scope:
                                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                        }
                    }
                    None => {
                        brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                            file.clone(),
                        )
                    }
                });
                    return Vec::new();
                };
                collect_cpp_object_macro_field_events(
                    prepared.tree().root_node(),
                    prepared.source(),
                )
            },
            cache::object_macro_field_events_bytes,
        )
    }

    fn macro_composed_field_owner_name(
        request: &brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionRequest,
    ) -> Option<brokk_bifrost_core::analyzer::RelationalName> {
        let owner_name = match &request.query {
            brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::ExactName
            | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::NormalizedName => request.name.parent(),
            brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::StructuralChildren
            | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::StructuralMembers { .. }
            | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::VisibleMembers { .. } => {
                Some(request.name.clone())
            }
            _ => None,
        }?;
        (!owner_name.full_name().is_empty()).then_some(owner_name)
    }

    fn macro_field_dependency_files(&self, owner_file: &ProjectFile) -> Option<Vec<ProjectFile>> {
        let scope = AnalyzerQueryScope::new(self);
        let source = brokk_bifrost_cpp::graph::CppGraphSource::from_source(self, scope.token());
        let mut files = HashSet::default();
        let cancellation = self.inner.active_query_cancellation();
        brokk_bifrost_cpp::graph::resolver::collect_include_closure(
            &source,
            &self.include_target_index(),
            owner_file,
            &mut files,
            cancellation.as_ref(),
        );
        if cancellation
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            return None;
        }
        let mut files = files.into_iter().collect::<Vec<_>>();
        files.sort();
        Some(files)
    }

    fn build_macro_composed_fields(&self, owner_file: &ProjectFile) -> Vec<MacroComposedField> {
        #[cfg(any(test, feature = "test-support"))]
        self.macro_composed_fields_build_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.compose_macro_fields(owner_file, || {
            self.inner.declarations(owner_file).into_iter().collect()
        })
    }

    fn compose_macro_fields(
        &self,
        owner_file: &ProjectFile,
        owner_declarations: impl FnOnce() -> Vec<CodeUnit>,
    ) -> Vec<MacroComposedField> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        let include_target_index = self.include_target_index();
        let mut visited = HashSet::default();
        let mut queue = VecDeque::from([owner_file.clone()]);
        let mut macro_fields = HashMap::<String, ObjectMacroReplacement>::default();
        let mut blocked = HashSet::default();
        while let Some(file) = queue.pop_front() {
            if self
                .inner
                .active_query_cancellation()
                .is_some_and(|cancellation| cancellation.is_cancelled())
            {
                self.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                );
                return Vec::new();
            }
            if !visited.insert(file.clone()) {
                continue;
            }
            let includes =
                CppSource::canonical_include_paths(self, token, &file).unwrap_or_default();
            for include in includes {
                for target in
                    resolve_include_targets_with_index(&file, &include, &include_target_index)
                {
                    if target != *owner_file {
                        queue.push_back(target);
                    }
                }
            }
            if file == *owner_file {
                continue;
            }
            for event in self.object_macro_field_events(token, &file).iter() {
                if self
                    .inner
                    .active_query_cancellation()
                    .is_some_and(|cancellation| cancellation.is_cancelled())
                {
                    self.record_query_incomplete(brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled);
                    return Vec::new();
                }
                match event {
                    ObjectMacroFieldEvent::Define {
                        name, replacement, ..
                    } => {
                        if replacement.is_empty() {
                            macro_fields.remove(name);
                            blocked.insert(name.clone());
                            continue;
                        }
                        if blocked.contains(name) {
                            continue;
                        }
                        // Mutually exclusive headers in one closure (libuv's
                        // `uv/unix.h` and `uv/win.h` both define
                        // `UV_HANDLE_PRIVATE_FIELDS`) leave the members every
                        // spelling declares identically proven, and the rest
                        // unproven, instead of losing the name entirely.
                        let admitted = match macro_fields.get(name) {
                            Some(previous) if previous != replacement => {
                                previous.intersect(replacement)
                            }
                            _ => replacement.clone(),
                        };
                        if admitted.is_empty() {
                            macro_fields.remove(name);
                            blocked.insert(name.clone());
                        } else {
                            macro_fields.insert(name.clone(), admitted);
                        }
                    }
                    ObjectMacroFieldEvent::Undef { name, .. } => {
                        // Include traversal order can differ from preprocessor
                        // execution order. Permanently blocking an undefined
                        // name is conservative and prevents a stale donor
                        // definition from crossing an undef.
                        macro_fields.remove(name);
                        blocked.insert(name.clone());
                    }
                }
            }
        }
        if macro_fields.is_empty() {
            return Vec::new();
        }
        let Some(prepared) = self.prepared_syntax(token, owner_file) else {
            return Vec::new();
        };
        let mut parsed = parse_cpp_file_with_object_macro_fields(
            owner_file,
            prepared.source(),
            prepared.tree(),
            macro_fields,
        );
        let parsed_source = parsed
            .source_facts
            .take()
            .expect("macro composition parser publishes canonical source facts");
        let cpp_facts = parsed_source
            .cpp
            .expect("macro composition parser publishes C++ source facts");
        let mut declaration_units: HashMap<_, Vec<CodeUnit>> = HashMap::default();
        for (declaration, unit) in &parsed.source_declaration_units {
            declaration_units
                .entry(*declaration)
                .or_default()
                .push(unit.clone());
        }
        let source = Arc::new(brokk_bifrost_cpp::source_facts::CppFileSourceFacts::new(
            parsed_source.occurrences,
            cpp_facts,
            declaration_units,
        ));
        assert!(source.charge_required_to_budget(self.retention_budget()));
        let owners = owner_declarations()
            .into_iter()
            .filter(|unit| unit.is_class())
            .collect::<Vec<_>>();
        parsed
            .declarations()
            .iter()
            .filter(|unit| unit.is_field() && unit.is_synthetic())
            .filter_map(|unit| {
                let owner_fq = unit.fq().parent()?;
                let owner = owners.iter().find(|owner| owner.fq() == &owner_fq)?.clone();
                let ranges = parsed.declaration_ranges(unit).to_vec();
                assert!(
                    source.for_unit(unit).next().is_some(),
                    "synthetic macro field has no canonical source fact: {unit:?}"
                );
                Some(MacroComposedField {
                    unit: unit.clone(),
                    owner,
                    ranges,
                    source: Arc::clone(&source),
                })
            })
            .collect()
    }

    fn macro_composed_fields_for_owner(&self, owner: &CodeUnit) -> Vec<CodeUnit> {
        self.macro_composed_fields(owner.source())
            .iter()
            .filter(|field| field.owner == *owner)
            .map(|field| field.unit.clone())
            .collect()
    }

    fn generated_field_owner(&self, field: &CodeUnit) -> Option<CodeUnit> {
        if !field.is_field() || !field.is_synthetic() {
            return None;
        }
        self.macro_composed_fields(field.source())
            .iter()
            .find(|candidate| candidate.unit == *field)
            .map(|candidate| candidate.owner.clone())
    }

    pub(crate) fn reconciled_provisional(&self, unit: &CodeUnit) -> Option<CodeUnit> {
        self.reconciled_provisional_with_cancellation(unit, None)
    }

    fn reconciled_provisional_with_cancellation(
        &self,
        unit: &CodeUnit,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<CodeUnit> {
        if !unit.is_callable() || !unit.owner_is_type_scope() {
            return None;
        }
        // Cached ownership still depends on this snapshot's C++ content and
        // configuration. Replayable callers must retain that proof on a hit.
        self.inner
            .record_reads(|sink| sink.push(self.inner.scope_read_key()));
        self.reconciled_group_for_key(cpp_reconcile_group_key_for_fq(unit.fq()), cancellation)
            .by_name
            .get(unit.fq_name_str())
            .and_then(|index| index.provisional_of.get(unit))
            .cloned()
    }

    #[doc(hidden)]
    pub fn clone_with_project(&self, project: Arc<dyn Project>) -> Self {
        Self::from_inner(self.inner.clone_with_project(project), self.memo_budget)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new(project: Arc<dyn Project>) -> Self {
        Self::new_with_config(project, AnalyzerConfig::default())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_config(project: Arc<dyn Project>, config: AnalyzerConfig) -> Self {
        TreeSitterAnalyzer::wrap_with_config(
            config,
            |config| TreeSitterAnalyzer::new_with_config(project, CppAdapter, config),
            Self::from_inner,
        )
    }

    pub(crate) fn new_with_config_store_context(
        project: Arc<dyn Project>,
        config: AnalyzerConfig,
        store_context: AnalyzerStoreContext,
        progress: Option<BuildProgress>,
    ) -> Result<Self, brokk_bifrost_analysis::analyzer::store::StoreError> {
        TreeSitterAnalyzer::try_wrap_with_config(
            config,
            |config| {
                TreeSitterAnalyzer::new_with_config_storage_context_and_progress(
                    project,
                    CppAdapter,
                    config,
                    store_context,
                    progress,
                )
            },
            Self::from_inner,
        )
    }

    fn from_inner(inner: TreeSitterAnalyzer<CppAdapter>, memo_budget: u64) -> Self {
        let budget = inner.analyzer_store().retention_budget().clone();
        let analyzer = Self {
            inner,
            memo_budget,
            canonical_source_facts: budget.region_with_byte_cap("cpp.canonical_source_facts", memo_budget / 32),
            imported_code_units: brokk_bifrost_analysis::analyzer::common::BudgetedReplayingAccountedCache::with_byte_cap(
                &budget,
                "cpp.imported_code_units",
                memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128),
            ),
            macro_composed_fields_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.macro_composed_fields", memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128), BudgetedFileRead::allocated_bytes,
            ),
            file_facts_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.file_facts", memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128),
                BudgetedFileRead::allocated_bytes,
            ),
            call_macro_hazards_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.call_macro_hazards", memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128),
                BudgetedFileRead::allocated_bytes,
            ),
            statement_facts_by_file: budget.region_with_byte_cap("cpp.statement_facts_by_file", memo_budget / 32),
            c_assignment_candidates_by_procedure: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.c_assignment_candidates", memo_budget / 32,
                |_| std::mem::size_of::<CAssignmentCandidateKey>() + 128,
                BudgetedFileRead::allocated_bytes,
            ),
            cpp_overwritten_candidates_by_procedure: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppOverwrittenCandidates,
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    &budget, "cpp.overwritten_candidates", memo_budget / 32,
                    |_| std::mem::size_of::<CAssignmentCandidateKey>() + 64,
                    cache::overwritten_candidates_bytes,
                ),
            ),
            referencing_files: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppReferencingFiles,
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    &budget, "cpp.referencing_files", memo_budget / 32,
                    |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128),
                    |files: &HashSet<ProjectFile>| {
                        brokk_bifrost_core::allocation_size::allocation_size(files.capacity().saturating_mul(2 * std::mem::size_of::<ProjectFile>() + 1))
                            .saturating_add(files.iter().fold(0usize, |bytes, file| bytes.saturating_add(file.allocated_heap_bytes())))
                    },
                ),
            ),
            direct_ancestors: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.direct_ancestors", memo_budget / 32,
                |unit: &CodeUnit| unit.allocated_bytes().saturating_add(128),
                BudgetedFileRead::allocated_bytes,
            ),
            visible_type_units_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.visible_type_units", memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128),
                BudgetedFileRead::allocated_bytes,
            ),
            source_using_index_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.source_using_index", memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128),
                BudgetedFileRead::allocated_bytes,
            ),
            unconditional_include_reachability: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppIncludeReachability,
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    &budget, "cpp.unconditional_include_reachability", memo_budget / 32,
                    |(a,b,c): &(ProjectFile, ProjectFile, ProjectFile)| a.allocated_heap_bytes().saturating_add(b.allocated_heap_bytes()).saturating_add(c.allocated_heap_bytes()).saturating_add(128),
                    |_| 0,
                ),
            ),
            class_declaration_strength: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppClassDeclarationStrength,
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    &budget, "cpp.class_declaration_strength", memo_budget / 32,
                    |unit: &CodeUnit| unit.allocated_bytes().saturating_add(64), |_| 0,
                ),
            ),
            recovered_export_class_index_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.recovered_export_class_index", memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128), BudgetedFileRead::allocated_bytes,
            ),
            orphaned_namespace_scopes_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.orphaned_namespace_scopes", memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128), BudgetedFileRead::allocated_bytes,
            ),
            c_readings_by_file: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppHeaderReadings,
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    &budget, "cpp.c_readings", memo_budget / 32,
                    |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128),
                    |value: &Option<Arc<brokk_bifrost_core::retention_budget::Accounted<projection::CppCReading>>>| value.as_ref().map_or(0, |reading| reading.allocated_bytes()),
                ),
            ),
            header_language_attribution_by_file: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppHeaderLanguageAttribution,
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    &budget, "cpp.header_language_attribution", memo_budget / 32,
                    |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128), |_| 0,
                ),
            ),
            object_macro_field_events_by_file: brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                &budget, "cpp.object_macro_field_events", memo_budget / 32,
                |file: &ProjectFile| file.allocated_heap_bytes().saturating_add(128), BudgetedFileRead::allocated_bytes,
            ),
            reconcile_candidates_by_identifier: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppReconcileCandidates,
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    &budget, "cpp.reconcile_candidates", memo_budget / 32,
                    |key: &String| brokk_bifrost_core::allocation_size::allocation_size(key.capacity()).saturating_add(128),
                    CppReconcileCandidates::allocated_bytes,
                ),
            ),
            reconciled_definitions_by_group: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppReconciledDefinitions,
                brokk_bifrost_analysis::analyzer::common::BudgetedKeyedCache::with_byte_cap(
                    &budget, "cpp.reconciled_definitions", memo_budget / 32,
                    |key: &CppReconcileGroupKey| brokk_bifrost_core::allocation_size::allocation_size(key.member_identifier.capacity()).saturating_add(key.owner_terminal.as_ref().map_or(0, |s| brokk_bifrost_core::allocation_size::allocation_size(s.capacity()))).saturating_add(128),
                    CppReconciledGroup::allocated_bytes,
                ),
            ),
            include_target_index: Arc::new(WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppIncludeTargets,
                brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(
                    &budget, "cpp.include_target_index", memo_budget / 32,
                    |value: &brokk_bifrost_analysis::analyzer::common::ReplayableQueryCacheValue<IncludeTargetSnapshot>| value.value().0.allocated_bytes() + value.allocated_receipt_bytes(),
                ),
            )),
            reverse_include_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppReverseIncludes,
                Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(
                    &budget, "cpp.reverse_include_index", memo_budget / 32, imports::reverse_include_index_bytes,
                )),
            ),
            transitive_reverse_tu_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppTransitiveReverseTranslationUnits,
                Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(
                    &budget, "cpp.transitive_reverse_tu_index", memo_budget / 32, TransitiveReverseTuIndex::allocated_bytes,
                )),
            ),
            direct_descendant_index: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppDirectDescendants,
                Arc::new(
                    brokk_bifrost_analysis::analyzer::common::new_replayable_descendant_memo(
                        &budget,
                        "cpp.direct_descendant_index",
                    ),
                ),
            ),
            pinned_compile_probe: std::sync::OnceLock::new(),
            #[cfg(test)]
            pinned_probe_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            compile_contexts: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppCompileContexts,
                Arc::new(brokk_bifrost_analysis::analyzer::common::BudgetedArcCell::with_byte_cap(
                    &budget, "cpp.compile_contexts", memo_budget / 32, CppCompileContexts::allocated_bytes,
                )),
            ),
            external_header_closures: WorkspaceAuthorityMemo::new(
                WorkspaceFactFamily::CppExternalHeaderClosures,
                brokk_bifrost_core::budgeted_value_cache::BudgetedValueCache::new(
                    budget.region_with_byte_cap("cpp.external_header_closures", memo_budget / 32),
                ),
            ),
            #[cfg(any(test, feature = "test-support"))]
            authoritative_visibility_build_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            type_alias_classification_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            target_spec_scan_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            cpp_parent_resolution_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            cpp_class_strength_parse_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            visible_type_units_build_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            source_using_index_build_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            using_guard_context_inspection_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            macro_composed_fields_build_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            reconcile_candidate_scan_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            reconcile_candidate_evaluation_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(any(test, feature = "test-support"))]
            reconcile_stored_signature_metadata_count: Arc::new(
                std::sync::atomic::AtomicUsize::new(0),
            ),
            #[cfg(test)]
            external_header_closure_build_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            external_header_parse_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        analyzer.sync_published_c_reading_workspace();
        analyzer
    }

    /// The re-keyed reconciled definitions (if any) that belong under the
    /// canonical `fq_name` a header declaration carries.
    ///
    /// Two memos, both on the analyzer so `IAnalyzer::update` rebuilds them
    /// wholesale with the rest of it. The identifier cell holds the candidate
    /// set one store read produced; the group cell holds every re-keyed
    /// definition that (identifier, owner terminal) pair yields, indexed by the
    /// canonical fq name it belongs under. This query is then a map lookup.
    ///
    /// Neither single-flights: each caller that misses builds for itself, so
    /// one request's stopped build never reaches another request. A stopped
    /// build returns its typed incompleteness and publishes nothing. A truncated
    /// candidate set or a truncated group is
    /// indistinguishable from an identifier with fewer namesakes, and every
    /// later reader would silently lose definitions. That is the memo form of the
    /// complete-or-nothing contract `PoolSafeMemo::get_or_build_while` carries
    /// (#1748), and `visible_type_units_while` already applies it one layer
    /// down.
    fn reconciled_definitions(&self, fq_name: &str) -> ReconciledDefinitionView {
        self.reconciled_definitions_with_cancellation(fq_name, None)
    }

    fn reconciled_definitions_with_cancellation(
        &self,
        fq_name: &str,
        request_cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> ReconciledDefinitionView {
        static EMPTY: OnceLock<Arc<CppReconciledDefinitionIndex>> = OnceLock::new();
        let group = self.reconciled_group_with_cancellation(fq_name, request_cancellation);
        let index = group
            .by_name
            .get(fq_name)
            .map_or_else(|| Arc::clone(EMPTY.get_or_init(Arc::default)), Arc::clone);
        ReconciledDefinitionView {
            _group: group,
            index,
        }
    }

    fn reconciled_group_with_cancellation(
        &self,
        fq_name: &str,
        request_cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<CppReconciledGroup>> {
        self.reconciled_group_for_key(cpp_reconcile_group_key(fq_name), request_cancellation)
    }

    fn reconciled_group_for_key(
        &self,
        key: Option<CppReconcileGroupKey>,
        request_cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<CppReconciledGroup>> {
        let empty = || {
            Arc::new(
                brokk_bifrost_core::retention_budget::Accounted::charged_with_bytes(
                    self.retention_budget(),
                    CppReconciledGroup::default(),
                    128,
                ),
            )
        };
        let Some(key) = key else {
            return empty();
        };
        // The request's deadline, if its opener set one. `IAnalyzer::definitions`
        // takes no token -- it is nominally a plain lookup -- and on C++ it is
        // the read that ran for 270 s in #1908 with nothing polling it.
        let cancellation = request_cancellation
            .cloned()
            .or_else(|| self.inner.active_query_cancellation());
        let keep_going = || {
            let cancelled = cancellation
                .as_ref()
                .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled);
            if cancelled {
                self.record_query_incomplete(
                    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                );
            }
            !cancelled
        };
        let candidates = self.reconcile_candidates_by_identifier.read(&memo_attribution(self), |memo| {
            if let Some(cached) = memo.get(&key.member_identifier) { return Ok(cached); }
            let built = (|| {
                let scope = AnalyzerQueryScope::new(self);
                #[cfg(any(test, feature = "test-support"))]
                self.reconcile_candidate_scan_count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let mut name = brokk_bifrost_core::analyzer::fq_name::FqName::new();
                name.push(brokk_bifrost_core::analyzer::fq_name::segment_interner().intern(
                    &key.member_identifier,
                    brokk_bifrost_core::analyzer::fq_name::SegmentKind::Unknown,
                ));
                let request = brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionRequest {
                    ordinal: 0,
                    language_scope: brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Language(
                        Language::Cpp,
                    ),
                    name: brokk_bifrost_core::analyzer::RelationalName::stable(name),
                    query: brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::Identifier { file: None },
                };
                let local_cancellation = brokk_bifrost_core::cancellation::CancellationToken::new();
                let query_cancellation = cancellation.as_ref().unwrap_or(&local_cancellation);
                let mut results = match brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionLookup::batch(
                    &self.inner,
                    &[request],
                    query_cancellation,
                ) {
                    brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Complete(results) => results,
                    brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled => {
                        return Err(brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled);
                    }
                    brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Failed(error) => {
                        let error = brokk_bifrost_analysis::analyzer::store::StoreError::new(error.message());
                        self.record_query_failure(error.clone());
                        return Err(brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::StoreFailure(error));
                    }
                };
                let result = results
                    .pop()
                    .expect("one reconcile query returns one result");
                let brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue::Definitions(units) = result.value
                else {
                    panic!("an identifier reconcile query returned the wrong value shape");
                };
                let candidates = cpp_reconcile_candidates_from_units(units, &keep_going);
                scope.read_completion()?;
                candidates.ok_or(brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled)
            })()?;
            Ok::<_, brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete>(memo.insert(key.member_identifier.clone(), built))
        }, |_| AuthorityInputs::SourceOf(&[Language::Cpp]));
        let candidates = match candidates {
            Ok(candidates) => candidates,
            Err(reason) => {
                self.record_query_incomplete(reason);
                return empty();
            }
        };
        let on_candidate = || {
            #[cfg(any(test, feature = "test-support"))]
            self.reconcile_candidate_evaluation_count
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        };
        let groups = self.reconciled_definitions_by_group.read(
            &memo_attribution(self),
            |memo| {
                if let Some(value) = memo.get(&key) {
                    return Ok(value);
                }
                let result = (|| {
                    // This builder runs on a cache miss, inside whatever request
                    // scope the caller opened; nesting one here makes the syntax
                    // reads below provable without changing what they memoize
                    // (issue #2414 step 3).
                    let scope = AnalyzerQueryScope::new(self);
                    let groups = cpp_reconcile_group(
                        self,
                        scope.token(),
                        &key,
                        &candidates,
                        &keep_going,
                        &on_candidate,
                    );
                    scope.read_completion()?;
                    groups.ok_or(
                    brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
                )
                })()?;
                Ok::<_, brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete>(
                    memo.insert(key.clone(), result),
                )
            },
            |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
        );
        match groups {
            Ok(groups) => groups,
            Err(reason) => {
                self.record_query_incomplete(reason);
                empty()
            }
        }
    }

    fn with_updated_inner(&self, inner: TreeSitterAnalyzer<CppAdapter>) -> Self {
        Self::from_inner(inner, self.memo_budget)
    }

    fn relational_definition_values(
        &self,
        name: brokk_bifrost_core::analyzer::RelationalName,
        query: brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery,
    ) -> Vec<CodeUnit> {
        let request = brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionRequest {
            ordinal: 0,
            language_scope: brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Language(Language::Cpp),
            name,
            query,
        };
        match self.relational_definition_batch_for_active_query(&[request]) {
            brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Complete(
                mut results,
            ) => {
                let result = results
                    .pop()
                    .expect("one relational request returns one result");
                let brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue::Definitions(units) = result.value
                else {
                    panic!("a definition request returned the wrong relational value shape");
                };
                units
            }
            brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled => {
                Vec::new()
            }
            brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Failed(
                error,
            ) => {
                self.inner.record_store_error(
                    brokk_bifrost_analysis::analyzer::store::StoreError::new(error.message()),
                );
                Vec::new()
            }
        }
    }

    fn relational_definitions_for_rendered_name(&self, fq_name: &str) -> Vec<CodeUnit> {
        let name = brokk_bifrost_cpp::declarations::cpp_rendered_name_fq(fq_name);
        if name.is_empty() {
            return Vec::new();
        }
        // Ask the semantic C++ projection first. Exact generated fields are
        // owner-qualified, so this query scopes their overlay to the owner's
        // source files. If the rendered identity needs source-spelling or
        // mounted-name compatibility, only physical declarations can satisfy
        // it: generated fields have no separate persisted identity to hydrate.
        // Route that compatibility fallback through the inner analyzer so a
        // missing rendered name cannot materialize every macro field overlay
        // in the workspace (#3059).
        let mut units = self.relational_definition_values(
            brokk_bifrost_core::analyzer::RelationalName::stable(name),
            brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::ExactName,
        );
        units.retain(|unit| unit.fq_name() == fq_name);
        // A `::`-only spelling is source text (`Top::Only`, `ns::Outer::method`),
        // not the canonical rendering (`Top$Only`, `ns.Outer.method`). The
        // primary query re-renders `Unknown` segments with `.` and the retain
        // above then drops every row whose canonical join is `$` or `::`.
        // Ask each kind placement extraction stores; those requests carry no
        // `Unknown` segment, so the store keeps them by structural equality.
        self.append_colon_source_aliases(fq_name, &mut units);
        if units.is_empty() {
            units = brokk_bifrost_analysis::analyzer::analyzer_definition_lookup::AnalyzerDefinitionLookup::new(&self.inner, Language::Cpp)
                .fqn(fq_name);
        }
        let reconciled = self.reconciled_definitions(fq_name);
        let mut candidates = units
            .into_iter()
            .map(|unit| {
                let physical = reconciled
                    .provisional_of
                    .get(&unit)
                    .cloned()
                    .unwrap_or_else(|| unit.clone());
                (unit, physical)
            })
            .collect::<Vec<_>>();
        self.inner
            .sort_definition_units_by_physical_identity(&mut candidates);
        candidates
            .into_iter()
            .map(|(published, _)| published)
            .collect()
    }

    fn append_colon_source_aliases(&self, fq_name: &str, units: &mut Vec<CodeUnit>) {
        let aliases = self.forward_source_spelling_names(fq_name);
        if aliases.is_empty() {
            return;
        }
        for alias in aliases {
            let mut matched = self.relational_definition_values(
                brokk_bifrost_core::analyzer::RelationalName::stable(alias.clone()),
                brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::ExactName,
            );
            matched.retain(|unit| unit.fq() == &alias);
            units.extend(matched);
        }
        brokk_bifrost_core::analyzer::definition_lookup::sort_units(units);
        units.dedup();
    }

    fn relational_definitions_for_identifier(&self, identifier: &str) -> Vec<CodeUnit> {
        if identifier.is_empty() {
            return Vec::new();
        }
        let mut name = brokk_bifrost_core::analyzer::fq_name::FqName::new();
        name.push(
            brokk_bifrost_core::analyzer::fq_name::segment_interner().intern(
                identifier,
                brokk_bifrost_core::analyzer::fq_name::SegmentKind::Unknown,
            ),
        );
        self.relational_definition_values(
            brokk_bifrost_core::analyzer::RelationalName::stable(name),
            brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::Identifier { file: None },
        )
    }

    /// Whether the persisted declaration index contains a class-like unit with
    /// this source identifier. Macro-composed overlays only add fields, so a
    /// caller asking specifically about a possible type must not materialize
    /// those overlays through the general identifier lookup.
    #[doc(hidden)]
    pub fn has_indexed_class_identifier(&self, identifier: &str) -> bool {
        self.inner
            .lookup_candidates_by_identifier(identifier)
            .iter()
            .any(CodeUnit::is_class)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_project<P>(project: P) -> Self
    where
        P: Project + 'static,
    {
        Self::new(Arc::new(project))
    }
}

impl CppAnalyzer {
    fn canonical_source_for_unit(
        &self,
        token: QueryToken<'_>,
        unit: &CodeUnit,
    ) -> Option<(
        Arc<brokk_bifrost_cpp::source_facts::CppFileSourceFacts>,
        Vec<CodeUnit>,
    )> {
        let source = self.declaration_source_facts(token, unit.source())?;
        let mut physical_units = Vec::new();
        if source.for_unit(unit).next().is_some() {
            physical_units.push(unit.clone());
        }
        // Reconciliation preserves source, kind, identifier and signature.
        // A reverse lookup can add a bridge only if this file has a distinct
        // physical callable with those attributes. Keep the same-file
        // declaration/body union, but do not build a workspace cohort merely
        // to read an already-mounted callable's source properties.
        if unit.is_callable()
            && source.declaration_units.values().flatten().any(|physical| {
                physical != unit
                    && physical.kind() == unit.kind()
                    && physical.identifier() == unit.identifier()
                    && physical.signature() == unit.signature()
                    && physical.is_synthetic() == unit.is_synthetic()
            })
            && let Some(physical) = self.reconciled_provisional(unit)
            && physical != *unit
            && source.for_unit(&physical).next().is_some()
        {
            physical_units.push(physical);
        }
        if !physical_units.is_empty() {
            return Some((source, physical_units));
        }
        // The alternate header reading has its own content-owned arena.
        // Select its mounted bridge before interpreting any of its source IDs.
        if brokk_bifrost_cpp::identity::cpp_source_path_is_header(unit.source())
            && let Some(c_source) = self.inner.canonical_cpp_source_facts(
                unit.source(),
                "cpp:c",
                &self.canonical_source_facts,
            )
            && c_source.for_unit(unit).next().is_some()
        {
            return Some((c_source, vec![unit.clone()]));
        }
        if unit.is_field()
            && unit.is_synthetic()
            && let Some(field) = self
                .macro_composed_fields(unit.source())
                .iter()
                .find(|field| field.unit == *unit)
        {
            return Some((Arc::clone(&field.source), vec![unit.clone()]));
        }
        None
    }

    pub(crate) fn import_statements_from_projection(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Vec<String> {
        self.inner
            .import_info_of(token, file)
            .into_iter()
            .map(|import| import.raw_snippet)
            .collect()
    }

    fn observe_compile_context_inputs(&self) {
        brokk_bifrost_analysis::analyzer::workspace_authority::observe_pinned_authority_inputs(
            self,
            &self.pinned_compile_probe,
            || self.inner.pins_source_against_live_disk(),
            || {
                #[cfg(test)]
                self.pinned_probe_count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.compile_context_authority_inputs()
            },
        );
    }

    fn compile_context_authority_inputs(&self) -> AuthorityInputs<'static> {
        match workspace_authority_file_input(self, Language::Cpp, "compile_commands.json") {
            Some(key) => AuthorityInputs::SourceAndFiles {
                languages: &[Language::Cpp],
                files: vec![key].into(),
            },
            None => AuthorityInputs::Unnamed,
        }
    }

    fn record_compile_context_inputs(&self) {
        if self.inner.pins_source_against_live_disk()
            && brokk_bifrost_core::analyzer::carried_context::current_evaluation().is_none()
            && !brokk_bifrost_analysis::analyzer::read_attribution_records_reads(|| {
                self.read_ledger_attached()
            })
        {
            return;
        }
        if let Some(key) =
            workspace_authority_file_input(self, Language::Cpp, "compile_commands.json")
        {
            self.record_read(key);
        } else {
            self.record_unattributed_read();
        }
    }

    fn compile_contexts(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<CppCompileContexts>> {
        self.record_compile_context_inputs();
        self.observe_compile_context_inputs();
        self.compile_contexts.read(
            &memo_attribution(self),
            |memo| {
                brokk_bifrost_analysis::analyzer::common::complete_budgeted_arc_cell(
                    self,
                    memo,
                    || {
                        CppCompileContexts::load_with_io_error(self.inner.project(), |error| {
                            if brokk_bifrost_core::analyzer::project_reads::pinned_bytes_unavailable(error) {
                                self.record_query_incomplete(brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                                    ProjectFile::new(self.inner.project().root(), "compile_commands.json"),
                                ));
                            } else if brokk_bifrost_core::analyzer::project_reads::pinned_path_not_file(error) {
                                // A proven directory has no compile database.
                            } else if error.kind() != std::io::ErrorKind::NotFound {
                                self.record_query_failure(
                                    brokk_bifrost_analysis::analyzer::store::StoreError::new(
                                        format!("C++ compile contexts IO: {error}"),
                                    ),
                                );
                            }
                        })
                    },
                )
            },
            |_| self.compile_context_authority_inputs(),
        )
    }

    pub(crate) fn compile_contexts_for(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_cpp::compile_context::CppCompileContextView {
        CppCompileContexts::shared_contexts_for(&self.compile_contexts(), file)
    }

    pub(crate) fn resolve_external_include(
        &self,
        file: &ProjectFile,
        including_file: &std::path::Path,
        include: &std::path::Path,
        quoted: bool,
    ) -> brokk_bifrost_cpp::compile_context::CppExternalIncludeResolution {
        self.record_unattributed_read();
        self.compile_contexts()
            .resolve_external_include(file, including_file, include, quoted)
    }

    pub(crate) fn prepared_syntax(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        let (prepared, cause) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause(
                self,
                || self.inner.prepared_syntax(token, file),
            );
        if prepared.is_none() {
            self.inner.record_query_incomplete(match cause {
                Some(cause) => {
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CppSourceUnavailable, cause),
                        scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                    }
                }
                None => {
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                        file.clone(),
                    )
                }
            });
        }
        prepared
    }

    /// Drop the files whose C++ syntax cannot spell a reference to the member
    /// named `member`.
    ///
    /// Admission evidence only: a file this keeps still has to prove each of
    /// its sites through the ordinary scan. What it removes is exact -- the
    /// member scans compare the terminal name of a syntax node against the
    /// member name before anything else, so a file that never spells it
    /// produces neither a proven nor an unproven hit
    /// ([`cpp_syntax_may_spell_member`]).
    ///
    /// A file whose syntax cannot be prepared, and every file at all once the
    /// deadline expires, stays in: the narrowing must never turn a read
    /// failure or a timeout into a missing candidate.
    pub(crate) fn files_spelling_member(
        &self,
        analyzer: &dyn IAnalyzer,
        files: HashSet<ProjectFile>,
        member: &str,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> HashSet<ProjectFile> {
        // The walks below reach prepared syntax, so this narrowing owns a
        // request scope; nested inside the caller's it shares that scope's
        // memoization rather than reparsing (issue #2414 step 3).
        let scope = AnalyzerQueryScope::new(analyzer);
        let token = scope.token();
        let context = brokk_bifrost_core::analyzer::carried_context::CarriedContext::current();
        files
            .into_iter()
            .collect::<Vec<_>>()
            .into_par_iter()
            .filter(|file| {
                context.run(|| {
                    if cancellation.is_some_and(
                        brokk_bifrost_core::cancellation::CancellationToken::is_cancelled,
                    ) {
                        return true;
                    }
                    match self.prepared_syntax(token, file) {
                        Some(prepared) => cpp_syntax_may_spell_member(
                            prepared.tree().root_node(),
                            prepared.source(),
                            member,
                        ),
                        None => true,
                    }
                })
            })
            .collect()
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        pub(crate) fn active_query_cancellation(&self) -> Option<crate::CancellationToken>;
    }

    fn record_external_header_closure_build(&self) {
        #[cfg(test)]
        self.external_header_closure_build_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    fn record_external_header_parse(&self) {
        #[cfg(test)]
        self.external_header_parse_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn external_header_closure_work_counts_for_test(
        &self,
    ) -> ExternalHeaderClosureWorkCounts {
        ExternalHeaderClosureWorkCounts {
            builds: self
                .external_header_closure_build_count
                .load(std::sync::atomic::Ordering::Relaxed),
            external_header_parses: self
                .external_header_parse_count
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    pub(crate) fn bulk_file_states_for_query(&self, files: impl IntoIterator<Item = ProjectFile>) {
        self.inner
            .bulk_file_states_for_query(files, BulkFileStateSource::Include);
    }

    pub(crate) fn member_candidates_for_owner_limited(
        &self,
        owner_fqn: &str,
        name: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_members_for_owner_name_limited(owner_fqn, name, limit, continue_query)
    }

    pub(crate) fn identifier_candidates_limited(
        &self,
        identifier: &str,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner
            .lookup_declarations_by_identifier_limited(identifier, limit, continue_query)
    }

    pub(crate) fn fqn_candidates_limited(
        &self,
        fqn: &str,
        normalized: bool,
        limit: usize,
        continue_query: impl FnMut() -> bool,
    ) -> LimitedQueryRows<CodeUnit> {
        self.inner.lookup_declarations_by_persisted_fqn_limited(
            fqn,
            normalized,
            limit,
            continue_query,
        )
    }

    pub(crate) fn signature_metadata_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<SignatureMetadata> {
        let mut result = self.inner.signature_metadata_limited(code_unit, limit);
        self.reconcile_member_modifiers(code_unit, &mut result.rows);
        self.reconcile_member_dispatch_extensibility(code_unit, &mut result.rows);
        result
    }

    /// The declaration rows of every other written occurrence of `unit`'s
    /// logical callable, as the defining file can see it (#3509, #3507).
    ///
    /// An out-of-line definition repeats neither the class body's declared
    /// access nor its dispatch facts, and it may be written in a file that
    /// does not hold the class body at all. Both joins that recover those
    /// facts read the same set: the rows of the declarations whose class body
    /// is visible from this file and whose promoted parameters make them the
    /// same logical callable. Reading the physical metadata through the inner
    /// index keeps this overlay out of its own input.
    fn sibling_declaration_rows(&self, unit: &CodeUnit) -> Vec<SignatureMetadata> {
        use brokk_bifrost_cpp::graph::CppGraphSource;
        use brokk_bifrost_cpp::graph::resolver::VisibilityIndex;

        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        let graph = CppGraphSource {
            index: &self.inner,
            cpp: Some(self),
            aliases: Some(self),
            hierarchy: Some(self),
            workspace: self,
            token,
        };
        let visibility = VisibilityIndex::build(
            self.read_capability(),
            self,
            token,
            &graph,
            &HashSet::from_iter([unit.source().clone()]),
        );
        let owner = unit.fq().parent();
        let classes = self.visible_type_units(unit.source());
        let mut rows = Vec::new();
        for candidate in self
            .inner
            .lookup_candidates_by_identifier(unit.identifier())
        {
            if candidate.fq() != unit.fq()
                || !classes.iter().any(|class| {
                    class.is_class()
                        && Some(class.fq()) == owner.as_ref()
                        && class.source() == candidate.source()
                })
                || !visibility.same_logical_callable(&graph, unit, &candidate)
            {
                continue;
            }
            rows.extend(self.inner.signature_metadata(&candidate));
        }
        rows
    }

    /// Resolve facts that an out-of-line definition cannot repeat (#3509).
    fn reconcile_member_modifiers(&self, unit: &CodeUnit, metadata: &mut [SignatureMetadata]) {
        use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;

        if !unit.is_callable()
            || !unit.owner_is_type_scope()
            || unit.is_synthetic()
            || !metadata.iter().any(|entry| {
                !entry.is_declaration_only()
                    && entry.callable_declared_visibility() == Some(DeclaredVisibility::Unknown)
            })
        {
            return;
        }
        let mut agreed = None;
        let mut ambiguous = false;
        for declaration in self.sibling_declaration_rows(unit) {
            let Some(access) = declaration.callable_declared_visibility() else {
                continue;
            };
            if !declaration.is_declaration_only() || access == DeclaredVisibility::Unknown {
                continue;
            }
            let facts = (
                declaration.callable_is_static(),
                declaration.callable_is_constructor(),
                access,
            );
            match agreed {
                Some(previous) if previous != facts => ambiguous = true,
                None => agreed = Some(facts),
                _ => {}
            }
        }
        for entry in metadata {
            if entry.is_declaration_only()
                || entry.callable_declared_visibility() != Some(DeclaredVisibility::Unknown)
            {
                continue;
            }
            *entry =
                match agreed.filter(|_| !ambiguous) {
                    Some((is_static, is_constructor, access)) => entry
                        .clone()
                        .with_callable_modifiers(is_static, is_constructor, access),
                    None => entry.clone().with_persisted_callable_modifiers(
                        false,
                        entry.callable_is_constructor(),
                        Some(DeclaredVisibility::Unknown),
                        false,
                    ),
                };
        }
    }

    /// Resolve the dispatch fact an out-of-line definition cannot repeat (#3507).
    ///
    /// C++ states whether a member can select another body where the member is
    /// declared: a `virtual` specifier, a `final` specifier that ends the
    /// family, or the class body itself when the class has no base clause to
    /// inherit virtual-ness from. An out-of-line definition repeats none of
    /// those, and its own file may not hold the class body at all, so the
    /// definition row publishes no answer and this join takes the answer from
    /// the include-visible declarations of the same logical callable --
    /// exactly the join [`Self::reconcile_member_modifiers`] makes for the
    /// declared access (#3509).
    ///
    /// A row that keeps no answer after the join stays unknown, and no
    /// dispatch proof may be built on it: an unproven instance call is what a
    /// virtual member looks like, and guessing `closed` for one would let an
    /// exact member call hide an override.
    fn reconcile_member_dispatch_extensibility(
        &self,
        unit: &CodeUnit,
        metadata: &mut [SignatureMetadata],
    ) {
        if !unit.is_callable()
            || !unit.owner_is_type_scope()
            || unit.is_synthetic()
            || !metadata
                .iter()
                .any(|entry| entry.dispatch_extensibility().is_none())
        {
            return;
        }
        let mut agreed = None;
        let mut ambiguous = false;
        for declaration in self.sibling_declaration_rows(unit) {
            let Some(dispatch) = declaration.dispatch_extensibility() else {
                continue;
            };
            match agreed {
                Some(previous) if previous != dispatch => ambiguous = true,
                None => agreed = Some(dispatch),
                _ => {}
            }
        }
        for entry in metadata {
            if entry.dispatch_extensibility().is_some() {
                continue;
            }
            if let Some(dispatch) = agreed.filter(|_| !ambiguous) {
                *entry = entry.clone().with_dispatch_extensibility(dispatch);
            }
        }
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        pub(crate) fn signatures_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<String>;
    }

    pub(crate) fn ranges_limited(
        &self,
        code_unit: &CodeUnit,
        limit: usize,
    ) -> LimitedQueryRows<Range> {
        self.inner.ranges_limited(code_unit, limit)
    }

    /// See [`TreeSitterAnalyzer::claim_import_hydration_count_for_test`]. C++
    /// is the one adapter that claims included files, so this is where the
    /// #1865 locality pin reads it.
    #[doc(hidden)]
    pub fn claim_import_hydration_count_for_test(&self) -> usize {
        self.inner.claim_import_hydration_count_for_test()
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reset_full_hydration_count_for_test(&self) {
        self.inner.reset_full_hydration_count_for_test();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn full_hydration_count_for_test(&self) -> usize {
        self.inner.full_hydration_count_for_test()
    }

    pub fn structural_parent_of(
        &self,
        token: QueryToken<'_>,
        code_unit: &CodeUnit,
    ) -> Option<CodeUnit> {
        self.inner
            .structural_parent_of(code_unit)
            // #1970: a unit only the C reading of a header mints has no `cpp`
            // rows, so its owner edge lives in that reading.
            .or_else(|| self.c_reading_parent(token, code_unit))
            .or_else(|| self.generated_field_owner(code_unit))
    }

    #[doc(hidden)]
    pub fn template_metadata(
        &self,
        code_unit: &CodeUnit,
    ) -> Option<brokk_bifrost_core::analyzer::model::CppTemplateMetadata> {
        self.inner.cpp_template_metadata_of(code_unit)
    }

    #[doc(hidden)]
    pub fn prepared_syntax_parse_count_for_test(&self, file: &ProjectFile) -> usize {
        self.inner.prepared_syntax_parse_count_for_test(file)
    }

    #[doc(hidden)]
    pub fn reset_prepared_syntax_parse_counts_for_test(&self) {
        self.inner.reset_prepared_syntax_parse_counts_for_test();
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn reset_macro_composed_fields_build_count_for_test(&self) {
        self.macro_composed_fields_build_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn macro_composed_fields_build_count_for_test(&self) -> usize {
        self.macro_composed_fields_build_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn unconditional_include_reachability_cache_len_for_test(&self) -> u64 {
        self.unconditional_include_reachability
            .account(|memo| memo.region().stats().entries) as u64
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record_authoritative_visibility_build_for_test(&self) {
        self.authoritative_visibility_build_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_authoritative_visibility_build_count_for_test(&self) {
        brokk_bifrost_analysis::analyzer::i_analyzer::reset_test_hook_counter(
            &self.authoritative_visibility_build_count,
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn authoritative_visibility_build_count_for_test(&self) -> usize {
        self.authoritative_visibility_build_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn reset_type_alias_classification_count_for_test(&self) {
        self.type_alias_classification_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn type_alias_classification_count_for_test(&self) -> usize {
        self.type_alias_classification_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record_target_spec_scan_for_test(&self) {
        self.target_spec_scan_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_target_spec_scan_count_for_test(&self) {
        self.target_spec_scan_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn target_spec_scan_count_for_test(&self) -> usize {
        self.target_spec_scan_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record_cpp_parent_resolution_for_test(&self) {
        self.cpp_parent_resolution_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn record_cpp_class_strength_parse_for_test(&self) {
        self.cpp_class_strength_parse_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_cpp_owner_resolution_counts_for_test(&self) {
        self.cpp_parent_resolution_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.cpp_class_strength_parse_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn cpp_parent_resolution_count_for_test(&self) -> usize {
        self.cpp_parent_resolution_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn record_visible_type_units_build_for_test(&self) {
        self.visible_type_units_build_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_visible_type_units_build_count_for_test(&self) {
        brokk_bifrost_analysis::analyzer::i_analyzer::reset_test_hook_counter(
            &self.visible_type_units_build_count,
        );
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn visible_type_units_build_count_for_test(&self) -> usize {
        self.visible_type_units_build_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Per-file structured using-index builds; a cache hit does not count
    /// (#1927).
    #[cfg(any(test, feature = "test-support"))]
    pub fn source_using_index_build_count_for_test(&self) -> usize {
        self.source_using_index_build_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Guard-ancestry inspections performed inside per-file using-index
    /// builds. Only structured using declarations may inspect guard ancestry;
    /// a rebuild-free query keeps this constant (#1927).
    #[cfg(any(test, feature = "test-support"))]
    pub fn using_guard_context_inspection_count_for_test(&self) -> usize {
        self.using_guard_context_inspection_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// #1908: reset both reconcile counters together. They are two halves of
    /// one measurement -- scans and the candidates those scans fed -- and a
    /// test that reset one and read the other would report a ratio it never
    /// measured.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_reconcile_counts_for_test(&self) {
        self.reconcile_candidate_scan_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.reconcile_candidate_evaluation_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.reconcile_stored_signature_metadata_count
            .store(0, std::sync::atomic::Ordering::Relaxed);
    }

    /// Identifier-index scans issued for reconciliation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reconcile_candidate_scan_count_for_test(&self) -> usize {
        self.reconcile_candidate_scan_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Candidates reconcile groups examined.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reconcile_candidate_evaluation_count_for_test(&self) -> usize {
        self.reconcile_candidate_evaluation_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Raw, overlay-free signature reads performed while building reconcile groups.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reconcile_stored_signature_metadata_count_for_test(&self) -> usize {
        self.reconcile_stored_signature_metadata_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn cpp_class_strength_parse_count_for_test(&self) -> usize {
        self.cpp_class_strength_parse_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn reset_enclosing_parent_query_counts_for_test(&self) {
        self.inner.reset_enclosing_parent_query_counts_for_test();
    }

    #[doc(hidden)]
    pub fn enclosing_code_unit_query_count_for_test(&self) -> usize {
        self.inner.enclosing_code_unit_query_count_for_test()
    }

    #[doc(hidden)]
    pub fn sql_definitions_query_count_for_test(&self) -> usize {
        self.inner.sql_definitions_query_count_for_test()
    }
}

/// The memoized C++ products [`brokk_bifrost_cpp`]'s free functions resolve
/// through. Every method answers from an accessor `CppAnalyzer` already had, so
/// the budgeted caches stay here and no
/// function on the other side of the crate line can reach past this surface.
impl CppSource for CppAnalyzer {
    fn declaration_source_facts(
        &self,
        _token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_cpp::source_facts::CppFileSourceFacts>> {
        let lang = CppAdapter.storage_language_key_for_file(file);
        self.inner
            .canonical_cpp_source_facts(file, lang, &self.canonical_source_facts)
    }

    fn declaration_source_properties(
        &self,
        token: QueryToken<'_>,
        unit: &CodeUnit,
    ) -> Option<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>> {
        let (source, physical) = self.canonical_source_for_unit(token, unit)?;
        let mut seen = HashSet::default();
        Some(
            physical
                .iter()
                .flat_map(|unit| source.for_unit(unit))
                .filter(|fact| seen.insert(fact.declaration))
                .cloned()
                .collect(),
        )
    }

    fn declaration_source_occurrences(
        &self,
        token: QueryToken<'_>,
        unit: &CodeUnit,
    ) -> Option<Vec<brokk_bifrost_cpp::source_facts::CppDeclarationOccurrence>> {
        let (source, physical) = self.canonical_source_for_unit(token, unit)?;
        let mut seen = HashSet::default();
        Some(
            physical
                .iter()
                .flat_map(|unit| source.declaration_occurrences(unit))
                .filter(|occurrence| seen.insert(occurrence.fact.declaration))
                .collect(),
        )
    }

    fn declaration_navigation_occurrences(
        &self,
        token: QueryToken<'_>,
        unit: &CodeUnit,
    ) -> Option<Vec<brokk_bifrost_cpp::source_facts::CppNavigationOccurrence>> {
        let (source, physical) = self.canonical_source_for_unit(token, unit)?;
        let mut seen = HashSet::default();
        Some(
            physical
                .iter()
                .flat_map(|unit| source.for_unit(unit))
                .filter(|fact| seen.insert(fact.declaration))
                .map(|fact| source.navigation_occurrence(fact))
                .collect(),
        )
    }

    fn visibility_import_statements(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Vec<String> {
        let _streaming =
            brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerStreamingFileScope::new(
                self, file,
            );
        self.declaration_source_facts(token, file)
            .map(|source| brokk_bifrost_cpp::imports::canonical_include_statements(&source))
            .unwrap_or_default()
    }

    fn visibility_identifier_candidates(&self, identifier: &str) -> BTreeSet<CodeUnit> {
        // This lookup discovers include-visible source files; generated macro
        // fields cannot introduce one. Their owning aggregate's stored type
        // declaration selects the same source, whose declaration read then
        // materializes its macro fields. Enumerating generated fields here
        // would build them for every file in the workspace before the bounded
        // include filter can discard unrelated sources (#3024).
        self.inner.lookup_candidates_by_identifier(identifier)
    }

    fn visibility_identifier_candidates_batch(
        &self,
        identifiers: &HashSet<String>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> HashMap<String, BTreeSet<CodeUnit>> {
        self.inner
            .lookup_declarations_by_identifiers(identifiers, cancellation)
    }

    fn stored_callable_unit_role(&self, callable: &CodeUnit) -> CppCallableUnitRole {
        #[cfg(any(test, feature = "test-support"))]
        self.reconcile_stored_signature_metadata_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        cpp_callable_unit_role(&self.inner, callable)
    }

    fn stored_signature_metadata(&self, callable: &CodeUnit) -> Vec<SignatureMetadata> {
        let metadata = self.inner.signature_metadata(callable);
        if !metadata.is_empty() {
            return metadata;
        }
        self.reconciled_definitions(&callable.fq_name())
            .provisional_of
            .get(callable)
            .map_or_else(Vec::new, |provisional| {
                self.inner.signature_metadata(provisional)
            })
    }

    fn include_target_index(
        &self,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<IncludeTargetIndex>> {
        CppAnalyzer::include_target_index(self)
    }

    fn visible_type_units(
        &self,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>> {
        CppAnalyzer::visible_type_units(self, file)
    }

    fn visible_type_units_while(
        &self,
        file: &ProjectFile,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Arc<brokk_bifrost_core::retention_budget::Accounted<Vec<CodeUnit>>>> {
        CppAnalyzer::visible_type_units_while(self, file, keep_going)
    }

    fn source_using_index(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<SourceUsingIndex>> {
        self.cached_budgeted_read(
            &self.source_using_index_by_file,
            file,
            || {
                #[cfg(any(test, feature = "test-support"))]
                self.source_using_index_build_count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                build_source_using_index(self, token, file)
            },
            cache::source_using_index_bytes,
        )
    }

    fn file_source(&self, file: &ProjectFile) -> Option<String> {
        let (source, cause) =
            brokk_bifrost_analysis::analyzer::i_analyzer::capture_read_execution_cause(
                self,
                || self.inner.file_source(file),
            );
        if source.is_none() {
            self.record_query_incomplete(match cause {
                Some(cause) => {
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::with_cause(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::CppSourceUnavailable, cause),
                        scope: brokk_bifrost_analysis::analyzer::QueryReadIncomplete::GLOBAL_STOP,
                    }
                }
                None => {
                    brokk_bifrost_analysis::analyzer::QueryReadIncomplete::StructureUnavailable(
                        file.clone(),
                    )
                }
            });
        }
        source
    }

    fn prepared_syntax(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>> {
        CppAnalyzer::prepared_syntax(self, token, file)
    }

    fn cpp_field_linkage(&self, code_unit: &CodeUnit) -> Option<CppFieldLinkage> {
        if !code_unit.is_field() {
            return None;
        }
        let metadata = CppAnalyzer::signature_metadata_limited(self, code_unit, 2);
        metadata
            .complete
            .then_some(metadata.rows)
            .into_iter()
            .flatten()
            .find_map(|metadata| metadata.cpp_field_linkage())
    }

    fn cached_unconditional_include_reachability(
        &self,
        first: &ProjectFile,
        donor_source: &ProjectFile,
        reference_file: &ProjectFile,
    ) -> Option<bool> {
        self.observe_compile_context_inputs();
        self.unconditional_include_reachability.read(
            &memo_attribution(self),
            |memo| {
                memo.get(&(first.clone(), donor_source.clone(), reference_file.clone()))
                    .map(|value| **value)
            },
            |_| self.compile_context_authority_inputs(),
        )
    }

    fn cache_unconditional_include_reachability(
        &self,
        first: &ProjectFile,
        donor_source: &ProjectFile,
        reference_file: &ProjectFile,
        reaches: bool,
    ) {
        let cache_fill = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);

        let scope = AnalyzerQueryScope::new(self);
        if scope.read_completion().is_err() || !cache_fill.is_complete() {
            return;
        }

        self.observe_compile_context_inputs();
        self.unconditional_include_reachability.read(
            &memo_attribution(self),
            |memo| {
                memo.insert(
                    (first.clone(), donor_source.clone(), reference_file.clone()),
                    reaches,
                )
            },
            |_| self.compile_context_authority_inputs(),
        );
    }

    fn recovered_export_class_index(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<CppRecoveredExportClassIndex>> {
        self.cached_budgeted_read(
            &self.recovered_export_class_index_by_file,
            file,
            || {
                let Some(prepared) = self.prepared_syntax(token, file) else {
                    return CppRecoveredExportClassIndex::default();
                };
                CppRecoveredExportClassIndex::build(prepared.tree().root_node(), prepared.source())
            },
            CppRecoveredExportClassIndex::allocated_bytes,
        )
    }

    fn orphaned_namespace_scopes(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Arc<brokk_bifrost_core::retention_budget::Accounted<OrphanedNamespaceScopeIndex>> {
        self.cached_budgeted_read(
            &self.orphaned_namespace_scopes_by_file,
            file,
            || {
                let Some(prepared) = self.prepared_syntax(token, file) else {
                    return OrphanedNamespaceScopeIndex::default();
                };
                OrphanedNamespaceScopeIndex::build(prepared.tree().root_node(), prepared.source())
            },
            OrphanedNamespaceScopeIndex::allocated_bytes,
        )
    }

    fn cached_class_declaration_strength(
        &self,
        candidate: &CodeUnit,
    ) -> Option<CppClassDeclarationStrength> {
        self.class_declaration_strength.read(
            &memo_attribution(self),
            |memo| memo.get(candidate).map(|value| **value),
            |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
        )
    }

    fn cache_class_declaration_strength(
        &self,
        candidate: &CodeUnit,
        strength: CppClassDeclarationStrength,
    ) {
        let cache_fill = brokk_bifrost_analysis::analyzer::common::QueryCacheFill::new(self);

        let scope = AnalyzerQueryScope::new(self);
        if scope.read_completion().is_err() || !cache_fill.is_complete() {
            return;
        }

        self.class_declaration_strength.read(
            &memo_attribution(self),
            |memo| {
                memo.insert(candidate.clone(), strength);
            },
            |_| AuthorityInputs::SourceOf(&[Language::Cpp]),
        );
    }

    fn structural_parent_of(&self, code_unit: &CodeUnit) -> Option<CodeUnit> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CppAnalyzer::structural_parent_of(self, token, code_unit)
    }

    fn template_metadata(
        &self,
        code_unit: &CodeUnit,
    ) -> Option<brokk_bifrost_core::analyzer::model::CppTemplateMetadata> {
        CppAnalyzer::template_metadata(self, code_unit)
    }

    fn compile_contexts_for(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_cpp::compile_context::CppCompileContextView {
        CppAnalyzer::compile_contexts_for(self, file)
    }

    /// Ascending by path, which the index's ordinal contract already
    /// guarantees: ordinals are positions in a sorted unit list.
    fn reaching_translation_units(&self, file: &ProjectFile) -> Vec<ProjectFile> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        self.transitive_reaching_translation_units(token, file)
    }

    fn header_uses_c_semantics(&self, file: &ProjectFile) -> bool {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CppAnalyzer::header_uses_c_semantics(self, token, file)
    }

    fn declarations_in_reading(&self, file: &ProjectFile, c_semantics: bool) -> BTreeSet<CodeUnit> {
        CppAnalyzer::declarations_in_reading(self, file, c_semantics)
    }

    fn site_equivalent_units(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        CppAnalyzer::site_equivalent_units(self, token, code_unit)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn record_cpp_parent_resolution_for_test(&self) {
        CppAnalyzer::record_cpp_parent_resolution_for_test(self);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn record_cpp_class_strength_parse_for_test(&self) {
        CppAnalyzer::record_cpp_class_strength_parse_for_test(self);
    }

    #[cfg(any(test, feature = "test-support"))]
    fn record_using_guard_context_inspection_for_test(&self) {
        self.using_guard_context_inspection_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The C++ analyzer standing in for the dispatching analyzer.
///
/// Four resolution paths in the graph reach the workspace through the C++
/// analyzer they already hold rather than through the analyzer the query was
/// issued against; before the extraction they passed `&CppAnalyzer` straight
/// into a `&dyn IAnalyzer` parameter, so these three forwarders answer exactly
/// what that coercion did.
impl CppWorkspaceSource for CppAnalyzer {
    fn import_statements(&self, file: &ProjectFile) -> Vec<String> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        self.import_statements_from_projection(token, file)
    }

    fn definitions_by_name(
        &self,
        _token: QueryToken<'_>,
        name: &brokk_bifrost_core::analyzer::fq_name::FqName,
    ) -> Vec<CodeUnit> {
        crate::analyzer::usages::cpp_graph::relational_exact_definitions(self, name)
    }

    fn definitions_by_identifier(
        &self,
        _token: QueryToken<'_>,
        name: &brokk_bifrost_core::analyzer::fq_name::FqName,
    ) -> Vec<CodeUnit> {
        crate::analyzer::usages::cpp_graph::relational_identifier_definitions(self, name)
    }
}

impl CodeUnitIndex for CppAnalyzer {
    brokk_bifrost_analysis::delegate_inner_methods! {
        /// Forwarded so the request-scoped memo on the inner analyzer answers
        /// (#2679); the trait default would rebuild uncached per call.
        fn class_range_index(
        &self,
        file: &ProjectFile,
    ) -> std::sync::Arc<brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn enclosing_code_unit(
        &self,
        file: &ProjectFile,
        range: &brokk_bifrost_analysis::analyzer::Range,
    ) -> Option<CodeUnit>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn enclosing_code_unit_for_lines(
            &self,
            file: &ProjectFile,
            start_line: usize,
            end_line: usize,
        ) -> Option<CodeUnit>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn top_level_declarations(&self, file: &ProjectFile) -> Vec<CodeUnit>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn summary_file_projection(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_analysis::analyzer::SummaryFileProjection>>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn analyzed_files(&self) -> Vec<ProjectFile>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn indexed_source(&self, file: &ProjectFile) -> Option<String>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn owns_source_file(&self, file: &ProjectFile) -> bool;
        fn indexed_source_files(&self) -> brokk_bifrost_analysis::analyzer::QueryBatch<ProjectFile>;
        fn known_refused_sources(&self) -> Vec<(Language, brokk_bifrost_core::analyzer::query_batch::KnownNonIndexedFile)>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn indexed_blob_oid(&self, file: &ProjectFile) -> Option<brokk_bifrost_analysis::analyzer::Oid>;
    }

    /// #1970/#3287: the `cpp` row-set answers for a header's C++ reading only,
    /// so a declaration site the C reading alone names -- the members of an
    /// anonymous aggregate, and the receiver its declarator names -- is
    /// addressable at no location without this union.
    fn location_declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        let mut declarations = self.inner.location_declarations(file);
        declarations.extend(self.c_reading_only_site_declarations(token, file));
        declarations
    }

    fn location_ranges(
        &self,
        code_unit: &CodeUnit,
    ) -> Vec<brokk_bifrost_core::analyzer::model::Range> {
        let ranges = self.inner.location_ranges(code_unit);
        if !ranges.is_empty() {
            return ranges;
        }
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        // #1970: a unit only the C reading of a header mints has no `cpp` rows
        // at all, so the store cannot answer for it.
        self.c_reading_ranges(token, code_unit).unwrap_or(ranges)
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn indexed_source_matches(&self, file: &ProjectFile, source: &str) -> bool;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn is_analyzed(&self, file: &ProjectFile) -> bool;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn retain_analyzed(&self, candidates: &[ProjectFile]) -> Vec<ProjectFile>;
    }

    fn declarations_for_files_answer(
        &self,
        files: &[ProjectFile],
    ) -> brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome<Vec<CodeUnit>> {
        use brokk_bifrost_core::analyzer::query_read_incomplete::LookupOutcome;
        brokk_bifrost_analysis::analyzer::i_analyzer::capture_lookup_answer(self, || {
            // Both cpp and cpp:c readings are header-blob owned (adapter's
            // parse_file_with_projections); no including TU is a dependency.
            // Macro-composed fields additionally depend on this owner's include
            // closure, even when the caller subsequently excludes field units.
            match self.inner.declarations_for_files_answer(files) {
                LookupOutcome::Found(mut units) => {
                    for file in files {
                        if self.inner.live_snapshot().oid_for_path(file).is_none() {
                            continue;
                        }
                        let Some(dependencies) = self.macro_field_dependency_files(file) else {
                            return LookupOutcome::Incomplete(brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::Cancelled);
                        };
                        // Macro donors must have selected complete products too;
                        // do not let native-source recovery hide a missing publication.
                        if let LookupOutcome::Incomplete(reason) =
                            self.inner.declarations_for_files_answer(&dependencies)
                        {
                            return LookupOutcome::Incomplete(reason);
                        }
                        // Use the indexed owner units already read above. The legacy
                        // macro memo obtains owners through untyped declarations(file),
                        // whose missing-state recovery is outside this strict API.
                        let owners = units
                            .iter()
                            .filter(|unit| unit.source() == file)
                            .cloned()
                            .collect::<Vec<_>>();
                        units.extend(
                            self.compose_macro_fields(file, || owners)
                                .into_iter()
                                .map(|field| field.unit),
                        );
                    }
                    units.sort();
                    units.dedup();
                    LookupOutcome::Found(units)
                }
                outcome => outcome,
            }
        })
    }

    /// #1970: the relational workspace snapshot mounts a header's published C
    /// reading under `cpp:c`, so the generic declaration scan returns both
    /// identities of one declaration site without a Rust-side workspace map.
    fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        let mut declarations = self.inner.all_declarations().collect::<Vec<_>>();
        declarations.extend(
            self.all_macro_composed_fields()
                .iter()
                .map(|field| field.unit.clone()),
        );
        declarations.sort();
        declarations.dedup();
        Box::new(declarations.into_iter())
    }

    fn declarations_sharing_name(&self, unit: &CodeUnit) -> Vec<CodeUnit> {
        let mut declarations = self.inner.declarations_sharing_name(unit);
        declarations.extend(
            self.all_macro_composed_fields()
                .iter()
                .filter(|field| field.unit.identifier() == unit.identifier())
                .map(|field| field.unit.clone()),
        );
        declarations.sort();
        declarations.dedup();
        declarations
    }

    fn declarations(&self, file: &ProjectFile) -> BTreeSet<CodeUnit> {
        let mut declarations = self.inner.declarations(file);
        declarations.extend(
            self.macro_composed_fields(file)
                .iter()
                .map(|field| field.unit.clone()),
        );
        declarations
    }

    fn declares(&self, file: &ProjectFile, unit: &CodeUnit) -> bool {
        self.inner.declares(file, unit)
            || self
                .macro_composed_fields(file)
                .iter()
                .any(|field| &field.unit == unit)
    }

    fn materialization_records(
        &self,
        file: &ProjectFile,
    ) -> Vec<brokk_bifrost_core::analyzer::structural::materialization::MaterializationRecord> {
        self.inner.materialization_records(file)
    }

    fn parse_completeness(
        &self,
        file: &ProjectFile,
    ) -> brokk_bifrost_core::analyzer::model::ParseCompleteness {
        self.inner.parse_completeness(file)
    }

    fn definitions(&self, fq_name: &str) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
        let _scope = brokk_bifrost_core::profiling::scope(format!("cpp.definitions[{fq_name}]"));
        Box::new(
            self.relational_definitions_for_rendered_name(fq_name)
                .into_iter(),
        )
    }

    fn definitions_by_structured_name(
        &self,
        fq_name: &brokk_bifrost_core::analyzer::fq_name::FqName,
        language: Language,
    ) -> Vec<CodeUnit> {
        debug_assert_eq!(language, Language::Cpp);
        self.relational_definition_values(
            brokk_bifrost_core::analyzer::RelationalName::stable(fq_name.clone()),
            brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::ExactName,
        )
    }

    fn direct_children(&self, code_unit: &CodeUnit) -> Vec<CodeUnit> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        let children = self.inner.direct_children(code_unit);
        let mut children = children;
        children.extend(self.macro_composed_fields_for_owner(code_unit));
        children.sort();
        children.dedup();
        if !children.is_empty() {
            return children;
        }
        // #1970: a unit only the C reading of a header mints has no `cpp` rows
        // at all, so the store cannot answer for it.
        self.c_reading_children(token, code_unit)
            .unwrap_or(children)
    }

    fn ranges(&self, code_unit: &CodeUnit) -> Vec<brokk_bifrost_core::analyzer::model::Range> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        let ranges = self.inner.ranges(code_unit);
        if !ranges.is_empty() {
            return ranges;
        }
        if let Some(generated) = self
            .macro_composed_fields(code_unit.source())
            .iter()
            .find(|candidate| candidate.unit == *code_unit)
        {
            return generated.ranges.clone();
        }
        // #1134: a re-keyed reconciled definition (canonical identity, real
        // `.cpp` source) is not itself in the store; its ranges live under the
        // provisional identity extraction assigned it.
        if let Some(provisional) = self.reconciled_provisional(code_unit) {
            return self.inner.ranges(&provisional);
        }
        // #1970: likewise for a unit only the C reading of a header mints.
        self.c_reading_ranges(token, code_unit).unwrap_or(ranges)
    }

    fn ranges_with_limit(
        &self,
        code_unit: &CodeUnit,
        max_ranges: usize,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> (Vec<brokk_bifrost_core::analyzer::model::Range>, usize, bool) {
        if let Some(field) = self
            .macro_composed_fields(code_unit.source())
            .iter()
            .find(|candidate| candidate.unit == *code_unit)
        {
            let total = field.ranges.len();
            let returned = field.ranges.iter().take(max_ranges).cloned().collect();
            return (
                returned,
                total,
                total <= max_ranges && !cancellation.is_cancelled(),
            );
        }
        let physical = self.reconciled_provisional_with_cancellation(code_unit, Some(cancellation));
        self.inner.ranges_with_limit(
            physical.as_ref().unwrap_or(code_unit),
            max_ranges,
            cancellation,
        )
    }

    fn signatures(&self, code_unit: &CodeUnit) -> Vec<String> {
        let signatures = self.inner.signatures(code_unit);
        if !signatures.is_empty() {
            return signatures;
        }
        code_unit
            .signature()
            .map(str::to_string)
            .into_iter()
            .collect()
    }

    fn signature_metadata(&self, code_unit: &CodeUnit) -> Vec<SignatureMetadata> {
        let mut metadata = self.inner.signature_metadata(code_unit);
        if !metadata.is_empty() {
            self.reconcile_member_modifiers(code_unit, &mut metadata);
            self.reconcile_member_dispatch_extensibility(code_unit, &mut metadata);
            return metadata;
        }
        // #1134: a re-keyed reconciled definition carries the same signature
        // metadata as the provisional definition it stands in for, so its
        // callable role (`Definition`) and external linkage are visible to the
        // decl/def unification evidence -- otherwise the header declaration and
        // the `.cpp` definition are misread as an ambiguous cross-file duplicate.
        // Stored units always return non-empty here, so this never re-enters the
        // lazily-built index during its own construction.
        if let Some(provisional) = self.reconciled_provisional(code_unit) {
            let mut metadata = self.inner.signature_metadata(&provisional);
            self.reconcile_member_modifiers(code_unit, &mut metadata);
            self.reconcile_member_dispatch_extensibility(code_unit, &mut metadata);
            return metadata;
        }
        metadata
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn languages(&self) -> BTreeSet<Language>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn project(&self) -> &dyn Project;
    }

    /// See [`CodeUnitIndex::all_declarations`] above: both identities of a
    /// C-attributed header's declaration site are listed (#1970).
    fn get_all_declarations(&self) -> Vec<CodeUnit> {
        self.all_declarations().collect()
    }

    fn get_skeleton(&self, code_unit: &CodeUnit) -> Option<String> {
        self.inner.get_skeleton(code_unit)
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn get_skeleton_header(&self, code_unit: &CodeUnit) -> Option<String>;
    }

    fn get_source(&self, code_unit: &CodeUnit, include_comments: bool) -> Option<String> {
        if let Some(field) = self
            .macro_composed_fields(code_unit.source())
            .iter()
            .find(|candidate| candidate.unit == *code_unit)
        {
            let source = self.inner.file_source(code_unit.source())?;
            let range = field.ranges.first()?;
            return source
                .get(range.start_byte..range.end_byte)
                .map(str::to_string);
        }
        self.inner.get_source(code_unit, include_comments)
    }

    fn get_sources(&self, code_unit: &CodeUnit, include_comments: bool) -> BTreeSet<String> {
        if let Some(source) = self.get_source(code_unit, include_comments) {
            return std::iter::once(source).collect();
        }
        self.inner.get_sources(code_unit, include_comments)
    }

    fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
        let mut definitions = self.inner.search_definitions(pattern, auto_quote);
        self.extend_with_macro_composed_fields(&mut definitions, |unit| unit.fq_name() == pattern);
        definitions
    }

    fn search_definitions_by_suffix_pattern(
        &self,
        pattern: &str,
        terminal_identifiers: &[String],
        language: Language,
    ) -> BTreeSet<CodeUnit> {
        let mut definitions = self.inner.search_definitions_by_suffix_pattern(
            pattern,
            terminal_identifiers,
            language,
        );
        self.extend_with_macro_composed_fields(&mut definitions, |unit| {
            terminal_identifiers
                .iter()
                .any(|identifier| unit.identifier() == identifier)
                && unit.fq_name().ends_with(pattern)
        });
        definitions
    }

    fn lookup_candidates_by_short_name(&self, symbol: &str) -> BTreeSet<CodeUnit> {
        let mut candidates = self.inner.lookup_candidates_by_short_name(symbol);
        self.extend_with_macro_composed_fields(&mut candidates, |unit| {
            unit.short_name() == symbol || unit.fq_name() == symbol
        });
        candidates
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn has_complete_symbol_lookup_index(&self) -> bool;
    }

    fn lookup_candidates_by_identifier(&self, identifier: &str) -> BTreeSet<CodeUnit> {
        self.relational_definitions_for_identifier(identifier)
            .into_iter()
            .collect()
    }
}

impl IAnalyzer for CppAnalyzer {
    fn ensure_resolution_for_tool(
        &self,
        build: &brokk_bifrost_analysis::CancellationToken,
        wait: &brokk_bifrost_analysis::CancellationToken,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        self.inner.ensure_resolution_for_tool(build, wait)
    }

    brokk_bifrost_analysis::forward_query_read_ledger!();

    brokk_bifrost_analysis::delegate_inner_procedure_fact_methods!();

    fn cpp_source(&self) -> Option<&dyn brokk_bifrost_cpp::graph_support::CppSource> {
        Some(self)
    }

    fn file_declared_scalar_types(
        &self,
        file: &ProjectFile,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Option<brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarBindings> {
        Some(self.declared_scalar_types(file, procedure, prepared))
    }

    fn cpp_initializer_candidates(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<brokk_bifrost_core::analyzer::cpp_facts::CppInitializerCandidates> {
        Some(initializer_facts::cpp_initializer_candidates(
            workspace,
            procedure,
            cancellation,
        ))
    }

    fn c_assignment_candidates(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<brokk_bifrost_analysis::analyzer::assignment_facts::CAssignmentCandidates> {
        Some(expression_branch_facts::c_assignment_candidates(
            workspace,
            procedure,
            cancellation,
        ))
    }

    fn cpp_overwritten_local_candidates(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<OverwrittenLocalCandidates> {
        Some(expression_branch_facts::cpp_overwritten_local_candidates(
            workspace,
            procedure,
            cancellation,
        ))
    }

    fn cpp_provenance_for_anchor(
        &self,
        workspace: &WorkspaceAnalyzer,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle,
        anchor: Range,
        rule: brokk_bifrost_core::analyzer::cpp_facts::CppProvenanceRule,
        modeled_key: Option<
            &brokk_bifrost_analysis::analyzer::usages::effects::ModeledProcedureKey,
        >,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<brokk_bifrost_core::analyzer::cpp_facts::CppProvenanceOutcome> {
        Some(provenance_facts::cpp_provenance_for_anchor_with_model_key(
            workspace,
            procedure,
            anchor,
            rule,
            modeled_key,
            cancellation,
        ))
    }

    fn cpp_range_fact(
        &self,
        analyzer: &dyn IAnalyzer,
        rule: brokk_bifrost_core::analyzer::cpp_facts::CppRangeRule,
        file: &ProjectFile,
        range: Range,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<brokk_bifrost_analysis::analyzer::i_analyzer::CppRangeFactResult> {
        use brokk_bifrost_core::analyzer::cpp_facts::CppRangeRule;
        let fact = match rule {
            CppRangeRule::BadStrncpySize => range_facts::bad_strncpy_size,
            CppRangeRule::InconsistentLoopDirection => range_facts::inconsistent_loop_direction,
            CppRangeRule::UnsafeArrayForDaysOfTheYear => {
                range_facts::unsafe_array_for_days_of_the_year
            }
            CppRangeRule::NetworkToHostFunctionAsArrayBound => {
                range_facts::network_to_host_function_as_array_bound
            }
        };
        Some(fact(analyzer, file, range, cancellation))
    }

    fn cpp_native_result_obligation(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        result_ordinal: u32,
    ) -> Option<CppNativeObligationProof> {
        Some(cpp_native_result_obligation(
            analyzer,
            target,
            result_ordinal,
        ))
    }

    fn cpp_expression_source_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::cpp_facts::CppExpressionSourceFacts>> {
        let source = self.inner.file_source(file)?;
        Some(Arc::new(
            brokk_bifrost_cpp::source_facts::parse_cpp_expression_source_facts(&source),
        ))
    }

    fn statement_source_facts(
        &self,
        file: &ProjectFile,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::statement_facts::StatementFactRows>> {
        let source = self.file_source(file)?;
        Some(self.statement_facts_for(file, &source))
    }

    fn cpp_class_source_facts(
        &self,
        file: &ProjectFile,
    ) -> Option<Arc<brokk_bifrost_core::analyzer::cpp_facts::CppClassFactRows>> {
        let source = self.inner.file_source(file)?;
        Some(Arc::new(
            brokk_bifrost_cpp::source_facts::parse_cpp_class_fact_rows(&source),
        ))
    }

    fn cpp_class_declaration_source_facts(
        &self,
        token: QueryToken<'_>,
        file: &ProjectFile,
    ) -> Option<Arc<Vec<brokk_bifrost_core::analyzer::cpp_facts::CppDeclarationSourceFact>>> {
        let source = self.declaration_source_facts(token, file)?;
        Some(Arc::new(source.facts.declarations.clone()))
    }

    fn source_file_inventory(
        &self,
    ) -> brokk_bifrost_core::analyzer::query_batch::QueryBatch<ProjectFile> {
        self.inner.source_file_inventory()
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn active_query_cancellation(&self) -> Option<crate::CancellationToken>;
    }

    fn active_query_semantic_model_input(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput> {
        self.inner.active_query_semantic_model_input()
    }

    fn active_query_semantic_model_overlay_read(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic_model::runtime::SemanticModelOverlayRead>
    {
        self.inner.active_query_semantic_model_overlay_read()
    }

    fn active_query_semantic_model_overlay(
        &self,
    ) -> Option<
        Option<
            Arc<brokk_bifrost_analysis::analyzer::semantic_model::overlay::SemanticModelOverlay>,
        >,
    > {
        self.inner.active_query_semantic_model_overlay()
    }

    fn active_query_semantic_model_snapshot(
        &self,
    ) -> Option<Option<Arc<brokk_bifrost_analysis::analyzer::semantic_model::runtime::ActiveSemanticModelSnapshot>>>{
        self.inner.active_query_semantic_model_snapshot()
    }

    fn begin_streaming_file_read(&self, file: &ProjectFile) {
        self.inner.begin_streaming_file_read(file);
    }

    fn end_streaming_file_read(&self, file: &ProjectFile) {
        self.inner.end_streaming_file_read(file);
    }

    fn relational_definition_batch(
        &self,
        requests: &[brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionRequest],
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome {
        let outcome =
            brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionLookup::batch(
                &self.inner,
                requests,
                cancellation,
            );
        let brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Complete(
            mut results,
        ) = outcome
        else {
            return outcome;
        };
        assert_eq!(results.len(), requests.len());

        let mut macro_owner_names = requests
            .iter()
            .filter(|request| {
                !matches!(
                    request.query,
                    brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::NormalizedName
                )
            })
            .filter(|request| {
                matches!(
                    request.language_scope,
                    brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Workspace
                        | brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Language(Language::Cpp)
                )
            })
            .filter_map(Self::macro_composed_field_owner_name)
            .collect::<Vec<_>>();
        let mut seen_macro_owner_names = HashSet::default();
        macro_owner_names.retain(|name| seen_macro_owner_names.insert(name.clone()));
        let mut macro_owner_files: HashMap<
            brokk_bifrost_core::analyzer::RelationalName,
            Vec<ProjectFile>,
        > = HashMap::default();
        if !macro_owner_names.is_empty() {
            let owner_requests = macro_owner_names
                .iter()
                .enumerate()
                .map(
                    |(ordinal, owner_name)| brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionRequest {
                        ordinal,
                        language_scope: brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Language(
                            Language::Cpp,
                        ),
                        name: owner_name.clone(),
                        query: brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::ExactName,
                    },
                )
                .collect::<Vec<_>>();
            let owner_results = match brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionLookup::batch(
                &self.inner,
                &owner_requests,
                cancellation,
            ) {
                brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Complete(results) => results,
                brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled => {
                    return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled;
                }
                brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Failed(error) => {
                    return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Failed(error);
                }
            };
            assert_eq!(owner_results.len(), owner_requests.len());
            for result in owner_results {
                let owner_name = macro_owner_names
                    .get(result.ordinal)
                    .expect("a macro-field owner query returned an unknown ordinal")
                    .clone();
                let brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue::Definitions(owners) = result.value
                else {
                    panic!("a macro-field owner query returned the wrong value shape");
                };
                let mut owner_files = owners
                    .into_iter()
                    .filter(CodeUnit::is_class)
                    .map(|owner| owner.source().clone())
                    .collect::<Vec<_>>();
                owner_files.sort();
                owner_files.dedup();
                assert!(
                    macro_owner_files.insert(owner_name, owner_files).is_none(),
                    "a macro-field owner query returned one ordinal twice"
                );
            }
        }

        for (request, result) in requests.iter().zip(&mut results) {
            if cancellation.is_cancelled() {
                return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled;
            }
            if !matches!(
                request.language_scope,
                brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Workspace
                    | brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Language(Language::Cpp)
            ) {
                continue;
            }

            match &mut result.value {
                brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue::Definitions(units) => {
                    let additions = units
                        .iter()
                        .flat_map(|unit| {
                            self.reconciled_definitions_with_cancellation(
                                &unit.fq_name(),
                                Some(cancellation),
                            )
                            .rekeyed
                            .clone()
                        })
                        .filter(|unit| self.inner.unit_matches_relational_request(unit, request))
                        .collect::<Vec<_>>();
                    units.extend(additions);
                    for unit in units.iter_mut() {
                        *unit = self.canonical_code_unit(unit, Some(cancellation));
                    }
                    let macro_fields_can_match = match &request.query {
                        brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::ExactName
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::NormalizedName
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::StructuralChildren
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::StructuralMembers {
                            ..
                        }
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::VisibleMembers { .. } => {
                            Self::macro_composed_field_owner_name(request).is_some()
                        }
                        brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::Identifier { .. }
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::IdentifierPrefix { .. } => {
                            true
                        }
                        _ => false,
                    };
                    if !macro_fields_can_match {
                        units.sort();
                        units.dedup();
                        continue;
                    }
                    let macro_composed_fields = match &request.query {
                        brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::NormalizedName => {
                            let owner_name = request
                                .name
                                .parent()
                                .expect("a multi-segment normalized name has an owner");
                            match self.macro_composed_fields_for_owner_name(
                                owner_name,
                                brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::NormalizedName,
                                cancellation,
                            ) {
                                Ok(fields) => fields,
                                Err(outcome) => return outcome,
                            }
                        }
                        brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::Identifier {
                            file: Some(file),
                        }
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::IdentifierPrefix {
                            file: Some(file),
                        } => {
                            if cancellation.is_cancelled() {
                                return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled;
                            }
                            self.macro_composed_fields(file).as_ref().to_vec()
                        }
                        brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::ExactName
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::StructuralChildren
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::StructuralMembers {
                            ..
                        }
                        | brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::VisibleMembers { .. } => {
                            let owner_name = Self::macro_composed_field_owner_name(request)
                                .expect("a macro-field-capable structured query has an owner name");
                            let owner_files = macro_owner_files
                                .get(&owner_name)
                                .expect("every macro-field owner has one batched query result");
                            let mut fields = Vec::new();
                            for file in owner_files {
                                if cancellation.is_cancelled() {
                                    return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled;
                                }
                                fields.extend(self.macro_composed_fields(file).iter().cloned());
                            }
                            fields
                        }
                        _ => {
                            let Some(fields) = self.all_macro_composed_fields_while(cancellation)
                            else {
                                return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled;
                            };
                            fields
                        }
                    };
                    units.extend(
                        macro_composed_fields
                            .iter()
                            .filter(|field| {
                                self.inner
                                    .unit_matches_relational_request(&field.unit, request)
                            })
                            .map(|field| field.unit.clone()),
                    );
                    units.sort();
                    units.dedup();
                }
                brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue::CallableFacts(facts) => {
                    let mut declaration_names = facts
                        .iter()
                        .map(|fact| fact.declaration.fq_name())
                        .collect::<Vec<_>>();
                    declaration_names.push(
                        request
                            .name
                            .full_name()
                            .display(brokk_bifrost_core::analyzer::fq_name::segment_interner()),
                    );
                    declaration_names.sort();
                    declaration_names.dedup();
                    let mut additions = Vec::new();
                    for declaration_name in declaration_names {
                        let reconciled = self.reconciled_definitions_with_cancellation(
                            &declaration_name,
                            Some(cancellation),
                        );
                        for rekeyed in &reconciled.rekeyed {
                            if !self.inner.unit_matches_relational_request(rekeyed, request) {
                                continue;
                            }
                            let provisional = reconciled.provisional_of.get(rekeyed).expect(
                                "every reconciled definition records its provisional identity",
                            );
                            let fact_request = brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionRequest {
                                ordinal: 0,
                                language_scope: brokk_bifrost_core::analyzer::definition_lookup::DefinitionLanguageScope::Language(
                                    Language::Cpp,
                                ),
                                name: brokk_bifrost_core::analyzer::RelationalName::stable(
                                    provisional.fq().clone(),
                                ),
                                query: brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionQuery::CallableFacts,
                            };
                            let mut physical_results =
                                match brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionLookup::batch(
                                    &self.inner,
                                    &[fact_request],
                                    cancellation,
                                ) {
                                    brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Complete(results) => {
                                        results
                                    }
                                    brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled => {
                                        return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled;
                                    }
                                    brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Failed(error) => {
                                        return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Failed(
                                            error,
                                        );
                                    }
                                };
                            let physical = physical_results
                                .pop()
                                .expect("one physical callable request returns one result");
                            let brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue::CallableFacts(
                                physical_facts,
                            ) = physical.value
                            else {
                                panic!("a callable request returned the wrong value shape");
                            };
                            additions.extend(physical_facts.into_iter().filter_map(|mut fact| {
                                (fact.declaration == *provisional).then(|| {
                                    fact.declaration = rekeyed.clone();
                                    fact
                                })
                            }));
                        }
                    }
                    facts.extend(additions);
                    for fact in facts.iter_mut() {
                        fact.declaration =
                            self.canonical_code_unit(&fact.declaration, Some(cancellation));
                    }
                }
                brokk_bifrost_core::analyzer::definition_lookup::RelationalDefinitionValue::PackageRelation(_) => {}
            }
            result.value.canonicalize();
        }
        if cancellation.is_cancelled() {
            return brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Cancelled;
        }
        brokk_bifrost_core::analyzer::definition_lookup::RelationalBatchOutcome::Complete(results)
    }

    brokk_bifrost_analysis::forward_file_identity_invalidation!();

    fn working_tree_identity(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_core::gitblob::WorkingTreeIdentity>> {
        self.inner.working_tree_identity()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn test_hooks(&self) -> &dyn brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks {
        self
    }

    fn claimed_files(&self) -> Vec<ProjectFile> {
        self.inner.claimed_files()
    }

    fn workspace_declarations_with_primary_ranges(
        &self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Option<Vec<(CodeUnit, Option<brokk_bifrost_core::analyzer::model::Range>)>> {
        // The usage catalog accepts only classes and callables. Macro-composed
        // C++ fields are intentionally absent from the old per-file summary
        // path and would be filtered after paying to rebuild every file's
        // overlay, so keep this inventory on the persisted inner declarations.
        self.inner
            .workspace_declarations_with_primary_ranges(cancellation)
    }

    fn begin_query(
        &self,
        context: &Arc<brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext>,
    ) {
        self.inner.begin_query(context);
    }

    fn end_query(
        &self,
        context: &Arc<brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryContext>,
    ) {
        self.inner.end_query(context);
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn prefetch_definitions(&self, fq_names: &[String]);
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn workspace_file_index_cell(&self) -> Option<brokk_bifrost_analysis::analyzer::WorkspaceFileIndexCell>;
        fn workspace_file_inventory_cell(&self) -> Option<brokk_bifrost_analysis::analyzer::WorkspaceFileInventoryCell>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn definition_lookup_memo(
        &self,
    ) -> Option<std::sync::Arc<brokk_bifrost_analysis::analyzer::DefinitionLookupMemo>>;
    }

    fn import_statements(&self, file: &ProjectFile) -> Vec<String> {
        let scope = AnalyzerQueryScope::new(self);
        let token = scope.token();
        self.import_statements_from_projection(token, file)
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn compute_cognitive_complexities(&self, file: &ProjectFile) -> Vec<(CodeUnit, u32)>;
    }

    fn update_with_listing(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Self {
        IAnalyzer::update_with_listing_report(self, changed_files, listing).0
    }

    fn update_with_listing_report(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> (
        Self,
        brokk_bifrost_analysis::analyzer::read_verification::UpdateEffects,
    ) {
        brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
            let (inner, effects) = self
                .inner
                .update_with_listing_report(changed_files, listing);
            (
                self.with_updated_inner(inner),
                effects.no_changes_or_unreported(changed_files),
            )
        })
    }

    fn update_all(&self) -> Self {
        self.update_all_with_progress(None)
    }

    fn parse_errors(
        &self,
        file: &ProjectFile,
    ) -> Option<Vec<brokk_bifrost_core::analyzer::model::ParseError>> {
        self.inner.parse_errors(file)
    }

    fn semantic_diagnostics(
        &self,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        // The collector builds the complete report itself: it is the only
        // caller that knows whether a compile command was found, whether its
        // include closure could be reproduced, and which of those failures
        // leaves a name unjudged rather than absent. The blanket
        // workspace-local wrapper would report every one of them as clean.
        let report =
            brokk_bifrost_cpp::diagnostics::collect_cpp_semantic_diagnostics(self, file, source);
        brokk_bifrost_analysis::analyzer::semantic_model::runtime::degrade_pack_gap_absences(
            self, report,
        )
    }

    brokk_bifrost_analysis::delegate_inner_methods! {}

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn is_access_expression(&self, file: &ProjectFile, start_byte: usize, end_byte: usize) -> bool;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn find_nearest_declaration(
            &self,
            file: &ProjectFile,
            start_byte: usize,
            end_byte: usize,
            ident: &str,
        ) -> Option<brokk_bifrost_analysis::analyzer::DeclarationInfo>;
    }

    fn search_symbol_candidates(
        &self,
        patterns: &brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolPatternBatch,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> brokk_bifrost_analysis::analyzer::i_analyzer::SearchSymbolCandidates {
        let scope = AnalyzerQueryScope::new(self);
        let mut candidates =
            self.inner
                .search_symbol_candidates_reconciled(patterns, cancellation, &|unit| {
                    self.canonical_code_unit(unit, cancellation)
                });
        if scope.read_completion().is_err() {
            candidates.complete = false;
        }
        candidates
    }

    fn canonical_code_unit(
        &self,
        unit: &CodeUnit,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> CodeUnit {
        // A namespace-qualified free function has no class owner to reconcile.
        // Use recorded segment kinds, including provisional member owners.
        if !unit.is_callable() || !unit.owner_is_type_scope() {
            return unit.clone();
        }
        if cancellation
            .is_some_and(brokk_bifrost_core::cancellation::CancellationToken::is_cancelled)
        {
            self.record_query_incomplete(
                brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadIncomplete::Cancelled,
            );
            return unit.clone();
        }
        // Cached ownership still depends on this snapshot's C++ content and
        // configuration. Replayable callers must retain that proof on a hit.
        self.inner
            .record_reads(|sink| sink.push(self.inner.scope_read_key()));
        self.reconciled_group_for_key(cpp_reconcile_group_key_for_fq(unit.fq()), cancellation)
            .canonical_of
            .get(unit)
            .cloned()
            .unwrap_or_else(|| unit.clone())
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_alias_provider(&self) -> Option<&dyn TypeAliasProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        Some(self)
    }

    /// C++ spells one callable as a prototype and a separate body, so it
    /// answers the declaration/definition peer relation (#1650). The pairing
    /// and the head/body label both live in `identity`, beside the include
    /// evidence they read.
    fn declaration_definition_peers(
        &self,
        file: &ProjectFile,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::structural::identity_routes::DeclarationDefinitionPeers,
    > {
        Some(identity::cpp_declaration_definition_peers(self, file))
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn structural_fact_providers(
        &self,
    ) -> Vec<&dyn brokk_bifrost_analysis::analyzer::structural::StructuralFactProvider>;
    }

    fn generation_membership(
        &self,
    ) -> &Arc<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::GenerationWorkspaceMembership>
    {
        IAnalyzer::generation_membership(&self.inner)
    }

    fn snapshot_caches(
        &self,
    ) -> Option<&brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerSnapshotCaches> {
        Some(self.inner.snapshot_caches())
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn workspace_content_identities(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::content_identity::WorkspaceContentIdentities>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn workspace_fact_indexes(
        &self,
    ) -> Vec<&dyn brokk_bifrost_analysis::analyzer::read_verification::WorkspaceFactIndex>;
    }

    brokk_bifrost_analysis::delegate_inner_methods! {
        fn contains_tests(&self, file: &ProjectFile) -> bool;
    }

    fn in_test_region(
        &self,
        code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
    ) -> Result<bool, brokk_bifrost_analysis::analyzer::QueryReadIncomplete> {
        self.inner.in_test_region(code_unit)
    }

    fn find_test_assertion_smells(
        &self,
        file: &ProjectFile,
        weights: TestAssertionWeights,
    ) -> Vec<TestAssertionSmell> {
        if !brokk_bifrost_analysis::analyzer::is_test_assertion_candidate(self, file, Language::Cpp)
        {
            return Vec::new();
        }
        // The prepared tree is retained across requests within a byte cap, so a
        // repeated report does not reparse every C++ test file (#7001).
        let scope = AnalyzerQueryScope::new(self);
        let Some(prepared) = self.prepared_syntax(scope.token(), file) else {
            return Vec::new();
        };
        detect_cpp_test_assertion_smells(file, prepared.source(), prepared.tree(), &weights)
    }

    fn find_structural_clone_smells(
        &self,
        file: &ProjectFile,
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        self.find_structural_clone_smells_for_files(std::slice::from_ref(file), weights)
    }

    fn find_structural_clone_smells_for_files(
        &self,
        files: &[ProjectFile],
        weights: CloneSmellWeights,
    ) -> Vec<CloneSmell> {
        let requested_files: Vec<ProjectFile> = files
            .iter()
            .filter(|file| file_language(file) == Language::Cpp)
            .cloned()
            .collect();
        if requested_files.is_empty() {
            return Vec::new();
        }
        let requested_file_set: HashSet<ProjectFile> = requested_files.iter().cloned().collect();

        let mut parser = cpp_clone_parser();
        let corpus_units: Vec<CodeUnit> = self
            .get_all_declarations()
            .into_iter()
            .filter(|code_unit| {
                code_unit.is_function() && requested_file_set.contains(code_unit.source())
            })
            .collect();
        detect_structural_clone_smells_for_corpus(
            self,
            &requested_files,
            &corpus_units,
            weights,
            |code_unit| build_clone_candidate_data(self, code_unit, weights, &mut parser),
        )
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        Some(self)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerTestHooks for CppAnalyzer {
    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn override_claim_receipt_for_test(&self, language: brokk_bifrost_analysis::analyzer::Language, receipt: Option<bool>);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn reset_relational_definition_batch_call_count_for_test(&self);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn relational_definition_batch_call_count_for_test(&self) -> usize;
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn reset_definition_candidates_query_count_for_test(&self);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn definition_candidates_query_count_for_test(&self) -> usize;
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn reset_definition_prefetch_batch_count_for_test(&self);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn definition_prefetch_batch_count_for_test(&self) -> usize;
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn reset_full_declaration_scan_count_for_test(&self);
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn full_declaration_scan_count_for_test(&self) -> usize;
    }

    fn reset_candidate_hydration_count_for_test(&self) {
        self.inner.reset_full_hydration_count_for_test();
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn full_candidate_hydration_count_for_test(&self) -> usize;
    }

    brokk_bifrost_analysis::delegate_inner_test_hook_methods! {
        fn bulk_candidate_hydration_count_for_test(&self) -> usize;
    }

    fn reset_blob_hash_count_for_test(&self) {
        self.inner.reset_blob_hash_count_for_test();
    }

    fn blob_hash_count_for_test(&self) -> usize {
        self.inner.blob_hash_count_for_test()
    }
}

impl TypeAliasProvider for CppAnalyzer {
    fn is_type_alias(&self, code_unit: &CodeUnit) -> bool {
        #[cfg(test)]
        self.type_alias_classification_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.inner.is_type_alias(code_unit)
    }
}

static CPP_USAGE_STRATEGY: CppUsageGraphStrategy = CppUsageGraphStrategy::new();

/// The member identifier every reference to `target` must spell, when the
/// C++ scans give that guarantee.
///
/// A member call or member-field reference is matched on the terminal name of
/// a syntax node, so its identifier is written at every site. Nothing else
/// here is: a type can be reached through an alias declared in a third file,
/// a constructor site spells whatever name the type is reached by, and an
/// `operator`, destructor, or conversion function is recorded under a name its
/// call sites do not write. `None` means no spelling test applies and the
/// whole include closure stays admitted.
fn cpp_spelled_member_identifier<'a>(
    analyzer: &dyn IAnalyzer,
    target: &'a CodeUnit,
) -> Option<&'a str> {
    if !target.is_function() && !target.is_field() {
        return None;
    }
    let owner = analyzer.parent_of(target)?;
    if !owner.is_class() {
        return None;
    }
    let identifier = brokk_bifrost_analysis::analyzer::common::source_identifier_for_target(target);
    // A constructor carries the owner's own identifier, and its sites spell
    // the name the type is reached by, which an alias can change.
    if identifier == owner.identifier() || !cpp_member_is_spelled_at_references(identifier) {
        return None;
    }
    Some(identifier)
}

#[doc(hidden)]
pub struct CppSupport;

struct PreparedResultUse(CppCallResultUseIndex);

impl brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse
    for PreparedResultUse
{
    fn at_span(
        &self,
        start_byte: usize,
        end_byte: usize,
    ) -> Result<
        &brokk_bifrost_analysis::analyzer::CallResultUseSite,
        brokk_bifrost_analysis::analyzer::CallResultUseOpenReason,
    > {
        self.0.at_span(start_byte, end_byte)
    }
}

impl LanguageSupport for CppSupport {
    fn identity_trailing_comma_kinds(&self) -> &'static [&'static str] {
        &["initializer_list"]
    }

    fn identity_keeps_child_wrapper(&self, node: tree_sitter::Node<'_>) -> Option<bool> {
        let (child, kinds): (_, &[&str]) = match node.kind() {
            // `decltype((e))` and a `return (e);` that deduces a
            // `decltype(auto)` type (leading, trailing, lambda or conversion
            // operator) yield a reference for an id-expression or member
            // access. Return statements keep these parentheses in every
            // function rather than detect each deducing declaration form.
            "decltype" | "return_statement" => (
                first_named_child_matching(node, |child| !child.is_extra()),
                &[
                    "identifier",
                    "qualified_identifier",
                    "template_function",
                    "field_expression",
                ],
            ),
            "call_expression" => (
                node.child_by_field_name("function"),
                // Parentheses suppress ADL for an unqualified name and the
                // expansion of a function-like macro named by the final
                // token, which a qualified name can also end with.
                &["identifier", "qualified_identifier", "template_function"],
            ),
            "pointer_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.kind() == "&") =>
            {
                (
                    node.child_by_field_name("argument"),
                    &["qualified_identifier"],
                )
            }
            _ => return Some(false),
        };
        Some(
            wrapper_content(child, self.identity_transparent_wrapper_kinds())?
                .is_some_and(|content| kinds.contains(&content.kind())),
        )
    }

    fn header_body_files_are_related(
        &self,
        analyzer: &dyn IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        left: &ProjectFile,
        right: &ProjectFile,
    ) -> bool {
        crate::analyzer::cpp::identity::cpp_header_body_files_are_related(
            analyzer, token, left, right,
        )
    }

    fn is_main_entry_point(&self, analyzer: &dyn IAnalyzer, candidate: &CodeUnit) -> bool {
        crate::analyzer::usages::cpp_graph::is_cpp_global_main(analyzer, candidate)
    }

    fn macro_lexical_definition(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        root: tree_sitter::Node<'_>,
        source: &str,
        start_byte: usize,
        end_byte: usize,
    ) -> Option<brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalDefinition> {
        crate::analyzer::usages::cpp_graph::macro_lexical::macro_lexical_definition(
            analyzer, file, root, source, start_byte, end_byte,
        )
    }

    fn macro_lexical_references(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        root: tree_sitter::Node<'_>,
        source: &str,
        max_references: usize,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> brokk_bifrost_cpp::graph::resolver::MacroLexicalReferences {
        crate::analyzer::usages::cpp_graph::macro_lexical::macro_lexical_references(
            analyzer,
            file,
            root,
            source,
            max_references,
            cancelled,
        )
    }

    fn macro_lexical_candidate_files(
        &self,
        analyzer: &dyn IAnalyzer,
        definition_file: &ProjectFile,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Vec<ProjectFile> {
        crate::analyzer::usages::cpp_graph::macro_lexical::macro_lexical_candidate_files(
            analyzer,
            definition_file,
            cancellation,
        )
    }

    fn prepare_call_result_use(
        &self,
        root: tree_sitter::Node<'_>,
        source: &str,
    ) -> Option<Box<dyn brokk_bifrost_analysis::analyzer::usages::effects::PreparedCallResultUse>>
    {
        Some(Box::new(PreparedResultUse(CppCallResultUseIndex::new(
            root, source,
        ))))
    }

    /// C++ adopts a file no language owns when an include names it (#1837), so
    /// an omitted file of that kind could be C++ source: the same rule as
    /// `ProjectFile::has_unclaimed_extension` and `claims_included_files`.
    fn is_listing_path(&self, path: &std::path::Path) -> bool {
        Language::from_path(path) == Language::Cpp || Language::path_is_unclaimed(path)
    }

    fn branch_current_object_fields(
        &self,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::structural::branch_relations::BranchCurrentObjectFields,
    > {
        Some(brokk_bifrost_analysis::analyzer::structural::branch_relations::BranchCurrentObjectFields {
            access_kind: "field_expression",
            receiver_field: "argument",
            member_field: "field",
            current_kind: "this",
            parent_kind: "super",
            invocation_kind: "call_expression",
            invocation_target_field: "function",
            storage_ancestors: &["field_declaration"],
        })
    }

    fn policy_lowering_identity(
        &self,
        models: Option<
            &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
        >,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::SemanticAdapterIdentity> {
        Some(semantic::policy_lowering_identity(models))
    }

    fn workspace_fact_answer(
        &self,
        analyzer: &dyn IAnalyzer,
        family: WorkspaceFactFamily,
        language: Language,
        subject: &FactSubject,
    ) -> Option<StableDigest> {
        if family != WorkspaceFactFamily::CppIncludeTargets
            || language != Language::Cpp
            || *subject != FactSubject::Whole
        {
            return None;
        }
        let cpp = resolve_analyzer::<CppAnalyzer>(analyzer)?;
        cpp.include_target_answer()
    }

    fn workspace_semantic_diagnostics(
        &self,
        workspace: &brokk_bifrost_analysis::analyzer::multi_analyzer::MultiAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &ProjectFile,
        source: &str,
    ) -> Option<brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport> {
        let cpp = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<CppAnalyzer>(
            workspace,
        )?;
        let report =
            brokk_bifrost_cpp::diagnostics::collect_cpp_semantic_diagnostics(cpp, file, source);
        Some(
            brokk_bifrost_analysis::analyzer::semantic_model::runtime::degrade_pack_gap_absences(
                workspace, report,
            ),
        )
    }

    fn knowledge(
        &self,
    ) -> &'static dyn brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge {
        &brokk_bifrost_cpp::CppKnowledge
    }

    fn build_analyzer(
        &self,
        project: Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
        config: brokk_bifrost_core::analyzer::config::AnalyzerConfig,
        store_context: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext,
        progress: Option<brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::BuildProgress>,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate,
        brokk_bifrost_analysis::analyzer::store::StoreError,
    > {
        Ok(
            brokk_bifrost_analysis::analyzer::multi_analyzer::AnalyzerDelegate::new(
                CppAnalyzer::new_with_config_store_context(
                    project,
                    config,
                    store_context,
                    progress,
                )?,
            ),
        )
    }

    fn is_configuration_input(&self, file: &ProjectFile) -> bool {
        brokk_bifrost_cpp::compile_context::is_cpp_compile_context_input(file)
    }

    fn procedure_syntax_roles(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles> {
        Some(semantic::PROCEDURE_SYNTAX_ROLES)
    }

    fn focus_resolves_lexically(&self, focus: tree_sitter::Node<'_>) -> bool {
        !cpp_focus_is_non_lexical(focus)
    }

    fn referencing_candidate_files(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        seed_files: &BTreeSet<ProjectFile>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<HashSet<ProjectFile>> {
        let cpp = resolve_analyzer::<CppAnalyzer>(analyzer)?;
        let reached = cpp.with_cpp_import_walk(cancellation, || {
            let mut reached = HashSet::default();
            let mut visited: HashSet<ProjectFile> = seed_files.iter().cloned().collect();
            let mut queue: VecDeque<ProjectFile> = seed_files.iter().cloned().collect();
            while let Some(included_file) = queue.pop_front() {
                if cancellation.is_some_and(|token| token.is_cancelled()) {
                    break;
                }
                for includer in cpp.referencing_files_of(&included_file) {
                    if visited.insert(includer.clone()) {
                        reached.insert(includer.clone());
                        queue.push_back(includer);
                    }
                }
            }
            reached
        });
        let Some(member) = cpp_spelled_member_identifier(analyzer, target) else {
            return Some(reached);
        };
        Some(cpp.files_spelling_member(analyzer, reached, member, cancellation))
    }

    fn signature_metadata_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<SignatureMetadata>> {
        resolve_analyzer::<CppAnalyzer>(analyzer)
            .map(|cpp| cpp.signature_metadata_limited(unit, limit))
    }

    fn signatures_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<String>> {
        resolve_analyzer::<CppAnalyzer>(analyzer).map(|cpp| cpp.signatures_limited(unit, limit))
    }

    fn declaration_ranges_limited(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
        limit: usize,
    ) -> Option<LimitedQueryRows<Range>> {
        resolve_analyzer::<CppAnalyzer>(analyzer).map(|cpp| cpp.ranges_limited(unit, limit))
    }

    fn declaration_navigation_occurrences(
        &self,
        analyzer: &dyn IAnalyzer,
        unit: &CodeUnit,
    ) -> Option<Vec<brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationOccurrence>>
    {
        use brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationOccurrence;

        use brokk_bifrost_analysis::analyzer::languages::DeclarationNavigationRole;

        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;

        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        let scope = AnalyzerQueryScope::new(analyzer);
        let occurrences = resolve_analyzer::<CppAnalyzer>(analyzer)?
            .declaration_navigation_occurrences(scope.token(), unit)?;
        Some(
            occurrences
                .into_iter()
                .map(|occurrence| DeclarationNavigationOccurrence {
                    range: occurrence.range,
                    role: match occurrence.role {
                        CppOccurrenceRole::DeclarationOnly => {
                            DeclarationNavigationRole::Declaration
                        }
                        CppOccurrenceRole::Definition => DeclarationNavigationRole::Definition,
                        CppOccurrenceRole::Both => DeclarationNavigationRole::Both,
                        CppOccurrenceRole::Unknown => DeclarationNavigationRole::Unknown,
                    },
                })
                .collect(),
        )
    }

    fn forward_query_provider<'a>(
        &self,
        analyzer: &'a dyn IAnalyzer,
    ) -> Option<&'a dyn ForwardQueryProvider> {
        brokk_bifrost_analysis::analyzer::multi_analyzer::forward_query_provider::<CppAnalyzer>(
            analyzer,
        )
    }

    fn ecosystem(&self) -> UsageEcosystem {
        UsageEcosystem::Cpp
    }

    fn dependency_pack_resolver(
        &self,
    ) -> Option<&'static dyn brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver>{
        Some(&dependency_packs::CppDependencyResolver)
    }

    fn is_file_dependency_input(&self, path: &std::path::Path) -> bool {
        path == std::path::Path::new("compile_commands.json")
    }

    fn reference_usage_strategy(
        &self,
    ) -> &'static dyn brokk_bifrost_analysis::analyzer::usages::traits::GraphUsageAnalyzer {
        &CPP_USAGE_STRATEGY
    }

    fn reference_graph_backend(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend {
        brokk_bifrost_analysis::analyzer::languages::LanguageGraphBackend::Legacy(&CppEdgePass)
    }

    #[allow(clippy::too_many_arguments)]
    fn definition_lexical_site<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        source: &str,
        tree: Option<&tree_sitter::Tree>,
        site: brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    ) -> std::ops::ControlFlow<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
        brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
    > {
        crate::analyzer::usages::get_definition::cpp::definition_lexical_site(
            analyzer, context, request, source, tree, site,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn definition_lexical_fallback(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        source: &str,
        tree: &tree_sitter::Tree,
        site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        identifier: &str,
    ) -> Option<brokk_bifrost_analysis::analyzer::lexical_definitions::LexicalBindingResolution>
    {
        crate::analyzer::usages::get_definition::cpp::definition_lexical_fallback(
            analyzer, token, file, source, tree, site, identifier,
        )
    }

    fn definition_declaration_site_targets(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        candidate: brokk_bifrost_core::analyzer::model::CodeUnit,
        operation: brokk_bifrost_analysis::navigation::NavigationOperation,
    ) -> Result<
        brokk_bifrost_analysis::analyzer::usages::get_definition::AssociatedNavigationTargets,
        brokk_bifrost_core::analyzer::capabilities::Cancelled,
    > {
        use brokk_bifrost_core::analyzer::query_token::QueryScope;
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::new(analyzer);
        let mut context =
            brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext::new(
                analyzer,
                scope.token(),
            );
        let reference_file = candidate.source().clone();
        let selection = crate::analyzer::usages::get_definition::cpp::select_navigation_targets(
            &mut context,
            token,
            &reference_file,
            &[candidate],
            operation,
        );
        Ok(selection.into())
    }

    fn definition_navigation_selection(
        &self,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'_, '_>,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        definitions: &[brokk_bifrost_core::analyzer::model::CodeUnit],
        operation: brokk_bifrost_analysis::navigation::NavigationOperation,
    ) -> Option<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionNavigationSelection,
    > {
        Some(
            crate::analyzer::usages::get_definition::cpp::select_navigation_targets(
                context,
                token,
                file,
                definitions,
                operation,
            ),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_definition_dispatch<'a>(
        &self,
        analyzer: &'a dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        context: &mut brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionBatchContext<'a, '_>,
        request: &brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionLookupRequest,
        source: &std::sync::Arc<str>,
        tree: &Option<tree_sitter::Tree>,
        site: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
        operation: Option<brokk_bifrost_analysis::navigation::NavigationOperation>,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        go_session: Option<
            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
        >,
    ) -> std::ops::ControlFlow<
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
        brokk_bifrost_analysis::analyzer::usages::get_definition::DefinitionResolution,
    > {
        crate::analyzer::usages::get_definition::cpp::resolve_definition_dispatch(
            analyzer,
            token,
            context,
            request,
            source,
            tree,
            site,
            operation,
            cancellation,
            go_session,
        )
    }

    fn definition_call_reference_candidate(&self, node: tree_sitter::Node<'_>) -> bool {
        crate::analyzer::usages::get_definition::cpp::cpp_call_reference_candidate(node)
    }

    fn definition_boundary_evidence(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
        _token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        file: &brokk_bifrost_core::analyzer::model::ProjectFile,
        name: &str,
        _reuse: &mut brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict,
    ) -> Option<(
        brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus,
        Option<String>,
    )> {
        use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
        Some(
            resolve_analyzer::<crate::analyzer::CppAnalyzer>(analyzer)
                .map(|cpp| {
                    crate::analyzer::cpp::external::external_boundary_evidence(
                        cpp,
                        analyzer
                            .semantic_model_overlay_read()
                            .published()
                            .as_deref(),
                        file,
                        name,
                    )
                })
                .unwrap_or((BoundaryStatus::ExternalUnknown, None)),
        )
    }

    fn declaration_site_at_offset(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        offset: usize,
    ) -> Option<CodeUnit> {
        crate::analyzer::usages::get_definition::cpp::declaration_at_offset(
            analyzer, file, source, offset,
        )
        .map(|(declaration, _, _)| declaration)
    }

    fn navigation_declaration_site_at_offset(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        source: &str,
        offset: usize,
    ) -> Option<CodeUnit> {
        crate::analyzer::usages::get_definition::cpp::declaration_at_offset(
            analyzer, file, source, offset,
        )
        .map(|(declaration, _, _)| declaration)
    }

    fn dead_code(&self) -> DeadCodeSupport {
        DeadCodeSupport {
            strategy: None,
            bulk: Some(&CppDeadCodeBulk),
        }
    }

    fn structural_receiver(&self) -> Option<&'static dyn StructuralReceiverResolver> {
        Some(&CppSupport)
    }

    fn callable_definitions_share_identity_evidence(
        &self,
        analyzer: &dyn IAnalyzer,
        token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
        target: &CodeUnit,
        candidate: &CodeUnit,
    ) -> bool {
        cpp_callable_definitions_share_identity_evidence(analyzer, token, target, candidate)
    }
}

/// Generic lexical lookup is useful for C/C++ parameters and local value
/// references, but it cannot decide names owned by the C++ declaration/member
/// namespaces. Leave those structured sites to `get_definition::cpp`, where
/// receiver identity and declarator roles are available.
fn cpp_focus_is_non_lexical(focus: tree_sitter::Node<'_>) -> bool {
    let declaration_name = cpp_is_declaration_name(focus);
    let mut current = focus;
    while let Some(parent) = current.parent() {
        if parent.kind() == "field_expression"
            && parent.child_by_field_name("field") == Some(current)
        {
            return true;
        }
        if declaration_name {
            // Parameter names are lexical destinations, including names nested
            // under pointer, reference, and function declarators. Other
            // declaration names belong to the structured C++ resolver.
            match parent.kind() {
                "parameter_declaration" | "optional_parameter_declaration" => {
                    return !cpp_parameter_is_callable_binder(parent);
                }
                "declaration"
                | "field_declaration"
                | "function_definition"
                | "type_definition"
                | "alias_declaration"
                | "template_instantiation"
                | "class_specifier"
                | "struct_specifier"
                | "union_specifier"
                | "enum_specifier"
                | "namespace_definition"
                | "namespace_alias_definition"
                | "enumerator" => return true,
                _ => {}
            }
        }
        current = parent;
    }
    declaration_name
}

/// A C++ parameter name is lexical only when its parameter list belongs to a
/// callable declaration, not to a function type nested in a type descriptor or
/// another declarator. Tree-sitter aliases `function_type_declarator` to
/// `function_declarator`, so the ownership edge must be checked rather than the
/// visible node kind alone.
fn cpp_parameter_is_callable_binder(parameter: tree_sitter::Node<'_>) -> bool {
    let Some(parameter_parent) = parameter.parent() else {
        return false;
    };
    let parameter_list = if parameter_parent.kind() == "explicit_object_parameter_declaration" {
        // The explicit-object wrapper owns exactly `this` and this parameter;
        // only its parent can own the real parameter list.
        if parameter_parent.named_child(0).map(|node| node.kind()) != Some("this")
            || parameter_parent.named_child(1) != Some(parameter)
        {
            return false;
        }
        let Some(parameter_list) = parameter_parent.parent() else {
            return false;
        };
        parameter_list
    } else {
        parameter_parent
    };
    if parameter_list.kind() != "parameter_list" {
        return false;
    }
    let Some(declarator) = parameter_list.parent() else {
        return false;
    };

    if matches!(
        declarator.kind(),
        "lambda_declarator" | "abstract_function_declarator"
    ) {
        return declarator.parent().is_some_and(|lambda| {
            lambda.kind() == "lambda_expression"
                && lambda.child_by_field_name("declarator") == Some(declarator)
        });
    }
    if declarator.kind() != "function_declarator" {
        return false;
    }
    if cpp_function_declarator_names_function_value(declarator) {
        return false;
    }
    let mut current = declarator;
    while let Some(owner) = current.parent() {
        if matches!(
            owner.kind(),
            "function_definition" | "declaration" | "field_declaration"
        ) {
            return owner.child_by_field_name("declarator") == Some(current);
        }
        let owns_current = match owner.kind() {
            "pointer_declarator" => owner.child_by_field_name("declarator") == Some(current),
            "reference_declarator" => owner.named_child(0) == Some(current),
            _ => false,
        };
        if !owns_current {
            return false;
        }
        current = owner;
    }
    false
}

/// Parentheses around a pointer-like name make the declaration a function
/// value (for example, `void (*callback)(int nested)`) rather than a callable
/// declaration whose parameters introduce lexical bindings.
fn cpp_function_declarator_names_function_value(declarator: tree_sitter::Node<'_>) -> bool {
    let Some(name_declarator) = declarator.child_by_field_name("declarator") else {
        return false;
    };
    if name_declarator.kind() != "parenthesized_declarator" {
        return false;
    }

    let mut pending = vec![name_declarator];
    while let Some(node) = pending.pop() {
        match node.kind() {
            "pointer_declarator" | "reference_declarator" => return true,
            "parenthesized_declarator" => {
                let mut cursor = node.walk();
                pending.extend(node.named_children(&mut cursor));
            }
            _ => {}
        }
    }
    false
}

struct CppEdgePass;

impl LanguageEdgePass for CppEdgePass {
    fn id(&self) -> EdgePassId {
        EdgePassId::Cpp
    }

    fn excluded_sources(
        &self,
        analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Vec<(brokk_bifrost_core::analyzer::model::ProjectFile, String)>,
    > {
        brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<CppAnalyzer>(analyzer)
            .map_or_else(
                || Ok(Vec::new()),
                |cpp| cpp.inner.selected_graph_source_exclusions(),
            )
    }

    fn edge_sites(&self, ctx: &EdgeSiteScanCtx<'_>) -> Option<LanguageEdgeSites> {
        build_rooted_cpp_usage_edges(ctx.analyzer, ctx.fqns, ctx.keep_file)
            .map(LanguageEdgeSites::Fqn)
    }

    fn edge_weights(&self, ctx: &EdgeWeightScanCtx<'_>) -> Option<LanguageEdgeWeights> {
        build_cpp_usage_edge_weights(ctx.analyzer, ctx.fqns, ctx.keep_file)
            .map(LanguageEdgeWeights::Fqn)
    }
}

impl StructuralReceiverResolver for CppSupport {
    fn resolve_type_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<TypeLookupOutcome> {
        resolve_cpp_type_bounded(
            query.analyzer,
            query.file,
            query.source,
            query.tree,
            query.site,
            query.budget,
            query.cancellation,
        )
    }

    fn resolve_definition_bounded(
        &self,
        query: BoundedReceiverQuery<'_>,
    ) -> BoundedResolution<DefinitionLookupOutcome> {
        resolve_cpp_bounded(
            query.analyzer,
            query.file,
            query.source,
            query.tree,
            query.site,
            query.budget,
            query.cancellation,
        )
    }
}

#[derive(Default)]
struct CppDeadCodeMemo {
    file_count: CaptureScopedMemo<Option<usize>>,
    overloaded_fqns: CaptureScopedMemo<Option<HashSet<String>>>,
}

struct CppDeadCodeBulk;

impl DeadCodeBulkProof for CppDeadCodeBulk {
    fn id(&self) -> EdgePassId {
        EdgePassId::Cpp
    }

    fn new_memo(&self) -> Box<dyn std::any::Any + Send> {
        Box::new(CppDeadCodeMemo::default())
    }

    fn needs_precise_scan(&self, routing: DeadCodeRouting<'_>) -> bool {
        let DeadCodeRouting {
            analyzer,
            candidate,
            file_cap,
            memo,
        } = routing;
        let CppDeadCodeMemo {
            file_count,
            overloaded_fqns,
        } = memo.downcast_mut().expect("C++ bulk memo");
        file_count.read_mut(&memo_attribution(analyzer), |file_count| {
            if *file_count.get_or_insert_with(|| analyzable_file_count(analyzer, Language::Cpp))
                > file_cap
            {
                return true;
            }
            overloaded_fqns.read_mut(&memo_attribution(analyzer), |overloaded_fqns| {
                let empty_overloads = HashSet::default();
                let overloads = if candidate.is_function() {
                    overloaded_fqns
                        .get_or_insert_with(|| overloaded_function_fqns(analyzer, Language::Cpp))
                } else {
                    &empty_overloads
                };
                matches!(
                    dead_code_bulk_eligibility(analyzer, candidate, overloads),
                    CppDeadCodeBulkEligibility::NeedsPrecise
                )
            })
        })
    }

    fn preflight(&self, analyzer: &dyn IAnalyzer) -> DeadCodeBulkPreflight {
        ready_preflight(analyzer, Language::Cpp, "C++")
    }

    fn build(
        &self,
        analyzer: &dyn IAnalyzer,
        candidates: &[CodeUnit],
    ) -> Option<DeadCodeBulkEdges> {
        let nodes = fqn_bulk_nodes(
            analyzer,
            Language::Cpp,
            |unit| unit.is_function() || unit.is_class() || unit.is_field(),
            candidates,
        );
        build_cpp_usage_edges(analyzer, &nodes, |_| true)
            .map(|edges| DeadCodeBulkEdges::Fqn(Arc::new(edges)))
    }
}

impl brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer for CppAnalyzer {
    fn resolution_backfill_provider(
        &self,
    ) -> Option<
        &dyn brokk_bifrost_analysis::analyzer::resolution_backfill::ResolutionBackfillProvider,
    > {
        Some(&self.inner)
    }

    fn analyzer(&self) -> &dyn IAnalyzer {
        self
    }

    fn program_semantics_provider(
        &self,
    ) -> &dyn brokk_bifrost_analysis::analyzer::semantic::ProgramSemanticsProvider {
        self
    }

    fn clone_with_project(
        &self,
        project: Arc<dyn Project>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(CppAnalyzer::clone_with_project(self, project))
    }

    fn clone_for_index_warm(
        &self,
        project: Arc<dyn Project>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(CppAnalyzer::clone_with_project(self, project))
    }

    fn import_analysis_provider(&self) -> Option<&dyn ImportAnalysisProvider> {
        Some(self)
    }

    fn type_hierarchy_provider(&self) -> Option<&dyn TypeHierarchyProvider> {
        IAnalyzer::type_hierarchy_provider(self)
    }

    fn type_alias_provider(
        &self,
    ) -> Option<&dyn brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider> {
        IAnalyzer::type_alias_provider(self)
    }

    fn test_detection_provider(&self) -> Option<&dyn TestDetectionProvider> {
        IAnalyzer::test_detection_provider(self)
    }

    fn update(
        &self,
        changed_files: &BTreeSet<ProjectFile>,
        listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(IAnalyzer::update_with_listing(self, changed_files, listing))
    }

    fn update_all_with_progress(
        &self,
        progress: Option<BuildProgress>,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(CppAnalyzer::update_all_with_progress(self, progress))
    }

    brokk_bifrost_analysis::delegate_generation_membership_updates!(CppAnalyzer);

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn clone_box(
        &self,
    ) -> Box<dyn brokk_bifrost_analysis::analyzer::multi_analyzer::LanguageAnalyzer> {
        Box::new(Clone::clone(self))
    }
}

mod dependency_packs {

    use crate::analyzer::cpp::external::CppDependencyPackAdapter;

    use crate::analyzer::cpp::external::resolve_cpp_semantic_pack_dependencies;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyDiscoveryOutcome;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackAdapter;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyPackLimits;

    use brokk_bifrost_analysis::analyzer::semantic_model::dependency::DependencyResolver;

    use brokk_bifrost_analysis::analyzer::semantic_model::DependencyResolverBounds;

    use brokk_bifrost_analysis::analyzer::workspace::READS_FILES_ONLY;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::project::Project;
    pub(crate) struct CppDependencyResolver;

    impl DependencyResolver for CppDependencyResolver {
        fn adapter(&self) -> &'static dyn DependencyPackAdapter {
            &CppDependencyPackAdapter
        }

        fn dependency_inputs(&self) -> &'static [&'static str] {
            &["compile_commands.json"]
        }

        fn bounds(&self, _config: &AnalyzerConfig) -> DependencyResolverBounds {
            READS_FILES_ONLY
        }

        fn resolve(
            &self,
            _config: &AnalyzerConfig,
            project: &dyn Project,
            _digests: &brokk_bifrost_core::content_digest::ContentDigestCache,
            _verifications: &brokk_bifrost_core::analyzer::external_selection::ToolchainVerifications,
            limits: &DependencyPackLimits,
            cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
        ) -> DependencyDiscoveryOutcome {
            resolve_cpp_semantic_pack_dependencies(project, limits, cancellation)
        }
    }
}

#[cfg(test)]
mod cpp_explicit_object_parameter_tests {

    use crate::analyzer::cpp::cpp_focus_is_non_lexical;

    use crate::analyzer::cpp::cpp_parameter_is_callable_binder;
    use tree_sitter::{Node, Parser};

    fn identifier_at<'tree>(root: Node<'tree>, start: usize, length: usize) -> Node<'tree> {
        root.descendant_for_byte_range(start, start + length)
            .filter(|node| node.kind() == "identifier")
            .expect("identifier at source span")
    }

    fn ancestor<'tree>(mut node: Node<'tree>, kind: &str) -> Node<'tree> {
        while let Some(parent) = node.parent() {
            if parent.kind() == kind {
                return parent;
            }
            node = parent;
        }
        panic!("missing {kind} ancestor")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4407: ABI 15 explicit-object and lambda binders lost callable ownership"
    )]
    fn cpp_explicit_object_parameter_is_lexical_and_preserves_negative_shapes() {
        let source = concat!(
            "struct Visitor {\n",
            "    int visit(this Visitor const& self, int ordinary) {\n",
            "        return self.value + ordinary;\n",
            "    }\n",
            "};\n",
            "using Callback = void (*)(int nested);\n",
            "auto lambda = [](int lambda) { return lambda; };\n",
        );
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .expect("C++ grammar");
        let tree = parser.parse(source, None).expect("C++ parse");
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let root = tree.root_node();

        let receiver = identifier_at(root, source.find("self,").expect("receiver binder"), 4);
        let receiver_parameter = ancestor(receiver, "parameter_declaration");
        assert!(cpp_parameter_is_callable_binder(receiver_parameter));
        assert!(!cpp_focus_is_non_lexical(receiver));

        let receiver_body = identifier_at(
            root,
            source.find("return self").expect("receiver body reference") + "return ".len(),
            4,
        );
        assert!(!cpp_focus_is_non_lexical(receiver_body));

        let function_type_parameter = identifier_at(
            root,
            source.find("nested").expect("function type parameter"),
            6,
        );
        assert!(!cpp_parameter_is_callable_binder(ancestor(
            function_type_parameter,
            "parameter_declaration",
        )));
        assert!(cpp_focus_is_non_lexical(function_type_parameter));

        let lambda_parameter =
            identifier_at(root, source.find("lambda)").expect("lambda parameter"), 6);
        assert!(cpp_parameter_is_callable_binder(ancestor(
            lambda_parameter,
            "parameter_declaration",
        )));
        assert!(!cpp_focus_is_non_lexical(lambda_parameter));
        let lambda_body = identifier_at(
            root,
            source.find("return lambda").expect("lambda body reference") + "return ".len(),
            6,
        );
        assert!(!cpp_focus_is_non_lexical(lambda_body));
    }
}
