// Keep the moved Go regression's original ancestor-relative fixture path.

/// Tests that save an edit to disk and then want the warm analyzer to observe
/// it must not take a request clone: a clone keeps the live snapshot it
/// indexed, while a saved-disk workflow re-lists and re-derives the files.
#[cfg(test)]
pub(crate) trait SavedEditAnalyzer {
    fn with_saved_edits(
        &self,
        project: std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
    ) -> Self;
}

#[cfg(test)]
impl SavedEditAnalyzer for brokk_bifrost_rust_analysis::RustAnalyzer {
    fn with_saved_edits(
        &self,
        _project: std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
    ) -> Self {
        use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
        self.update_all()
    }
}

#[cfg(test)]
impl SavedEditAnalyzer for brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer {
    fn with_saved_edits(
        &self,
        _project: std::sync::Arc<dyn brokk_bifrost_core::analyzer::project::Project>,
    ) -> Self {
        self.update_all()
    }
}
use brokk_bifrost_go_analysis::persist_live_go_sources_for_test;

pub(crate) fn ensure_test_analyzer_resolution(
    analyzer: &dyn brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer,
) {
    let cancellation = brokk_bifrost_core::CancellationToken::new();
    let outcome = analyzer
        .ensure_resolution_for_tool(&cancellation, &cancellation)
        .expect("test resolution");
    assert!(
        matches!(
            outcome,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{outcome:?}"
    );
}

pub(crate) struct StatisticsDisabled {
    previous: Option<std::ffi::OsString>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl StatisticsDisabled {
    pub(crate) fn new() -> Self {
        let lock = brokk_bifrost_store::analyzer::store::planner_statistics::rust_tests_test_support::statistics_env_lock()
            .lock().unwrap_or_else(|error| error.into_inner());
        let previous = std::env::var_os(brokk_bifrost_core::cache_gc::STORE_STATISTICS_ENV);
        // SAFETY: the environment lock is held and nextest isolates this test.
        unsafe { std::env::set_var(brokk_bifrost_core::cache_gc::STORE_STATISTICS_ENV, "off") };
        Self {
            previous,
            _lock: lock,
        }
    }
}

impl Drop for StatisticsDisabled {
    fn drop(&mut self) {
        // SAFETY: the environment lock remains held until this guard is dropped.
        unsafe {
            match &self.previous {
                Some(value) => {
                    std::env::set_var(brokk_bifrost_core::cache_gc::STORE_STATISTICS_ENV, value)
                }
                None => std::env::remove_var(brokk_bifrost_core::cache_gc::STORE_STATISTICS_ENV),
            }
        }
    }
}

fn build_resolution_workspace_for_test(
    project: std::sync::Arc<dyn brokk_bifrost_analysis::analyzer::Project>,
    config: brokk_bifrost_analysis::analyzer::AnalyzerConfig,
    context: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::AnalyzerStoreContext,
) -> Result<
    brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
    brokk_bifrost_analysis::analyzer::store::StoreError,
> {
    use brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome;
    let workspace =
        brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer::build_with_store_context_for_test(
            project, config, context,
        )?;
    let languages = workspace
        .analyzer()
        .languages()
        .into_iter()
        .collect::<Vec<_>>();
    let cancellation = brokk_bifrost_core::CancellationToken::new();
    match workspace.ensure_resolution_for_languages(&languages, &cancellation, &cancellation)? {
        ResolutionEnsureOutcome::Ready(_) => Ok(workspace),
        outcome => Err(brokk_bifrost_analysis::analyzer::store::StoreError::new(
            format!("resolution fixture was not ready: {outcome:?}"),
        )),
    }
}

// Re-execute discovery-sensitive goldens without changing this process's environment.
fn run_with_empty_java_home(test: &str) -> bool {
    if std::env::var_os("JAVA_HOME").is_some_and(|home| home.is_empty()) {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", test, "--nocapture"])
        .env("JAVA_HOME", "")
        .output()
        .expect("run no-JDK golden in a child process");
    assert!(
        output.status.success(),
        "{test}: stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    true
}

/// One concrete store as the engine-visible shared handle analysis holds.
#[cfg(any(test, feature = "test-support"))]
/// Runs `test_path` in a child test process with `selector` set to `1` and
/// returns `true`; returns `false` when this process already has the selector,
/// so the caller is that child.
fn run_in_selector_child(selector: &str, test_path: &str) -> bool {
    if std::env::var_os(selector).is_some() {
        return false;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_path, "--nocapture"])
        .env(selector, "1")
        .env("JAVA_HOME", "")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "{output:?}"
    );
    true
}

pub(crate) fn shared_store_for_test(
    store: std::sync::Arc<brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore>,
) -> std::sync::Arc<brokk_bifrost_analysis::analyzer::store::AnalyzerStore> {
    store
}

/// Request canonical replacement rather than adoption of a healthy source.
fn repair_parsed_source<
    A: brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter,
>(
    store: &brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore,
    key: &brokk_bifrost_core::gitblob::BlobKey,
    adapter: &A,
    state: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState,
) -> brokk_bifrost_store::analyzer::store::Result<()> {
    use brokk_bifrost_analysis::analyzer::store_bridge::AnalyzerStoreEngineExt;
    let prepared =
        brokk_bifrost_analysis::analyzer::store::ConcreteAnalyzerStore::prepare_parsed_blob(
            key,
            store.current_generation(&key.lang)?,
            adapter,
            std::sync::Arc::new(state.clone()),
        )?;
    store.ensure_prepared_resolution_epochs(std::slice::from_ref(&prepared))?;
    store.repair_prepared_blob(prepared)
}

mod analyzer_build_state;
mod analyzer_dirty_declarations;
mod analyzer_file_states;
mod canonical_workspace_graph;
mod cpp_bounded;
mod declaration_candidates;
mod declaration_inventory_bounds;
mod declaration_limits;
mod definition_index_inventory;
mod escaped_identifier_rename;
mod extern_crate_native_scope;
mod generation_immutable_reads;
mod go_native_graph;
mod hit_path_read_parity;
mod ignore_membership;
mod point_latency;
mod program_point_selection;
mod python_dependency_discovery_carry;
mod retained_receiver_oracle;
mod retained_source_queries;
mod rust_crate_context;
mod rust_crates;
mod rust_derivation_replay;
mod rust_derivation_verify;
mod rust_manifest_update;
mod rust_native_graph;
mod rust_overlay_read_completion;
mod rust_selected_shadow;
mod rust_summary_legacy_read_gate;
mod rust_topology_coordinate_census;
mod rust_unit_summaries;
mod scoped_selection_listing;
mod site_context;
mod tree_sitter_analyzer;
mod workspace_analyzer_lifecycle;
mod workspace_evidence_boundaries;

mod ruby_definition_lookup;
mod ruby_derived_cache;
mod ruby_finder;
mod ruby_overlay;
mod ruby_source_facts;
mod ruby_store;

mod language_contract;
mod ruby_graph_contract;

mod language_table_epoch;

mod language_table_multi_analyzer;

mod ruby_icfg;

mod ruby_dispatch;

mod ruby_materialization_rows;

mod ruby_call_relations;

mod language_table_source_admission;

mod ruby_call_sites;

mod ruby_trace_boundaries;

mod language_table_usage_cache;

mod language_table_workspace_graph;

mod ruby_reference_edges;

mod csharp_demand;
mod csharp_imports;
mod csharp_namespaces;
mod csharp_parts;
mod csharp_receiver_query;
mod csharp_store;

mod csharp_boundary_trace;
mod csharp_identity_routes;
mod csharp_workspace;
mod php_call_relations;
mod php_derived_cache;
mod php_finder;
mod php_lexical_environment;
mod php_source_facts;
mod php_store;
mod php_trace;

mod php_call_sites;

mod cpp_extraction;

mod cpp_semantic;
mod go_analyzer_semantic_workspace_oracle_escape;
mod python_analyzer_jvm_external;
mod python_analyzer_semantic_icfg;
mod python_analyzer_semantic_model_overlay;
mod python_analyzer_semantic_workspace_oracle_dispatch;
mod python_analyzer_semantic_workspace_oracle_heap;
mod python_analyzer_semantic_workspace_oracle_value_flow;
mod python_analyzer_store;
mod python_analyzer_store_relational_query;
mod python_analyzer_structural_branch_relations;
mod python_analyzer_structural_index;
mod python_analyzer_symbol_lookup;
mod python_analyzer_usages_call_relations;
mod python_analyzer_usages_get_type;
mod python_analyzer_workspace;
mod python_incoming_batch_properties;
mod python_source_facts;

mod js_ts_comment_density;
mod js_ts_direct_callable;
mod js_ts_read_verification;
mod js_ts_resolution_selection;
mod js_ts_semantic_icfg;
mod js_ts_semantic_service;
mod js_ts_semantic_workspace_oracle_dispatch;
mod js_ts_semantic_workspace_oracle_runtime_values;
mod js_ts_semantic_workspace_oracle_runtime_values_cache_tests;
mod js_ts_semantic_workspace_oracle_source;
mod js_ts_source_admission_tests;
mod js_ts_store;
mod js_ts_store_resolution_producer_tests;
mod js_ts_store_source_facts_js_ts_tests;
mod js_ts_structural_branch_relations;
mod js_ts_structural_identity_routes;
mod js_ts_structural_lexical_environment;
mod js_ts_structural_occurrence_rows;
mod js_ts_structural_provider;
mod js_ts_structural_qualified_paths;
mod js_ts_usages_call_relations;
mod js_ts_usages_get_definition;
mod js_ts_usages_receiver_query_tests;
mod js_ts_workspace;
mod line_data_admission;
mod python_analyzer_structural_identity_routes;
mod python_analyzer_structural_lexical_environment;
mod python_analyzer_structural_materialization_rows;
mod python_analyzer_structural_occurrence_rows;
mod python_runtime_values;
mod python_source_admission;

mod rust_analyzer_i_analyzer_read_ledger_scope_tests;

mod rust_analyzer_index_warmer_tests;

mod rust_analyzer_multi_analyzer_tests;

mod rust_analyzer_packs_document_tests;

mod rust_analyzer_semantic_icfg_tests;

mod rust_analyzer_semantic_partial_flow_host_tests;

mod rust_analyzer_semantic_workspace_oracle_dispatch_tests;
mod rust_analyzer_semantic_workspace_oracle_value_flow;

mod rust_analyzer_semantic_workspace_oracle_heap_tests;

mod rust_analyzer_semantic_workspace_oracle_value_flow_tests;

mod rust_analyzer_store_gc_tests;

mod rust_analyzer_store_import_graph_tests;

mod rust_analyzer_store_planner_statistics_tests;

mod rust_analyzer_store_resolution_operation_forward_tests;

mod rust_analyzer_store_resolution_operation_imports_tests;

mod rust_analyzer_store_resolution_operation_rust_reverse_rows_tests;

mod rust_analyzer_store_resolution_operation_unit_summary_tests;

mod rust_analyzer_store_resolution_producer_tests;
mod rust_glob_sources_equivalence_tests;

mod rust_import_provenance_tests;

mod rust_analyzer_store_resolution_publication_tests;

mod rust_analyzer_store_resolution_selection_tests;

mod rust_analyzer_store_resolution_stage_closure_tests;

mod rust_analyzer_store_resolution_stage_lexical_reader_tests;

mod rust_analyzer_store_resolution_stage_projection_tests;

mod rust_analyzer_store_resolution_stage_typed_tests;

mod rust_analyzer_store_resolution_typed_row_evidence_tests;

mod rust_analyzer_store_rust_context_scope_tests;

mod rust_analyzer_store_rust_item_query_plan_tests;

mod rust_analyzer_store_rust_item_source_tests;

mod rust_analyzer_store_rust_macro_context_tests;

mod rust_analyzer_store_rust_module_source_tests;

mod rust_analyzer_store_rust_type_form_tests;

mod rust_analyzer_store_semantic_ir_tests;

mod rust_analyzer_store_source_facts_declaration_visibility_tests;

mod rust_analyzer_store_source_facts_import_read_tests;

mod rust_analyzer_store_source_facts_source_import_path_tests;

mod rust_analyzer_store_tests;

mod rust_analyzer_structural_identity_routes_tests;

mod rust_analyzer_structural_occurrence_rows_tests;

mod rust_analyzer_structural_provider_tests;

mod rust_analyzer_structural_qualified_paths_tests;

mod rust_analyzer_structural_reference_edges_tests;

mod rust_analyzer_tree_sitter_resolution_producer_tests;

mod rust_analyzer_usages_call_relations_tests;

mod rust_analyzer_usages_effects_tests;

mod rust_analyzer_usages_finder_tests;

mod rust_analyzer_usages_get_definition_native_navigation_tests;

mod rust_analyzer_usages_get_definition_tests;

mod rust_analyzer_workspace_tests;

mod rust_path_utils_tests;

mod rust_analyzer_store_native_query_plan_tests_wave2;

mod rust_analyzer_store_resolution_operation_forward_tests_wave2;

mod rust_analyzer_store_resolution_operation_point_latency_wave2;

mod rust_analyzer_store_resolution_operation_privacy_tests_wave2;

mod rust_analyzer_store_resolution_operation_reverse_tests_wave2;

mod rust_analyzer_store_resolution_publication_capsule_authentication_tests_wave2;

mod rust_analyzer_store_resolution_publication_tests_wave2;

mod rust_analyzer_store_resolution_stage_projection_tests_wave2;

mod rust_analyzer_store_resolution_stage_rust_context_tests_wave2;

mod rust_multi_analyzer_support;

mod rust_partial_flow_fixpoint_properties;

mod rust_selection_fixture;

mod go_extraction_extra;

mod go_extraction_global;

mod go_extraction_more;

mod go_fact_resolution;

mod go_publication;

mod go_ruby_scope;

mod go_selection_cache;

mod go_store;

mod go_transfer;

mod rust_analyzer_semantic_workspace_oracle_source_tests_wave3;

mod rust_indirect_file_usage_graph;

mod rust_indirect_semantic_workspace_oracle_dispatch;

mod rust_indirect_store_dependency_file_evidence;

mod rust_indirect_store_gc;

mod rust_indirect_store_planner_statistics;

mod rust_indirect_store_resolution_operation_rust_reverse_rows;

mod rust_indirect_store_rust_crate_binding_index_tests;

mod rust_indirect_store_workspace_inputs;

mod rust_indirect_usages_candidates;

pub mod rust_analyzer_store_resolution_operation_tests;

pub mod go_extraction;

mod jvm_adapter_analyzer_resolution_fact_lowering_package_tests;

mod jvm_adapter_analyzer_store_jvm_package_context_tests;

mod jvm_adapter_analyzer_store_mod_tests;

mod jvm_adapter_analyzer_store_relational_query_tests;

mod jvm_adapter_analyzer_store_resolution_operation_java_tests_root;

mod jvm_name_keyed_gap_tests;

mod jvm_adapter_analyzer_store_resolution_producer_tests_root;

mod jvm_adapter_analyzer_store_resolution_publication_tests_root;

mod jvm_adapter_analyzer_store_source_facts_declaration_visibility_tests_root;

mod jvm_adapter_analyzer_store_source_facts_java_constructor_tests_root;

mod jvm_adapter_analyzer_store_source_facts_java_go_publication_tests_root;

mod jvm_adapter_analyzer_store_source_facts_java_tests_root;

mod jvm_adapter_analyzer_store_source_facts_kotlin_publication_tests_root;

mod jvm_adapter_analyzer_store_source_facts_scala_tests_root;

mod jvm_adapter_analyzer_tree_sitter_resolution_producer_tests_root;

#[doc(hidden)]
pub mod jvm_adapter_more_analyzer_store_resolution_operation_java_tests_root;

mod jvm_adapter_more_analyzer_store_resolution_operation_tests_root;

mod jvm_analyzer_analyzer_definition_lookup_definition_lookup_tests;

mod jvm_analyzer_resolution_fact_reference_edges_tests;

mod jvm_analyzer_store_resolution_lexical_stage_completion_cache_tests;

mod jvm_analyzer_store_resolution_operation_context_tests_root;

mod jvm_analyzer_store_resolution_operation_jvm_context_tests;

mod jvm_analyzer_store_resolution_selection_tests;

mod jvm_analyzer_store_resolution_stage_allocation_tests_root;

mod jvm_analyzer_store_resolution_stage_context_tests_root;

mod jvm_analyzer_store_resolution_stage_frontier_completion_tests;

mod jvm_analyzer_store_resolution_stage_generated_tests_root;

mod jvm_analyzer_store_resolution_stage_lexical_reader_tests_root;

mod jvm_analyzer_store_resolution_stage_projection_tests_root;

mod jvm_analyzer_store_resolution_stage_rust_context_tests_jvm_extraction_tests;

mod jvm_analyzer_store_resolution_stage_typed_tests_root;

mod jvm_analyzer_store_resolution_typed_row_evidence_tests;

mod jvm_analyzer_store_source_facts_declaration_visibility_tests_root;

mod jvm_analyzer_structural_derived_cache_tests;

mod jvm_analyzer_structural_reference_edges_tests;

mod jvm_analyzer_usages_candidates_tests;

mod jvm_analyzer_usages_get_definition_trace_boundary_evidence_tests;

mod jvm_analyzer_usages_member_family_tests;

mod jvm_analyzer_usages_receiver_query_tests_root;

mod jvm_analyzer_usages_workspace_graph_tests;

pub mod jvm_fact_reference_support;

mod jvm_legacy_adapter;

mod jvm_producer_helper;

mod jvm_storage_helper;

mod jvm_registry_analyzer_comment_density_tests;
mod jvm_registry_analyzer_native_points_assignment_value_tests;
mod jvm_registry_analyzer_packs_document_tests;
mod jvm_registry_analyzer_resolution_fact_resolution_call_applicability_tests;
mod jvm_registry_analyzer_resolution_fact_resolution_tests;
mod jvm_registry_analyzer_semantic_model_callable_values_tests;
mod jvm_registry_analyzer_semantic_model_overlay_tests;
mod jvm_registry_analyzer_semantic_statement_entries_tests;
mod jvm_registry_analyzer_semantic_workspace_oracle_dispatch_tests;
mod jvm_registry_analyzer_structural_branch_relations_tests;
mod jvm_registry_analyzer_structural_identity_routes_tests;
mod jvm_registry_analyzer_structural_lexical_environment_tests;
mod jvm_registry_analyzer_structural_occurrence_rows_tests;
mod jvm_registry_analyzer_structural_reference_edges_tests;
mod jvm_registry_analyzer_usages_call_relations_tests;
mod jvm_registry_analyzer_usages_get_definition_call_sites_tests;

pub(crate) mod jvm_generated_fixture;

mod store_jvm_package_context;

mod resolution_rows_dump;
mod structural_rows_dump;

mod usage_answer_coverage;

mod workspace_selection;

mod rust_reverse_exports_summary_id_tests;

#[cfg(test)]
pub(crate) fn prepare_rust_resolution(
    workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
) {
    let token = brokk_bifrost_analysis::CancellationToken::new();
    let result = workspace
        .ensure_resolution_for_languages(
            &[brokk_bifrost_core::analyzer::Language::Rust],
            &token,
            &token,
        )
        .unwrap();
    assert!(
        matches!(
            result,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{result:?}"
    );
}

#[cfg(test)]
pub(crate) fn prepare_python_resolution(
    workspace: &brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
) {
    let token = brokk_bifrost_analysis::CancellationToken::new();
    let result = workspace
        .ensure_resolution_for_languages(
            &[brokk_bifrost_core::analyzer::Language::Python],
            &token,
            &token,
        )
        .unwrap();
    assert!(
        matches!(
            result,
            brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
        ),
        "{result:?}"
    );
}

mod file_initializer_call_relations;
