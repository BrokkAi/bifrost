use crate::analyzer::js_ts::analyzer::{JsTsAdapterKind, JsTsAnalyzer};
use crate::analyzer::js_ts::providers;
#[cfg(any(test, feature = "test-support"))]
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::delegate_inner_methods;
use brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider;
use brokk_bifrost_core::analyzer::project::Project;
use std::collections::BTreeSet;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::common::language_for_file as file_language;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_js_ts::queries::TYPESCRIPT_QUERY_DIRECTORY;
use tree_sitter::{Language as TsLanguage, Tree};

use crate::analyzer::js_ts::contains_tests as js_ts_contains_tests;

use crate::analyzer::js_ts::synthesize_hydrated_module as synthesize_js_ts_hydrated_module_unit;

use crate::analyzer::js_ts::synthesize_summary_module as synthesize_js_ts_summary_module_unit;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::DOT_LOOKUP_CANDIDATE_SEPARATORS;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::lookup_suffix_candidates;

use brokk_bifrost_js_ts::model::module_code_unit;
use brokk_bifrost_js_ts::typescript::*;

mod semantic;

#[derive(Debug, Clone, Default)]
pub struct TypescriptAdapter;

impl brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter for TypescriptAdapter {
    // This legacy engine does not produce parse-time semantic IR.
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        None
    }

    fn nul_payload_kinds(&self) -> &'static [&'static str] {
        brokk_bifrost_js_ts::parse::JS_TS_NUL_PAYLOAD_KINDS
    }

    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        brokk_bifrost_js_ts::parse::JS_TS_LINE_DATA_KINDS
    }

    fn query_directory(&self) -> &'static str {
        TYPESCRIPT_QUERY_DIRECTORY
    }

    fn storage_language_keys(&self) -> Vec<(String, TsLanguage)> {
        vec![
            (
                "typescript:ts".to_string(),
                tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            ),
            (
                "typescript:tsx".to_string(),
                tree_sitter_typescript::LANGUAGE_TSX.into(),
            ),
        ]
    }

    fn file_extension(&self) -> &'static str {
        "ts"
    }

    fn lookup_candidate_separators(&self) -> &'static [&'static str] {
        DOT_LOOKUP_CANDIDATE_SEPARATORS
    }

    fn lookup_candidate_short_names(&self, normalized_fq_name: &str) -> Vec<String> {
        lookup_suffix_candidates(normalized_fq_name, self.lookup_candidate_separators())
    }

    fn path_synthetic_module_requires_imports(&self) -> bool {
        true
    }

    fn include_path_synthetic_module(&self, has_structured_imports: bool) -> bool {
        has_structured_imports
    }

    fn contains_tests(
        &self,
        file: &ProjectFile,
        source: &str,
        _tree: &Tree,
        _parsed: &brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    ) -> bool {
        js_ts_contains_tests(file, source, _tree)
    }

    fn parse_file(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
    ) -> brokk_bifrost_core::analyzer::parsed_file::ParsedFile {
        parse_typescript_file(file, source, tree)
    }

    fn cognitive_complexity_config(
        &self,
    ) -> Option<&'static brokk_bifrost_core::analyzer::cognitive_complexity::Config> {
        Some(crate::analyzer::js_ts::cognitive_complexity_config())
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter for TypescriptAdapter {
    fn source_fact_writer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
        Some(brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind::JsTs)
    }
    fn produces_canonical_source_facts(&self) -> bool {
        true
    }
    fn requires_source_declaration_metadata_bridges(&self) -> bool {
        true
    }
    fn js_ts_source_facts_version(&self) -> Option<i64> {
        Some(brokk_bifrost_core::analyzer::js_ts_facts::JS_TS_SOURCE_FACTS_VERSION)
    }
    fn language(&self) -> Language {
        Language::TypeScript
    }
    fn storage_language_key_for_file(&self, file: &ProjectFile) -> &'static str {
        let own_language = file_language(file);
        if own_language != Language::TypeScript {
            return own_language.config_label();
        }
        brokk_bifrost_js_ts::parse::mutation_storage_language(file, own_language)
    }
    fn should_persist_code_unit(&self, code_unit: &CodeUnit) -> bool {
        brokk_bifrost_analysis::analyzer::common::should_persist_code_unit(code_unit)
    }
    fn hydrate_contains_tests(&self, stored: bool, file: &ProjectFile, _source: &str) -> bool {
        crate::analyzer::js_ts::hydrate_contains_tests(stored, file)
    }
    fn synthesize_hydrated_units(
        &self,
        file: &ProjectFile,
        source: &str,
        state: &mut brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::FileState,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<()> {
        synthesize_js_ts_hydrated_module_unit(file, source, state);
        Ok(())
    }
    fn synthesize_summary_projection(
        &self,
        file: &ProjectFile,
        source: &str,
        has_structured_imports: bool,
        projection: &mut brokk_bifrost_core::analyzer::model::SummaryFileProjection,
    ) {
        synthesize_js_ts_summary_module_unit(file, source, has_structured_imports, projection);
    }
    fn path_synthetic_module_unit(&self, file: &ProjectFile) -> Option<CodeUnit> {
        Some(module_code_unit(file))
    }
    fn has_path_synthetic_module_units(&self) -> bool {
        true
    }
}

pub type TypescriptAnalyzer = crate::analyzer::js_ts::analyzer::JsTsAnalyzer<TypescriptAdapter>;

brokk_bifrost_analysis::impl_forward_query_provider!(TypescriptAnalyzer);

impl TypescriptAnalyzer {
    pub fn clone_with_project(&self, project: Arc<dyn Project>) -> Self {
        self.clone_with_project_impl(project)
    }

    delegate_inner_methods! { #[doc(hidden)] pub fn reset_full_hydration_count_for_test(&self); }

    delegate_inner_methods! { #[doc(hidden)] pub fn full_hydration_count_for_test(&self) -> usize; }
}

impl TypeAliasProvider for TypescriptAnalyzer {
    fn is_type_alias(&self, unit: &CodeUnit) -> bool {
        self.inner.is_type_alias(unit)
    }
}

impl JsTsAdapterKind for TypescriptAdapter {
    const LANGUAGE: Language = Language::TypeScript;

    fn clone_with_project(
        analyzer: &JsTsAnalyzer<Self>,
        project: Arc<dyn Project>,
    ) -> JsTsAnalyzer<Self> {
        TypescriptAnalyzer::clone_with_project(analyzer, project)
    }

    fn diagnostics(
        analyzer: &JsTsAnalyzer<Self>,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        crate::analyzer::js_ts::diagnostics::collect_typescript_semantic_diagnostics(
            analyzer, file, source,
        )
    }

    fn extract_type_identifiers(source: &str) -> BTreeSet<String> {
        brokk_bifrost_js_ts::identifiers::extract_js_ts_type_identifiers(
            source,
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        )
    }

    fn skeleton(analyzer: &JsTsAnalyzer<Self>, unit: &CodeUnit) -> Option<String> {
        providers::module_import_skeleton(analyzer, unit)
            .or_else(|| brokk_bifrost_js_ts::typescript::ts_type_alias_skeleton(analyzer, unit))
    }

    fn signatures(analyzer: &JsTsAnalyzer<Self>, unit: &CodeUnit) -> Vec<String> {
        analyzer
            .inner
            .signatures_vec_of(unit)
            .into_iter()
            .map(|mut s| {
                if analyzer.inner.is_type_alias(unit) && !s.ends_with(';') {
                    s.push(';');
                }
                s
            })
            .collect()
    }

    fn signatures_limited(
        analyzer: &JsTsAnalyzer<Self>,
        unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<String> {
        let mut result = analyzer.inner.signatures_limited(unit, limit);
        if analyzer.inner.is_type_alias(unit) {
            for s in &mut result.rows {
                if !s.ends_with(';') {
                    s.push(';');
                }
            }
        }
        result
    }

    fn type_alias_provider(analyzer: &JsTsAnalyzer<Self>) -> Option<&dyn TypeAliasProvider> {
        Some(analyzer)
    }

    #[cfg(any(test, feature = "test-support"))]
    fn reset_listing(analyzer: &JsTsAnalyzer<Self>) {
        analyzer
            .inner
            .test_hooks()
            .reset_analyzed_listing_cold_derivation_count_for_test()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn listing_count(analyzer: &JsTsAnalyzer<Self>) -> usize {
        analyzer
            .inner
            .test_hooks()
            .analyzed_listing_cold_derivation_count_for_test()
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::typescript::*;

    use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;

    #[test]
    fn hydration_uses_persisted_facts_and_path_conventions_only() {
        let project_root =
            std::env::current_dir().expect("test working directory must be available");
        let production = ProjectFile::new(&project_root, "src/runtime.ts");
        let test_file = ProjectFile::new(&project_root, "test/parallel/test-runtime.ts");
        let source = r#"test("runtime", () => {});"#;

        assert!(!TypescriptAdapter.hydrate_contains_tests(false, &production, source));
        assert!(TypescriptAdapter.hydrate_contains_tests(true, &production, ""));
        assert!(!TypescriptAdapter.hydrate_contains_tests(false, &test_file, ""));
    }
}
