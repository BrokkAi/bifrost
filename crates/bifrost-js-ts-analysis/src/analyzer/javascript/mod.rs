use crate::analyzer::js_ts::analyzer::{JsTsAdapterKind, JsTsAnalyzer};
use crate::analyzer::js_ts::providers;
use brokk_bifrost_core::analyzer::capabilities::TypeAliasProvider;
use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
use brokk_bifrost_core::analyzer::project::Project;
use std::collections::BTreeSet;
use std::sync::Arc;

use brokk_bifrost_core::analyzer::common::language_for_file as file_language;

use crate::analyzer::js_ts::contains_tests as js_ts_contains_tests;

use crate::analyzer::js_ts::synthesize_hydrated_module as synthesize_js_ts_hydrated_module_unit;

use crate::analyzer::js_ts::synthesize_summary_module as synthesize_js_ts_summary_module_unit;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::DOT_LOOKUP_CANDIDATE_SEPARATORS;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::lookup_suffix_candidates;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::LanguageDialect;
use brokk_bifrost_js_ts::javascript::*;
use brokk_bifrost_js_ts::model::module_code_unit;
use brokk_bifrost_js_ts::queries::JAVASCRIPT_QUERY_DIRECTORY;
use tree_sitter::Tree;

mod semantic;

/// The cache `lang` key that rows extracted from a `.jsx` file live under.
///
/// Shaped like the TypeScript pair (`typescript:ts` / `typescript:tsx`) and the
/// C++ pair (`cpp` / `cpp:c`): `.jsx` is read by the TSX grammar rather than
/// tree-sitter-javascript (#3322), so one blob has two possible projections and
/// `blobs`/`code_units`, keyed `(blob_oid, lang, parse_variant)`, must not let them collide.
/// The plain `javascript` key keeps its spelling so `.js` rows already in a
/// warm cache stay addressable.
pub(crate) const JAVASCRIPT_JSX_STORAGE_LANGUAGE_KEY: &str = "javascript:jsx";

#[derive(Debug, Clone, Default)]
pub struct JavascriptAdapter;

impl LanguageAdapter for JavascriptAdapter {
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
        JAVASCRIPT_QUERY_DIRECTORY
    }

    fn file_extension(&self) -> &'static str {
        "js"
    }

    fn storage_language_keys(&self) -> Vec<(String, tree_sitter::Language)> {
        vec![
            (
                Language::JavaScript.config_label().to_string(),
                tree_sitter_javascript::LANGUAGE.into(),
            ),
            (
                JAVASCRIPT_JSX_STORAGE_LANGUAGE_KEY.to_string(),
                tree_sitter_typescript::LANGUAGE_TSX.into(),
            ),
        ]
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
        parse_javascript_file(file, source, tree)
    }

    fn cognitive_complexity_config(
        &self,
    ) -> Option<&'static brokk_bifrost_core::analyzer::cognitive_complexity::Config> {
        Some(crate::analyzer::js_ts::cognitive_complexity_config())
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter for JavascriptAdapter {
    fn source_fact_writer(
        &self,
    ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
        Some(brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind::JsTs)
    }
    fn requires_source_declaration_metadata_bridges(&self) -> bool {
        true
    }
    fn produces_canonical_source_facts(&self) -> bool {
        true
    }
    fn js_ts_source_facts_version(&self) -> Option<i64> {
        Some(brokk_bifrost_core::analyzer::js_ts_facts::JS_TS_SOURCE_FACTS_VERSION)
    }
    fn language(&self) -> Language {
        Language::JavaScript
    }
    fn storage_language_key_for_file(&self, file: &ProjectFile) -> &'static str {
        let own_language = file_language(file);
        if own_language != Language::JavaScript {
            return own_language.config_label();
        }
        if LanguageDialect::for_path(Language::JavaScript, file.rel_path())
            == LanguageDialect::JavaScriptJsx
        {
            return JAVASCRIPT_JSX_STORAGE_LANGUAGE_KEY;
        }
        Language::JavaScript.config_label()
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

pub type JavascriptAnalyzer = crate::analyzer::js_ts::analyzer::JsTsAnalyzer<JavascriptAdapter>;

brokk_bifrost_analysis::impl_forward_query_provider!(JavascriptAnalyzer);

impl JavascriptAnalyzer {
    pub(crate) fn clone_with_project(&self, project: Arc<dyn Project>) -> Self {
        self.clone_with_project_impl(project)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn usage_index_build_count_for_test(&self) -> usize {
        self.memo_caches
            .usage_index_builds
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

impl JsTsAdapterKind for JavascriptAdapter {
    const LANGUAGE: Language = Language::JavaScript;

    fn clone_with_project(
        analyzer: &JsTsAnalyzer<Self>,
        project: Arc<dyn Project>,
    ) -> JsTsAnalyzer<Self> {
        JavascriptAnalyzer::clone_with_project(analyzer, project)
    }

    fn diagnostics(
        analyzer: &JsTsAnalyzer<Self>,
        file: &ProjectFile,
        source: &str,
    ) -> brokk_bifrost_core::analyzer::model::SemanticDiagnosticReport {
        crate::analyzer::js_ts::diagnostics::collect_javascript_semantic_diagnostics(
            analyzer, file, source,
        )
    }

    fn extract_type_identifiers(source: &str) -> BTreeSet<String> {
        extract_js_type_identifiers(source)
    }

    fn skeleton(analyzer: &JsTsAnalyzer<Self>, unit: &CodeUnit) -> Option<String> {
        providers::module_import_skeleton(analyzer, unit)
    }

    fn signatures(analyzer: &JsTsAnalyzer<Self>, unit: &CodeUnit) -> Vec<String> {
        analyzer.inner.signatures(unit)
    }

    fn signatures_limited(
        analyzer: &JsTsAnalyzer<Self>,
        unit: &CodeUnit,
        limit: usize,
    ) -> brokk_bifrost_core::analyzer::query_batch::LimitedQueryRows<String> {
        analyzer.inner.signatures_limited(unit, limit)
    }

    fn type_alias_provider(_analyzer: &JsTsAnalyzer<Self>) -> Option<&dyn TypeAliasProvider> {
        None
    }

    #[cfg(any(test, feature = "test-support"))]
    fn reset_listing(_analyzer: &JsTsAnalyzer<Self>) {}

    #[cfg(any(test, feature = "test-support"))]
    fn listing_count(_analyzer: &JsTsAnalyzer<Self>) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {

    use crate::analyzer::javascript::*;
    use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;

    #[test]
    fn hydration_uses_persisted_facts_and_path_conventions_only() {
        let project_root =
            std::env::current_dir().expect("test working directory must be available");
        let production = ProjectFile::new(&project_root, "src/runtime.js");
        let test_file = ProjectFile::new(&project_root, "test/parallel/test-runtime.js");
        let source = r#"describe("runtime", () => {});"#;

        assert!(!JavascriptAdapter.hydrate_contains_tests(false, &production, source));
        assert!(JavascriptAdapter.hydrate_contains_tests(true, &production, ""));
        assert!(JavascriptAdapter.hydrate_contains_tests(false, &test_file, ""));
    }
}
