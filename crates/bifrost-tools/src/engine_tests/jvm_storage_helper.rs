#[cfg(test)]
pub(crate) mod fixture {

    use brokk_bifrost_jvm_analysis::analyzer::java::adapter::JavaAdapter;

    use brokk_bifrost_core::analyzer::model::Language;

    use brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter;
    use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;
    #[doc(hidden)]
    pub struct SourceStorageFixtureAdapter(
        pub(crate) Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind>,
    );
    impl LanguageAdapter for SourceStorageFixtureAdapter {
        fn parse_time_semantic_lowerer(
            &self,
        ) -> Option<brokk_bifrost_analysis::analyzer::semantic::service::ParseTimeSemanticLowerer>
        {
            None
        }

        fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
            JavaAdapter.line_data_kinds()
        }
        fn query_directory(&self) -> &'static str {
            JavaAdapter.query_directory()
        }

        fn file_extension(&self) -> &'static str {
            JavaAdapter.file_extension()
        }

        fn parse_file(
            &self,
            file: &brokk_bifrost_core::analyzer::model::ProjectFile,
            source: &str,
            tree: &tree_sitter::Tree,
        ) -> brokk_bifrost_core::analyzer::parsed_file::ParsedFile {
            JavaAdapter.parse_file(file, source, tree)
        }
    }
    impl StoreLanguageAdapter for SourceStorageFixtureAdapter {
        // Test adapter.
        fn language(&self) -> Language {
            Language::Java
        }
        fn produces_canonical_source_facts(&self) -> bool {
            true
        }
        fn source_fact_writer(
            &self,
        ) -> Option<brokk_bifrost_analysis::analyzer::store::SourceFactWriterKind> {
            self.0
        }
    }
}
