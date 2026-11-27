//! The `LanguageAdapter` forwarding shell for Go.
//!
//! Every answer below comes from [`brokk_bifrost_go`]; this file exists only
//! because `LanguageAdapter` is an analysis-owned trait the Go crate cannot name.

use brokk_bifrost_analysis::analyzer::cognitive_complexity;

use brokk_bifrost_core::analyzer::model::Language;

use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::LanguageAdapter;

use brokk_bifrost_core::analyzer::model::ProjectFile;
use brokk_bifrost_go::adapter::{GO_COGNITIVE_CONFIG, GO_FILE_EXTENSION, go_extract_call_receiver};
use brokk_bifrost_go::declarations::{go_package_fq, parse_go_file};
use brokk_bifrost_go::packages::{
    canonical_go_package_name, canonical_go_workspace_package_name, go_module_path_from_source,
    go_vendor_package_alias, go_vendor_root,
};
use brokk_bifrost_go::parse::go_reparse_grammar_gap;
use brokk_bifrost_go::queries::GO_QUERY_DIRECTORY;
use brokk_bifrost_go::test_detection::go_contains_tests;
use tree_sitter::Tree;

#[derive(Debug, Clone, Default)]
#[doc(hidden)]
pub struct GoAdapter;

static GO_SEMANTIC_LOWERER: super::semantic::GoSemanticLowerer = super::semantic::GoSemanticLowerer;

impl LanguageAdapter for GoAdapter {
    fn line_data_kinds(&self) -> brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
        brokk_bifrost_core::analyzer::tree_walk::LineDataKinds {
            literals: &[
                "interpreted_string_literal",
                "raw_string_literal",
                "int_literal",
                "float_literal",
                "imaginary_literal",
                "rune_literal",
            ],
            interpolations: &[],
            composites: &[
                ("literal_value", &["{", "}", ","]),
                ("literal_element", &[]),
                ("unary_expression", &["-", "+"]),
            ],
        }
    }

    fn record_file_identity_inputs(
        &self,
        analyzer: &brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::TreeSitterAnalyzer<Self>,
        file: &ProjectFile,
    ) {
        use brokk_bifrost_go::packages::nearest_go_module_inputs;
        if file
            .rel_path()
            .extension()
            .is_none_or(|extension| extension != "go")
        {
            return;
        }
        let attribution =
            brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution(analyzer);
        if !attribution.is_capturing() {
            return;
        }
        brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::record_owned_identity_walk_inputs(
            analyzer,
            Language::Go,
            file.root(),
            nearest_go_module_inputs(file).iter(),
            |file, expected| {
                analyzer.workspace_package_identity_input_content_digest(file) == expected
            },
        );
    }

    /// Relative to `brokk-bifrost-go`'s crate root: the `.scm` assets moved with
    /// the language knowledge and are embedded there.
    fn query_directory(&self) -> &'static str {
        GO_QUERY_DIRECTORY
    }

    fn file_extension(&self) -> &'static str {
        GO_FILE_EXTENSION
    }

    fn reparse_grammar_gap(
        &self,
        source: &str,
        tree: &Tree,
        cancellation: Option<&brokk_bifrost_core::cancellation::CancellationToken>,
    ) -> Option<Tree> {
        go_reparse_grammar_gap(source, tree, cancellation)
    }

    fn persisted_content_qualifier_supports_substring_search(&self) -> bool {
        false
    }

    /// Go import paths are not enumerable from the path alone: an external test
    /// package appends the declared `_test` suffix to a path-derived base, and a
    /// module-less file folds the declared package name into that base. Either
    /// produces a prefix that neither the path nor the persisted qualifier
    /// contains as a substring, so Go declarations are never dropped by the
    /// symbol-search prefilter.
    fn prefilter_path_package(
        &self,
        _file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<Option<String>> {
        Ok(None)
    }

    fn workspace_file_package_anchor(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::model::PackageAnchor> {
        Some(brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 })
    }

    fn has_workspace_package_identity_inputs(&self) -> bool {
        true
    }

    fn workspace_package_identity_input_path(&self, path: &std::path::Path) -> bool {
        path.file_name().is_some_and(|name| name == "go.mod") || go_vendor_root(path).is_some()
    }

    /// Only the `module` directive qualifies declarations: package identity
    /// is the module path joined with the directory below the manifest. A
    /// `require`, `replace`, `go` or `toolchain` edit reaches dependency packs,
    /// which the host reactivates from the changed path itself. A manifest
    /// that names no valid module leaves the inventory incomplete, so it is
    /// compared by content when it decodes. A vendor listing qualifies the
    /// packages below it when present and decodable. Edits that keep that
    /// availability preserve their package identity.
    fn workspace_package_identity_digest(
        &self,
        file: &ProjectFile,
        source: &[u8],
    ) -> Option<[u8; 32]> {
        use brokk_bifrost_core::analyzer::canonical_hash::{hash_domain_bytes, sha256_bytes};
        let decoded = std::str::from_utf8(source);
        if go_vendor_root(file.rel_path()).is_some() {
            return Some(hash_domain_bytes(
                b"go vendor tree",
                &[u8::from(decoded.is_ok())],
            ));
        }
        Some(match decoded {
            Ok(contents) => match go_module_path_from_source(contents) {
                Some(module_path) => hash_domain_bytes(b"go.mod module", module_path.as_bytes()),
                None => sha256_bytes(source),
            },
            Err(_) => hash_domain_bytes(b"go.mod undecodable", &[]),
        })
    }

    fn package_identity_available(&self, file: &ProjectFile) -> bool {
        file.language() != Language::Go
            || brokk_bifrost_go::packages::go_package_identity_available(file)
    }

    fn try_parse_file_prepared(
        &self,
        file: &ProjectFile,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> Option<(
        brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
        Vec<(
            &'static str,
            brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
        )>,
    )> {
        brokk_bifrost_go::declarations::try_parse_go_file(file, prepared.source(), prepared.tree())
            .ok()
            .map(|parsed| (parsed, Vec::new()))
    }

    fn workspace_package_aliases(
        &self,
        file: &ProjectFile,
        canonical: &brokk_bifrost_core::analyzer::fq_name::FqName,
    ) -> Vec<brokk_bifrost_core::analyzer::fq_name::FqName> {
        go_vendor_package_alias(file, canonical)
            .into_iter()
            .collect()
    }

    fn contains_tests(
        &self,
        _file: &ProjectFile,
        source: &str,
        tree: &Tree,
        _parsed: &brokk_bifrost_core::analyzer::parsed_file::ParsedFile,
    ) -> bool {
        go_contains_tests(tree.root_node(), source)
    }

    fn extract_call_receiver(&self, reference: &str) -> Option<String> {
        go_extract_call_receiver(reference)
    }

    fn parse_file(
        &self,
        file: &ProjectFile,
        source: &str,
        tree: &Tree,
    ) -> brokk_bifrost_core::analyzer::parsed_file::ParsedFile {
        parse_go_file(file, source, tree)
    }

    fn cognitive_complexity_config(&self) -> Option<&'static cognitive_complexity::Config> {
        Some(&GO_COGNITIVE_CONFIG)
    }
}

impl brokk_bifrost_analysis::analyzer::store::StoreLanguageAdapter for GoAdapter {
    // Parse-time publication runs the same lowerer and row derivation that
    // on-demand materialization already uses, so the adapter fingerprint and
    // SEMANTIC_IR_ROWS_VERSION are unchanged (#8388).
    fn parse_time_semantic_lowerer(
        &self,
    ) -> Option<brokk_bifrost_semantic::analyzer::semantic::service::ParseTimeSemanticLowerer> {
        Some(
            brokk_bifrost_semantic::analyzer::semantic::service::ParseTimeSemanticLowerer::new(
                &GO_SEMANTIC_LOWERER,
            ),
        )
    }

    fn source_fact_storage(
        &self,
    ) -> Option<&'static brokk_bifrost_analysis::analyzer::store::source_facts::SourceFactStorage>
    {
        Some(&crate::analyzer::go::source_publication::SOURCE_STORAGE)
    }

    fn go_source_facts_version(&self) -> Option<i64> {
        Some(brokk_bifrost_core::analyzer::go_facts::GO_SOURCE_FACTS_VERSION)
    }

    fn language(&self) -> Language {
        Language::Go
    }

    fn storage_content_qualifier(
        &self,
        _code_unit: &brokk_bifrost_core::analyzer::model::CodeUnit,
        content_qualifier: &str,
    ) -> String {
        content_qualifier.to_string()
    }

    fn storage_file_content_qualifier(&self, content_qualifier: &str) -> String {
        content_qualifier.to_string()
    }

    fn hydrate_content_qualifier(
        &self,
        content_qualifier: &str,
        file: &ProjectFile,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<String> {
        canonical_go_package_name(file, content_qualifier).map_err(|_| {
            brokk_bifrost_analysis::analyzer::store::StoreError::new(format!(
                "Go package identity unavailable for {file:?}"
            ))
        })
    }

    fn default_package_anchor(&self) -> Option<brokk_bifrost_core::analyzer::model::PackageAnchor> {
        Some(brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 })
    }

    /// A Go declaration always sits in its file's own package, so the file's
    /// own module is the only anchor this adapter can place. The declared
    /// `package` clause travels in the content qualifier because the live
    /// import path alone cannot recover a `_test` suffix or the module-less
    /// fallback name.
    fn resolve_package_anchor(
        &self,
        anchor: brokk_bifrost_core::analyzer::model::PackageAnchor,
        content_qualifier: &str,
        file: &ProjectFile,
    ) -> Option<brokk_bifrost_core::analyzer::fq_name::FqName> {
        match anchor {
            brokk_bifrost_core::analyzer::model::PackageAnchor::OwnModule { pop: 0 } => {
                canonical_go_workspace_package_name(file, content_qualifier)
                    .map(|package| go_package_fq(&package))
            }
            _ => None,
        }
    }

    fn produces_canonical_source_facts(&self) -> bool {
        true
    }
}
