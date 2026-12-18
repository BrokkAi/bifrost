//! Analyzer-independent language rules.

use brokk_bifrost_core::analyzer::Language;
use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge;
use brokk_bifrost_core::analyzer::language_knowledge::ParserFlavor;
use brokk_bifrost_core::analyzer::model::{
    CodeUnitType, DeclarationNameKind, declaration_name_folds_ascii_case,
};
use brokk_bifrost_core::analyzer::structural::spec::StructuralSpec;

/// Php syntax and static language rules.
pub struct PhpKnowledge;

impl LanguageKnowledge for PhpKnowledge {
    // Unknown stores may contain copy-on-write arrays. Only stores explicitly
    // marked Reference by lowering can safely retain object identity.
    fn unmarked_member_stores(
        &self,
    ) -> brokk_bifrost_core::analyzer::language_knowledge::UnmarkedMemberStores {
        brokk_bifrost_core::analyzer::language_knowledge::UnmarkedMemberStores::Unindexed
    }

    fn declared_type_is_referent_immutable(&self, _canonical_type: &str) -> bool {
        false
    }

    fn normalize_terminal_name<'a>(
        &self,
        name: &'a str,
        kind: CodeUnitType,
    ) -> std::borrow::Cow<'a, str> {
        if self.folds_terminal_case(kind) && name.bytes().any(|byte| byte.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(name.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(name)
        }
    }

    fn folds_terminal_case(&self, kind: CodeUnitType) -> bool {
        kind == CodeUnitType::Function
            && declaration_name_folds_ascii_case("php", DeclarationNameKind::Function)
    }

    /// PHP keeps functions, types and fields in separate namespaces.
    fn terminal_catalog_kinds(&self, declared: &[CodeUnitType]) -> Vec<CodeUnitType> {
        declared.to_vec()
    }

    fn language(&self) -> Language {
        Language::Php
    }

    fn declaration_name_range(&self, node: tree_sitter::Node<'_>, _source: &str) -> Range {
        crate::graph::syntax::php_declaration_name_range(node)
    }

    fn parser_language(&self, _flavor: ParserFlavor) -> tree_sitter::Language {
        tree_sitter_php::LANGUAGE_PHP.into()
    }

    fn structural_spec(&self) -> &'static dyn StructuralSpec {
        &crate::structural::PHP_STRUCTURAL_SPEC
    }

    fn highlight_query(&self) -> Option<&'static str> {
        Some(tree_sitter_php::HIGHLIGHTS_QUERY)
    }
}
