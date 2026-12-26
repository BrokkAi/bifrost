//! Report-local protection for members dispatched through Rust traits.

use std::collections::HashMap;

use brokk_bifrost_analysis::analyzer::QueryScope;
use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, IAnalyzer};
use brokk_bifrost_analysis::analyzer::languages::DeadCodeCoverage;
use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;
use brokk_bifrost_analysis::analyzer::store::Result;
use brokk_bifrost_core::analyzer::model::{CodeUnit, ProjectFile};
use brokk_bifrost_core::analyzer::tree_walk::node_for_exact_range;

use super::RustAnalyzer;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Veto {
    TraitMember,
    Unavailable,
    Macro,
}

impl Veto {
    fn reason(self) -> &'static str {
        match self {
            Self::TraitMember => {
                "member implements a trait item; dead-code reporting does not follow calls through the trait"
            }
            Self::Unavailable => {
                "member declaration or enclosing impl syntax is unavailable or malformed"
            }
            Self::Macro => {
                "cannot determine whether macro-generated member implements a trait item"
            }
        }
    }
}

pub(super) fn coverage(
    analyzer: &dyn IAnalyzer,
    candidates: &[CodeUnit],
) -> Result<DeadCodeCoverage> {
    let mut files: HashMap<&ProjectFile, Vec<&CodeUnit>> = HashMap::new();
    // The authoritative owner lookup also applies to nested and module items.
    // Free items with no indexed parent must not cause a syntax lookup.
    for candidate in candidates {
        if analyzer.parent_of(candidate).is_some() {
            files.entry(candidate.source()).or_default().push(candidate);
        }
    }

    if files.is_empty() {
        return Ok(DeadCodeCoverage::default());
    }
    let scope = AnalyzerQueryScope::new(analyzer);
    let rust = resolve_analyzer::<RustAnalyzer>(analyzer);
    let mut vetoes = HashMap::new();
    for (file, candidates) in files {
        let syntax = rust.and_then(|rust| rust.prepared_syntax(scope.token(), file));
        for candidate in candidates {
            let ranges = analyzer.ranges_of(candidate);
            let mut result = None;
            if let Some(syntax) = &syntax {
                if ranges.is_empty() {
                    result = Some(Veto::Unavailable);
                }
                for range in &ranges {
                    let outcome = match node_for_exact_range(syntax.tree().root_node(), range) {
                        Some(node) => classify(node, candidate, syntax.source()),
                        None => {
                            let root = syntax.tree().root_node();
                            let macro_span = root
                                .descendant_for_byte_range(range.start_byte, range.end_byte)
                                .is_some_and(is_inside_macro);
                            Some(if macro_span {
                                Veto::Macro
                            } else {
                                Veto::Unavailable
                            })
                        }
                    };
                    if let Some(veto) = outcome {
                        result = Some(result.map_or(veto, |previous: Veto| previous.max(veto)));
                    }
                }
            } else {
                result = Some(Veto::Unavailable);
            }
            if let Some(veto) = result {
                merge_veto(&mut vetoes, candidate.declaration_id(), veto);
            }
        }
    }
    Ok(DeadCodeCoverage {
        name_reach: Default::default(),
        note: None,
        vetoes: vetoes
            .into_iter()
            .map(|(id, veto)| (id, veto.reason().to_owned()))
            .collect(),
    })
}

fn merge_veto(
    vetoes: &mut HashMap<brokk_bifrost_core::analyzer::model::DeclarationId, Veto>,
    id: brokk_bifrost_core::analyzer::model::DeclarationId,
    veto: Veto,
) {
    vetoes
        .entry(id)
        .and_modify(|previous| *previous = (*previous).max(veto))
        .or_insert(veto);
}

// None means the exact declaration is an ordinary candidate.
fn classify(mut node: tree_sitter::Node<'_>, candidate: &CodeUnit, source: &str) -> Option<Veto> {
    if is_inside_macro(node) {
        return Some(Veto::Macro);
    }
    let declaration_kinds = [
        "function_item",
        "function_signature_item",
        "const_item",
        "static_item",
        "type_item",
        "associated_type",
        "struct_item",
        "enum_item",
        "union_item",
        "trait_item",
        "trait_alias",
        "mod_item",
        "field_declaration",
        "enum_variant",
    ];
    while !declaration_kinds.contains(&node.kind()) {
        if node.is_error() || node.is_missing() {
            return Some(Veto::Unavailable);
        }
        let Some(parent) = node
            .parent()
            .filter(|parent| parent.byte_range() == node.byte_range())
        else {
            return Some(Veto::Unavailable);
        };
        node = parent;
    }
    if node.is_error() || node.is_missing() {
        return Some(Veto::Unavailable);
    }
    let name = node.child_by_field_name("name");
    if !name.is_some_and(|name| {
        source.get(name.byte_range()).is_some_and(|text| {
            text.strip_prefix("r#").unwrap_or(text)
                == candidate
                    .terminal_name()
                    .strip_prefix("r#")
                    .unwrap_or(candidate.terminal_name())
        })
    }) {
        return Some(Veto::Unavailable);
    }

    let list = brokk_bifrost_rust::syntax::parent_outside_attributes(node);
    let mut wrapper = node;
    while let Some(parent) = wrapper.parent() {
        if Some(parent) == list {
            break;
        }
        if parent.is_error() || parent.is_missing() || parent.has_error() {
            return Some(Veto::Unavailable);
        }
        wrapper = parent;
    }

    if let Some(owner) = brokk_bifrost_rust::rust_trait_or_impl_member_owner(node) {
        let Some(list) = list else {
            return Some(Veto::Unavailable);
        };
        if owner.child_by_field_name("body") != Some(list) || header_is_malformed(owner) {
            return Some(Veto::Unavailable);
        }
        if owner.kind() == "impl_item" && owner.child_by_field_name("trait").is_some() {
            return Some(Veto::TraitMember);
        }
        return None;
    }

    let mut current = list;
    while let Some(parent) = current {
        if parent.is_error() || parent.is_missing() || parent.kind() == "ERROR" {
            return Some(Veto::Unavailable);
        }
        match parent.kind() {
            "block" => {
                let mut owner = parent.parent();
                if owner.is_some_and(|node| node.kind() == "expression_statement") {
                    owner = owner.and_then(|node| node.parent());
                }
                let detached = owner.is_none_or(|owner| {
                    owner.is_error() || matches!(owner.kind(), "source_file" | "declaration_list")
                });
                return detached.then_some(Veto::Unavailable);
            }
            "function_item" | "source_file" => return None,
            "mod_item" | "foreign_mod_item" => {
                return (parent.child_by_field_name("body") != list || header_is_malformed(parent))
                    .then_some(Veto::Unavailable);
            }
            "field_declaration_list" | "enum_variant_list" => return None,
            "declaration_list" => {}
            _ => return Some(Veto::Unavailable),
        }
        current = parent.parent();
    }
    Some(Veto::Unavailable)
}

fn header_is_malformed(owner: tree_sitter::Node<'_>) -> bool {
    if owner.is_error()
        || owner.is_missing()
        || (owner.kind() == "impl_item"
            && owner
                .child_by_field_name("type")
                .is_none_or(|target| target.kind() == "abstract_type"))
    {
        return true;
    }
    let mut previous = owner.prev_named_sibling();
    while previous.is_some_and(|node| node.kind() == "attribute_item") {
        previous = previous.and_then(|node| node.prev_named_sibling());
    }
    if owner.kind() == "impl_item"
        && previous.is_some_and(|node| node.is_error() && split_impl_header(node))
    {
        return true;
    }
    let body = owner.child_by_field_name("body");
    let mut cursor = owner.walk();
    owner.children(&mut cursor).any(|child| {
        Some(child) != body && (child.is_error() || child.is_missing() || child.has_error())
    })
}

// An ERROR sibling belongs to this impl only if its actual tokens contain
// an unfinished impl/for header. Ignore comments and literals entirely.
fn split_impl_header(error: tree_sitter::Node<'_>) -> bool {
    let mut saw_impl = false;
    let mut saw_for = false;
    let mut stack = vec![error];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "line_comment"
                | "block_comment"
                | "string_literal"
                | "raw_string_literal"
                | "char_literal"
        ) {
            continue;
        }
        if node.child_count() == 0 {
            if !node.is_named() {
                match node.kind() {
                    "impl" => {
                        saw_impl = true;
                        saw_for = false;
                    }
                    "for" if saw_impl => saw_for = true,
                    ";" | "{" | "}" if saw_impl => {
                        saw_impl = false;
                        saw_for = false;
                    }
                    _ => {}
                }
            }
            continue;
        }
        for index in (0..node.child_count()).rev() {
            if let Some(child) = node.child(index) {
                stack.push(child);
            }
        }
    }
    saw_impl && saw_for
}

fn is_inside_macro(node: tree_sitter::Node<'_>) -> bool {
    let mut ancestor = Some(node);
    while let Some(current) = ancestor {
        if matches!(
            current.kind(),
            "macro_definition" | "decl_macro" | "macro_invocation" | "token_tree"
        ) {
            return true;
        }
        ancestor = current.parent();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;
    use brokk_bifrost_core::analyzer::model::{CodeUnitType, Language};

    fn test_file() -> ProjectFile {
        ProjectFile::new(std::env::temp_dir(), "test.rs")
    }

    #[test]
    fn real_rust_coverage_external_malformed_and_sibling() {
        for (source, name, expected) in [
            (
                "struct Sub; impl std::fmt::Display for Sub { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, \"x\") } }",
                "fmt",
                Some(Veto::TraitMember),
            ),
            (
                "trait BrokenTrait { fn broken(&self); } impl BrokenTrait for { fn broken(&self) {} }",
                "broken",
                Some(Veto::Unavailable),
            ),
            (
                "struct S; impl S { fn sibling_broken(&self) { let = ; } fn clean_dead(&self) {} }",
                "clean_dead",
                None,
            ),
            (
                "enum State { Unused, r#Type, Tuple(u8), Struct { field: u8 }, Disc = 1 }",
                "Unused",
                None,
            ),
            (
                "enum State { Unused, r#Type, Tuple(u8), Struct { field: u8 }, Disc = 1 }",
                "Type",
                None,
            ),
            (
                "enum State { Unused, r#Type, Tuple(u8), Struct { field: u8 }, Disc = 1 }",
                "field",
                None,
            ),
        ] {
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file("src/lib.rs", source)
                .build();
            let analyzer = RustAnalyzer::new(fixture.project_dyn());
            crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
            let units = analyzer.declarations(&fixture.file("src/lib.rs"));
            let coverage = coverage(&analyzer, &units.iter().cloned().collect::<Vec<_>>()).unwrap();
            let matches = units
                .iter()
                .filter(|unit| unit.terminal_name() == name)
                .collect::<Vec<_>>();
            assert!(!matches.is_empty(), "{name}: {units:?}");
            let reasons = matches
                .iter()
                .filter_map(|unit| coverage.vetoes.get(&unit.declaration_id()))
                .collect::<Vec<_>>();
            match expected {
                Some(expected) => assert!(
                    reasons
                        .iter()
                        .any(|reason| reason.as_str() == expected.reason()),
                    "{name}: {reasons:?}"
                ),
                None => assert!(reasons.is_empty(), "{name}: {reasons:?}"),
            }
        }
    }

    #[test]
    fn same_name_impls_have_distinct_declaration_ids() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", "trait T { fn shared(&self); } struct S; impl T for S { fn shared(&self) {} } impl S { fn shared(&self) {} }")
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let units = analyzer.declarations(&fixture.file("src/lib.rs"));
        let shared = units
            .iter()
            .filter(|unit| unit.fq_name().ends_with("S.shared"))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(shared.len(), 2, "{shared:?}");
        assert_ne!(shared[0].declaration_id(), shared[1].declaration_id());
        let coverage = coverage(&analyzer, &shared).unwrap();
        assert_eq!(coverage.vetoes.len(), 1, "{:?}", coverage.vetoes);
    }

    #[test]
    fn unindexed_syntax_and_priority() {
        let source = r#"
trait T { fn outer(&self); }
struct S;
impl T for S { fn outer(&self) { fn nested_unused() {} } }
macro_rules! make_member { () => { fn generated_member(&self) {} }; }
impl S { make_member!(); }
macro_rules! make_trait_impl { () => { impl T for S { fn macro_method(&self) {} } }; }
make_trait_impl!();
"#;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let unit =
            |name| CodeUnit::new(fixture.file("src/lib.rs"), CodeUnitType::Function, "", name);
        let start = source.find("fn nested_unused()").unwrap();
        let end = start + "fn nested_unused() {}".len();
        let nested = root.descendant_for_byte_range(start, end).unwrap();
        assert_eq!(classify(nested, &unit("nested_unused"), source), None);
        for text in [
            "make_member!()",
            "make_trait_impl!()",
            "fn macro_method(&self)",
        ] {
            let start = source.find(text).unwrap();
            let node = root
                .descendant_for_byte_range(start, start + text.len())
                .unwrap();
            assert_eq!(
                classify(node, &unit("generated_member"), source),
                Some(Veto::Macro)
            );
        }
        assert!(Veto::Macro.reason().contains("macro"));
        let free = unit("generated_free");
        assert!(analyzer.parent_of(&free).is_none());
        assert!(coverage(&analyzer, &[free]).unwrap().vetoes.is_empty());

        for (values, expected) in [
            ([Veto::TraitMember, Veto::Unavailable], Veto::Unavailable),
            ([Veto::Unavailable, Veto::TraitMember], Veto::Unavailable),
            ([Veto::Unavailable, Veto::Macro], Veto::Macro),
            ([Veto::Macro, Veto::Unavailable], Veto::Macro),
        ] {
            let id = unit("same").declaration_id();
            let mut vetoes = HashMap::new();
            for veto in values {
                merge_veto(&mut vetoes, id.clone(), veto);
            }
            assert_eq!(vetoes.get(&id), Some(&expected));
        }
    }

    fn parsed(source: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn named_item<'tree>(
        node: tree_sitter::Node<'tree>,
        source: &str,
        name: &str,
    ) -> Option<tree_sitter::Node<'tree>> {
        if node
            .child_by_field_name("name")
            .is_some_and(|child| source.get(child.byte_range()) == Some(name))
        {
            return Some(node);
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            if let Some(found) = named_item(child, source, name) {
                return Some(found);
            }
        }
        None
    }

    #[test]
    fn trait_alias_and_decl_macro_syntax() {
        let source = "trait Alias = Send; macro mac() { fn generated() {} }";
        let tree = parsed(source);
        let alias = named_item(tree.root_node(), source, "Alias").unwrap();
        assert_eq!(alias.kind(), "trait_alias");
        let unit = CodeUnit::new(test_file(), CodeUnitType::Class, "", "Alias");
        assert_eq!(classify(alias, &unit, source), None);
        let generated = source.find("generated").unwrap();
        let node = tree
            .root_node()
            .descendant_for_byte_range(generated, generated + "generated".len())
            .unwrap();
        assert_eq!(classify(node, &unit, source), Some(Veto::Macro));
    }

    #[test]
    fn indexed_foreign_items_are_not_vetoed() {
        let source = r#"mod m {
    unsafe extern "C" { fn foreign_fn(); static FOREIGN_STAT: i32; }
    extern "C" { fn foreign_c(); }
}"#;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let analyzer = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&analyzer);
        let units = analyzer.declarations(&fixture.file("src/lib.rs"));
        let coverage = coverage(&analyzer, &units.iter().cloned().collect::<Vec<_>>()).unwrap();
        for name in ["foreign_fn", "FOREIGN_STAT", "foreign_c"] {
            let matches = units
                .iter()
                .filter(|unit| unit.terminal_name() == name)
                .collect::<Vec<_>>();
            assert_eq!(matches.len(), 1, "{name}: {units:?}");
            assert!(
                !coverage.vetoes.contains_key(&matches[0].declaration_id()),
                "{name}"
            );
        }
    }

    #[test]
    fn preceding_unrelated_error_does_not_poison_clean_owner() {
        for (source, owner_kind) in [
            ("let = impl S { fn clean() {} }", "impl_item"),
            ("let = mod m { fn clean() {} }", "mod_item"),
            (
                "mod m { let = unsafe extern \"C\" { fn clean(); } }",
                "foreign_mod_item",
            ),
        ] {
            let tree = parsed(source);
            let node = named_item(tree.root_node(), source, "clean").expect("clean declaration");
            let mut owner = node.parent();
            while owner.is_some_and(|node| node.kind() != owner_kind) {
                owner = owner.and_then(|node| node.parent());
            }
            let owner = owner.expect("owner");
            let previous = owner.prev_named_sibling().expect("preceding error");
            assert!(
                previous.is_error(),
                "{source}: previous={previous:?}, tree={}",
                tree.root_node().to_sexp()
            );
            let unit = CodeUnit::new(test_file(), CodeUnitType::Function, "", "clean");
            assert_eq!(classify(node, &unit, source), None, "{source}");
        }
    }

    #[test]
    fn malformed_impl_headers_are_inconclusive() {
        for header in [
            "impl BrokenTrait for { fn broken(&self) {} }",
            "impl BrokenTrait:: for S { fn broken(&self) {} }",
            "impl BrokenTrait for S where = { fn broken(&self) {} }",
            "impl BrokenTrait for impl Other { fn broken(&self) {} }",
            "impl for S { fn broken(&self) {} }",
        ] {
            let tree = parsed(header);
            let node = named_item(tree.root_node(), header, "broken").expect(header);
            let unit = CodeUnit::new(test_file(), CodeUnitType::Function, "", "broken");
            assert_eq!(
                classify(node, &unit, header),
                Some(Veto::Unavailable),
                "{header}: {}",
                tree.root_node().to_sexp()
            );
        }
    }

    #[test]
    fn empty_where_clause_preserves_valid_impl_classification() {
        for (source, name, expected) in [
            ("impl S where { fn clean(&self) {} }", "clean", None),
            (
                "impl T for S where { fn trait_method(&self) {} }",
                "trait_method",
                Some(Veto::TraitMember),
            ),
        ] {
            let tree = parsed(source);
            let node = named_item(tree.root_node(), source, name).expect(source);
            let unit = CodeUnit::new(test_file(), CodeUnitType::Function, "", name);
            assert_eq!(
                classify(node, &unit, source),
                expected,
                "{source}: {}",
                tree.root_node().to_sexp()
            );
        }
    }

    #[test]
    fn detached_block_after_broken_header_is_inconclusive() {
        let source = "impl BrokenTrait for; { fn detached() {} }";
        let tree = parsed(source);
        let node = named_item(tree.root_node(), source, "detached").expect("detached declaration");
        let unit = CodeUnit::new(test_file(), CodeUnitType::Function, "", "detached");
        assert_eq!(
            classify(node, &unit, source),
            Some(Veto::Unavailable),
            "{}",
            tree.root_node().to_sexp()
        );
    }

    #[test]
    fn split_impl_header_tokens_exclude_comment_and_literal_text() {
        let incomplete = parsed("impl Broken for");
        let error = incomplete.root_node().named_child(0).unwrap();
        assert!(error.is_error(), "{}", incomplete.root_node().to_sexp());
        assert!(split_impl_header(error));

        for source in [
            "let = impl S { fn clean() {} }",
            "let /* impl for */ = impl S { fn clean() {} }",
        ] {
            let tree = parsed(source);
            let item = named_item(tree.root_node(), source, "clean").unwrap();
            let mut parent = item.parent();
            while parent.is_some_and(|node| node.kind() != "impl_item") {
                parent = parent.and_then(|node| node.parent());
            }
            let owner = parent.expect("impl item");
            let error = owner.prev_named_sibling().expect("error sibling");
            assert!(error.is_error(), "{source}: {}", tree.root_node().to_sexp());
            assert!(!split_impl_header(error), "{source}");
        }
    }
}
