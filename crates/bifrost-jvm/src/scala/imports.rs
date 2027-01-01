//! Scala's structured import and export parsing.
//!
//! Every function here reads a tree-sitter node and produces a core
//! [`ImportInfo`], [`ScalaExportInfo`] or [`StructuredImportScope`]; the
//! analyzer-facing half -- `ScalaAnalyzer`'s import resolution and its
//! `ImportAnalysisProvider` impl -- stays in `brokk-bifrost-analysis`.

use crate::scala::graph_support::ScalaSource;
use crate::scala::syntax::node_text as scala_node_text;
use brokk_bifrost_core::analyzer::model::{
    ImportInfo, ScalaExportInfo, ScalaExportSelector, StructuredImportPath, StructuredImportScope,
};
use brokk_bifrost_core::analyzer::symbol_path::strip_backtick_quotes;
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, ProjectFile};
use tree_sitter::Node;

/// Object/class/trait declarations lexically enclosing a Scala byte
/// position, innermost first.
///
/// A relative Scala import path -- and any wildcard-imported member reached
/// through it -- resolves against these enclosing template scopes before the
/// package (mirroring ordinary qualified-identifier lookup). This walks the
/// same `ClassRangeIndex` byte-range lookup + `structural_parent_of` chain
/// that call/type-namespace resolution already uses for "which singleton
/// owns this site" (see `scala_exact_lexical_singleton_for_call` and
/// `scala_type_namespace_resolution` in `usages::get_definition::scala`).
///
/// Lives here rather than in `usages::get_definition::scala` (where it was
/// first written, for the import-token click fix) because
/// [`crate::scala::wildcard_imports`]'s
/// `resolve_scala_wildcard_import_environment` needs the identical owner chain
/// for the *usage* side of the same gap (resolving a member reached through a
/// wildcard import), and `ScalaAnalyzer`'s own `wildcard_import_environment`
/// (workspace-wide import/usage-graph edges) needs it too. `wildcard_imports`
/// is deliberately analyzer-free and closure-based for testability, so it does
/// not call this directly; its callers compute the owner chain and pass it in
/// via a closure instead.
///
/// `index` is the *dispatching* analyzer and `scala` the Scala one, for the
/// reason `ScalaWorkspaceSource` records: the byte-range lookup is answered
/// from whatever analyzer the caller holds.
pub fn scala_enclosing_template_owner_fq_names(
    index: &dyn CodeUnitIndex,
    scala: &dyn ScalaSource,
    file: &ProjectFile,
    byte: usize,
) -> Vec<String> {
    scala_enclosing_template_owner_units(
        index.class_range_index(file).enclosing_unit(byte).cloned(),
        |owner| scala.structural_parent_of(owner),
    )
    .into_iter()
    .map(|owner| owner.fq_name())
    .collect()
}

/// Walk a Scala structural-parent chain and retain its class-like owners in
/// innermost-first order.
pub fn scala_enclosing_template_owner_units(
    mut current: Option<CodeUnit>,
    mut structural_parent: impl FnMut(&CodeUnit) -> Option<CodeUnit>,
) -> Vec<CodeUnit> {
    let mut owners = Vec::new();
    while let Some(owner) = current {
        current = structural_parent(&owner);
        if owner.is_class() {
            owners.push(owner);
        }
    }
    owners
}

pub fn scala_import_infos_from_node(node: Node<'_>, source: &str) -> Vec<ImportInfo> {
    scala_import_infos_from_node_with_prefixes(node, source, &[])
}

pub fn scala_import_infos_from_node_with_prefixes(
    node: Node<'_>,
    source: &str,
    lexical_prefixes: &[String],
) -> Vec<ImportInfo> {
    scala_import_syntax(node, source, lexical_prefixes)
        .into_iter()
        .map(|syntax| syntax.0)
        .collect()
}

pub(crate) fn scala_source_imports_from_node(
    node: Node<'_>,
    source: &str,
    lexical_prefixes: &[String],
    collector: &mut brokk_bifrost_core::analyzer::source_facts::PrimarySourceFactCollector<'_>,
) -> Vec<brokk_bifrost_core::analyzer::parsed_file::SourceImportFact> {
    let declaration = collector.intern_node(node);
    let mut scopes = Vec::new();
    let mut current = node.parent();
    while let Some(parent) = current {
        if is_scala_lexical_scope(parent.kind()) {
            scopes.push(collector.intern_node(parent));
        }
        current = parent.parent();
    }
    scopes.reverse();
    scala_import_syntax(node, source, lexical_prefixes)
        .into_iter()
        .map(|(info, target, alias)| {
            let target = target.map(|target| collector.intern_node(target));
            let alias = alias.map(|alias| collector.intern_node(alias));
            brokk_bifrost_core::analyzer::parsed_file::SourceImportFact::from_import(
                info,
                declaration,
                target,
                alias,
                scopes.clone(),
            )
        })
        .collect()
}

fn scala_import_syntax<'tree>(
    node: Node<'tree>,
    source: &str,
    lexical_prefixes: &[String],
) -> Vec<(ImportInfo, Option<Node<'tree>>, Option<Node<'tree>>)> {
    if node.kind() != "import_declaration" {
        return Vec::new();
    }
    let mut path_cursor = node.walk();
    let base_path_nodes = node
        .children_by_field_name("path", &mut path_cursor)
        .filter(Node::is_named)
        .collect::<Vec<_>>();
    let base_path = base_path_nodes
        .iter()
        .map(|segment| scala_node_text(*segment, source).to_string())
        .collect::<Vec<_>>();
    if base_path.is_empty() {
        return Vec::new();
    }
    let lexical_scopes = scala_lexical_scope_path(node);

    let mut infos = Vec::new();
    let mut cursor = node.walk();
    let direct_children = node.named_children(&mut cursor).collect::<Vec<_>>();
    if let Some(selectors) = direct_children
        .iter()
        .find(|child| child.kind() == "namespace_selectors")
    {
        let mut selector_cursor = selectors.walk();
        for selector in selectors.named_children(&mut selector_cursor) {
            if let Some(info) = scala_import_selector_info(
                selector,
                &base_path,
                lexical_prefixes,
                &lexical_scopes,
                node.start_byte(),
                source,
            ) {
                infos.push(info);
            }
        }
        return infos;
    }

    if let Some(selector) = direct_children.iter().find(|child| {
        matches!(
            child.kind(),
            "namespace_wildcard" | "as_renamed_identifier" | "arrow_renamed_identifier"
        )
    }) {
        return scala_import_selector_info(
            *selector,
            &base_path,
            lexical_prefixes,
            &lexical_scopes,
            node.start_byte(),
            source,
        )
        .into_iter()
        .collect();
    }

    let identifier = base_path.last().cloned();
    // A plain `import a.b.C` binds its last path segment's own token.
    let binder_span = base_path_nodes
        .last()
        .copied()
        .map(brokk_bifrost_core::analyzer::common::node_span);
    vec![(
        ImportInfo {
            raw_snippet: render_scala_import(&base_path, false, None),
            is_wildcard: false,
            is_global: false,
            identifier,
            alias: None,
            path: Some(StructuredImportPath {
                segments: base_path,
                kind: None,
                lexical_prefixes: lexical_prefixes.to_vec(),
                lexical_scopes,
                declaration_start_byte: node.start_byte(),
            }),
            binder_span,
        },
        base_path_nodes.last().copied(),
        None,
    )]
}

pub fn scala_export_info_from_node(node: Node<'_>, source: &str) -> Option<ScalaExportInfo> {
    if node.kind() != "export_declaration" {
        return None;
    }
    let mut path_cursor = node.walk();
    let mut owner_path = node
        .children_by_field_name("path", &mut path_cursor)
        .filter(Node::is_named)
        .map(|segment| scala_node_text(segment, source).to_string())
        .collect::<Vec<_>>();
    if owner_path.is_empty() {
        return None;
    }

    let mut selectors = Vec::new();
    let mut cursor = node.walk();
    let direct_children = node.named_children(&mut cursor).collect::<Vec<_>>();
    if let Some(namespace_selectors) = direct_children
        .iter()
        .find(|child| child.kind() == "namespace_selectors")
    {
        let mut selector_cursor = namespace_selectors.walk();
        for selector in namespace_selectors.named_children(&mut selector_cursor) {
            if let Some(selector) = scala_export_selector(selector, source) {
                selectors.push(selector);
            }
        }
    } else if let Some(selector) = direct_children.iter().find(|child| {
        matches!(
            child.kind(),
            "namespace_wildcard" | "as_renamed_identifier" | "arrow_renamed_identifier"
        )
    }) {
        selectors.push(scala_export_selector(*selector, source)?);
    } else {
        let source_name = owner_path.pop()?;
        selectors.push(ScalaExportSelector::Named {
            visible_name: Some(source_name.clone()),
            source_name,
        });
    }

    (!selectors.is_empty()).then_some(ScalaExportInfo {
        owner_path,
        selectors,
        declaration_start_byte: node.start_byte(),
    })
}

fn scala_export_selector(node: Node<'_>, source: &str) -> Option<ScalaExportSelector> {
    match node.kind() {
        "namespace_wildcard" => {
            let given = (0..node.child_count()).any(|index| {
                node.child(index)
                    .is_some_and(|child| !child.is_named() && child.kind() == "given")
            });
            Some(if given {
                ScalaExportSelector::GivenWildcard
            } else {
                ScalaExportSelector::Wildcard
            })
        }
        "identifier" | "operator_identifier" | "type_identifier" => {
            let source_name = scala_node_text(node, source).to_string();
            Some(ScalaExportSelector::Named {
                visible_name: Some(source_name.clone()),
                source_name,
            })
        }
        "as_renamed_identifier" | "arrow_renamed_identifier" => {
            let name = node.child_by_field_name("name")?;
            let alias = node.child_by_field_name("alias")?;
            let source_name = scala_node_text(name, source).to_string();
            let visible_name =
                (alias.kind() != "wildcard").then(|| scala_node_text(alias, source).to_string());
            Some(ScalaExportSelector::Named {
                source_name,
                visible_name,
            })
        }
        _ => None,
    }
}

fn scala_import_selector_info<'tree>(
    selector: Node<'tree>,
    base_path: &[String],
    lexical_prefixes: &[String],
    lexical_scopes: &[StructuredImportScope],
    declaration_start_byte: usize,
    source: &str,
) -> Option<(ImportInfo, Option<Node<'tree>>, Option<Node<'tree>>)> {
    if selector.kind() == "namespace_wildcard" {
        return Some((
            ImportInfo {
                raw_snippet: render_scala_import(base_path, true, None),
                is_wildcard: true,
                is_global: false,
                identifier: None,
                alias: None,
                path: Some(StructuredImportPath {
                    segments: base_path.to_vec(),
                    kind: None,
                    lexical_prefixes: lexical_prefixes.to_vec(),
                    lexical_scopes: lexical_scopes.to_vec(),
                    declaration_start_byte,
                }),
                binder_span: None,
            },
            None,
            None,
        ));
    }

    // The bound name is spelled by the rename's alias token, or by the plain
    // selector token itself.
    let (name, alias, binder_node) = match selector.kind() {
        "identifier" | "operator_identifier" | "type_identifier" => (
            scala_node_text(selector, source).to_string(),
            None,
            selector,
        ),
        "as_renamed_identifier" | "arrow_renamed_identifier" => {
            let name = selector.child_by_field_name("name")?;
            let alias = selector.child_by_field_name("alias")?;
            if alias.kind() == "wildcard" {
                return None;
            }
            (
                scala_node_text(name, source).to_string(),
                Some(scala_node_text(alias, source).to_string()),
                alias,
            )
        }
        _ => return None,
    };
    let mut path = base_path.to_vec();
    path.push(name.clone());
    let target = selector.child_by_field_name("name").unwrap_or(selector);
    let alias_node = selector.child_by_field_name("alias");
    Some((
        ImportInfo {
            raw_snippet: render_scala_import(&path, false, alias.as_deref()),
            is_wildcard: false,
            is_global: false,
            identifier: Some(alias.clone().unwrap_or(name)),
            alias,
            path: Some(StructuredImportPath {
                segments: path,
                kind: None,
                lexical_prefixes: lexical_prefixes.to_vec(),
                lexical_scopes: lexical_scopes.to_vec(),
                declaration_start_byte,
            }),
            binder_span: Some(brokk_bifrost_core::analyzer::common::node_span(binder_node)),
        },
        Some(target),
        alias_node,
    ))
}

pub fn scala_lexical_scope_path(node: Node<'_>) -> Vec<StructuredImportScope> {
    scala_lexical_scope_path_checked(node, |_| true)
        .expect("unrestricted Scala lexical-scope traversal cannot stop")
}

pub fn scala_lexical_scope_path_checked(
    node: Node<'_>,
    mut inspect: impl FnMut(Node<'_>) -> bool,
) -> Option<Vec<StructuredImportScope>> {
    let mut scopes = Vec::new();
    let mut current = node.parent();
    while let Some(parent) = current {
        if !inspect(parent) {
            return None;
        }
        if is_scala_lexical_scope(parent.kind()) {
            scopes.push(StructuredImportScope {
                start_byte: parent.start_byte(),
                end_byte: parent.end_byte(),
            });
        }
        current = parent.parent();
    }
    scopes.reverse();
    Some(scopes)
}

pub fn scala_lexical_scope_path_at(root: Node<'_>, byte: usize) -> Vec<StructuredImportScope> {
    let end = byte.saturating_add(1).min(root.end_byte());
    let node = root
        .descendant_for_byte_range(byte.min(end), end)
        .unwrap_or(root);
    scala_lexical_scope_path(node)
}

pub(crate) fn is_scala_lexical_scope(kind: &str) -> bool {
    matches!(
        kind,
        "package_clause"
            | "template_body"
            | "block"
            | "indented_block"
            | "function_definition"
            | "class_definition"
            | "object_definition"
            | "trait_definition"
            | "enum_definition"
            | "extension_definition"
    )
}

fn render_scala_import(path: &[String], wildcard: bool, alias: Option<&str>) -> String {
    let mut rendered = format!("import {}", path.join("."));
    if wildcard {
        rendered.push_str(".*");
    } else if let Some(alias) = alias {
        rendered.push_str(" as ");
        rendered.push_str(alias);
    }
    rendered
}

pub fn is_scala_importable_top_level(unit: &CodeUnit) -> bool {
    // "Top level" is a statement about segment count, not about the rendered
    // spelling: a Scala backtick-quoted name may itself contain a `.`
    // (`` `zio.ZIO` ``), and asking the string made such a class look like a
    // member of a package-named owner, so nothing could import or reach it
    // (#2219).
    if unit.declaration_segment_count() > 1 {
        return false;
    }
    unit.is_class() || unit.is_function() || unit.is_field()
}

pub fn is_scala_importable_direct_member(unit: &CodeUnit) -> bool {
    unit.is_class() || unit.is_function() || unit.is_field()
}

/// Bodied methods whose written annotation may designate scala.native.
/// Bare native is always a candidate. Distinguishing a user annotation of
/// that name in the same file or package requires name resolution.
/// A native type use or export can introduce aliases we cannot resolve
/// syntactically. In that case keep every annotated method open in this file.
/// A recovered tree only proves unannotated methods (see
/// `recovered_non_native_methods`). None means recovery syntax prevented any
/// classification.
pub fn native_method_ranges(root: Node<'_>, source: &str) -> Option<ScalaNativeMethods> {
    use brokk_bifrost_core::hash::HashSet;
    if root.has_error() {
        return recovered_non_native_methods(root, source).map(ScalaNativeMethods::Excluded);
    }
    let name = |node: Node<'_>| strip_backtick_quotes(scala_node_text(node, source));
    let rename = |selector: Node<'_>, original: &str| match (
        selector.child_by_field_name("name"),
        selector.child_by_field_name("alias"),
    ) {
        (Some(from), Some(to)) if name(from) == original && to.kind() != "wildcard" => {
            Some(name(to))
        }
        _ => None,
    };
    // The stack visits the terminal identifier first.
    let path_parts = |path: Node<'_>| {
        let mut stack = vec![path];
        let mut parts = Vec::new();
        while let Some(node) = stack.pop() {
            match node.kind() {
                "stable_identifier" | "stable_type_identifier" => {
                    stack.extend(node.named_children(&mut node.walk()))
                }
                "identifier" | "type_identifier" | "operator_identifier" => parts.push(name(node)),
                _ if node.is_extra() => {}
                _ => return None,
            }
        }
        Some(parts)
    };
    let mut type_paths = Vec::new();
    let mut packages = HashSet::default();
    let mut imports = Vec::new();
    let mut annotations = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "import_declaration" | "export_declaration" => {
                let export = node.kind() == "export_declaration";
                for (path, selectors) in super::resolution::import_clauses(node) {
                    let path = path.into_iter().map(name).collect::<Vec<_>>();
                    if !export && matches!(path.as_slice(), [] | ["_root_"]) {
                        packages.extend(selectors.iter().filter_map(|&s| rename(s, "scala")));
                    }
                    imports.push((export, path, selectors));
                }
                continue;
            }
            "annotation" => {
                let annotation = node.child_by_field_name("name");
                if let Some(method) = node.parent().filter(|p| p.kind() == "function_definition") {
                    annotations.push((method, annotation));
                }
                // Annotation names apply to their own method only. Types in
                // argument expressions still participate in the file scan.
                stack.extend(
                    node.named_children(&mut node.walk())
                        .filter(|&n| Some(n) != annotation),
                );
                continue;
            }
            "type_identifier" | "stable_type_identifier" | "stable_identifier" => {
                // Do not interpret a declaration name or the terminal
                // identifier of a qualified path as a separate type use.
                if !node
                    .parent()
                    .is_some_and(|p| p.child_by_field_name("name") == Some(node))
                {
                    type_paths.push(node);
                }
                continue;
            }
            _ => {}
        }
        stack.extend(node.named_children(&mut node.walk()));
    }
    // Resolve selectors only after all scala package renames are known.
    let is_scala = |path: &[&str]| matches!(path, [p] if *p == "scala" || packages.contains(p));
    let mut aliases = HashSet::default();
    let mut native_export = false;
    for (export, path, selectors) in imports {
        let path = path.strip_prefix(&["_root_"]).unwrap_or(&path);
        if export && selectors.is_empty() && path.strip_suffix(&["native"]).is_some_and(is_scala) {
            native_export = true;
        }
        if is_scala(path) {
            for selector in selectors {
                if let Some(alias) = rename(selector, "native") {
                    if export {
                        native_export = true;
                    } else {
                        aliases.insert(alias);
                    }
                } else if export
                    && (selector.kind() == "namespace_wildcard"
                        || (selector.kind() == "identifier" && name(selector) == "native"))
                {
                    native_export = true;
                }
            }
        }
    }
    let is_candidate = |path: Node<'_>| {
        let Some(parts) = path_parts(path) else {
            return false;
        };
        match parts.as_slice() {
            [id] => *id == "native" || aliases.contains(id),
            ["native", qualifier] => *qualifier == "scala" || packages.contains(qualifier),
            ["native", "scala", "_root_"] => true,
            _ => false,
        }
    };
    let file_candidate = native_export || type_paths.into_iter().any(is_candidate);
    let mut result = HashSet::default();
    for (method, annotation) in annotations {
        if file_candidate {
            result.insert((method.start_byte(), method.end_byte()));
            continue;
        }
        stack.extend(annotation);
        while let Some(node) = stack.pop() {
            match node.kind() {
                "type_identifier" | "stable_type_identifier" | "stable_identifier" => {
                    if is_candidate(node) {
                        result.insert((method.start_byte(), method.end_byte()));
                        stack.clear();
                        break;
                    }
                }
                _ => stack.extend(node.named_children(&mut node.walk())),
            }
        }
    }
    Some(ScalaNativeMethods::Candidates(result))
}

/// Which bodied Scala `function_definition` spans may designate scala.native.
pub enum ScalaNativeMethods {
    /// A clean tree: exactly these spans are candidates.
    Candidates(brokk_bifrost_core::hash::HashSet<(usize, usize)>),
    /// A recovered tree: these spans are proven not to be candidates, and
    /// every other method in the file stays one.
    Excluded(brokk_bifrost_core::hash::HashSet<(usize, usize)>),
}

impl ScalaNativeMethods {
    pub fn may_be_native(&self, span: (usize, usize)) -> bool {
        match self {
            Self::Candidates(spans) => spans.contains(&span),
            Self::Excluded(spans) => !spans.contains(&span),
        }
    }
}

/// On a recovered tree, the spans of methods that no annotation can reach:
/// error-free, unannotated `function_definition`s outside every ERROR node
/// whose nearest preceding construct is error-free. Comments and delimiter
/// tokens are skipped, and a method that starts its parent uses the parent's
/// preceding construct. Annotated methods stay open, because
/// the imports and aliases that classify them may sit in recovery syntax.
///
/// Recovery can also detach an annotation from the method it was written
/// for: `@N {` wraps `@N` in an ERROR before a block whose first method looks
/// intact, and an unclosed `@native class X {` hangs the annotation on a
/// broken class. So the whole file stays unclassified (None) when an
/// annotation, or a token whose text mentions `@` or `native`, sits inside an
/// ERROR node, or an annotation's construct other than a method has errors.
fn recovered_non_native_methods(
    root: Node<'_>,
    source: &str,
) -> Option<brokk_bifrost_core::hash::HashSet<(usize, usize)>> {
    let has_error = |node: Node<'_>| node.is_error() || node.is_missing() || node.has_error();
    let preceded_cleanly = |mut node: Node<'_>| loop {
        let mut previous = node.prev_sibling();
        // Skip clean comments and delimiters such as `;` and `{`, so the
        // nearest construct decides. Recovery can mark an ERROR node as an
        // extra, and a MISSING token is unnamed; both have errors and stop here.
        while let Some(skip) =
            previous.filter(|&n| (!n.is_named() || n.is_extra()) && !has_error(n))
        {
            previous = skip.prev_sibling();
        }
        match (previous, node.parent()) {
            (Some(previous), _) => return !has_error(previous),
            (None, Some(parent)) => node = parent,
            (None, None) => return true,
        }
    };
    let mut excluded = brokk_bifrost_core::hash::HashSet::default();
    let mut stack = vec![(root, false)];
    while let Some((node, in_error)) = stack.pop() {
        let in_error = in_error || node.is_error();
        let annotation = node.kind() == "annotation";
        // A recovery leaf, including a childless ERROR, can hold raw `@N` or
        // `@native` text, so any leaf text mentioning either opens the file.
        let leaf_mentions_at_or_native = node.child_count() == 0 && {
            let text = scala_node_text(node, source);
            text.contains('@') || text.contains("native")
        };
        if in_error && (annotation || node.kind() == "@" || leaf_mentions_at_or_native) {
            return None;
        }
        if annotation
            && node
                .parent()
                .is_some_and(|p| p.kind() != "function_definition" && has_error(p))
        {
            return None;
        }
        if node.kind() == "function_definition"
            && !in_error
            && !has_error(node)
            && !node
                .children(&mut node.walk())
                .any(|child| child.kind() == "annotation")
            && preceded_cleanly(node)
        {
            excluded.insert((node.start_byte(), node.end_byte()));
        }
        stack.extend(
            node.children(&mut node.walk())
                .map(|child| (child, in_error)),
        );
    }
    Some(excluded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    fn parsed_export(source: &str) -> ScalaExportInfo {
        let mut parser = Parser::new();
        parser
            .set_language(&crate::scala::language::LANGUAGE.into())
            .expect("Scala parser");
        let tree = parser.parse(source, None).expect("Scala syntax tree");
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "export_declaration" {
                return scala_export_info_from_node(node, source).expect("structured export");
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        panic!("missing export declaration in {source:?}");
    }

    #[test]
    #[hardwon("#933: Scala inverse usage missed callables imported through export chains")]
    fn scala_export_parser_preserves_selector_semantics() {
        let export = parsed_export(
            "object Facade { export Core.{dropped as _, original as renamed, kept, *} }",
        );
        assert_eq!(export.owner_path, ["Core"]);
        assert_eq!(
            export.selectors,
            [
                ScalaExportSelector::Named {
                    source_name: "dropped".to_string(),
                    visible_name: None,
                },
                ScalaExportSelector::Named {
                    source_name: "original".to_string(),
                    visible_name: Some("renamed".to_string()),
                },
                ScalaExportSelector::Named {
                    source_name: "kept".to_string(),
                    visible_name: Some("kept".to_string()),
                },
                ScalaExportSelector::Wildcard,
            ]
        );
    }

    #[test]
    #[hardwon("#933: Scala inverse usage missed callables imported through export chains")]
    fn scala_export_parser_distinguishes_given_from_ordinary_wildcard() {
        let given = parsed_export("object Facade { export Core.given }");
        assert_eq!(given.selectors, [ScalaExportSelector::GivenWildcard]);
        let ordinary = parsed_export("object Facade { export Core.* }");
        assert_eq!(ordinary.selectors, [ScalaExportSelector::Wildcard]);
    }
}
