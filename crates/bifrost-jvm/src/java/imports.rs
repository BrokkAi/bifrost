//! What a Java `import` declaration says.
//!
//! The parser-derived reading of an `import_declaration` node and the four
//! questions the resolvers ask of the resulting [`ImportInfo`]. The caching, the
//! reverse import index and the same-package reference index stay in
//! `analyzer/java/imports.rs` because they read the analyzer's own cells; the
//! resolution built on top of these helpers is in
//! [`crate::java::graph_support`].

use brokk_bifrost_core::analyzer::common::node_span;
use brokk_bifrost_core::analyzer::model::{
    ImportInfo, StructuredImportPath, StructuredImportPathKind,
};
use tree_sitter::Node;

use crate::java::declarations::node_text;

/// Collect the qualified name owned directly by a package or import
/// declaration. The walk accepts only Java qualified-identifier AST shapes,
/// so annotations and recovery nodes cannot become route segments.
pub(crate) fn directive_path_segments<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> Option<Vec<(Node<'tree>, &'source str)>> {
    let mut segments = Vec::new();
    visit_directive_path_segments(node, source, |segment, spelling| {
        segments.push((segment, spelling));
    })
    .then_some(segments)
}

/// Visit a directive's path without allocating. Validation precedes callbacks,
/// so malformed paths never expose a partial interpretation to the caller.
pub(crate) fn visit_directive_path_segments<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
    mut visit: impl FnMut(Node<'tree>, &'source str),
) -> bool {
    debug_assert!(matches!(
        node.kind(),
        "package_declaration" | "import_declaration"
    ));
    let mut cursor = node.walk();
    let mut paths = node.named_children(&mut cursor).filter(|child| {
        !child.is_extra() && matches!(child.kind(), "identifier" | "scoped_identifier")
    });
    let Some(path) = paths.next() else {
        return false;
    };
    if paths.next().is_some() || path.is_error() || path.is_missing() || path.has_error() {
        return false;
    }
    // Cursor traversal avoids both a depth-dependent stack and a segment buffer.
    for validate in [true, false] {
        let mut cursor = path.walk();
        loop {
            let current = cursor.node();
            if validate {
                match current.kind() {
                    "identifier" if !node_text(current, source).trim().is_empty() => {}
                    "scoped_identifier" => {
                        let mut children_cursor = current.walk();
                        let mut children = current
                            .named_children(&mut children_cursor)
                            .filter(|child| !child.is_extra());
                        if !matches!(
                            children.next().map(|n| n.kind()),
                            Some("identifier" | "scoped_identifier")
                        ) || !matches!(
                            children.next().map(|n| n.kind()),
                            Some("identifier" | "scoped_identifier")
                        ) || children.next().is_some()
                        {
                            return false;
                        }
                    }
                    _ => return false,
                }
            } else if current.kind() == "identifier" {
                visit(current, node_text(current, source).trim());
            }
            if current.kind() == "scoped_identifier" && cursor.goto_first_child() {
                while cursor.node().is_extra() || !cursor.node().is_named() {
                    if !cursor.goto_next_sibling() {
                        return false;
                    }
                }
                continue;
            }
            loop {
                if cursor.node() == path {
                    break;
                }
                let mut found = false;
                while cursor.goto_next_sibling() {
                    if cursor.node().is_named() && !cursor.node().is_extra() {
                        found = true;
                        break;
                    }
                }
                if found {
                    break;
                }
                if !cursor.goto_parent() {
                    return false;
                }
            }
            if cursor.node() == path {
                break;
            }
        }
    }
    true
}

/// The structured interpretation of one Java package declaration shared by
/// display identity and native resolution. A malformed path remains attached
/// to its declaration so native admission can retain its existing gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JavaPackageHeader {
    None,
    Valid,
    MalformedUnknown,
}

pub(crate) fn classify_package_header(
    syntax: Option<&JavaPackageSyntax<'_, '_>>,
) -> JavaPackageHeader {
    match syntax {
        None => JavaPackageHeader::None,
        Some(syntax) => {
            if syntax.segments.is_none() {
                return JavaPackageHeader::MalformedUnknown;
            }
            // A missing terminator followed by a top-level block means
            // recovery consumed more of the package header. Preserve a
            // complete path across unrelated top-level errors.
            let mut cursor = syntax.node.walk();
            let missing_terminator = syntax
                .node
                .children(&mut cursor)
                .any(|child| child.kind() == ";" && child.is_missing());
            if missing_terminator
                && syntax
                    .node
                    .parent()
                    .is_some_and(|parent| parent.kind() == "program")
            {
                let mut next = syntax.node.next_sibling();
                while let Some(sibling) = next {
                    if sibling.kind() == "block" {
                        return JavaPackageHeader::MalformedUnknown;
                    }
                    if !sibling.is_extra() {
                        break;
                    }
                    next = sibling.next_sibling();
                }
            }
            let mut cursor = syntax.node.walk();
            for child in syntax.node.children(&mut cursor) {
                if (child.is_extra() && !child.is_error())
                    || matches!(child.kind(), "annotation" | "marker_annotation")
                {
                    continue;
                }
                if matches!(child.kind(), "identifier" | "scoped_identifier") {
                    // The collector has already checked the entire path.
                    return JavaPackageHeader::Valid;
                }
                if child.is_error() || child.is_missing() || child.has_error() {
                    return JavaPackageHeader::MalformedUnknown;
                }
            }
            JavaPackageHeader::MalformedUnknown
        }
    }
}

pub(crate) struct JavaPackageSyntax<'tree, 'source> {
    pub(crate) node: Node<'tree>,
    pub(crate) segments: Option<Vec<(Node<'tree>, &'source str)>>,
}

pub(crate) fn parse_package_syntax<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> JavaPackageSyntax<'tree, 'source> {
    assert_eq!(node.kind(), "package_declaration");
    JavaPackageSyntax {
        node,
        segments: directive_path_segments(node, source),
    }
}

/// The one structured interpretation of a Java import declaration shared by
/// the canonical source projection and native resolution lowering.
pub(crate) struct JavaImportSyntax<'tree, 'source> {
    pub(crate) segments: Option<Vec<(Node<'tree>, &'source str)>>,
    pub(crate) is_wildcard: bool,
    pub(crate) is_static: bool,
}

/// Read an import declaration's path and direct modifier tokens once.
pub(crate) fn parse_import_syntax<'tree, 'source>(
    node: Node<'tree>,
    source: &'source str,
) -> JavaImportSyntax<'tree, 'source> {
    let segments = directive_path_segments(node, source);
    let mut is_wildcard = false;
    let mut is_static = false;
    for child in node.children(&mut node.walk()) {
        match child.kind() {
            "asterisk" => is_wildcard = true,
            "static" => is_static = true,
            _ => {}
        }
    }
    JavaImportSyntax {
        segments,
        is_wildcard,
        is_static,
    }
}

impl<'tree, 'source> JavaImportSyntax<'tree, 'source> {
    pub(crate) fn to_import_info(&self, node: Node<'tree>, raw: String) -> ImportInfo {
        let last_segment_node = self
            .segments
            .as_ref()
            .and_then(|segments| segments.last().map(|(segment, _)| *segment));
        let segments = self
            .segments
            .as_ref()
            .map(|segments| {
                segments
                    .iter()
                    .map(|(_, spelling)| (*spelling).to_owned())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let identifier = (!self.is_wildcard)
            .then(|| segments.last().cloned())
            .flatten();
        let kind = if self.is_static {
            StructuredImportPathKind::StaticMember
        } else {
            StructuredImportPathKind::Namespace
        };
        // Java has no import aliases, so the token that spells the bound name
        // is always the path's last segment; a wildcard binds no single name.
        let binder_span = (!self.is_wildcard)
            .then(|| last_segment_node.map(node_span))
            .flatten();

        ImportInfo {
            raw_snippet: raw,
            is_wildcard: self.is_wildcard,
            is_global: false,
            identifier,
            alias: None,
            path: (!segments.is_empty()).then_some(StructuredImportPath {
                segments,
                kind: Some(kind),
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
                declaration_start_byte: node.start_byte(),
            }),
            binder_span,
        }
    }
}

pub fn parse_import_info(node: Node<'_>, source: &str, raw: String) -> ImportInfo {
    parse_import_syntax(node, source).to_import_info(node, raw)
}

/// The parser-derived path of a non-static import, or `None` for a static
/// import (or a malformed declaration that produced no segments). For an
/// on-demand (`.*`) import the segments name the package; the asterisk is
/// not a segment.
pub fn non_static_import_path(import: &ImportInfo) -> Option<&StructuredImportPath> {
    let path = import.path.as_ref()?;
    (path.kind != Some(StructuredImportPathKind::StaticMember)).then_some(path)
}

/// The parser-derived path of a static import, or `None` otherwise.
pub fn static_import_path(import: &ImportInfo) -> Option<&StructuredImportPath> {
    let path = import.path.as_ref()?;
    path.is_static_member_import().then_some(path)
}

/// The package prefix an import makes visible: every segment for an
/// on-demand (`.*`) import, every segment but the terminal member or type
/// name otherwise. `None` when no package segments remain.
pub fn import_package(import: &ImportInfo) -> Option<String> {
    let path = import.path.as_ref()?;
    if import.is_wildcard {
        return Some(path.render_segments("."));
    }
    let (_, package) = path.segments.split_last()?;
    (!package.is_empty()).then(|| package.join("."))
}

#[cfg(test)]
mod directive_visit_tests {
    use super::*;

    #[test]
    fn visits_import_segments_in_source_order() {
        let source = "import java.util.regex.Pattern; import static java.util.regex.Pattern.*;";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let imports: Vec<_> = root.named_children(&mut root.walk()).collect();
        for (node, expected) in imports.into_iter().zip([
            &["java", "util", "regex", "Pattern"][..],
            &["java", "util", "regex", "Pattern"][..],
        ]) {
            let mut actual = Vec::new();
            assert!(visit_directive_path_segments(node, source, |_, name| {
                actual.push(name)
            }));
            assert_eq!(actual, expected);
            assert_eq!(
                parse_import_syntax(node, source)
                    .segments
                    .unwrap()
                    .iter()
                    .map(|(_, name)| *name)
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }
}
