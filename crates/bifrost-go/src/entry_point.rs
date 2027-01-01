//! Go entry-point classification hooks.

use brokk_bifrost_core::analyzer::CodeUnit;
use tree_sitter::Node;

/// Whether Go's runtime or test harness calls `candidate` without a written
/// call site.
///
/// `package_clause` is the structured declared package identifier for the
/// candidate's file. A missing or empty clause leaves a function named `main`
/// inconclusive.
///
/// Lives here beside the other Go usage-graph facts, as C++'s
/// `is_cpp_global_main` does: dead-code analysis both filters candidates on it
/// and holds such candidates back from the bulk proof, so it cannot live in
/// either caller.
pub fn go_implicit_entry_point(candidate: &CodeUnit, package_clause: Option<&str>) -> Option<bool> {
    if !candidate.is_function() {
        return Some(false);
    }
    let name = candidate.identifier();
    if name == "init" {
        return Some(true);
    }
    if name == "main" {
        let package_clause = package_clause.filter(|package_clause| !package_clause.is_empty())?;
        return Some(package_clause == "main");
    }
    Some(
        candidate
            .source()
            .rel_path()
            .to_string_lossy()
            .ends_with("_test.go")
            && go_test_entry_point_name(name),
    )
}

fn go_test_entry_point_name(name: &str) -> bool {
    ["Test", "Benchmark", "Fuzz", "Example"]
        .into_iter()
        .any(|prefix| go_test_name_matches_prefix(name, prefix))
}

fn go_test_name_matches_prefix(name: &str, prefix: &str) -> bool {
    let Some(rest) = name.strip_prefix(prefix) else {
        return false;
    };
    rest.chars().next().is_none_or(|ch| !ch.is_lowercase())
}

/// Whether a `//go:wasmexport` directive marks the function declared by
/// `declaration` as a possible Wasm host entry point, which needs no written
/// call site.
///
/// The compiler attaches every directive written since the previous
/// declaration to the next one, across blank lines and other comments, and a
/// directive between `func` and the name attaches too. It honors the directive
/// only for GOARCH=wasm and rejects it on methods. Neither the selected build
/// nor the file's name or build constraint is consulted: `go build file.go`
/// compiles a named file for Wasm even when its suffix or constraint excludes
/// it from package builds, so only the directive itself decides.
pub fn go_is_wasmexport_declaration(declaration: Node<'_>, source: &str) -> bool {
    if declaration.kind() != "function_declaration" {
        return false;
    }
    // Go matches the literal `go:wasmexport ` prefix, requires exactly one
    // field, and rejects a directive that follows other code on its line.
    let directive = |node: Node<'_>| {
        node.kind() == "comment"
            && source[node.byte_range()]
                .strip_prefix("//go:wasmexport ")
                .is_some_and(|tail| tail.split_whitespace().count() == 1)
            && node
                .prev_sibling()
                .is_none_or(|previous| previous.end_position().row < node.start_position().row)
    };
    let mut sibling = declaration.prev_sibling();
    while let Some(node) = sibling {
        if node.is_named() && node.kind() != "comment" {
            break;
        }
        if directive(node) {
            return true;
        }
        sibling = node.prev_sibling();
    }
    let Some(name) = declaration.child_by_field_name("name") else {
        return false;
    };
    let mut cursor = declaration.walk();
    declaration
        .children(&mut cursor)
        .take_while(|child| child.start_byte() < name.start_byte())
        .any(directive)
}

#[cfg(test)]
mod tests {
    use super::go_is_wasmexport_declaration;

    /// The compiler matches `go:wasmexport ` with a literal space, requires
    /// exactly one field (the export name), and rejects a directive that
    /// follows code on the same line.
    #[test]
    fn wasmexport_directive_spelling_and_placement() {
        for (preamble, exported) in [
            ("//go:wasmexport api", true),
            ("//go:wasmexport api \t", true),
            ("//go:wasmexport\tapi", false),
            ("//go:wasmexport", false),
            ("//go:wasmexport a b", false),
            ("//go:wasmexportx api", false),
            ("// go:wasmexport api", false),
            ("func g() {} //go:wasmexport api", false),
            ("/* c */ //go:wasmexport api", false),
        ] {
            assert_eq!(exported_from(preamble), exported, "{preamble:?}");
        }
    }

    fn exported_from(preamble: &str) -> bool {
        let source = format!("package main\n\n{preamble}\nfunc f() {{}}\n");
        let tree = crate::parse::parse_go(&source).unwrap();
        let root = tree.root_node();
        let mut cursor = root.walk();
        let declaration = root
            .children(&mut cursor)
            .filter(|node| node.kind() == "function_declaration")
            .last()
            .unwrap();
        go_is_wasmexport_declaration(declaration, &source)
    }
}
