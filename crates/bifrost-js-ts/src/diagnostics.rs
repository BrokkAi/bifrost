//! JS/TS semantic diagnostics: the unrecognized-symbol scope/binding walk, plus
//! the classification of every binding an external module specifier introduces.
//!
//! One collector for both dialects. `brokk-bifrost-analysis` keeps the two
//! entry points that guard on the concrete analyzer being present
//! (`analyzer/js_ts/diagnostics.rs`), the retained-npm-surface evidence the two
//! entry points supply, and the analyzer-bound tests; everything the walk
//! itself does is syntax and core types.
//!
//! The collector builds a [`SemanticDiagnosticReport`] directly, so every
//! candidate it looked at leaves a typed outcome. Two populations reach it:
//!
//! - Names the file spells. A name the lexical surface binds is resolved
//!   against a complete workspace-local surface; a name it does not bind is
//!   absent from that same complete surface.
//! - Bindings an external module specifier introduces. `brokk-bifrost-js-ts`
//!   cannot name a semantic-model overlay, so the retained npm surface answers
//!   for those through [`JsTsExternalSurfaceEvidence`].

use crate::imports::{
    js_ts_module_identity, require_call_module_specifier, try_resolve_js_ts_module_specifier,
};
use crate::parse::{
    FLOW_UNSUPPORTED_DETAIL, flow_dialect_blocks_extraction, js_ts_tree_sitter_language_for_file,
};
use crate::syntax::{
    compute_import_binder, for_each_parameter, introduces_js_ts_scope, is_declaration_identifier,
    is_known_js_ts_global, is_object_in_member_expression, is_property_key_in_member, slice,
};
use crate::tsconfig::AliasResolver;
use brokk_bifrost_core::analyzer::model::{
    SemanticAbsenceProof, SemanticDiagnostic, SemanticDiagnosticDomain,
    SemanticDiagnosticIncompleteReason, SemanticDiagnosticReport,
};
use brokk_bifrost_core::analyzer::semantic_diagnostics::{ScopeStack, node_range};
use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;
use brokk_bifrost_core::analyzer::tree_walk::collect_parse_errors;
use brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed;
use brokk_bifrost_core::analyzer::{CodeUnitIndex, Language, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_core::text_utils::compute_line_starts;
use std::path::Path;
use tree_sitter::{Node, Parser};

pub const JS_TS_UNRECOGNIZED_SYMBOL: &str = "js_ts_unrecognized_symbol";
pub const JS_TS_MISSING_MODULE_EXPORT: &str = "js_ts_missing_module_export";
pub const JAVASCRIPT_SEMANTIC_DIAGNOSTIC_SOURCE: &str = "bifrost-javascript";
pub const TYPESCRIPT_SEMANTIC_DIAGNOSTIC_SOURCE: &str = "bifrost-typescript";
const MAX_JS_TS_SEMANTIC_DIAGNOSTIC_BYTES: usize = 512 * 1024;
const MAX_JS_TS_SEMANTIC_DIAGNOSTICS: usize = 200;

/// What the retained external surface can prove about one imported name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsTsExportedNameEvidence {
    /// An activated pack surface for the module declares the name.
    Indexed,
    /// Every pack that contributes the module's surface is complete, and none
    /// of them declares the name.
    AbsentFromCompleteSurface,
    /// Nothing retained can decide the name. The reasons say why.
    Undecided(Vec<SemanticDiagnosticIncompleteReason>),
}

/// What the retained external surface can prove about a whole module.
///
/// A default, namespace, side-effect, or CommonJS binding names no single
/// export, so this deliberately has no absence arm: the surface records a
/// default export under its own declaration name rather than as `default`, and
/// `esModuleInterop` lets a default binding stand for a CommonJS module
/// object. Neither fact can be checked from a declaration surface, so a
/// module-shaped binding is never proof of absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsTsModuleEvidence {
    /// An activated pack surface declares the module.
    Indexed,
    /// Nothing retained declares the module. The reasons say why.
    Undecided(Vec<SemanticDiagnosticIncompleteReason>),
}

/// The retained external evidence a JS/TS diagnostic request may consult.
///
/// `brokk-bifrost-js-ts` depends only on `brokk-bifrost-core` and cannot name a
/// `SemanticModelOverlay` or retained dependency-discovery evidence, so the
/// analysis side implements this and the collector asks structured questions
/// through it. This mirrors Java's `external_boundary_evidence` split.
///
/// Every implementation reads retained state only. A diagnostic request must
/// never walk `node_modules`, read a lockfile, or start dependency discovery;
/// state that has not been retained is a typed incomplete outcome, never an
/// error and never a reason to go and look.
pub trait JsTsExternalSurfaceEvidence {
    /// Whether the retained declaration surface proves a global ambient name.
    fn classify_global_name(&self, _name: &str) -> bool {
        false
    }

    /// Whether the retained surface of `module_specifier` exports `name`.
    fn classify_exported_name(
        &self,
        module_specifier: &str,
        name: &str,
    ) -> JsTsExportedNameEvidence;

    /// Whether `module_specifier` has a retained surface at all.
    fn classify_module(&self, module_specifier: &str) -> JsTsModuleEvidence;
}

#[allow(clippy::too_many_arguments)]
pub fn collect_js_ts_semantic_diagnostics(
    analyzer: &dyn CodeUnitIndex,
    evidence: &dyn JsTsExternalSurfaceEvidence,
    file: &ProjectFile,
    source: &str,
    language: Language,
    diagnostic_source: &'static str,
    aliases: &AliasResolver,
) -> SemanticDiagnosticReport {
    let mut report = SemanticDiagnosticReport::new();
    if source.len() > MAX_JS_TS_SEMANTIC_DIAGNOSTIC_BYTES {
        report.push_incomplete(None, vec![SemanticDiagnosticIncompleteReason::Truncated]);
        return report;
    }
    let Some(parser_language) = js_ts_tree_sitter_language_for_file(file, language) else {
        report.push_incomplete(
            None,
            vec![SemanticDiagnosticIncompleteReason::UnsupportedSemantics {
                detail: format!("no JS/TS grammar serves {}", file.rel_path().display()),
            }],
        );
        return report;
    };
    let mut parser = Parser::new();
    if parser.set_language(&parser_language).is_err() {
        report.push_incomplete(
            None,
            vec![SemanticDiagnosticIncompleteReason::UnsupportedSemantics {
                detail: "JS/TS parser is unavailable".to_string(),
            }],
        );
        return report;
    }
    let Some(tree) = parser.parse(source, None) else {
        report.push_incomplete(
            None,
            vec![SemanticDiagnosticIncompleteReason::UnsupportedSemantics {
                detail: "JS/TS source did not parse".to_string(),
            }],
        );
        return report;
    };
    let root = tree.root_node();
    let mut parse_errors = Vec::new();
    collect_parse_errors(root, &mut parse_errors);
    if !parse_errors.is_empty() {
        // A malformed file's scope surface is not the one the author meant.
        // Parse errors travel the separate LSP path; the semantic report
        // records that this file could not be judged, so an empty result is
        // not mistaken for clean. A Flow file says *why* no JS/TS grammar
        // could read it, which is a different fact from a typo (#1786).
        let detail = if flow_dialect_blocks_extraction(file, root, source) {
            FLOW_UNSUPPORTED_DETAIL.to_string()
        } else {
            "JS/TS source has parse errors".to_string()
        };
        report.push_incomplete(
            None,
            vec![SemanticDiagnosticIncompleteReason::UnsupportedSemantics { detail }],
        );
        return report;
    }

    let line_starts = compute_line_starts(source);
    let import_binder = compute_import_binder(source, &tree);
    let known_imports = import_binder
        .names()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect();
    let same_file_declarations = analyzer
        .top_level_declarations(file)
        .into_iter()
        .map(|unit| unit.identifier().to_string())
        .filter(|name| !name.is_empty())
        .collect();

    ExternalModuleClassifier {
        source,
        file,
        language,
        aliases,
        evidence,
        line_starts: &line_starts,
        diagnostic_source,
        locally_declared_modules: locally_declared_modules(root, source),
    }
    .classify(root, &mut report);

    let mut collector = JsTsDiagnosticCollector {
        source,
        diagnostic_source,
        file_rel_path: file.rel_path(),
        line_starts: &line_starts,
        known_imports,
        same_file_declarations,
        evidence,
        report,
        errors: 0,
    };
    collector.scan_tree(root);
    collector.report
}

/// The bindings an external module specifier introduces, classified against the
/// retained npm surface.
///
/// Nothing here re-reads the file system. A specifier that resolves to a
/// workspace file is the export graph's business and is left alone; a bare
/// specifier the workspace itself declares with `declare module '...'` is
/// workspace-local; everything else is an external boundary the retained
/// surface must answer for.
struct ExternalModuleClassifier<'a> {
    source: &'a str,
    file: &'a ProjectFile,
    language: Language,
    aliases: &'a AliasResolver,
    evidence: &'a dyn JsTsExternalSurfaceEvidence,
    line_starts: &'a [usize],
    diagnostic_source: &'static str,
    locally_declared_modules: HashSet<String>,
}

impl ExternalModuleClassifier<'_> {
    fn classify(&self, root: Node<'_>, report: &mut SemanticDiagnosticReport) {
        for index in 0..root.named_child_count() {
            let Some(child) = root.named_child(index) else {
                continue;
            };
            match child.kind() {
                "import_statement" => self.classify_import_statement(child, report),
                // `export { name } from 'pkg'` and `export * from 'pkg'` read
                // the same module surface an import does.
                "export_statement" => self.classify_export_statement(child, report),
                "lexical_declaration" | "variable_declaration" => {
                    self.classify_require_declaration(child, report)
                }
                _ => {}
            }
        }
    }

    fn classify_import_statement(&self, node: Node<'_>, report: &mut SemanticDiagnosticReport) {
        let Some(source_node) = node.child_by_field_name("source") else {
            return;
        };
        let Some(specifier) = module_specifier_text(source_node, self.source) else {
            return;
        };
        let Some(specifier) = self.external_specifier(specifier, source_node, report) else {
            return;
        };
        let mut clauses = 0;
        let mut cursor = node.walk();
        for clause in node.named_children(&mut cursor) {
            if clause.kind() != "import_clause" {
                continue;
            }
            clauses += 1;
            let mut clause_cursor = clause.walk();
            for clause_child in clause.named_children(&mut clause_cursor) {
                match clause_child.kind() {
                    // `import local from 'pkg'`.
                    "identifier" => self.push_module(specifier, clause_child, report),
                    // `import * as ns from 'pkg'`.
                    "namespace_import" => self.push_module(specifier, clause_child, report),
                    "named_imports" => {
                        let mut spec_cursor = clause_child.walk();
                        for spec in clause_child.named_children(&mut spec_cursor) {
                            if spec.kind() != "import_specifier" {
                                continue;
                            }
                            if let Some(name) = spec.child_by_field_name("name") {
                                self.push_exported_name(specifier, name, report);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if clauses == 0 {
            // `import 'pkg'`: a side effect, so the module itself is the
            // whole question.
            self.push_module(specifier, source_node, report);
        }
    }

    fn classify_export_statement(&self, node: Node<'_>, report: &mut SemanticDiagnosticReport) {
        let Some(source_node) = node.child_by_field_name("source") else {
            return;
        };
        let Some(specifier) = module_specifier_text(source_node, self.source) else {
            return;
        };
        let Some(specifier) = self.external_specifier(specifier, source_node, report) else {
            return;
        };
        let mut named = 0;
        let mut stack = vec![node];
        while let Some(current) = stack.pop() {
            if current.kind() == "export_specifier" {
                if let Some(name) = current.child_by_field_name("name") {
                    named += 1;
                    self.push_exported_name(specifier, name, report);
                }
                continue;
            }
            push_named_children_reversed(current, &mut stack);
        }
        if named == 0 {
            // `export * from 'pkg'` re-exports the whole surface.
            self.push_module(specifier, source_node, report);
        }
    }

    fn classify_require_declaration(&self, node: Node<'_>, report: &mut SemanticDiagnosticReport) {
        let mut cursor = node.walk();
        for declarator in node.named_children(&mut cursor) {
            if declarator.kind() != "variable_declarator" {
                continue;
            }
            let Some(value) = declarator.child_by_field_name("value") else {
                continue;
            };
            let Some(specifier) = require_call_module_specifier(value, self.source) else {
                continue;
            };
            let anchor = declarator.child_by_field_name("name").unwrap_or(declarator);
            let Some(specifier) = self.external_specifier(&specifier, anchor, report) else {
                continue;
            };
            // A `require` binding reads a CommonJS module object, whose shape a
            // TypeScript declaration surface describes only indirectly. Judge
            // the module, never one name destructured off it.
            self.push_module(specifier, anchor, report);
        }
    }

    /// The specifier as an external npm boundary in its canonical spelling, or
    /// `None` when this request has no external question to ask about it.
    ///
    /// Every downstream judgement keys on what this returns, so the `node:`
    /// scheme is folded here once: `node:fs` and `fs` ask one question about
    /// one module (#2609).
    fn external_specifier<'s>(
        &self,
        specifier: &'s str,
        anchor: Node<'_>,
        report: &mut SemanticDiagnosticReport,
    ) -> Option<&'s str> {
        let module = js_ts_module_identity(specifier)?;
        match try_resolve_js_ts_module_specifier(
            self.aliases.project(),
            self.file,
            specifier,
            self.language,
            Some(self.aliases),
        ) {
            Ok(files) if !files.is_empty() => None,
            Ok(_) => Some(module.specifier),
            Err(()) => {
                report.push_incomplete(
                    Some(node_range(anchor, self.line_starts)),
                    vec![
                        SemanticDiagnosticIncompleteReason::CanonicalFactsUnavailable {
                            detail: format!(
                                "module resolution inputs for `{specifier}` are unavailable"
                            ),
                        },
                    ],
                );
                None
            }
        }
    }

    fn push_exported_name(
        &self,
        specifier: &str,
        name_node: Node<'_>,
        report: &mut SemanticDiagnosticReport,
    ) {
        let name = slice(name_node, self.source);
        if name.is_empty() {
            return;
        }
        let range = node_range(name_node, self.line_starts);
        if self.locally_declared_modules.contains(specifier) {
            report.push_resolved(range, BoundaryStatus::WorkspaceLocal);
            return;
        }
        match self.evidence.classify_exported_name(specifier, name) {
            JsTsExportedNameEvidence::Indexed => {
                report.push_resolved(range, BoundaryStatus::ExternalIndexed)
            }
            JsTsExportedNameEvidence::AbsentFromCompleteSurface => report.push_absent(
                SemanticAbsenceProof {
                    range,
                    domain: SemanticDiagnosticDomain::Module {
                        name: specifier.to_string(),
                    },
                    boundary: BoundaryStatus::ExternalIndexed,
                },
                SemanticDiagnostic {
                    range,
                    source: self.diagnostic_source,
                    kind: JS_TS_MISSING_MODULE_EXPORT,
                    message: format!("Module `{specifier}` has no exported member `{name}`"),
                },
            ),
            JsTsExportedNameEvidence::Undecided(reasons) => {
                report.push_incomplete(Some(range), reasons)
            }
        }
    }

    fn push_module(
        &self,
        specifier: &str,
        anchor: Node<'_>,
        report: &mut SemanticDiagnosticReport,
    ) {
        let range = node_range(anchor, self.line_starts);
        if self.locally_declared_modules.contains(specifier) {
            report.push_resolved(range, BoundaryStatus::WorkspaceLocal);
            return;
        }
        match self.evidence.classify_module(specifier) {
            JsTsModuleEvidence::Indexed => {
                report.push_resolved(range, BoundaryStatus::ExternalIndexed)
            }
            JsTsModuleEvidence::Undecided(reasons) => report.push_incomplete(Some(range), reasons),
        }
    }
}

/// The bare module specifiers this file itself declares with
/// `declare module 'name' { ... }`, in the canonical spelling
/// `external_specifier` produces.
///
/// An ambient module declaration is the workspace's own surface for that
/// specifier, so an import from it resolves workspace-locally and no retained
/// external surface can contradict it. Only this file's declarations are
/// visible here; a sibling file's ambient declaration is a wider question that
/// the analyzer's declaration index would have to answer.
fn locally_declared_modules(root: Node<'_>, source: &str) -> HashSet<String> {
    ambient_module_declarations(root, source)
        .0
        .into_iter()
        .map(|name| {
            // Diagnostics treat `node:fs` and `fs` as the same import.
            js_ts_module_identity(&name)
                .map(|module| module.specifier.to_owned())
                .unwrap_or(name)
        })
        .collect()
}

/// The declarations and whether their quoted names were all readable without
/// interpreting escapes. An uncertain name cannot certify absence of a module.
pub(crate) fn ambient_module_declarations(root: Node<'_>, source: &str) -> (HashSet<String>, bool) {
    let mut declared = HashSet::default();
    let mut complete = true;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        // The TypeScript grammar spells `declare module 'x'` as `module` and
        // `namespace x` as `internal_module`, and older trees reuse
        // `internal_module` for both. A quoted name is what distinguishes a
        // module-specifier declaration from a namespace either way.
        if matches!(node.kind(), "module" | "internal_module")
            && let Some(name) = node.child_by_field_name("name")
            && name.kind() == "string"
        {
            let mut cursor = name.walk();
            if name
                .named_children(&mut cursor)
                .any(|child| child.kind() != "string_fragment")
            {
                complete = false;
            }
            let Some(text) = module_specifier_text(name, source) else {
                complete = false;
                continue;
            };
            // Ownership must match the declared spelling, not the diagnostic
            // import normalization (`node:*` is not a wildcard for `express`).
            declared.insert(text.to_owned());
            continue;
        }
        // Ambient declarations can also be wrapped by an export statement.
        if matches!(
            node.kind(),
            "program" | "ambient_declaration" | "export_statement"
        ) {
            push_named_children_reversed(node, &mut stack);
        }
    }
    (declared, complete)
}

/// A `string` node's own text carries its quotes; its `string_fragment` child
/// is the specifier. Read the child rather than trimming delimiters off the
/// parent's text.
fn module_specifier_text<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    if node.kind() != "string" {
        return None;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| child.kind() == "string_fragment")
        .map(|fragment| slice(fragment, source))
        .filter(|text| !text.is_empty())
}

struct JsTsDiagnosticCollector<'a> {
    source: &'a str,
    diagnostic_source: &'static str,
    /// The workspace-relative path that names the lexical surface each absence
    /// proof was checked against.
    file_rel_path: &'a Path,
    line_starts: &'a [usize],
    known_imports: HashSet<String>,
    same_file_declarations: HashSet<String>,
    evidence: &'a dyn JsTsExternalSurfaceEvidence,
    report: SemanticDiagnosticReport,
    errors: usize,
}

enum ScanFrame<'tree> {
    Node(Node<'tree>),
    ExitScope,
    DeclarePattern(Node<'tree>),
}

impl JsTsDiagnosticCollector<'_> {
    fn scan_tree(&mut self, root: Node<'_>) {
        let mut scopes = ScopeStack::default();
        scopes.enter();
        for name in self
            .known_imports
            .iter()
            .chain(self.same_file_declarations.iter())
        {
            scopes.declare(name.clone());
        }
        declare_function_scoped_bindings(root, self.source, &mut scopes);

        let mut stack = vec![ScanFrame::Node(root)];
        while let Some(frame) = stack.pop() {
            if self.errors >= MAX_JS_TS_SEMANTIC_DIAGNOSTICS {
                self.report
                    .push_incomplete(None, vec![SemanticDiagnosticIncompleteReason::Truncated]);
                break;
            }
            match frame {
                ScanFrame::Node(node) => self.scan_node(node, &mut scopes, &mut stack),
                ScanFrame::ExitScope => scopes.exit(),
                ScanFrame::DeclarePattern(node) => {
                    declare_binding_pattern(node, self.source, &mut scopes)
                }
            }
        }
    }

    fn scan_node<'tree>(
        &mut self,
        node: Node<'tree>,
        scopes: &mut ScopeStack,
        stack: &mut Vec<ScanFrame<'tree>>,
    ) {
        let kind = node.kind();
        if is_suppressed_subtree(kind) {
            return;
        }
        if is_dynamic_require_call(node, self.source) {
            self.report.push_incomplete(
                Some(node_range(node, self.line_starts)),
                vec![SemanticDiagnosticIncompleteReason::DynamicBehavior {
                    detail: "require() argument is not a literal module specifier".to_string(),
                }],
            );
        }

        declare_declaration_name_in_current_scope(node, self.source, scopes);
        let introduces_scope =
            introduces_js_ts_scope(kind) || kind == "generator_function_declaration";
        if introduces_scope {
            scopes.enter();
            if crate::syntax::js_ts_is_var_scope_kind(kind) && kind != "arrow_function" {
                scopes.declare("arguments".to_string());
            }
            if let Some(parameters) = node.child_by_field_name("parameters") {
                declare_parameter_bindings(parameters, self.source, scopes);
            }
            declare_declaration_name_in_current_scope(node, self.source, scopes);
            declare_function_scoped_bindings(node, self.source, scopes);
            if matches!(kind, "catch_clause" | "arrow_function")
                && let Some(parameter) = node.child_by_field_name("parameter")
            {
                declare_binding_pattern(parameter, self.source, scopes);
            }
            stack.push(ScanFrame::ExitScope);
        }

        match kind {
            "variable_declarator" => {
                if let Some(value) = node.child_by_field_name("value") {
                    stack.push(ScanFrame::DeclarePattern(
                        node.child_by_field_name("name").unwrap_or(value),
                    ));
                    stack.push(ScanFrame::Node(value));
                } else if let Some(name) = node.child_by_field_name("name") {
                    declare_binding_pattern(name, self.source, scopes);
                }
                return;
            }
            "identifier" | "type_identifier" | "shorthand_property_identifier" => {
                self.handle_identifier(node, scopes);
            }
            _ => {}
        }

        push_named_children(stack, node);
    }

    fn handle_identifier(&mut self, node: Node<'_>, scopes: &ScopeStack) {
        let text = slice(node, self.source);
        if text.is_empty() || is_known_js_ts_global(text) || is_unsafe_reference_context(node) {
            // Not a checked lookup: the name is a language global, or it sits
            // where JS/TS gives an identifier a meaning the lexical surface
            // does not decide (a member name off an unknown receiver, a
            // property key, a label). These stay suppressed without an
            // outcome because no lookup was attempted, not because one failed.
            return;
        }
        let range = node_range(node, self.line_starts);
        if scopes.contains(text) {
            // The file's own lexical surface binds the name. An imported name
            // is bound here too: the binding is workspace-local even when what
            // it routes to is not, and the import's own boundary outcome
            // already stands for the module.
            self.report
                .push_resolved(range, BoundaryStatus::WorkspaceLocal);
            return;
        }
        if self.evidence.classify_global_name(text) {
            self.report
                .push_resolved(range, BoundaryStatus::ExternalIndexed);
            return;
        }
        self.report.push_absent(
            SemanticAbsenceProof {
                range,
                domain: SemanticDiagnosticDomain::LexicalScope {
                    file: self.file_rel_path.to_path_buf(),
                    range,
                },
                boundary: BoundaryStatus::WorkspaceLocal,
            },
            SemanticDiagnostic {
                range,
                source: self.diagnostic_source,
                kind: JS_TS_UNRECOGNIZED_SYMBOL,
                message: format!("Unrecognized JS/TS symbol `{text}`"),
            },
        );
        self.errors += 1;
    }
}

fn push_named_children<'tree>(stack: &mut Vec<ScanFrame<'tree>>, node: Node<'tree>) {
    brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed_as(
        node,
        stack,
        ScanFrame::Node,
    );
}

/// A `require(...)` call whose argument is not a literal module specifier. The
/// module it loads is chosen at run time, so no retained surface answers for it.
fn is_dynamic_require_call(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "call_expression" {
        return false;
    }
    let Some(function) = node.child_by_field_name("function") else {
        return false;
    };
    function.kind() == "identifier"
        && slice(function, source) == "require"
        && require_call_module_specifier(node, source).is_none()
}

fn declare_declaration_name_in_current_scope(
    node: Node<'_>,
    source: &str,
    scopes: &mut ScopeStack,
) {
    if !matches!(
        node.kind(),
        "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
    ) {
        return;
    }
    if let Some(name) = node.child_by_field_name("name") {
        scopes.declare(slice(name, source).to_string());
    }
}

fn declare_function_scoped_bindings(root: Node<'_>, source: &str, scopes: &mut ScopeStack) {
    let strict = diagnostic_scope_is_strict(root, source);
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.id() != root.id() {
            if matches!(
                node.kind(),
                "function_declaration" | "generator_function_declaration"
            ) {
                // Strict block declarations belong to the block, not an enclosing
                // function or program. Each block runs this same prepass.
                if (node.parent() == Some(root) || !strict)
                    && let Some(name) = node.child_by_field_name("name")
                {
                    scopes.declare(slice(name, source).to_string());
                }
                continue;
            }
            if crate::syntax::js_ts_is_var_scope_kind(node.kind())
                || crate::syntax::js_ts_is_class_scope_kind(node.kind())
            {
                continue;
            }
        }
        if node.kind() == "variable_declarator" && is_var_declarator(node) {
            if let Some(name) = node.child_by_field_name("name") {
                declare_binding_pattern(name, source, scopes);
            }
            continue;
        }
        push_named_children_reversed(node, &mut stack);
    }
}

/// Modules, class bodies and directive prologues select strict block-function
/// semantics. Sloppy scripts retain the existing Annex B hoisting behavior.
fn diagnostic_scope_is_strict(mut node: Node<'_>, source: &str) -> bool {
    loop {
        if crate::syntax::js_ts_is_class_scope_kind(node.kind())
            || (node.kind() == "program"
                && node.named_children(&mut node.walk()).any(|statement| {
                    matches!(statement.kind(), "import_statement" | "export_statement")
                }))
        {
            return true;
        }
        let body = if node.kind() == "program" {
            Some(node)
        } else if crate::syntax::js_ts_is_var_scope_kind(node.kind()) {
            node.child_by_field_name("body")
                .filter(|body| body.kind() == "statement_block")
        } else {
            None
        };
        if let Some(body) = body {
            for index in 0..body.named_child_count() {
                let statement = body.named_child(index).expect("named child exists");
                if statement.kind() == "comment" {
                    continue;
                }
                let Some(value) = statement.named_child(0).filter(|value| {
                    statement.kind() == "expression_statement" && value.kind() == "string"
                }) else {
                    break;
                };
                if matches!(slice(value, source), "\"use strict\"" | "'use strict'") {
                    return true;
                }
            }
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        node = parent;
    }
}

fn declare_parameter_bindings(node: Node<'_>, source: &str, scopes: &mut ScopeStack) {
    for_each_parameter(node, |child| {
        declare_parameter_binding(child, source, scopes)
    });
}

fn declare_parameter_binding(node: Node<'_>, source: &str, scopes: &mut ScopeStack) {
    match node.kind() {
        "identifier" | "object_pattern" | "array_pattern" | "assignment_pattern" => {
            declare_binding_pattern(node, source, scopes);
        }
        "required_parameter" | "optional_parameter" => {
            if let Some(pattern) = node
                .child_by_field_name("pattern")
                .or_else(|| node.child_by_field_name("name"))
                .or_else(|| node.named_child(0))
            {
                declare_binding_pattern(pattern, source, scopes);
            }
        }
        "rest_pattern" => {
            if let Some(pattern) = node.named_child(0) {
                declare_binding_pattern(pattern, source, scopes);
            }
        }
        _ => {}
    }
}

fn declare_binding_pattern(node: Node<'_>, source: &str, scopes: &mut ScopeStack) {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "identifier" | "shorthand_property_identifier_pattern"
        ) {
            scopes.declare(slice(node, source).to_string());
            continue;
        }
        if node.kind() == "assignment_pattern" {
            if let Some(pattern) = node.named_child(0) {
                stack.push(pattern);
            }
            continue;
        }
        push_named_children_reversed(node, &mut stack);
    }
}

fn is_var_declarator(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    if parent.kind() != "variable_declaration" {
        return false;
    }
    let Some(grandparent) = parent.parent() else {
        return false;
    };
    grandparent.kind() != "lexical_declaration"
}

fn is_suppressed_subtree(kind: &str) -> bool {
    matches!(
        kind,
        "import_statement"
            | "import_clause"
            | "import_specifier"
            | "namespace_import"
            | "export_clause"
            | "export_specifier"
            | "jsx_opening_element"
            | "jsx_closing_element"
            | "jsx_self_closing_element"
            | "jsx_fragment"
    )
}

fn is_unsafe_reference_context(node: Node<'_>) -> bool {
    if is_declaration_identifier(node)
        || is_property_key_in_member(node)
        || is_object_in_member_expression(node)
    {
        return true;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "labeled_statement"
        | "break_statement"
        | "continue_statement"
        | "pair_pattern"
        | "object_pattern"
        | "array_pattern"
        | "required_parameter"
        | "optional_parameter"
        | "rest_pattern"
        | "property_signature"
        | "public_field_definition"
        | "field_definition"
        | "method_signature"
        | "abstract_method_signature"
        | "ambient_declaration"
        | "internal_module"
        | "namespace_import"
        | "import_specifier"
        | "import_clause" => true,
        "pair" => parent
            .child_by_field_name("key")
            .is_some_and(|key| key.id() == node.id()),
        // A member name is looked up on a receiver whose type the lexical
        // surface does not carry, and JS lets any object gain a property at
        // run time. Neither is a lexical-scope question, so neither is one
        // this walk can answer.
        "member_expression" | "subscript_expression" => true,
        _ => false,
    }
}

#[cfg(test)]
mod scope_regression_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    struct NoExternalEvidence;
    impl JsTsExternalSurfaceEvidence for NoExternalEvidence {
        fn classify_exported_name(&self, _: &str, _: &str) -> JsTsExportedNameEvidence {
            unimplemented!()
        }
        fn classify_module(&self, _: &str) -> JsTsModuleEvidence {
            unimplemented!()
        }
    }

    fn lexical_report(source: &str) -> SemanticDiagnosticReport {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(
            !tree.root_node().has_error(),
            "{}",
            tree.root_node().to_sexp()
        );
        let lines = compute_line_starts(source);
        let mut collector = JsTsDiagnosticCollector {
            source,
            diagnostic_source: TYPESCRIPT_SEMANTIC_DIAGNOSTIC_SOURCE,
            file_rel_path: Path::new("scope.ts"),
            line_starts: &lines,
            known_imports: HashSet::default(),
            same_file_declarations: HashSet::default(),
            evidence: &NoExternalEvidence,
            report: SemanticDiagnosticReport::new(),
            errors: 0,
        };
        collector.scan_tree(tree.root_node());
        collector.report
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: underscore references were suppressed without binding lookup"
    )]
    #[hardwon("#7218: review: single arrow parameter was diagnosed as unknown")]
    fn underscore_references_require_a_binding() {
        let report = lexical_report(
            "export const identity = _x => _x; function _present() {} _present(); _missing(); arguments; function ordinary(){ arguments; (()=>arguments)(); } (()=>arguments)();",
        );
        let messages: Vec<_> = report
            .diagnostics()
            .iter()
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(
            messages,
            [
                "Unrecognized JS/TS symbol `_missing`",
                "Unrecognized JS/TS symbol `arguments`",
                "Unrecognized JS/TS symbol `arguments`"
            ]
        );
        assert!(!report.outcomes().is_empty());
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: method vars and block functions leaked into outer scopes"
    )]
    fn callable_and_block_bindings_do_not_leak() {
        let report = lexical_report(
            "export {}; const obj = {method(){var leaked=1; return leaked;}}; const C = class {method(){var hidden=1; return hidden;}}; { function nested() {} nested(); } leaked(); hidden(); nested();",
        );
        let messages: Vec<_> = report
            .diagnostics()
            .iter()
            .map(|d| d.message.as_str())
            .collect();
        assert_eq!(
            messages,
            [
                "Unrecognized JS/TS symbol `leaked`",
                "Unrecognized JS/TS symbol `hidden`",
                "Unrecognized JS/TS symbol `nested`"
            ]
        );
    }
    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: strict block functions leaked while sloppy Annex B differs"
    )]
    fn block_function_hoisting_respects_strict_and_sloppy_contexts() {
        for (prefix, absent) in [
            ("", false),
            ("export {};", true),
            ("'use strict';", true),
            ("const dependency = require('external');", false),
        ] {
            let report =
                lexical_report(&format!("{prefix} {{ function hidden() {{}} }} hidden();"));
            assert_eq!(
                report.diagnostics().len(),
                usize::from(absent),
                "{prefix}: {report:?}"
            );
            assert!(!report.outcomes().is_empty());
        }
    }
}

#[cfg(test)]
mod report_boundary_tests {
    use super::*;
    use brokk_bifrost_core::analyzer::model::SemanticDiagnosticOutcome;
    use brokk_bifrost_core::analyzer::project::{Project, TestProject};
    use brokk_bifrost_core::analyzer::{CodeUnit, Range};
    use std::collections::BTreeSet;
    use std::sync::Arc;

    struct LocalIndex(TestProject);
    impl CodeUnitIndex for LocalIndex {
        fn project(&self) -> &dyn Project {
            &self.0
        }
        fn languages(&self) -> BTreeSet<Language> {
            unimplemented!()
        }
        fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
            unimplemented!()
        }
        fn search_definitions(&self, _: &str, _: bool) -> BTreeSet<CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit(&self, _: &ProjectFile, _: &Range) -> Option<CodeUnit> {
            unimplemented!()
        }
        fn enclosing_code_unit_for_lines(
            &self,
            _: &ProjectFile,
            _: usize,
            _: usize,
        ) -> Option<CodeUnit> {
            unimplemented!()
        }
        fn get_skeleton(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_skeleton_header(&self, _: &CodeUnit) -> Option<String> {
            unimplemented!()
        }
        fn get_sources(&self, _: &CodeUnit, _: bool) -> BTreeSet<String> {
            unimplemented!()
        }
    }
    struct Surface;
    impl JsTsExternalSurfaceEvidence for Surface {
        fn classify_exported_name(&self, specifier: &str, name: &str) -> JsTsExportedNameEvidence {
            assert_eq!(specifier, "known");
            match name {
                "x" => JsTsExportedNameEvidence::Indexed,
                "q" => JsTsExportedNameEvidence::AbsentFromCompleteSurface,
                _ => panic!("unexpected export {name}"),
            }
        }
        fn classify_module(&self, specifier: &str) -> JsTsModuleEvidence {
            match specifier {
                "known" => JsTsModuleEvidence::Indexed,
                "unknown" => JsTsModuleEvidence::Undecided(vec![
                    SemanticDiagnosticIncompleteReason::RuntimeUnavailable {
                        detail: "no retained surface".to_string(),
                    },
                ]),
                _ => panic!("unexpected module {specifier}"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20900: refused config extends must not produce an external diagnostic"
    )]
    fn refused_extends_does_not_claim_an_external_module() {
        use brokk_bifrost_core::analyzer::model::SemanticDiagnosticReportStatus;
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject};
        use std::path::PathBuf;
        struct PackageSurface;
        impl JsTsExternalSurfaceEvidence for PackageSurface {
            fn classify_exported_name(&self, _: &str, _: &str) -> JsTsExportedNameEvidence {
                JsTsExportedNameEvidence::AbsentFromCompleteSurface
            }
            fn classify_module(&self, _: &str) -> JsTsModuleEvidence {
                JsTsModuleEvidence::Indexed
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::create_dir(root.join("data")).unwrap();
        std::fs::write(root.join("data/base.json"), "{}").unwrap();
        std::fs::write(root.join("src/local.ts"), "export const present = 1;").unwrap();
        let source = "import { missing } from 'pkg'; const x = require('pkg');\n";
        std::fs::write(root.join("src/main.ts"), source).unwrap();
        std::fs::write(root.join("tsconfig.json"), r#"{"extends":"./link/base.json","compilerOptions":{"paths":{"pkg":["./src/local.ts"]}}}"#).unwrap();
        std::os::unix::fs::symlink("data", root.join("link")).unwrap();
        let live = Arc::new(FilesystemProject::new(root).unwrap());
        let listing = live.all_files_with_omissions().unwrap();
        assert!(
            listing
                .omissions()
                .iter()
                .any(|o| o.path == Path::new("link") && o.directory_entries.is_some())
        );
        let scoped = Arc::new(
            FileSetProject::new(
                root,
                ["src/main.ts", "src/local.ts", "tsconfig.json"].map(PathBuf::from),
            )
            .with_omissions(listing.omissions().clone())
            .with_project_build(live),
        );
        let aliases = AliasResolver::new(scoped.clone());
        let index = LocalIndex(TestProject::new(root, Language::TypeScript));
        let report = collect_js_ts_semantic_diagnostics(
            &index,
            &PackageSurface,
            &ProjectFile::new(root, "src/main.ts"),
            source,
            Language::TypeScript,
            TYPESCRIPT_SEMANTIC_DIAGNOSTIC_SOURCE,
            &aliases,
        );
        assert_eq!(report.status(), SemanticDiagnosticReportStatus::Incomplete);
        assert!(report.outcomes().iter().any(|o| matches!(o, SemanticDiagnosticOutcome::Incomplete { reasons, .. } if reasons.iter().any(|r| matches!(r, SemanticDiagnosticIncompleteReason::CanonicalFactsUnavailable { .. })))));
        assert!(!report.outcomes().iter().any(|o| matches!(
            o,
            SemanticDiagnosticOutcome::Resolved {
                boundary: BoundaryStatus::ExternalIndexed,
                ..
            }
        )));
        assert!(
            !report
                .diagnostics()
                .iter()
                .any(|d| d.kind == JS_TS_MISSING_MODULE_EXPORT)
        );
    }

    #[test]
    fn full_diagnostic_report_keeps_binding_ranges_and_scope_outcomes() {
        let source = concat!(
            "import 'unknown';\n",
            "import {x} from 'known';\n",
            "export * from 'unknown';\n",
            "export {q} from 'known';\n",
            "const {run:local}=require('unknown');\n",
            "const all=require('known');\n",
            "import api = require('known');\n",
            "function outer(optional?:string, {run}={run:()=>1}){\n",
            "  inner(); function inner() {}\n",
            "  abstract class Local {}\n",
            "  let value: Local; optional; run(); return value;\n",
            "}\n",
        );
        let dir = tempfile::tempdir().unwrap();
        let project = TestProject::new(dir.path(), Language::TypeScript);
        let aliases = AliasResolver::new(Arc::new(project.clone()));
        let index = LocalIndex(project);
        let file = ProjectFile::new(dir.path().to_path_buf(), "report.ts");
        let report = collect_js_ts_semantic_diagnostics(
            &index,
            &Surface,
            &file,
            source,
            Language::TypeScript,
            TYPESCRIPT_SEMANTIC_DIAGNOSTIC_SOURCE,
            &aliases,
        );
        let mut rendered = format!("{:?}\n", report.status());
        for outcome in report.outcomes() {
            let (range, status) = match outcome {
                SemanticDiagnosticOutcome::Resolved { range, boundary } => {
                    (*range, format!("resolved {boundary:?}"))
                }
                SemanticDiagnosticOutcome::Absent(proof) => {
                    (proof.range, format!("absent {:?}", proof.domain))
                }
                SemanticDiagnosticOutcome::Incomplete {
                    range: Some(range),
                    reasons,
                } => (*range, format!("incomplete {reasons:?}")),
                other => panic!("unexpected outcome {other:?}"),
            };
            rendered.push_str(&format!(
                "{}:{}-{} {} {}\n",
                range.start_line,
                range.start_byte,
                range.end_byte,
                &source[range.start_byte..range.end_byte],
                status
            ));
        }
        for diagnostic in report.diagnostics() {
            rendered.push_str(&format!("{}\n", diagnostic.message));
        }
        assert_eq!(
            rendered,
            "Incomplete\n1:7-16 'unknown' incomplete [RuntimeUnavailable { detail: \"no retained surface\" }]\n2:26-27 x resolved ExternalIndexed\n3:57-66 'unknown' incomplete [RuntimeUnavailable { detail: \"no retained surface\" }]\n4:76-77 q absent Module { name: \"known\" }\n5:99-110 {run:local} incomplete [RuntimeUnavailable { detail: \"no retained surface\" }]\n6:137-140 all resolved ExternalIndexed\n9:245-250 inner resolved WorkspaceLocal\n10:291-296 Local resolved WorkspaceLocal\n11:320-328 optional resolved WorkspaceLocal\n11:330-333 run resolved WorkspaceLocal\n11:344-349 value resolved WorkspaceLocal\nModule `known` has no exported member `q`\n"
        );
    }
}
