use crate::access_chain::{ImportMemberChainOwner, JsTsImportedMemberChain};
use crate::providers::JsTsSource;
use crate::syntax::{JsTsImportBinder, js_ts_statement_module_source, js_ts_string_literal_value};
use crate::tsconfig::AliasResolver;
use crate::type_text::{jsts_type_space_candidates, jsts_value_space_candidates};
use brokk_bifrost_core::analyzer::common::node_source_text as node_text;
use brokk_bifrost_core::analyzer::definition_lookup::sort_units;
use brokk_bifrost_core::analyzer::model::{ImportInfo, StructuredImportPath};
use brokk_bifrost_core::analyzer::project::Project;
use brokk_bifrost_core::analyzer::usages::model::ImportBinding;
use brokk_bifrost_core::analyzer::usages::model::ImportKind;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverAnalysisOutcome,
};
use brokk_bifrost_core::analyzer::{
    BoundedDefinitionLookup, CodeUnit, Language, ProjectFile, Range,
};
use std::path::{Path, PathBuf};
use tree_sitter::Node;

pub fn js_ts_direct_import_export_name<'a>(
    binding: &'a ImportBinding,
    reference: &'a str,
) -> &'a str {
    match binding.kind {
        ImportKind::Named => binding.imported_name.as_deref().unwrap_or(reference),
        ImportKind::Default => "default",
        _ => unreachable!("binding was filtered to a direct module import"),
    }
}

/// Syntax view of one parser-derived JS/TS import row.
///
/// `ImportInfo` is the durable projection used by analyzer consumers. These
/// nodes are retained only while the primary parser owns its tree, allowing
/// consumers to intern exact declaration and binder identities without
/// matching ranges or reparsing `raw_snippet`.
#[derive(Clone)]
pub struct JsTsImportSyntax<'tree> {
    pub import: ImportInfo,
    pub declaration: Node<'tree>,
    pub name: Option<Node<'tree>>,
    pub alias: Option<Node<'tree>>,
    pub kind: Option<ImportKind>,
    pub is_static: bool,
}

/// Parse one ESM import statement while retaining its source nodes.
pub fn parse_es_import_syntaxes_from_node<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Vec<JsTsImportSyntax<'tree>> {
    if node.kind() != "import_statement" {
        return Vec::new();
    }
    let raw = node_text(node, source).trim().to_string();
    let Some((_, module_specifier)) = js_ts_statement_module_source(node, source) else {
        return Vec::new();
    };
    let path = structured_module_path(&module_specifier, node.start_byte());

    let dependency = || JsTsImportSyntax {
        import: ImportInfo {
            raw_snippet: raw.clone(),
            is_wildcard: false,
            is_global: false,
            identifier: None,
            alias: None,
            path: Some(path.clone()),
            binder_span: None,
        },
        declaration: node,
        name: None,
        alias: None,
        kind: None,
        is_static: false,
    };
    let Some(import_clause) = named_child_of_kind(node, "import_clause") else {
        return vec![dependency()];
    };

    let mut imports = Vec::new();
    let mut cursor = import_clause.walk();
    for child in import_clause.named_children(&mut cursor) {
        match child.kind() {
            "identifier" => {
                let identifier = node_text(child, source).trim();
                if !identifier.is_empty() {
                    imports.push(JsTsImportSyntax {
                        import: ImportInfo {
                            raw_snippet: raw.clone(),
                            is_wildcard: false,
                            is_global: false,
                            identifier: Some(identifier.to_string()),
                            alias: None,
                            path: Some(path.clone()),
                            binder_span: Some(brokk_bifrost_core::analyzer::common::node_span(
                                child,
                            )),
                        },
                        declaration: node,
                        name: Some(child),
                        alias: None,
                        kind: Some(ImportKind::Default),
                        is_static: true,
                    });
                }
            }
            "namespace_import" => {
                if let Some(alias_node) = first_identifier_child_node(child) {
                    let alias = node_text(alias_node, source).trim().to_string();
                    if !alias.is_empty() {
                        imports.push(JsTsImportSyntax {
                            import: ImportInfo {
                                raw_snippet: raw.clone(),
                                is_wildcard: true,
                                is_global: false,
                                identifier: None,
                                alias: Some(alias),
                                path: Some(path.clone()),
                                // A namespace import binds one name: its alias token.
                                binder_span: Some(brokk_bifrost_core::analyzer::common::node_span(
                                    alias_node,
                                )),
                            },
                            declaration: node,
                            name: None,
                            alias: Some(alias_node),
                            kind: Some(ImportKind::Namespace),
                            is_static: true,
                        });
                    }
                }
            }
            "named_imports" => {
                let mut named_cursor = child.walk();
                if !child
                    .named_children(&mut named_cursor)
                    .any(|node| node.kind() == "import_specifier")
                    && imports.is_empty()
                {
                    imports.push(dependency());
                } else {
                    collect_named_es_import_syntaxes(child, source, &raw, node, &mut imports);
                }
            }
            _ => {}
        }
    }
    for syntax in &mut imports {
        syntax.import.path = Some(path.clone());
    }
    imports
}

pub fn parse_commonjs_require_import_infos_from_node(
    node: Node<'_>,
    source: &str,
) -> Vec<ImportInfo> {
    parse_commonjs_require_import_syntaxes_from_node(node, source)
        .into_iter()
        .map(|syntax| syntax.import)
        .collect()
}

/// Parse CommonJS `require` imports while retaining their source nodes.
pub fn parse_commonjs_require_import_syntaxes_from_node<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Vec<JsTsImportSyntax<'tree>> {
    if matches!(node.kind(), "lexical_declaration" | "variable_declaration") {
        return commonjs_require_import_syntaxes_from_declaration(node, source);
    }

    if node.kind() == "expression_statement" {
        let raw = node_text(node, source).trim();
        if raw.is_empty() || !direct_require_expression(node, source) {
            return Vec::new();
        }
        let Some(module_specifier) = direct_require_module_specifier(node, source) else {
            return Vec::new();
        };
        return vec![JsTsImportSyntax {
            import: ImportInfo {
                raw_snippet: raw.to_string(),
                is_wildcard: false,
                is_global: false,
                identifier: None,
                alias: None,
                path: Some(structured_module_path(&module_specifier, node.start_byte())),
                binder_span: None,
            },
            declaration: node,
            name: None,
            alias: None,
            // A side-effect require has no local binder. Keep its import leaf
            // for source identity, but do not make graph consumers invent a
            // binding for it.
            kind: None,
            is_static: false,
        }];
    }

    Vec::new()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonJsRequireBinding {
    pub raw_snippet: String,
    pub module_specifier: String,
    pub local_name: String,
    pub imported_name: String,
    pub alias: Option<String>,
    pub kind: CommonJsRequireBindingKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommonJsRequireBindingKind {
    ModuleObject,
    Named,
}

fn commonjs_require_import_syntaxes_from_declaration<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Vec<JsTsImportSyntax<'tree>> {
    let raw = node_text(node, source).trim().to_string();
    if raw.is_empty() {
        return Vec::new();
    }

    let mut imports = Vec::new();
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(module_specifier) =
            commonjs_require_module_specifier_from_declarator(child, source)
        else {
            continue;
        };
        let Some(name) = child.child_by_field_name("name") else {
            continue;
        };
        imports.extend(commonjs_require_import_syntaxes_from_name(
            name,
            node,
            &raw,
            &module_specifier,
            source,
        ));
    }
    imports
}

fn commonjs_require_import_syntaxes_from_name<'tree>(
    node: Node<'tree>,
    declaration: Node<'tree>,
    raw: &str,
    module_specifier: &str,
    source: &str,
) -> Vec<JsTsImportSyntax<'tree>> {
    let path = Some(structured_module_path(
        module_specifier,
        declaration.start_byte(),
    ));
    let import_info = |identifier: String, alias: Option<String>, binder_span| ImportInfo {
        raw_snippet: raw.to_string(),
        is_wildcard: false,
        is_global: false,
        identifier: Some(identifier),
        alias,
        path: path.clone(),
        binder_span,
    };

    match node.kind() {
        "identifier" | "type_identifier" => {
            let identifier = node_text(node, source).trim();
            if identifier.is_empty() {
                Vec::new()
            } else {
                vec![JsTsImportSyntax {
                    import: import_info(
                        identifier.to_string(),
                        None,
                        Some(brokk_bifrost_core::analyzer::common::node_span(node)),
                    ),
                    declaration,
                    name: Some(node),
                    alias: None,
                    kind: Some(ImportKind::CommonJsRequire),
                    is_static: false,
                }]
            }
        }
        "object_pattern" => crate::syntax::object_pattern_entries(node)
            .into_iter()
            .filter_map(|entry| {
                let binder = entry.binder?;
                let identifier = node_text(entry.key, source).trim();
                let local = node_text(binder, source).trim();
                if identifier.is_empty() || local.is_empty() {
                    return None;
                }
                let alias = (binder.id() != entry.key.id()).then_some(binder);
                Some(JsTsImportSyntax {
                    import: import_info(
                        identifier.to_string(),
                        alias.map(|_| local.to_string()),
                        Some(brokk_bifrost_core::analyzer::common::node_span(binder)),
                    ),
                    declaration,
                    name: Some(entry.key),
                    alias,
                    kind: Some(ImportKind::Named),
                    is_static: false,
                })
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub fn parse_commonjs_require_bindings_from_node(
    node: Node<'_>,
    source: &str,
) -> Vec<CommonJsRequireBinding> {
    parse_commonjs_require_import_syntaxes_from_node(node, source)
        .into_iter()
        .filter_map(|syntax| {
            let module_specifier = syntax
                .import
                .path
                .as_ref()
                .map(|path| path.render_segments("/"))
                .filter(|path| !path.is_empty())?;
            let local_name = syntax.import.local_name()?.to_owned();
            let kind = match syntax.kind? {
                ImportKind::CommonJsRequire => CommonJsRequireBindingKind::ModuleObject,
                ImportKind::Named => CommonJsRequireBindingKind::Named,
                _ => return None,
            };
            let imported_name = syntax.import.identifier.clone()?;
            Some(CommonJsRequireBinding {
                raw_snippet: syntax.import.raw_snippet,
                module_specifier,
                local_name,
                imported_name,
                alias: syntax.import.alias,
                kind,
            })
        })
        .collect()
}

pub fn commonjs_require_module_specifier_from_declarator(
    declarator: Node<'_>,
    source: &str,
) -> Option<String> {
    let value = declarator.child_by_field_name("value")?;
    require_call_module_specifier(value, source)
}

/// Read an extracted member's source path directly from its declarator.
/// This is deliberately separate from persisted import facts: the intermediate
/// property is part of the value expression, not a direct module export.
pub fn commonjs_require_property_destructure(
    declarator: Node<'_>,
    source: &str,
    binder_range: std::ops::Range<usize>,
) -> Option<(String, String, String)> {
    let pattern = declarator.child_by_field_name("name")?;
    if pattern.kind() != "object_pattern" {
        return None;
    }
    let value = declarator.child_by_field_name("value")?;
    if value.kind() != "member_expression" {
        return None;
    }
    let property = value.child_by_field_name("property")?;
    if property.kind() != "property_identifier" {
        return None;
    }
    let module = require_call_module_specifier(value.child_by_field_name("object")?, source)?;
    let entry = crate::syntax::object_pattern_entries(pattern)
        .into_iter()
        .find(|entry| {
            entry
                .binder
                .is_some_and(|binder| binder.byte_range() == binder_range)
        })?;
    // A default initializer can substitute an unrelated callable.
    let binder = entry.binder?;
    if binder.parent().is_some_and(|parent| {
        matches!(
            parent.kind(),
            "object_assignment_pattern" | "assignment_pattern"
        )
    }) || !matches!(
        entry.key.kind(),
        "property_identifier" | "shorthand_property_identifier_pattern"
    ) {
        return None;
    }
    Some((
        module,
        node_text(property, source).to_owned(),
        node_text(entry.key, source).to_owned(),
    ))
}

pub fn require_call_module_specifier(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "call_expression" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    if function.kind() != "identifier" || node_text(function, source).trim() != "require" {
        return None;
    }

    let arguments = node.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let first_argument = arguments.named_children(&mut cursor).next()?;
    if !matches!(first_argument.kind(), "string" | "string_fragment") {
        return None;
    }
    js_ts_string_literal_value(first_argument, source)
}

/// The literal specifier of a runtime dynamic `import("M")` call.
pub fn dynamic_import_module_specifier(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "call_expression"
        || node.child_by_field_name("function")?.kind() != "import"
        || import_call_in_type_context(node)
    {
        return None;
    }
    static_call_argument(node, source)
}

/// A static require specifier, including syntax the require binder cannot track.
pub fn require_call_static_specifier(node: Node<'_>, source: &str) -> Option<String> {
    if node.kind() != "call_expression" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    if function.kind() != "identifier" || node_text(function, source).trim() != "require" {
        return None;
    }
    static_call_argument(node, source)
}

pub(crate) fn import_call_in_type_context(node: Node<'_>) -> bool {
    // TypeScript aliases import types to call/member expressions in its AST.
    // Follow only the member path containing this call; an enclosing runtime
    // expression is a boundary, even when it occurs inside a type query.
    let mut current = node;
    while let Some(parent) = current.parent() {
        if matches!(parent.kind(), "member_expression" | "subscript_expression")
            && parent.child_by_field_name("object") == Some(current)
        {
            current = parent;
            continue;
        }
        let is_type = match parent.kind() {
            "as_expression" | "satisfies_expression" => parent.named_child(0) != Some(current),
            kind => match type_context_slots(kind) {
                TypeSlots::None => false,
                TypeSlots::All => true,
                TypeSlots::Fields(fields) => fields
                    .iter()
                    .any(|field| parent.child_by_field_name(field) == Some(current)),
            },
        };
        if is_type {
            return true;
        }
        break;
    }
    false
}

/// Which children of a node kind are TypeScript type positions, where an
/// `import(...)` call is erased.
enum TypeSlots {
    None,
    All,
    Fields(&'static [&'static str]),
}

fn type_context_slots(kind: &str) -> TypeSlots {
    match kind {
        "type_predicate" => TypeSlots::Fields(&["type"]),
        "index_signature" => TypeSlots::Fields(&["index_type"]),
        "mapped_type_clause" => TypeSlots::Fields(&["alias", "type"]),
        "type_query"
        | "type_arguments"
        | "type_annotation"
        | "type_alias_declaration"
        | "as_expression"
        | "satisfies_expression"
        | "ambient_declaration"
        | "constraint"
        | "index_type_query"
        | "implements_clause"
        | "adding_type_annotation"
        | "omitting_type_annotation"
        | "opting_type_annotation" => TypeSlots::All,
        kind if kind.ends_with("_type") => TypeSlots::All,
        _ => TypeSlots::None,
    }
}

fn static_call_argument(node: Node<'_>, source: &str) -> Option<String> {
    let arguments = node.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let argument = arguments
        .named_children(&mut cursor)
        .find(|child| child.kind() != "comment")?;
    if !matches!(argument.kind(), "string" | "template_string") {
        return None;
    }
    js_ts_string_literal_value(argument, source)
}

fn direct_require_expression(node: Node<'_>, source: &str) -> bool {
    direct_require_call(node, source).is_some()
}

fn direct_require_call<'tree>(node: Node<'tree>, source: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| is_require_call(*child, source))
}

fn is_require_call(node: Node<'_>, source: &str) -> bool {
    require_call_module_specifier(node, source).is_some()
}

fn direct_require_module_specifier(node: Node<'_>, source: &str) -> Option<String> {
    direct_require_call(node, source).and_then(|call| require_call_module_specifier(call, source))
}

fn structured_module_path(
    module_specifier: &str,
    declaration_start_byte: usize,
) -> StructuredImportPath {
    StructuredImportPath {
        // JS/TS module specifiers are AST string-literal values. Keep the
        // complete specifier as one segment; diff expansion interprets it via
        // `Path` components instead of reparsing raw source text.
        segments: vec![module_specifier.to_string()],
        kind: None,
        lexical_prefixes: Vec::new(),
        lexical_scopes: Vec::new(),
        declaration_start_byte,
    }
}

fn collect_named_es_import_syntaxes<'tree>(
    node: Node<'tree>,
    source: &str,
    raw: &str,
    declaration: Node<'tree>,
    imports: &mut Vec<JsTsImportSyntax<'tree>>,
) {
    let mut cursor = node.walk();
    for spec in node.named_children(&mut cursor) {
        if spec.kind() != "import_specifier" {
            continue;
        }
        let name_node = spec.child_by_field_name("name");
        let alias_node = spec.child_by_field_name("alias");
        let identifier = name_node.map(|name| node_text(name, source).trim().to_string());
        let alias = alias_node.map(|alias| node_text(alias, source).trim().to_string());
        if identifier.as_deref().is_none_or(str::is_empty) {
            continue;
        }
        // The bound name is spelled by the alias token when renamed, and by
        // the imported name's own token otherwise.
        let binder_span = alias_node
            .filter(|_| alias.as_deref().is_some_and(|alias| !alias.is_empty()))
            .or(name_node)
            .map(brokk_bifrost_core::analyzer::common::node_span);
        imports.push(JsTsImportSyntax {
            import: ImportInfo {
                raw_snippet: raw.to_string(),
                is_wildcard: false,
                is_global: false,
                identifier,
                alias,
                path: None,
                binder_span,
            },
            declaration,
            name: name_node,
            alias: alias_node,
            kind: Some(ImportKind::Named),
            is_static: true,
        });
    }
}

use brokk_bifrost_core::analyzer::tree_walk::first_named_child_of_kind as named_child_of_kind;

fn first_identifier_child_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| matches!(child.kind(), "identifier" | "type_identifier"))
}

/// Resolve one parser-derived import to project files.
///
/// This is the canonical consumer path: the module specifier comes from the
/// structured import path captured by the parser. If the parser could not
/// provide that path, resolution stops instead of trying to recover it from
/// the display snippet.
/// Resolve project file edges. Binder-to-declaration lookups must use
/// `resolve_js_ts_binder_module` so a missing target remains incomplete.
pub fn resolve_js_ts_import_info_paths(
    project: &dyn Project,
    source_file: &ProjectFile,
    import: &ImportInfo,
    language: Language,
    aliases: Option<&AliasResolver>,
) -> Vec<ProjectFile> {
    let Some(path) = import.path.as_ref() else {
        return Vec::new();
    };
    let module_specifier = path.render_segments("/");
    if module_specifier.is_empty() {
        return Vec::new();
    }
    resolve_js_ts_module_specifier(project, source_file, &module_specifier, language, aliases)
}

/// The module target state needed when resolving an import binder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsTsModuleResolution {
    Resolved(Vec<ProjectFile>),
    External,
    Unresolved,
    Unanalyzed(UnanalyzedImportTarget),
    InventoryUnavailable,
}

/// A target outside the analyzed code, optionally in conflict with a later source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnanalyzedImportTarget {
    pub target: ProjectFile,
    pub competing_source: Option<ProjectFile>,
    pub indeterminate_later_probe: bool,
}
impl From<ProjectFile> for UnanalyzedImportTarget {
    fn from(target: ProjectFile) -> Self {
        Self {
            target,
            competing_source: None,
            indeterminate_later_probe: false,
        }
    }
}
impl std::fmt::Display for UnanalyzedImportTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            brokk_bifrost_core::path_utils::rel_path_string(&self.target)
        )?;
        if let Some(source) = &self.competing_source {
            write!(
                f,
                " (conflicts with later source {})",
                brokk_bifrost_core::path_utils::rel_path_string(source)
            )?;
        }
        Ok(())
    }
}

/// Data formats do not contribute code definitions. Source formats absent from
/// this table, including component languages, remain unanalyzed evidence.
const NON_CODE_ASSET_EXTENSIONS: &[&str] = &[
    "css", "scss", "sass", "less", "json", "svg", "png", "jpg", "jpeg", "gif", "webp", "ico",
    "avif", "txt", "md", "woff", "woff2", "ttf", "otf", "eot",
];

/// The single recording boundary for binder path and admission probes.
struct BinderProbe<'a> {
    project: &'a dyn Project,
    aliases: Option<&'a AliasResolver>,
    language: Language,
}
impl BinderProbe<'_> {
    fn lookup_path(
        &self,
        file: &ProjectFile,
        admitted: bool,
        origin: crate::tsconfig::ModulePathOrigin,
    ) -> (
        brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
        bool,
    ) {
        use brokk_bifrost_core::analyzer::project_reads::{
            admitted_workspace_path_kind, without_project_reads,
        };
        if origin == crate::tsconfig::ModulePathOrigin::Listing
            && let Some(crate::tsconfig::JsTsModulePathLookup::Kind(kind)) = self
                .aliases
                .and_then(|aliases| aliases.module_path_kind(file.rel_path()))
        {
            return (kind, true);
        }
        let kind = if admitted {
            admitted_workspace_path_kind(self.project, file.rel_path())
        } else {
            without_project_reads(|| self.project.lookup_literal(file.rel_path()).1)
        };
        (kind, false)
    }

    fn blocking_file(
        &self,
        file: &ProjectFile,
        origin: crate::tsconfig::ModulePathOrigin,
    ) -> Option<ProjectFile> {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let ancestors: Vec<_> = file
            .rel_path()
            .ancestors()
            .skip(1)
            .filter(|parent| !parent.as_os_str().is_empty())
            .collect();
        for parent in ancestors.into_iter().rev() {
            let parent = ProjectFile::new(file.root(), parent);
            let (kind, from_folded) = self.lookup_path(&parent, false, origin);
            match kind {
                WorkspacePathKind::File => {
                    if let Some(aliases) = self.aliases.filter(|_| !from_folded) {
                        aliases.record_exact_module_path_kind(self.language, parent.clone(), kind);
                    }
                    return Some(parent);
                }
                WorkspacePathKind::Absent | WorkspacePathKind::Directory => {}
                WorkspacePathKind::Refused
                | WorkspacePathKind::Indeterminate
                | WorkspacePathKind::Other => return None,
            }
        }
        None
    }

    fn exact_target(
        &self,
        root: &Path,
        base: &Path,
        origin: crate::tsconfig::ModulePathOrigin,
    ) -> Result<Option<ProjectFile>, ()> {
        let Some(path) =
            brokk_bifrost_core::path_utils::normalize_relative_path_from(Path::new(""), base)
        else {
            return Ok(None);
        };
        let file = ProjectFile::new(root, path);
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let (kind, from_folded) = self.lookup_path(&file, true, origin);
        if kind == WorkspacePathKind::Refused && self.blocking_file(&file, origin).is_some() {
            return Ok(None);
        }
        if let Some(aliases) = self.aliases.filter(|_| !from_folded) {
            aliases.record_exact_module_path_kind(self.language, file.clone(), kind);
        }
        match kind {
            WorkspacePathKind::Indeterminate
            | WorkspacePathKind::Refused
            | WorkspacePathKind::Other => Err(()),
            WorkspacePathKind::File => Ok(Some(file)),
            WorkspacePathKind::Absent | WorkspacePathKind::Directory => Ok(None),
        }
    }

    fn admission(&self, file: &ProjectFile) -> Option<bool> {
        if let Some(admission) = self.aliases.and_then(|a| a.source_admission(file)) {
            return admission;
        }
        let listing = self.project.all_files_shared().ok()?;
        let singleton = std::collections::BTreeSet::from([file.clone()]);
        let selected = self
            .project
            .analyzable_files_from(&singleton, file.language())
            .ok()?;
        Some(listing.contains(file) && selected.contains(file))
    }
}

fn probe_base_candidates(
    probe: &BinderProbe<'_>,
    base: &Path,
    pass: ProbePass,
    exact_map: bool,
    origin: crate::tsconfig::ModulePathOrigin,
    failed: &mut Vec<FailedModuleProbe>,
) -> Result<Option<ProjectFile>, ()> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    let root = probe.project.root();
    let language = probe.language;
    let aliases = probe.aliases;
    let mut base_is_directory = None;
    let groups = if exact_map {
        exact_map_candidate_groups(base, language)
    } else {
        candidate_path_groups(base, language, language.extensions())
    };
    for group in groups {
        for candidate in group {
            let candidate_language = ProjectFile::new(root, &candidate).language();
            if (pass == ProbePass::Node10Types && candidate_language != Language::TypeScript)
                || (pass == ProbePass::Node10JavaScript
                    && candidate_language != Language::JavaScript)
            {
                continue;
            }
            if candidate.parent() == Some(base) {
                let is_directory = match base_is_directory {
                    Some(value) => value,
                    None => {
                        let base_file = ProjectFile::new(root, base);
                        let (observed, from_folded) = probe.lookup_path(&base_file, false, origin);
                        let kind = if from_folded || observed == WorkspacePathKind::Directory {
                            observed
                        } else {
                            probe.lookup_path(&base_file, true, origin).0
                        };
                        let blocked = kind == WorkspacePathKind::Refused
                            && probe.blocking_file(&base_file, origin).is_some();
                        if let Some(aliases) = aliases.filter(|_| !from_folded && !blocked) {
                            aliases.record_module_path_observation(
                                language,
                                base_file.clone(),
                                kind,
                            );
                        }
                        if kind == WorkspacePathKind::Absent {
                            failed.push((base_file, kind, from_folded));
                        }
                        let value = match kind {
                            WorkspacePathKind::Directory => true,
                            WorkspacePathKind::File | WorkspacePathKind::Absent => false,
                            WorkspacePathKind::Refused if blocked => false,
                            _ => return Err(()),
                        };
                        base_is_directory = Some(value);
                        value
                    }
                };
                if !is_directory {
                    continue;
                }
            }
            let file = ProjectFile::new(root, candidate);
            let (kind, from_folded) = probe.lookup_path(&file, false, origin);
            let blocked =
                kind == WorkspacePathKind::Refused && probe.blocking_file(&file, origin).is_some();
            if let Some(aliases) = aliases.filter(|_| !from_folded && !blocked) {
                aliases.record_module_path_observation(language, file.clone(), kind);
            }
            match kind {
                WorkspacePathKind::File => return Ok(Some(file)),
                WorkspacePathKind::Absent | WorkspacePathKind::Directory => {
                    failed.push((file, kind, from_folded))
                }
                _ if blocked => {
                    continue;
                }
                _ => return Err(()),
            }
        }
    }
    Ok(None)
}

fn earlier_package_target(
    probe: &BinderProbe<'_>,
    specifier: &str,
    bases: &[PathBuf],
    metadata: (
        &[crate::workspace_packages::PackageTargetKind],
        &[crate::tsconfig::ModulePathOrigin],
    ),
    (current, selected): (usize, Option<&ProjectFile>),
    pass: ProbePass,
    failed: &mut Vec<FailedModuleProbe>,
) -> Result<Option<ProjectFile>, ()> {
    let Some(aliases) = probe.aliases else {
        return Ok(None);
    };
    let (kinds, origins) = metadata;
    let root = probe.project.root();
    let root_package = !specifier.starts_with('#')
        && npm_package_of_module_specifier(specifier)
            .is_some_and(|(name, _)| specifier.len() == name.len());
    for (index, earlier) in bases.iter().enumerate() {
        if index == current || (index > current && !root_package) {
            continue;
        }
        if aliases.workspace_package_is_earlier_fallback(specifier, earlier, &bases[current]) {
            let exact =
                kinds.get(index) == Some(&crate::workspace_packages::PackageTargetKind::ExactMap);
            // An alternative that resolves to the selected file is that file;
            // a distinct later alternative may still precede it.
            match probe_base_candidates(probe, earlier, pass, exact, origins[index], failed)? {
                Some(target) if Some(&target) == selected => continue,
                Some(target) => return Ok(Some(target)),
                None => {}
            }
            let language = ProjectFile::new(root, earlier).language();
            if (pass != ProbePass::Node10Types || language != Language::JavaScript)
                && (pass != ProbePass::Node10JavaScript || language != Language::TypeScript)
                && let Some(target) = probe.exact_target(root, earlier, origins[index])?
                && Some(&target) != selected
            {
                return Ok(Some(target));
            }
        }
    }
    Ok(None)
}

/// Resolve the module addressed by a binder. File-set readers can use
/// `resolve_js_ts_module_specifier` directly: a missing file adds no edge.
/// A non-relative specifier with no workspace file is reported as an external
/// boundary without proving that no workspace route exists. Ambient modules,
/// non-registry dependencies, unreadable configs, bundler aliases, and package
/// exports/imports maps may supply such routes (#18757). They can also be absent
/// from forward file sets and reverse importer sets.
pub fn resolve_js_ts_binder_module(
    project: &dyn Project,
    source_file: &ProjectFile,
    module_specifier: &str,
    language: Language,
    aliases: Option<&AliasResolver>,
) -> JsTsModuleResolution {
    match resolve_js_ts_module_specifier_ordered(
        project,
        source_file,
        module_specifier,
        language,
        aliases,
    ) {
        Ok(answer) if !answer.config_unavailable => match answer.resolution {
            JsTsModuleResolution::Resolved(files)
                if files.iter().all(|file| {
                    file.rel_path()
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| {
                            NON_CODE_ASSET_EXTENSIONS
                                .iter()
                                .any(|known| ext.eq_ignore_ascii_case(known))
                        })
                }) =>
            {
                JsTsModuleResolution::Resolved(files)
            }
            JsTsModuleResolution::Resolved(files) => classify_js_ts_source_candidates(
                &BinderProbe {
                    project,
                    aliases,
                    language,
                },
                files,
            ),
            other => other,
        },
        _ => JsTsModuleResolution::InventoryUnavailable,
    }
}

struct OrderedModuleResolution {
    resolution: JsTsModuleResolution,
    failed: Vec<FailedModuleProbe>,
    config_unavailable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbePass {
    Modern,
    Node10Types,
    Node10JavaScript,
}

fn resolve_js_ts_module_specifier_ordered(
    project: &dyn Project,
    source_file: &ProjectFile,
    module_specifier: &str,
    language: Language,
    aliases: Option<&AliasResolver>,
) -> Result<OrderedModuleResolution, ()> {
    use crate::tsconfig::ModuleResolutionMode;
    let (mode, mode_unavailable) = if language == Language::JavaScript {
        (ModuleResolutionMode::PerBaseModern, false)
    } else if let Some(aliases) = aliases {
        match aliases.module_resolution_mode(source_file) {
            Ok(ModuleResolutionMode::Unsupported) => (ModuleResolutionMode::UnsetOrIndirect, true),
            Ok(mode) => (mode, false),
            Err(()) => (ModuleResolutionMode::UnsetOrIndirect, true),
        }
    } else {
        (ModuleResolutionMode::UnsetOrIndirect, false)
    };
    if mode == ModuleResolutionMode::PerBaseModern {
        return resolve_js_ts_module_specifier_pass(
            project,
            source_file,
            module_specifier,
            language,
            aliases,
            ProbePass::Modern,
        );
    }
    let modern = if mode == ModuleResolutionMode::UnsetOrIndirect {
        Some(resolve_js_ts_module_specifier_pass(
            project,
            source_file,
            module_specifier,
            language,
            aliases,
            ProbePass::Modern,
        )?)
    } else {
        None
    };
    let mut modern = modern;
    if modern
        .as_ref()
        .is_some_and(|answer| !matches!(answer.resolution, JsTsModuleResolution::Resolved(_)))
    {
        let mut answer = modern.take().expect("modern result exists");
        answer.config_unavailable |= mode_unavailable;
        return Ok(answer);
    }
    let mut node = resolve_js_ts_module_specifier_pass(
        project,
        source_file,
        module_specifier,
        language,
        aliases,
        ProbePass::Node10Types,
    )?;
    let try_javascript = match &node.resolution {
        JsTsModuleResolution::Unresolved | JsTsModuleResolution::External => true,
        JsTsModuleResolution::Unanalyzed(target) => {
            target.competing_source.is_none() && !target.indeterminate_later_probe
        }
        JsTsModuleResolution::Resolved(files) => files
            .iter()
            .all(|file| !matches!(file.language(), Language::JavaScript | Language::TypeScript)),
        JsTsModuleResolution::InventoryUnavailable => false,
    };
    if try_javascript {
        let second = resolve_js_ts_module_specifier_pass(
            project,
            source_file,
            module_specifier,
            language,
            aliases,
            ProbePass::Node10JavaScript,
        )?;
        node.failed.extend(second.failed);
        node.config_unavailable |= second.config_unavailable;
        if !matches!(
            second.resolution,
            JsTsModuleResolution::Unresolved | JsTsModuleResolution::External
        ) {
            node.resolution = second.resolution;
        }
    }
    if let Some(mut modern) = modern {
        modern.failed.extend(node.failed);
        modern.config_unavailable |= node.config_unavailable || mode_unavailable;
        match (&modern.resolution, &node.resolution) {
            (JsTsModuleResolution::Resolved(first), JsTsModuleResolution::Resolved(second))
                if first != second =>
            {
                modern.resolution = JsTsModuleResolution::Unanalyzed(UnanalyzedImportTarget {
                    target: first[0].clone(),
                    competing_source: second.first().cloned(),
                    indeterminate_later_probe: false,
                });
            }
            (a, b) if a != b => {
                modern.resolution = JsTsModuleResolution::InventoryUnavailable;
                modern.config_unavailable = true;
            }
            _ => {}
        }
        Ok(modern)
    } else {
        node.config_unavailable |= mode_unavailable;
        Ok(node)
    }
}

/// Check that an unsupported routing mode is the only unavailable input.
pub fn unsupported_module_resolution_is_deterministic(
    project: &dyn Project,
    source_file: &ProjectFile,
    specifier: &str,
    language: Language,
    aliases: &AliasResolver,
) -> bool {
    if aliases.module_resolution_mode(source_file)
        != Ok(crate::tsconfig::ModuleResolutionMode::Unsupported)
    {
        return false;
    }
    let modern = resolve_js_ts_module_specifier_pass(
        project,
        source_file,
        specifier,
        language,
        Some(aliases),
        ProbePass::Modern,
    );
    if !modern.as_ref().is_ok_and(|answer| !answer.config_unavailable && !matches!(&answer.resolution, JsTsModuleResolution::Unanalyzed(target) if target.indeterminate_later_probe)) { return false; }
    resolve_js_ts_module_specifier_ordered(project, source_file, specifier, language, Some(aliases)).is_ok_and(|answer| !matches!(answer.resolution, JsTsModuleResolution::Unanalyzed(target) if target.indeterminate_later_probe))
}

fn resolve_js_ts_module_specifier_pass(
    project: &dyn Project,
    source_file: &ProjectFile,
    module_specifier: &str,
    language: Language,
    aliases: Option<&AliasResolver>,
    pass: ProbePass,
) -> Result<OrderedModuleResolution, ()> {
    let path = Path::new(module_specifier);
    let mut config_unavailable = false;
    let (ordered, package_pairs) = if module_specifier.starts_with('.') {
        (
            vec![(
                source_file.parent().join(path),
                crate::tsconfig::ModulePathOrigin::Listing,
            )],
            Vec::new(),
        )
    } else if path.is_absolute() {
        (
            path.strip_prefix(source_file.root())
                .ok()
                .map(|path| {
                    (
                        path.to_path_buf(),
                        crate::tsconfig::ModulePathOrigin::Listing,
                    )
                })
                .into_iter()
                .collect(),
            Vec::new(),
        )
    } else if let Some(aliases) = aliases {
        let (bases, availability) =
            aliases.candidate_bases_with_availability(source_file, module_specifier);
        config_unavailable = availability == crate::tsconfig::ConfigInputAvailability::Unavailable;
        (
            bases,
            aliases.workspace_package_bases_with_kinds(source_file, module_specifier),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let normalize = |base: &PathBuf| {
        brokk_bifrost_core::path_utils::normalize_relative_path_from(Path::new(""), base)
    };
    let mut bases = Vec::new();
    let mut origins = Vec::new();
    for (base, origin) in ordered {
        if let Some(path) = normalize(&base) {
            bases.push(path);
            origins.push(origin);
        }
    }
    let ordered_count = bases.len();
    let mut package_kinds = Vec::new();
    for (base, kind, origin) in package_pairs {
        if let Some(path) = normalize(&base) {
            bases.push(path);
            package_kinds.push(kind);
            origins.push(origin);
        }
    }
    let probe = BinderProbe {
        project,
        aliases,
        language,
    };
    let mut failed = Vec::new();
    let mut earlier: Option<ProjectFile> = None;
    let mut deferred_foreign: Option<(usize, ProjectFile)> = None;
    let mut deferred_package: Option<(usize, ProjectFile)> = None;
    'bases: for (index, base) in bases.iter().enumerate() {
        let is_package = index >= ordered_count;
        let exact_map = is_package
            && package_kinds.get(index - ordered_count)
                == Some(&crate::workspace_packages::PackageTargetKind::ExactMap);
        let hit =
            match probe_base_candidates(&probe, base, pass, exact_map, origins[index], &mut failed)
            {
                Ok(hit) => hit,
                Err(()) => {
                    if is_package
                        && let Some(target) = earlier_package_target(
                            &probe,
                            module_specifier,
                            &bases[ordered_count..],
                            (&package_kinds, &origins[ordered_count..]),
                            (index - ordered_count, None),
                            pass,
                            &mut failed,
                        )?
                    {
                        return Ok(OrderedModuleResolution {
                            resolution: JsTsModuleResolution::Unanalyzed(UnanalyzedImportTarget {
                                target,
                                competing_source: None,
                                indeterminate_later_probe: true,
                            }),
                            failed,
                            config_unavailable,
                        });
                    }
                    probe.exact_target(source_file.root(), base, origins[index])?;
                    return Err(());
                }
            };
        if let Some(file) = hit {
            if is_package && file.language() != language && deferred_foreign.is_some() {
                continue 'bases;
            }
            // A foreign package file that is set aside below only competes if
            // it finally wins, so its earlier alternatives are checked then.
            let deferred = is_package
                && file.language() != language
                && pass != ProbePass::Node10JavaScript
                && (pass != ProbePass::Modern
                    || package_kinds.get(index - ordered_count)
                        != Some(&crate::workspace_packages::PackageTargetKind::LegacyEntry));
            if is_package
                && !deferred
                && let Some(target) = earlier_package_target(
                    &probe,
                    module_specifier,
                    &bases[ordered_count..],
                    (&package_kinds, &origins[ordered_count..]),
                    (index - ordered_count, Some(&file)),
                    pass,
                    &mut failed,
                )?
            {
                return Ok(OrderedModuleResolution {
                    resolution: JsTsModuleResolution::Unanalyzed(UnanalyzedImportTarget {
                        target,
                        competing_source: Some(file),
                        indeterminate_later_probe: false,
                    }),
                    failed,
                    config_unavailable,
                });
            }
            if is_package
                && package_kinds.get(index - ordered_count)
                    == Some(&crate::workspace_packages::PackageTargetKind::LegacyEntry)
                && let Some((_, target)) = deferred_package.take()
            {
                return Ok(OrderedModuleResolution {
                    resolution: JsTsModuleResolution::Unanalyzed(UnanalyzedImportTarget {
                        target,
                        competing_source: Some(file),
                        indeterminate_later_probe: false,
                    }),
                    failed,
                    config_unavailable,
                });
            }
            if let Some(target) = earlier {
                return Ok(OrderedModuleResolution {
                    resolution: JsTsModuleResolution::Unanalyzed(UnanalyzedImportTarget {
                        target,
                        competing_source: Some(file),
                        indeterminate_later_probe: false,
                    }),
                    failed,
                    config_unavailable,
                });
            }
            if deferred {
                if deferred_foreign.is_none() {
                    deferred_foreign = Some((index, file));
                }
                continue 'bases;
            }
            return Ok(OrderedModuleResolution {
                resolution: JsTsModuleResolution::Resolved(vec![file]),
                failed,
                config_unavailable,
            });
        }
        let base_language = ProjectFile::new(source_file.root(), base).language();
        if (pass == ProbePass::Node10Types && base_language == Language::JavaScript)
            || (pass == ProbePass::Node10JavaScript && base_language == Language::TypeScript)
        {
            continue;
        }
        if let Some(file) = probe.exact_target(source_file.root(), base, origins[index])? {
            let is_foreign = file.language() != language
                && matches!(file.language(), Language::JavaScript | Language::TypeScript);
            if is_package {
                // Later exact map targets that cannot name a source cannot
                // alter this result; do not probe those targets (#19743).
                if exact_map
                    && earlier.is_none()
                    && deferred_package.is_none()
                    && deferred_foreign.is_none()
                    && exact_map_candidate_groups(base, language).is_empty()
                    && bases[index + 1..]
                        .iter()
                        .enumerate()
                        .all(|(offset, later)| {
                            package_kinds.get(index + 1 + offset - ordered_count)
                                == Some(&crate::workspace_packages::PackageTargetKind::ExactMap)
                                && exact_map_candidate_groups(later, language).is_empty()
                        })
                {
                    let asset = file
                        .rel_path()
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| {
                            NON_CODE_ASSET_EXTENSIONS
                                .iter()
                                .any(|known| ext.eq_ignore_ascii_case(known))
                        });
                    return Ok(OrderedModuleResolution {
                        resolution: if asset {
                            JsTsModuleResolution::Resolved(vec![file])
                        } else {
                            JsTsModuleResolution::Unanalyzed(file.into())
                        },
                        failed,
                        config_unavailable,
                    });
                }
                if is_foreign {
                    if deferred_foreign.is_none() {
                        deferred_foreign = Some((index, file));
                    }
                } else if deferred_package.is_none() {
                    deferred_package = Some((index, file));
                }
            } else if is_foreign {
                return Ok(OrderedModuleResolution {
                    resolution: JsTsModuleResolution::Resolved(vec![file]),
                    failed,
                    config_unavailable,
                });
            } else if earlier.is_none() {
                earlier = Some(file);
            }
        }
    }
    let (target, competing) = match (earlier, deferred_package, deferred_foreign) {
        (Some(left), _, Some((_, right))) => (Some(left), Some(right)),
        (Some(left), _, None) => (Some(left), None),
        (None, Some((pi, left)), Some((fi, right))) if pi < fi => (Some(left), Some(right)),
        (None, _, Some((index, right))) => {
            // The set-aside foreign candidate wins only now, so only now can an
            // earlier fallback alternative compete with it.
            match earlier_package_target(
                &probe,
                module_specifier,
                &bases[ordered_count..],
                (&package_kinds, &origins[ordered_count..]),
                (index - ordered_count, Some(&right)),
                pass,
                &mut failed,
            )? {
                Some(target) => (Some(target), Some(right)),
                None => (None, Some(right)),
            }
        }
        (None, Some((_, left)), None) => (Some(left), None),
        (None, None, None) => (None, None),
    };
    let resolution = if let Some(target) = target {
        if let Some(competing_source) = competing {
            JsTsModuleResolution::Unanalyzed(UnanalyzedImportTarget {
                target,
                competing_source: Some(competing_source),
                indeterminate_later_probe: false,
            })
        } else if target
            .rel_path()
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| {
                NON_CODE_ASSET_EXTENSIONS
                    .iter()
                    .any(|known| ext.eq_ignore_ascii_case(known))
            })
        {
            JsTsModuleResolution::Resolved(vec![target])
        } else {
            JsTsModuleResolution::Unanalyzed(target.into())
        }
    } else if let Some(file) = competing {
        JsTsModuleResolution::Resolved(vec![file])
    } else if module_specifier.starts_with('.') || path.is_absolute() {
        JsTsModuleResolution::Unresolved
    } else {
        JsTsModuleResolution::External
    };
    Ok(OrderedModuleResolution {
        resolution,
        failed,
        config_unavailable,
    })
}

fn classify_js_ts_source_candidates(
    probe: &BinderProbe<'_>,
    mut candidates: Vec<ProjectFile>,
) -> JsTsModuleResolution {
    candidates.sort();
    candidates.dedup();
    for file in &candidates {
        if !matches!(file.language(), Language::JavaScript | Language::TypeScript) {
            return JsTsModuleResolution::Unanalyzed(file.clone().into());
        }
        let Some(admitted) = probe.admission(file) else {
            return JsTsModuleResolution::InventoryUnavailable;
        };
        if !admitted {
            return JsTsModuleResolution::Unanalyzed(file.clone().into());
        }
    }
    JsTsModuleResolution::Resolved(candidates)
}

/// Resolve a module specifier to project files. Relative specifiers (`"./foo"`) resolve
/// against the importing file's directory. A non-relative specifier is matched first
/// against the importing file's governing `tsconfig.json`/`jsconfig.json` path aliases
/// and baseUrl, then against the names the workspace's own npm packages
/// declare in their `package.json` — so `@tanstack/react-query` inside the TanStack
/// monorepo reaches `packages/react-query/src/index.ts`. A bare specifier that names no
/// workspace package is an external dependency and still resolves to nothing. Shared
/// with the JS/TS export-usage graph so both resolvers stay in lock-step.
/// Resolve project file edges, not binder targets. Binder-to-declaration
/// lookups must use `resolve_js_ts_binder_module` and handle its typed states.
/// Unavailable extended configs record an indeterminate path while retaining
/// best-effort local alias and workspace package edges (#20978). The strict
/// resolver and binder fail closed instead.
pub fn resolve_js_ts_module_specifier(
    project: &dyn Project,
    source_file: &ProjectFile,
    module_specifier: &str,
    language: Language,
    aliases: Option<&AliasResolver>,
) -> Vec<ProjectFile> {
    project_ordered_module_resolution(project, source_file, module_specifier, language, aliases)
        .map(|(files, _)| files)
        .unwrap_or_default()
}

pub(crate) fn try_resolve_js_ts_module_specifier(
    project: &dyn Project,
    source_file: &ProjectFile,
    module_specifier: &str,
    language: Language,
    aliases: Option<&AliasResolver>,
) -> Result<Vec<ProjectFile>, ()> {
    let (files, unavailable) = project_ordered_module_resolution(
        project,
        source_file,
        module_specifier,
        language,
        aliases,
    )?;
    if unavailable { Err(()) } else { Ok(files) }
}

/// List admitted files that a specifier's configured bases can name. When a
/// selected target cannot be analyzed, the gap also covers these alternatives.
pub fn js_ts_module_specifier_candidate_files(
    project: &dyn Project,
    source_file: &ProjectFile,
    module_specifier: &str,
    language: Language,
    aliases: Option<&AliasResolver>,
) -> Option<Vec<ProjectFile>> {
    let path = Path::new(module_specifier);
    let (ordered, package_pairs) = if module_specifier.starts_with('.') {
        (
            vec![(
                source_file.parent().join(path),
                crate::tsconfig::ModulePathOrigin::Listing,
            )],
            Vec::new(),
        )
    } else if path.is_absolute() {
        (
            path.strip_prefix(source_file.root())
                .ok()
                .map(|path| {
                    (
                        path.to_path_buf(),
                        crate::tsconfig::ModulePathOrigin::Listing,
                    )
                })
                .into_iter()
                .collect(),
            Vec::new(),
        )
    } else if let Some(aliases) = aliases {
        let (bases, availability) =
            aliases.candidate_bases_with_availability(source_file, module_specifier);
        if availability == crate::tsconfig::ConfigInputAvailability::Unavailable {
            return None;
        }
        (
            bases,
            aliases.workspace_package_bases_with_kinds(source_file, module_specifier),
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let normalize = |base: &PathBuf| {
        brokk_bifrost_core::path_utils::normalize_relative_path_from(Path::new(""), base)
    };
    let mut bases = Vec::new();
    for (base, _) in ordered {
        if let Some(path) = normalize(&base) {
            bases.push(path);
        }
    }
    let ordered_count = bases.len();
    let mut package_kinds = Vec::new();
    for (base, kind, _) in package_pairs {
        if let Some(path) = normalize(&base) {
            bases.push(path);
            package_kinds.push(kind);
        }
    }
    let listing = project.all_files_shared().ok()?;
    let mut candidates = Vec::new();
    for (index, base) in bases.into_iter().enumerate() {
        let exact_map = index >= ordered_count
            && package_kinds.get(index - ordered_count)
                == Some(&crate::workspace_packages::PackageTargetKind::ExactMap);
        let groups = if exact_map {
            exact_map_candidate_groups(&base, language)
        } else {
            candidate_path_groups(&base, language, language.extensions())
        };
        for path in std::iter::once(base.clone()).chain(groups.into_iter().flatten()) {
            let file = ProjectFile::new(source_file.root(), path);
            if matches!(file.language(), Language::JavaScript | Language::TypeScript)
                && listing.contains(&file)
            {
                candidates.push(file);
            }
        }
    }
    candidates.sort();
    candidates.dedup();
    Some(candidates)
}

fn project_ordered_module_resolution(
    project: &dyn Project,
    source_file: &ProjectFile,
    module_specifier: &str,
    language: Language,
    aliases: Option<&AliasResolver>,
) -> Result<(Vec<ProjectFile>, bool), ()> {
    let answer = match resolve_js_ts_module_specifier_ordered(
        project,
        source_file,
        module_specifier,
        language,
        aliases,
    ) {
        Ok(answer) => answer,
        Err(()) => {
            if let Some(aliases) = aliases {
                aliases.record_indeterminate_module_path();
            }
            return Err(());
        }
    };
    let competing = matches!(&answer.resolution, JsTsModuleResolution::Unanalyzed(target) if target.competing_source.is_some());
    let indeterminate = matches!(&answer.resolution, JsTsModuleResolution::Unanalyzed(target) if target.indeterminate_later_probe);
    if (answer.config_unavailable || indeterminate)
        && let Some(aliases) = aliases
    {
        aliases.record_indeterminate_module_path();
    }
    if let Some(aliases) = aliases {
        aliases.record_module_path_observations(
            language,
            answer
                .failed
                .into_iter()
                .filter_map(|(file, kind, folded)| (!folded).then_some((file, kind)))
                .collect(),
        );
    }
    let files = match answer.resolution {
        JsTsModuleResolution::Resolved(files) => files
            .into_iter()
            .filter(|file| matches!(file.language(), Language::JavaScript | Language::TypeScript))
            .collect(),
        JsTsModuleResolution::Unanalyzed(target)
            if target.competing_source.is_none()
                && !target.indeterminate_later_probe
                && matches!(
                    target.target.language(),
                    Language::JavaScript | Language::TypeScript
                ) =>
        {
            vec![target.target]
        }
        _ => Vec::new(),
    };
    Ok((
        files,
        answer.config_unavailable || competing || indeterminate,
    ))
}

type FailedModuleProbe = (
    ProjectFile,
    brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind,
    bool,
);

/// The scheme Node's module resolution puts in front of a builtin module name.
///
/// `node:fs` and `fs` load the same builtin, so the scheme is spelling, not
/// identity.
const NODE_BUILTIN_SCHEME: &str = "node:";

/// The module a JS/TS specifier addresses, in the one spelling every consumer
/// must key on.
///
/// The three fields answer the three questions callers actually ask: what
/// module is this (`specifier`), which package or builtin owns it (`package`),
/// and what does it select inside that package (`subpath`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsTsModuleIdentity<'a> {
    /// The whole specifier with the `node:` scheme folded away: `fs`,
    /// `fs/promises`, `left-pad/dist/index`, `@scope/pkg/deep`. This is the
    /// owner a module-object binding mints, so `import fs from 'node:fs'` and
    /// `import fs from 'fs'` mint exactly one owner.
    pub specifier: &'a str,
    /// The package or builtin root: `fs`, `left-pad`, `@scope/pkg`.
    pub package: &'a str,
    /// What the specifier selects below the root, when it selects anything.
    pub subpath: Option<&'a str>,
}

/// Classify a JS/TS module specifier into the identity every consumer keys on.
///
/// A relative or absolute specifier (`./util`, `../util`, `/abs/util`)
/// addresses a workspace file rather than a package, and yields `None`. Every
/// other specifier yields its canonical identity:
///
///   * `node:fs` and `fs` -> both `fs`, package `fs`, no subpath. Node's module
///     resolution defines `node:` as a scheme on the specifier that selects the
///     builtin the bare name already selects, so the two spellings are one
///     module and must mint one owner (#2609);
///   * `node:fs/promises` -> `fs/promises`, package `fs`, subpath `promises`,
///     exactly as `fs/promises` splits;
///   * `left-pad/dist/index` -> package `left-pad`, subpath `dist/index`;
///   * `@scope/pkg/deep` -> package `@scope/pkg`, subpath `deep`.
///
/// The specifier is the whole structure here: the AST hands it over as one
/// string-literal value and has nothing below it. Recognizing the literal
/// `node:` prefix and the scope/name/subpath slashes is reading the specifier
/// grammar that Node and npm define, not a text search standing in for
/// structure a parser could have supplied. Discovery records exactly these
/// package and module identities (see `js_ts::external::declaration_entries`),
/// so callers that match retained evidence must split the same way.
pub fn js_ts_module_identity(specifier: &str) -> Option<JsTsModuleIdentity<'_>> {
    let specifier = specifier
        .strip_prefix(NODE_BUILTIN_SCHEME)
        .unwrap_or(specifier);
    if specifier.is_empty() || specifier.starts_with('.') || specifier.starts_with('/') {
        return None;
    }
    let boundary = if specifier.starts_with('@') {
        // A scoped package is `@scope/name`: the package ends at the second slash.
        let scope_end = specifier.find('/')?;
        specifier[scope_end + 1..]
            .find('/')
            .map(|offset| scope_end + 1 + offset)
    } else {
        specifier.find('/')
    };
    let Some(offset) = boundary else {
        return Some(JsTsModuleIdentity {
            specifier,
            package: specifier,
            subpath: None,
        });
    };
    let package = &specifier[..offset];
    let subpath = specifier[offset + 1..].trim_start_matches('/');
    // A trailing slash names the package itself, so the identity is the package.
    Some(JsTsModuleIdentity {
        specifier: if subpath.is_empty() {
            package
        } else {
            specifier
        },
        package,
        subpath: (!subpath.is_empty()).then_some(subpath),
    })
}

/// Node's built-in modules: `require('node:module').builtinModules` for the
/// reviewed Node 22 line, which a bare or `node:` specifier loads from the
/// runtime rather than from `node_modules`.
const NODE_BUILTIN_MODULES: &[&str] = &[
    "_http_agent",
    "_http_client",
    "_http_common",
    "_http_incoming",
    "_http_outgoing",
    "_http_server",
    "_stream_duplex",
    "_stream_passthrough",
    "_stream_readable",
    "_stream_transform",
    "_stream_wrap",
    "_stream_writable",
    "_tls_common",
    "_tls_wrap",
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "dns/promises",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "inspector",
    "inspector/promises",
    "module",
    "net",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "repl",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

/// Node 22 built-in modules that exist only under the `node:` scheme. The bare
/// spelling of each names an ordinary npm package.
const NODE_SCHEME_ONLY_BUILTIN_MODULES: &[&str] = &["sea", "sqlite", "test", "test/reporters"];

/// The Node built-in module a specifier loads, in its canonical spelling
/// (`node:fs` and `fs` are both `fs`), or `None` when the specifier names a
/// package, a workspace file, or nothing Node provides.
pub fn node_builtin_module(specifier: &str) -> Option<&'static str> {
    let has_scheme = specifier.starts_with(NODE_BUILTIN_SCHEME);
    let identity = js_ts_module_identity(specifier)?;
    NODE_BUILTIN_MODULES
        .iter()
        .chain(
            has_scheme
                .then_some(NODE_SCHEME_ONLY_BUILTIN_MODULES)
                .into_iter()
                .flatten(),
        )
        .find(|module| **module == identity.specifier)
        .copied()
}

/// The npm package a bare module specifier addresses, and the subpath below it.
///
/// The `(package, subpath)` half of [`js_ts_module_identity`], for callers that
/// key on the package rather than on the whole module.
pub fn npm_package_of_module_specifier(specifier: &str) -> Option<(&str, Option<&str>)> {
    js_ts_module_identity(specifier).map(|identity| (identity.package, identity.subpath))
}

/// The paths one module path could name, grouped in the order the resolver
/// consults them: an explicit source extension alone; then, for a TypeScript
/// runtime specifier, the source extensions it stands for; then every
/// extension as both a sibling file and a directory index.
///
/// The grouping is what [`collect_candidate_paths`] stops on -- the first
/// group that yields a file wins -- and it is also what a specifier that
/// resolves to nothing has stat'ed in full, which is why the enumeration is
/// stated once here and read by both the resolver and
/// [`js_ts_module_specifier_probed_paths`]. A second enumeration would be a
/// second set of paths, and a read set that named paths the resolver never
/// probed would invalidate on files the resolver would never have found.
fn exact_map_candidate_groups(base: &Path, language: Language) -> Vec<Vec<PathBuf>> {
    let mut groups = Vec::new();
    if let Some(extensions) = ts_source_extensions_for_runtime_specifier(base, language) {
        groups.extend(
            extensions
                .iter()
                .map(|extension| vec![base.with_extension(extension)]),
        );
    } else if base
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            matches!(
                ext,
                "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
            )
        })
    {
        groups.push(vec![base.to_path_buf()]);
    }
    groups
}

fn candidate_path_groups(
    module_path: &Path,
    language: Language,
    extensions: &[&str],
) -> Vec<Vec<PathBuf>> {
    let extension = module_path.extension().and_then(|ext| ext.to_str());
    if extension.is_some_and(|ext| extensions.contains(&ext)) {
        return vec![vec![module_path.to_path_buf()]];
    }
    if extension.is_some_and(|ext| {
        matches!(
            ext,
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
        )
    }) {
        let mut groups = Vec::new();
        if let Some(source_extensions) =
            ts_source_extensions_for_runtime_specifier(module_path, language)
        {
            for ext in source_extensions {
                groups.push(vec![module_path.with_extension(ext)]);
            }
        } else {
            groups.push(vec![module_path.to_path_buf()]);
        }
        return groups;
    }
    let probes: &[&str] = match language {
        Language::TypeScript => &["ts", "tsx", "d.ts", "js", "jsx"],
        Language::JavaScript => &["js", "jsx", "ts", "tsx"],
        _ => language.extensionless_probe_extensions(),
    };
    let mut groups = Vec::with_capacity(probes.len() * 2);
    for ext in probes {
        groups.push(vec![PathBuf::from(format!(
            "{}.{}",
            module_path.to_string_lossy(),
            ext
        ))]);
    }
    for ext in probes {
        groups.push(vec![module_path.join(format!("index.{ext}"))]);
    }
    groups
}

/// All literal probes a configured module base can produce for either dialect.
/// The identity fold uses the same candidate generator as resolution so an
/// unlisted file appearing at an earlier candidate changes the generation.
pub fn configured_module_candidate_paths(base: &Path) -> Vec<PathBuf> {
    let mut paths = vec![base.to_path_buf()];
    for language in [Language::JavaScript, Language::TypeScript] {
        paths.extend(
            candidate_path_groups(base, language, language.extensions())
                .into_iter()
                .flatten(),
        );
    }
    paths.sort();
    paths.dedup();
    paths
}

/// Module-shaped paths whose membership can affect JS/TS resolution.
pub fn is_js_ts_module_candidate(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            let extension = extension.to_ascii_lowercase();
            matches!(
                extension.as_str(),
                "js" | "jsx"
                    | "mjs"
                    | "cjs"
                    | "ts"
                    | "tsx"
                    | "mts"
                    | "cts"
                    | "vue"
                    | "svelte"
                    | "astro"
                    | "styl"
                    | "wasm"
            ) || (extension != "txt"
                && extension != "md"
                && NON_CODE_ASSET_EXTENSIONS.contains(&extension.as_str()))
        })
}

#[cfg(test)]
fn collect_candidate_paths(
    project: &dyn Project,
    root: &Path,
    module_path: &Path,
    language: Language,
    extensions: &[&str],
    out: &mut Vec<ProjectFile>,
) -> Result<Vec<FailedModuleProbe>, FailedModuleProbe> {
    brokk_bifrost_core::analyzer::project_reads::without_project_reads(|| {
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        let probe = BinderProbe {
            project,
            aliases: None,
            language,
        };
        let mut failed = Vec::new();
        for group in candidate_path_groups(module_path, language, extensions) {
            for path in group {
                let candidate = ProjectFile::new(root, path);
                match project.lookup_literal(candidate.rel_path()).1 {
                    WorkspacePathKind::File => out.push(candidate),
                    WorkspacePathKind::Refused
                        if let Some(parent) = probe.blocking_file(
                            &candidate,
                            crate::tsconfig::ModulePathOrigin::ConfigLiteral,
                        ) =>
                    {
                        failed.push((parent, WorkspacePathKind::File, false))
                    }
                    kind @ (WorkspacePathKind::Indeterminate
                    | WorkspacePathKind::Refused
                    | WorkspacePathKind::Other) => return Err((candidate, kind, false)),
                    kind => failed.push((candidate, kind, false)),
                }
            }
            if !out.is_empty() {
                break;
            }
        }
        Ok(failed)
    })
}

fn select_candidate_paths(
    module_path: &Path,
    language: Language,
    extensions: &[&str],
    is_file: &dyn Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    for group in candidate_path_groups(module_path, language, extensions) {
        let found: Vec<_> = group
            .into_iter()
            .filter(|candidate| is_file(candidate))
            .collect();
        if !found.is_empty() {
            return found;
        }
    }
    Vec::new()
}

/// Language modes whose answers make up the combined JS/TS usage index.
pub const JS_TS_RESOLUTION_LANGUAGES: [Language; 2] = [Language::TypeScript, Language::JavaScript];

fn relative_specifier_base(file: &ProjectFile, specifier: &str) -> Option<PathBuf> {
    specifier
        .starts_with('.')
        .then(|| file.parent().join(specifier))
}

fn relative_specifier_candidates(
    file: &ProjectFile,
    specifier: &str,
    language: Language,
    is_file: &dyn Fn(&Path) -> bool,
) -> Option<Vec<PathBuf>> {
    let base = relative_specifier_base(file, specifier)?;
    Some(select_candidate_paths(
        &base,
        language,
        language.extensions(),
        is_file,
    ))
}

/// Resolve relative import facts using the same groups as project resolution.
pub fn relative_import_target_paths(
    file: &ProjectFile,
    import: &ImportInfo,
    is_file: &dyn Fn(&Path) -> bool,
) -> Option<Vec<PathBuf>> {
    let path = import.path.as_ref()?;
    let [specifier] = path.segments.as_slice() else {
        return None;
    };
    if path.kind.is_some() {
        return None;
    }
    let mut paths = Vec::new();
    for language in JS_TS_RESOLUTION_LANGUAGES {
        paths.extend(relative_specifier_candidates(
            file, specifier, language, is_file,
        )?);
    }
    paths.sort();
    paths.dedup();
    Some(paths)
}

/// Every path [`resolve_js_ts_module_specifier`] stats for a specifier that
/// resolves to no file at all.
///
/// The negative answer "no workspace file answers this specifier" is exactly
/// the absence of these paths, so a reader that recorded nothing when the
/// specifier resolved to nothing would be reusable in a workspace where it
/// now resolves. Only defined for the empty case: a specifier that resolved
/// stops at the group that answered it, and the reader names the file it
/// found instead.
pub fn js_ts_module_specifier_probed_paths(
    project: &dyn Project,
    source_file: &ProjectFile,
    module_specifier: &str,
    language: Language,
    aliases: Option<&AliasResolver>,
) -> Vec<ProjectFile> {
    use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
    let Ok(answer) = resolve_js_ts_module_specifier_ordered(
        project,
        source_file,
        module_specifier,
        language,
        aliases,
    ) else {
        return Vec::new();
    };
    let mut seen = brokk_bifrost_core::hash::HashSet::default();
    answer
        .failed
        .into_iter()
        .filter_map(|(file, kind, _)| {
            (kind == WorkspacePathKind::Absent && seen.insert(file.clone())).then_some(file)
        })
        .collect()
}

fn ts_source_extensions_for_runtime_specifier(
    module_path: &Path,
    language: Language,
) -> Option<&'static [&'static str]> {
    if language != Language::TypeScript {
        return None;
    }
    match module_path.extension().and_then(|ext| ext.to_str()) {
        Some("js") => Some(&["ts", "tsx", "d.ts", "js", "jsx"]),
        Some("jsx") => Some(&["tsx", "ts", "d.ts", "jsx", "js"]),
        Some("mjs") => Some(&["mts", "d.mts", "mjs"]),
        Some("cjs") => Some(&["cts", "d.cts", "cjs"]),
        _ => None,
    }
}

/// Outcome of following one import binder to its exported declaration.
#[derive(Debug)]
pub enum JsTsBindingResolution {
    Resolved(Vec<CodeUnit>),
    External,
    Unresolved,
    Unanalyzed(UnanalyzedImportTarget),
    InventoryUnavailable,
    CrossLanguage(ProjectFile),
}

impl JsTsBindingResolution {
    pub fn into_result(
        self,
        file: &ProjectFile,
        module: &str,
    ) -> Result<
        Vec<CodeUnit>,
        brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete,
    > {
        match self {
            Self::Resolved(units) => Ok(units),
            Self::External => Ok(Vec::new()),
            Self::Unresolved => Err(unresolved_import_gap(file, module)),
            Self::Unanalyzed(target) => Err(unanalyzed_import_target_gap(file, module, &target)),
            Self::InventoryUnavailable => Err(import_inventory_unavailable()),
            Self::CrossLanguage(target) => {
                Err(cross_language_import_target_gap(file, module, &target))
            }
        }
    }
}

/// Deterministic incompleteness for a binder whose module has no target.
pub fn unresolved_import_gap(
    file: &ProjectFile,
    module: &str,
) -> brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete {
    use brokk_bifrost_core::analyzer::query_read_incomplete::SemanticEvidenceGap;
    brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceGap(
        SemanticEvidenceGap::unresolved_import(format!(
            "unresolved import {module:?} in {}",
            brokk_bifrost_core::path_utils::rel_path_string(file)
        )),
    )
}

pub fn import_inventory_unavailable()
-> brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete {
    use brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete;
    QueryReadIncomplete::SemanticEvidenceUnavailable(
        "JS/TS import target inventory unavailable".into(),
    )
}

pub fn cross_language_import_target_gap(
    file: &ProjectFile,
    module: &str,
    target: &ProjectFile,
) -> brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete {
    use brokk_bifrost_core::analyzer::query_read_incomplete::{
        QueryReadIncomplete, SemanticEvidenceGap,
    };
    QueryReadIncomplete::SemanticEvidenceGap(SemanticEvidenceGap::cross_language_import_target(
        format!(
            "cross-language import target {} for {module:?} in {} is absent from the export index",
            brokk_bifrost_core::path_utils::rel_path_string(target),
            brokk_bifrost_core::path_utils::rel_path_string(file)
        ),
    ))
}

pub fn unanalyzed_import_target_gap(
    file: &ProjectFile,
    module: &str,
    target: &UnanalyzedImportTarget,
) -> brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete {
    use brokk_bifrost_core::analyzer::query_read_incomplete::{
        QueryReadIncomplete, SemanticEvidenceGap,
    };
    if target.indeterminate_later_probe {
        return import_inventory_unavailable();
    }
    let competing = target
        .competing_source
        .as_ref()
        .map(|source| {
            format!(
                " conflicts with later source {}",
                brokk_bifrost_core::path_utils::rel_path_string(source)
            )
        })
        .unwrap_or_default();
    QueryReadIncomplete::SemanticEvidenceGap(SemanticEvidenceGap::unanalyzed_import_target(
        format!(
            "unanalyzed import target {}{competing} for {module:?} in {}",
            brokk_bifrost_core::path_utils::rel_path_string(&target.target),
            brokk_bifrost_core::path_utils::rel_path_string(file)
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_js_ts_module_binding_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    language: Language,
    file: &ProjectFile,
    module: &str,
    exported_name: &str,
    aliases: Option<&AliasResolver>,
    value_position: bool,
) -> JsTsBindingResolution {
    let files = match resolve_js_ts_binder_module(host.project(), file, module, language, aliases) {
        JsTsModuleResolution::Resolved(files) => files,
        JsTsModuleResolution::External => return JsTsBindingResolution::External,
        JsTsModuleResolution::InventoryUnavailable => {
            return JsTsBindingResolution::InventoryUnavailable;
        }
        JsTsModuleResolution::Unresolved => return JsTsBindingResolution::Unresolved,
        JsTsModuleResolution::Unanalyzed(target) => {
            return JsTsBindingResolution::Unanalyzed(target);
        }
    };
    resolve_js_ts_module_binding_from_files(
        host,
        support,
        language,
        &files,
        exported_name,
        value_position,
    )
}

/// Resolve a binder whose module was already classified, without probing it again.
pub fn resolve_js_ts_module_binding_from_files(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    language: Language,
    files: &[ProjectFile],
    exported_name: &str,
    value_position: bool,
) -> JsTsBindingResolution {
    if files
        .iter()
        .all(|file| !matches!(file.language(), Language::JavaScript | Language::TypeScript))
    {
        return JsTsBindingResolution::Resolved(Vec::new());
    }
    // A JsTsSource owns an index for its own language only. A different
    // language's export surface cannot be proved absent from that index.
    if let Some(target) = files.iter().find(|target| {
        target.language() != language
            && matches!(
                target.language(),
                Language::JavaScript | Language::TypeScript
            )
    }) {
        return JsTsBindingResolution::CrossLanguage(target.clone());
    }
    // Partial indexes can identify a positive foreign edge, but must not be
    // used to prove that no such edge exists or to resolve the binding.
    if let Some(target) = host
        .usage_index(None)
        .and_then(|index| index.foreign_reexport_target(files, exported_name, language))
    {
        return JsTsBindingResolution::CrossLanguage(target);
    }
    let mut candidates =
        jsts_module_export_candidates(host, support, files, exported_name, value_position);
    if value_position {
        candidates = jsts_value_space_candidates(host, candidates);
    } else {
        candidates = jsts_type_space_candidates(host, candidates);
    }
    if candidates.is_empty() && exported_name == "default" {
        for file in files {
            candidates.extend(
                host.declarations(file)
                    .into_iter()
                    .filter(|unit| unit.identifier() == "default"),
            );
        }
        sort_units(&mut candidates);
        candidates.dedup();
        if value_position {
            candidates = jsts_value_space_candidates(host, candidates);
        } else {
            candidates = jsts_type_space_candidates(host, candidates);
        }
    }
    JsTsBindingResolution::Resolved(candidates)
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_js_ts_direct_import_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    language: Language,
    file: &ProjectFile,
    imports: &JsTsImportBinder,
    name: &str,
    aliases: Option<&AliasResolver>,
    value_position: bool,
) -> Result<
    Option<Vec<CodeUnit>>,
    brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete,
> {
    let mut saw_direct_import = false;
    let mut candidates = Vec::new();
    for binding in imports.resolvable_direct_bindings_for(name) {
        saw_direct_import = true;
        let exported_name = js_ts_direct_import_export_name(binding, name);
        match resolve_js_ts_module_binding_candidates(
            host,
            support,
            language,
            file,
            &binding.module_specifier,
            exported_name,
            aliases,
            value_position,
        ) {
            JsTsBindingResolution::Resolved(units) => candidates.extend(units),
            JsTsBindingResolution::External => {}
            JsTsBindingResolution::InventoryUnavailable => {
                return Err(import_inventory_unavailable());
            }
            JsTsBindingResolution::Unresolved => {
                return Err(unresolved_import_gap(file, &binding.module_specifier));
            }
            JsTsBindingResolution::CrossLanguage(target) => {
                return Err(cross_language_import_target_gap(
                    file,
                    &binding.module_specifier,
                    &target,
                ));
            }
            JsTsBindingResolution::Unanalyzed(target) => {
                return Err(unanalyzed_import_target_gap(
                    file,
                    &binding.module_specifier,
                    &target,
                ));
            }
        }
    }
    if !saw_direct_import {
        return Ok(None);
    }
    sort_units(&mut candidates);
    candidates.dedup();
    Ok(Some(candidates))
}

/// One exact imported member endpoint. The declaration identity and the source
/// endpoint travel together so navigation and inverse usage extraction cannot
/// substitute an owner token for a descendant member.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsTsResolvedImportedMember {
    pub declaration: CodeUnit,
    pub endpoint_range: Range,
}

/// Resolve a structured member chain from an already proven import binding.
///
/// This function deliberately accepts the binder's selected `ImportBinding`
/// instead of looking up a name itself. Binding selection is source-position
/// sensitive and belongs to `JsTsImportBinder`; module/export/member traversal
/// belongs here. Every branch remains in `ReceiverAnalysisOutcome`, and a
/// terminal is precise only when one declaration survives every segment.
#[allow(clippy::too_many_arguments)]
pub fn resolve_js_ts_imported_member_chain(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    language: Language,
    file: &ProjectFile,
    binding: &ImportBinding,
    chain: &JsTsImportedMemberChain<'_>,
    aliases: Option<&AliasResolver>,
    value_position: bool,
    budget: ReceiverAnalysisBudget,
) -> ReceiverAnalysisOutcome<JsTsResolvedImportedMember> {
    let (exported_name, remaining) = match binding.kind {
        ImportKind::Namespace | ImportKind::CommonJsRequire => {
            let Some((exported, remaining)) = chain.members.split_first() else {
                return ReceiverAnalysisOutcome::Unknown;
            };
            (exported.name.as_str(), remaining)
        }
        ImportKind::Named => {
            let Some(imported_name) = binding.imported_name.as_deref() else {
                return ReceiverAnalysisOutcome::Unknown;
            };
            (imported_name, chain.members.as_slice())
        }
        ImportKind::Default => ("default", chain.members.as_slice()),
        ImportKind::Glob => {
            return ReceiverAnalysisOutcome::Unsupported {
                reason: "glob_import_member_chain",
            };
        }
    };

    let resolved_files = match resolve_js_ts_binder_module(
        host.project(),
        file,
        &binding.module_specifier,
        language,
        aliases,
    ) {
        JsTsModuleResolution::Resolved(files) => files,
        JsTsModuleResolution::External => return ReceiverAnalysisOutcome::Unknown,
        JsTsModuleResolution::InventoryUnavailable => {
            host.record_read_gap(import_inventory_unavailable());
            return ReceiverAnalysisOutcome::Incomplete {
                candidates: Vec::new(),
            };
        }
        JsTsModuleResolution::Unanalyzed(target) => {
            host.record_read_gap(unanalyzed_import_target_gap(
                file,
                &binding.module_specifier,
                &target,
            ));
            return ReceiverAnalysisOutcome::Incomplete {
                candidates: Vec::new(),
            };
        }
        JsTsModuleResolution::Unresolved => {
            host.record_read_gap(unresolved_import_gap(file, &binding.module_specifier));
            return ReceiverAnalysisOutcome::Incomplete {
                candidates: Vec::new(),
            };
        }
    };
    if resolved_files.len() != 1 {
        return ReceiverAnalysisOutcome::Ambiguous(Vec::new());
    }
    let owners = match resolve_js_ts_module_binding_from_files(
        host,
        support,
        language,
        &resolved_files,
        exported_name,
        value_position,
    )
    .into_result(file, &binding.module_specifier)
    {
        Ok(owners) => owners,
        Err(gap) => {
            host.record_read_gap(gap);
            return ReceiverAnalysisOutcome::Incomplete {
                candidates: Vec::new(),
            };
        }
    };
    let mut outcome = ReceiverAnalysisOutcome::single_precise_or_ambiguous(owners, budget);
    for member in remaining {
        outcome = resolve_imported_member_step(support, outcome, member, value_position, budget);
    }

    let Some(endpoint) = chain.endpoint() else {
        return ReceiverAnalysisOutcome::Unknown;
    };
    match outcome {
        ReceiverAnalysisOutcome::Precise(declarations) => ReceiverAnalysisOutcome::Precise(
            declarations
                .into_iter()
                .map(|declaration| JsTsResolvedImportedMember {
                    declaration,
                    endpoint_range: endpoint.range,
                })
                .collect(),
        ),
        ReceiverAnalysisOutcome::Ambiguous(declarations) => ReceiverAnalysisOutcome::Ambiguous(
            declarations
                .into_iter()
                .map(|declaration| JsTsResolvedImportedMember {
                    declaration,
                    endpoint_range: endpoint.range,
                })
                .collect(),
        ),
        ReceiverAnalysisOutcome::Incomplete { candidates } => ReceiverAnalysisOutcome::Incomplete {
            candidates: candidates
                .into_iter()
                .map(|declaration| JsTsResolvedImportedMember {
                    declaration,
                    endpoint_range: endpoint.range,
                })
                .collect(),
        },
        ReceiverAnalysisOutcome::Unknown => ReceiverAnalysisOutcome::Unknown,
        ReceiverAnalysisOutcome::Unsupported { reason } => {
            ReceiverAnalysisOutcome::Unsupported { reason }
        }
        ReceiverAnalysisOutcome::Stopped { reason, cause } => {
            ReceiverAnalysisOutcome::Stopped { reason, cause }
        }
        ReceiverAnalysisOutcome::ExceededBudget { limit } => {
            ReceiverAnalysisOutcome::ExceededBudget { limit }
        }
    }
}

fn resolve_imported_member_step(
    support: &dyn BoundedDefinitionLookup,
    owners: ReceiverAnalysisOutcome<CodeUnit>,
    member: &ImportMemberChainOwner<'_>,
    value_position: bool,
    budget: ReceiverAnalysisBudget,
) -> ReceiverAnalysisOutcome<CodeUnit> {
    let (owners, inherited_ambiguity, inherited_incomplete) = match owners {
        ReceiverAnalysisOutcome::Precise(owners) => (owners, false, false),
        ReceiverAnalysisOutcome::Ambiguous(owners) => (owners, true, false),
        ReceiverAnalysisOutcome::Incomplete { candidates } => (candidates, false, true),
        ReceiverAnalysisOutcome::Unknown => return ReceiverAnalysisOutcome::Unknown,
        ReceiverAnalysisOutcome::Unsupported { reason } => {
            return ReceiverAnalysisOutcome::Unsupported { reason };
        }
        ReceiverAnalysisOutcome::Stopped { reason, cause } => {
            return ReceiverAnalysisOutcome::Stopped { reason, cause };
        }
        ReceiverAnalysisOutcome::ExceededBudget { limit } => {
            return ReceiverAnalysisOutcome::ExceededBudget { limit };
        }
    };
    let branches = owners.into_iter().map(|owner| {
        let members_named = |name: &str| {
            support
                .members_for_owner(&owner, name)
                .into_iter()
                .filter(|candidate| candidate.source() == owner.source())
                .filter(|candidate| candidate.fq().parent().as_ref() == Some(owner.fq()))
                .collect::<Vec<_>>()
        };
        let mut candidates = members_named(&member.name);
        if value_position && owner.is_class() {
            let static_candidates = members_named(&format!("{}$static", member.name));
            if !static_candidates.is_empty() {
                candidates = static_candidates;
            }
        }
        ReceiverAnalysisOutcome::single_precise_or_ambiguous(candidates, budget)
    });
    let merged = ReceiverAnalysisOutcome::merge_branch_outcomes(branches, budget);
    if inherited_incomplete {
        return match merged {
            ReceiverAnalysisOutcome::Precise(candidates)
            | ReceiverAnalysisOutcome::Ambiguous(candidates) => {
                ReceiverAnalysisOutcome::Incomplete { candidates }
            }
            ReceiverAnalysisOutcome::Unknown => ReceiverAnalysisOutcome::Incomplete {
                candidates: Vec::new(),
            },
            other => other,
        };
    }
    if inherited_ambiguity {
        match merged {
            ReceiverAnalysisOutcome::Precise(values)
            | ReceiverAnalysisOutcome::Ambiguous(values) => {
                ReceiverAnalysisOutcome::Ambiguous(values)
            }
            other => other,
        }
    } else {
        merged
    }
}

fn jsts_module_export_candidates(
    host: &dyn JsTsSource,
    support: &dyn BoundedDefinitionLookup,
    files: &[ProjectFile],
    exported_name: &str,
    value_position: bool,
) -> Vec<CodeUnit> {
    let Some(index) = host.complete_usage_index(None) else {
        return Vec::new();
    };

    let bindings = index.local_bindings_for_exported_name(files, exported_name);
    let mut candidates = Vec::new();
    for (file, local_name) in bindings {
        // An export names one exact local binding. Prefer its exact FQN before
        // the broad file-identifier index, which also returns same-terminal
        // class members such as `Store.getPreferences` for an exported
        // top-level `getPreferences` function.
        let mut file_candidates: Vec<_> = support
            .fqn(&local_name)
            .into_iter()
            .filter(|candidate| candidate.source() == &file)
            .collect();
        if file_candidates.is_empty() {
            file_candidates = support.file_identifier_in_files(&[file], &local_name);
        }
        candidates.extend(file_candidates);
    }

    if value_position {
        jsts_value_space_candidates(host, candidates)
    } else {
        jsts_type_space_candidates(host, candidates)
    }
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_core::path_normalization::NormalizePath;
    use std::path::PathBuf;

    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().normalize();
        (dir, root)
    }

    use super::parse_commonjs_require_import_infos_from_node;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    #[test]
    fn grammar_type_contexts_are_recognized() {
        for json in [
            tree_sitter_typescript::TYPESCRIPT_NODE_TYPES,
            tree_sitter_typescript::TSX_NODE_TYPES,
        ] {
            let nodes: serde_json::Value = serde_json::from_str(json).unwrap();
            let mut missing = Vec::new();
            for node in nodes.as_array().unwrap() {
                if node["named"] != true || node.get("subtypes").is_some() {
                    continue;
                }
                let kind = node["type"].as_str().unwrap();
                let fields = node
                    .get("fields")
                    .and_then(|v| v.as_object())
                    .into_iter()
                    .flat_map(|m| m.iter().map(|(name, slot)| (Some(name.as_str()), slot)));
                let slots = fields.chain(node.get("children").map(|slot| (None, slot)));
                for (field, slot) in slots {
                    let holds_type = slot["types"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|ty| matches!(ty["type"].as_str(), Some("type" | "primary_type")));
                    let recognized = match super::type_context_slots(kind) {
                        super::TypeSlots::None => false,
                        super::TypeSlots::All => true,
                        super::TypeSlots::Fields(fields) => {
                            field.is_some_and(|field| fields.contains(&field))
                        }
                    };
                    if holds_type && !recognized {
                        missing.push((kind, field));
                    }
                }
            }
            assert!(
                missing.is_empty(),
                "unrecognized type contexts: {missing:?}"
            );
        }
    }

    #[test]
    fn require_property_destructure_rejects_defaults_and_nested_patterns() {
        for (source, binder, expected) in [
            (
                "const { f: local } = require('m').pki;",
                "local",
                Some(("m", "pki", "f")),
            ),
            ("const { f = other } = require('m').pki;", "f", None),
            (
                "const { f: local = other } = require('m').pki;",
                "local",
                None,
            ),
            ("const { pki: { f } } = require('m');", "f", None),
            ("const { f } = require('m')[key];", "f", None),
        ] {
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_javascript::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let declarator = tree
                .root_node()
                .named_child(0)
                .unwrap()
                .named_child(0)
                .unwrap();
            let start = source.find(binder).unwrap();
            let actual = super::commonjs_require_property_destructure(
                declarator,
                source,
                start..start + binder.len(),
            );
            assert_eq!(
                actual
                    .as_ref()
                    .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str())),
                expected,
                "{source}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#20757: JS/TS edge resolution can silently miss scoped directory-link candidates")]
    fn certified_directory_link_candidate_is_absent_in_scoped_edge_resolver() {
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, FilesystemProject, Project, WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        use std::path::Path;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("real_dir")).unwrap();
        for name in ["helper.ts", "helper.js", "index.ts"] {
            std::fs::write(root.join("real_dir").join(name), "export function f() {}\n").unwrap();
        }
        std::fs::write(
            root.join("caller.ts"),
            "import { f } from './link_dir/helper'; f();\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("real_dir", root.join("link_dir")).unwrap();
        let project = FilesystemProject::new(&root).unwrap();
        let listing = project.all_files_with_omissions().unwrap();
        let row = listing
            .omissions()
            .iter()
            .find(|o| o.path == Path::new("link_dir"))
            .unwrap();
        assert_eq!(row.reason, WorkspaceFileOmissionReason::SymlinkToDirectory);
        assert!(row.directory_entries.is_some(), "{row:?}");
        let scoped = FileSetProject::new(&root, vec![std::path::PathBuf::from("caller.ts")])
            .with_omissions(listing.omissions().clone());
        let caller = ProjectFile::new(&root, "caller.ts");
        for (language, specifier, probe) in [
            (
                Language::TypeScript,
                "./link_dir/helper",
                "link_dir/helper.ts",
            ),
            (
                Language::JavaScript,
                "./link_dir/helper.js",
                "link_dir/helper.js",
            ),
            (Language::TypeScript, "./link_dir", "link_dir/index.ts"),
        ] {
            assert_eq!(
                project.lookup_literal(Path::new(probe)).1,
                WorkspacePathKind::File
            );
            assert_eq!(
                scoped.lookup_literal(Path::new(probe)).1,
                WorkspacePathKind::Refused
            );
            assert!(
                super::resolve_js_ts_module_specifier(&scoped, &caller, specifier, language, None)
                    .is_empty()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[hardwon(
        "#20874: scoped binder refuses exact asset targets behind certified directory symlinks"
    )]
    fn scoped_binder_refuses_exact_asset_behind_certified_directory_link() {
        use brokk_bifrost_core::analyzer::project::{FileSetProject, FilesystemProject, Project};
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        use std::path::{Path, PathBuf};
        use std::sync::Arc;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("data")).unwrap();
        std::fs::write(root.join("data/theme.css"), "body {}\n").unwrap();
        std::fs::write(root.join("caller.ts"), "import './link_dir/theme.css';\n").unwrap();
        std::os::unix::fs::symlink("data", root.join("link_dir")).unwrap();
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let listing = project.all_files_with_omissions().unwrap();
        assert!(
            listing
                .omissions()
                .iter()
                .any(|o| o.path == Path::new("link_dir") && o.directory_entries.is_some())
        );
        let scoped = FileSetProject::new(&root, vec![PathBuf::from("caller.ts")])
            .with_omissions(listing.omissions().clone())
            .with_project_build(Arc::clone(&project));
        let caller = ProjectFile::new(&root, "caller.ts");
        assert_eq!(
            project.lookup_literal(Path::new("link_dir/theme.css")).1,
            WorkspacePathKind::File
        );
        assert_eq!(
            scoped.lookup_literal(Path::new("link_dir/theme.css")).1,
            WorkspacePathKind::Refused
        );
        assert!(!scoped.admits_source_path(Path::new("link_dir/theme.css")));
        assert_eq!(
            scoped.lookup_literal(Path::new("link_dir")).1,
            WorkspacePathKind::Refused
        );
        assert_eq!(
            scoped.lookup_literal(Path::new("link_other/theme.css")).1,
            WorkspacePathKind::Absent
        );
        assert!(matches!(
            super::resolve_js_ts_binder_module(
                &scoped,
                &caller,
                "./link_dir/theme.css",
                Language::TypeScript,
                None
            ),
            super::JsTsModuleResolution::InventoryUnavailable
        ));
    }

    #[cfg(unix)]
    fn symlinked_extends_fixture() -> (
        tempfile::TempDir,
        std::sync::Arc<brokk_bifrost_core::analyzer::project::FilesystemProject>,
    ) {
        use brokk_bifrost_core::analyzer::project::FilesystemProject;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::create_dir(root.join("data")).unwrap();
        std::fs::write(
            root.join("src/main.ts"),
            "import { target } from '@alias/target'; target();\n",
        )
        .unwrap();
        std::fs::write(root.join("src/target.ts"), "export function target() {}\n").unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            r#"{"extends":"./link/base.json"}"#,
        )
        .unwrap();
        // baseUrl is relative to the extended file, so `..` selects the workspace.
        std::fs::write(
            root.join("data/base.json"),
            r#"{"compilerOptions":{"baseUrl":"..","paths":{"@alias/*":["./src/*"]}}}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink("data", root.join("link")).unwrap();
        let project = std::sync::Arc::new(FilesystemProject::new(root).unwrap());
        (tmp, project)
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#20900: a refused extended tsconfig cannot become an external import")]
    fn scoped_symlinked_extends_makes_alias_resolution_unavailable() {
        use brokk_bifrost_core::analyzer::project::{FileSetProject, Project};
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        use std::sync::Arc;
        let (tmp, live) = symlinked_extends_fixture();
        let listing = live.all_files_with_omissions().unwrap();
        assert!(
            listing
                .omissions()
                .iter()
                .any(|o| o.path == std::path::Path::new("link") && o.directory_entries.is_some())
        );
        let scoped = Arc::new(
            FileSetProject::new(
                tmp.path(),
                ["src/main.ts", "src/target.ts", "tsconfig.json"]
                    .into_iter()
                    .map(std::path::PathBuf::from),
            )
            .with_omissions(listing.omissions().clone())
            .with_project_build(live),
        );
        assert_eq!(
            scoped
                .lookup_literal(std::path::Path::new("link/base.json"))
                .1,
            WorkspacePathKind::Refused
        );
        let source = ProjectFile::new(tmp.path(), "src/main.ts");
        let aliases = crate::tsconfig::AliasResolver::new(scoped.clone());
        assert!(matches!(
            super::resolve_js_ts_binder_module(
                scoped.as_ref(),
                &source,
                "@alias/target",
                Language::TypeScript,
                Some(&aliases)
            ),
            super::JsTsModuleResolution::InventoryUnavailable
        ));
        assert!(
            super::try_resolve_js_ts_module_specifier(
                scoped.as_ref(),
                &source,
                "@alias/target",
                Language::TypeScript,
                Some(&aliases)
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    #[hardwon("#20900: live tsconfig extends follows a contained directory symlink")]
    fn live_symlinked_extends_resolves_alias_target() {
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        let (tmp, project) = symlinked_extends_fixture();
        let source = ProjectFile::new(tmp.path(), "src/main.ts");
        let target = ProjectFile::new(tmp.path(), "src/target.ts");
        let aliases = crate::tsconfig::AliasResolver::new(project.clone());
        assert_eq!(
            super::resolve_js_ts_binder_module(
                project.as_ref(),
                &source,
                "@alias/target",
                Language::TypeScript,
                Some(&aliases)
            ),
            super::JsTsModuleResolution::Resolved(vec![target])
        );
    }

    #[test]
    #[hardwon("#20900: refused extended configs retain local and package graph edges")]
    fn refused_extends_retains_best_effort_alias_and_package_edges() {
        use crate::tsconfig::{AliasResolver, JsTsReadAuthority};
        use brokk_bifrost_core::analyzer::project::{
            FileSetProject, FilesystemProject, Project, WorkspaceFileOmission,
            WorkspaceFileOmissionReason,
        };
        use brokk_bifrost_core::analyzer::project_reads::WorkspacePathKind;
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        use std::path::{Path, PathBuf};
        use std::sync::{Arc, Mutex};
        // FileSetProject does not classify ordinary NotSupplied rows as refused
        // probes, so this adapter supplies the denied read over the same file set.
        struct RefusedConfigProject(FileSetProject);
        impl Project for RefusedConfigProject {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn all_files_with_omissions(
                &self,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>
            {
                self.0.all_files_with_omissions()
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                if path == Path::new("missing/base.json") {
                    (None, WorkspacePathKind::Refused)
                } else {
                    self.0.lookup_literal(path)
                }
            }
            fn read_source_snapshot_limited(
                &self,
                file: &ProjectFile,
                max: usize,
            ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>
            {
                self.0.read_source_snapshot_limited(file, max)
            }
        }
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.ts"), "export {};\n").unwrap();
        std::fs::write(root.join("src/local.ts"), "export const local = 1;\n").unwrap();
        std::fs::write(root.join("src/package.ts"), "export const package = 1;\n").unwrap();
        std::fs::write(root.join("tsconfig.json"), r#"{"extends":"./missing/base.json","compilerOptions":{"paths":{"@local/*":["./src/*"]}}}"#).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"name":"workspace-pkg","main":"src/package.ts"}"#,
        )
        .unwrap();
        let live = Arc::new(FilesystemProject::new(root).unwrap());
        let scoped = Arc::new(RefusedConfigProject(
            FileSetProject::from_listing(
                root,
                [
                    "src/main.ts",
                    "src/local.ts",
                    "src/package.ts",
                    "tsconfig.json",
                    "package.json",
                ]
                .map(PathBuf::from),
                vec![WorkspaceFileOmission {
                    path: PathBuf::from("missing/base.json"),
                    reason: WorkspaceFileOmissionReason::NotSupplied,
                    link_target: None,
                    bounded: None,
                    directory_entries: None,
                }],
            )
            .with_project_build(live),
        ));
        assert_eq!(
            scoped.lookup_literal(Path::new("missing/base.json")).1,
            WorkspacePathKind::Refused
        );
        let records = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&records);
        let aliases = AliasResolver::new(scoped.clone()).with_configuration_read_recorder(
            Arc::new(move |authority, _| captured.lock().unwrap().push(authority)),
        );
        let source = ProjectFile::new(root, "src/main.ts");
        assert_eq!(
            aliases.candidate_bases(&source, "@local/local"),
            vec![PathBuf::from("src/local")]
        );
        for (specifier, target) in [
            ("@local/local", "src/local.ts"),
            ("workspace-pkg", "src/package.ts"),
        ] {
            records.lock().unwrap().clear();
            assert_eq!(
                super::resolve_js_ts_module_specifier(
                    scoped.as_ref(),
                    &source,
                    specifier,
                    Language::TypeScript,
                    Some(&aliases)
                ),
                vec![ProjectFile::new(root, target)]
            );
            let calls = records.lock().unwrap();
            assert!(
                calls.iter().any(|a| matches!(
                    a,
                    JsTsReadAuthority::ModulePathCandidates { answer: None, .. }
                )),
                "{calls:?}"
            );
            assert_eq!(
                calls
                    .iter()
                    .filter(|a| matches!(a, JsTsReadAuthority::IndeterminateModulePath))
                    .count(),
                1,
                "{calls:?}"
            );
            drop(calls);
            assert!(matches!(
                super::resolve_js_ts_binder_module(
                    scoped.as_ref(),
                    &source,
                    specifier,
                    Language::TypeScript,
                    Some(&aliases)
                ),
                super::JsTsModuleResolution::InventoryUnavailable
            ));
            assert!(
                super::try_resolve_js_ts_module_specifier(
                    scoped.as_ref(),
                    &source,
                    specifier,
                    Language::TypeScript,
                    Some(&aliases)
                )
                .is_err()
            );
        }
    }

    #[test]
    #[hardwon("#19473: refused and foreign import probes were recorded as absent")]
    fn file_set_probe_records_refused_and_foreign_kinds() {
        use crate::tsconfig::{AliasResolver, JsTsReadAuthority};
        use brokk_bifrost_core::analyzer::{
            Language, ProjectFile, project::Project, project_reads::WorkspacePathKind,
        };
        use std::{
            collections::BTreeSet,
            path::{Path, PathBuf},
            sync::{Arc, Mutex},
        };
        struct ProbeProject(PathBuf);
        impl Project for ProbeProject {
            fn root(&self) -> &Path {
                &self.0
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                BTreeSet::new()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(BTreeSet::new())
            }
            fn analyzable_files(&self, _: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.all_files()
            }
            fn file_by_rel_path(&self, _: &Path) -> Option<ProjectFile> {
                None
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                let kind = match path.to_str().unwrap() {
                    "pkg.ts" => WorkspacePathKind::Refused,
                    "foreign.mjs" => WorkspacePathKind::Directory,
                    _ => WorkspacePathKind::Absent,
                };
                (None, kind)
            }
        }
        let root = tempfile::tempdir().unwrap();
        let project = Arc::new(ProbeProject(root.path().to_path_buf()));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = calls.clone();
        let aliases = AliasResolver::new(project.clone()).with_configuration_read_recorder(
            Arc::new(move |authority, _| recorded.lock().unwrap().push(authority)),
        );
        let source = ProjectFile::new(root.path(), "app.ts");
        for specifier in ["./pkg", "./foreign.mjs"] {
            assert!(
                super::resolve_js_ts_module_specifier(
                    project.as_ref(),
                    &source,
                    specifier,
                    Language::TypeScript,
                    Some(&aliases)
                )
                .is_empty()
            );
        }
        let calls = calls.lock().unwrap();
        for (path, expected) in [
            ("pkg.ts", WorkspacePathKind::Refused),
            ("foreign.mjs", WorkspacePathKind::Directory),
        ] {
            assert!(calls.iter().any(|a| matches!(a, JsTsReadAuthority::ModulePathObservation { file, kind, .. } if file.rel_path() == Path::new(path) && *kind == expected)), "{calls:?}");
            assert!(!calls.iter().any(|a| matches!(a, JsTsReadAuthority::UnresolvedModulePaths { paths, .. } if paths.iter().any(|file| file.rel_path() == Path::new(path)))), "{calls:?}");
        }
    }

    #[test]
    fn unavailable_later_package_probe_is_preserved() {
        use brokk_bifrost_core::analyzer::{
            Language, ProjectFile,
            project::{FilesystemProject, Project},
            project_reads::WorkspacePathKind,
        };
        use std::{collections::BTreeSet, path::Path, sync::Arc};
        struct Refused(FilesystemProject, WorkspacePathKind);
        impl Project for Refused {
            fn root(&self) -> &Path {
                self.0.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.0.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.0.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.0.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                if path == Path::new("fallback.ts") {
                    (None, self.1)
                } else {
                    self.0.lookup_literal(path)
                }
            }
            fn read_source_snapshot_limited(
                &self,
                file: &ProjectFile,
                max: usize,
            ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>
            {
                self.0.read_source_snapshot_limited(file, max)
            }
        }
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("package.json"),
            r##"{"name":"p","exports":{".":["./asset.vue","./fallback.ts"]}}"##,
        )
        .unwrap();
        std::fs::write(root.path().join("asset.vue"), "asset").unwrap();
        for kind in [WorkspacePathKind::Refused, WorkspacePathKind::Indeterminate] {
            let project = Arc::new(Refused(FilesystemProject::new(root.path()).unwrap(), kind));
            let aliases = crate::tsconfig::AliasResolver::new(project.clone());
            let source = ProjectFile::new(root.path(), "app.ts");
            let super::JsTsModuleResolution::Unanalyzed(target) =
                super::resolve_js_ts_binder_module(
                    project.as_ref(),
                    &source,
                    "p",
                    Language::TypeScript,
                    Some(&aliases),
                )
            else {
                panic!("expected unanalysed target");
            };
            assert_eq!(target.target.rel_path(), Path::new("asset.vue"));
            assert!(target.indeterminate_later_probe);
            assert!(target.competing_source.is_none());
            assert!(
                super::try_resolve_js_ts_module_specifier(
                    project.as_ref(),
                    &source,
                    "p",
                    Language::TypeScript,
                    Some(&aliases)
                )
                .is_err()
            );
            assert!(matches!(super::unanalyzed_import_target_gap(&source, "p", &target), brokk_bifrost_core::analyzer::query_read_incomplete::QueryReadIncomplete::SemanticEvidenceUnavailable(_)));
        }
    }

    #[test]
    #[hardwon("#18300: indeterminate import probes were mistaken for absence")]
    fn indeterminate_candidate_stops_before_later_fallback() {
        use brokk_bifrost_core::analyzer::{
            Language, ProjectFile, project::Project, project_reads::WorkspacePathKind,
        };
        use std::{
            collections::BTreeSet,
            path::{Path, PathBuf},
            sync::Mutex,
        };
        struct ProbeProject {
            root: PathBuf,
            visited: Mutex<Vec<PathBuf>>,
        }
        impl Project for ProbeProject {
            fn root(&self) -> &Path {
                &self.root
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                BTreeSet::new()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                Ok(BTreeSet::new())
            }
            fn analyzable_files(&self, _: Language) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.all_files()
            }
            fn file_by_rel_path(&self, _: &Path) -> Option<ProjectFile> {
                None
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.visited.lock().unwrap().push(path.to_path_buf());
                if path == Path::new("first.ts") {
                    (None, WorkspacePathKind::Indeterminate)
                } else {
                    (
                        Some(ProjectFile::new(&self.root, path)),
                        WorkspacePathKind::File,
                    )
                }
            }
        }
        let root = tempfile::tempdir().unwrap();
        let project = ProbeProject {
            root: root.path().to_path_buf(),
            visited: Mutex::new(Vec::new()),
        };
        let mut out = Vec::new();
        assert!(
            super::collect_candidate_paths(
                &project,
                &project.root,
                Path::new("first"),
                Language::TypeScript,
                Language::TypeScript.extensions(),
                &mut out
            )
            .is_err()
        );
        assert!(out.is_empty());
        assert_eq!(
            *project.visited.lock().unwrap(),
            vec![PathBuf::from("first.ts")]
        );
    }

    #[test]
    #[hardwon("#21621: a regular-file ancestor must allow a later wildcard target")]
    fn wildcard_alias_skips_blocking_regular_file() {
        use crate::tsconfig::AliasResolver;
        use brokk_bifrost_core::analyzer::{Language, ProjectFile, project::FilesystemProject};
        use std::sync::Arc;
        let (_dir, root) = canonical_tempdir();
        std::fs::create_dir_all(root.join("src/sub")).unwrap();
        for (path, text) in [
            ("app.ts", "import '@/x';"),
            ("blocked", "file"),
            ("src/x.ts", "export const x=1;"),
            ("src/sub/y.ts", "export const y=1;"),
            (
                "tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@/*":["blocked/*","src/*"]}}}"#,
            ),
        ] {
            std::fs::write(root.join(path), text).unwrap();
        }
        let project = Arc::new(FilesystemProject::new(&root).unwrap());
        let aliases = AliasResolver::new(project.clone());
        for (specifier, expected) in [("@/x", "src/x.ts"), ("@/sub/y", "src/sub/y.ts")] {
            let answer = super::resolve_js_ts_binder_module(
                project.as_ref(),
                &ProjectFile::new(&root, "app.ts"),
                specifier,
                Language::TypeScript,
                Some(&aliases),
            );
            assert!(
                matches!(answer, super::JsTsModuleResolution::Resolved(files) if files.contains(&ProjectFile::new(&root, expected))),
                "{specifier}"
            );
        }
        #[cfg(unix)]
        {
            let (_external_dir, external) = canonical_tempdir();
            std::fs::write(external.join("x.ts"), "export const z=1;").unwrap();
            std::fs::remove_file(root.join("blocked")).unwrap();
            std::os::unix::fs::symlink(&external, root.join("blocked")).unwrap();
            let project = Arc::new(FilesystemProject::new(&root).unwrap());
            let aliases = AliasResolver::new(project.clone());
            assert_eq!(
                super::resolve_js_ts_binder_module(
                    project.as_ref(),
                    &ProjectFile::new(&root, "app.ts"),
                    "@/x",
                    Language::TypeScript,
                    Some(&aliases)
                ),
                super::JsTsModuleResolution::InventoryUnavailable
            );
        }
    }

    #[test]
    #[hardwon("#18300: an earlier component alias and later source have conflicting resolutions")]
    fn alias_component_before_source_is_incomplete_with_both_targets() {
        use crate::tsconfig::AliasResolver;
        use brokk_bifrost_core::analyzer::{Language, ProjectFile, project::FilesystemProject};
        use std::sync::Arc;
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("tsconfig.json"),
            r#"{"compilerOptions":{"paths":{"@widget":["./Widget.vue","./widget.ts"]}}}"#,
        )
        .unwrap();
        std::fs::write(root.path().join("Widget.vue"), "<template />").unwrap();
        std::fs::write(root.path().join("widget.ts"), "export const x = 1;").unwrap();
        let project = Arc::new(FilesystemProject::new(root.path()).unwrap());
        let aliases = AliasResolver::new(project.clone());
        let source = ProjectFile::new(root.path(), "app.ts");
        let super::JsTsModuleResolution::Unanalyzed(target) = super::resolve_js_ts_binder_module(
            project.as_ref(),
            &source,
            "@widget",
            Language::TypeScript,
            Some(&aliases),
        ) else {
            panic!("expected conflicting targets");
        };
        let diagnostic = format!(
            "{:?}",
            super::unanalyzed_import_target_gap(&source, "@widget", &target)
        );
        assert!(
            diagnostic.contains("Widget.vue") && diagnostic.contains("widget.ts"),
            "{diagnostic}"
        );
    }

    #[test]
    #[hardwon("#18300: indeterminate exact asset probes fell through to a later alias")]
    fn indeterminate_exact_asset_stops_relative_and_alias_without_absence_receipts() {
        use super::{JsTsModuleResolution, resolve_js_ts_binder_module};
        use crate::tsconfig::{AliasResolver, JsTsReadAuthority};
        use brokk_bifrost_core::analyzer::{
            Language, ProjectFile,
            project::{FilesystemProject, Project},
            project_reads::WorkspacePathKind,
        };
        use std::{
            collections::BTreeSet,
            path::Path,
            sync::{Arc, Mutex},
        };
        struct ProbeProject {
            inner: FilesystemProject,
            exact: std::path::PathBuf,
            seen: Mutex<Vec<std::path::PathBuf>>,
        }
        impl Project for ProbeProject {
            fn root(&self) -> &Path {
                self.inner.root()
            }
            fn analyzer_languages(&self) -> BTreeSet<Language> {
                self.inner.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.all_files()
            }
            fn analyzable_files(
                &self,
                language: Language,
            ) -> std::io::Result<BTreeSet<ProjectFile>> {
                self.inner.analyzable_files(language)
            }
            fn file_by_rel_path(&self, path: &Path) -> Option<ProjectFile> {
                self.inner.file_by_rel_path(path)
            }
            fn lookup_literal(&self, path: &Path) -> (Option<ProjectFile>, WorkspacePathKind) {
                self.seen.lock().unwrap().push(path.to_path_buf());
                self.inner.lookup_literal(path)
            }
            fn observe_rel_path(
                &self,
                path: &Path,
            ) -> brokk_bifrost_core::analyzer::project_reads::PathObservation {
                self.seen.lock().unwrap().push(path.to_path_buf());
                let mut observation = self.inner.observe_rel_path(path);
                if path == self.exact {
                    observation.kind = WorkspacePathKind::Indeterminate;
                }
                observation
            }
            fn read_source_snapshot_limited(
                &self,
                file: &ProjectFile,
                max: usize,
            ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>
            {
                self.inner.read_source_snapshot_limited(file, max)
            }
        }
        for (specifier, exact) in [
            ("./Widget.vue", "Widget.vue"),
            ("@widget", "first/Widget.vue"),
        ] {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("tsconfig.json"), r#"{"compilerOptions":{"paths":{"@widget":["first/Widget.vue","fallback/widget.ts"]}}}"#).unwrap();
            std::fs::create_dir_all(root.path().join("fallback")).unwrap();
            std::fs::write(
                root.path().join("fallback/widget.ts"),
                "export const x = 1;",
            )
            .unwrap();
            let project = Arc::new(ProbeProject {
                inner: FilesystemProject::new(root.path()).unwrap(),
                exact: exact.into(),
                seen: Mutex::new(Vec::new()),
            });
            let calls = Arc::new(Mutex::new(Vec::new()));
            let recorded = calls.clone();
            let aliases = AliasResolver::new(project.clone()).with_configuration_read_recorder(
                Arc::new(move |authority, _| recorded.lock().unwrap().push(authority)),
            );
            let source = ProjectFile::new(root.path(), "app.ts");
            assert!(matches!(
                resolve_js_ts_binder_module(
                    project.as_ref(),
                    &source,
                    specifier,
                    Language::TypeScript,
                    Some(&aliases)
                ),
                JsTsModuleResolution::InventoryUnavailable
            ));
            let calls = calls.lock().unwrap();
            assert!(
                calls
                    .iter()
                    .any(|x| matches!(x, JsTsReadAuthority::ModulePathObservation { file, kind: WorkspacePathKind::Indeterminate, .. } if file.rel_path() == Path::new(exact))),
                "{calls:?}"
            );
            assert!(
                calls.iter().any(|x| matches!(x, JsTsReadAuthority::UnresolvedModulePaths { paths, .. } if !paths.is_empty())),
                "{calls:?}"
            );
            assert!(!calls.iter().any(|x| matches!(x, JsTsReadAuthority::UnresolvedModulePaths { paths, .. } if paths.iter().any(|file| file.rel_path() == Path::new(exact)))), "{calls:?}");
            assert!(
                !project
                    .seen
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|x| x == Path::new("fallback/widget.ts"))
            );
        }
    }

    #[test]
    fn module_identity_boundaries() {
        for (specifier, expected) in [
            ("q", Some(("q", None))),
            ("@scope/q", Some(("@scope/q", None))),
            ("node:fs/promises", Some(("fs", Some("promises")))),
            ("./q", None),
            ("../q", None),
            ("/absolute/q", None),
            ("", None),
        ] {
            assert_eq!(
                super::js_ts_module_identity(specifier).map(|i| (i.package, i.subpath)),
                expected,
                "{specifier}"
            );
        }
    }

    #[test]
    fn typescript_runtime_extension_precedence() {
        use brokk_bifrost_core::analyzer::{Language, ProjectFile};
        let root = tempfile::tempdir().unwrap();
        for name in ["m.ts", "m.js", "m.js.ts", "fallback.js.ts"] {
            std::fs::write(root.path().join(name), "export const value=1;").unwrap();
        }
        let file = ProjectFile::new(root.path(), "caller.ts");
        let project =
            brokk_bifrost_core::analyzer::project::FilesystemProject::new(root.path()).unwrap();
        assert_eq!(
            super::resolve_js_ts_module_specifier(
                &project,
                &file,
                "./m.js",
                Language::TypeScript,
                None
            ),
            vec![ProjectFile::new(root.path(), "m.ts")]
        );
        assert!(
            super::resolve_js_ts_module_specifier(
                &project,
                &file,
                "./fallback.js",
                Language::TypeScript,
                None
            )
            .is_empty()
        );
    }

    #[test]
    #[hardwon(
        "4ed755aac3c5: quicksilver round 7 on brokk-bifrost-js-ts: shorthand CommonJS defaults lost binders"
    )]
    fn commonjs_default_patterns_use_the_bound_name() {
        let source =
            "const {readFile=fallback, writeFile:save=other, stat:inspect=()=>0}=require('fs');";
        for language in [
            tree_sitter_javascript::LANGUAGE.into(),
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        ] {
            let mut parser = Parser::new();
            parser.set_language(&language).unwrap();
            let tree = parser.parse(source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let declaration = tree.root_node().named_child(0).unwrap();
            let bindings = super::parse_commonjs_require_bindings_from_node(declaration, source);
            let names: Vec<_> = bindings
                .iter()
                .map(|b| (b.imported_name.as_str(), b.local_name.as_str()))
                .collect();
            assert_eq!(
                names,
                [
                    ("readFile", "readFile"),
                    ("writeFile", "save"),
                    ("stat", "inspect")
                ]
            );
        }
    }

    #[test]
    #[hardwon("#2587: CommonJS import paths had to come from the AST literal")]
    fn parses_typescript_commonjs_import_path_from_the_ast_literal() {
        let source = "const { makeThing } = require('./other');";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        let declaration = root
            .named_children(&mut root.walk())
            .find(|child| child.kind() == "lexical_declaration")
            .unwrap();
        let imports = parse_commonjs_require_import_infos_from_node(declaration, source);

        assert_eq!(1, imports.len());
        assert_eq!(
            Some(&vec!["./other".to_string()]),
            imports[0].path.as_ref().map(|path| &path.segments)
        );
    }

    #[test]
    fn splits_bare_specifiers_into_their_npm_package_and_subpath() {
        use super::npm_package_of_module_specifier as split;

        assert_eq!(Some(("left-pad", None)), split("left-pad"));
        assert_eq!(Some(("left-pad", Some("dist"))), split("left-pad/dist"));
        assert_eq!(
            Some(("left-pad", Some("dist/index"))),
            split("left-pad/dist/index")
        );
        assert_eq!(Some(("@scope/pkg", None)), split("@scope/pkg"));
        assert_eq!(Some(("@scope/pkg", Some("deep"))), split("@scope/pkg/deep"));
        assert_eq!(
            Some(("@scope/pkg", Some("deep/deeper"))),
            split("@scope/pkg/deep/deeper")
        );
        // A trailing slash names the package itself, not an empty subpath.
        assert_eq!(Some(("left-pad", None)), split("left-pad/"));
    }

    #[test]
    #[hardwon(
        "#3464: zero-configuration semantic-pack activation could not identify the JavaScript and TypeScript standard-library pack"
    )]
    fn names_node_builtins_and_nothing_an_npm_package_or_file_could_be() {
        use super::node_builtin_module;

        assert_eq!(Some("fs"), node_builtin_module("fs"));
        assert_eq!(Some("fs"), node_builtin_module("node:fs"));
        assert_eq!(Some("fs/promises"), node_builtin_module("node:fs/promises"));
        // `node:test` is a builtin, while bare `test` is an npm package.
        assert_eq!(Some("test"), node_builtin_module("node:test"));
        assert_eq!(None, node_builtin_module("test"));
        // A builtin root with a subpath Node does not provide names nothing.
        assert_eq!(None, node_builtin_module("fs/extra"));
        assert_eq!(None, node_builtin_module("left-pad"));
        assert_eq!(None, node_builtin_module("./fs"));
    }
}
