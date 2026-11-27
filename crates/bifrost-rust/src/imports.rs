use brokk_bifrost_core::analyzer::CodeUnitIndex;
use brokk_bifrost_core::analyzer::common::node_span;
use brokk_bifrost_core::analyzer::model::{
    ImportInfo, StructuredImportPath, StructuredImportPathKind, StructuredImportScope,
};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::rust_facts::{
    RustExternMacroUseScope, RustImportSourceOccurrences,
};
use brokk_bifrost_core::analyzer::semantic_diagnostics::contains_node as node_contains;
use brokk_bifrost_core::analyzer::source_facts::SourceImportId;
use brokk_bifrost_core::analyzer::structural::adapter_helpers::first_named_child;
use brokk_bifrost_core::analyzer::structural::facts::Span;
use brokk_bifrost_core::analyzer::symbol_path::parse_symbol_path;
use brokk_bifrost_core::analyzer::{CodeUnit, Language, ProjectFile};
use brokk_bifrost_core::hash::HashSet;
use std::borrow::Cow;
use tree_sitter::Node;

use crate::declarations::rust_node_text;
use crate::graph_support::{ReferenceContextResult, RustSource, resolve_module_package};
use crate::lexical_scope::{RustCfgCondition, rust_cfg_condition};
use crate::syntax::{outer_attributes, rust_attribute_path_is, unwrap_attributes};

/// Re-exported from core, where the persisted Rust usage facts that carry it
/// live. It stays spelled `crate::imports::RustVisibility` for every Rust
/// caller, because visibility arithmetic is this module's subject.
pub use brokk_bifrost_core::analyzer::rust_facts::RustVisibility;

/// The semantic binding introduced by one Rust import leaf.
///
/// Rust's `use path as _` deliberately imports the target without introducing
/// a referenceable local name. That is distinct from a glob, which imports the
/// target module's public names into the importing scope. The distinction is
/// kept here, beside the parser-owned [`ImportInfo`] projection, so consumers
/// do not infer it from rendered snippets or use `_` as a sentinel name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustImportBindingName<'a> {
    Named(Cow<'a, str>),
    Unnamed,
    Glob,
}

impl<'a> RustImportBindingName<'a> {
    pub fn named(&self) -> Option<&str> {
        match self {
            Self::Named(name) => Some(name.as_ref()),
            Self::Unnamed | Self::Glob => None,
        }
    }

    pub fn is_glob(&self) -> bool {
        matches!(self, Self::Glob)
    }
}

/// Classify the local binding represented by parser-derived import fields.
///
/// `ImportInfo::local_name` already implements the parser field precedence
/// (`alias`, `identifier`, then the structured path tail). Reusing that
/// projection keeps all Rust import consumers on the same structured source of
/// truth while giving underscore imports their semantic no-name state.
pub fn rust_import_binding_name<'a>(import: &'a ImportInfo) -> RustImportBindingName<'a> {
    if import.is_wildcard {
        return RustImportBindingName::Glob;
    }
    if import.alias.as_deref() == Some("_") {
        return RustImportBindingName::Unnamed;
    }
    let name = import
        .local_name()
        .expect("non-glob Rust import must have a parser-derived local name");
    RustImportBindingName::Named(Cow::Borrowed(
        brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name),
    ))
}

/// Compare a projected import binder with a spelling read from Rust source.
pub fn rust_binding_name_matches(binding: &str, written: &str) -> bool {
    use brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix;
    strip_raw_identifier_prefix(binding) == strip_raw_identifier_prefix(written)
}

#[derive(Debug, Clone)]
pub struct RustImportInfo {
    pub info: ImportInfo,
    pub visibility: RustVisibility,
    /// Whether an `extern crate` declaration carries an unconditional blanket
    /// `#[macro_use]` attribute and imports the dependency's exported macros.
    pub is_macro_use: bool,
    /// Possible `#[macro_use]` scope for an `extern crate` declaration,
    /// including selective lists and attributes reachable through
    /// `#[cfg_attr(..)]` (#14875). Always [`RustExternMacroUseScope::None`]
    /// for non-`extern crate` imports.
    pub macro_use_scope: RustExternMacroUseScope,
    /// The exact token naming the imported entity before any `as` alias.
    /// Wildcard imports have no single target token.
    pub target_span: Option<Span>,
    /// The leaf is `self` in a grouped import (`use a::m::{self}`). It names
    /// the module the prefix reaches and binds only the type namespace: a
    /// value or macro spelled like the module's last segment is not imported
    /// (Rust Reference, "Use declarations", `self` imports). Its target token
    /// is the `self` keyword itself.
    pub module_self: bool,
}

/// Exact primary-tree syntax handles used to attach canonical source ids.
/// These handles are transient and never leave the live parse tree.
#[derive(Clone)]
pub(crate) struct RustImportSourceNodes<'tree> {
    pub(crate) declaration: Node<'tree>,
    pub(crate) target: Option<Node<'tree>>,
    pub(crate) alias: Option<Node<'tree>>,
    pub(crate) lexical_scopes: Vec<Node<'tree>>,
    pub(crate) owner_scope: Option<Node<'tree>>,
    pub(crate) local_scope: Option<Node<'tree>>,
}

impl RustImportInfo {
    /// The parser-owned path for this Rust import. Every projected Rust
    /// import carries one; keeping the accessor checked prevents consumers
    /// from silently falling back to the display snippet.
    pub fn path(&self) -> &[String] {
        self.info
            .path
            .as_ref()
            .expect("Rust import projection must carry a structured path")
            .segments
            .as_slice()
    }

    /// Whether this event is an `extern crate` declaration. The distinction
    /// is part of the structured path kind, not a second Rust-only flag.
    pub fn is_extern_crate(&self) -> bool {
        self.info
            .path
            .as_ref()
            .expect("Rust import projection must carry a structured path")
            .kind
            == Some(StructuredImportPathKind::ExternCrate)
    }

    pub fn binding_name(&self) -> RustImportBindingName<'_> {
        rust_import_binding_name(&self.info)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustImportOwner {
    Module {
        module: String,
        start: usize,
        end: usize,
    },
    LocalOnly {
        module: String,
        module_start: usize,
        module_end: usize,
        start: usize,
        end: usize,
    },
}

impl RustImportOwner {
    pub(crate) fn module(&self) -> &str {
        match self {
            Self::Module { module, .. } | Self::LocalOnly { module, .. } => module,
        }
    }

    /// Whether a path-based import so owned is in scope at `byte`, given the
    /// extent of the module holding `byte` (`rust_module_extent_at`). A module
    /// import is visible throughout its own module's body, including nested
    /// blocks, but a child or sibling module does not inherit it. A block
    /// import is also limited to its block.
    pub fn visible_at(&self, module_extent: (usize, usize), byte: usize) -> bool {
        match self {
            Self::Module { start, end, .. } => crate::lexical_scope::use_statement_visible_at(
                byte,
                Some(module_extent),
                Some((*start, *end)),
                None,
            ),
            Self::LocalOnly {
                module_start,
                module_end,
                start,
                end,
                ..
            } => crate::lexical_scope::use_statement_visible_at(
                byte,
                Some(module_extent),
                Some((*module_start, *module_end)),
                Some((*start, *end)),
            ),
        }
    }
}

/// The extent `rust_import_owner` assigns to the module that directly holds
/// `byte`: the body of the innermost enclosing named `mod` item, or the whole
/// source for the file root. Iterative descent; no recursion.
pub fn rust_module_extent_at(root: Node<'_>, source: &str, byte: usize) -> (usize, usize) {
    let mut extent = (0, source.len());
    let mut current = root;
    'descend: loop {
        let mut cursor = current.walk();
        for child in current.named_children(&mut cursor) {
            if child.start_byte() <= byte && byte < child.end_byte() {
                if child.kind() == "mod_item"
                    && child
                        .child_by_field_name("name")
                        .and_then(|name| simple_segment(name, source))
                        .is_some()
                {
                    let body = child.child_by_field_name("body").unwrap_or(child);
                    extent = (body.start_byte(), body.end_byte());
                }
                current = child;
                continue 'descend;
            }
        }
        return extent;
    }
}

#[derive(Clone)]
pub(crate) struct RustImportOwnerProjection<'tree> {
    pub(crate) owner_scope: Option<Node<'tree>>,
    local_scope: Option<Node<'tree>>,
    pub(crate) owner: RustImportOwner,
}

#[derive(Debug, Clone)]
pub struct RustProjectedImport {
    pub import: RustImportInfo,
    pub owner: RustImportOwner,
    pub cfg_condition: RustCfgCondition,
    /// The coordinated producer's per-leaf identity. Standalone legacy
    /// projection helpers leave this unset because they have no source arena.
    pub source_import_id: Option<SourceImportId>,
    /// Set only after a primary coordinated event interns the exact syntax
    /// handles through its shared source collector.
    pub source_occurrences: Option<RustImportSourceOccurrences>,
}

pub(crate) fn rust_import_projection_with_source_nodes<'tree>(
    root: Node<'tree>,
    source: &str,
    base_module: &str,
) -> Vec<(RustProjectedImport, RustImportSourceNodes<'tree>)> {
    let mut projected = Vec::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        let declaration = unwrap_attributes(node);
        if declaration.kind() == "extern_crate_declaration" {
            if let Some((import, source_nodes)) =
                rust_external_crate_import(node, source, base_module)
            {
                projected.push((import, source_nodes));
            }
            continue;
        }
        if declaration.kind() == "use_declaration" {
            let owner = rust_import_owner(declaration, source, base_module);
            let cfg_condition = rust_cfg_condition(node, source);
            projected.extend(
                rust_imports_with_visibility_from_use_declaration_with_sources(declaration, source)
                    .into_iter()
                    .map(|leaf| {
                        let source_nodes = RustImportSourceNodes {
                            declaration: node,
                            target: leaf.target,
                            alias: leaf.alias,
                            lexical_scopes: leaf.lexical_scopes,
                            owner_scope: owner.owner_scope,
                            local_scope: owner.local_scope,
                        };
                        (
                            RustProjectedImport {
                                import: leaf.import,
                                owner: owner.owner.clone(),
                                cfg_condition: cfg_condition.clone(),
                                source_import_id: None,
                                source_occurrences: None,
                            },
                            source_nodes,
                        )
                    }),
            );
            continue;
        }
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        pending.extend(children.into_iter().rev());
    }
    projected
}

pub fn rust_import_projection<'tree>(
    root: Node<'tree>,
    source: &str,
    base_module: &str,
) -> Vec<RustProjectedImport> {
    rust_import_projection_with_source_nodes(root, source, base_module)
        .into_iter()
        .map(|(projected, _)| projected)
        .collect()
}

fn rust_external_crate_import<'tree>(
    node: Node<'tree>,
    source: &str,
    base_module: &str,
) -> Option<(RustProjectedImport, RustImportSourceNodes<'tree>)> {
    let declaration = unwrap_attributes(node);
    let name_node = declaration.child_by_field_name("name")?;
    let name = rust_node_text(name_node, source).trim();
    if name.is_empty() {
        return None;
    }
    let alias_node = declaration.child_by_field_name("alias");
    let alias = alias_node
        .map(|node| rust_node_text(node, source).trim().to_string())
        .filter(|alias| !alias.is_empty());
    let binder_node = alias_node.unwrap_or(name_node);
    let (is_macro_use, macro_use_scope) = rust_extern_crate_macro_use(node, source);
    let import = RustImportInfo {
        info: ImportInfo {
            raw_snippet: rust_node_text(declaration, source).to_string(),
            is_wildcard: false,
            is_global: false,
            identifier: Some(name.to_string()),
            alias,
            path: Some(StructuredImportPath {
                segments: vec![name.to_string()],
                kind: Some(StructuredImportPathKind::ExternCrate),
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
                declaration_start_byte: declaration.start_byte(),
            }),
            binder_span: Some(node_span(binder_node)),
        },
        visibility: rust_item_visibility(declaration, source),
        is_macro_use,
        macro_use_scope,
        target_span: Some(node_span(name_node)),
        module_self: false,
    };
    let owner = rust_import_owner(declaration, source, base_module);
    let source_nodes = RustImportSourceNodes {
        declaration,
        target: Some(name_node),
        alias: alias_node,
        lexical_scopes: Vec::new(),
        owner_scope: owner.owner_scope,
        local_scope: owner.local_scope,
    };
    Some((
        RustProjectedImport {
            import,
            owner: owner.owner,
            cfg_condition: rust_cfg_condition(node, source),
            source_import_id: None,
            source_occurrences: None,
        },
        source_nodes,
    ))
}

/// Classify every `#[macro_use]` form on an `extern crate` declaration using
/// only tree-sitter AST structure (#14875).
///
/// Returns `(unconditional_blanket, possible_scope)`:
/// - `unconditional_blanket`: `true` iff a direct (non-`cfg_attr`),
///   argument-free, value-free `#[macro_use]` attribute is attached.
/// - `possible_scope`:
///   - [`RustExternMacroUseScope::None`] when every outer attribute (including
///     any recursively expanded `#[cfg_attr(..)]`) is a known inert built-in or
///     tool attribute (or `#[macro_use()]` with an empty list).
///   - [`RustExternMacroUseScope::Selective`] with the sorted, deduplicated
///     union of macro names (raw-identifier prefix stripped) across all direct
///     and `cfg_attr`-reachable `#[macro_use(name, ...)]` attributes.
///   - [`RustExternMacroUseScope::All`] when an argument-free `#[macro_use]` is
///     attached directly or via `#[cfg_attr(..)]`, or fail-closed whenever any
///     `macro_use`, `cfg_attr`, or non-inert/unknown outer attribute cannot be
///     bounded.
pub(crate) fn rust_extern_crate_macro_use(
    node: Node<'_>,
    source: &str,
) -> (bool, RustExternMacroUseScope) {
    let direct_unconditional_blanket = outer_attributes(node).any(|attribute_item| {
        if attribute_item.kind() != "attribute_item" {
            return false;
        }
        let Some(attribute) = attribute_item.named_child(0) else {
            return false;
        };
        let Some(path) = attribute.named_child(0) else {
            return false;
        };
        rust_attribute_path_is(path, source, "macro_use")
            && attribute.child_by_field_name("arguments").is_none()
            && attribute.child_by_field_name("value").is_none()
    });

    let Some(attributes) = crate::resolution::rust_item_effective_attributes(node, source) else {
        // Malformed outer attribute or `cfg_attr`: fail closed to `All`.
        return (direct_unconditional_blanket, RustExternMacroUseScope::All);
    };

    let mut unconditional_blanket = direct_unconditional_blanket;
    let mut possible_all = false;
    let mut selective_names = std::collections::BTreeSet::new();

    for attribute in attributes {
        let single_name = match attribute.path.as_slice() {
            [segment] if segment.kind() == "identifier" => {
                Some(rust_node_text(*segment, source).trim())
            }
            _ => None,
        };
        match single_name {
            Some("macro_use") => {
                if attribute.has_value {
                    possible_all = true;
                } else if let Some(arguments) = attribute.arguments {
                    let Some(groups) = crate::resolution::rust_attribute_argument_groups(arguments)
                    else {
                        possible_all = true;
                        continue;
                    };
                    for group in groups {
                        match group.as_slice() {
                            [token] if crate::syntax::rust_identifier_kind_like(token.kind()) => {
                                let raw = rust_node_text(*token, source).trim();
                                let normalized =
                                    brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(raw);
                                if normalized.is_empty() || normalized == "_" {
                                    possible_all = true;
                                } else {
                                    selective_names.insert(normalized.to_owned());
                                }
                            }
                            _ => {
                                possible_all = true;
                            }
                        }
                    }
                } else {
                    possible_all = true;
                    if !attribute.from_cfg_attr {
                        unconditional_blanket = true;
                    }
                }
            }
            Some("cfg" | "no_link") => {}
            Some(name) if crate::resolution::RUST_INERT_BUILTIN_ATTRIBUTES.contains(&name) => {}
            _ if crate::resolution::rust_tool_attribute_path(&attribute.path, source) => {}
            _ => {
                // Unknown, qualified (e.g. `core::prelude::v1::macro_use`), or
                // procedural-macro attribute: fail closed to `All`.
                possible_all = true;
            }
        }
    }

    let scope = if possible_all {
        RustExternMacroUseScope::All
    } else if selective_names.is_empty() {
        RustExternMacroUseScope::None
    } else {
        RustExternMacroUseScope::Selective(selective_names.into_iter().collect())
    };
    (unconditional_blanket, scope)
}

/// Whether an item carries a preceding outer attribute with the exact path.
///
/// Tree-sitter-rust represents outer attributes as preceding siblings rather
/// than children of the item. Walking the contiguous attribute run preserves
/// that structure without interpreting the item's rendered source text.
pub(crate) fn rust_item_has_attribute(node: Node<'_>, source: &str, expected: &str) -> bool {
    rust_item_attribute(node, source, expected).is_some()
}

pub(crate) fn rust_item_attribute<'tree>(
    node: Node<'tree>,
    source: &str,
    expected: &str,
) -> Option<Node<'tree>> {
    for attribute_item in outer_attributes(node) {
        if matches!(attribute_item.kind(), "line_comment" | "block_comment") {
            continue;
        }
        if attribute_item.kind() != "attribute_item" {
            break;
        }
        let Some(attribute) = attribute_item.named_child(0) else {
            break;
        };
        let Some(path) = attribute.named_child(0) else {
            break;
        };
        if rust_attribute_path_is(path, source, expected) {
            return Some(attribute);
        }
    }
    None
}

pub fn rust_module_extents(
    root: Node<'_>,
    source: &str,
    base_module: &str,
) -> Vec<(String, usize, usize)> {
    let mut extents = vec![(base_module.to_string(), root.start_byte(), root.end_byte())];
    let mut pending = vec![(root, base_module.to_string())];
    while let Some((node, owner)) = pending.pop() {
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        for child in children.into_iter().rev() {
            let declaration = unwrap_attributes(child);
            if declaration.kind() == "mod_item"
                && let Some(name) = declaration
                    .child_by_field_name("name")
                    .and_then(|name| simple_segment(name, source))
                && let Some(body) = declaration.child_by_field_name("body")
            {
                let module = if owner.is_empty() {
                    name
                } else {
                    format!("{owner}.{name}")
                };
                extents.push((module.clone(), body.start_byte(), body.end_byte()));
                pending.push((body, module));
            } else {
                pending.push((child, owner.clone()));
            }
        }
    }
    extents
}

pub(crate) fn rust_import_owner<'tree>(
    node: Node<'tree>,
    source: &str,
    base_module: &str,
) -> RustImportOwnerProjection<'tree> {
    let mut modules = Vec::new();
    let mut module_extent = None;
    let mut local_extent = None;
    let mut owner_scope = None;
    let mut local_scope = None;
    let mut current = node.parent();
    while let Some(ancestor) = current {
        match ancestor.kind() {
            "block" | "function_item" | "closure_expression" | "async_block" => {
                if local_extent.is_none() {
                    local_extent = Some((ancestor.start_byte(), ancestor.end_byte()));
                    local_scope = Some(ancestor);
                }
            }
            "mod_item" => {
                if let Some(name) = ancestor
                    .child_by_field_name("name")
                    .and_then(|name| simple_segment(name, source))
                {
                    modules.push(name);
                    if module_extent.is_none() {
                        let body = ancestor.child_by_field_name("body").unwrap_or(ancestor);
                        module_extent = Some((body.start_byte(), body.end_byte()));
                        owner_scope = Some(body);
                    }
                }
            }
            _ => {}
        }
        current = ancestor.parent();
    }
    modules.reverse();
    let mut owner = base_module.to_string();
    for module in modules {
        if !owner.is_empty() {
            owner.push('.');
        }
        owner.push_str(&module);
    }
    let module_extent = module_extent.unwrap_or((0, source.len()));
    let owner = if let Some((start, end)) = local_extent {
        RustImportOwner::LocalOnly {
            module: owner,
            module_start: module_extent.0,
            module_end: module_extent.1,
            start,
            end,
        }
    } else {
        RustImportOwner::Module {
            module: owner,
            start: module_extent.0,
            end: module_extent.1,
        }
    };
    RustImportOwnerProjection {
        owner_scope,
        local_scope,
        owner,
    }
}

fn simple_segment(node: Node<'_>, source: &str) -> Option<String> {
    let text = rust_node_text(node, source).trim();
    (!text.is_empty()).then(|| text.to_string())
}

pub struct RustFocusedUsePath<'tree> {
    pub full_path: String,
    pub segments: Vec<String>,
    pub root: Node<'tree>,
}

pub fn rust_focused_use_path<'tree>(
    focused: Node<'tree>,
    source: &str,
) -> Option<RustFocusedUsePath<'tree>> {
    let mut prefix = focused;
    while let Some(parent) = prefix.parent() {
        if !matches!(
            parent.kind(),
            "scoped_identifier" | "scoped_type_identifier"
        ) {
            break;
        }
        if parent
            .child_by_field_name("name")
            .is_some_and(|name| node_contains(name, focused))
        {
            if focused.kind() == "self" {
                prefix = parent.child_by_field_name("path")?;
                break;
            }
            prefix = parent;
            continue;
        }
        break;
    }

    let mut path_nodes = vec![prefix];
    let mut current = prefix;
    let mut found_use = false;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "scoped_use_list" => {
                if parent
                    .child_by_field_name("list")
                    .is_some_and(|list| node_contains(list, current))
                    && let Some(path) = parent.child_by_field_name("path")
                {
                    path_nodes.push(path);
                }
            }
            "use_declaration" => {
                found_use = true;
                break;
            }
            _ => {}
        }
        current = parent;
    }
    if !found_use {
        return None;
    }

    path_nodes.reverse();
    let root = crate::syntax::rust_path_root(*path_nodes.first()?);
    let mut segments = Vec::new();
    let path_node_count = path_nodes.len();
    for node in path_nodes {
        if node.kind() == "self" && path_node_count > 1 {
            continue;
        }
        segments.extend(rust_use_path_segments(node, source));
    }
    (!segments.is_empty()).then(|| RustFocusedUsePath {
        full_path: segments.join("::"),
        segments,
        root,
    })
}

/// The declarations a file's `use` items name, resolved through the store. The
/// caller owns the memo; this is the miss path.
pub fn rust_imported_code_units(
    index: &dyn CodeUnitIndex,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> HashSet<CodeUnit> {
    // Ownerless entry: share one nonretaining naming handle for this call.
    let caches = crate::crate_naming::RustCrateNamingCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    rust_imported_code_units_with(&caches, index, file, imports)
}

pub fn rust_imported_code_units_with(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    index: &dyn CodeUnitIndex,
    file: &ProjectFile,
    imports: &[ImportInfo],
) -> HashSet<CodeUnit> {
    let package = crate::declarations::rust_package_name_with(caches, file);
    let mut resolved = HashSet::default();
    for import in imports {
        if let Some(target_fq_name) =
            resolve_rust_import_fq_name_with(caches, file, &package, import)
        {
            resolved.extend(index.definitions(&target_fq_name));
        }
    }
    resolved
}

pub fn rust_could_import_file(
    index: &dyn CodeUnitIndex,
    source_file: &ProjectFile,
    imports: &[ImportInfo],
    target: &ProjectFile,
) -> bool {
    // Ownerless entry: share one nonretaining naming handle for this call.
    let caches = crate::crate_naming::RustCrateNamingCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    rust_could_import_file_with(&caches, index, source_file, imports, target)
}

pub fn rust_could_import_file_with(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    index: &dyn CodeUnitIndex,
    source_file: &ProjectFile,
    imports: &[ImportInfo],
    target: &ProjectFile,
) -> bool {
    let package = crate::declarations::rust_package_name_with(caches, source_file);
    imports.iter().any(|import| {
        resolve_rust_import_fq_name_with(caches, source_file, &package, import)
            .into_iter()
            .any(|fq_name| {
                index
                    .definitions(&fq_name)
                    .any(|code_unit| code_unit.source() == target)
            })
    })
}

pub fn rust_imports_from_use_declaration(node: Node<'_>, source: &str) -> Vec<ImportInfo> {
    rust_imports_with_visibility_from_use_declaration(node, source)
        .into_iter()
        .map(|import| import.info)
        .collect()
}

pub fn rust_imports_with_visibility_from_use_declaration(
    node: Node<'_>,
    source: &str,
) -> Vec<RustImportInfo> {
    rust_imports_with_visibility_from_use_declaration_with_sources(node, source)
        .into_iter()
        .map(|leaf| leaf.import)
        .collect()
}

pub(crate) struct RustImportProjectionLeaf<'tree> {
    pub(crate) import: RustImportInfo,
    pub(crate) target: Option<Node<'tree>>,
    pub(crate) alias: Option<Node<'tree>>,
    pub(crate) lexical_scopes: Vec<Node<'tree>>,
}

pub(crate) fn rust_imports_with_visibility_from_use_declaration_with_sources<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Vec<RustImportProjectionLeaf<'tree>> {
    rust_imports_with_visibility_from_use_declaration_bounded(node, source, |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .expect("infallible legacy use projection")
}

/// Syntax-only names and paths for lexical classification. This type cannot
/// be published as declaration facts: it carries no visibility or scope rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RustUseBinding {
    path: Vec<String>,
    binding: RustImportBindingName<'static>,
    pub(crate) module_self: bool,
}

impl RustUseBinding {
    pub(crate) fn retained_bytes(&self) -> usize {
        brokk_bifrost_core::hash::vec_slot_bytes(&self.path)
            + self.path.iter().map(String::capacity).sum::<usize>()
            + match &self.binding {
                RustImportBindingName::Named(Cow::Owned(name)) => name.capacity(),
                _ => 0,
            }
    }

    pub(crate) fn from_import(mut import: RustImportInfo) -> Self {
        let binding = match import.binding_name() {
            RustImportBindingName::Named(name) => {
                RustImportBindingName::Named(Cow::Owned(name.into_owned()))
            }
            RustImportBindingName::Unnamed => RustImportBindingName::Unnamed,
            RustImportBindingName::Glob => RustImportBindingName::Glob,
        };
        Self {
            path: import
                .info
                .path
                .take()
                .expect("use leaf has a structured path")
                .segments,
            binding,
            module_self: import.module_self,
        }
    }

    pub(crate) fn binding_name(&self) -> RustImportBindingName<'_> {
        match &self.binding {
            RustImportBindingName::Named(name) => {
                RustImportBindingName::Named(Cow::Borrowed(name.as_ref()))
            }
            RustImportBindingName::Unnamed => RustImportBindingName::Unnamed,
            RustImportBindingName::Glob => RustImportBindingName::Glob,
        }
    }

    pub(crate) fn path(&self) -> &[String] {
        &self.path
    }
}

/// Reuse the use-tree collector without deriving declaration-owner ancestry.
/// Canonical scope summaries already know their parent relation and need only
/// bindings, so rebuilding a full scope chain per use would multiply depth.
pub(crate) fn rust_use_bindings_bounded<F, E>(
    node: Node<'_>,
    source: &str,
    mut charge: F,
) -> Result<Vec<RustUseBinding>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(1)?;
    if node.kind() != "use_declaration" {
        return Ok(Vec::new());
    }
    let Some(argument) = node.child_by_field_name("argument") else {
        return Ok(Vec::new());
    };
    let declaration = RustUseDeclaration {
        visibility: RustVisibility::Private,
        lexical_scopes: Vec::new(),
        lexical_scope_nodes: Vec::new(),
        declaration_start_byte: node.start_byte(),
    };
    let mut leaves = Vec::new();
    collect_rust_use_tree_bounded(argument, source, &declaration, &mut leaves, &mut charge)?;
    let mut bindings = Vec::with_capacity(leaves.len());
    for leaf in leaves {
        charge(1)?;
        bindings.push(RustUseBinding::from_import(leaf.import));
    }
    charge(0)?;
    Ok(bindings)
}

/// The existing use-tree projection, with interruption before traversal or
/// retention. No partial leaf list escapes a stopped caller.
pub(crate) fn rust_imports_with_visibility_from_use_declaration_bounded<'tree, F, E>(
    node: Node<'tree>,
    source: &str,
    mut charge: F,
) -> Result<Vec<RustImportProjectionLeaf<'tree>>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(1)?;
    if node.kind() != "use_declaration" {
        return Ok(Vec::new());
    }
    let Some(argument) = node.child_by_field_name("argument") else {
        return Ok(Vec::new());
    };
    let lexical_scope_nodes = rust_import_lexical_scope_nodes_bounded(node, &mut charge)?;
    let visibility = rust_item_visibility_bounded(node, source, &mut charge)?;
    charge(lexical_scope_nodes.len())?;
    let declaration = RustUseDeclaration {
        visibility,
        lexical_scopes: lexical_scope_nodes
            .iter()
            .map(|scope| StructuredImportScope {
                start_byte: scope.start_byte(),
                end_byte: scope.end_byte(),
            })
            .collect(),
        lexical_scope_nodes,
        declaration_start_byte: node.start_byte(),
    };
    let mut imports = Vec::new();
    // Check late cancellation after owner setup, before use-tree scheduling.
    charge(0)?;
    collect_rust_use_tree_bounded(argument, source, &declaration, &mut imports, &mut charge)?;
    charge(0)?;
    Ok(imports)
}

fn rust_import_lexical_scope_nodes_bounded<'tree, F, E>(
    node: Node<'tree>,
    charge: &mut F,
) -> Result<Vec<Node<'tree>>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let mut scopes = Vec::new();
    let mut current = node.parent();
    while let Some(parent) = current {
        charge(1)?;
        if matches!(parent.kind(), "declaration_list" | "block") {
            scopes.push(parent);
        }
        current = parent.parent();
    }
    charge(scopes.len())?;
    scopes.reverse();
    Ok(scopes)
}

fn collect_rust_use_tree_bounded<'tree, F, E>(
    node: Node<'tree>,
    source: &str,
    declaration: &RustUseDeclaration<'tree>,
    out: &mut Vec<RustImportProjectionLeaf<'tree>>,
    charge: &mut F,
) -> Result<(), E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(1)?;
    let mut pending = vec![(node, Vec::<RustUsePathSegment<'tree>>::new(), false)];
    while let Some((node, prefix, leading_absolute)) = pending.pop() {
        charge(1)?;
        match node.kind() {
            "scoped_use_list" => {
                let mut scoped_prefix = prefix;
                let mut scoped_absolute = leading_absolute;
                if let Some(path) = node.child_by_field_name("path") {
                    let path_is_absolute = rust_use_path_is_absolute_bounded(path, charge)?;
                    if path_is_absolute {
                        scoped_prefix.clear();
                    }
                    extend_use_path_bounded(&mut scoped_prefix, path, source, charge)?;
                    scoped_absolute |= path_is_absolute;
                }
                if let Some(list) = node.child_by_field_name("list") {
                    charge(1)?;
                    pending.push((list, scoped_prefix, scoped_absolute));
                }
            }
            "use_list" => {
                let mut cursor = node.walk();
                let mut children = Vec::new();
                for child in node.named_children(&mut cursor) {
                    charge(1)?;
                    children.push(child);
                }
                for child in children.into_iter().rev() {
                    charge(1)?;
                    for segment in &prefix {
                        charge(1)?;
                        charge(segment.name.len())?;
                    }
                    pending.push((child, prefix.clone(), leading_absolute));
                }
            }
            "use_as_clause" => {
                let Some(path_node) = node.child_by_field_name("path") else {
                    continue;
                };
                let Some(alias_node) = node.child_by_field_name("alias") else {
                    continue;
                };
                charge(
                    alias_node
                        .end_byte()
                        .saturating_sub(alias_node.start_byte()),
                )?;
                let alias = rust_node_text(alias_node, source).trim();
                if alias.is_empty() {
                    continue;
                }
                let path_is_absolute = rust_use_path_is_absolute_bounded(path_node, charge)?;
                let mut path = if path_is_absolute { Vec::new() } else { prefix };
                // In a grouped import, `self` denotes the entity named by the
                // prefix rather than a literal trailing path component:
                // `use crate::service::{self as svc}` binds `svc` to
                // `crate::service`, not to `crate::service::self`.
                let module_self = path_node.kind() == "self" && !path.is_empty();
                if !module_self {
                    extend_use_path_bounded(&mut path, path_node, source, charge)?;
                }
                if let Some(segment) = path.last() {
                    charge(segment.name.len())?;
                }
                let Some(identifier) = path.last().map(|segment| segment.name.clone()) else {
                    continue;
                };
                let target_node = if module_self {
                    Some(path_node)
                } else {
                    path.last().map(|segment| segment.node)
                };
                charge(1)?;
                out.push(declaration.leaf_bounded(
                    path,
                    false,
                    Some(identifier),
                    Some({
                        charge(alias.len())?;
                        alias.to_string()
                    }),
                    Some(node_span(alias_node)),
                    target_node,
                    Some(alias_node),
                    leading_absolute || path_is_absolute,
                    module_self,
                    charge,
                )?);
            }
            "use_wildcard" => {
                let path_node = first_named_child(node);
                let path_is_absolute = match path_node {
                    Some(path) => rust_use_path_is_absolute_bounded(path, charge)?,
                    None => false,
                };
                let mut path = if path_is_absolute { Vec::new() } else { prefix };
                if let Some(path_node) = path_node {
                    extend_use_path_bounded(&mut path, path_node, source, charge)?;
                }
                if !path.is_empty() {
                    charge(1)?;
                    out.push(declaration.leaf_bounded(
                        path,
                        true,
                        None,
                        None,
                        None,
                        None,
                        None,
                        leading_absolute || path_is_absolute,
                        false,
                        charge,
                    )?);
                }
            }
            "crate" | "identifier" | "metavariable" | "scoped_identifier" | "self" | "super" => {
                let path_is_absolute = rust_use_path_is_absolute_bounded(node, charge)?;
                let mut path = if path_is_absolute { Vec::new() } else { prefix };
                let prefix_was_empty = path.is_empty();
                let module_self = node.kind() == "self" && !prefix_was_empty;
                if !module_self {
                    extend_use_path_bounded(&mut path, node, source, charge)?;
                }
                if let Some(segment) = path.last() {
                    charge(segment.name.len())?;
                }
                let Some(identifier) = path.last().map(|segment| segment.name.clone()) else {
                    continue;
                };
                let binder_span = rust_use_leaf_binder_node(node, prefix_was_empty).map(node_span);
                let target_node = if module_self {
                    Some(node)
                } else {
                    path.last().map(|segment| segment.node)
                };
                charge(1)?;
                out.push(declaration.leaf_bounded(
                    path,
                    false,
                    Some(identifier),
                    None,
                    binder_span,
                    target_node,
                    None,
                    leading_absolute || path_is_absolute,
                    module_self,
                    charge,
                )?);
            }
            _ => {}
        }
    }
    Ok(())
}

#[derive(Clone)]
struct RustUsePathSegment<'tree> {
    name: String,
    span: Span,
    node: Node<'tree>,
}

fn rust_use_path_segments(node: Node<'_>, source: &str) -> Vec<String> {
    rust_use_path_segments_with_spans(node, source)
        .into_iter()
        .map(|segment| segment.name)
        .collect()
}

fn rust_use_path_segments_with_spans<'tree>(
    node: Node<'tree>,
    source: &str,
) -> Vec<RustUsePathSegment<'tree>> {
    rust_use_path_segments_with_spans_bounded(node, source, &mut |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .expect("infallible legacy use path walk")
}

fn extend_use_path_bounded<'tree, F, E>(
    path: &mut Vec<RustUsePathSegment<'tree>>,
    node: Node<'tree>,
    source: &str,
    charge: &mut F,
) -> Result<(), E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let segments = rust_use_path_segments_with_spans_bounded(node, source, charge)?;
    charge(segments.len())?;
    path.extend(segments);
    Ok(())
}

fn rust_use_path_segments_with_spans_bounded<'tree, F, E>(
    node: Node<'tree>,
    source: &str,
    charge: &mut F,
) -> Result<Vec<RustUsePathSegment<'tree>>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let mut segments = Vec::new();
    charge(1)?;
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        charge(1)?;
        match node.kind() {
            "scoped_identifier" | "scoped_type_identifier" => {
                if let Some(name) = node.child_by_field_name("name") {
                    charge(1)?;
                    pending.push(name);
                }
                if let Some(path) = node.child_by_field_name("path") {
                    charge(1)?;
                    pending.push(path);
                }
            }
            "crate" | "identifier" | "type_identifier" | "metavariable" | "self" | "super" => {
                charge(node.end_byte().saturating_sub(node.start_byte()))?;
                let segment = rust_node_text(node, source).trim();
                if !segment.is_empty() {
                    charge(1)?;
                    charge(segment.len())?;
                    segments.push(RustUsePathSegment {
                        name: segment.to_string(),
                        span: node_span(node),
                        node,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(segments)
}

/// Whether a structured Rust use path starts with the grammar's root `::`
/// anchor. A scoped identifier with no `path` field is exactly the tree-sitter
/// representation of `::name`; walking its `path` fields reaches that root
/// without inspecting source text.
fn rust_use_path_is_absolute_bounded<F, E>(mut node: Node<'_>, charge: &mut F) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    loop {
        charge(1)?;
        if node.kind() != "scoped_identifier" {
            return Ok(false);
        }
        let Some(path) = node.child_by_field_name("path") else {
            return Ok(true);
        };
        node = path;
    }
}

pub fn rust_item_visibility(node: Node<'_>, source: &str) -> RustVisibility {
    rust_item_visibility_bounded(node, source, &mut |_| Ok::<_, std::convert::Infallible>(()))
        .expect("infallible legacy visibility projection")
}

fn rust_item_visibility_bounded<F, E>(
    node: Node<'_>,
    source: &str,
    charge: &mut F,
) -> Result<RustVisibility, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(2)?;
    // Variants have no visibility modifier of their own. Interpret the enum's
    // modifier so exact declaration authority retains its restricted scope;
    // error-recovered variants without an enclosing enum fall back to private.
    let node = if node.kind() == "enum_variant" {
        let Some(owner) = node
            .parent()
            .and_then(|variants| variants.parent())
            .filter(|owner| owner.kind() == "enum_item")
        else {
            return Ok(RustVisibility::Private);
        };
        charge(2)?;
        owner
    } else {
        node
    };
    // Trait members and fields of struct-like variants are public through their
    // owner. An item in a block expression (an enum discriminant or const
    // initializer) is not such a member: its parent is the block, and it keeps
    // its own modifier.
    if node.parent().is_some_and(|body| {
        body.kind() != "block"
            && body
                .parent()
                .is_some_and(|owner| matches!(owner.kind(), "trait_item" | "enum_variant"))
    }) {
        return Ok(RustVisibility::Public);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        charge(1)?;
        if child.kind() == "visibility_modifier" {
            return rust_visibility_from_modifier_bounded(child, source, charge);
        }
    }
    Ok(RustVisibility::Private)
}

pub fn rust_visibility_from_modifier(node: Node<'_>, source: &str) -> RustVisibility {
    rust_visibility_from_modifier_bounded(node, source, &mut |_| {
        Ok::<_, std::convert::Infallible>(())
    })
    .expect("infallible legacy visibility modifier")
}

fn rust_visibility_from_modifier_bounded<F, E>(
    node: Node<'_>,
    source: &str,
    charge: &mut F,
) -> Result<RustVisibility, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(1)?;
    if node.kind() == "crate" {
        return Ok(RustVisibility::Crate);
    }
    let mut cursor = node.walk();
    let Some(scope) = node.named_children(&mut cursor).next() else {
        return Ok(RustVisibility::Public);
    };
    charge(1)?;
    Ok(match scope.kind() {
        "crate" => RustVisibility::Crate,
        "self" => RustVisibility::SelfModule,
        "super" => RustVisibility::SuperModule,
        _ => {
            let segments = rust_use_path_segments_with_spans_bounded(scope, source, charge)?;
            charge(segments.len())?;
            let segments = segments
                .into_iter()
                .map(|segment| segment.name)
                .collect::<Vec<_>>();
            if segments.is_empty() {
                RustVisibility::Private
            } else {
                RustVisibility::InPath(segments)
            }
        }
    })
}

/// The facts every leaf of one `use` tree shares: the declaration's
/// visibility, the lexical scopes it sits in, and its start byte. One value is
/// built per `use_declaration`, and every [`RustImportInfo`] the tree walk
/// emits reads from it, so a leaf constructor only names what varies per leaf.
struct RustUseDeclaration<'tree> {
    visibility: RustVisibility,
    lexical_scopes: Vec<StructuredImportScope>,
    lexical_scope_nodes: Vec<Node<'tree>>,
    declaration_start_byte: usize,
}

impl<'tree> RustUseDeclaration<'tree> {
    /// One import this declaration introduces: `path` is the leaf's full
    /// segment list, and `binder_span` is the token spelling the bound name
    /// where the leaf has one.
    #[expect(
        clippy::too_many_arguments,
        reason = "each leaf carries the independent AST and spelling projections"
    )]
    fn leaf_bounded<F, E>(
        &self,
        path: Vec<RustUsePathSegment<'tree>>,
        is_wildcard: bool,
        identifier: Option<String>,
        alias: Option<String>,
        binder_span: Option<Span>,
        target_node: Option<Node<'tree>>,
        alias_node: Option<Node<'tree>>,
        leading_absolute: bool,
        module_self: bool,
        charge: &mut F,
    ) -> Result<RustImportProjectionLeaf<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        assert_eq!(is_wildcard, target_node.is_none());
        // The span keeps naming the imported entity by its path, so a
        // `{self}` leaf spells its module's last prefix segment here while its
        // target occurrence is the `self` token.
        let target_span = if is_wildcard {
            None
        } else {
            path.last().map(|segment| segment.span)
        };
        charge(path.len())?;
        let path = path
            .into_iter()
            .map(|segment| segment.name)
            .collect::<Vec<_>>();
        for segment in &path {
            charge(1)?;
            charge(segment.len().saturating_add(2))?;
        }
        let rendered_path = path.join("::");
        if let RustVisibility::InPath(scope) = &self.visibility {
            for segment in scope {
                charge(1)?;
                charge(segment.len().saturating_mul(3).saturating_add(6))?;
            }
        }
        charge(16)?;
        let prefix = self.rendered_use_prefix();
        charge(
            rendered_path
                .len()
                .saturating_add(prefix.len())
                .saturating_add(8),
        )?;
        if let Some(alias) = &alias {
            charge(alias.len())?;
        }
        let anchor = if leading_absolute { "::" } else { "" };
        let raw_snippet = if is_wildcard {
            format!("{prefix}{anchor}{rendered_path}::*;")
        } else if let Some(alias) = &alias {
            format!("{prefix}{anchor}{rendered_path} as {alias};")
        } else {
            format!("{prefix}{anchor}{rendered_path};")
        };
        charge(
            self.lexical_scopes
                .len()
                .saturating_add(self.lexical_scope_nodes.len()),
        )?;
        Ok(RustImportProjectionLeaf {
            import: RustImportInfo {
                info: ImportInfo {
                    raw_snippet,
                    is_wildcard,
                    is_global: leading_absolute,
                    identifier,
                    alias,
                    path: Some(StructuredImportPath {
                        segments: path,
                        kind: Some(StructuredImportPathKind::Namespace),
                        lexical_prefixes: Vec::new(),
                        lexical_scopes: self.lexical_scopes.clone(),
                        declaration_start_byte: self.declaration_start_byte,
                    }),
                    binder_span,
                },
                visibility: self.visibility.clone(),
                is_macro_use: false,
                macro_use_scope: RustExternMacroUseScope::None,
                target_span,
                module_self,
            },
            target: target_node,
            alias: alias_node,
            lexical_scopes: self.lexical_scope_nodes.clone(),
        })
    }

    /// The canonical `use` keyword with this declaration's visibility
    /// qualifier, ready to prepend to a rendered path.
    fn rendered_use_prefix(&self) -> Cow<'static, str> {
        match &self.visibility {
            RustVisibility::Private => Cow::Borrowed("use "),
            RustVisibility::Public => Cow::Borrowed("pub use "),
            RustVisibility::Crate => Cow::Borrowed("pub(crate) use "),
            RustVisibility::SelfModule => Cow::Borrowed("pub(self) use "),
            RustVisibility::SuperModule => Cow::Borrowed("pub(super) use "),
            RustVisibility::InPath(scope) => {
                Cow::Owned(format!("pub(in {}) use ", scope.join("::")))
            }
        }
    }
}

/// The token that spells the name a plain (un-aliased) use-tree leaf binds:
/// a scoped path's final `name` segment, or the leaf identifier itself.
/// `None` for `{self}` with a group prefix -- the bound name is then spelled
/// by the prefix's last segment, which sits outside this leaf node.
fn rust_use_leaf_binder_node(node: Node<'_>, prefix_was_empty: bool) -> Option<Node<'_>> {
    match node.kind() {
        "scoped_identifier" => node.child_by_field_name("name"),
        "identifier" | "metavariable" | "crate" | "super" => Some(node),
        "self" if prefix_was_empty => Some(node),
        _ => None,
    }
}

#[cfg(test)]
mod macro_use_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    #[test]
    fn selective_macro_use_is_not_a_blanket_macro_import() {
        let source = "#[macro_use]\n// Preserve the attribute across comments.\nextern crate all;\n#[macro_use(a, b)]\nextern crate selected;\nextern crate ordinary;\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let imports = rust_import_projection(tree.root_node(), source, "");
        let flags: Vec<_> = imports
            .iter()
            .map(|binding| {
                (
                    binding.import.info.identifier.as_deref().unwrap(),
                    binding.import.is_macro_use,
                )
            })
            .collect();
        assert_eq!(
            flags,
            vec![("all", true), ("selected", false), ("ordinary", false)]
        );
    }

    #[test]
    #[hardwon(
        "75d44cf79d6d: Real grouped Rust import syntax preserves distinct unnamed, named, and glob binding forms and their target paths."
    )]
    fn import_binding_name_distinguishes_unnamed_named_and_glob() {
        let source = "use crate::Trait as _;\nuse crate::Named;\nuse crate::module::*;\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("load Rust grammar");
        let tree = parser.parse(source, None).expect("parse Rust imports");
        let mut cursor = tree.root_node().walk();
        let imports: Vec<_> = tree
            .root_node()
            .named_children(&mut cursor)
            .filter(|node| node.kind() == "use_declaration")
            .flat_map(|node| rust_imports_with_visibility_from_use_declaration(node, source))
            .collect();

        assert_eq!(imports[0].binding_name(), RustImportBindingName::Unnamed);
        assert_eq!(imports[0].info.alias.as_deref(), Some("_"));
        assert_eq!(
            imports[0]
                .path()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["crate", "Trait"]
        );
        assert_eq!(
            imports[1].binding_name(),
            RustImportBindingName::Named(Cow::Borrowed("Named"))
        );
        assert_eq!(imports[2].binding_name(), RustImportBindingName::Glob);
    }
}

pub fn rust_import_body(raw_import: &str) -> Option<&str> {
    let trimmed = raw_import.trim().trim_end_matches(';').trim();
    if let Some(body) = trimmed.strip_prefix("use ") {
        return Some(body.trim());
    }
    if let Some(body) = trimmed.strip_prefix("pub use ") {
        return Some(body.trim());
    }
    let (visibility, body) = trimmed.split_once(" use ")?;
    let visibility = visibility.trim();
    (visibility.starts_with("pub(") || visibility == "crate").then_some(body.trim())
}

pub fn resolve_rust_module_path_with_crate(
    package: &str,
    crate_package: &str,
    module_specifier: &str,
) -> Option<String> {
    let trimmed = module_specifier.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed == "crate" {
        return Some(crate_package.to_string());
    }

    let segments: Vec<_> = trimmed
        .split("::")
        .filter(|segment| !segment.is_empty())
        .collect();
    resolve_rust_module_segments_with_crate(package, crate_package, &segments)
}

/// Resolve an import's module specifier against the lexical module containing
/// the import. In particular, `self` and `super` must start from an inline
/// module's package rather than the package inferred from the backing file.
pub fn resolve_rust_import_package_scoped(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    scope_start: usize,
    module_specifier: &str,
) -> ReferenceContextResult<Option<String>> {
    let segments = parse_symbol_path(Language::Rust, module_specifier);
    let lexical_package = matches!(segments.first().map(String::as_str), Some("self" | "super"))
        .then(|| {
            let file_package =
                crate::declarations::rust_package_name_with(rust.crate_naming_caches(), file);
            crate::lexical_scope::lexical_package_at_with(
                rust.lexical_caches(),
                &file_package,
                source,
                scope_start,
            )
        });
    resolve_rust_import_package_segments(
        rust,
        token,
        file,
        module_specifier,
        lexical_package.as_deref(),
        &segments,
    )
}

fn resolve_rust_import_package_segments(
    rust: &dyn RustSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    module_specifier: &str,
    lexical_package: Option<&str>,
    segments: &[String],
) -> ReferenceContextResult<Option<String>> {
    let Some(first) = segments.first().map(String::as_str) else {
        return resolve_module_package(rust, token, file, module_specifier);
    };
    if !matches!(first, "self" | "super") {
        return resolve_module_package(rust, token, file, module_specifier);
    }
    let lexical_package = lexical_package.expect("relative Rust imports have a lexical package");
    let crate_package = rust_crate_root_package_with(rust.crate_naming_caches(), file);
    Ok(resolve_rust_module_segments_with_crate(
        lexical_package,
        &crate_package,
        segments,
    ))
}

/// Where a module specifier's resolved package is anchored, for persistence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustModuleAnchor {
    /// `crate::...` -- anchored at the file's crate root.
    Crate,
    /// `self::...` / `super::...` / a bare local path -- anchored at the file's
    /// own package, popped `pop` components.
    OwnModule { pop: u8 },
    /// A path rooted in another crate; its package is not placeable from this
    /// file's path at all.
    External,
}

/// Whether a module specifier is rooted at the crate rather than at a module.
pub fn rust_module_specifier_is_crate_rooted(module_specifier: &str) -> bool {
    module_specifier
        .trim()
        .split("::")
        .find(|segment| !segment.is_empty())
        == Some("crate")
}

/// Classify a package that [`resolve_rust_module_path_with_crate`] already
/// produced, by comparing it against the package of the file it is persisted
/// under.
///
/// The anchor is derived from the RESOLVED package rather than from the
/// specifier's `super` count: a specifier resolves at the import's lexical
/// scope, while the anchor has to describe the package that actually gets
/// stored. Counting `super`s only agrees with that package while the two scopes
/// coincide; comparing the resolved package is correct either way.
///
/// `crate_rooted` wins over the component relationships below. A crate root and
/// an own-module ancestor can coincide in the extracting mount and diverge in
/// another, so a `crate::` route has to keep its own anchor.
pub fn rust_anchor_for_resolved_package(
    resolved_package: &str,
    file_package: &str,
    crate_rooted: bool,
) -> RustModuleAnchor {
    fn components(package: &str) -> Vec<&str> {
        package
            .split('.')
            .filter(|component| !component.is_empty())
            .collect()
    }
    if crate_rooted {
        return RustModuleAnchor::Crate;
    }
    // Compare components, not raw strings: `a.bc` must not read as living
    // under `a.b`.
    let resolved = components(resolved_package);
    let file = components(file_package);
    if file.starts_with(&resolved) {
        // An ancestor of this file's own module -- pop back up to it. Equality
        // lands here with a pop of zero, as does an empty resolved package.
        match u8::try_from(file.len() - resolved.len()) {
            Ok(pop) => RustModuleAnchor::OwnModule { pop },
            Err(_) => RustModuleAnchor::External,
        }
    } else if resolved.starts_with(&file) {
        // A module below this file's own: those extra components are written in
        // the source, so they ride in the persisted tail past the anchor.
        RustModuleAnchor::OwnModule { pop: 0 }
    } else {
        RustModuleAnchor::External
    }
}

pub fn resolve_rust_module_segments_with_crate<S: AsRef<str>>(
    package: &str,
    crate_package: &str,
    segments: &[S],
) -> Option<String> {
    if segments.is_empty() {
        return None;
    }

    let first = segments[0].as_ref();
    let resolved = match first {
        "crate" => crate_package
            .split('.')
            .filter(|segment| !segment.is_empty())
            .chain(segments[1..].iter().map(|segment| segment.as_ref()))
            .collect::<Vec<_>>()
            .join("."),
        "self" | "super" => {
            let mut package_parts: Vec<_> = package
                .split('.')
                .filter(|segment| !segment.is_empty())
                .collect();
            let mut index = 0usize;
            while segments
                .get(index)
                .is_some_and(|segment| matches!(segment.as_ref(), "self" | "super"))
            {
                if segments[index].as_ref() == "super" {
                    package_parts.pop()?;
                }
                index += 1;
            }
            package_parts
                .into_iter()
                .chain(segments[index..].iter().map(|segment| segment.as_ref()))
                .collect::<Vec<_>>()
                .join(".")
        }
        _ => segments
            .iter()
            .map(|segment| segment.as_ref())
            .collect::<Vec<_>>()
            .join("."),
    };

    Some(resolved)
}

pub fn resolve_rust_import_fq_name(
    source_file: &ProjectFile,
    package: &str,
    import: &ImportInfo,
) -> Option<String> {
    // Standalone entry without an analyzer owner.
    let caches = crate::crate_naming::RustCrateNamingCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    resolve_rust_import_fq_name_with(&caches, source_file, package, import)
}

pub fn resolve_rust_import_fq_name_with(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    source_file: &ProjectFile,
    package: &str,
    import: &ImportInfo,
) -> Option<String> {
    let path = import
        .path
        .as_ref()
        .expect("Rust import resolution requires a structured path");
    assert!(
        !path.segments.is_empty(),
        "Rust import structured path must contain at least one segment"
    );
    if path.kind == Some(StructuredImportPathKind::ExternCrate) {
        return None;
    }

    let crate_package = rust_crate_root_package_with(caches, source_file);
    resolve_rust_module_segments_with_crate(package, &crate_package, &path.segments)
}

pub fn rust_external_module_route(path: &str) -> Option<(&str, Option<String>)> {
    let mut segments = path.split("::").filter(|segment| !segment.is_empty());
    let root = segments.next()?;
    rust_external_module_route_from_root(root, segments)
}

pub fn rust_external_module_segments(segments: &[String]) -> Option<(&str, Option<String>)> {
    let root = segments.first()?.as_str();
    rust_external_module_route_from_root(root, segments[1..].iter().map(String::as_str))
}

fn rust_external_module_route_from_root<'a>(
    root: &'a str,
    segments: impl Iterator<Item = &'a str>,
) -> Option<(&'a str, Option<String>)> {
    if matches!(root, "crate" | "self" | "super") {
        return None;
    }
    let nested = segments.collect::<Vec<_>>().join(".");
    Some((root, (!nested.is_empty()).then_some(nested)))
}

/// Kind-level root (`C.tests`, `C.benches`, `C.examples`) for a file that sits
/// at its own target root, i.e. the package prefix under which the modules
/// shared between sibling targets live. `None` when the file has no separate
/// kind root, so callers only pay for the target-directory case.
///
/// A target root file owns its `crate::` root (sibling benches must not see
/// each other's items), so a name that misses under that root may still be one
/// of the shared modules beside it -- `mod common;` in `benches/a.rs` and in
/// `benches/b.rs` both name the single `benches/common/mod.rs` identity.
pub fn rust_target_kind_root_package(file: &ProjectFile) -> Option<String> {
    rust_target_kind_root_package_with(
        &crate::crate_naming::RustCrateNamingCaches::new(
            &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
        ),
        file,
    )
}

pub fn rust_target_kind_root_package_with(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    file: &ProjectFile,
) -> Option<String> {
    crate::crate_naming::rust_target_kind_root_with(caches, file).map(|root| root.join("."))
}

/// Re-spell a package resolved under a Cargo target's private `crate::` root
/// under the kind root shared by its sibling targets.
///
/// `package` is an analyzer package produced by the structured Rust module
/// resolver, not source text. A direct target such as `tests/left.rs` resolves
/// `crate::common` first as `C.tests.left.common`; this returns
/// `C.tests.common`, where Cargo's physically shared `tests/common/mod.rs`
/// lives. Callers still decide whether that alternative has an indexed,
/// reachable backing file and must keep the private-root answer first.
pub fn rust_target_kind_root_alternative(file: &ProjectFile, package: &str) -> Option<String> {
    let caches = crate::crate_naming::RustCrateNamingCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    rust_target_kind_root_alternative_with(&caches, file, package)
}

pub fn rust_target_kind_root_alternative_with(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    file: &ProjectFile,
    package: &str,
) -> Option<String> {
    let kind_root = rust_target_kind_root_package_with(caches, file)?;
    let own_root = rust_crate_root_package_with(caches, file);
    let suffix = package.strip_prefix(&own_root)?;
    if !suffix.is_empty() && !suffix.starts_with('.') {
        return None;
    }
    Some(format!("{kind_root}{suffix}"))
}

/// Package that `crate::` resolves to from `file`: crate-anchored when a
/// `Cargo.toml` governs the file, otherwise the legacy path-derived root.
pub fn rust_crate_root_package(file: &ProjectFile) -> String {
    let caches = crate::crate_naming::RustCrateNamingCaches::new(
        &brokk_bifrost_core::retention_budget::RetentionBudget::retain_nothing(),
    );
    rust_crate_root_package_with(&caches, file)
}

pub fn rust_crate_root_package_with(
    caches: &crate::crate_naming::RustCrateNamingCaches,
    file: &ProjectFile,
) -> String {
    if let Some(paths) = crate::crate_naming::rust_crate_paths_with(caches, file) {
        return paths.crate_root.join(".");
    }
    crate::crate_naming::path_derived_crate_root_components(file.rel_path()).join(".")
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;
    use tree_sitter::Parser;

    #[test]
    #[hardwon("#13934: a pub(crate) item in an enum discriminant block was reported Public")]
    fn enum_discriminant_block_item_keeps_declared_visibility() {
        let source = "enum E { A = { pub(crate) mod m {} 0 } }";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("set Rust grammar");
        let tree = parser.parse(source, None).expect("parse enum");
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if node.kind() == "mod_item" && source[node.byte_range()].contains("mod m") {
                assert_eq!(rust_item_visibility(node, source), RustVisibility::Crate);
                return;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        panic!("module item not found in enum discriminant");
    }

    #[test]
    fn leading_absolute_is_recorded_per_grouped_leaf() {
        let source = "use {::root::absolute, local::relative};\nuse ::root::group::{one, two};\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("set Rust grammar");
        let tree = parser
            .parse(source, None)
            .expect("parse grouped absolute use");
        let imports = rust_import_projection(tree.root_node(), source, "");

        let described = imports
            .iter()
            .map(|import| {
                (
                    import.import.path().join("::"),
                    import.import.info.is_global,
                    import.import.info.raw_snippet.clone(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            described,
            vec![
                (
                    "root::absolute".to_string(),
                    true,
                    "use ::root::absolute;".to_string(),
                ),
                (
                    "local::relative".to_string(),
                    false,
                    "use local::relative;".to_string(),
                ),
                (
                    "root::group::one".to_string(),
                    true,
                    "use ::root::group::one;".to_string(),
                ),
                (
                    "root::group::two".to_string(),
                    true,
                    "use ::root::group::two;".to_string(),
                ),
            ]
        );
    }

    #[test]
    #[hardwon("#11906: canonical lexical summaries derived full import-owner ancestry per use")]
    fn binding_only_projection_keeps_names_paths_and_module_self() {
        for source in [
            "pub(in crate::m) use ::dep::{self as d, r#type as t, Thing, hidden as _, *};",
            "mod m { pub(super) use super::other::{self, C as Alias}; fn f(){use foo::bar;} }",
        ] {
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(source, None).unwrap();
            let mut pending = vec![tree.root_node()];
            while let Some(node) = pending.pop() {
                if node.kind() == "use_declaration" {
                    let full = rust_imports_with_visibility_from_use_declaration_with_sources(
                        node, source,
                    );
                    let expected: Vec<_> = full
                        .iter()
                        .map(|leaf| {
                            (
                                format!("{:?}", leaf.import.binding_name()),
                                leaf.import.path().to_vec(),
                                leaf.import.module_self,
                            )
                        })
                        .collect();
                    let bindings =
                        rust_use_bindings_bounded(node, source, |_| Ok::<_, ()>(())).unwrap();
                    let actual: Vec<_> = bindings
                        .iter()
                        .map(|leaf| {
                            (
                                format!("{:?}", leaf.binding_name()),
                                leaf.path().to_vec(),
                                leaf.module_self,
                            )
                        })
                        .collect();
                    assert_eq!(actual, expected, "{source}");
                }
                pending.extend(node.named_children(&mut node.walk()));
            }
        }
    }

    fn structured_import(
        raw_snippet: &str,
        segments: &[&str],
        kind: StructuredImportPathKind,
        is_wildcard: bool,
    ) -> ImportInfo {
        ImportInfo {
            raw_snippet: raw_snippet.to_string(),
            is_wildcard,
            is_global: false,
            identifier: None,
            alias: None,
            path: Some(StructuredImportPath {
                segments: segments
                    .iter()
                    .map(|segment| (*segment).to_string())
                    .collect(),
                kind: Some(kind),
                lexical_prefixes: Vec::new(),
                lexical_scopes: Vec::new(),
                declaration_start_byte: 0,
            }),
            binder_span: None,
        }
    }

    #[test]
    #[hardwon(
        "3bb3fbdffb31: The resolver must take typed path segments as authority even when persisted display text disagrees; parsed imports normally keep both fields in sync, so only this inconsistent-fact case catches a display-text fallback."
    )]
    fn import_resolution_uses_structured_path_not_display_text() {
        let temp = tempfile::tempdir().expect("temporary workspace root");
        let file = ProjectFile::new(
            temp.path().canonicalize().expect("absolute workspace root"),
            "src/lib.rs",
        );
        let import = structured_import(
            "use crate::display_text_is_not_authority::Wrong;",
            &["crate", "actual", "Item"],
            StructuredImportPathKind::Namespace,
            false,
        );

        assert_eq!(
            resolve_rust_import_fq_name(&file, "", &import),
            Some("actual.Item".to_string())
        );
    }

    #[test]
    fn grouped_use_projection_retains_target_and_alias_spans() {
        let source = "use crate::service::{self as svc, run as execute, *};\n";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("set Rust grammar");
        let tree = parser.parse(source, None).expect("parse grouped use");
        let imports = rust_import_projection(tree.root_node(), source, "");

        let svc = imports
            .iter()
            .find(|import| import.import.info.local_name() == Some("svc"))
            .expect("self alias projection");
        assert_eq!(svc.import.path(), ["crate", "service"]);
        assert_eq!(
            svc.import.target_span.map(|span| span.text(source)),
            Some("service")
        );
        assert_eq!(
            svc.import.info.binder_span.map(|span| span.text(source)),
            Some("svc")
        );

        let execute = imports
            .iter()
            .find(|import| import.import.info.local_name() == Some("execute"))
            .expect("named alias projection");
        assert_eq!(execute.import.path(), ["crate", "service", "run"]);
        assert_eq!(
            execute.import.target_span.map(|span| span.text(source)),
            Some("run")
        );
        assert_eq!(
            execute
                .import
                .info
                .binder_span
                .map(|span| span.text(source)),
            Some("execute")
        );

        let glob = imports
            .iter()
            .find(|import| import.import.info.is_wildcard)
            .expect("glob projection");
        assert_eq!(glob.import.path(), ["crate", "service"]);
        assert_eq!(glob.import.target_span, None);
        assert_eq!(glob.import.info.binder_span, None);
    }

    #[test]
    #[hardwon("#4460: nested grouped unaliased `self` imports dropped an inner module prefix")]
    fn nested_module_self_imports_keep_the_complete_prefix() {
        for (source, expected) in [
            (
                "use crate::{base::{self, try_pin_loop}};",
                vec!["crate", "base"],
            ),
            (
                "use super::super::dispatch::{self, TrySendError};",
                vec!["super", "super", "dispatch"],
            ),
        ] {
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_rust::LANGUAGE.into())
                .expect("set Rust grammar");
            let tree = parser.parse(source, None).expect("parse nested use tree");
            let imports = rust_import_projection(tree.root_node(), source, "");
            let module = imports
                .iter()
                .find(|import| import.import.module_self)
                .expect("grouped self import projection");
            assert_eq!(
                module
                    .import
                    .path()
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>(),
                expected
            );
            assert_eq!(
                module.import.binding_name().named(),
                expected.last().copied()
            );
        }
    }

    #[test]
    fn import_resolution_handles_roots_aliases_wildcards_and_extern_crates() {
        let temp = tempfile::tempdir().expect("temporary workspace root");
        let file = ProjectFile::new(
            temp.path().canonicalize().expect("absolute workspace root"),
            "src/lib.rs",
        );
        let cases = [
            (
                structured_import(
                    "use crate::model::Item as Renamed;",
                    &["crate", "model", "Item"],
                    StructuredImportPathKind::Namespace,
                    false,
                ),
                "app.inner",
                Some("model.Item"),
            ),
            (
                structured_import(
                    "use self::model::*;",
                    &["self", "model"],
                    StructuredImportPathKind::Namespace,
                    true,
                ),
                "app.inner",
                Some("app.inner.model"),
            ),
            (
                structured_import(
                    "use super::model::Item;",
                    &["super", "model", "Item"],
                    StructuredImportPathKind::Namespace,
                    false,
                ),
                "app.inner",
                Some("app.model.Item"),
            ),
            (
                structured_import(
                    "extern crate model;",
                    &["model"],
                    StructuredImportPathKind::ExternCrate,
                    false,
                ),
                "app.inner",
                None,
            ),
        ];

        for (import, package, expected) in cases {
            assert_eq!(
                resolve_rust_import_fq_name(&file, package, &import),
                expected.map(str::to_string),
                "structured import path {:?}",
                import.path.as_ref().expect("test import path").segments
            );
        }
    }
}

#[cfg(test)]
mod use_grammar_boundary {
    use super::*;
    use crate::test_helpers::{PATH_GRAMMAR_SOURCE, grammar_node, parse_rust};

    #[test]
    fn use_tree_grammar_fields_and_byte_spans() {
        let source = PATH_GRAMMAR_SOURCE;
        let tree = parse_rust(source);
        let root = tree.root_node();
        assert!(!root.has_error());
        // Every field below is prescribed by the pinned grammar, independently
        // of the import walk. Unfielded use-list leaves are checked below too.
        for (kind, start, end, text, field, child_kind, a, b, child_text) in [
            (
                "use_declaration",
                41,
                110,
                "use crate::{self, r#type as Alias, nest::{self as Here, \u{0394} as _, *}};",
                "argument",
                "scoped_use_list",
                45,
                109,
                "crate::{self, r#type as Alias, nest::{self as Here, \u{0394} as _, *}}",
            ),
            (
                "scoped_use_list",
                45,
                109,
                "crate::{self, r#type as Alias, nest::{self as Here, \u{0394} as _, *}}",
                "path",
                "crate",
                45,
                50,
                "crate",
            ),
            (
                "scoped_use_list",
                76,
                108,
                "nest::{self as Here, \u{0394} as _, *}",
                "path",
                "identifier",
                76,
                80,
                "nest",
            ),
            (
                "scoped_use_list",
                76,
                108,
                "nest::{self as Here, \u{0394} as _, *}",
                "list",
                "use_list",
                82,
                108,
                "{self as Here, \u{0394} as _, *}",
            ),
            (
                "use_as_clause",
                59,
                74,
                "r#type as Alias",
                "path",
                "identifier",
                59,
                65,
                "r#type",
            ),
            (
                "use_as_clause",
                59,
                74,
                "r#type as Alias",
                "alias",
                "identifier",
                69,
                74,
                "Alias",
            ),
            (
                "use_as_clause",
                83,
                95,
                "self as Here",
                "path",
                "self",
                83,
                87,
                "self",
            ),
            (
                "use_as_clause",
                83,
                95,
                "self as Here",
                "alias",
                "identifier",
                91,
                95,
                "Here",
            ),
            (
                "use_as_clause",
                97,
                104,
                "\u{0394} as _",
                "path",
                "identifier",
                97,
                99,
                "\u{0394}",
            ),
            (
                "use_as_clause",
                97,
                104,
                "\u{0394} as _",
                "alias",
                "identifier",
                103,
                104,
                "_",
            ),
            (
                "scoped_identifier",
                115,
                127,
                "::dep::r#mod",
                "path",
                "scoped_identifier",
                115,
                120,
                "::dep",
            ),
            (
                "scoped_identifier",
                115,
                127,
                "::dep::r#mod",
                "name",
                "identifier",
                122,
                127,
                "r#mod",
            ),
        ] {
            let parent = grammar_node(root, kind, start, end, text);
            let child = grammar_node(root, child_kind, a, b, child_text);
            assert_eq!(parent.child_by_field_name(field), Some(child));
        }
        let wrapped = grammar_node(
            root,
            "use_declaration",
            41,
            110,
            "use crate::{self, r#type as Alias, nest::{self as Here, \u{0394} as _, *}};",
        );
        let wrapper = wrapped.parent().unwrap();
        assert_eq!(wrapper.kind(), "declaration_with_attribute");
        assert_eq!(wrapper.byte_range(), 28..110);
        assert_eq!(wrapper.child_by_field_name("declaration"), Some(wrapped));
        let attributes = grammar_node(root, "attributes", 28, 40, "#[cfg(test)]");
        assert_eq!(wrapper.child_by_field_name("attributes"), Some(attributes));
        assert_eq!(
            outer_attributes(wrapped).next().unwrap().byte_range(),
            28..40
        );
        assert_eq!(outer_attributes(wrapped).count(), 1);
        assert_eq!(
            rust_import_body(&source[wrapped.byte_range()]),
            Some("crate::{self, r#type as Alias, nest::{self as Here, \u{0394} as _, *}}")
        );
        let absolute = grammar_node(root, "use_declaration", 111, 128, "use ::dep::r#mod;");
        assert_eq!(
            rust_import_body(&source[absolute.byte_range()]),
            Some("::dep::r#mod")
        );

        // Paths, target tokens, alias tokens and binding names are handwritten
        // expansions of the source use tree; no name resolution is involved.
        let expected = [
            (
                vec!["crate"],
                Some(("self", 53, 57, "self")),
                None,
                Some("crate"),
            ),
            (
                vec!["crate", "type"],
                Some(("identifier", 59, 65, "r#type")),
                Some((69, 74, "Alias")),
                Some("Alias"),
            ),
            (
                vec!["crate", "nest"],
                Some(("self", 83, 87, "self")),
                Some((91, 95, "Here")),
                Some("Here"),
            ),
            (
                vec!["crate", "nest", "\u{0394}"],
                Some(("identifier", 97, 99, "\u{0394}")),
                Some((103, 104, "_")),
                None,
            ),
            (vec!["crate", "nest"], None, None, None),
            (
                vec!["dep", "mod"],
                Some(("identifier", 122, 127, "r#mod")),
                None,
                Some("mod"),
            ),
        ];
        let imports = rust_import_projection_with_source_nodes(root, source, "");
        assert_eq!(imports.len(), expected.len());
        for ((projected, nodes), (path, target, alias, binder)) in imports.iter().zip(expected) {
            assert_eq!(projected.import.path(), path);
            assert_eq!(projected.import.binding_name().named(), binder);
            assert_eq!(projected.import.binding_name().is_glob(), target.is_none());
            let focused = target.map(|(kind, a, b, text)| grammar_node(root, kind, a, b, text));
            assert_eq!(nodes.target, focused);
            assert_eq!(
                nodes.alias,
                alias.map(|(a, b, text)| grammar_node(root, "identifier", a, b, text))
            );
            let focused =
                focused.unwrap_or_else(|| grammar_node(root, "use_wildcard", 106, 107, "*"));
            let written = rust_focused_use_path(focused, source).expect("use path");
            assert_eq!(written.segments, path);
            assert_eq!(written.full_path, path.join("::"));
            assert_eq!(
                (written.root.start_byte(), written.root.end_byte()),
                if path[0] == "dep" {
                    (115, 120)
                } else {
                    (45, 50)
                }
            );
        }
        // The low-level path walkers return only the structurally selected
        // path's own tokens, with normalized names and original UTF-8 coordinates.
        for (kind, a, b, text, expected) in [
            ("identifier", 97, 99, "\u{0394}", vec![("\u{0394}", 97, 99)]),
            (
                "scoped_identifier",
                115,
                127,
                "::dep::r#mod",
                vec![("dep", 117, 120), ("mod", 122, 127)],
            ),
            ("identifier", 59, 65, "r#type", vec![("type", 59, 65)]),
        ] {
            let node = grammar_node(root, kind, a, b, text);
            assert_eq!(
                rust_use_path_segments(node, source),
                expected.iter().map(|v| v.0).collect::<Vec<_>>()
            );
            let segments = rust_use_path_segments_with_spans(node, source);
            assert_eq!(
                segments
                    .iter()
                    .map(|s| (s.name.as_str(), s.span.start_byte, s.span.end_byte))
                    .collect::<Vec<_>>(),
                expected
            );
            for segment in segments {
                assert_eq!(
                    segment.node.byte_range(),
                    segment.span.start_byte..segment.span.end_byte
                );
            }
        }
        assert!(
            rust_focused_use_path(grammar_node(root, "identifier", 339, 344, "value"), source)
                .is_none()
        );
    }
}

#[cfg(test)]
mod qs3_anchor_contract {
    use super::*;

    #[test]
    fn qs3_resolved_mount_anchor_table() {
        // The mount contract compares complete components, not string prefixes.
        for (specifier, resolved, file, expected) in [
            (
                "crate::inner",
                "pkg.inner",
                "pkg.nested",
                RustModuleAnchor::Crate,
            ),
            (
                "::crate::inner",
                "pkg.inner",
                "pkg.nested",
                RustModuleAnchor::Crate,
            ),
            (
                "super",
                "pkg",
                "pkg.nested",
                RustModuleAnchor::OwnModule { pop: 1 },
            ),
            (
                "self",
                "pkg.nested",
                "pkg.nested",
                RustModuleAnchor::OwnModule { pop: 0 },
            ),
            (
                "child",
                "pkg.nested.child",
                "pkg.nested",
                RustModuleAnchor::OwnModule { pop: 0 },
            ),
            (
                "other",
                "pkg.other",
                "pkg.nested",
                RustModuleAnchor::External,
            ),
            ("other", "a.bc", "a.b", RustModuleAnchor::External),
        ] {
            let rooted = rust_module_specifier_is_crate_rooted(specifier);
            assert_eq!(rooted, matches!(expected, RustModuleAnchor::Crate));
            assert_eq!(
                rust_anchor_for_resolved_package(resolved, file, rooted),
                expected
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13333: variants of a pub(super)/pub(crate) enum were treated as private"
    )]
    fn enum_variant_visibility_inherits_owner_and_survives_malformed_syntax() {
        use crate::test_helpers::parse_rust;

        fn collect_variants(root: Node<'_>) -> Vec<Node<'_>> {
            let mut variants = Vec::new();
            let mut stack = vec![root];
            while let Some(node) = stack.pop() {
                if node.kind() == "enum_variant" {
                    variants.push(node);
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            variants
        }

        use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
        for (source, expected, declared) in [
            (
                "enum Mode { Idle }",
                RustVisibility::Private,
                DeclaredVisibility::Private,
            ),
            (
                "pub(self) enum Mode { Idle }",
                RustVisibility::SelfModule,
                DeclaredVisibility::Private,
            ),
            (
                "pub enum Mode { Idle }",
                RustVisibility::Public,
                DeclaredVisibility::Public,
            ),
            (
                "pub(crate) enum Mode { Idle }",
                RustVisibility::Crate,
                DeclaredVisibility::CrateOrModule,
            ),
            (
                "pub(super) enum Mode { Idle }",
                RustVisibility::SuperModule,
                DeclaredVisibility::CrateOrModule,
            ),
            (
                "pub(in super::host) enum Mode { Idle }",
                RustVisibility::InPath(vec!["super".to_string(), "host".to_string()]),
                DeclaredVisibility::CrateOrModule,
            ),
        ] {
            let tree = parse_rust(source);
            let variants = collect_variants(tree.root_node());
            assert_eq!(variants.len(), 1, "{source}");
            let visibility = rust_item_visibility(variants[0], source);
            assert_eq!(visibility, expected, "{source}");
            assert_eq!(
                crate::declaration_properties::declared_visibility(&visibility),
                declared,
                "{source}"
            );
        }

        let mut saw_detached_variant = false;
        for malformed in [
            "pub enum { Variant(u32), }",
            "pub(super) enum Broken Variant(u32), Other { x: i32 } }",
            "enum Partial { Variant(u32), fn stray() {",
            "pub enum MissingBrace { Variant = 1",
            "impl Thing { Variant(u32), }",
        ] {
            let tree = parse_rust(malformed);
            let mut stack = vec![tree.root_node()];
            while let Some(node) = stack.pop() {
                let visibility = rust_item_visibility(node, malformed);
                if node.kind() == "enum_variant"
                    && node
                        .parent()
                        .and_then(|parent| parent.parent())
                        .is_none_or(|owner| owner.kind() != "enum_item")
                {
                    saw_detached_variant = true;
                    assert_eq!(visibility, RustVisibility::Private, "{malformed}");
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
        }
        assert!(
            saw_detached_variant,
            "at least one malformed input recovers a detached enum_variant"
        );
    }

    #[test]
    fn extern_crate_macro_use_scope_classifies_all_ast_forms() {
        let classify = |source: &str| {
            let tree = crate::test_helpers::parse_rust(source);
            let projected = rust_import_projection(tree.root_node(), source, "");
            assert_eq!(projected.len(), 1, "{source}");
            (
                projected[0].import.is_macro_use,
                projected[0].import.macro_use_scope.clone(),
            )
        };
        let selective = |names: &[&str]| {
            RustExternMacroUseScope::Selective(names.iter().map(|s| (*s).to_owned()).collect())
        };

        assert_eq!(
            classify("extern crate dep;"),
            (false, RustExternMacroUseScope::None)
        );
        assert_eq!(
            classify(
                "#[cfg(unknown)]\n#[allow(unused_extern_crates)]\n#[no_link]\n\
                 #[rustfmt::skip]\n#[cfg_attr(flag, allow(unused))]\nextern crate dep as alias;"
            ),
            (false, RustExternMacroUseScope::None)
        );
        assert_eq!(
            classify("#[macro_use()]\nextern crate dep;"),
            (false, RustExternMacroUseScope::None)
        );
        assert_eq!(
            classify("#[macro_use]\nextern crate dep;"),
            (true, RustExternMacroUseScope::All)
        );
        assert_eq!(
            classify("#[macro_use(foo, bar,)]\nextern crate dep;"),
            (false, selective(&["bar", "foo"]))
        );
        assert_eq!(
            classify("#[macro_use(r#type, r#item)]\nextern crate dep;"),
            (false, selective(&["item", "type"]))
        );
        assert_eq!(
            classify("#[macro_use(foo)]\n#[macro_use(foo, bar)]\nextern crate dep;"),
            (false, selective(&["bar", "foo"]))
        );
        assert_eq!(
            classify("#[macro_use(foo)]\n#[macro_use]\nextern crate dep;"),
            (true, RustExternMacroUseScope::All)
        );
        assert_eq!(
            classify("#[cfg_attr(feature = \"x\", macro_use)]\nextern crate dep;"),
            (false, RustExternMacroUseScope::All)
        );
        assert_eq!(
            classify("#[cfg_attr(feature = \"x\", macro_use(foo))]\nextern crate dep;"),
            (false, selective(&["foo"]))
        );
        assert_eq!(
            classify(
                "#[cfg_attr(feature = \"x\", allow(unused), macro_use(foo), macro_use(bar))]\n\
                 extern crate dep;"
            ),
            (false, selective(&["bar", "foo"]))
        );
        assert_eq!(
            classify(
                "#[cfg_attr(feature = \"x\", cfg_attr(feature = \"y\", macro_use(foo)))]\n\
                 extern crate dep;"
            ),
            (false, selective(&["foo"]))
        );
        assert_eq!(
            classify(
                "#[cfg_attr(feature = \"x\", cfg_attr(feature = \"y\", macro_use))]\n\
                 extern crate dep;"
            ),
            (false, RustExternMacroUseScope::All)
        );
        // Malformed and non-inert attributes fail closed to `All`.
        for fail_closed in [
            "#[cfg_attr(, macro_use(foo))]\nextern crate dep;",
            "#[macro_use(a::b)]\nextern crate dep;",
            "#[macro_use = \"foo\"]\nextern crate dep;",
            "#[macro_use(,)]\nextern crate dep;",
            "#[macro_use(_)]\nextern crate dep;",
            "#[custom_attr]\nextern crate dep;",
            "#[core::prelude::v1::macro_use]\nextern crate dep;",
            "#[cfg_attr(flag, custom_attr)]\nextern crate dep;",
        ] {
            assert_eq!(
                classify(fail_closed),
                (false, RustExternMacroUseScope::All),
                "{fail_closed}"
            );
        }
        assert_eq!(
            classify("#[macro_use]\n#[cfg_attr(, bad)]\nextern crate dep;"),
            (true, RustExternMacroUseScope::All)
        );
    }
}
