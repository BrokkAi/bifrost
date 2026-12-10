//! Syntax-only root binding query types.
//!
//! A binder is conditional on clearing all preceding opaque regions. The
//! caller owns the content read for the plain scope's snapshot. Macro queries
//! report crate-root extern preludes through MacroUseExternCrate, or through
//! AncestorFileMacros when the crate root is in another file. CrateExportedMacros
//! covers exported macros in other files for crate-root module sites.

mod macro_ns;
use brokk_bifrost_core::analyzer::ProjectFile;
use tree_sitter::Node;

use crate::lexical_scope::RustPlainScope;
use crate::prelude::RustEdition;
use crate::std_path_frontier::{RustFrontierNamespace, RustFrontierStableClass, RustOpaqueRegion};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustCrateRootStatus {
    Root,
    NotRoot,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub enum RustRootBindingSiteKind<'tree> {
    Node(Node<'tree>),
    ModuleLevel {
        module: Node<'tree>,
        before: Option<usize>,
    },
}

pub struct RustRootBindingSite<'tree, 'src> {
    pub file: &'src ProjectFile,
    pub plain_scope: &'src RustPlainScope<'tree>,
    pub site: RustRootBindingSiteKind<'tree>,
    pub root: &'src str,
    pub namespace: RustFrontierNamespace,
    /// Facts describe one unit. If selected units disagree, query each unit or
    /// pass None; never apply one unit's answer to the whole file.
    /// None means that the edition is unknown.
    pub edition: Option<RustEdition>,
    /// Facts describe one unit. If selected units disagree, query each unit or
    /// pass Unknown; never apply one unit's answer to the whole file.
    pub crate_root: RustCrateRootStatus,
}

/// Prelude state within this file. When Unknown, callers can establish
/// Active by checking the ancestor modules' `mod` declarations on the path
/// from the crate root, as they do for `AncestorFileMacros`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustPreludeActivation {
    Active,
    Disabled,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustLocalItemKind {
    Module,
    Struct,
    Enum,
    Union,
    Trait,
    TypeAlias,
    Function,
    Const,
    Static,
}

/// Regions a caller must resolve before trusting the binder. MacroUseExternCrate
/// identifies an extern crate whose exported macros must be checked by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustOpaqueRegionKind {
    Glob,
    AttributeMacro,
    Derive,
    ItemMacro,
    StatementMacro,
    /// Ancestor-file textual macros and the crate-root macro-use extern prelude.
    AncestorFileMacros,
    MacroUseExternCrate,
    /// Exported macros from other files in the crate; region is None.
    CrateExportedMacros,
}

#[derive(Clone, Debug)]
pub struct RustRootBindingRegion<'tree> {
    pub region: Option<RustOpaqueRegion<'tree>>,
    pub kind: RustOpaqueRegionKind,
    /// Set for MacroUseExternCrate; its region is None because it needs an export lookup.
    pub extern_crate: Option<Node<'tree>>,
}

#[derive(Clone, Debug)]
pub struct RustRootBindingAnswer<'tree> {
    pub preceding: Box<[RustRootBindingRegion<'tree>]>,
    pub binder: RustRootBinder<'tree>,
}

#[derive(Clone, Debug)]
pub enum RustRootBinder<'tree> {
    /// For Macro, the caller must also resolve preceding extern-crate and ancestor-file
    /// regions, and the standard macro prelude.
    Unbound {
        prelude: RustPreludeActivation,
    },
    Import {
        declaration: Node<'tree>,
        leaf: Node<'tree>,
        source_path: Box<[Box<str>]>,
        rename: Option<Box<str>>,
        binding_name: Box<str>,
        leading_absolute: bool,
    },
    ExternCrate {
        declaration: Node<'tree>,
        crate_name: Box<str>,
        rename: Option<Box<str>>,
        macro_use: bool,
    },
    LocalItem {
        node: Node<'tree>,
        kind: RustLocalItemKind,
    },
    GenericOrSelf {
        node: Node<'tree>,
    },
    LocalVariable {
        pattern: Node<'tree>,
    },
    TextualMacro {
        definition: Node<'tree>,
    },
    Unknown {
        cause: &'static str,
        class: RustFrontierStableClass,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustRootBindingStop {
    Budget,
    Cancelled,
}

/// Charge a bounded syntax walk. A stop never produces a partial answer.
pub(super) fn charge(work: &mut usize, amount: usize) -> Result<(), RustRootBindingStop> {
    *work = work
        .checked_sub(amount)
        .ok_or(RustRootBindingStop::Budget)?;
    Ok(())
}

pub(super) fn check_scope(
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<(), RustRootBindingStop> {
    if cancellation.is_cancelled() {
        return Err(RustRootBindingStop::Cancelled);
    }
    charge(work, 1)
}

pub(super) fn unknown<'tree>(cause: &'static str) -> RustRootBinder<'tree> {
    RustRootBinder::Unknown {
        cause,
        class: RustFrontierStableClass::Content,
    }
}

pub(super) fn name_matches(node: Node<'_>, source: &str, root: &str) -> bool {
    crate::imports::rust_binding_name_matches(
        crate::declarations::rust_node_text(node, source),
        root,
    )
}

/// Inspect attributes attached to a candidate item. Inert builtins do not
/// produce regions; derive and other attributes have distinct frontier kinds.
pub(super) fn item_regions<'tree>(
    item: Node<'tree>,
    source: &str,
    work: &mut usize,
) -> Result<(bool, Vec<RustRootBindingRegion<'tree>>), RustRootBindingStop> {
    let mut cfg = false;
    let mut regions = Vec::new();
    for attribute in crate::syntax::outer_attributes(item) {
        let mut pending = vec![attribute];
        while let Some(node) = pending.pop() {
            charge(work, 1)?;
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                charge(work, 1)?;
                pending.push(child);
            }
        }
        let path = attribute.named_child(0).and_then(|a| a.named_child(0));
        let conditional =
            path.is_some_and(|p| crate::syntax::rust_attribute_path_is(p, source, "cfg_attr"));
        cfg |= crate::syntax::attribute_item_is_cfg(attribute, source) || conditional;
        let effective =
            crate::resolution::rust_effective_attributes(std::iter::once(attribute), source);
        let Some(effective) = effective else {
            regions.push(RustRootBindingRegion {
                region: Some(RustOpaqueRegion::Item { node: item }),
                kind: RustOpaqueRegionKind::AttributeMacro,
                extern_crate: None,
            });
            continue;
        };
        for attr in effective {
            charge(work, 1)?;
            let name = (attr.path.len() == 1)
                .then(|| crate::declarations::rust_node_text(attr.path[0], source));
            let kind = match name {
                Some("cfg") => None,
                Some("derive") => Some(RustOpaqueRegionKind::Derive),
                Some("test")
                    if crate::lexical_scope::rust_test_attribute_unshadowed_bounded(
                        item.parent().unwrap_or(item),
                        source,
                        &mut |n| charge(work, n),
                    )? =>
                {
                    None
                }
                Some(name)
                    if crate::lexical_scope::rust_inert_type_scope_attribute(name)
                        || matches!(name, "macro_use" | "no_implicit_prelude") =>
                {
                    None
                }
                _ => Some(RustOpaqueRegionKind::AttributeMacro),
            };
            if let Some(kind) = kind {
                regions.push(RustRootBindingRegion {
                    region: Some(RustOpaqueRegion::Item { node: item }),
                    kind,
                    extern_crate: None,
                });
            }
        }
    }
    Ok((cfg, regions))
}

pub(super) fn effective_attribute(item: Node<'_>, source: &str, name: &str) -> bool {
    crate::resolution::rust_item_effective_attributes(item, source).is_none_or(|attrs| {
        attrs.iter().any(|attr| {
            attr.path.len() == 1
                && crate::declarations::rust_node_text(attr.path[0], source) == name
        })
    })
}

pub(super) fn enclosing_attribute_macro(
    node: Node<'_>,
    source: &str,
    work: &mut usize,
) -> Result<bool, RustRootBindingStop> {
    if !matches!(
        node.kind(),
        "mod_item"
            | "function_item"
            | "function_signature_item"
            | "impl_item"
            | "trait_item"
            | "struct_item"
            | "enum_item"
            | "union_item"
            | "type_item"
            | "const_item"
            | "static_item"
            | "foreign_mod_item"
    ) {
        return Ok(false);
    }
    let (_, regions) = item_regions(node, source, work)?;
    // A conditional attribute can expand to an attribute macro.
    if crate::syntax::outer_attributes(node).any(|attr| {
        attr.named_child(0)
            .and_then(|a| a.named_child(0))
            .is_some_and(|p| crate::syntax::rust_attribute_path_is(p, source, "cfg_attr"))
    }) {
        return Ok(true);
    }
    Ok(regions
        .iter()
        .any(|region| region.kind == RustOpaqueRegionKind::AttributeMacro))
}

pub(super) struct ScopeBindings<'tree> {
    pub binder: Option<RustRootBinder<'tree>>,
    pub regions: Vec<RustRootBindingRegion<'tree>>,
    pub macro_use_extern: bool,
}

fn offer_binder<'tree>(slot: &mut Option<RustRootBinder<'tree>>, candidate: RustRootBinder<'tree>) {
    use brokk_bifrost_core::analyzer::derivation_cause::reason;
    *slot = Some(match slot.take() {
        Some(previous @ RustRootBinder::Unknown { .. }) => previous,
        Some(_) => unknown(reason::RUST_ROOT_BINDING_AMBIGUOUS),
        None => candidate,
    });
}

/// Scan the direct items in one block or module body, retaining regions that
/// may add a competing binder. Named imports take precedence over same-scope
/// globs; other opaque regions remain conditional even with a named binder.
pub(super) fn scan_scope<'tree>(
    scope: Node<'tree>,
    site: &RustRootBindingSite<'tree, '_>,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<ScopeBindings<'tree>, RustRootBindingStop> {
    use crate::imports::RustImportBindingName;
    use brokk_bifrost_core::analyzer::derivation_cause::reason;
    check_scope(work, cancellation)?;
    let source = site.plain_scope.source();
    let mut binder = None;
    let mut regions = Vec::new();
    let mut globs = Vec::new();
    let mut glob_unknown = None;
    let mut macro_use_extern = false;
    let mut cursor = scope.walk();
    let mut pending = Vec::new();
    for child in scope.named_children(&mut cursor) {
        charge(work, 1)?;
        pending.push((child, false));
    }
    pending.reverse();
    while let Some((raw, inherited_cfg)) = pending.pop() {
        charge(work, 1)?;
        let item = crate::syntax::unwrap_attributes(raw);
        let (own_cfg, mut attributes) = item_regions(item, source, work)?;
        let cfg = inherited_cfg || own_cfg;
        if item.kind() == "foreign_mod_item"
            && site.namespace == RustFrontierNamespace::Value
            && let Some(body) = item.child_by_field_name("body")
        {
            charge(work, 1)?;
            let mut cursor = body.walk();
            let mut children = Vec::new();
            for child in body.named_children(&mut cursor) {
                charge(work, 1)?;
                children.push((child, cfg));
            }
            children.reverse();
            pending.extend(children);
        }
        if cfg && !attributes.is_empty() {
            binder = Some(unknown(reason::RUST_ROOT_BINDING_CFG));
        }
        regions.append(&mut attributes);
        if item.kind() == "use_declaration" {
            let leaves = crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
                item,
                source,
                |n| charge(work, n),
            )?;
            for leaf in leaves {
                let import = leaf.import;
                let binding = import.binding_name();
                let matches = matches!(&binding, RustImportBindingName::Named(name) if crate::imports::rust_binding_name_matches(name, site.root));
                if !matches && !binding.is_glob() {
                    continue;
                }
                if cfg {
                    if binding.is_glob() {
                        glob_unknown = Some(reason::RUST_ROOT_BINDING_CFG);
                    } else {
                        offer_binder(&mut binder, unknown(reason::RUST_ROOT_BINDING_CFG));
                    }
                    continue;
                }
                let edition_cause = match site.edition {
                    Some(RustEdition::E2015) => Some(reason::RUST_ROOT_BINDING_EDITION_2015),
                    None => Some(reason::RUST_ROOT_BINDING_EDITION_UNKNOWN),
                    _ => None,
                };
                if let Some(cause) = edition_cause {
                    if binding.is_glob() {
                        glob_unknown = Some(cause);
                    } else {
                        offer_binder(&mut binder, unknown(cause));
                    }
                    continue;
                }
                let path: Box<[Box<str>]> =
                    import.path().iter().map(|s| s.as_str().into()).collect();
                if binding.is_glob() {
                    globs.push(RustRootBindingRegion {
                        region: Some(RustOpaqueRegion::Glob {
                            declaration: item,
                            path,
                            leading_absolute: import.info.is_global,
                        }),
                        kind: RustOpaqueRegionKind::Glob,
                        extern_crate: None,
                    });
                } else if let RustImportBindingName::Named(name) = binding {
                    let target = leaf.target.expect("named import has target");
                    offer_binder(
                        &mut binder,
                        RustRootBinder::Import {
                            declaration: item,
                            leaf: leaf.alias.and_then(|a| a.parent()).unwrap_or(target),
                            source_path: path,
                            rename: import.info.alias.as_deref().map(Into::into),
                            binding_name: name.as_ref().into(),
                            leading_absolute: import.info.is_global,
                        },
                    );
                }
            }
        } else if crate::lexical_scope::rust_item_macro_invocation(item) {
            if cfg {
                binder = Some(unknown(reason::RUST_ROOT_BINDING_CFG));
            }
            regions.push(RustRootBindingRegion {
                region: Some(RustOpaqueRegion::Item { node: item }),
                extern_crate: None,
                kind: if scope.kind() == "block" {
                    RustOpaqueRegionKind::StatementMacro
                } else {
                    RustOpaqueRegionKind::ItemMacro
                },
            });
        } else if item.kind() == "extern_crate_declaration" {
            let is_macro_use = effective_attribute(item, source, "macro_use");
            let (_, possible) = crate::imports::rust_extern_crate_macro_use(item, source);
            let possible = is_macro_use || match possible {
                brokk_bifrost_core::analyzer::rust_facts::RustExternMacroUseScope::None => false,
                brokk_bifrost_core::analyzer::rust_facts::RustExternMacroUseScope::All => true,
                brokk_bifrost_core::analyzer::rust_facts::RustExternMacroUseScope::Selective(
                    names,
                ) => names
                    .iter()
                    .any(|name| crate::imports::rust_binding_name_matches(name, site.root)),
            };
            macro_use_extern |= possible;
            if possible && site.namespace == RustFrontierNamespace::Macro {
                regions.push(RustRootBindingRegion {
                    region: None,
                    kind: RustOpaqueRegionKind::MacroUseExternCrate,
                    extern_crate: Some(item),
                });
            }
            if site.namespace == RustFrontierNamespace::Type
                && let Some(name) = item.child_by_field_name("name")
            {
                let alias = item.child_by_field_name("alias");
                if name_matches(alias.unwrap_or(name), source, site.root) {
                    offer_binder(
                        &mut binder,
                        if cfg {
                            unknown(reason::RUST_ROOT_BINDING_CFG)
                        } else {
                            RustRootBinder::ExternCrate {
                                declaration: item,
                                crate_name: crate::declarations::rust_node_text(name, source)
                                    .into(),
                                rename: alias
                                    .map(|a| crate::declarations::rust_node_text(a, source).into()),
                                macro_use: is_macro_use,
                            }
                        },
                    );
                }
            }
        } else if let Some(kind) = local_item_kind(item, site.namespace)
            && item
                .child_by_field_name("name")
                .is_some_and(|n| name_matches(n, source, site.root))
        {
            offer_binder(
                &mut binder,
                if cfg {
                    unknown(reason::RUST_ROOT_BINDING_CFG)
                } else {
                    RustRootBinder::LocalItem { node: item, kind }
                },
            );
        }
    }
    if binder.is_none() {
        if let Some(cause) = glob_unknown {
            binder = Some(unknown(cause));
        }
        regions.extend(globs);
    }
    Ok(ScopeBindings {
        binder,
        regions,
        macro_use_extern,
    })
}

fn local_item_kind(item: Node<'_>, namespace: RustFrontierNamespace) -> Option<RustLocalItemKind> {
    use RustFrontierNamespace::{Type, Value};
    use RustLocalItemKind::*;
    match (item.kind(), namespace) {
        ("mod_item", Type) => Some(Module),
        ("struct_item", Type) => Some(Struct),
        ("struct_item", Value)
            if item
                .child_by_field_name("body")
                .is_none_or(|b| b.kind() == "ordered_field_declaration_list") =>
        {
            Some(Struct)
        }
        ("enum_item", Type) => Some(Enum),
        ("union_item", Type) => Some(Union),
        ("trait_item", Type) => Some(Trait),
        ("type_item", Type) => Some(TypeAlias),
        ("function_item" | "function_signature_item", Value) => Some(Function),
        ("const_item", Value) => Some(Const),
        ("static_item", Value) => Some(Static),
        _ => None,
    }
}

/// Ask what binds a root in the caller's syntax snapshot.
pub fn rust_root_binding_bounded<'tree>(
    site: &RustRootBindingSite<'tree, '_>,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<RustRootBindingAnswer<'tree>, RustRootBindingStop> {
    use brokk_bifrost_core::analyzer::derivation_cause::reason;
    if site.namespace == RustFrontierNamespace::Macro {
        return macro_ns::macro_root_binding(site, work, cancellation);
    }
    let start = match site.site {
        RustRootBindingSiteKind::Node(node) => node,
        RustRootBindingSiteKind::ModuleLevel { module, .. } => module,
    };
    let mut preceding = Vec::new();
    let finish = |binder, preceding: Vec<_>| RustRootBindingAnswer {
        binder,
        preceding: preceding.into_boxed_slice(),
    };
    let mut ancestor = Some(start);
    while let Some(node) = ancestor {
        check_scope(work, cancellation)?;
        if node.kind() == "token_tree" {
            return Ok(finish(
                unknown(reason::RUST_ROOT_BINDING_TOKEN_TREE),
                preceding,
            ));
        }
        if enclosing_attribute_macro(node, site.plain_scope.source(), work)? {
            return Ok(finish(
                unknown(reason::RUST_ROOT_BINDING_SITE_INSIDE_ATTRIBUTE_MACRO),
                preceding,
            ));
        }
        ancestor = node.parent();
        if ancestor.is_none() {
            assert_eq!(
                node.id(),
                site.plain_scope.root().id(),
                "site must belong to plain scope"
            );
        }
    }
    if matches!(site.root, "crate" | "self" | "super" | "$crate") {
        return Ok(finish(
            unknown(reason::RUST_ROOT_BINDING_KEYWORD),
            preceding,
        ));
    }
    let mut current = Some(start);
    let mut skip_outer_values = false;
    let mut passed_item = false;
    let module_level = matches!(site.site, RustRootBindingSiteKind::ModuleLevel { .. });
    while let Some(node) = current {
        check_scope(work, cancellation)?;
        if node.kind() == "token_tree" {
            return Ok(finish(
                unknown(reason::RUST_ROOT_BINDING_TOKEN_TREE),
                preceding,
            ));
        }
        if !skip_outer_values
            && site.namespace == RustFrontierNamespace::Value
            && matches!(
                node.kind(),
                "match_arm" | "for_expression" | "let_condition" | "closure_expression"
            )
        {
            if let Some(pattern) = node.child_by_field_name("pattern")
                && pattern_contains(pattern, site, work)?
            {
                return Ok(finish(RustRootBinder::LocalVariable { pattern }, preceding));
            }
            if node.kind() == "closure_expression"
                && let Some(binding) = generic_or_parameter(node, site, work)?
            {
                return Ok(finish(binding, preceding));
            }
        }
        if !skip_outer_values
            && site.namespace == RustFrontierNamespace::Value
            && matches!(node.kind(), "if_expression" | "while_expression")
            && let Some(condition) = node.child_by_field_name("condition")
        {
            let mut pending = vec![condition];
            while let Some(part) = pending.pop() {
                charge(work, 1)?;
                if part.kind() == "let_condition"
                    && crate::lexical_scope::let_condition_visibility_end(part).is_some()
                    && let Some(pattern) = part.child_by_field_name("pattern")
                    && pattern_contains(pattern, site, work)?
                {
                    return Ok(finish(RustRootBinder::LocalVariable { pattern }, preceding));
                }
                if matches!(part.kind(), "let_chain" | "parenthesized_expression") {
                    let mut cursor = part.walk();
                    for child in part.named_children(&mut cursor) {
                        charge(work, 1)?;
                        pending.push(child);
                    }
                }
            }
        }
        if node.kind() == "mod_item"
            && node != start
            && node.parent().is_some_and(|p| p.kind() == "block")
        {
            break;
        }
        if site.root == "Self"
            && matches!(
                node.kind(),
                "struct_item" | "enum_item" | "union_item" | "trait_item" | "impl_item"
            )
        {
            return Ok(finish(RustRootBinder::GenericOrSelf { node }, preceding));
        }
        if matches!(
            node.kind(),
            "function_item"
                | "function_signature_item"
                | "impl_item"
                | "trait_item"
                | "struct_item"
                | "enum_item"
                | "union_item"
                | "type_item"
        ) {
            if !skip_outer_values && let Some(found) = generic_or_parameter(node, site, work)? {
                return Ok(finish(found, preceding));
            }
            if matches!(node.kind(), "function_item" | "impl_item") {
                passed_item = true;
            }
        }
        let scope = match node.kind() {
            "source_file" | "block" => Some(node),
            "mod_item" if node == start && module_level => node.child_by_field_name("body"),
            "declaration_list" if node.parent().is_some_and(|p| p.kind() == "mod_item") => {
                Some(node)
            }
            _ => None,
        };
        if let Some(scope) = scope {
            if scope.kind() == "block" && passed_item {
                skip_outer_values = true;
            }
            let local = if site.namespace == RustFrontierNamespace::Value
                && !skip_outer_values
                && scope.kind() == "block"
            {
                local_pattern(scope, site, work)?
            } else {
                None
            };
            let mut found = scan_scope(scope, site, work, cancellation)?;
            if local.is_some() {
                found
                    .regions
                    .retain(|r| r.kind != RustOpaqueRegionKind::Glob);
            }
            preceding.extend(found.regions);
            if let Some(binder) = local {
                return Ok(finish(binder, preceding));
            }
            if let Some(binder) = found.binder {
                return Ok(finish(binder, preceding));
            }
            if scope.kind() != "block" || module_level {
                break;
            }
        }
        current = node.parent();
    }
    if site.root == "Self" {
        return Ok(finish(
            unknown(reason::RUST_ROOT_BINDING_KEYWORD),
            preceding,
        ));
    }
    Ok(finish(
        RustRootBinder::Unbound {
            prelude: prelude_activation(
                start,
                site.plain_scope.source(),
                site.crate_root,
                work,
                cancellation,
            )?,
        },
        preceding,
    ))
}

fn generic_or_parameter<'tree>(
    item: Node<'tree>,
    site: &RustRootBindingSite<'tree, '_>,
    work: &mut usize,
) -> Result<Option<RustRootBinder<'tree>>, RustRootBindingStop> {
    let source = site.plain_scope.source();
    if let Some(params) = item.child_by_field_name("type_parameters") {
        let mut cursor = params.walk();
        for param in params.named_children(&mut cursor) {
            charge(work, 1)?;
            if let Some(name) = param.child_by_field_name("name")
                && name_matches(name, source, site.root)
            {
                let candidate = match (param.kind(), site.namespace) {
                    ("type_parameter", RustFrontierNamespace::Type) => {
                        Some(RustRootBinder::GenericOrSelf { node: param })
                    }
                    ("const_parameter", RustFrontierNamespace::Value) => {
                        Some(RustRootBinder::LocalVariable { pattern: name })
                    }
                    _ => None,
                };
                if candidate.is_some() && item_regions(param, source, work)?.0 {
                    return Ok(Some(unknown(brokk_bifrost_core::analyzer::derivation_cause::reason::RUST_ROOT_BINDING_CFG)));
                }
                if candidate.is_some() {
                    return Ok(candidate);
                }
            }
        }
    }
    if site.namespace == RustFrontierNamespace::Value
        && let Some(params) = item.child_by_field_name("parameters")
    {
        let mut cursor = params.walk();
        for param in params.named_children(&mut cursor) {
            charge(work, 1)?;
            if let Some(pattern) = param
                .child_by_field_name("pattern")
                .or_else(|| (item.kind() == "closure_expression").then_some(param))
                && pattern_contains(pattern, site, work)?
            {
                return Ok(Some(if item_regions(param, source, work)?.0 {
                    unknown(brokk_bifrost_core::analyzer::derivation_cause::reason::RUST_ROOT_BINDING_CFG)
                } else {
                    RustRootBinder::LocalVariable { pattern }
                }));
            }
        }
    }
    Ok(None)
}

fn pattern_contains(
    pattern: Node<'_>,
    site: &RustRootBindingSite<'_, '_>,
    work: &mut usize,
) -> Result<bool, RustRootBindingStop> {
    // Reserve traversal work before the shared visitor schedules children.
    let mut pending = vec![pattern];
    while let Some(node) = pending.pop() {
        charge(work, 1)?;
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            charge(work, 1)?;
            pending.push(child);
        }
    }
    crate::lexical_scope::visit_pattern_binding_identifiers(
        pattern,
        &mut |n| charge(work, n),
        &mut |node| {
            if name_matches(node, site.plain_scope.source(), site.root) {
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            }
        },
    )
}

fn local_pattern<'tree>(
    scope: Node<'tree>,
    site: &RustRootBindingSite<'tree, '_>,
    work: &mut usize,
) -> Result<Option<RustRootBinder<'tree>>, RustRootBindingStop> {
    let mut cursor = scope.walk();
    for raw in scope.named_children(&mut cursor) {
        charge(work, 1)?;
        let node = crate::syntax::unwrap_attributes(raw);
        if node.kind() != "let_declaration" {
            continue;
        }
        if let Some(pattern) = node.child_by_field_name("pattern")
            && pattern_contains(pattern, site, work)?
        {
            let (cfg, _) = item_regions(node, site.plain_scope.source(), work)?;
            return Ok(Some(if cfg {
                unknown(
                    brokk_bifrost_core::analyzer::derivation_cause::reason::RUST_ROOT_BINDING_CFG,
                )
            } else {
                RustRootBinder::LocalVariable { pattern }
            }));
        }
    }
    Ok(None)
}

pub(super) fn prelude_activation(
    start: Node<'_>,
    source: &str,
    crate_root: RustCrateRootStatus,
    work: &mut usize,
    cancellation: &brokk_bifrost_core::CancellationToken,
) -> Result<RustPreludeActivation, RustRootBindingStop> {
    let mut current = if start.kind() == "mod_item" {
        start.child_by_field_name("body").or(Some(start))
    } else {
        Some(start)
    };
    let mut result = if crate_root == RustCrateRootStatus::Root {
        RustPreludeActivation::Active
    } else {
        RustPreludeActivation::Unknown
    };
    while let Some(node) = current {
        check_scope(work, cancellation)?;
        if node.kind() == "mod_item" {
            let (cfg, _) = item_regions(node, source, work)?;
            if crate::imports::rust_item_attribute(node, source, "no_implicit_prelude").is_some() {
                if cfg {
                    result = RustPreludeActivation::Unknown;
                } else {
                    return Ok(RustPreludeActivation::Disabled);
                }
            }
        }
        if matches!(node.kind(), "source_file" | "declaration_list") {
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                charge(work, 1)?;
                if child.kind() != "inner_attribute_item" {
                    continue;
                }
                let Some(attrs) =
                    crate::resolution::rust_effective_attributes(std::iter::once(child), source)
                else {
                    result = RustPreludeActivation::Unknown;
                    continue;
                };
                for attr in attrs {
                    charge(work, 1)?;
                    if attr.from_cfg_attr {
                        result = RustPreludeActivation::Unknown;
                        continue;
                    }
                    if attr.path.len() == 1
                        && crate::declarations::rust_node_text(attr.path[0], source)
                            == "no_implicit_prelude"
                    {
                        return Ok(RustPreludeActivation::Disabled);
                    }
                }
            }
        }
        current = node.parent();
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexical_scope::{RustLexicalCaches, parse_rust_tree_uncached};
    use brokk_bifrost_core::CancellationToken;
    use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect};
    use brokk_bifrost_core::analyzer::prepared_syntax::{
        PreparedSourceOrigin, PreparedSyntaxSource, PreparedSyntaxTree,
    };
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use std::sync::Arc;

    pub(super) fn query(
        source: &str,
        root: &str,
        namespace: RustFrontierNamespace,
        edition: Option<RustEdition>,
        module: bool,
        check: impl FnOnce(RustRootBindingAnswer<'_>),
    ) {
        let tree = parse_rust_tree_uncached(source).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            tree,
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::for_tests());
        let scope = RustPlainScope::new(&prepared, &caches);
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp/project"),
            "src/lib.rs",
        );
        let root_node = prepared.tree().root_node();
        let mut stack = vec![root_node];
        let mut target = root_node;
        while let Some(n) = stack.pop() {
            if matches!(n.kind(), "identifier" | "type_identifier")
                && crate::declarations::rust_node_text(n, source) == "marker"
            {
                target = n;
                break;
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: if module {
                RustRootBindingSiteKind::ModuleLevel {
                    module: root_node,
                    before: None,
                }
            } else {
                RustRootBindingSiteKind::Node(target)
            },
            root,
            namespace,
            edition,
            crate_root: RustCrateRootStatus::Root,
        };
        assert!(matches!(
            rust_root_binding_bounded(&site, &mut 0, &CancellationToken::new()),
            Err(RustRootBindingStop::Budget)
        ));
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(matches!(
            rust_root_binding_bounded(&site, &mut 1_000_000, &cancelled),
            Err(RustRootBindingStop::Cancelled)
        ));
        check(rust_root_binding_bounded(&site, &mut 1_000_000, &CancellationToken::new()).unwrap());
    }

    #[test]
    fn root_binding_imports_and_regions() {
        use RustFrontierNamespace::Type;
        for source in [
            "use dep::Root; use other::*; fn marker() {}",
            "use other::*; struct Root; fn marker() {}",
        ] {
            query(source, "Root", Type, Some(RustEdition::E2021), false, |a| {
                assert!(matches!(
                    a.binder,
                    RustRootBinder::Import { .. } | RustRootBinder::LocalItem { .. }
                ));
                assert!(a.preceding.is_empty());
            });
        }
        query(
            "use dep::Root; fn f() { use other::*; marker(); }",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(a.binder, RustRootBinder::Import { .. }));
                assert_eq!(a.preceding[0].kind, RustOpaqueRegionKind::Glob);
            },
        );
        query(
            "use ::dep::{one, two as Root}; fn marker() {}",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| match a.binder {
                RustRootBinder::Import {
                    source_path,
                    rename,
                    binding_name,
                    leading_absolute,
                    leaf,
                    ..
                } => {
                    assert_eq!(
                        &*source_path,
                        &[Box::<str>::from("dep"), Box::<str>::from("two")]
                    );
                    assert_eq!(rename.as_deref(), Some("Root"));
                    assert_eq!(&*binding_name, "Root");
                    assert!(leading_absolute);
                    assert_eq!(leaf.kind(), "use_as_clause");
                }
                other => panic!("unexpected {other:?}"),
            },
        );
        query(
            "use dep::Root; #[derive(Debug)] struct S; fn marker() {}",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(a.binder, RustRootBinder::Import { .. }));
                assert!(
                    a.preceding
                        .iter()
                        .any(|r| r.kind == RustOpaqueRegionKind::Derive)
                );
            },
        );
        query("use dep::Root;", "Root", Type, None, true, |a| {
            assert!(matches!(a.binder, RustRootBinder::Unknown { cause: brokk_bifrost_core::analyzer::derivation_cause::reason::RUST_ROOT_BINDING_EDITION_UNKNOWN, .. }))
        });
        query(
            "use x as _; fn marker() {}",
            "x",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unbound { .. })),
        );
    }

    #[test]
    fn root_binding_items_and_locals() {
        use RustFrontierNamespace::{Type, Value};
        for (source, root, namespace) in [
            ("struct Root; fn marker() {}", "Root", Type),
            ("fn Root() {} fn marker() {}", "Root", Value),
            ("extern \"C\" { fn Root(); } fn marker() {}", "Root", Value),
            (
                "extern \"C\" { static Root: i32; } fn marker() {}",
                "Root",
                Value,
            ),
        ] {
            query(
                source,
                root,
                namespace,
                Some(RustEdition::E2021),
                false,
                |a| {
                    assert!(
                        matches!(a.binder, RustRootBinder::LocalItem { .. }),
                        "{source}"
                    )
                },
            );
        }
        query(
            "fn Root() {} fn marker() {}",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unbound { .. })),
        );
        query(
            "fn marker(drop: i32) {}",
            "drop",
            Value,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::LocalVariable { .. })),
        );
        query(
            "fn f() { let forget = 1; marker(); }",
            "forget",
            Value,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::LocalVariable { .. })),
        );
        query(
            "struct S<T> { field: T } fn marker() {}",
            "S",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::LocalItem { .. })),
        );
    }
    #[test]
    fn root_binding_generics_patterns_and_boundaries() {
        use RustFrontierNamespace::{Type, Value};
        for source in [
            "struct S<T> { field: marker<T> }",
            "type S<T> where T: marker = T;",
            "impl<T> marker<T> { }",
        ] {
            query(source, "T", Type, Some(RustEdition::E2021), false, |a| {
                assert!(
                    matches!(a.binder, RustRootBinder::GenericOrSelf { .. }),
                    "{source}"
                )
            });
        }
        for source in [
            "fn f(S { drop }: S) { marker(); }",
            "fn f() { let forget @ _ = x; marker(); }",
            "fn f() { if let Some(forget) = x { marker(); } }",
            "fn f() { while let Some(forget) = x { marker(); } }",
            "fn f() { for forget in x { marker(); } }",
            "fn f() { match x { Some(forget) => marker(), _ => () } }",
            "fn f() { let c = |forget| marker(); }",
        ] {
            let root = if source.contains("drop") {
                "drop"
            } else {
                "forget"
            };
            query(source, root, Value, Some(RustEdition::E2021), false, |a| {
                assert!(
                    matches!(a.binder, RustRootBinder::LocalVariable { .. }),
                    "{source}"
                )
            });
        }
        query(
            "fn outer<T>() { fn inner() { marker(); } struct Root; }",
            "T",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unbound { .. })),
        );
        query(
            "fn outer() { fn inner() { marker(); } struct Root; }",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::LocalItem { .. })),
        );
        query(
            "fn outer() { struct Root; mod inner { fn f() { marker(); } } }",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unbound { .. })),
        );
    }

    #[test]
    fn root_binding_unknowns_and_facade() {
        use RustFrontierNamespace::Type;
        query(
            "#[cfg(feature = \"x\")] use dep::Root; fn marker() {}",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unknown { .. })),
        );
        query(
            "use dep::Root; fn marker() {}",
            "Root",
            Type,
            Some(RustEdition::E2015),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unknown { .. })),
        );
        query(
            "fn marker() {}",
            "crate",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unknown { .. })),
        );
        query(
            "m!(marker);",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unknown { .. })),
        );
        query(
            "use anyhow::bail; mod child { use super::*; }",
            "bail",
            Type,
            Some(RustEdition::E2021),
            true,
            |a| assert!(matches!(a.binder, RustRootBinder::Import { .. })),
        );
        query(
            "use anyhow::bail; mod child { use super::*; }",
            "bail",
            RustFrontierNamespace::Macro,
            Some(RustEdition::E2021),
            true,
            |a| assert!(matches!(a.binder, RustRootBinder::Import { .. })),
        );
        query(
            "extern crate original as Root; fn marker() {}",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::ExternCrate { .. })),
        );
        query(
            "impl S { fn f() { marker(); } }",
            "Self",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::GenericOrSelf { .. })),
        );
        query(
            "fn marker() {}",
            "Self",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unknown { .. })),
        );
        query(
            "#![cfg_attr(feature = \"x\", no_implicit_prelude)] fn marker() {}",
            "unknown",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(
                    a.binder,
                    RustRootBinder::Unbound {
                        prelude: RustPreludeActivation::Unknown
                    }
                ))
            },
        );
        query(
            "#![no_implicit_prelude] fn marker() {}",
            "unknown",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(
                    a.binder,
                    RustRootBinder::Unbound {
                        prelude: RustPreludeActivation::Disabled
                    }
                ))
            },
        );
        query(
            "use any::*; mod m { use super::*; }",
            "unknown",
            Type,
            Some(RustEdition::E2021),
            true,
            |a| assert_eq!(a.preceding[0].kind, RustOpaqueRegionKind::Glob),
        );
        query(
            "#[macro_use] extern crate original as Root; fn marker() {}",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(
                    a.binder,
                    RustRootBinder::ExternCrate {
                        macro_use: true,
                        ..
                    }
                ))
            },
        );
        query(
            "struct r#Root; fn marker() {}",
            "Root",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::LocalItem { .. })),
        );
        query(
            "struct i64; fn marker() {}",
            "i64",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::LocalItem { .. })),
        );
        query(
            "use dep::*; fn marker() {}",
            "Variant",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(a.binder, RustRootBinder::Unbound { .. }));
                assert_eq!(a.preceding[0].kind, RustOpaqueRegionKind::Glob);
            },
        );
    }
    #[test]
    fn root_binding_enclosing_attributes() {
        use RustFrontierNamespace::{Macro, Type, Value};
        for attribute in ["#[cfg(feature = \"x\")]", "#[inline]"] {
            let source = format!("{attribute} fn f() {{ let Root = 0; marker(); }}");
            query(
                &source,
                "Root",
                Value,
                Some(RustEdition::E2021),
                false,
                |a| assert!(matches!(a.binder, RustRootBinder::LocalVariable { .. })),
            );
        }
        query(
            "#[derive(Debug)] struct S<T> { field: marker<T> }",
            "T",
            Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::GenericOrSelf { .. })),
        );
        for namespace in [Type, Value, Macro] {
            query(
                "#[rewrite] fn f() { let Root = 0; marker(); }",
                "Root",
                namespace,
                Some(RustEdition::E2021),
                false,
                |a| {
                    assert!(matches!(a.binder, RustRootBinder::Unknown { cause: brokk_bifrost_core::analyzer::derivation_cause::reason::RUST_ROOT_BINDING_SITE_INSIDE_ATTRIBUTE_MACRO, .. }))
                },
            );
        }
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: let chain body missed pattern binders")]
    fn root_binding_let_chain_bodies() {
        for source in [
            "fn f() { if let Some(drop) = a && cond { marker(); } }",
            "fn f() { while let Some(drop) = a && cond { marker(); } }",
        ] {
            query(
                source,
                "drop",
                RustFrontierNamespace::Value,
                Some(RustEdition::E2021),
                false,
                |a| assert!(matches!(a.binder, RustRootBinder::LocalVariable { .. })),
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dad02b47b848: conditional attributes can introduce binders"
    )]
    fn root_binding_cfg_attr_regions() {
        for (attribute, expected) in [
            ("some_attr", true),
            ("allow(dead_code)", false),
            ("derive(Debug)", false),
        ] {
            let source =
                format!("#[cfg_attr(feature = \"x\", {attribute})] struct S; fn marker() {{}}");
            query(
                &source,
                "Root",
                RustFrontierNamespace::Type,
                Some(RustEdition::E2021),
                false,
                |a| {
                    assert_eq!(
                        a.preceding
                            .iter()
                            .any(|r| r.kind == RustOpaqueRegionKind::AttributeMacro),
                        expected
                    );
                    if attribute == "derive(Debug)" {
                        assert!(
                            a.preceding
                                .iter()
                                .any(|r| r.kind == RustOpaqueRegionKind::Derive)
                        );
                    }
                },
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dad02b47b848: imported test attribute was treated as inert"
    )]
    fn root_binding_shadowed_test_attribute() {
        for (source, expected) in [
            ("use macros::test; #[test] fn f() {} fn marker() {}", true),
            ("#[test] fn f() {} fn marker() {}", false),
        ] {
            query(
                source,
                "Root",
                RustFrontierNamespace::Type,
                Some(RustEdition::E2021),
                false,
                |a| {
                    assert_eq!(
                        a.preceding
                            .iter()
                            .any(|r| r.kind == RustOpaqueRegionKind::AttributeMacro),
                        expected
                    );
                },
            );
        }
        query(
            "use macros::test; #[test] fn f() { marker(); }",
            "Root",
            RustFrontierNamespace::Type,
            Some(RustEdition::E2021),
            false,
            |a| assert!(matches!(a.binder, RustRootBinder::Unknown { .. })),
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: foreign block attribute macro was missed")]
    fn root_binding_foreign_attribute() {
        query(
            "#[some_macro] extern \"C\" { fn marker(); }",
            "Root",
            RustFrontierNamespace::Value,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(a.binder, RustRootBinder::Unknown { cause: brokk_bifrost_core::analyzer::derivation_cause::reason::RUST_ROOT_BINDING_SITE_INSIDE_ATTRIBUTE_MACRO, .. }));
            },
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: let chain children exceeded work budget")]
    fn root_binding_let_chain_budget() {
        let source = format!(
            "fn f() {{ if {} {{ marker(); }} }}",
            (0..200)
                .map(|i| format!("let Some(x{i}) = v"))
                .collect::<Vec<_>>()
                .join(" && ")
        );
        let tree = crate::test_helpers::parse_rust(&source);
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source.as_str())),
            tree,
            brokk_bifrost_core::text_utils::compute_line_starts(&source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::for_tests());
        let scope = RustPlainScope::new(&prepared, &caches);
        let offset = source.find("marker").unwrap();
        let node = prepared
            .tree()
            .root_node()
            .descendant_for_byte_range(offset, offset + 6)
            .unwrap();
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp/project"),
            "src/lib.rs",
        );
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: RustRootBindingSiteKind::Node(node),
            root: "absent",
            namespace: RustFrontierNamespace::Value,
            edition: Some(RustEdition::E2021),
            crate_root: RustCrateRootStatus::Root,
        };
        assert!(matches!(
            rust_root_binding_bounded(&site, &mut 30, &CancellationToken::new()),
            Err(RustRootBindingStop::Budget)
        ));
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: attributed let binder was skipped")]
    fn root_binding_attributed_let() {
        for (attr, conditional) in [
            ("#[allow(unused_variables)]", false),
            ("#[cfg(test)]", true),
        ] {
            let source = format!("fn f() {{ {attr} let drop = || {{}}; marker(); }}");
            query(
                &source,
                "drop",
                RustFrontierNamespace::Value,
                Some(RustEdition::E2021),
                false,
                |a| {
                    if conditional {
                        assert!(matches!(a.binder, RustRootBinder::Unknown { .. }));
                    } else {
                        assert!(matches!(a.binder, RustRootBinder::LocalVariable { .. }));
                    }
                },
            );
        }
    }
}
