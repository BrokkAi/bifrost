//! Textual macro namespace lookup.
//!
//! An external `#[macro_use] mod m;` before the site is Unknown because this
//! query cannot read the other file. A future region kind could hand it to the
//! caller, as `AncestorFileMacros` does for ancestor files.

use tree_sitter::Node;

use super::{RustRootBindingStop, charge, item_regions, name_matches};

/// Find the last visible definition in a scope, including definitions carried
/// out of an inline `#[macro_use] mod`. This uses an explicit stack because
/// modules can nest without a syntax depth bound.
fn textual_in_scope<'tree>(
    scope: Node<'tree>,
    before: usize,
    source: &str,
    root: &str,
    work: &mut usize,
    cancellation: &CancellationToken,
    regions: &mut Vec<RustRootBindingRegion<'tree>>,
) -> Result<Option<(Node<'tree>, bool, bool)>, RustRootBindingStop> {
    let scope_id = scope.id();
    let mut stack = vec![(scope, before, false)];
    let mut found = None;
    while let Some((scope, before, inherited_cfg)) = stack.pop() {
        check_scope(work, cancellation)?;
        let mut cursor = scope.walk();
        let mut children = Vec::new();
        for child in scope.named_children(&mut cursor) {
            charge(work, 1)?;
            children.push(child);
        }
        // Reverse push preserves source order, so later definitions replace earlier ones.
        for raw in children.into_iter().rev() {
            charge(work, 1)?;
            if raw.end_byte() > before {
                continue;
            }
            let item = crate::syntax::unwrap_attributes(raw);
            if item.kind() == "macro_definition"
                && item
                    .child_by_field_name("name")
                    .is_some_and(|name| name_matches(name, source, root))
            {
                let (cfg, _) = item_regions(item, source, work)?;
                // A stack entry represents an event, distinguished by its node kind.
                stack.push((item, 0, inherited_cfg || cfg));
            } else if scope.id() != scope_id
                && crate::lexical_scope::rust_item_macro_invocation(item)
            {
                regions.push(RustRootBindingRegion {
                    region: Some(crate::std_path_frontier::RustOpaqueRegion::Item { node: item }),
                    kind: if scope.kind() == "block" {
                        RustOpaqueRegionKind::StatementMacro
                    } else {
                        RustOpaqueRegionKind::ItemMacro
                    },
                    extern_crate: None,
                });
            } else if item.kind() == "mod_item" {
                let (cfg, _) = item_regions(item, source, work)?;
                if super::effective_attribute(item, source, "macro_use") {
                    if let Some(body) = item.child_by_field_name("body") {
                        stack.push((body, body.end_byte(), inherited_cfg || cfg));
                    } else {
                        stack.push((item, 0, inherited_cfg || cfg));
                    }
                }
            }
        }
        if matches!(scope.kind(), "macro_definition" | "mod_item") {
            found = Some((scope, inherited_cfg, scope.kind() == "mod_item"));
        }
    }
    Ok(found)
}

use super::{
    RustCrateRootStatus, RustOpaqueRegionKind, RustRootBinder, RustRootBindingAnswer,
    RustRootBindingRegion, RustRootBindingSite, RustRootBindingSiteKind, check_scope, scan_scope,
    unknown,
};
use brokk_bifrost_core::{CancellationToken, analyzer::derivation_cause::reason};

pub(super) fn macro_root_binding<'tree>(
    site: &RustRootBindingSite<'tree, '_>,
    work: &mut usize,
    cancellation: &CancellationToken,
) -> Result<RustRootBindingAnswer<'tree>, RustRootBindingStop> {
    let source = site.plain_scope.source();
    let start = match site.site {
        RustRootBindingSiteKind::Node(node) => node,
        RustRootBindingSiteKind::ModuleLevel { module, .. } => module,
    };
    let mut ancestor = Some(start);
    while let Some(node) = ancestor {
        check_scope(work, cancellation)?;
        if node.kind() == "token_tree" {
            return Ok(RustRootBindingAnswer {
                preceding: Box::new([]),
                binder: unknown(reason::RUST_ROOT_BINDING_TOKEN_TREE),
            });
        }
        if super::enclosing_attribute_macro(node, source, work)? {
            return Ok(RustRootBindingAnswer {
                preceding: Box::new([]),
                binder: unknown(reason::RUST_ROOT_BINDING_SITE_INSIDE_ATTRIBUTE_MACRO),
            });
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
    if matches!(site.root, "crate" | "self" | "super" | "Self" | "$crate") {
        return Ok(RustRootBindingAnswer {
            preceding: Box::new([]),
            binder: unknown(reason::RUST_ROOT_BINDING_KEYWORD),
        });
    }
    let (mut current, mut before, module_only) = match site.site {
        RustRootBindingSiteKind::Node(node) => (Some(node), node.start_byte(), false),
        RustRootBindingSiteKind::ModuleLevel { module, before } => {
            let scope = if module.kind() == "mod_item" {
                module.child_by_field_name("body")
            } else {
                Some(module)
            };
            (scope, before.unwrap_or(usize::MAX), true)
        }
    };
    let mut scopes = Vec::new();
    let mut carried_regions = Vec::new();
    while let Some(node) = current {
        check_scope(work, cancellation)?;
        if node.kind() == "token_tree" {
            return Ok(RustRootBindingAnswer {
                preceding: Box::new([]),
                binder: unknown(reason::RUST_ROOT_BINDING_TOKEN_TREE),
            });
        }
        if matches!(node.kind(), "source_file" | "declaration_list" | "block") {
            // A declaration list is a scope only when it is a module body.
            if node.kind() != "declaration_list"
                || node.parent().is_some_and(|p| p.kind() == "mod_item")
            {
                let scan = scan_scope(node, site, work, cancellation)?;
                let textual = textual_in_scope(
                    node,
                    before,
                    source,
                    site.root,
                    work,
                    cancellation,
                    &mut carried_regions,
                )?;
                scopes.push((node, scan, textual));
                if node.kind() == "source_file" {
                    break;
                }
                if module_only && node.kind() == "source_file" {
                    break;
                }
            }
        }
        before = node.start_byte();
        current = node.parent();
    }
    let textual_index = scopes.iter().position(|(_, _, t)| t.is_some());
    let end = scopes
        .iter()
        .position(|(node, _, _)| node.kind() != "block")
        .map_or(scopes.len(), |i| i + 1);
    let path_index = scopes[..end]
        .iter()
        .position(|(_, scan, _)| scan.binder.is_some() || scan.macro_use_extern);
    let mut regions = carried_regions;
    if site.crate_root != RustCrateRootStatus::Root {
        regions.push(RustRootBindingRegion {
            region: None,
            kind: RustOpaqueRegionKind::AncestorFileMacros,
            extern_crate: None,
        });
    }
    // The crate-root extern prelude applies even in nested modules and blocks.
    if site.crate_root == RustCrateRootStatus::Root {
        let root = site.plain_scope.root();
        let mut root_scan = scan_scope(root, site, work, cancellation)?;
        regions.extend(
            root_scan
                .regions
                .drain(..)
                .filter(|r| r.kind == RustOpaqueRegionKind::MacroUseExternCrate),
        );
    }
    let root_module_site = site.crate_root == RustCrateRootStatus::Root
        && scopes
            .iter()
            .find(|(node, _, _)| node.kind() != "block")
            .is_some_and(|(node, _, _)| node.kind() == "source_file");
    let mut exported = None;
    if root_module_site {
        regions.push(RustRootBindingRegion {
            region: None,
            kind: RustOpaqueRegionKind::CrateExportedMacros,
            extern_crate: None,
        });
        let mut pending = vec![(site.plain_scope.root(), false)];
        while let Some((node, inherited_cfg)) = pending.pop() {
            let (own_cfg, _) = item_regions(node, source, work)?;
            let inner_cfg = matches!(node.kind(), "source_file" | "declaration_list" | "block")
                && crate::lexical_scope::rust_crate_cfg_condition(node, source)
                    != crate::lexical_scope::RustCfgCondition::Always;
            let cfg = inherited_cfg || own_cfg || inner_cfg;
            check_scope(work, cancellation)?;
            if node.kind() == "macro_definition"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|n| name_matches(n, source, site.root))
                && super::effective_attribute(node, source, "macro_export")
            {
                exported = Some((node, cfg));
            }
            let mut cursor = node.walk();
            for child in node.named_children(&mut cursor) {
                charge(work, 1)?;
                pending.push((child, cfg));
            }
        }
    }
    if let Some(ti) = textual_index {
        let (definition, cfg, unsupported) = scopes[ti].2.expect("index of textual macro");
        let unresolved = scopes
            .iter()
            .take((ti + 1).min(end))
            .find_map(|(_, scan, _)| {
                if let Some(RustRootBinder::Unknown { cause, .. }) = &scan.binder {
                    Some(*cause)
                } else {
                    None
                }
            });
        let ambiguous = path_index.is_some_and(|pi| {
            if pi >= ti {
                return false;
            }
            // A path import in a block is in an inner lexical scope even in
            // the same module; a path import in the module itself shares it.
            scopes[pi].0.kind() == "block"
                || scopes[pi..ti]
                    .iter()
                    .any(|(n, _, _)| n.kind() == "declaration_list")
        });
        for (i, (_, scan, _)) in scopes.iter_mut().enumerate().take(ti + 1) {
            regions.extend(
                scan.regions
                    .drain(..)
                    .filter(|r| i != ti || r.kind != RustOpaqueRegionKind::Glob),
            );
        }
        let binder = if let Some(cause) = unresolved {
            unknown(cause)
        } else if cfg {
            unknown(reason::RUST_ROOT_BINDING_CFG)
        } else if unsupported {
            unknown(reason::RUST_ROOT_BINDING_UNSUPPORTED)
        } else if ambiguous {
            unknown(reason::RUST_ROOT_BINDING_AMBIGUOUS)
        } else {
            RustRootBinder::TextualMacro { definition }
        };
        return Ok(RustRootBindingAnswer {
            preceding: regions.into_boxed_slice(),
            binder,
        });
    }
    let mut binder = None;
    for (_, scan, _) in scopes.iter_mut().take(end) {
        regions.extend(scan.regions.drain(..).filter(|r| {
            r.kind != RustOpaqueRegionKind::MacroUseExternCrate
                || site.crate_root != RustCrateRootStatus::Root
        }));
        if let Some(candidate) = scan.binder.take() {
            binder = Some(candidate);
            break;
        }
        // macro_use extern is not a binder of an arbitrary name.
        if scan.macro_use_extern {
            continue;
        }
    }
    let binder = match binder {
        None if exported.is_some() => {
            let (definition, cfg) = exported.expect("checked above");
            if cfg {
                unknown(reason::RUST_ROOT_BINDING_CFG)
            } else {
                RustRootBinder::TextualMacro { definition }
            }
        }
        Some(binder) => binder,
        None => RustRootBinder::Unbound {
            prelude: super::prelude_activation(start, source, site.crate_root, work, cancellation)?,
        },
    };
    Ok(RustRootBindingAnswer {
        preceding: regions.into_boxed_slice(),
        binder,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        lexical_scope::{RustLexicalCaches, RustPlainScope},
        prelude::RustEdition,
        std_path_frontier::RustFrontierNamespace,
    };
    use brokk_bifrost_core::analyzer::{
        ProjectFile,
        model::{Language, LanguageDialect},
        prepared_syntax::{PreparedSourceOrigin, PreparedSyntaxSource, PreparedSyntaxTree},
    };
    use brokk_bifrost_core::retention_budget::RetentionBudget;
    use std::sync::Arc;

    fn check(
        source: &str,
        expected: &str,
        root_status: RustCrateRootStatus,
        module_before: Option<usize>,
    ) {
        let tree = crate::test_helpers::parse_rust(source);
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            tree,
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::retain_nothing());
        let scope = RustPlainScope::new(&prepared, &caches);
        let root = prepared.tree().root_node();
        let marker = source.find("marker").unwrap();
        let node = root.descendant_for_byte_range(marker, marker + 6).unwrap();
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp"),
            "src/lib.rs",
        );
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: if let Some(before) = module_before {
                RustRootBindingSiteKind::ModuleLevel {
                    module: root,
                    before: Some(before),
                }
            } else {
                RustRootBindingSiteKind::Node(node)
            },
            root: "m",
            namespace: RustFrontierNamespace::Macro,
            edition: Some(RustEdition::E2021),
            crate_root: root_status,
        };
        let answer = macro_root_binding(&site, &mut 100_000, &CancellationToken::new()).unwrap();
        if root_status != RustCrateRootStatus::Root && expected == "unbound" {
            assert!(matches!(
                &answer.binder,
                RustRootBinder::Unbound {
                    prelude: super::super::RustPreludeActivation::Unknown
                }
            ));
        }
        let actual = match answer.binder {
            RustRootBinder::TextualMacro { .. } => "text",
            RustRootBinder::Unknown { .. } => "unknown",
            RustRootBinder::Unbound { .. } => "unbound",
            RustRootBinder::Import { .. } => "import",
            _ => "other",
        };
        assert_eq!(actual, expected, "{source}");
        assert_eq!(
            answer
                .preceding
                .iter()
                .any(|r| r.kind == RustOpaqueRegionKind::AncestorFileMacros),
            root_status != RustCrateRootStatus::Root,
            "{source}"
        );
    }

    #[test]
    fn macro_scope_controls() {
        let cases = [
            (
                "use dep::m; macro_rules! m {() => {}} fn marker() {}",
                "text",
            ),
            (
                "macro_rules! m {() => {}} fn f() { use dep::m; marker(); }",
                "unknown",
            ),
            (
                "macro_rules! m {() => {}} mod c { use dep::m; fn marker() {} }",
                "unknown",
            ),
            (
                "#[macro_use] mod a { macro_rules! m {() => {}} } fn marker() {}",
                "text",
            ),
            (
                "fn marker() {} #[macro_use] mod a { macro_rules! m {() => {}} }",
                "unbound",
            ),
            ("macro_rules! m {() => {}} mod c { fn marker() {} }", "text"),
            ("fn marker() {} macro_rules! m {() => {}}", "unbound"),
            ("#[macro_use] extern crate dep; fn marker() {}", "unbound"),
            (
                "#[cfg(test)] macro_rules! m {() => {}} fn marker() {}",
                "unknown",
            ),
        ];
        for (source, expected) in cases {
            check(source, expected, RustCrateRootStatus::Root, None);
        }
        for status in [
            RustCrateRootStatus::Root,
            RustCrateRootStatus::NotRoot,
            RustCrateRootStatus::Unknown,
        ] {
            check("fn marker() {}", "unbound", status, None);
        }
        let source = "fn marker() {} macro_rules! m {() => {}}";
        check(
            source,
            "unbound",
            RustCrateRootStatus::Root,
            Some(source.find("marker").unwrap()),
        );
        check(
            source,
            "text",
            RustCrateRootStatus::Root,
            Some(source.len()),
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: macro-use extern candidate was lost")]
    fn macro_use_extern_region() {
        let source = "#[macro_use] extern crate dep; fn marker() {}";
        super::super::tests::query(
            source,
            "m",
            RustFrontierNamespace::Macro,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(a.binder, RustRootBinder::Unbound { .. }));
                let region = a
                    .preceding
                    .iter()
                    .find(|r| r.kind == RustOpaqueRegionKind::MacroUseExternCrate)
                    .unwrap();
                assert!(region.region.is_none());
                assert_eq!(
                    region.extern_crate.unwrap().kind(),
                    "extern_crate_declaration"
                );
            },
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dad02b47b848: crate-wide macro-use prelude was lost in child"
    )]
    fn root_extern_prelude_in_child() {
        for attr in ["#[macro_use]", "#[cfg_attr(feature = \"x\", macro_use)]"] {
            let source = format!("{attr} extern crate dep; mod child {{ fn f() {{ marker(); }} }}");
            super::super::tests::query(
                &source,
                "m",
                RustFrontierNamespace::Macro,
                Some(RustEdition::E2021),
                false,
                |a| {
                    assert!(
                        a.preceding
                            .iter()
                            .any(|r| r.kind == RustOpaqueRegionKind::MacroUseExternCrate)
                    );
                },
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: conditional macro-use module was missed")]
    fn conditional_macro_use_module() {
        check(
            "#[cfg_attr(feature = \"x\", macro_use)] mod child { macro_rules! m {() => {}} } fn marker() {}",
            "unknown",
            RustCrateRootStatus::Root,
            None,
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dad02b47b848: nested exported macro was missed at crate root"
    )]
    fn nested_export() {
        super::super::tests::query(
            "mod child { #[macro_export] macro_rules! m {() => {}} } fn marker() {}",
            "m",
            RustFrontierNamespace::Macro,
            Some(RustEdition::E2021),
            false,
            |a| {
                assert!(matches!(a.binder, RustRootBinder::TextualMacro { .. }));
                assert!(
                    a.preceding
                        .iter()
                        .any(|r| r.kind == RustOpaqueRegionKind::CrateExportedMacros)
                );
            },
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dad02b47b848: block textual macro did not reach child module"
    )]
    fn block_macro_reaches_module() {
        check(
            "fn outer() { macro_rules! m {() => {}} mod child { fn marker() {} } }",
            "text",
            RustCrateRootStatus::Root,
            None,
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: exports replaced nearer binders")]
    fn export_respects_nearer_binders() {
        for (prefix, expected) in [
            ("use dep::m;", "import"),
            ("#[cfg(test)] use dep::m;", "unknown"),
        ] {
            check(
                &format!(
                    "mod child {{ #[macro_export] macro_rules! m {{() => {{}}}} }} fn f() {{ {prefix} marker(); }}"
                ),
                expected,
                RustCrateRootStatus::Root,
                None,
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: export lost enclosing cfg")]
    fn export_enclosing_cfg() {
        for attr in [
            "#[cfg(feature = \"extra\")]",
            "#[cfg_attr(feature = \"extra\", allow(dead_code))]",
        ] {
            check(
                &format!(
                    "{attr} mod child {{ #[macro_export] macro_rules! m {{() => {{}}}} }} fn marker() {{}}"
                ),
                "unknown",
                RustCrateRootStatus::Root,
                None,
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "dad02b47b848: inline module level missed parent textual macro"
    )]
    fn inline_module_level_parent() {
        let source = "macro_rules! m {() => {}} mod child { fn marker() {} }";
        let tree = crate::test_helpers::parse_rust(source);
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            tree,
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::retain_nothing());
        let scope = RustPlainScope::new(&prepared, &caches);
        let root = prepared.tree().root_node();
        let mut cursor = root.walk();
        let module = root
            .named_children(&mut cursor)
            .find(|n| n.kind() == "mod_item")
            .unwrap();
        let file = ProjectFile::new(
            brokk_bifrost_core::test_support::absolute_test_root("tmp"),
            "src/lib.rs",
        );
        let site = RustRootBindingSite {
            file: &file,
            plain_scope: &scope,
            site: RustRootBindingSiteKind::ModuleLevel {
                module,
                before: Some(source.find("marker").unwrap()),
            },
            root: "m",
            namespace: RustFrontierNamespace::Macro,
            edition: Some(RustEdition::E2021),
            crate_root: RustCrateRootStatus::Root,
        };
        let answer = macro_root_binding(&site, &mut 100_000, &CancellationToken::new()).unwrap();
        assert!(matches!(answer.binder, RustRootBinder::TextualMacro { .. }));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("dad02b47b848: macro-use module lost invocation region")]
    fn carried_invocation_region() {
        for attr in ["#[macro_use]", "#[cfg_attr(feature = \"x\", macro_use)]"] {
            let source = format!("{attr} mod child {{ make_m!(); }} fn f() {{ marker(); }}");
            super::super::tests::query(
                &source,
                "m",
                RustFrontierNamespace::Macro,
                Some(RustEdition::E2021),
                false,
                |a| {
                    assert!(
                        a.preceding
                            .iter()
                            .any(|r| r.kind == RustOpaqueRegionKind::ItemMacro)
                    )
                },
            );
        }
    }
}
