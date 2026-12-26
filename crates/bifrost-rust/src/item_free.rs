//! Classify Rust attributes and check whether a derive's names are builtin
//! using authored bindings in the file's lexical scopes.

use std::collections::HashSet;

use tree_sitter::Node;

use crate::declarations::rust_node_text;
use crate::graph_support::rust_path_segments;
use crate::imports::RustImportProjectionLeaf;
use crate::lexical_scope::RustPlainScope;
use crate::prelude::RUST_BUILTIN_DERIVES;
use crate::syntax::{outer_attributes, unwrap_attributes};

fn normalized(name: &str) -> &str {
    brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name)
}

/// What one built-in attribute can do to the tokens an item contributes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RustAttributeEffects {
    /// The attribute may replace or extend the item's token surface.
    pub rewrites_tokens: bool,
    /// The attribute may change how paths in the item's body resolve.
    pub affects_resolution: bool,
}

const INERT_ATTRIBUTE: RustAttributeEffects = RustAttributeEffects {
    rewrites_tokens: false,
    affects_resolution: false,
};
const RESOLUTION_ATTRIBUTE: RustAttributeEffects = RustAttributeEffects {
    rewrites_tokens: false,
    affects_resolution: true,
};

/// The effects of a bare built-in attribute, or `None` when contextual identity
/// or payload proofs are required (including procedural macros and `cfg_attr`).
///
/// rustc resolves these built-ins before path-based scope lookup. A same-named
/// import is an ambiguity error rather than a shadowing macro. `test`,
/// `global_allocator` and `alloc_error_handler` are absent because imports can
/// shadow those prelude attribute macros.
///
/// Non-expansion means no replacement surface or emitted siblings; `cfg` can
/// still remove code, which the separate cfg facts track. Resolution effects
/// include prelude changes, module source selection and macro publication.
/// `feature` can enable custom preludes or change macro name resolution; the
/// gate arguments do not provide a general resolution-neutrality proof.
/// Neither flag certifies placement, payload validity or feature availability.
pub fn rust_builtin_attribute_effects(name: &str) -> Option<RustAttributeEffects> {
    match name {
        "allow"
        | "warn"
        | "deny"
        | "forbid"
        | "expect"
        | "doc"
        | "repr"
        | "deprecated"
        | "must_use"
        | "inline"
        | "cold"
        | "track_caller"
        | "target_feature"
        | "no_mangle"
        | "export_name"
        | "link_name"
        | "link"
        | "link_section"
        | "used"
        | "non_exhaustive"
        | "automatically_derived"
        | "panic_handler"
        | "ignore"
        | "should_panic"
        | "no_main"
        | "recursion_limit"
        | "type_length_limit"
        | "crate_type"
        | "windows_subsystem" => Some(INERT_ATTRIBUTE),
        "cfg"
        | "feature"
        | "no_std"
        | "no_implicit_prelude"
        | "no_core"
        | "path"
        | "macro_export"
        | "proc_macro"
        | "proc_macro_attribute"
        | "proc_macro_derive"
        | "crate_name" => Some(RESOLUTION_ATTRIBUTE),
        _ => None,
    }
}

/// The ten macro-namespace names that a bare builtin derive surface can use:
/// `derive` itself and the nine prelude derives.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(crate) struct RustItemFreeNameMask(u16);

impl RustItemFreeNameMask {
    const ALL: Self = Self((1 << (RUST_BUILTIN_DERIVES.len() + 1)) - 1);
    const EMPTY: Self = Self(0);
    /// Bit 0 is the `derive` attribute name.
    const DERIVE: Self = Self(1 << 0);

    fn builtin_bit(index: usize) -> Self {
        debug_assert!(index < RUST_BUILTIN_DERIVES.len());
        Self(1 << (index + 1))
    }

    fn from_name(name: &str) -> Option<Self> {
        let name = normalized(name.trim());
        if name == "derive" {
            return Some(Self::DERIVE);
        }
        Self::from_builtin_derive(name)
    }

    fn from_builtin_derive(name: &str) -> Option<Self> {
        let name = normalized(name.trim());
        debug_assert!(
            RUST_BUILTIN_DERIVES.len() <= 9,
            "the name mask keeps one bit per builtin derive"
        );
        let index = RUST_BUILTIN_DERIVES
            .iter()
            .position(|derive| derive.name == name)?;
        // Every entry must own one distinct bit in 1..=9.
        debug_assert!(
            RUST_BUILTIN_DERIVES
                .iter()
                .enumerate()
                .all(|(other, derive)| other == index || derive.name != name),
            "builtin derive names are unique"
        );
        Some(Self::builtin_bit(index))
    }

    fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    fn is_empty(self) -> bool {
        self.0 == 0
    }
}

#[derive(Debug, Default)]
pub(crate) struct ScopeItemFree {
    rebound: RustItemFreeNameMask,
    inner_attrs_rewrite_tokens: bool,
}

impl ScopeItemFree {
    pub(crate) fn is_empty(&self) -> bool {
        self.rebound.is_empty() && !self.inner_attrs_rewrite_tokens
    }

    fn record_binding(&mut self, name: &str) {
        if let Some(mask) = RustItemFreeNameMask::from_name(name) {
            self.rebound = self.rebound.union(mask);
        }
    }
}

/// One scope of an item-free chain, innermost first.
pub(crate) struct RustItemFreeScopeStep<'a> {
    pub(crate) item_free: &'a ScopeItemFree,
    pub(crate) module_boundary: bool,
}

/// Classify one item's outer attributes for item-free purposes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ItemExpansionAttrClass {
    /// The item contributes no unproven tokens.
    Inert,
    /// The only generated surface is an unconditional `derive` whose written
    /// names are all builtin. The names are spellings a scope can still shadow.
    BuiltinDeriveCandidate { derives: RustItemFreeNameMask },
    /// The item may expand to arbitrary code.
    Opaque,
}

fn unsafe_attribute_is_inert(arguments: Option<Node<'_>>, source: &str) -> bool {
    arguments
        .and_then(|arguments| arguments.named_child(0))
        .is_some_and(|inner| {
            inner.kind() == "identifier"
                && matches!(
                    rust_node_text(inner, source).trim(),
                    "no_mangle" | "export_name" | "link_section" | "naked"
                )
        })
}

fn attribute_path<'tree>(attribute_item: Node<'tree>) -> Option<Vec<Node<'tree>>> {
    let attribute = attribute_item.named_child(0)?;
    let path = attribute.named_child(0)?;
    rust_path_segments(path)
}

/// Whether one attribute item's attribute may rewrite the tokens it decorates.
fn attribute_item_rewrites_tokens<F, E>(
    attribute_item: Node<'_>,
    source: &str,
    charge: &mut F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(attribute_item.descendant_count())?;
    let Some(attributes) = crate::resolution::rust_effective_attributes([attribute_item], source)
    else {
        return Ok(true);
    };
    Ok(attributes
        .iter()
        .any(|attribute| !crate::resolution::rust_effective_attribute_is_inert(attribute, source)))
}

/// The attribute class of one item, walking only the item's own attributes.
pub(crate) fn classify_item_expansion_attributes_bounded<F, E>(
    item: Node<'_>,
    source: &str,
    charge: &mut F,
) -> Result<ItemExpansionAttrClass, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    if item.has_error() || item.is_missing() {
        return Ok(ItemExpansionAttrClass::Opaque);
    }
    let can_derive = matches!(item.kind(), "struct_item" | "enum_item" | "union_item");
    let mut derives = RustItemFreeNameMask::EMPTY;
    let mut saw_derive = false;
    for attribute_item in outer_attributes(item) {
        charge(1)?;
        if attribute_item.has_error() || attribute_item.is_missing() {
            return Ok(ItemExpansionAttrClass::Opaque);
        }
        let Some(path) = attribute_path(attribute_item) else {
            return Ok(ItemExpansionAttrClass::Opaque);
        };
        if crate::resolution::rust_tool_attribute_path(&path, source) {
            continue;
        }
        let attribute = attribute_item
            .named_child(0)
            .expect("a classified attribute has its attribute node");
        let arguments = attribute.child_by_field_name("arguments");
        let has_value = attribute.child_by_field_name("value").is_some();
        let [segment] = path.as_slice() else {
            return Ok(ItemExpansionAttrClass::Opaque);
        };
        if segment.kind() != "identifier" || segment.has_error() || segment.is_missing() {
            return Ok(ItemExpansionAttrClass::Opaque);
        }
        let name = normalized(rust_node_text(*segment, source).trim());
        match name {
            "unsafe" => {
                if !unsafe_attribute_is_inert(arguments, source) {
                    return Ok(ItemExpansionAttrClass::Opaque);
                }
            }
            "derive" => {
                saw_derive = true;
                if !can_derive || has_value {
                    return Ok(ItemExpansionAttrClass::Opaque);
                }
                let Some(arguments) =
                    arguments.filter(|arguments| arguments.kind() == "token_tree")
                else {
                    return Ok(ItemExpansionAttrClass::Opaque);
                };
                // Walk the token tree in place. A capped caller must stop
                // partway through a long list, so no group vector is
                // materialized and every token is charged as it is visited.
                let mut cursor = arguments.walk();
                let mut saw_open = false;
                let mut saw_close = false;
                let mut group_has_token = false;
                for token in arguments.children(&mut cursor) {
                    charge(1)?;
                    if token.is_extra() {
                        continue;
                    }
                    match token.kind() {
                        "(" if !saw_open && !saw_close => saw_open = true,
                        ")" if saw_open && !saw_close => saw_close = true,
                        "," if saw_open && !saw_close => {
                            if !group_has_token {
                                return Ok(ItemExpansionAttrClass::Opaque);
                            }
                            group_has_token = false;
                        }
                        _ if !saw_open || saw_close => {
                            return Ok(ItemExpansionAttrClass::Opaque);
                        }
                        _ => {
                            if group_has_token {
                                // A path or any other multi-token group is not
                                // a builtin derive spelling.
                                return Ok(ItemExpansionAttrClass::Opaque);
                            }
                            if token.kind() != "identifier"
                                || token.has_error()
                                || token.is_missing()
                            {
                                return Ok(ItemExpansionAttrClass::Opaque);
                            }
                            let name = normalized(rust_node_text(token, source).trim());
                            let Some(mask) = RustItemFreeNameMask::from_builtin_derive(name) else {
                                // A proc-macro derive can emit `mod std` or
                                // `mod core`; never treat it as item-free.
                                return Ok(ItemExpansionAttrClass::Opaque);
                            };
                            derives = derives.union(mask);
                            group_has_token = true;
                        }
                    }
                }
                if !saw_close {
                    return Ok(ItemExpansionAttrClass::Opaque);
                }
            }
            name => {
                let Some(effects) = rust_builtin_attribute_effects(name) else {
                    return Ok(ItemExpansionAttrClass::Opaque);
                };
                if effects.rewrites_tokens {
                    return Ok(ItemExpansionAttrClass::Opaque);
                }
            }
        }
    }
    if saw_derive {
        Ok(ItemExpansionAttrClass::BuiltinDeriveCandidate { derives })
    } else {
        Ok(ItemExpansionAttrClass::Inert)
    }
}

pub(crate) fn collect_item_free_child_bounded<F, E>(
    raw_child: Node<'_>,
    source: &str,
    charge: &mut F,
    item_free: &mut ScopeItemFree,
    derive_candidates: &mut HashSet<usize>,
    imports: &[RustImportProjectionLeaf<'_>],
) -> Result<(), E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(1)?;
    if raw_child.has_error() || raw_child.is_missing() {
        item_free.rebound = RustItemFreeNameMask::ALL;
        if raw_child.kind() == "inner_attribute_item" {
            item_free.inner_attrs_rewrite_tokens = true;
        }
        return Ok(());
    }

    let child = unwrap_attributes(raw_child);
    match child.kind() {
        "inner_attribute_item" => {
            item_free.inner_attrs_rewrite_tokens |=
                attribute_item_rewrites_tokens(child, source, charge)?;
        }
        "use_declaration" => {
            // Even a conditional or attributed import may bind the written name.
            for leaf in imports {
                charge(1)?;
                if let Some(name) = leaf.import.binding_name().named() {
                    item_free.record_binding(name);
                }
            }
        }
        "macro_definition" => {
            if let Some(name) = child.child_by_field_name("name") {
                item_free.record_binding(rust_node_text(name, source));
            }
        }
        "struct_item" | "enum_item" | "union_item" => {
            if matches!(
                classify_item_expansion_attributes_bounded(child, source, charge)?,
                ItemExpansionAttrClass::BuiltinDeriveCandidate { .. }
            ) {
                derive_candidates.insert(child.id());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Check every enclosing owner up to the file root. A module attribute macro
/// can rewrite a whole subtree and inject bindings below it, so certification
/// never stops at the nearest inline module.
fn enclosing_owners_known_bounded<'a, F, E>(
    item: Node<'_>,
    source: &str,
    enclosing_chain: impl Iterator<Item = RustItemFreeScopeStep<'a>>,
    charge: &mut F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    // An inner attribute on any enclosing scope can rewrite that scope's
    // tokens. The scope inventory records one flag per scope during its own
    // direct-child walk, so this check stays O(depth).
    for step in enclosing_chain {
        charge(1)?;
        if step.item_free.inner_attrs_rewrite_tokens {
            return Ok(false);
        }
    }
    let mut current = crate::syntax::parent_outside_attributes(item);
    while let Some(owner) = current {
        charge(1)?;
        if owner.has_error() || owner.is_missing() {
            return Ok(false);
        }
        if matches!(owner.kind(), "macro_invocation" | "macro_definition") {
            return Ok(false);
        }
        // Only an inert owner is safe: `#[patch]` on an enclosing module, a
        // helper attribute, or any other generated surface fails closed.
        if classify_item_expansion_attributes_bounded(owner, source, charge)?
            != ItemExpansionAttrClass::Inert
        {
            return Ok(false);
        }
        current = crate::syntax::parent_outside_attributes(owner);
    }
    Ok(true)
}

/// Per-file half of the builtin derive proof. The caller must also prove
/// the crate-level conditions in builtin_derive_context.
///
/// Globs and macro-generated bindings cannot silently replace a builtin derive
/// name. Rust rejects that ambiguity with E0659 even under no_implicit_prelude.
pub fn derive_names_are_builtin_bounded<'tree, F, E>(
    scopes: &RustPlainScope<'tree>,
    item: Node<'tree>,
    source: &str,
    charge: &mut F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    if item.has_error() || item.is_missing() {
        return Ok(false);
    }
    let item = unwrap_attributes(item);
    let ItemExpansionAttrClass::BuiltinDeriveCandidate { derives } =
        classify_item_expansion_attributes_bounded(item, source, charge)?
    else {
        return Ok(false);
    };
    derive_bindings_known(scopes, item, source, derives, charge)
}

/// Check one bare builtin name selected from a derive list. Other derives
/// (including proc macros) need not be builtin for this particular impl.
pub fn derive_name_is_builtin<'tree>(
    scopes: &RustPlainScope<'tree>,
    item: Node<'tree>,
    name: &str,
) -> bool {
    let Some(mask) = RustItemFreeNameMask::from_builtin_derive(name) else {
        return false;
    };
    let Ok(builtin) = derive_bindings_known(scopes, item, scopes.source(), mask, &mut |_| {
        Ok::<_, std::convert::Infallible>(())
    });
    builtin
}

fn derive_bindings_known<'tree, F, E>(
    scopes: &RustPlainScope<'tree>,
    item: Node<'tree>,
    source: &str,
    derives: RustItemFreeNameMask,
    charge: &mut F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let chain = scopes.item_free_enclosing_chain(item);
    if !enclosing_owners_known_bounded(item, source, chain.clone(), charge)? {
        return Ok(false);
    }
    let required = derives.union(RustItemFreeNameMask::DERIVE);
    for step in chain {
        charge(1)?;
        if step.item_free.rebound.intersects(required) {
            return Ok(false);
        }
        if step.module_boundary {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::parse_rust as parse;
    use std::convert::Infallible;

    fn item_named<'tree>(root: Node<'tree>, source: &str, expected: &str) -> Node<'tree> {
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if matches!(node.kind(), "struct_item" | "enum_item" | "union_item")
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| rust_node_text(name, source) == expected)
            {
                return node;
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        panic!("item {expected:?} not found");
    }

    fn builtin(source: &str, name: &str) -> bool {
        let tree = parse(source);
        let root = tree.root_node();
        let item = item_named(root, source, name);
        let index = crate::lexical_scope::RustLexicalScopeIndex::new(root, source);
        let scope = RustPlainScope::for_test(root, source, &index);
        derive_names_are_builtin_bounded(&scope, item, source, &mut |_| Ok::<_, Infallible>(()))
            .unwrap()
    }

    #[test]
    fn builtin_attribute_effects_are_explicit() {
        for name in [
            "cfg",
            "feature",
            "no_std",
            "no_implicit_prelude",
            "no_core",
            "path",
            "macro_export",
            "proc_macro",
            "proc_macro_attribute",
            "proc_macro_derive",
            "crate_name",
        ] {
            assert_eq!(
                rust_builtin_attribute_effects(name),
                Some(RustAttributeEffects {
                    rewrites_tokens: false,
                    affects_resolution: true,
                }),
                "{name}"
            );
        }
        for name in [
            "allow",
            "warn",
            "deny",
            "forbid",
            "expect",
            "doc",
            "repr",
            "deprecated",
            "must_use",
            "inline",
            "cold",
            "track_caller",
            "target_feature",
            "no_mangle",
            "export_name",
            "link_name",
            "link",
            "link_section",
            "used",
            "non_exhaustive",
            "automatically_derived",
            "panic_handler",
            "ignore",
            "should_panic",
            "no_main",
            "recursion_limit",
            "type_length_limit",
            "crate_type",
            "windows_subsystem",
        ] {
            assert_eq!(
                rust_builtin_attribute_effects(name),
                Some(INERT_ATTRIBUTE),
                "{name}"
            );
        }
        for name in [
            "derive",
            "cfg_attr",
            "test",
            "global_allocator",
            "alloc_error_handler",
            "macro_use",
            "my_attr",
        ] {
            assert_eq!(rust_builtin_attribute_effects(name), None, "{name}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a bare builtin derive was opaque, so the scope lost every later binding"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: stacked outer attributes were read as separate opaque children"
    )]
    fn builtin_derive_candidates() {
        for source in [
            "#[derive(Clone, Default)] struct S;",
            "#[derive()] struct S;",
            "#[derive(Clone)] #[allow(dead_code)] pub struct S;",
            "#[allow(dead_code)] #[derive(Clone)] pub struct S;",
            "use p::*; #[derive(Debug)] struct S;",
            "make_items!(); #[patch] struct Other; #[derive(Debug)] struct S;",
            "macro_rules! helper { () => {}; } #[derive(Debug)] struct S;",
        ] {
            assert!(builtin(source, "S"), "{source}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: c43 proc-macro derives can emit `mod std` and `mod core`"
    )]
    fn proc_macro_derive_names_are_never_item_free() {
        for source in [
            "#[derive(pm::ModStd)] struct Target;",
            "struct Target;",
            "#[derive(ModStd)] struct Target;",
            "#[derive(pm::ModCore)] struct Target;",
            "#[derive(std::fmt::Debug)] struct Target;",
            "#[cfg_attr(all(), derive(Debug))] struct Target;",
            "#[derive(Debug)] #[serde(rename = \"x\")] struct Target;",
            "#[derive(Debug)] #[my_attr] struct Target;",
        ] {
            assert!(!builtin(source, "Target"), "{source}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a shadowed derive name resolved to a procedural macro"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a shadowed builtin derive must block only items using its name"
    )]
    fn authored_bindings_shadow_only_the_names_used() {
        for binding in [
            "use p::derive;",
            "use p::Debug;",
            "use std::fmt::Debug;",
            "use core::fmt::Debug;",
            "#[cfg(test)] use p::{X as Debug, Y};",
            "#[patch] use p::Debug;",
            "macro_rules! Debug { () => {}; }",
        ] {
            let source = format!("{binding} #[derive(Debug)] struct Target;");
            assert!(!builtin(&source, "Target"), "{source}");
        }
        let source = "use p::Clone; #[derive(Clone)] struct A; #[derive(Debug)] struct B;";
        assert!(!builtin(source, "A"));
        assert!(builtin(source, "B"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a parent module's binding leaked into a child module's derive proof"
    )]
    fn module_bindings_reach_blocks_but_not_child_modules() {
        let block = "mod m { use probe::Debug; fn f() { #[derive(Debug)] struct Inner; } }";
        assert!(!builtin(block, "Inner"));
        let child = "mod m { use probe::Debug; mod child { #[derive(Debug)] struct Child; } }";
        assert!(builtin(child, "Child"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: an outer module attribute macro was ignored when certifying a nested derive"
    )]
    fn outer_module_attributes_fail_nested_derives() {
        for source in [
            "mod wrapper { #[patch] mod outer { mod inner { #[derive(Clone)] struct X; } } }",
            "#![patch] mod wrapper { mod outer { mod inner { #[derive(Clone)] struct X; } } }",
        ] {
            assert!(!builtin(source, "X"), "{source}");
        }
        // An inert attribute on every enclosing module still certifies.
        let allowed = "mod wrapper { #[allow(dead_code)] mod outer { mod inner { #[derive(Clone)] struct X; } } }";
        assert!(builtin(allowed, "X"));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: an unannotated macro invocation was certified item-free"
    )]
    fn macro_invocations_are_never_item_free() {
        for source in [
            "make_items!();",
            "make_items! {}",
            "fn f() { make_items!(); }",
        ] {
            let tree = parse(source);
            let root = tree.root_node();
            let mut item = None;
            let mut pending = vec![root];
            while let Some(node) = pending.pop() {
                if node.kind() == "macro_invocation" {
                    item = Some(node);
                }
                pending.extend(node.named_children(&mut node.walk()));
            }
            let item = item.expect("macro invocation");
            let mut charge = |_: usize| Ok::<_, Infallible>(());
            let index = crate::lexical_scope::RustLexicalScopeIndex::new(root, source);
            let scope = crate::lexical_scope::RustPlainScope::for_test(root, source, &index);
            assert!(
                !derive_names_are_builtin_bounded(&scope, item, source, &mut charge).unwrap(),
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: derive argument traversal charged only after scanning the whole token tree"
    )]
    fn derive_argument_walk_stops_at_the_budget() {
        let arguments = vec!["Clone"; 50].join(", ");
        let source = format!("#[derive({arguments})] struct S;");
        let tree = parse(&source);
        let root = tree.root_node();
        let item = item_named(root, &source, "S");
        let mut remaining = 5usize;
        let mut charge = |work: usize| {
            remaining = remaining.checked_sub(work).ok_or(())?;
            Ok::<_, ()>(())
        };

        let index = crate::lexical_scope::RustLexicalScopeIndex::new(root, &source);
        let scope = RustPlainScope::for_test(root, &source, &index);
        let result = derive_names_are_builtin_bounded(&scope, item, &source, &mut charge);
        assert!(result.is_err(), "the budget stops the token walk");
        assert_eq!(remaining, 0, "the walk consumed exactly the budget");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: passing a declaration_with_attribute wrapper node returned Unknown for a builtin derive"
    )]
    fn wrapped_and_unwrapped_derive_nodes_agree() {
        let source = "#[derive(Clone)] pub struct Wrapped;";
        let tree = parse(source);
        let root = tree.root_node();
        let struct_item = item_named(root, source, "Wrapped");
        let wrapper = struct_item.parent().expect("attribute wrapper");
        assert_eq!(wrapper.kind(), "declaration_with_attribute");
        let index = crate::lexical_scope::RustLexicalScopeIndex::new(root, source);
        let scope = crate::lexical_scope::RustPlainScope::for_test(root, source, &index);
        let mut charge = |_: usize| Ok::<_, Infallible>(());

        for item in [wrapper, struct_item] {
            assert!(derive_names_are_builtin_bounded(&scope, item, source, &mut charge).unwrap());
        }
    }
}
