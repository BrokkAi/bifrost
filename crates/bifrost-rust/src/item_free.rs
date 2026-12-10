//! Item-free inventory: which names a Rust lexical scope binds, and whether a
//! source item can be shown to expand to no unproven items.
//!
//! #16486 needs to select a source scope without trusting item-position macro
//! invocations, and #16487 R2 needs the same facts plus glob-absence answers to
//! prove standard paths through a value-only import. Both questions need one
//! conservative inventory per scope, so this module owns it and the lexical
//! scope arena fills it once during its existing direct-child walk.
//!
//! #16645 owns crate-level built-in attribute classification (`no_std`,
//! `no_implicit_prelude`, `feature`, ...). Proc-macro derives that can emit
//! `mod std` or `mod core` are #16486 (the c43 controls k, k2 and x). This
//! module leaves both room: an attribute shape it cannot prove is `Opaque`,
//! and a builtin `derive` is a candidate only when every written derive name
//! is one of the nine prelude derives. A proc-macro derive name, a path
//! derive, a helper attribute, or `cfg_attr` is `Opaque`.
//!
//! Every walk here is iterative and every visit is charged to the caller.

use std::collections::{HashMap, HashSet};

use tree_sitter::Node;

use crate::declarations::rust_node_text;
use crate::graph_support::{RustGlobNamespace, rust_path_segments};
use crate::imports::{
    RustImportBindingName, RustUseBinding, rust_extern_crate_macro_use, rust_use_bindings_bounded,
};
use crate::lexical_scope::{
    RustPlainScope, RustSyntaxRange, rust_block_statement_macro,
    rust_glob_head_may_be_block_local_bounded, rust_item_macro_invocation,
    rust_lexical_scope_is_module_boundary,
};
use crate::ownership::RustStandardRoot;
use crate::prelude::RUST_BUILTIN_DERIVES;
use crate::syntax::{outer_attributes, unwrap_attributes};

fn normalized(name: &str) -> &str {
    brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name)
}

/// The `derive` attribute name, which is itself a macro-namespace binding a
/// scope can shadow with `use attr::derive;`.
pub const RUST_ITEM_FREE_DERIVE_NAME: &str = "derive";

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
pub struct RustItemFreeNameMask(u16);

impl RustItemFreeNameMask {
    pub const EMPTY: Self = Self(0);
    /// Bit 0 is the `derive` attribute name.
    pub const DERIVE: Self = Self(1 << 0);

    fn builtin_bit(index: usize) -> Self {
        debug_assert!(index < RUST_BUILTIN_DERIVES.len());
        Self(1 << (index + 1))
    }

    fn name_at(index: usize) -> &'static str {
        if index == 0 {
            RUST_ITEM_FREE_DERIVE_NAME
        } else {
            RUST_BUILTIN_DERIVES[index - 1].name
        }
    }

    /// Every name this mask models, `derive` first and then the builtin derives
    /// in prelude order.
    pub fn all_names() -> impl Iterator<Item = &'static str> {
        (0..=RUST_BUILTIN_DERIVES.len()).map(Self::name_at)
    }

    /// The mask naming exactly `derive`.
    pub const fn derive_name() -> Self {
        Self::DERIVE
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let name = normalized(name.trim());
        if name == RUST_ITEM_FREE_DERIVE_NAME {
            return Some(Self::DERIVE);
        }
        Self::from_builtin_derive(name)
    }

    pub fn from_builtin_derive(name: &str) -> Option<Self> {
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

    pub fn contains_name(self, name: &str) -> bool {
        Self::from_name(name).is_some_and(|other| self.0 & other.0 != 0)
    }

    /// Whether every name in `other` is also in this mask.
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Drop every name in `other`.
    pub fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The nine builtin derive bits without the `derive` attribute name.
    pub fn builtin_derives_only(self) -> Self {
        Self(self.0 & !Self::DERIVE.0)
    }

    pub fn iter_names(self) -> impl Iterator<Item = &'static str> {
        (0..=RUST_BUILTIN_DERIVES.len())
            .filter(move |index| self.0 & (1 << index) != 0)
            .map(Self::name_at)
    }
}

/// Which standard roots a proof depends on.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct RustItemFreeStandardRoots(u8);

impl RustItemFreeStandardRoots {
    pub const EMPTY: Self = Self(0);
    pub const STD: Self = Self(1 << 0);
    pub const CORE: Self = Self(1 << 1);
    pub const ALLOC: Self = Self(1 << 2);

    pub fn from_root(root: RustStandardRoot) -> Self {
        match root {
            RustStandardRoot::Std => Self::STD,
            RustStandardRoot::Core => Self::CORE,
            RustStandardRoot::Alloc => Self::ALLOC,
        }
    }

    pub fn contains(self, root: RustStandardRoot) -> bool {
        self.contains_all(Self::from_root(root))
    }

    pub fn contains_all(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    pub fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn iter(self) -> impl Iterator<Item = RustStandardRoot> {
        [
            RustStandardRoot::Std,
            RustStandardRoot::Core,
            RustStandardRoot::Alloc,
        ]
        .into_iter()
        .filter(move |root| self.contains(*root))
    }
}

/// One glob import in a scope, with the declaration a selected absence proof
/// can re-read.
#[derive(Clone, Debug)]
pub struct RustItemFreeGlobRef {
    pub declaration_start_byte: usize,
    pub path: Vec<String>,
    pub leading_absolute: bool,
    pub(crate) declaration: RustSyntaxRange,
}

impl RustItemFreeGlobRef {
    /// The heap this glob owns; the struct itself lives in its scope.
    pub fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        brokk_bifrost_core::hash::allocated_vec_slot_bytes(&self.path)
            + self
                .path
                .iter()
                .map(|segment| allocation_size(segment.capacity()))
                .sum::<usize>()
    }
}

/// A selected absence answer for one name of one glob import.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RustItemFreeGlobAnswer {
    ClosedAbsent,
    Present,
    Unknown,
}

/// The source-only answer: a glob's export surface is never authored in this
/// source, so no absence follows from parsing alone.
pub fn source_only_glob_unknown(
    _glob: &RustItemFreeGlobRef,
    _namespace: RustGlobNamespace,
    _name: &str,
) -> RustItemFreeGlobAnswer {
    RustItemFreeGlobAnswer::Unknown
}

/// The item-free facts of one lexical scope.
#[derive(Debug, Default)]
pub struct ScopeItemFree {
    /// Any non-std-exact `use` or `macro_definition` binding one of the ten
    /// names: the prelude derive is not what that spelling resolves to.
    non_std_bound: RustItemFreeNameMask,
    /// The same names bound through an exact `std::<module>::<Name>` import.
    std_exact_std: RustItemFreeNameMask,
    /// The same names bound through an exact `core::<module>::<Name>` import.
    std_exact_core: RustItemFreeNameMask,
    /// The builtin derives used by direct-child items of this scope. A sibling
    /// derive whose name an outer scope shadows can be a proc macro, so the
    /// scope chain must see these names.
    builtin_derive_uses: RustItemFreeNameMask,
    /// A local `mod`, type item, `use`, or `extern crate` binding `std` or
    /// `core` in this scope.
    binds_local_roots: RustItemFreeStandardRoots,
    globs: Vec<RustItemFreeGlobRef>,
    /// An inner attribute of this scope may rewrite the scope's tokens. Kept as
    /// one flag so an enclosing-owner check stays O(scopes), never O(items).
    inner_attrs_rewrite_tokens: bool,
    unknown: bool,
}

impl ScopeItemFree {
    pub fn bound(&self) -> RustItemFreeNameMask {
        self.non_std_bound
            .union(self.std_exact_std)
            .union(self.std_exact_core)
    }

    pub fn std_exact(&self) -> RustItemFreeNameMask {
        self.std_exact_std
            .union(self.std_exact_core)
            .without(self.non_std_bound)
    }

    /// The glob imports of this scope, in source order.
    pub fn globs(&self) -> &[RustItemFreeGlobRef] {
        &self.globs
    }

    /// Whether the source cannot bound this scope's expansions at all.
    pub fn is_unknown(&self) -> bool {
        self.unknown
    }

    pub fn is_empty(&self) -> bool {
        self.bound().is_empty()
            && self.builtin_derive_uses.is_empty()
            && self.binds_local_roots.is_empty()
            && self.globs.is_empty()
            && !self.inner_attrs_rewrite_tokens
            && !self.unknown
    }

    /// Heap-only retention: `ScopeEvents` already carries this struct inline,
    /// so adding `size_of::<Self>()` here would double count it.
    pub fn retained_bytes(&self) -> usize {
        brokk_bifrost_core::hash::allocated_vec_slot_bytes(&self.globs)
            + self
                .globs
                .iter()
                .map(RustItemFreeGlobRef::retained_bytes)
                .sum::<usize>()
    }

    fn mark_unknown(&mut self) {
        self.unknown = true;
    }
}

/// One scope of an item-free chain, innermost first.
pub struct RustItemFreeScopeStep<'a> {
    pub(crate) item_free: &'a ScopeItemFree,
    pub(crate) module_boundary: bool,
}

/// A whole-file item-free inventory, for callers that hold no scope arena.
pub struct RustItemFreeInventory<'tree> {
    root: Node<'tree>,
    scopes: Vec<RustItemFreeInventoryScope>,
}

struct RustItemFreeInventoryScope {
    range: RustSyntaxRange,
    parent: Option<usize>,
    module_boundary: bool,
    item_free: ScopeItemFree,
}

impl<'tree> RustItemFreeInventory<'tree> {
    pub fn root(&self) -> Node<'tree> {
        self.root
    }

    pub fn retained_bytes(&self) -> usize {
        brokk_bifrost_core::hash::allocated_vec_slot_bytes(&self.scopes)
            + self
                .scopes
                .iter()
                .map(|scope| scope.item_free.retained_bytes())
                .sum::<usize>()
    }

    fn containing(&self, item: Node<'_>) -> usize {
        let mut id = self
            .scopes
            .partition_point(|scope| scope.range.start_byte() <= item.start_byte())
            .checked_sub(1)
            .expect("item starts inside the inventoried root");
        while self.scopes[id].range.byte_range().end < item.end_byte() {
            id = self.scopes[id]
                .parent
                .expect("item ends inside the inventoried root");
        }
        if self.scopes[id].range.start_byte() == item.start_byte()
            && self.scopes[id].range.byte_range().end == item.end_byte()
        {
            self.scopes[id].parent.unwrap_or(id)
        } else {
            id
        }
    }
}

/// The result of one scope's direct-child item-free walk.
pub(crate) struct RustItemFreeCollection {
    pub(crate) item_free: ScopeItemFree,
    pub(crate) derive_candidates: HashSet<usize>,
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
    charge(1)?;
    let Some(path) = attribute_path(attribute_item) else {
        return Ok(true);
    };
    if crate::resolution::rust_tool_attribute_path(&path, source) {
        return Ok(false);
    }
    let [segment] = path.as_slice() else {
        return Ok(true);
    };
    if segment.kind() != "identifier" || segment.has_error() || segment.is_missing() {
        return Ok(true);
    }
    let name = normalized(rust_node_text(*segment, source).trim());
    let attribute = attribute_item
        .named_child(0)
        .expect("a classified attribute has its attribute node");
    match name {
        // The payload can add an arbitrary attribute, including a proc macro.
        "cfg_attr" => Ok(true),
        "derive" => Ok(true),
        "unsafe" => Ok(!unsafe_attribute_is_inert(
            attribute.child_by_field_name("arguments"),
            source,
        )),
        name => {
            Ok(rust_builtin_attribute_effects(name).is_none_or(|effects| effects.rewrites_tokens))
        }
    }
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

fn local_root_for_name(name: &str) -> Option<RustStandardRoot> {
    match normalized(name.trim()) {
        "std" => Some(RustStandardRoot::Std),
        "core" => Some(RustStandardRoot::Core),
        _ => None,
    }
}

fn bind_local_root(roots: RustItemFreeStandardRoots, name: &str) -> RustItemFreeStandardRoots {
    match local_root_for_name(name) {
        Some(root) => roots.union(RustItemFreeStandardRoots::from_root(root)),
        None => roots,
    }
}

fn record_use_binding(item_free: &mut ScopeItemFree, leaf: &RustUseBinding, declaration: Node<'_>) {
    match leaf.binding_name() {
        RustImportBindingName::Glob => {
            item_free.globs.push(RustItemFreeGlobRef {
                declaration_start_byte: declaration.start_byte(),
                path: leaf.path().to_vec(),
                leading_absolute: leaf.leading_absolute(),
                declaration: RustSyntaxRange::of(declaration),
            });
        }
        RustImportBindingName::Named(name) => {
            if let Some(root) = local_root_for_name(&name) {
                item_free.binds_local_roots = item_free
                    .binds_local_roots
                    .union(RustItemFreeStandardRoots::from_root(root));
            }
            let Some(mask) = RustItemFreeNameMask::from_name(&name) else {
                return;
            };
            let path = leaf.path();
            let exact = !leaf.module_self
                && path.len() == 3
                && path[2] == normalized(&name)
                && crate::prelude::rust_builtin_derive(&[
                    path[0].as_str(),
                    path[1].as_str(),
                    path[2].as_str(),
                ])
                .is_some();
            if exact && path[0] == "std" {
                item_free.std_exact_std = item_free.std_exact_std.union(mask);
            } else if exact && path[0] == "core" {
                item_free.std_exact_core = item_free.std_exact_core.union(mask);
            } else {
                item_free.non_std_bound = item_free.non_std_bound.union(mask);
            }
        }
        RustImportBindingName::Unnamed => {}
    }
}

/// Whether an outer attribute run at `attribute` is followed by the item it
/// decorates. Grouped attributes normally live on the item's wrapper, but a
/// recovery tree can put an `attribute_item` directly in a scope; a dangling
/// one must stay opaque rather than silently decorate nothing.
fn attribute_run_has_owner(attribute: Node<'_>) -> bool {
    let mut next = attribute.next_named_sibling();
    while let Some(sibling) = next {
        if matches!(
            sibling.kind(),
            "line_comment" | "block_comment" | "attribute_item"
        ) {
            next = sibling.next_named_sibling();
        } else {
            return true;
        }
    }
    false
}

/// Collect one direct child's contribution to its scope.
pub(crate) fn collect_item_free_child_bounded<F, E>(
    raw_child: Node<'_>,
    in_block: bool,
    source: &str,
    charge: &mut F,
    item_free: &mut ScopeItemFree,
    derive_candidates: &mut HashSet<usize>,
    use_bindings: &mut HashMap<(usize, usize), Vec<RustUseBinding>>,
) -> Result<(), E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(1)?;
    let inner_attribute = raw_child.kind() == "inner_attribute_item";
    if raw_child.has_error() || raw_child.is_missing() {
        item_free.mark_unknown();
        if inner_attribute {
            item_free.inner_attrs_rewrite_tokens = true;
        }
        return Ok(());
    }
    if matches!(raw_child.kind(), "line_comment" | "block_comment") {
        return Ok(());
    }
    if raw_child.kind() == "attribute_item" {
        // `outer_attributes` on the decorated item already reads the whole
        // run, so the attribute child adds nothing unless it decorates no item.
        if !attribute_run_has_owner(raw_child) {
            item_free.mark_unknown();
        }
        return Ok(());
    }
    let child = unwrap_attributes(raw_child);
    if child.kind() == "inner_attribute_item" {
        if attribute_item_rewrites_tokens(child, source, charge)? {
            item_free.mark_unknown();
            item_free.inner_attrs_rewrite_tokens = true;
        }
        return Ok(());
    }
    if child.kind() == "use_declaration" || child.kind() == "extern_crate_declaration" {
        // A use declaration's own attributes never carry a derive, but a
        // transforming attribute on it can still add items.
        if classify_item_expansion_attributes_bounded(child, source, charge)?
            == ItemExpansionAttrClass::Opaque
        {
            item_free.mark_unknown();
            return Ok(());
        }
        if child.kind() == "extern_crate_declaration" {
            let (blanket, scope) = rust_extern_crate_macro_use(raw_child, source);
            if blanket
                || !matches!(
                    scope,
                    brokk_bifrost_core::analyzer::rust_facts::RustExternMacroUseScope::None
                )
            {
                item_free.mark_unknown();
            }
            let binding = child
                .child_by_field_name("alias")
                .or_else(|| child.child_by_field_name("name"));
            if let Some(binding) = binding {
                item_free.binds_local_roots =
                    bind_local_root(item_free.binds_local_roots, rust_node_text(binding, source));
            }
            return Ok(());
        }
        if child.child_by_field_name("argument").is_none() {
            item_free.mark_unknown();
            return Ok(());
        }
        let key = (child.start_byte(), child.end_byte());
        let leaves = match use_bindings.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(rust_use_bindings_bounded(child, source, &mut *charge)?)
            }
        };
        for leaf in leaves.iter() {
            charge(1)?;
            record_use_binding(item_free, leaf, child);
        }
        return Ok(());
    }
    let class = classify_item_expansion_attributes_bounded(child, source, charge)?;
    match class {
        ItemExpansionAttrClass::Opaque => {
            item_free.mark_unknown();
            return Ok(());
        }
        ItemExpansionAttrClass::BuiltinDeriveCandidate { derives } => {
            derive_candidates.insert(child.id());
            item_free.builtin_derive_uses = item_free
                .builtin_derive_uses
                .union(derives.union(RustItemFreeNameMask::derive_name()));
        }
        ItemExpansionAttrClass::Inert => {}
    }
    let item_macro = if in_block {
        rust_block_statement_macro(raw_child)
    } else {
        rust_item_macro_invocation(child)
    };
    if item_macro {
        item_free.mark_unknown();
        return Ok(());
    }
    if child.kind() == "macro_definition"
        && let Some(name) = child.child_by_field_name("name")
    {
        let name = rust_node_text(name, source);
        if let Some(mask) = RustItemFreeNameMask::from_name(name) {
            item_free.non_std_bound = item_free.non_std_bound.union(mask);
        }
        item_free.binds_local_roots = bind_local_root(item_free.binds_local_roots, name);
        return Ok(());
    }
    if matches!(
        child.kind(),
        "mod_item" | "struct_item" | "enum_item" | "union_item" | "trait_item" | "type_item"
    ) && let Some(name) = child.child_by_field_name("name")
    {
        item_free.binds_local_roots =
            bind_local_root(item_free.binds_local_roots, rust_node_text(name, source));
    }
    Ok(())
}

/// Collect one scope's direct-child item-free facts.
pub(crate) fn collect_scope_item_free_bounded<F, E>(
    scope: Node<'_>,
    source: &str,
    charge: &mut F,
) -> Result<RustItemFreeCollection, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let mut collection = RustItemFreeCollection {
        item_free: ScopeItemFree::default(),
        derive_candidates: HashSet::default(),
    };
    let mut use_bindings = HashMap::default();
    let in_block = scope.kind() == "block";
    for raw_child in scope.named_children(&mut scope.walk()) {
        collect_item_free_child_bounded(
            raw_child,
            in_block,
            source,
            charge,
            &mut collection.item_free,
            &mut collection.derive_candidates,
            &mut use_bindings,
        )?;
    }
    Ok(collection)
}

/// Walk a file once and inventory every item-free scope. Callers that already
/// own a scope arena must use the arena accessors instead.
pub fn rust_item_free_inventory_bounded<'tree, F, E>(
    root: Node<'tree>,
    source: &str,
    charge: &mut F,
) -> Result<RustItemFreeInventory<'tree>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let mut inventory = RustItemFreeInventory {
        root,
        scopes: Vec::new(),
    };
    let mut stack: Vec<(Node<'tree>, Option<usize>)> = vec![(root, None)];
    while let Some((node, parent)) = stack.pop() {
        charge(1)?;
        let retained = matches!(node.kind(), "block" | "declaration_list" | "source_file");
        let child_parent = if retained {
            let collection = collect_scope_item_free_bounded(node, source, charge)?;
            let id = inventory.scopes.len();
            inventory.scopes.push(RustItemFreeInventoryScope {
                range: RustSyntaxRange::of(node),
                parent,
                module_boundary: rust_lexical_scope_is_module_boundary(node),
                item_free: collection.item_free,
            });
            Some(id)
        } else {
            parent
        };
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        stack.extend(
            children
                .into_iter()
                .rev()
                .map(|child| (child, child_parent)),
        );
    }
    Ok(inventory)
}

/// The one item-free chain both a scope arena and a standalone inventory can
/// supply to the derive walk.
trait RustItemFreeScopeSource<'tree> {
    /// Every retained scope enclosing the item, innermost first, up to the
    /// file root. An outer module attribute can rewrite the whole subtree, so
    /// the chain never stops at an inline module boundary.
    fn item_free_enclosing_chain(&self, item: Node<'tree>) -> Vec<RustItemFreeScopeStep<'_>>;
    fn item_free_root(&self) -> Node<'tree>;
}

impl<'tree> RustItemFreeScopeSource<'tree> for RustPlainScope<'tree> {
    fn item_free_enclosing_chain(&self, item: Node<'tree>) -> Vec<RustItemFreeScopeStep<'_>> {
        self.item_free_enclosing_chain(item)
    }

    fn item_free_root(&self) -> Node<'tree> {
        self.root()
    }
}

impl<'tree> RustItemFreeScopeSource<'tree> for RustItemFreeInventory<'tree> {
    fn item_free_enclosing_chain(&self, item: Node<'tree>) -> Vec<RustItemFreeScopeStep<'_>> {
        let mut id = self.containing(item);
        let mut steps = Vec::new();
        loop {
            let scope = &self.scopes[id];
            steps.push(RustItemFreeScopeStep {
                item_free: &scope.item_free,
                module_boundary: scope.module_boundary,
            });
            let Some(parent) = scope.parent else {
                break;
            };
            id = parent;
        }
        steps
    }

    fn item_free_root(&self) -> Node<'tree> {
        self.root
    }
}

/// The item-free answer for one source item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RustItemFreeAnswer {
    /// The item contributes no unproven item and every macro-namespace name it
    /// uses is a prelude derive.
    ProvenItemFree {
        builtin_derives: RustItemFreeNameMask,
        relies_on_standard_roots: RustItemFreeStandardRoots,
    },
    /// A macro-namespace name the item uses is bound to a non-prelude item, so
    /// the item may be a procedural macro expansion.
    Present,
    /// The source cannot prove the item expands to no unproven item.
    Unknown,
}

impl RustItemFreeAnswer {
    pub fn is_proven_item_free(self) -> bool {
        matches!(self, Self::ProvenItemFree { .. })
    }
}

/// Check every enclosing owner up to the file root. A module attribute macro
/// can rewrite a whole subtree and inject bindings below it, so certification
/// never stops at the nearest inline module.
fn enclosing_owners_known_bounded<F, E>(
    item: Node<'_>,
    source: &str,
    enclosing_chain: &[RustItemFreeScopeStep<'_>],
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

fn derive_item_free_with_source<'tree, F, E, G, S>(
    scopes: &S,
    item: Node<'tree>,
    source: &str,
    charge: &mut F,
    glob_absence: &mut G,
) -> Result<RustItemFreeAnswer, E>
where
    S: RustItemFreeScopeSource<'tree>,
    F: FnMut(usize) -> Result<(), E>,
    G: FnMut(&RustItemFreeGlobRef, RustGlobNamespace, &str) -> Result<RustItemFreeGlobAnswer, E>,
{
    // A macro invocation is never the authored item itself: it can emit
    // arbitrary items and must fail closed before any attribute proof.
    let unwrapped = unwrap_attributes(item);
    if item.has_error()
        || item.is_missing()
        || unwrapped.has_error()
        || unwrapped.is_missing()
        || unwrapped.kind() == "macro_invocation"
        || rust_item_macro_invocation(unwrapped)
        || rust_block_statement_macro(item)
        || rust_block_statement_macro(unwrapped)
    {
        return Ok(RustItemFreeAnswer::Unknown);
    }
    let class = classify_item_expansion_attributes_bounded(unwrapped, source, charge)?;
    if class == ItemExpansionAttrClass::Opaque {
        return Ok(RustItemFreeAnswer::Unknown);
    }
    let chain = scopes.item_free_enclosing_chain(unwrapped);
    debug_assert!(
        !chain.is_empty(),
        "an item inside the indexed root has a containing scope"
    );
    if !enclosing_owners_known_bounded(unwrapped, source, &chain, charge)? {
        return Ok(RustItemFreeAnswer::Unknown);
    }
    let (derives, item_required) = match class {
        ItemExpansionAttrClass::Inert => {
            return Ok(RustItemFreeAnswer::ProvenItemFree {
                builtin_derives: RustItemFreeNameMask::EMPTY,
                relies_on_standard_roots: RustItemFreeStandardRoots::EMPTY,
            });
        }
        ItemExpansionAttrClass::BuiltinDeriveCandidate { derives } => {
            (derives, derives.union(RustItemFreeNameMask::derive_name()))
        }
        ItemExpansionAttrClass::Opaque => unreachable!("opaque items return above"),
    };
    let root = scopes.item_free_root();
    let empty_no_items = HashSet::new();
    let mut saw_unknown = false;
    let mut sibling_required = RustItemFreeNameMask::EMPTY;
    let mut relies_on_standard_roots = RustItemFreeStandardRoots::EMPTY;
    let mut local_roots_bound = RustItemFreeStandardRoots::EMPTY;
    let mut globs_seen: Vec<&RustItemFreeGlobRef> = Vec::new();
    for step in &chain {
        charge(1)?;
        let inventory = step.item_free;
        if inventory.unknown {
            saw_unknown = true;
        }
        if item_required.intersects(inventory.non_std_bound) {
            return Ok(RustItemFreeAnswer::Present);
        }
        sibling_required = sibling_required.union(inventory.builtin_derive_uses);
        if sibling_required
            .without(item_required)
            .intersects(inventory.non_std_bound)
        {
            saw_unknown = true;
        }
        let all_required = item_required.union(sibling_required);
        for name in all_required.iter_names() {
            if inventory.std_exact_std.contains_name(name) {
                relies_on_standard_roots =
                    relies_on_standard_roots.union(RustItemFreeStandardRoots::STD);
            }
            if inventory.std_exact_core.contains_name(name) {
                relies_on_standard_roots =
                    relies_on_standard_roots.union(RustItemFreeStandardRoots::CORE);
            }
        }
        local_roots_bound = local_roots_bound.union(inventory.binds_local_roots);
        for glob in &inventory.globs {
            charge(1)?;
            globs_seen.push(glob);
            // A glob inside an inline module that itself sits in a block can
            // resolve against a block-local head, so every glob in the chain
            // gets the origin check. Source-file and anchored heads are O(1).
            let declaration = glob.declaration.resolve(root);
            if rust_glob_head_may_be_block_local_bounded(
                declaration,
                &glob.path,
                glob.leading_absolute,
                &empty_no_items,
                source,
                charge,
            )? {
                saw_unknown = true;
                continue;
            }
            for name in all_required.iter_names() {
                charge(1)?;
                match glob_absence(glob, RustGlobNamespace::Macro, name)? {
                    RustItemFreeGlobAnswer::ClosedAbsent => {}
                    RustItemFreeGlobAnswer::Present => {
                        if item_required.contains_name(name) {
                            return Ok(RustItemFreeAnswer::Present);
                        }
                        saw_unknown = true;
                    }
                    RustItemFreeGlobAnswer::Unknown => saw_unknown = true,
                }
            }
        }
        // The enclosing chain continues to the file root for owner checks,
        // but bindings never cross a module boundary.
        if step.module_boundary {
            break;
        }
    }
    if relies_on_standard_roots.intersects(local_roots_bound) {
        saw_unknown = true;
    }
    if !relies_on_standard_roots.is_empty() {
        for glob in &globs_seen {
            for root_name in relies_on_standard_roots.iter() {
                charge(1)?;
                if glob_absence(glob, RustGlobNamespace::Type, root_name.name())?
                    != RustItemFreeGlobAnswer::ClosedAbsent
                {
                    saw_unknown = true;
                }
            }
        }
    }
    if saw_unknown {
        Ok(RustItemFreeAnswer::Unknown)
    } else {
        Ok(RustItemFreeAnswer::ProvenItemFree {
            builtin_derives: derives,
            relies_on_standard_roots,
        })
    }
}

/// Decide whether one source item is item-free, reusing a request's existing
/// scope arena.
pub fn derive_item_free_bounded<'tree, F, E, G>(
    scopes: &RustPlainScope<'tree>,
    item: Node<'tree>,
    source: &str,
    charge: &mut F,
    glob_absence: &mut G,
) -> Result<RustItemFreeAnswer, E>
where
    F: FnMut(usize) -> Result<(), E>,
    G: FnMut(&RustItemFreeGlobRef, RustGlobNamespace, &str) -> Result<RustItemFreeGlobAnswer, E>,
{
    derive_item_free_with_source(scopes, item, source, charge, glob_absence)
}

/// The same decision over a standalone inventory, for callers with no arena.
pub fn derive_item_free_from_inventory_bounded<'tree, F, E, G>(
    inventory: &RustItemFreeInventory<'tree>,
    item: Node<'tree>,
    source: &str,
    charge: &mut F,
    glob_absence: &mut G,
) -> Result<RustItemFreeAnswer, E>
where
    F: FnMut(usize) -> Result<(), E>,
    G: FnMut(&RustItemFreeGlobRef, RustGlobNamespace, &str) -> Result<RustItemFreeGlobAnswer, E>,
{
    derive_item_free_with_source(inventory, item, source, charge, glob_absence)
}

/// Which `#[macro_use]` form a crate root's `extern crate` declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RustCrateRootMacroUseKind {
    Blanket,
    Selective,
    CfgAttr,
    Unclassified,
}

/// The crate-root macro-use answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RustCrateRootMacroUse {
    Absent,
    Present(RustCrateRootMacroUseKind),
    Unknown,
}

fn extern_crate_macro_use_kind<F, E>(
    child: Node<'_>,
    source: &str,
    charge: &mut F,
) -> Result<Option<RustCrateRootMacroUseKind>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    use crate::resolution::RustEffectiveItemAttribute;
    if child.has_error() || child.is_missing() {
        return Ok(Some(RustCrateRootMacroUseKind::Unclassified));
    }
    // Read the direct attributes with one charged parse, then expand
    // `cfg_attr` through an explicit work stack. Nothing here scans a token
    // tree without metering it first, so a capped caller stops inside a long
    // attribute instead of after reading all of it.
    let mut pending: Vec<RustEffectiveItemAttribute<'_>> = Vec::new();
    for attribute_item in outer_attributes(child) {
        charge(1)?;
        if attribute_item.has_error() || attribute_item.is_missing() {
            return Ok(Some(RustCrateRootMacroUseKind::Unclassified));
        }
        let Some(attribute) = attribute_item.named_child(0) else {
            return Ok(Some(RustCrateRootMacroUseKind::Unclassified));
        };
        let Some(path_node) = attribute.named_child(0) else {
            return Ok(Some(RustCrateRootMacroUseKind::Unclassified));
        };
        let Some(path) = rust_path_segments(path_node) else {
            return Ok(Some(RustCrateRootMacroUseKind::Unclassified));
        };
        if path.is_empty() {
            return Ok(Some(RustCrateRootMacroUseKind::Unclassified));
        }
        pending.push(RustEffectiveItemAttribute {
            path,
            arguments: attribute.child_by_field_name("arguments"),
            has_value: attribute.child_by_field_name("value").is_some(),
            from_cfg_attr: false,
        });
    }
    pending.reverse();
    let mut kind = None;
    let mut rank = 0u8;
    let mut record = |candidate: RustCrateRootMacroUseKind, candidate_rank: u8| {
        if candidate_rank > rank {
            kind = Some(candidate);
            rank = candidate_rank;
        }
    };
    while let Some(attribute) = pending.pop() {
        charge(1)?;
        let single_name = match attribute.path.as_slice() {
            [segment] if segment.kind() == "identifier" => {
                Some(normalized(rust_node_text(*segment, source).trim()))
            }
            _ => None,
        };
        match single_name {
            Some("cfg_attr") => {
                let Some(inner) =
                    cfg_attr_payload_attributes_bounded(attribute.arguments, source, charge)?
                else {
                    return Ok(Some(RustCrateRootMacroUseKind::Unclassified));
                };
                pending.extend(inner.into_iter().rev());
            }
            Some("macro_use") => {
                let conditional = attribute.from_cfg_attr;
                let RustEffectiveItemAttribute {
                    arguments,
                    has_value,
                    ..
                } = attribute;
                if has_value {
                    record(RustCrateRootMacroUseKind::Unclassified, 1);
                } else if let Some(arguments) = arguments {
                    if macro_use_arguments_well_formed_bounded(arguments, charge)? {
                        if conditional {
                            record(RustCrateRootMacroUseKind::CfgAttr, 2);
                        } else {
                            record(RustCrateRootMacroUseKind::Selective, 3);
                        }
                    } else {
                        record(RustCrateRootMacroUseKind::Unclassified, 1);
                    }
                } else if conditional {
                    record(RustCrateRootMacroUseKind::CfgAttr, 2);
                } else {
                    record(RustCrateRootMacroUseKind::Blanket, 4);
                }
            }
            Some("cfg" | "no_link") => {}
            Some(name)
                if rust_builtin_attribute_effects(name)
                    .is_some_and(|effects| !effects.rewrites_tokens) => {}
            _ if crate::resolution::rust_tool_attribute_path(&attribute.path, source) => {}
            _ => record(RustCrateRootMacroUseKind::Unclassified, 1),
        }
    }
    Ok(kind)
}

/// Parse one attribute payload group from a `cfg_attr` token list.
fn attribute_group_from_tokens<'tree>(
    group: &[Node<'tree>],
) -> Option<(Vec<Node<'tree>>, Option<Node<'tree>>, bool)> {
    let first = group.first()?;
    if first.kind() != "identifier" {
        return None;
    }
    let mut path = vec![*first];
    let mut index = 1;
    while group.get(index).is_some_and(|token| token.kind() == "::") {
        let segment = group.get(index + 1)?;
        if segment.kind() != "identifier" {
            return None;
        }
        path.push(*segment);
        index += 2;
    }
    let remaining = &group[index..];
    match remaining {
        [] => Some((path, None, false)),
        [arguments] if arguments.kind() == "token_tree" => Some((path, Some(*arguments), false)),
        [equals, value @ ..] if equals.kind() == "=" && !value.is_empty() => {
            Some((path, None, true))
        }
        _ => None,
    }
}

/// Split one `cfg_attr(...)` token tree into payload attributes, charging each
/// token and validating the predicate. `None` is a malformed tree.
fn cfg_attr_payload_attributes_bounded<'tree, F, E>(
    arguments: Option<Node<'tree>>,
    source: &str,
    charge: &mut F,
) -> Result<Option<Vec<crate::resolution::RustEffectiveItemAttribute<'tree>>>, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    let Some(arguments) = arguments.filter(|arguments| arguments.kind() == "token_tree") else {
        return Ok(None);
    };
    let mut cursor = arguments.walk();
    let mut saw_open = false;
    let mut saw_close = false;
    let mut groups: Vec<Vec<Node<'tree>>> = Vec::new();
    let mut current: Vec<Node<'tree>> = Vec::new();
    for token in arguments.children(&mut cursor) {
        charge(1)?;
        if token.is_extra() {
            continue;
        }
        match token.kind() {
            "(" if !saw_open && !saw_close => saw_open = true,
            ")" if saw_open && !saw_close => {
                saw_close = true;
                if !current.is_empty() {
                    groups.push(std::mem::take(&mut current));
                }
            }
            "," if saw_open && !saw_close => {
                if current.is_empty() {
                    return Ok(None);
                }
                groups.push(std::mem::take(&mut current));
            }
            _ if !saw_open || saw_close => return Ok(None),
            _ => current.push(token),
        }
    }
    if !saw_close || groups.len() < 2 {
        return Ok(None);
    }
    if crate::lexical_scope::rust_cfg_predicate_condition(&groups[0], source).is_none() {
        return Ok(None);
    }
    let mut attributes = Vec::new();
    for group in groups.into_iter().skip(1) {
        let Some((path, arguments, has_value)) = attribute_group_from_tokens(&group) else {
            return Ok(None);
        };
        attributes.push(crate::resolution::RustEffectiveItemAttribute {
            path,
            arguments,
            has_value,
            from_cfg_attr: true,
        });
    }
    Ok(Some(attributes))
}

/// Whether `macro_use`'s token tree is a comma-separated list of single
/// identifiers. Every token is charged before it is inspected.
fn macro_use_arguments_well_formed_bounded<F, E>(
    arguments: Node<'_>,
    charge: &mut F,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    if arguments.kind() != "token_tree" {
        return Ok(false);
    }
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
                    return Ok(false);
                }
                group_has_token = false;
            }
            _ if !saw_open || saw_close => return Ok(false),
            _ => {
                if group_has_token
                    || token.kind() != "identifier"
                    || token.has_error()
                    || token.is_missing()
                {
                    return Ok(false);
                }
                group_has_token = true;
            }
        }
    }
    Ok(saw_close)
}

/// Whether a crate root's own builtin derive items can be taken as builtin.
fn crate_root_derives_unshadowed<F, E, G>(
    item: Node<'_>,
    inventory: &ScopeItemFree,
    source: &str,
    charge: &mut F,
    glob_absence: &mut G,
) -> Result<bool, E>
where
    F: FnMut(usize) -> Result<(), E>,
    G: FnMut(&RustItemFreeGlobRef, RustGlobNamespace, &str) -> Result<RustItemFreeGlobAnswer, E>,
{
    let ItemExpansionAttrClass::BuiltinDeriveCandidate { derives } =
        classify_item_expansion_attributes_bounded(item, source, charge)?
    else {
        return Ok(true);
    };
    let required = derives.union(RustItemFreeNameMask::derive_name());
    if required.intersects(inventory.non_std_bound) {
        return Ok(false);
    }
    // A crate root that imports a derive name from the standard library would
    // rely on a certification this source-only walk does not own.
    if required.intersects(inventory.std_exact()) {
        return Ok(false);
    }
    for glob in &inventory.globs {
        for name in required.iter_names() {
            charge(1)?;
            if glob_absence(glob, RustGlobNamespace::Macro, name)?
                == RustItemFreeGlobAnswer::ClosedAbsent
            {
                continue;
            }
            return Ok(false);
        }
    }
    Ok(true)
}

/// Classify the crate root's macro-use surface. Unlike
/// `rust_crate_root_macro_use_is_open`, this returns the shape, checks
/// top-level item expansions, and can ask a selected glob-absence oracle.
pub fn rust_crate_root_macro_use_bounded<F, E, G>(
    root: Node<'_>,
    source: &str,
    charge: &mut F,
    glob_absence: &mut G,
) -> Result<RustCrateRootMacroUse, E>
where
    F: FnMut(usize) -> Result<(), E>,
    G: FnMut(&RustItemFreeGlobRef, RustGlobNamespace, &str) -> Result<RustItemFreeGlobAnswer, E>,
{
    if root.kind() != "source_file" || root.is_error() || root.is_missing() {
        return Ok(RustCrateRootMacroUse::Unknown);
    }
    let root_inventory = collect_scope_item_free_bounded(root, source, charge)?.item_free;
    let mut saw_unknown = false;
    let mut present: Option<RustCrateRootMacroUseKind> = None;
    let mut rank = 0u8;
    let mut record = |candidate: RustCrateRootMacroUseKind, candidate_rank: u8| {
        if candidate_rank > rank {
            present = Some(candidate);
            rank = candidate_rank;
        }
    };
    for raw_child in root.named_children(&mut root.walk()) {
        charge(1)?;
        if raw_child.has_error() || raw_child.is_missing() {
            saw_unknown = true;
            continue;
        }
        if matches!(raw_child.kind(), "line_comment" | "block_comment") {
            continue;
        }
        if raw_child.kind() == "attribute_item" {
            // A grouped attribute run is read from the decorated item; a
            // direct attribute child is harmless only when it has an owner.
            if !attribute_run_has_owner(raw_child) {
                saw_unknown = true;
            }
            continue;
        }
        let child = unwrap_attributes(raw_child);
        if child.kind() == "inner_attribute_item" {
            if attribute_item_rewrites_tokens(child, source, charge)? {
                saw_unknown = true;
            }
            continue;
        }
        if child.kind() == "extern_crate_declaration" {
            match extern_crate_macro_use_kind(child, source, charge)? {
                Some(RustCrateRootMacroUseKind::Unclassified) => {
                    record(RustCrateRootMacroUseKind::Unclassified, 1)
                }
                Some(kind) => record(
                    kind,
                    match kind {
                        RustCrateRootMacroUseKind::Blanket => 4,
                        RustCrateRootMacroUseKind::Selective => 3,
                        RustCrateRootMacroUseKind::CfgAttr => 2,
                        RustCrateRootMacroUseKind::Unclassified => 1,
                    },
                ),
                None => {}
            }
            continue;
        }
        let class = classify_item_expansion_attributes_bounded(child, source, charge)?;
        match class {
            ItemExpansionAttrClass::Opaque => {
                saw_unknown = true;
                continue;
            }
            ItemExpansionAttrClass::BuiltinDeriveCandidate { .. } => {
                if !crate_root_derives_unshadowed(
                    child,
                    &root_inventory,
                    source,
                    charge,
                    glob_absence,
                )? {
                    saw_unknown = true;
                }
                continue;
            }
            ItemExpansionAttrClass::Inert => {}
        }
        // A `macro_rules!` definition is a declaration, not an invocation: it
        // cannot emit `#[macro_use] extern crate`. A definition that shadows a
        // derive name is already caught by the root inventory.
        if rust_item_macro_invocation(child) {
            saw_unknown = true;
        }
    }
    if let Some(kind) = present {
        Ok(RustCrateRootMacroUse::Present(kind))
    } else if saw_unknown {
        Ok(RustCrateRootMacroUse::Unknown)
    } else {
        Ok(RustCrateRootMacroUse::Absent)
    }
}

/// The source-only crate-root classification.
pub fn rust_crate_root_macro_use_source_only(
    root: Node<'_>,
    source: &str,
) -> RustCrateRootMacroUse {
    let mut charge = |_: usize| Ok::<_, std::convert::Infallible>(());
    let mut glob_absence =
        |glob: &RustItemFreeGlobRef, namespace: RustGlobNamespace, name: &str| {
            Ok::<_, std::convert::Infallible>(source_only_glob_unknown(glob, namespace, name))
        };
    rust_crate_root_macro_use_bounded(root, source, &mut charge, &mut glob_absence)
        .expect("infallible source-only crate-root walk")
}

/// Compose one file's item-free answer with the crate roots that could inject
/// macro-namespace names into it. `Present` outranks `Unknown`, which outranks
/// `ProvenItemFree`.
pub fn compose_item_free(
    per_file: RustItemFreeAnswer,
    crate_roots: &[RustCrateRootMacroUse],
    certified_roots: RustItemFreeStandardRoots,
) -> RustItemFreeAnswer {
    if per_file == RustItemFreeAnswer::Present
        || crate_roots
            .iter()
            .any(|answer| matches!(answer, RustCrateRootMacroUse::Present(_)))
    {
        return RustItemFreeAnswer::Present;
    }
    if crate_roots.is_empty()
        || per_file == RustItemFreeAnswer::Unknown
        || crate_roots
            .iter()
            .any(|answer| matches!(answer, RustCrateRootMacroUse::Unknown))
    {
        return RustItemFreeAnswer::Unknown;
    }
    let RustItemFreeAnswer::ProvenItemFree {
        relies_on_standard_roots,
        ..
    } = per_file
    else {
        unreachable!("every remaining per-file answer is Unknown or Present")
    };
    if !certified_roots.contains_all(relies_on_standard_roots) {
        return RustItemFreeAnswer::Unknown;
    }
    per_file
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

    fn derive_answer(
        source: &str,
        name: &str,
        glob_absence: &mut impl FnMut(
            &RustItemFreeGlobRef,
            RustGlobNamespace,
            &str,
        ) -> Result<RustItemFreeGlobAnswer, Infallible>,
    ) -> RustItemFreeAnswer {
        let tree = parse(source);
        let root = tree.root_node();
        let index = crate::lexical_scope::RustLexicalScopeIndex::new(root, source);
        let scope = crate::lexical_scope::RustPlainScope::for_test(root, source, &index);
        let item = item_named(root, source, name);
        let mut charge = |_: usize| Ok::<_, Infallible>(());
        derive_item_free_bounded(&scope, item, source, &mut charge, glob_absence).unwrap()
    }

    fn source_only_answer(source: &str, name: &str) -> RustItemFreeAnswer {
        derive_answer(source, name, &mut |glob, namespace, name| {
            Ok(source_only_glob_unknown(glob, namespace, name))
        })
    }

    fn closed_absent_answer(source: &str, name: &str) -> RustItemFreeAnswer {
        derive_answer(source, name, &mut |_, _, _| {
            Ok(RustItemFreeGlobAnswer::ClosedAbsent)
        })
    }

    fn glob_present_answer(source: &str, name: &str, glob_name: &str) -> RustItemFreeAnswer {
        derive_answer(source, name, &mut |_, _, name| {
            Ok(if name == glob_name {
                RustItemFreeGlobAnswer::Present
            } else {
                RustItemFreeGlobAnswer::ClosedAbsent
            })
        })
    }

    fn proven(
        derives: RustItemFreeNameMask,
        relies: RustItemFreeStandardRoots,
    ) -> RustItemFreeAnswer {
        RustItemFreeAnswer::ProvenItemFree {
            builtin_derives: derives,
            relies_on_standard_roots: relies,
        }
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
    fn name_mask_covers_derive_and_every_builtin_derive() {
        assert_eq!(
            RustItemFreeNameMask::from_name("derive"),
            Some(RustItemFreeNameMask::DERIVE)
        );
        let mut all = RustItemFreeNameMask::EMPTY;
        for derive in RUST_BUILTIN_DERIVES {
            let mask = RustItemFreeNameMask::from_builtin_derive(derive.name)
                .unwrap_or_else(|| panic!("{} has a bit", derive.name));
            assert_eq!(mask.builtin_derives_only(), mask);
            assert!(!all.intersects(mask), "{} has a unique bit", derive.name);
            all = all.union(mask);
        }
        assert_eq!(all.iter_names().count(), 9);
        assert_eq!(RustItemFreeNameMask::from_name("Serialize"), None);
        assert_eq!(
            RustItemFreeNameMask::all_names().count(),
            RUST_BUILTIN_DERIVES.len() + 1
        );
        assert_eq!(
            all.without(RustItemFreeNameMask::from_builtin_derive("Clone").unwrap()),
            all.without(RustItemFreeNameMask::from_builtin_derive("Clone").unwrap())
        );
    }

    #[test]
    fn standard_root_bitset_round_trips() {
        let roots = RustItemFreeStandardRoots::from_root(RustStandardRoot::Std)
            .union(RustItemFreeStandardRoots::from_root(RustStandardRoot::Core));
        assert!(roots.contains(RustStandardRoot::Std));
        assert!(roots.contains(RustStandardRoot::Core));
        assert_eq!(roots.iter().collect::<Vec<_>>().len(), 2);
        assert!(RustItemFreeStandardRoots::STD.contains(RustStandardRoot::Std));
        assert!(!RustItemFreeStandardRoots::STD.contains(RustStandardRoot::Core));
        assert!(RustItemFreeStandardRoots::EMPTY.is_empty());
        assert!(RustItemFreeStandardRoots::STD.intersects(roots));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a bare builtin derive was opaque, so the scope lost every later binding"
    )]
    fn builtin_derive_is_proven_item_free() {
        assert_eq!(
            source_only_answer("#[derive(Clone, Default)] struct Mutex;", "Mutex"),
            proven(
                RustItemFreeNameMask::from_builtin_derive("Clone")
                    .unwrap()
                    .union(RustItemFreeNameMask::from_builtin_derive("Default").unwrap()),
                RustItemFreeStandardRoots::EMPTY
            )
        );
        assert_eq!(
            source_only_answer("#[derive()] struct Empty;", "Empty"),
            proven(
                RustItemFreeNameMask::EMPTY,
                RustItemFreeStandardRoots::EMPTY
            )
        );
        assert_eq!(
            source_only_answer("struct Plain;", "Plain"),
            proven(
                RustItemFreeNameMask::EMPTY,
                RustItemFreeStandardRoots::EMPTY
            )
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: c43 proc-macro derives can emit `mod std` and `mod core`"
    )]
    fn proc_macro_derive_names_are_never_item_free() {
        for source in [
            "#[derive(pm::ModStd)] struct Target;",
            "#[derive(pm::ModStdValid)] struct Target;",
            "#[derive(ModStd)] struct Target;",
            "#[derive(pm::ModCore)] struct Target;",
            "#[derive(std::fmt::Debug)] struct Target;",
            "#[cfg_attr(all(), derive(Debug))] struct Target;",
            "#[derive(Debug)] #[serde(rename = \"x\")] struct Target;",
            "#[derive(Debug)] #[my_attr] struct Target;",
        ] {
            assert_eq!(
                source_only_answer(source, "Target"),
                RustItemFreeAnswer::Unknown,
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: stacked outer attributes were read as separate opaque children"
    )]
    fn stacked_outer_attributes_stay_item_free() {
        for source in [
            "#[derive(Clone)] #[allow(dead_code)] pub struct S;",
            "#[allow(dead_code)] #[derive(Clone)] pub struct S;",
        ] {
            assert_eq!(
                source_only_answer(source, "S"),
                proven(
                    RustItemFreeNameMask::from_builtin_derive("Clone").unwrap(),
                    RustItemFreeStandardRoots::EMPTY
                ),
                "{source}"
            );
            let tree = parse(source);
            assert_eq!(
                rust_crate_root_macro_use_source_only(tree.root_node(), source),
                RustCrateRootMacroUse::Absent,
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a macro_rules definition at the crate root was treated as an invocation"
    )]
    fn crate_root_macro_rules_definitions_are_declarations() {
        for (source, expected) in [
            (
                "macro_rules! helper { () => {}; }",
                RustCrateRootMacroUse::Absent,
            ),
            (
                "macro_rules! Debug { () => {}; } #[derive(Debug)] struct S;",
                RustCrateRootMacroUse::Unknown,
            ),
        ] {
            let tree = parse(source);
            assert_eq!(
                rust_crate_root_macro_use_source_only(tree.root_node(), source),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a shadowed derive name resolved to a procedural macro"
    )]
    fn shadowed_derive_name_is_present() {
        assert_eq!(
            source_only_answer(
                "use attr::derive; #[derive(Debug)] struct Target;",
                "Target"
            ),
            RustItemFreeAnswer::Present
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a shadowed sibling builtin derive hid an injected module"
    )]
    fn shadowed_sibling_builtin_derive_is_unknown() {
        assert_eq!(
            source_only_answer(
                "use probe::Debug; #[derive(Debug)] struct Target;",
                "Target"
            ),
            RustItemFreeAnswer::Present
        );
        assert_eq!(
            source_only_answer(
                "use probe::Clone; #[derive(Clone)] struct Sibling; #[derive(Debug)] struct Target;",
                "Target"
            ),
            RustItemFreeAnswer::Unknown
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a parent module's binding leaked into a child module's derive proof"
    )]
    fn module_bindings_reach_blocks_but_not_child_modules() {
        let block = "mod m { use probe::Debug; fn f() { #[derive(Debug)] struct Inner; } }";
        assert_eq!(
            source_only_answer(block, "Inner"),
            RustItemFreeAnswer::Present
        );
        let child = "mod m { use probe::Debug; mod child { #[derive(Debug)] struct Child; } }";
        assert_eq!(
            source_only_answer(child, "Child"),
            proven(
                RustItemFreeNameMask::from_builtin_derive("Debug").unwrap(),
                RustItemFreeStandardRoots::EMPTY
            )
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: an exact standard import of a derive name needs root certification"
    )]
    fn exact_std_import_relies_on_the_std_root() {
        let answer = source_only_answer(
            "use std::fmt::Debug; #[derive(Debug)] struct Target;",
            "Target",
        );
        let relies = RustItemFreeStandardRoots::STD;
        assert_eq!(
            answer,
            proven(
                RustItemFreeNameMask::from_builtin_derive("Debug").unwrap(),
                relies
            )
        );
        assert_eq!(
            compose_item_free(
                answer,
                &[RustCrateRootMacroUse::Absent],
                RustItemFreeStandardRoots::EMPTY
            ),
            RustItemFreeAnswer::Unknown
        );
        assert_eq!(
            compose_item_free(answer, &[RustCrateRootMacroUse::Absent], relies),
            answer
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: an exact core import of a derive name needs the core root"
    )]
    fn exact_core_import_relies_on_the_core_root() {
        assert_eq!(
            source_only_answer(
                "use core::fmt::Debug; #[derive(Debug)] struct Target;",
                "Target"
            ),
            proven(
                RustItemFreeNameMask::from_builtin_derive("Debug").unwrap(),
                RustItemFreeStandardRoots::CORE
            )
        );
        assert_eq!(
            source_only_answer(
                "mod core {} use core::fmt::Debug; #[derive(Debug)] struct Target;",
                "Target"
            ),
            RustItemFreeAnswer::Unknown
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a type-namespace glob was not checked for the certified standard root"
    )]
    fn standard_root_reliance_checks_type_namespace_globs() {
        let source = "use std::fmt::Debug; use local::*; #[derive(Debug)] struct Target;";
        let answer = derive_answer(source, "Target", &mut |_, namespace, name| {
            Ok(match (namespace, name) {
                (RustGlobNamespace::Type, "std") => RustItemFreeGlobAnswer::Present,
                _ => RustItemFreeGlobAnswer::ClosedAbsent,
            })
        });
        assert_eq!(answer, RustItemFreeAnswer::Unknown);
        assert_eq!(
            closed_absent_answer(source, "Target"),
            proven(
                RustItemFreeNameMask::from_builtin_derive("Debug").unwrap(),
                RustItemFreeStandardRoots::STD
            )
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a local `mod std` made an exact std derive import look certified"
    )]
    fn local_standard_root_binding_defeats_the_exact_import() {
        assert_eq!(
            source_only_answer(
                "mod std {} use std::fmt::Debug; #[derive(Debug)] struct Target;",
                "Target"
            ),
            RustItemFreeAnswer::Unknown
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a source-only glob inventory was treated as a closed absence"
    )]
    fn macro_namespace_glob_answers_shape_the_derive_answer() {
        let glob = "use external::*; #[derive(Clone)] struct Target;";
        assert_eq!(
            source_only_answer(glob, "Target"),
            RustItemFreeAnswer::Unknown
        );
        assert_eq!(
            closed_absent_answer(glob, "Target"),
            proven(
                RustItemFreeNameMask::from_builtin_derive("Clone").unwrap(),
                RustItemFreeStandardRoots::EMPTY
            )
        );
        assert_eq!(
            glob_present_answer(glob, "Target", "Clone"),
            RustItemFreeAnswer::Present
        );
        let block_local = "fn f() { mod local { pub struct Marker; } use local::*; #[derive(Clone)] struct Target; }";
        assert_eq!(
            closed_absent_answer(block_local, "Target"),
            RustItemFreeAnswer::Unknown
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: crate-root macro use hid blanket and selective macro imports"
    )]
    fn crate_root_macro_use_classifies_every_form() {
        let cases = [
            ("fn f() {}", RustCrateRootMacroUse::Absent),
            (
                "#[derive(Clone, Default)] struct Mutex;",
                RustCrateRootMacroUse::Absent,
            ),
            (
                "use evil::Debug; #[derive(Debug)] struct Target;",
                RustCrateRootMacroUse::Unknown,
            ),
            ("extern crate alloc;", RustCrateRootMacroUse::Absent),
            (
                "#[macro_use] extern crate foo;",
                RustCrateRootMacroUse::Present(RustCrateRootMacroUseKind::Blanket),
            ),
            (
                "#[macro_use(a)] extern crate foo;",
                RustCrateRootMacroUse::Present(RustCrateRootMacroUseKind::Selective),
            ),
            (
                "#[cfg_attr(all(), macro_use)] extern crate foo;",
                RustCrateRootMacroUse::Present(RustCrateRootMacroUseKind::CfgAttr),
            ),
            (
                "#[cfg_attr(a, cfg_attr(b, macro_use))] extern crate foo;",
                RustCrateRootMacroUse::Present(RustCrateRootMacroUseKind::CfgAttr),
            ),
            (
                "#[allow(dead_code)] extern crate foo;",
                RustCrateRootMacroUse::Absent,
            ),
            ("#[no_std] extern crate foo;", RustCrateRootMacroUse::Absent),
            (
                "#[foo::bar] extern crate foo;",
                RustCrateRootMacroUse::Present(RustCrateRootMacroUseKind::Unclassified),
            ),
            ("foo!();", RustCrateRootMacroUse::Unknown),
            (
                "#[macro_use] extern crate foo; foo!();",
                RustCrateRootMacroUse::Present(RustCrateRootMacroUseKind::Blanket),
            ),
        ];
        for (source, expected) in cases {
            let tree = parse(source);
            assert_eq!(
                rust_crate_root_macro_use_source_only(tree.root_node(), source),
                expected,
                "{source}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: composing a per-file proof ignored the crate roots and root certification"
    )]
    fn compose_item_free_orders_present_unknown_and_proven() {
        let proven_std = proven(RustItemFreeNameMask::EMPTY, RustItemFreeStandardRoots::STD);
        assert_eq!(
            compose_item_free(
                proven_std,
                &[RustCrateRootMacroUse::Absent],
                RustItemFreeStandardRoots::STD
            ),
            proven_std
        );
        assert_eq!(
            compose_item_free(
                proven_std,
                &[RustCrateRootMacroUse::Unknown],
                RustItemFreeStandardRoots::STD
            ),
            RustItemFreeAnswer::Unknown
        );
        assert_eq!(
            compose_item_free(
                RustItemFreeAnswer::Present,
                &[RustCrateRootMacroUse::Unknown],
                RustItemFreeStandardRoots::STD
            ),
            RustItemFreeAnswer::Present
        );
        assert_eq!(
            compose_item_free(
                RustItemFreeAnswer::ProvenItemFree {
                    builtin_derives: RustItemFreeNameMask::EMPTY,
                    relies_on_standard_roots: RustItemFreeStandardRoots::EMPTY,
                },
                &[],
                RustItemFreeStandardRoots::EMPTY
            ),
            RustItemFreeAnswer::Unknown
        );
        assert_eq!(
            compose_item_free(
                RustItemFreeAnswer::ProvenItemFree {
                    builtin_derives: RustItemFreeNameMask::EMPTY,
                    relies_on_standard_roots: RustItemFreeStandardRoots::STD,
                },
                &[RustCrateRootMacroUse::Absent],
                RustItemFreeStandardRoots::CORE
            ),
            RustItemFreeAnswer::Unknown
        );
    }

    #[test]
    fn standalone_inventory_matches_the_arena() {
        let source = "use std::fmt::Debug; mod m { use probe::Clone; #[derive(Clone)] struct S; } fn f() { #[derive(Debug)] struct T; }";
        let tree = parse(source);
        let root = tree.root_node();
        let index = crate::lexical_scope::RustLexicalScopeIndex::new(root, source);
        let scope = crate::lexical_scope::RustPlainScope::for_test(root, source, &index);
        let mut charge = |_: usize| Ok::<_, Infallible>(());
        let inventory = rust_item_free_inventory_bounded(root, source, &mut charge).unwrap();
        for name in ["S", "T"] {
            let item = item_named(root, source, name);
            let mut from_scope =
                |glob: &RustItemFreeGlobRef, namespace: RustGlobNamespace, name: &str| {
                    Ok::<_, Infallible>(source_only_glob_unknown(glob, namespace, name))
                };
            let mut from_inventory =
                |glob: &RustItemFreeGlobRef, namespace: RustGlobNamespace, name: &str| {
                    Ok::<_, Infallible>(source_only_glob_unknown(glob, namespace, name))
                };
            let walked =
                derive_item_free_bounded(&scope, item, source, &mut charge, &mut from_scope)
                    .unwrap();
            let standalone = derive_item_free_from_inventory_bounded(
                &inventory,
                item,
                source,
                &mut charge,
                &mut from_inventory,
            )
            .unwrap();
            assert_eq!(walked, standalone, "{name}");
        }
        assert!(inventory.retained_bytes() > 0);
    }
    fn inventory_answer(source: &str, name: &str) -> RustItemFreeAnswer {
        let tree = parse(source);
        let root = tree.root_node();
        let item = item_named(root, source, name);
        let mut charge = |_: usize| Ok::<_, Infallible>(());
        let inventory = rust_item_free_inventory_bounded(root, source, &mut charge).unwrap();
        let mut glob_absence = |_: &RustItemFreeGlobRef, _: RustGlobNamespace, _: &str| {
            Ok::<_, Infallible>(RustItemFreeGlobAnswer::Unknown)
        };
        derive_item_free_from_inventory_bounded(
            &inventory,
            item,
            source,
            &mut charge,
            &mut glob_absence,
        )
        .unwrap()
    }

    fn macro_invocation_answer(source: &str) -> RustItemFreeAnswer {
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
        let mut glob_absence = |_: &RustItemFreeGlobRef, _: RustGlobNamespace, _: &str| {
            Ok::<_, Infallible>(RustItemFreeGlobAnswer::Unknown)
        };
        let index = crate::lexical_scope::RustLexicalScopeIndex::new(root, source);
        let scope = crate::lexical_scope::RustPlainScope::for_test(root, source, &index);
        let arena =
            derive_item_free_bounded(&scope, item, source, &mut charge, &mut glob_absence).unwrap();
        assert_eq!(arena, RustItemFreeAnswer::Unknown, "{source}");
        let inventory = rust_item_free_inventory_bounded(root, source, &mut charge).unwrap();
        derive_item_free_from_inventory_bounded(
            &inventory,
            item,
            source,
            &mut charge,
            &mut glob_absence,
        )
        .unwrap()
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
            assert_eq!(
                source_only_answer(source, "X"),
                RustItemFreeAnswer::Unknown,
                "{source}"
            );
            assert_eq!(
                inventory_answer(source, "X"),
                RustItemFreeAnswer::Unknown,
                "{source}"
            );
        }
        // An inert attribute on every enclosing module still certifies.
        let allowed = "mod wrapper { #[allow(dead_code)] mod outer { mod inner { #[derive(Clone)] struct X; } } }";
        assert!(
            source_only_answer(allowed, "X").is_proven_item_free(),
            "{allowed}"
        );
        assert!(
            inventory_answer(allowed, "X").is_proven_item_free(),
            "{allowed}"
        );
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
            assert_eq!(
                macro_invocation_answer(source),
                RustItemFreeAnswer::Unknown,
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
        let result = classify_item_expansion_attributes_bounded(item, &source, &mut charge);
        assert!(result.is_err(), "the budget stops the token walk");
        assert_eq!(remaining, 0, "the walk consumed exactly the budget");
    }
    fn inventory_closed_absent_answer(source: &str, name: &str) -> RustItemFreeAnswer {
        let tree = parse(source);
        let root = tree.root_node();
        let item = item_named(root, source, name);
        let mut charge = |_: usize| Ok::<_, Infallible>(());
        let inventory = rust_item_free_inventory_bounded(root, source, &mut charge).unwrap();
        let mut glob_absence = |_: &RustItemFreeGlobRef, _: RustGlobNamespace, _: &str| {
            Ok::<_, Infallible>(RustItemFreeGlobAnswer::ClosedAbsent)
        };
        derive_item_free_from_inventory_bounded(
            &inventory,
            item,
            source,
            &mut charge,
            &mut glob_absence,
        )
        .unwrap()
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a glob inside a block-local inline module skipped the block-local origin check"
    )]
    fn block_local_module_globs_are_unknown() {
        let source = "fn f() { mod exports {} mod inner { use super::exports::*; #[derive(Clone)] struct S; } }";
        assert_eq!(
            closed_absent_answer(source, "S"),
            RustItemFreeAnswer::Unknown,
            "{source}"
        );
        assert_eq!(
            inventory_closed_absent_answer(source, "S"),
            RustItemFreeAnswer::Unknown,
            "{source}"
        );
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
        let mut glob_absence = |_: &RustItemFreeGlobRef, _: RustGlobNamespace, _: &str| {
            Ok::<_, Infallible>(RustItemFreeGlobAnswer::ClosedAbsent)
        };
        let unwrapped_answer =
            derive_item_free_bounded(&scope, struct_item, source, &mut charge, &mut glob_absence)
                .unwrap();
        let wrapped_answer =
            derive_item_free_bounded(&scope, wrapper, source, &mut charge, &mut glob_absence)
                .unwrap();
        assert_eq!(wrapped_answer, unwrapped_answer);
        assert_eq!(
            wrapped_answer,
            proven(
                RustItemFreeNameMask::from_builtin_derive("Clone").unwrap(),
                RustItemFreeStandardRoots::EMPTY
            )
        );
    }

    fn extern_crate_macro_use_with_budget(
        source: &str,
        budget: usize,
    ) -> Result<Option<RustCrateRootMacroUseKind>, ()> {
        let tree = parse(source);
        let root = tree.root_node();
        let mut item = None;
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == "extern_crate_declaration" {
                item = Some(node);
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        let item = unwrap_attributes(item.expect("extern crate declaration"));
        let mut remaining = budget;
        let mut charge = |work: usize| {
            remaining = remaining.checked_sub(work).ok_or(())?;
            Ok::<_, ()>(())
        };
        extern_crate_macro_use_kind(item, source, &mut charge)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: extern crate attribute expansion scanned the whole token tree before charging"
    )]
    fn extern_crate_attribute_walks_stop_at_the_budget() {
        let names = (0..50)
            .map(|index| format!("a{index}"))
            .collect::<Vec<_>>()
            .join(", ");
        let macro_use = format!("#[macro_use({names})] extern crate foo;");
        let payloads = (0..50)
            .map(|index| format!("allow(a{index})"))
            .collect::<Vec<_>>()
            .join(", ");
        let cfg_attr = format!("#[cfg_attr(all(), {payloads}, macro_use)] extern crate foo;");
        for source in [&macro_use, &cfg_attr] {
            assert!(
                extern_crate_macro_use_with_budget(source, 10).is_err(),
                "a tight budget stops partway through: {source}"
            );
        }
        assert_eq!(
            extern_crate_macro_use_with_budget(&macro_use, 100_000).unwrap(),
            Some(RustCrateRootMacroUseKind::Selective)
        );
        assert_eq!(
            extern_crate_macro_use_with_budget(&cfg_attr, 100_000).unwrap(),
            Some(RustCrateRootMacroUseKind::CfgAttr)
        );
    }
}
