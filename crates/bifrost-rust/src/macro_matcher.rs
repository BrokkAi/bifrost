//! Structured `macro_rules!` matcher-to-invocation binding.
//!
//! This module maps tokens in a macro invocation argument group onto the
//! selected arm's matcher bindings. It does not expand macros and it does not
//! consult imports. Callers that have an indexed `macro_rules!` definition
//! feed that definition's syntax tree and the invocation argument `token_tree`.

use crate::declarations::rust_node_text;
use crate::lexical_scope::RustSyntaxRange;
use brokk_bifrost_core::analyzer::Range;
use brokk_bifrost_core::analyzer::semantic_diagnostics::contains_node as node_within;
use brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxForest;
use brokk_bifrost_core::analyzer::tree_walk::find_ancestor;
use brokk_bifrost_core::hash::HashMap;
use tree_sitter::Node;

#[cfg(test)]
thread_local! {
    static REFERENCE_OPERANDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FRAGMENT_PARSED_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Empirically calibrated native allowances, not mathematical bounds. In 159
/// fresh-process cases, allocator-rounded retained reached 315.86x wrapped
/// bytes and peak-minus-retained reached 297.0x (the initial 147-case
/// sample reached 307.2x and 274x with a 16 KiB scratch intercept). 411x
/// adds 30% headroom to the larger extended slope. Direct scanner libc allocations were not measured.
pub fn rust_fragment_retained_bytes(n: usize) -> usize {
    n.checked_mul(411)
        .and_then(|n| n.checked_add(4096))
        .unwrap_or(usize::MAX)
}

/// Empirical transient allowance accompanying `rust_fragment_retained_bytes`.
pub fn rust_fragment_scratch_bytes(n: usize) -> usize {
    n.checked_mul(411)
        .and_then(|n| n.checked_add(32768))
        .unwrap_or(usize::MAX)
}

fn parse_rust_tree_for_fragment(source: &str) -> Option<tree_sitter::Tree> {
    #[cfg(test)]
    FRAGMENT_PARSED_BYTES.with(|bytes| bytes.set(bytes.get() + source.len()));
    // Generated macro fragments have no analyzer owner and are uncached.
    crate::lexical_scope::parse_rust_tree_uncached(source)
}

pub(crate) fn advance_point(mut point: tree_sitter::Point, text: &str) -> tree_sitter::Point {
    for byte in text.bytes() {
        if byte == b'\n' {
            point.row += 1;
            point.column = 0;
        } else {
            point.column += 1;
        }
    }
    point
}

#[path = "macro_canonical_matcher.rs"]
mod canonical;
pub use canonical::{match_captured_macro_rules, match_macro_rules};

pub use brokk_bifrost_core::analyzer::rust_facts::{MacroFragmentKind, MacroIdentRole};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacroBinding {
    pub name: String,
    pub fragment: MacroFragmentKind,
    pub start_byte: usize,
    pub end_byte: usize,
    pub repetition_path: Vec<usize>,
    pub ident_role: Option<MacroIdentRole>,
}

impl MacroBinding {
    pub fn contains(&self, start: usize, end: usize) -> bool {
        Range {
            start_byte: self.start_byte,
            end_byte: self.end_byte,
            start_line: 0,
            end_line: 0,
        }
        .contains(&Range {
            start_byte: start,
            end_byte: end,
            start_line: 0,
            end_line: 0,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacroArmMatch {
    pub arm_index: usize,
    pub bindings: Vec<MacroBinding>,
}

impl MacroArmMatch {
    pub fn binding_containing(&self, start: usize, end: usize) -> Option<&MacroBinding> {
        self.bindings
            .iter()
            .filter(|binding| binding.contains(start, end))
            .min_by_key(|binding| binding.end_byte - binding.start_byte)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MacroMatchError {
    NotMacroRules,
    EmptyRules,
    NoArmMatched,
    Interrupted,
}

/// One file's macro syntax, retained only by that file's dispatch/proof owner.
/// Ranges avoid borrowing nodes from the retained tree. Textual definitions
/// include conditional definitions; exports retain the existing active filter.
#[derive(Debug)]
pub struct MacroDefinitionInventory {
    tree: tree_sitter::Tree,
    exports: HashMap<String, Vec<(usize, usize)>>,
    textual: HashMap<usize, HashMap<String, Vec<(usize, usize)>>>,
    imports: Vec<crate::imports::RustProjectedImport>,
    root_may_replace_derives: std::sync::OnceLock<bool>,
}

impl MacroDefinitionInventory {
    /// Inventory buffers and the Tree clone's control storage. The source
    /// holder accounts for the shared native tree backing separately.
    pub fn retained_structure_bytes(&self) -> usize {
        let names = |entries: &HashMap<String, Vec<(usize, usize)>>| {
            entries.capacity() * (std::mem::size_of::<(String, Vec<(usize, usize)>)>() + 1)
                + entries
                    .iter()
                    .map(|(name, ranges)| {
                        name.capacity() + ranges.capacity() * std::mem::size_of::<(usize, usize)>()
                    })
                    .sum::<usize>()
        };
        std::mem::size_of::<Self>()
            + names(&self.exports)
            + self.textual.capacity()
                * (std::mem::size_of::<(usize, HashMap<String, Vec<(usize, usize)>>)>() + 1)
            + self.textual.values().map(names).sum::<usize>()
            + crate::cache::vec_buffer_bytes(&self.imports)
            + self
                .imports
                .iter()
                .map(crate::imports::rust_projected_import_allocated_bytes)
                .sum::<usize>()
    }

    pub fn build(
        tree: &tree_sitter::Tree,
        source: &str,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Self, crate::graph_support::RustCargoRouteError> {
        use brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix;
        use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, try_walk_named_tree_preorder};
        let mut inventory = Self {
            tree: tree.clone(),
            exports: HashMap::default(),
            textual: HashMap::default(),
            imports: crate::imports::rust_import_projection_while(
                tree.root_node(),
                source,
                "",
                keep_going,
            )?,
            root_may_replace_derives: std::sync::OnceLock::new(),
        };
        brokk_bifrost_core::profile_count!("rust.macro_identity.prepared_import_builds", 1);
        try_walk_named_tree_preorder(tree.root_node(), true, |node| {
            if !keep_going() {
                return Err(crate::graph_support::RustCargoRouteError::Cancelled);
            }
            if node.kind() == "macro_definition"
                && let Some(name) = node.child_by_field_name("name")
                && let Some(parent) = node.parent()
            {
                let raw = rust_node_text(name, source);
                inventory
                    .textual
                    .entry(parent.id())
                    .or_default()
                    .entry(strip_raw_identifier_prefix(raw).to_owned())
                    .or_default()
                    .push((node.start_byte(), node.end_byte()));
            }
            Ok(WalkControl::Continue)
        })?;
        let exports =
            ExportedMacroDefinitions::from_root_while(tree.root_node(), source, keep_going)?;
        for node in exports.definitions {
            let name = node.child_by_field_name("name").expect("export has a name");
            inventory
                .exports
                .entry(rust_node_text(name, source).to_owned())
                .or_default()
                .push((node.start_byte(), node.end_byte()));
        }
        Ok(inventory)
    }

    /// Canonical import syntax prepared and accounted with this source tree.
    pub fn projected_imports(&self) -> &[crate::imports::RustProjectedImport] {
        &self.imports
    }

    /// Computed once per source: every derived type in a crate asks about its root.
    pub fn crate_root_may_replace_derives(&self, source: &str) -> bool {
        *self.root_may_replace_derives.get_or_init(|| {
            crate::imports::rust_crate_root_may_replace_derives(self.tree.root_node(), source)
        })
    }

    /// Whether any textual macro_rules definition in this file, in any
    /// scope, declares `name` (raw identifier prefix already stripped).
    pub fn defines_textual_macro_anywhere(&self, name: &str) -> bool {
        self.textual.values().any(|names| names.contains_key(name))
    }

    /// Syntax-only shadow evidence for callers that previously supplied no
    /// export visibility authority. This view does not enable import checks
    /// that the caller's previous `None` deliberately left to the resolver.
    pub fn exported<'tree>(
        &'tree self,
        tree: &'tree tree_sitter::Tree,
    ) -> ExportedMacroDefinitions<'tree> {
        ExportedMacroDefinitions {
            retained: None,
            definitions: Vec::new(),
            inventory: Some(self),
            textual: HashMap::default(),
            roots: vec![tree.root_node().id()],
        }
    }

    fn node(&self, range: (usize, usize)) -> Node<'_> {
        self.tree
            .root_node()
            .named_descendant_for_byte_range(range.0, range.1)
            .expect("inventoried definition remains in its retained tree")
    }
}

/// The exported macro definitions visible to procedures lowered from one file.
#[derive(Clone, Debug)]
pub struct ExportedMacroDefinitions<'tree> {
    retained: Option<RetainedMacroView<'tree>>,
    definitions: Vec<Node<'tree>>,
    inventory: Option<&'tree MacroDefinitionInventory>,
    textual: HashMap<usize, Vec<Node<'tree>>>,
    roots: Vec<usize>,
}

/// Source-only macro anchors for an existing request-local file owner.
/// Every physical tree is supplied by that owner, never inferred from overlap.
#[derive(Debug)]
pub struct ExportedMacroDefinitionData {
    definitions: Vec<OwnedMacroAnchor>,
    textual: HashMap<usize, Vec<OwnedMacroAnchor>>,
    roots: Vec<usize>,
    physical_roots: Vec<usize>,
}

#[derive(Clone, Copy, Debug)]
struct OwnedMacroAnchor {
    owner: usize,
    syntax: RustSyntaxRange,
}

#[derive(Clone, Debug)]
struct RetainedMacroView<'tree> {
    data: &'tree ExportedMacroDefinitionData,
    primary: &'tree tree_sitter::Tree,
    forest: &'tree EmbeddedSyntaxForest,
}
impl<'tree> RetainedMacroView<'tree> {
    fn node(&self, anchor: OwnedMacroAnchor) -> Node<'tree> {
        let root = if anchor.owner == 0 {
            self.primary.root_node()
        } else {
            self.forest.trees()[anchor.owner - 1].tree.root_node()
        };
        anchor.syntax.resolve(root)
    }
}

impl ExportedMacroDefinitionData {
    pub fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        std::mem::size_of::<Self>()
            + allocation_size(self.definitions.capacity() * std::mem::size_of::<OwnedMacroAnchor>())
            + allocation_size(self.roots.capacity() * std::mem::size_of::<usize>())
            + allocation_size(self.physical_roots.capacity() * std::mem::size_of::<usize>())
            + brokk_bifrost_core::hash::allocated_table_slot_bytes::<(usize, Vec<OwnedMacroAnchor>)>(
                self.textual.capacity(),
            )
            + self
                .textual
                .values()
                .map(|nodes| {
                    allocation_size(nodes.capacity() * std::mem::size_of::<OwnedMacroAnchor>())
                })
                .sum::<usize>()
    }
}

impl<'tree> ExportedMacroDefinitions<'tree> {
    /// Freeze the already-completed source inventory without re-walking it.
    pub fn into_data(
        self,
        primary: &tree_sitter::Tree,
        forest: &EmbeddedSyntaxForest,
    ) -> ExportedMacroDefinitionData {
        assert!(
            self.inventory.is_none() && self.retained.is_none(),
            "source preparation owns its candidate nodes"
        );
        let physical_roots = std::iter::once(primary.root_node().id())
            .chain(forest.trees().iter().map(|tree| tree.tree.root_node().id()))
            .collect::<Vec<_>>();
        let owners = physical_roots
            .iter()
            .copied()
            .enumerate()
            .map(|(index, root)| (root, index))
            .collect::<HashMap<_, _>>();
        let anchor = |node| OwnedMacroAnchor {
            owner: owners[&brokk_bifrost_core::analyzer::tree_walk::root_node(node).id()],
            syntax: RustSyntaxRange::of(node),
        };
        ExportedMacroDefinitionData {
            definitions: self.definitions.into_iter().map(anchor).collect(),
            textual: self
                .textual
                .into_iter()
                .map(|(scope, nodes)| (scope, nodes.into_iter().map(anchor).collect()))
                .collect(),
            roots: self.roots,
            physical_roots,
        }
    }

    /// Borrow the same inventory; resolve only the definitions a lookup visits.
    pub fn from_data(
        data: &'tree ExportedMacroDefinitionData,
        primary: &'tree tree_sitter::Tree,
        forest: &'tree EmbeddedSyntaxForest,
    ) -> Self {
        assert!(
            data.physical_roots
                .iter()
                .copied()
                .eq(std::iter::once(primary.root_node().id())
                    .chain(forest.trees().iter().map(|tree| tree.tree.root_node().id()))),
            "retained macro inventory uses its exact held parser trees"
        );
        Self {
            retained: Some(RetainedMacroView {
                data,
                primary,
                forest,
            }),
            definitions: Vec::new(),
            inventory: None,
            textual: HashMap::default(),
            roots: Vec::new(),
        }
    }

    fn definition_nodes(&self) -> impl Iterator<Item = Node<'tree>> + '_ {
        self.definitions
            .iter()
            .copied()
            .chain(self.retained.iter().flat_map(|view| {
                view.data
                    .definitions
                    .iter()
                    .copied()
                    .map(move |anchor| view.node(anchor))
            }))
    }

    /// Filter macro definitions discovered during the file's charged syntax walk.
    pub fn from_candidates(candidates: Vec<Node<'tree>>, source: &str) -> Self {
        Self::from_candidates_with_roots(
            candidates,
            source,
            brokk_bifrost_core::analyzer::tree_walk::root_node,
            &mut || Ok::<_, std::convert::Infallible>(()),
        )
        .unwrap_or_else(|never| match never {})
    }

    /// Assemble the same definition-bearing coverage from already-owned nodes.
    /// `root_of` supplies each candidate's captured physical owner in order.
    /// Filtering compacts the original node buffer in place, so adding owner
    /// metadata does not require a second definition buffer during assembly.
    pub fn from_candidates_with_roots<E>(
        mut candidates: Vec<Node<'tree>>,
        source: &str,
        mut root_of: impl FnMut(Node<'tree>) -> Node<'tree>,
        check: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut textual: HashMap<usize, Vec<Node<'tree>>> = HashMap::default();
        let mut roots = Vec::new();
        for node in candidates.iter().copied() {
            let root = root_of(node);
            assert_physical_owner(node, root);
            check()?;
            if node.kind() == "macro_definition"
                && let Some(parent) = node.parent()
            {
                textual.entry(parent.id()).or_default().push(node);
            }
            if !roots.contains(&root.id()) {
                roots.push(root.id());
            }
        }
        let mut cfg_cache = HashMap::default();
        let mut retained = 0;
        for index in 0..candidates.len() {
            check()?;
            let node = candidates[index];
            if node.kind() == "macro_definition"
                && !crate::ownership::has_macro_ancestor_bounded(node, &mut |_| check())?
                && node.child_by_field_name("name").is_some_and(|name| {
                    !name.is_missing()
                        && !name.is_error()
                        && crate::declarations::rust_item_has_simple_attribute(
                            node,
                            source,
                            "macro_export",
                        )
                })
                && macro_definition_is_unconditionally_active(node, source, &mut cfg_cache, check)?
            {
                candidates[retained] = node;
                retained += 1;
            }
        }
        candidates.truncate(retained);
        Ok(Self {
            retained: None,
            definitions: candidates,
            inventory: None,
            textual,
            roots,
        })
    }

    /// Bind a complete candidate inventory even when the file has no definitions.
    pub fn with_root(mut self, root: Node<'tree>) -> Self {
        if !self.roots.contains(&root.id()) {
            self.roots.push(root.id());
        }
        self
    }

    pub fn from_root(root: Node<'tree>, source: &str) -> Self {
        Self::from_root_while(root, source, &|| true).expect("uncancelled macro walk completes")
    }

    fn from_root_while(
        root: Node<'tree>,
        source: &str,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Self, crate::graph_support::RustCargoRouteError> {
        Self::from_root_checked(root, source, &mut || {
            if keep_going() {
                Ok(())
            } else {
                Err(crate::graph_support::RustCargoRouteError::Cancelled)
            }
        })
    }

    fn from_root_checked<E>(
        root: Node<'tree>,
        source: &str,
        check: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Self, E> {
        use brokk_bifrost_core::analyzer::tree_walk::{
            WalkControl, try_walk_named_tree_preorder_with_parent,
        };
        let mut textual: HashMap<usize, Vec<Node<'tree>>> = HashMap::default();
        try_walk_named_tree_preorder_with_parent(root, true, |node, parent| {
            check()?;
            if node.kind() == "macro_definition"
                && let Some(parent) = parent.get()
            {
                textual.entry(parent.id()).or_default().push(node);
            }
            Ok(WalkControl::Continue)
        })?;
        let mut result = Self {
            retained: None,
            definitions: Vec::new(),
            inventory: None,
            textual,
            roots: vec![root.id()],
        };
        try_walk_named_tree_preorder_with_parent(root, true, |node, parent| {
            check()?;
            let parent = (node.id() != root.id()).then(|| parent.get()).flatten();
            if matches!(node.kind(), "macro_invocation" | "token_tree")
                || crate::lexical_scope::rust_cfg_condition_with_parent(node, parent, source)
                    != crate::lexical_scope::RustCfgCondition::Always
            {
                return Ok(WalkControl::SkipChildren);
            }
            if node.kind() == "macro_definition" {
                if node.child_by_field_name("name").is_some_and(|name| {
                    !name.is_missing()
                        && !name.is_error()
                        && crate::declarations::rust_item_has_simple_attribute(
                            node,
                            source,
                            "macro_export",
                        )
                }) {
                    result.definitions.push(node);
                }
                return Ok(WalkControl::SkipChildren);
            }
            Ok(WalkControl::Continue)
        })?;
        // The old explicit stack visited siblings in reverse source order.
        result.definitions.reverse();
        Ok(result)
    }

    fn covers_root(&self, root: Node<'tree>) -> bool {
        if let Some(inventory) = self.inventory {
            root.id() == inventory.tree.root_node().id()
        } else {
            self.roots.contains(&root.id())
                || self
                    .retained
                    .as_ref()
                    .is_some_and(|view| view.data.roots.contains(&root.id()))
        }
    }

    fn visit_textual_named<E>(
        &self,
        scope: Node<'tree>,
        name: &str,
        source: &str,
        check: &mut impl FnMut() -> Result<(), E>,
        visit: &mut impl FnMut(Node<'tree>) -> Result<std::ops::ControlFlow<()>, E>,
    ) -> Result<std::ops::ControlFlow<()>, E> {
        if let Some(inventory) = self.inventory {
            for range in inventory
                .textual
                .get(&scope.id())
                .and_then(|names| {
                    names.get(
                        brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                            name,
                        ),
                    )
                })
                .into_iter()
                .flatten()
            {
                check()?;
                if visit(inventory.node(*range))?.is_break() {
                    return Ok(std::ops::ControlFlow::Break(()));
                }
            }
        } else {
            for node in self
                .textual
                .get(&scope.id())
                .into_iter()
                .flatten()
                .copied()
                .chain(self.retained.iter().flat_map(|view| {
                    view.data
                        .textual
                        .get(&scope.id())
                        .into_iter()
                        .flatten()
                        .copied()
                        .map(move |anchor| view.node(anchor))
                }))
            {
                check()?;
                if node.child_by_field_name("name").is_some_and(|declared| {
                    crate::imports::rust_binding_name_matches(
                        rust_node_text(declared, source),
                        name,
                    )
                }) && visit(node)?.is_break()
                {
                    return Ok(std::ops::ControlFlow::Break(()));
                }
            }
        }
        Ok(std::ops::ControlFlow::Continue(()))
    }

    #[cfg(test)]
    fn unique_named(&self, name: &str, source: &str) -> Option<Node<'tree>> {
        self.unique_named_while(name, source, &mut || Ok::<_, std::convert::Infallible>(()))
            .unwrap_or_else(|never| match never {})
    }

    fn unique_named_while<E>(
        &self,
        name: &str,
        source: &str,
        check: &mut impl FnMut() -> Result<(), E>,
    ) -> Result<Option<Node<'tree>>, E> {
        check()?;
        if let Some(inventory) = self.inventory {
            let Some(ranges) = inventory.exports.get(name) else {
                return Ok(None);
            };
            return Ok((ranges.len() == 1).then(|| inventory.node(ranges[0])));
        }
        let mut found = None;
        for node in self.definition_nodes() {
            check()?;
            if node
                .child_by_field_name("name")
                .is_some_and(|declared| rust_node_text(declared, source) == name)
            {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some(node);
            }
        }
        Ok(found)
    }
}

fn macro_definition_is_unconditionally_active<E>(
    mut node: Node<'_>,
    source: &str,
    cfg_cache: &mut HashMap<usize, crate::lexical_scope::RustCfgCondition>,
    check: &mut impl FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    while node.kind() != "source_file" {
        check()?;
        let condition = cfg_cache
            .entry(node.id())
            .or_insert_with(|| crate::lexical_scope::rust_cfg_condition(node, source));
        if *condition != crate::lexical_scope::RustCfgCondition::Always {
            return Ok(false);
        }
        let Some(parent) = crate::syntax::parent_outside_attributes(node) else {
            return Ok(true);
        };
        node = parent;
    }
    Ok(true)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MacroNamespaceEvidence {
    Type,
    Value,
    Pattern,
    Declaration,
    NoNamespace,
    Interior(MacroFragmentKind),
}

pub(crate) fn is_macro_rules_definition(definition: Node<'_>) -> bool {
    if definition.kind() != "macro_definition" {
        return false;
    }
    let mut cursor = definition.walk();
    definition
        .children(&mut cursor)
        .any(|child| matches!(child.kind(), "macro_rules" | "macro_rules!"))
}

pub fn ident_transcriber_role(
    arm_right: Node<'_>,
    definition_source: &str,
    metavar: &str,
) -> MacroIdentRole {
    let wanted = metavar_spelling(metavar);
    let mut uses = Vec::new();
    let mut stack = vec![arm_right];
    while let Some(node) = stack.pop() {
        if node.kind() == "metavariable"
            && metavar_spelling(rust_node_text(node, definition_source)) == wanted
        {
            uses.push(node);
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    if uses.is_empty() {
        return MacroIdentRole::Unused;
    }
    if let Some(role) = ident_role_from_reparsed_transcriber(arm_right, definition_source, &wanted)
    {
        return role;
    }
    let mut roles = Vec::new();
    for use_node in uses {
        roles.push(ident_role_from_siblings(use_node));
    }
    collapse_ident_roles(&roles)
}

pub fn enclosing_macro_invocation_for_argument(mut node: Node<'_>) -> Option<Node<'_>> {
    let focused = node;
    loop {
        if node.kind() == "macro_invocation" {
            let in_name = node.child_by_field_name("macro").is_some_and(|macro_name| {
                focused.start_byte() >= macro_name.start_byte()
                    && focused.end_byte() <= macro_name.end_byte()
            });
            return (!in_name).then_some(node);
        }
        node = node.parent()?;
    }
}

/// Replay the nearest textually visible source macro without consulting a
/// workspace route. Definitions outside this source remain a selected boundary.
pub(crate) fn crate_root_macro_invocation_name<'source>(
    invocation: Node<'_>,
    source: &'source str,
) -> Option<&'source str> {
    let head = invocation.child_by_field_name("macro")?;
    if head.kind() != "scoped_identifier"
        || crate::graph_support::rust_path_is_leading_absolute(head)
    {
        return None;
    }
    let path = head.child_by_field_name("path")?;
    if path.kind() != "crate" {
        return None;
    }
    head.child_by_field_name("name")
        .map(|name| rust_node_text(name, source))
}

pub fn match_local_macro_invocation(
    invocation: Node<'_>,
    source: &str,
) -> Option<Result<MacroArmMatch, MacroMatchError>> {
    match_local_macro_invocation_using_definitions(invocation, source, None, invocation)
}

pub fn match_local_macro_invocation_with_definitions<'tree>(
    invocation: Node<'tree>,
    source: &str,
    exported_definitions: &ExportedMacroDefinitions<'tree>,
    lexical_context: Node<'tree>,
) -> Option<Result<MacroArmMatch, MacroMatchError>> {
    match_local_macro_invocation_using_definitions(
        invocation,
        source,
        Some(exported_definitions),
        lexical_context,
    )
}

/// Assert supplied physical ownership before even an export fast path can win.
fn assert_physical_owner(node: Node<'_>, root: Node<'_>) {
    assert_eq!(
        node.into_raw().tree,
        root.into_raw().tree,
        "macro node has its supplied physical owner"
    );
    assert!(
        root.parent().is_none(),
        "macro ownership uses a physical root"
    );
}

fn macro_lookup_roots<'tree>(
    invocation: Node<'tree>,
    context: Node<'tree>,
) -> (Node<'tree>, Node<'tree>) {
    use brokk_bifrost_core::analyzer::tree_walk::root_node;
    let root = root_node(invocation);
    let context_root = if context.id() == invocation.id() {
        root
    } else if context.into_raw().tree == invocation.into_raw().tree && invocation.id() != root.id()
    {
        // Preserve a shifted root supplied as the context itself. Descendants
        // normalize to the same ordinary owning root as the invocation.
        if context.id() == root.id() {
            context
        } else {
            root
        }
    } else {
        root_node(context)
    };
    (root, context_root)
}

/// Outside-in traversal of the exact old two-segment lexical sequence.
fn walk_macro_scopes<'tree, E, Check: FnMut() -> Result<(), E>>(
    invocation: Node<'tree>,
    invocation_root: Node<'tree>,
    lexical_context: Node<'tree>,
    lexical_root: Node<'tree>,
    exported: Option<&ExportedMacroDefinitions<'tree>>,
    check: &mut Check,
    mut visit: impl FnMut(
        Node<'tree>,
        Option<&ExportedMacroDefinitions<'tree>>,
        &mut Check,
    ) -> Result<std::ops::ControlFlow<()>, E>,
) -> Result<(), E> {
    use brokk_bifrost_core::analyzer::tree_walk::try_walk_ancestor_path;
    assert_physical_owner(invocation, invocation_root);
    if lexical_context.id() != invocation.id() {
        assert_physical_owner(lexical_context, lexical_root);
    }
    check()?;
    // A root input yielded no old iterator item, including no context segment.
    let Some(parent) = invocation.parent() else {
        return Ok(());
    };
    if lexical_context.id() != invocation.id() {
        let covered = exported.filter(|inventory| inventory.covers_root(lexical_root));
        if let Some(context_parent) = lexical_context.parent()
            && try_walk_ancestor_path(lexical_root, context_parent, check, |scope, check| {
                visit(scope, covered, check)
            })?
            .is_break()
        {
            return Ok(());
        }
        check()?;
        // Include the original context itself, with its original coordinate
        // context. Only its ancestors were normalized by the parent call.
        if visit(lexical_context, covered, check)?.is_break() {
            return Ok(());
        }
    }
    let covered = exported.filter(|inventory| inventory.covers_root(invocation_root));
    match try_walk_ancestor_path(invocation_root, parent, check, |scope, check| {
        visit(scope, covered, check)
    })? {
        std::ops::ControlFlow::Break(()) | std::ops::ControlFlow::Continue(()) => Ok(()),
    }
}

fn visit_scope_definitions<'tree, E>(
    scope: Node<'tree>,
    covered: Option<&ExportedMacroDefinitions<'tree>>,
    name: &str,
    source: &str,
    check: &mut impl FnMut() -> Result<(), E>,
    visit: &mut impl FnMut(Node<'tree>) -> Result<std::ops::ControlFlow<()>, E>,
) -> Result<std::ops::ControlFlow<()>, E> {
    if let Some(inventory) = covered {
        return inventory.visit_textual_named(scope, name, source, check, visit);
    }
    let mut cursor = scope.walk();
    for node in scope.named_children(&mut cursor) {
        check()?;
        if node.kind() == "macro_definition" && visit(node)?.is_break() {
            return Ok(std::ops::ControlFlow::Break(()));
        }
    }
    Ok(std::ops::ControlFlow::Continue(()))
}

fn textual_definition_in_scope<'tree, E>(
    invocation: Node<'tree>,
    scope: Node<'tree>,
    covered: Option<&ExportedMacroDefinitions<'tree>>,
    name: &str,
    source: &str,
    check: &mut impl FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    let flow = visit_scope_definitions(scope, covered, name, source, check, &mut |item| {
        if item.kind() == "macro_definition"
            && item.end_byte() <= invocation.start_byte()
            && item.child_by_field_name("name").is_some_and(|declared| {
                crate::imports::rust_binding_name_matches(rust_node_text(declared, source), name)
            })
        {
            return Ok(std::ops::ControlFlow::Break(()));
        }
        Ok(std::ops::ControlFlow::Continue(()))
    })?;
    Ok(flow.is_break())
}

/// Same-file evidence using already-known physical roots. The caller chooses
/// a real cancellation check or an explicit Infallible policy; both execute
/// this single selection algorithm. Bare names resolve in the macro namespace;
/// qualified standard roots resolve in the type namespace. Leading `::` is
/// treated conservatively like an unprefixed path because the edition is unknown.
pub fn macro_invocation_is_locally_bound_with_roots<'tree, E, Check: FnMut() -> Result<(), E>>(
    invocation: Node<'tree>,
    invocation_root: Node<'tree>,
    source: &str,
    exported: &ExportedMacroDefinitions<'tree>,
    lexical_context: Node<'tree>,
    lexical_root: Node<'tree>,
    check: &mut Check,
) -> Result<bool, E> {
    use brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix;
    assert_physical_owner(invocation, invocation_root);
    if lexical_context.id() != invocation.id() {
        assert_physical_owner(lexical_context, lexical_root);
    }
    check()?;
    let Some(path) = invocation
        .child_by_field_name("macro")
        .and_then(crate::graph_support::rust_path_segments)
    else {
        return Ok(false);
    };
    assert!(!path.is_empty(), "macro paths have a first segment");
    let qualified = path.len() > 1;
    let name = if qualified {
        strip_raw_identifier_prefix(rust_node_text(path[0], source))
    } else {
        let Some(name) =
            crate::declarations::rust_unqualified_macro_invocation_name(invocation, source)
        else {
            return Ok(false);
        };
        strip_raw_identifier_prefix(name)
    };
    if qualified && !matches!(name, "std" | "core" | "alloc") {
        return Ok(false);
    }
    if !qualified {
        if exported.inventory.is_some_and(|inventory| {
            inventory.exports.contains_key(name)
                || inventory.exports.contains_key(&format!("r#{name}"))
        }) {
            return Ok(true);
        }
        for definition in exported.definition_nodes() {
            check()?;
            if definition
                .child_by_field_name("name")
                .is_some_and(|declared| {
                    strip_raw_identifier_prefix(rust_node_text(declared, source)) == name
                })
            {
                return Ok(true);
            }
        }
    }
    let mut bound = false;
    walk_macro_scopes(
        invocation,
        invocation_root,
        lexical_context,
        lexical_root,
        Some(exported),
        check,
        |scope, covered, check| {
            if !qualified
                && textual_definition_in_scope(invocation, scope, covered, name, source, check)?
            {
                bound = true;
                return Ok(std::ops::ControlFlow::Break(()));
            }
            if qualified || crate::format_args::rust_logging_macro("log", name).is_none() {
                let mut cursor = scope.walk();
                for item in scope.named_children(&mut cursor) {
                    check()?;
                    if qualified && rust_macro_item_binds_root(item, source, name) {
                        bound = true;
                        return Ok(std::ops::ControlFlow::Break(()));
                    }
                    let imports = match item.kind() {
                        "use_declaration" => {
                            crate::imports::rust_imports_with_visibility_from_use_declaration(
                                item, source,
                            )
                        }
                        "extern_crate_declaration" if qualified => {
                            crate::imports::rust_external_crate_import(item, source, "")
                                .map(|(projected, _)| projected.import)
                                .into_iter()
                                .collect()
                        }
                        _ => continue,
                    };
                    // In Rust 2018+, a glob competing with an extern-prelude name
                    // during macro path resolution is rustc E0659. A compiling
                    // program cannot shadow std/core/alloc this way; query-time
                    // identity assumes the same. Rust 2015 and cross-file cases
                    // remain tracked in #15919.
                    for import in imports {
                        check()?;
                        let self_rebinding = qualified
                            && import.info.path.as_ref().is_some_and(|path| {
                                path.segments.len() == 1
                                    && strip_raw_identifier_prefix(&path.segments[0]) == name
                            });
                        if (qualified || !import.module_self)
                            && !self_rebinding
                            && crate::imports::rust_import_binding_name(&import.info)
                                .named()
                                .is_some_and(|bound| {
                                    crate::imports::rust_binding_name_matches(bound, name)
                                })
                        {
                            bound = true;
                            return Ok(std::ops::ControlFlow::Break(()));
                        }
                    }
                }
            }
            Ok(std::ops::ControlFlow::Continue(()))
        },
    )?;
    Ok(bound)
}

pub fn macro_invocation_is_locally_bound<'tree>(
    invocation: Node<'tree>,
    source: &str,
    exported: &ExportedMacroDefinitions<'tree>,
    lexical_context: Node<'tree>,
) -> bool {
    let (root, context_root) = macro_lookup_roots(invocation, lexical_context);
    macro_invocation_is_locally_bound_with_roots(
        invocation,
        root,
        source,
        exported,
        lexical_context,
        context_root,
        &mut || Ok::<_, std::convert::Infallible>(()),
    )
    .unwrap_or_else(|never| match never {})
}

/// Textual macro bindings also shadow when their cfg makes absence unknown.
fn macro_invocation_has_textual_definition<'tree>(
    invocation: Node<'tree>,
    source: &str,
    exported: Option<&ExportedMacroDefinitions<'tree>>,
    lexical_context: Node<'tree>,
) -> bool {
    macro_invocation_has_textual_definition_while(
        invocation,
        source,
        exported,
        lexical_context,
        &mut || Ok::<_, std::convert::Infallible>(()),
    )
    .unwrap_or_else(|never| match never {})
}

fn macro_invocation_has_textual_definition_while<'tree, E>(
    invocation: Node<'tree>,
    source: &str,
    exported: Option<&ExportedMacroDefinitions<'tree>>,
    lexical_context: Node<'tree>,
    check: &mut impl FnMut() -> Result<(), E>,
) -> Result<bool, E> {
    let Some(name) =
        crate::declarations::rust_unqualified_macro_invocation_name(invocation, source)
    else {
        return Ok(false);
    };
    let (root, context_root) = macro_lookup_roots(invocation, lexical_context);
    let mut found = false;
    walk_macro_scopes(
        invocation,
        root,
        lexical_context,
        context_root,
        exported,
        check,
        |scope, covered, check| {
            found = textual_definition_in_scope(invocation, scope, covered, name, source, check)?;
            Ok(if found {
                std::ops::ControlFlow::Break(())
            } else {
                std::ops::ControlFlow::Continue(())
            })
        },
    )?;
    Ok(found)
}

/// Whether the invocation's terminal macro name is `matches`, in any path shape.
/// Identity (std/core versus a shadowing macro) is a separate proof.
pub fn invocation_names_matches(invocation: Node<'_>, source: &str) -> bool {
    invocation
        .child_by_field_name("macro")
        .and_then(crate::graph_support::rust_path_segments)
        .and_then(|segments| segments.last().copied())
        .is_some_and(|name| {
            brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(rust_node_text(
                name, source,
            )) == "matches"
        })
}

fn match_local_macro_invocation_using_definitions<'tree>(
    invocation: Node<'tree>,
    source: &str,
    exported_definitions: Option<&ExportedMacroDefinitions<'tree>>,
    lexical_context: Node<'tree>,
) -> Option<Result<MacroArmMatch, MacroMatchError>> {
    let arguments = crate::declarations::rust_macro_invocation_arguments(invocation)?;
    let definition =
        local_macro_definition(invocation, source, exported_definitions, lexical_context)?;
    Some(match_syntax_macro_rules(
        definition, source, arguments, source,
    ))
}

fn local_macro_definition<'tree>(
    invocation: Node<'tree>,
    source: &str,
    exported: Option<&ExportedMacroDefinitions<'tree>>,
    lexical_context: Node<'tree>,
) -> Option<Node<'tree>> {
    let (root, context_root) = macro_lookup_roots(invocation, lexical_context);
    local_macro_definition_with_roots(
        invocation,
        root,
        source,
        exported,
        lexical_context,
        context_root,
        &mut || Ok::<_, std::convert::Infallible>(()),
    )
    .unwrap_or_else(|never| match never {})
}

fn local_macro_definition_with_roots<'tree, E, Check: FnMut() -> Result<(), E>>(
    invocation: Node<'tree>,
    root: Node<'tree>,
    source: &str,
    exported: Option<&ExportedMacroDefinitions<'tree>>,
    lexical_context: Node<'tree>,
    lexical_root: Node<'tree>,
    check: &mut Check,
) -> Result<Option<Node<'tree>>, E> {
    assert_physical_owner(invocation, root);
    if lexical_context.id() != invocation.id() {
        assert_physical_owner(lexical_context, lexical_root);
    }
    check()?;
    let textual_name =
        crate::declarations::rust_unqualified_macro_invocation_name(invocation, source);
    let Some(name) = textual_name.or_else(|| crate_root_macro_invocation_name(invocation, source))
    else {
        return Ok(None);
    };
    let mut winner = None;
    let mut saw_scopes = false;
    walk_macro_scopes(
        invocation,
        root,
        lexical_context,
        lexical_root,
        exported,
        check,
        |scope, covered, check| {
            saw_scopes = true;
            let mut local: Option<Node<'tree>> = None;
            let flow =
                visit_scope_definitions(scope, covered, name, source, check, &mut |child| {
                    if textual_name.is_some()
                        && child.kind() == "macro_definition"
                        && child.end_byte() <= invocation.start_byte()
                        && child
                            .child_by_field_name("name")
                            .is_some_and(|declared| rust_node_text(declared, source) == name)
                        && local.is_none_or(|previous| child.start_byte() >= previous.start_byte())
                    {
                        local = Some(child);
                    }
                    Ok(std::ops::ControlFlow::Continue(()))
                })?;
            assert!(flow.is_continue(), "winner selection exhausts each scope");
            if local.is_some() {
                winner = local;
            }
            Ok(std::ops::ControlFlow::Continue(()))
        },
    )?;
    if let Some(definition) = winner {
        check()?;
        // A nearer conditional winner suppresses outer and exported definitions.
        return Ok(
            (crate::lexical_scope::rust_cfg_condition(definition, source)
                == crate::lexical_scope::RustCfgCondition::Always)
                .then_some(definition),
        );
    }
    if let Some(exported) = exported {
        return exported.unique_named_while(name, source, check);
    }
    let fallback_root = if saw_scopes && lexical_context.id() != invocation.id() {
        lexical_root
    } else {
        root
    };
    ExportedMacroDefinitions::from_root_checked(fallback_root, source, check)?
        .unique_named_while(name, source, check)
}

/// A matched arm can authorize ordinary item replay even if an unselected
/// arm is not a passthrough. Require all input tokens to belong to the item
/// captures, since declaration replay reparses the original input as a whole.
/// The inventory predicate cannot prove this: repetition separators are not
/// emitted as child nodes by the grammar and can sit outside Item captures.
pub(crate) fn local_macro_invocation_replays_items_only(
    invocation: Node<'_>,
    source: &str,
    exported_definitions: &ExportedMacroDefinitions<'_>,
) -> bool {
    let Some(arguments) = crate::declarations::rust_macro_invocation_arguments(invocation) else {
        return false;
    };
    let Some(definition) =
        local_macro_definition(invocation, source, Some(exported_definitions), invocation)
    else {
        return false;
    };
    let mut cursor = definition.walk();
    let item_arms = definition
        .named_children(&mut cursor)
        .filter(|node| node.kind() == "macro_rule")
        .map(|rule| {
            crate::declarations::rust_macro_rule_expands_to_its_arguments_only(rule, source)
        })
        .collect::<Vec<_>>();
    // Ordinary expression/type macros cannot authorize item replay. Avoid
    // matching (and reparsing their captures) a second time for this question.
    if !item_arms.iter().any(|item_arm| *item_arm) {
        return false;
    }
    let Ok(matched) = match_syntax_macro_rules(definition, source, arguments, source) else {
        return false;
    };
    if !item_arms[matched.arm_index] {
        return false;
    }
    // The arguments-only rule refuses meta bindings and separated repetitions,
    // so a successful match of an item-only arm leaves every input token inside
    // an Item capture. A failure here means that rule has a hole.
    debug_assert!(
        item_captures_cover_input(arguments, &matched),
        "item-only arm {} left input outside its Item captures: {:?}",
        matched.arm_index,
        &source[arguments.byte_range()]
    );
    true
}

fn item_captures_cover_input(arguments: Node<'_>, matched: &MacroArmMatch) -> bool {
    let mut pending = interior_tokens(arguments).0;
    while let Some(node) = pending.pop() {
        if node.is_extra() {
            continue;
        }
        if matched.bindings.iter().any(|binding| {
            binding.fragment == MacroFragmentKind::Item
                && binding.contains(node.start_byte(), node.end_byte())
        }) {
            continue;
        }
        if node.child_count() == 0 {
            return false;
        }
        let mut cursor = node.walk();
        pending.extend(node.children(&mut cursor));
    }
    true
}

/// Read root-path macro authority once from real syntax, excluding generated
/// token trees and scopes whose activation is not source-owned.
pub(crate) fn exported_macro_definition_nodes<'tree>(
    root: Node<'tree>,
    source: &str,
) -> Vec<Node<'tree>> {
    ExportedMacroDefinitions::from_root(root, source).definitions
}

pub fn classify_fragment_interior(
    fragment: MacroFragmentKind,
    fragment_source: &str,
    rel_start: usize,
    rel_end: usize,
) -> Option<MacroNamespaceEvidence> {
    let (wrapped, prefix_len) = wrap_fragment(fragment, fragment_source);
    let tree = parse_rust_tree_for_fragment(&wrapped)?;
    let target_start = prefix_len + rel_start;
    let target_end = prefix_len + rel_end;
    let node = tree
        .root_node()
        .descendant_for_byte_range(target_start, target_end)?;
    let named = node
        .child_by_field_name("name")
        .filter(|name| name.start_byte() == target_start && name.end_byte() == target_end);
    Some(namespace_from_parsed_ident(named.unwrap_or(node)))
}

fn namespace_from_parsed_ident(node: Node<'_>) -> MacroNamespaceEvidence {
    match parsed_dummy_ident_role(node) {
        MacroIdentRole::Type => MacroNamespaceEvidence::Type,
        MacroIdentRole::Value => MacroNamespaceEvidence::Value,
        MacroIdentRole::Pattern => MacroNamespaceEvidence::Pattern,
        MacroIdentRole::Declaration => MacroNamespaceEvidence::Declaration,
        MacroIdentRole::Mixed | MacroIdentRole::Unused | MacroIdentRole::Undetermined => {
            if node.kind() == "type_identifier" {
                MacroNamespaceEvidence::Type
            } else {
                MacroNamespaceEvidence::Value
            }
        }
    }
}

pub fn token_namespace_evidence(
    arm_match: &MacroArmMatch,
    token_start: usize,
    token_end: usize,
) -> Option<MacroNamespaceEvidence> {
    let binding = arm_match.binding_containing(token_start, token_end)?;
    let whole = token_start == binding.start_byte && token_end == binding.end_byte;
    match binding.fragment {
        MacroFragmentKind::Ty => Some(if whole {
            MacroNamespaceEvidence::Type
        } else {
            MacroNamespaceEvidence::Interior(MacroFragmentKind::Ty)
        }),
        MacroFragmentKind::Path => Some(if whole {
            MacroNamespaceEvidence::Type
        } else {
            MacroNamespaceEvidence::Interior(MacroFragmentKind::Path)
        }),
        MacroFragmentKind::Expr => Some(if whole {
            MacroNamespaceEvidence::Value
        } else {
            MacroNamespaceEvidence::Interior(MacroFragmentKind::Expr)
        }),
        MacroFragmentKind::Pat => Some(if whole {
            MacroNamespaceEvidence::Pattern
        } else {
            MacroNamespaceEvidence::Interior(MacroFragmentKind::Pat)
        }),
        MacroFragmentKind::Item => Some(MacroNamespaceEvidence::Interior(MacroFragmentKind::Item)),
        MacroFragmentKind::Stmt => Some(MacroNamespaceEvidence::Interior(MacroFragmentKind::Stmt)),
        MacroFragmentKind::Block => {
            Some(MacroNamespaceEvidence::Interior(MacroFragmentKind::Block))
        }
        MacroFragmentKind::Ident => Some(
            match binding
                .ident_role
                .expect("matched ident has a transcriber role")
            {
                MacroIdentRole::Type => MacroNamespaceEvidence::Type,
                MacroIdentRole::Value => MacroNamespaceEvidence::Value,
                MacroIdentRole::Pattern => MacroNamespaceEvidence::Pattern,
                MacroIdentRole::Declaration => MacroNamespaceEvidence::Declaration,
                MacroIdentRole::Mixed | MacroIdentRole::Unused | MacroIdentRole::Undetermined => {
                    MacroNamespaceEvidence::NoNamespace
                }
            },
        ),
        MacroFragmentKind::Tt
        | MacroFragmentKind::Meta
        | MacroFragmentKind::Vis
        | MacroFragmentKind::Lifetime
        | MacroFragmentKind::Literal => Some(MacroNamespaceEvidence::NoNamespace),
    }
}

fn consume_fragment(
    fragment: MacroFragmentKind,
    input: &mut TokenCursor<'_>,
    source: &str,
) -> Option<(usize, usize)> {
    match fragment {
        MacroFragmentKind::Ident => consume_ident(input),
        MacroFragmentKind::Tt => consume_tt(input),
        MacroFragmentKind::Vis => consume_vis(input),
        MacroFragmentKind::Lifetime => consume_lifetime(input),
        MacroFragmentKind::Literal => consume_literal(input),
        MacroFragmentKind::Ty
        | MacroFragmentKind::Path
        | MacroFragmentKind::Expr
        | MacroFragmentKind::Pat
        | MacroFragmentKind::Stmt
        | MacroFragmentKind::Block
        | MacroFragmentKind::Item
        | MacroFragmentKind::Meta => consume_parsed_fragment(fragment, input, source),
    }
}

fn consume_ident(input: &mut TokenCursor<'_>) -> Option<(usize, usize)> {
    let token = input.current()?;
    if !identifier_like(token) {
        return None;
    }
    let range = (token.start_byte(), token.end_byte());
    input.advance();
    Some(range)
}

/// Narrow a metavariable's transcriber role to one captured `ident` token.
/// The role is derived for an ordinary name, but an `ident` matcher also
/// accepts keywords such as `self` and `crate`. A token that does not parse
/// as a whole type or expression names nothing in that namespace.
pub(crate) fn captured_ident_role(role: MacroIdentRole, token: &str) -> MacroIdentRole {
    let fragment = match role {
        MacroIdentRole::Type => MacroFragmentKind::Ty,
        MacroIdentRole::Value => MacroFragmentKind::Expr,
        _ => return role,
    };
    let (wrapped, prefix_len) = wrap_fragment(fragment, token);
    let parsed = parse_rust_tree_for_fragment(&wrapped)
        .and_then(|tree| parsed_prefix_len(fragment, tree.root_node(), &wrapped, prefix_len));
    if parsed == Some(token.len()) {
        role
    } else {
        MacroIdentRole::Unused
    }
}

fn consume_tt(input: &mut TokenCursor<'_>) -> Option<(usize, usize)> {
    let token = input.current()?;
    let range = (token.start_byte(), token.end_byte());
    input.advance();
    Some(range)
}

fn consume_vis(input: &mut TokenCursor<'_>) -> Option<(usize, usize)> {
    let Some(token) = input.current() else {
        return Some((input.end_byte, input.end_byte));
    };
    if token.kind() != "pub"
        && token.kind() != "visibility_modifier"
        && token.text().trim() != "pub"
    {
        return Some((token.start_byte(), token.start_byte()));
    }
    let start = token.start_byte();
    let mut end = token.end_byte();
    input.advance();
    if let Some(next) = input.current()
        && next.kind() == "token_tree"
        && next.child(0).is_some_and(|open| open.kind() == "(")
    {
        end = next.end_byte();
        input.advance();
    }
    Some((start, end))
}

fn consume_lifetime(input: &mut TokenCursor<'_>) -> Option<(usize, usize)> {
    let token = input.current()?;
    let spelling = token.text().trim();
    if token.kind() == "lifetime" || spelling.starts_with('\'') && spelling.len() > 1 {
        let range = (token.start_byte(), token.end_byte());
        input.advance();
        return Some(range);
    }
    if token.kind() != "'" {
        return None;
    }
    let name = *input.tokens.get(input.index + 1)?;
    if token.end_byte() != name.start_byte()
        || !matches!(
            name.kind(),
            "identifier" | "type_identifier" | "static" | "_"
        )
    {
        return None;
    }
    let range = (token.start_byte(), name.end_byte());
    input.advance();
    input.advance();
    Some(range)
}

fn consume_literal(input: &mut TokenCursor<'_>) -> Option<(usize, usize)> {
    let token = input.current()?;
    if !token.kind().contains("literal")
        && !matches!(
            token.kind(),
            "string_literal"
                | "raw_string_literal"
                | "char_literal"
                | "integer_literal"
                | "float_literal"
                | "boolean_literal"
                | "byte_literal"
                | "byte_string_literal"
        )
    {
        return None;
    }
    let range = (token.start_byte(), token.end_byte());
    input.advance();
    Some(range)
}

fn consume_parsed_fragment(
    fragment: MacroFragmentKind,
    input: &mut TokenCursor<'_>,
    source: &str,
) -> Option<(usize, usize)> {
    let start = input.remaining_start()?;
    let rest = source.get(start - input.source_start..input.end_byte - input.source_start)?;
    if rest.trim().is_empty() {
        return None;
    }
    let (wrapped, prefix_len) = wrap_fragment(fragment, rest);
    let tree = parse_rust_tree_for_fragment(&wrapped)?;
    let expected_start = prefix_len + leading_ws_len(&wrapped[prefix_len..]);
    let macro_invocation_len = if fragment == MacroFragmentKind::Expr {
        canonical::macro_invocation_prefix_len(
            tree.root_node(),
            expected_start,
            prefix_len,
            start,
            input,
        )
    } else {
        None
    };
    let consumed = macro_invocation_len
        .or_else(|| parsed_prefix_len(fragment, tree.root_node(), &wrapped, prefix_len))?;
    if consumed == 0 {
        return None;
    }
    let end = start + consumed;
    if !input.advance_through(end) {
        return None;
    }
    Some((start, end))
}

/// Source roles in the log crate's macro grammar. These are never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustLogOperandRole {
    Target,
    Level,
    KeyValue { capture: RustLogCapture },
    Format,
    FormatArgument,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustLogCapture {
    ToValue,
    Debug,
    Display,
    Error,
    Sval,
    Serde,
}

/// An operand parsed by the same fragment machinery used by native resolution.
/// The tree is owned by one file derivation; its nodes use original coordinates.
#[derive(Debug)]
pub struct ParsedMacroOperand {
    pub binding: MacroBinding,
    pub role: Option<RustLogOperandRole>,
    pub tree: tree_sitter::Tree,
}

impl ParsedMacroOperand {
    pub fn node(&self) -> Node<'_> {
        self.tree
            .root_node()
            .descendant_for_byte_range(self.binding.start_byte, self.binding.end_byte)
            .expect("validated macro fragment retains its exact operand")
    }
}

/// Read separators from token-tree structure, then parse every group using
/// native fragment grammar. Items and malformed groups retain the caller's gap.
pub fn parse_macro_operands(invocation: Node<'_>, source: &str) -> Option<Vec<ParsedMacroOperand>> {
    #[cfg(test)]
    if REFERENCE_OPERANDS.with(|reference| reference.get()) {
        return parse_macro_operands_reference(invocation, source);
    }
    parse_macro_operands_while(invocation, source, &|| true)
}

fn parse_macro_operands_while(
    invocation: Node<'_>,
    source: &str,
    keep_going: &dyn Fn() -> bool,
) -> Option<Vec<ParsedMacroOperand>> {
    let mut parser = OperandParser {
        admission: None,
        failure: None,
        retained: 0,
    };
    parse_macro_operands_while_with(invocation, source, keep_going, &mut parser)
}

struct OperandParser<'a> {
    admission:
        Option<&'a mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission>,
    failure: Option<brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded>,
    retained: usize,
}

// Only the parser's transient reservations belong to this guard. Collection
// allocations made by the callback belong to the enclosing construction frame,
// since returned vectors and caller-owned vectors can outlive the parse.
struct FragmentParseAdmission<'a> {
    parent: &'a mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    temporary: usize,
}

impl FragmentParseAdmission<'_> {
    fn reserve_temporary(
        &mut self,
        bytes: usize,
    ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        let total = self
            .temporary
            .checked_add(bytes)
            .ok_or_else(fragment_allocation_overflow)?;
        self.parent.reserve(bytes)?;
        self.temporary = total;
        Ok(())
    }
}

impl brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission
    for FragmentParseAdmission<'_>
{
    fn reserve(
        &mut self,
        bytes: usize,
    ) -> Result<(), brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded> {
        self.parent.reserve(bytes)
    }

    fn release(&mut self, bytes: usize) {
        self.parent.release(bytes);
    }
}

impl Drop for FragmentParseAdmission<'_> {
    fn drop(&mut self) {
        self.parent.release(self.temporary);
    }
}

impl OperandParser<'_> {
    fn scratch_bytes<T>(&mut self, bytes: usize, parse: impl FnOnce() -> Option<T>) -> Option<T> {
        self.reserve_scratch_bytes(bytes)?;
        let result = parse();
        self.release_scratch_bytes(bytes);
        result
    }

    fn reserve_scratch_bytes(&mut self, bytes: usize) -> Option<()> {
        if bytes == usize::MAX {
            self.failure = Some(fragment_allocation_overflow());
            return None;
        }
        if let Some(admission) = self.admission.as_deref_mut()
            && let Err(error) = admission.reserve(bytes)
        {
            self.failure = Some(error);
            return None;
        }
        Some(())
    }

    fn release_scratch_bytes(&mut self, bytes: usize) {
        if let Some(admission) = self.admission.as_deref_mut() {
            admission.release(bytes);
        }
    }

    fn reserve_scratch_table<T>(&mut self, entries: usize) -> Option<usize> {
        let entry_size = std::mem::size_of::<T>();
        if entries
            .checked_mul(entry_size.saturating_add(4))
            .is_none_or(|bytes| bytes > isize::MAX as usize / 2)
        {
            self.failure = Some(fragment_allocation_overflow());
            return None;
        }
        let bytes = brokk_bifrost_core::allocation_size::hash_table_heap_bytes(entries, entry_size);
        self.reserve_scratch_bytes(bytes)?;
        Some(bytes)
    }
    fn reserve_operands(
        &mut self,
        output: &mut Vec<ParsedMacroOperand>,
        count: usize,
    ) -> Option<()> {
        if let Some(admission) = self.admission.as_deref_mut() {
            if let Err(error) = brokk_bifrost_core::analyzer::structural::spec::forest_vec_reserve(
                output, count, admission,
            ) {
                self.failure = Some(error);
                return None;
            }
            let bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<
                ParsedMacroOperand,
            >(output.capacity())
            .expect("admitted operand capacity is representable");
            self.retained = self
                .retained
                .checked_add(bytes)
                .expect("admitted charges fit");
        } else {
            output.reserve(count);
        }
        Some(())
    }
    fn parse_bound(
        &mut self,
        binding: &MacroBinding,
        source: &str,
        point: tree_sitter::Point,
    ) -> Option<tree_sitter::Tree> {
        let Some(admission) = self.admission.as_deref_mut() else {
            return parse_bound_fragment_at(binding, source, point);
        };
        match parse_bound_fragment_at_admitted(binding, source, point, admission) {
            Ok(Some((tree, bytes))) => {
                self.retained = self
                    .retained
                    .checked_add(bytes)
                    .expect("admitted native charges fit");
                Some(tree)
            }
            Ok(None) => None,
            Err(error) => {
                self.failure = Some(error);
                None
            }
        }
    }

    fn reserve_scratch_vec<T>(&mut self, vec: &mut Vec<T>, additional: usize) -> Option<()> {
        match reserve_capture_vec(vec, additional, &mut self.admission) {
            Ok(()) => Some(()),
            Err(MacroCaptureStop::Memory(error)) => {
                self.failure = Some(error);
                None
            }
            Err(MacroCaptureStop::Work(_)) => unreachable!("vector growth has no work stop"),
        }
    }

    fn drop_scratch_vec<T>(&mut self, vec: Vec<T>) {
        if let Some(admission) = self.admission.as_deref_mut() {
            let bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<T>(
                vec.capacity(),
            )
            .expect("admitted vector capacity fits");
            drop(vec);
            admission.release(bytes);
        }
    }

    fn scratch<T>(
        &mut self,
        wrapped: usize,
        parse: impl FnOnce(&mut OperandParser<'_>) -> Option<T>,
    ) -> Option<T> {
        if self.admission.is_none() {
            return parse(self);
        }
        let native = rust_fragment_retained_bytes(wrapped);
        let scratch = rust_fragment_scratch_bytes(wrapped);
        let wrapper = brokk_bifrost_core::allocation_size::conservative_heap_bytes(wrapped);
        if wrapped == usize::MAX
            || native == usize::MAX
            || scratch == usize::MAX
            || wrapper == usize::MAX
        {
            self.failure = Some(fragment_allocation_overflow());
            return None;
        }
        let admission = self.admission.as_deref_mut().expect("checked admission");
        let mut guard = FragmentParseAdmission {
            parent: admission,
            temporary: 0,
        };
        for bytes in [native, scratch, wrapper] {
            if let Err(error) = guard.reserve_temporary(bytes) {
                self.failure = Some(error);
                return None;
            }
        }
        let mut inner = OperandParser {
            admission: Some(&mut guard),
            failure: None,
            retained: self.retained,
        };
        let result = parse(&mut inner);
        self.retained = inner.retained;
        self.failure = inner.failure;
        result
    }
}

fn parse_macro_operands_while_with(
    invocation: Node<'_>,
    source: &str,
    keep_going: &dyn Fn() -> bool,
    parser: &mut OperandParser<'_>,
) -> Option<Vec<ParsedMacroOperand>> {
    if !keep_going() {
        return None;
    }
    let arguments = crate::declarations::rust_macro_invocation_arguments(invocation)?;
    let path = invocation.child_by_field_name("macro")?;
    let path_capacity = path.descendant_count().saturating_mul(4);
    let path_bytes = match brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<
        Node<'_>,
    >(path_capacity)
    {
        Ok(bytes) => bytes,
        Err(error) => {
            parser.failure = Some(error);
            return None;
        }
    };
    let (matches_macro, bare, log_name) = parser.scratch_bytes(path_bytes, || {
        let matches_macro = invocation_names_matches(invocation, source);
        let segments = crate::graph_support::rust_path_segments(path)?;
        let bare = segments.len() == 1;
        let log_name = segments
            .last()
            .copied()
            .map(|name| rust_node_text(name, source))
            .filter(|name| {
                (bare || rust_node_text(segments[0], source) == "log")
                    && crate::format_args::rust_logging_macro("log", name).is_some()
            });
        Some((matches_macro, bare, log_name))
    })?;
    let captured = match capture_macro_input_with_admission(
        arguments,
        source,
        keep_going,
        |_| (),
        &mut parser.admission,
    ) {
        Ok((captured, _)) => captured,
        Err(MacroCaptureStop::Work(_)) => return None,
        Err(MacroCaptureStop::Memory(error)) => {
            parser.failure = Some(error);
            return None;
        }
    };
    let input_tree =
        match MacroInputTree::new_with_admission(&captured, keep_going, &mut parser.admission) {
            Ok(tree) => tree,
            Err(MacroCaptureStop::Work(_)) => return None,
            Err(MacroCaptureStop::Memory(error)) => {
                parser.failure = Some(error);
                return None;
            }
        };
    let (tokens, end_byte) = match input_tree
        .root()
        .interior_with_admission(keep_going, &mut parser.admission)
    {
        Ok(tokens) => tokens,
        Err(MacroCaptureStop::Work(_)) => return None,
        Err(MacroCaptureStop::Memory(error)) => {
            parser.failure = Some(error);
            return None;
        }
    };
    let mut input = TokenCursor {
        tokens,
        index: 0,
        end_byte,
        source_start: captured.start_byte,
    };
    let mut roles = Vec::new();
    let log_spans = if let Some(name) = log_name {
        let saved_index = input.index;
        match parse_log_operand_spans(&mut input, &captured.source, name, &mut roles, parser) {
            Some(spans) => Some(spans),
            None if bare && parser.failure.is_none() => {
                input.index = saved_index;
                roles.clear();
                None
            }
            None => return None,
        }
    } else {
        None
    };
    let spans = if let Some(spans) = log_spans {
        spans
    } else if matches_macro {
        parse_matches_operands(&mut input, &captured.source, parser)?
    } else {
        parse_expression_list(&mut input, &captured.source, parser)?
    };
    if !keep_going() {
        return None;
    }
    // Recomputing each operand's point from the file start is quadratic for a
    // large file with many macro invocations; advance from the invocation.
    let mut point = invocation.start_position();
    let mut point_byte = invocation.start_byte();
    let mut output = Vec::new();
    parser.reserve_operands(&mut output, spans.len())?;
    let spans_bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<(
        usize,
        usize,
    )>(spans.capacity())
    .ok()?;
    for (index, (start_byte, end_byte)) in spans.into_iter().enumerate() {
        if !keep_going() {
            return None;
        }
        let binding = MacroBinding {
            name: String::new(),
            fragment: if matches_macro && index == 1 {
                MacroFragmentKind::Pat
            } else {
                MacroFragmentKind::Expr
            },
            start_byte,
            end_byte,
            repetition_path: Vec::new(),
            ident_role: None,
        };
        point = advance_point(
            point,
            source
                .get(point_byte..start_byte)
                .expect("macro operand starts after the invocation"),
        );
        point_byte = start_byte;
        let tree = parser.parse_bound(&binding, source, point)?;
        let node = tree
            .root_node()
            .descendant_for_byte_range(start_byte, end_byte)?;
        if tree.root_node().has_error()
            || node.start_byte() != start_byte
            || node.end_byte() != end_byte
            || crate::declarations::rust_node_is_item(node)
        {
            return None;
        }
        output.push(ParsedMacroOperand {
            binding,
            tree,
            role: roles.get(index).copied(),
        });
    }
    if let Some(admission) = parser.admission.as_deref_mut() {
        admission.release(spans_bytes);
    }
    Some(output)
}

/// Admit each final operand's wrapper and native backing before parsing it.
/// The caller still owns admission for the parser's collection scratch.
pub(crate) fn parse_macro_operands_for_forest(
    invocation: Node<'_>,
    source: &str,
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
) -> Result<
    Option<Vec<ParsedMacroOperand>>,
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
> {
    let mut frame = brokk_bifrost_core::analyzer::structural::spec::ForestAdmission::new(admission);
    let (result, retained, failure) = {
        let mut parser = OperandParser {
            admission: Some(&mut frame),
            failure: None,
            retained: 0,
        };
        let result = parse_macro_operands_while_with(invocation, source, &|| true, &mut parser);
        (result, parser.retained, parser.failure)
    };
    if result.is_some() && failure.is_none() {
        frame.transfer(retained);
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(result),
    }
}

// Separators and keys come from the captured token tree; all values use the
// same native expression parser as ordinary macro operands.
fn parse_log_operand_spans(
    input: &mut TokenCursor<'_>,
    source: &str,
    name: &str,
    roles: &mut Vec<RustLogOperandRole>,
    parser: &mut OperandParser<'_>,
) -> Option<Vec<(usize, usize)>> {
    use RustLogOperandRole::*;
    let mut spans = Vec::new();
    if matches!(input.tokens.as_slice(), [key, colon, ..]
        if key.kind() == "identifier" && key.text() == "target" && colon.kind() == ":")
    {
        input.advance();
        input.advance();
        let span = consume_parsed_fragment_with(MacroFragmentKind::Expr, input, source, parser)?;
        parser.reserve_scratch_vec(&mut spans, 1)?;
        spans.push(span);
        parser.reserve_scratch_vec(roles, 1)?;
        roles.push(Target);
        if input.current()?.kind() != "," {
            return None;
        }
        input.advance();
    }
    if name == "log" {
        let span = consume_parsed_fragment_with(MacroFragmentKind::Expr, input, source, parser)?;
        parser.reserve_scratch_vec(&mut spans, 1)?;
        spans.push(span);
        parser.reserve_scratch_vec(roles, 1)?;
        roles.push(Level);
        if input.current()?.kind() != "," {
            return None;
        }
        input.advance();
    }
    if input.tokens[input.index..]
        .iter()
        .any(|token| token.kind() == ";")
    {
        let separator = log_key_separator(input)?;
        let start = input.remaining_start()?;
        let length = input.tokens[separator].start_byte().checked_sub(start)?;
        let wrapped = operand_list_wrapped_len(length).unwrap_or(usize::MAX);
        let key_spans = parser.scratch(wrapped, |parser| {
            parse_log_key_values(input, source, roles, parser)
        })?;
        parser.reserve_scratch_vec(&mut spans, key_spans.len())?;
        spans.extend(key_spans.iter().copied());
        parser.drop_scratch_vec(key_spans);
    }
    let expressions = parse_comma_list_with(input, source, parser)?;
    if expressions.is_empty() {
        return None;
    }
    parser.reserve_scratch_vec(&mut spans, expressions.len())?;
    parser.reserve_scratch_vec(roles, expressions.len())?;
    for (index, span) in expressions.iter().copied().enumerate() {
        spans.push(span);
        roles.push(if index == 0 { Format } else { FormatArgument });
    }
    parser.drop_scratch_vec(expressions);
    Some(spans)
}

// The grammar, rather than token commas, owns list boundaries. In particular,
// closure parameter and generic argument commas belong to their expressions.
const OPERAND_LIST_PREFIX: &str = "fn __bifrost_list() { let _ = [";
const OPERAND_LIST_SUFFIX: &str = "\n]; }";

fn operand_list_wrapped_len(contents: usize) -> Option<usize> {
    OPERAND_LIST_PREFIX
        .len()
        .checked_add(contents)?
        .checked_add(OPERAND_LIST_SUFFIX.len())
}

fn parse_operand_list_tree(
    input: &TokenCursor<'_>,
    source: &str,
) -> Option<(tree_sitter::Tree, usize, usize)> {
    let start = input.remaining_start()?;
    let contents = source.get(start - input.source_start..input.end_byte - input.source_start)?;
    let prefix = OPERAND_LIST_PREFIX;
    let mut wrapped = String::with_capacity(operand_list_wrapped_len(contents.len())?);
    wrapped.push_str(prefix);
    wrapped.push_str(contents);
    wrapped.push_str(OPERAND_LIST_SUFFIX);
    let tree = parse_rust_tree_for_fragment(&wrapped)?;
    if tree.root_node().has_error() {
        return None;
    }
    Some((tree, prefix.len(), start))
}

// A direct-child semicolon separates expressions; semicolons within blocks,
// arrays and other balanced token-tree groups remain inside those groups.
fn parse_expression_list(
    input: &mut TokenCursor<'_>,
    source: &str,
    parser: &mut OperandParser<'_>,
) -> Option<Vec<(usize, usize)>> {
    let mut spans = Vec::new();
    let mut segment_start = input.index;
    for segment_end in (input.index..input.tokens.len())
        .filter(|&index| input.tokens[index].kind() == ";")
        .chain(std::iter::once(input.tokens.len()))
    {
        let tokens = &input.tokens[segment_start..segment_end];
        if segment_end != input.tokens.len()
            && tokens.last().is_some_and(|token| token.kind() == ",")
        {
            return None;
        }
        if tokens.is_empty() {
            if segment_end != input.tokens.len() {
                return None;
            }
        } else {
            let mut segment_tokens = Vec::new();
            parser.reserve_scratch_vec(&mut segment_tokens, tokens.len())?;
            segment_tokens.extend_from_slice(tokens);
            let mut segment = TokenCursor {
                tokens: segment_tokens,
                index: 0,
                end_byte: input
                    .tokens
                    .get(segment_end)
                    .map_or(input.end_byte, |separator| separator.start_byte()),
                source_start: input.source_start,
            };
            let segment_spans = parse_comma_list_with(&mut segment, source, parser)?;
            parser.reserve_scratch_vec(&mut spans, segment_spans.len())?;
            spans.extend(segment_spans.iter().copied());
            parser.drop_scratch_vec(segment_spans);
            parser.drop_scratch_vec(segment.tokens);
        }
        segment_start = segment_end + 1;
    }
    input.index = input.tokens.len();
    Some(spans)
}

fn parse_comma_list_with(
    input: &mut TokenCursor<'_>,
    source: &str,
    parser: &mut OperandParser<'_>,
) -> Option<Vec<(usize, usize)>> {
    let start = input.remaining_start()?;
    let contents = input.end_byte.checked_sub(start)?;
    let wrapped = operand_list_wrapped_len(contents).unwrap_or(usize::MAX);
    parser.scratch(wrapped, |parser| parse_comma_list(input, source, parser))
}

fn parse_comma_list(
    input: &mut TokenCursor<'_>,
    source: &str,
    parser: &mut OperandParser<'_>,
) -> Option<Vec<(usize, usize)>> {
    if input.tokens[input.index..]
        .iter()
        .any(|token| token.kind() == ";")
    {
        return None;
    }
    let (tree, prefix, start) = parse_operand_list_tree(input, source)?;
    let array = named_descendant(tree.root_node(), "array_expression")?;
    let mut cursor = array.walk();
    let mut spans = Vec::new();
    for node in array
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
    {
        // Attributes are not operands and cannot be silently dropped.
        if node.kind() == "attribute_item" {
            return None;
        }
        parser.reserve_scratch_vec(&mut spans, 1)?;
        spans.push((
            start + node.start_byte() - prefix,
            start + node.end_byte() - prefix,
        ));
    }
    // The released grammar accepts `[,]` as an empty array. Non-empty
    // invocation input must expose at least one actual expression element.
    if spans.is_empty() && input.current().is_some() {
        return None;
    }
    input.index = input.tokens.len();
    Some(spans)
}

fn parse_matches_operands(
    input: &mut TokenCursor<'_>,
    source: &str,
    parser: &mut OperandParser<'_>,
) -> Option<Vec<(usize, usize)>> {
    let scrutinee = consume_parsed_fragment_with(MacroFragmentKind::Expr, input, source, parser)?;
    if input.current()?.kind() != "," {
        return None;
    }
    input.advance();
    // Remove only the optional final separator selected from the token tree.
    let end = input
        .tokens
        .last()
        .filter(|token| token.kind() == ",")
        .map_or(input.end_byte, |token| token.start_byte());
    let start = input.remaining_start()?;
    let body = source.get(start - input.source_start..end - input.source_start)?;
    let prefix = "fn __bifrost_list() { match () { ";
    let suffix = "\n => (), } }";
    let wrapped_len = prefix
        .len()
        .checked_add(body.len())
        .and_then(|len| len.checked_add(suffix.len()))
        .unwrap_or(usize::MAX);
    parser.scratch(wrapped_len, |parser| {
        let mut wrapped = String::with_capacity(wrapped_len);
        wrapped.push_str(prefix);
        wrapped.push_str(body);
        wrapped.push_str(suffix);
        let tree = parse_rust_tree_for_fragment(&wrapped)?;
        if tree.root_node().has_error() {
            return None;
        }
        let expression = named_descendant(tree.root_node(), "match_expression")?;
        let arms = expression.child_by_field_name("body")?;
        let mut cursor = arms.walk();
        let mut children = arms
            .named_children(&mut cursor)
            .filter(|node| node.kind() == "match_arm");
        let arm = children.next()?;
        if children.next().is_some() {
            return None;
        }
        let pattern = arm.child_by_field_name("pattern")?;
        let value = arm.child_by_field_name("value")?;
        let synthetic_value_start = prefix.len() + body.len() + "\n => ".len();
        // The supplied text must be only this pattern/guard. An injected arm
        // value or an attribute before the pattern is not an operand list.
        if pattern.start_byte() != prefix.len()
            || value.byte_range() != (synthetic_value_start..synthetic_value_start + 2)
        {
            return None;
        }
        let mut spans = Vec::new();
        parser.reserve_scratch_vec(&mut spans, 1)?;
        spans.push(scrutinee);
        let mut pattern_cursor = pattern.walk();
        let base_pattern = pattern
            .children(&mut pattern_cursor)
            .find(|child| !child.is_extra())?;
        parser.reserve_scratch_vec(&mut spans, 1)?;
        spans.push((
            start + base_pattern.start_byte() - prefix.len(),
            start + base_pattern.end_byte() - prefix.len(),
        ));
        if let Some(guard) = pattern.child_by_field_name("condition") {
            parser.reserve_scratch_vec(&mut spans, 1)?;
            spans.push((
                start + guard.start_byte() - prefix.len(),
                start + guard.end_byte() - prefix.len(),
            ));
        }
        input.index = input.tokens.len();
        Some(spans)
    })
}

fn consume_parsed_fragment_with(
    fragment: MacroFragmentKind,
    input: &mut TokenCursor<'_>,
    source: &str,
    parser: &mut OperandParser<'_>,
) -> Option<(usize, usize)> {
    let start = input.remaining_start()?;
    let rest = source.get(start - input.source_start..input.end_byte - input.source_start)?;
    let wrapped = wrapped_fragment_len(fragment, rest.len());
    parser.scratch(wrapped, |_| {
        consume_parsed_fragment(fragment, input, source)
    })
}

// Keys and capture modifiers are token-tree syntax, independent of Rust
// expression syntax. Replace assignment keys with same-width placeholders in
// scratch, then let the list grammar select the unchanged value spans.
fn log_key_separator(input: &TokenCursor<'_>) -> Option<usize> {
    let remaining = &input.tokens[input.index..];
    Some(
        remaining
            .iter()
            .enumerate()
            .find(|(index, token)| {
                token.kind() == ";"
                    && !remaining
                        .get(index + 1)
                        .is_some_and(|next| matches!(next.kind(), "=" | ":"))
            })?
            .0
            + input.index,
    )
}

fn parse_log_key_values(
    input: &mut TokenCursor<'_>,
    source: &str,
    roles: &mut Vec<RustLogOperandRole>,
    parser: &mut OperandParser<'_>,
) -> Option<Vec<(usize, usize)>> {
    let separator = log_key_separator(input)?;
    if separator == input.index || input.tokens[separator - 1].kind() == "," {
        return None;
    }
    let token_count = separator - input.index;
    let key_bytes = parser.reserve_scratch_table::<(usize, usize)>(token_count)?;
    let mut key_ends: HashMap<_, _> =
        HashMap::with_capacity_and_hasher(token_count, Default::default());
    key_ends.extend(
        input.tokens[input.index..separator]
            .iter()
            .map(|token| (token.start_byte(), token.end_byte())),
    );
    let rewritten_bytes =
        brokk_bifrost_core::allocation_size::conservative_heap_bytes(source.len());
    parser.reserve_scratch_bytes(rewritten_bytes)?;
    let mut rewritten = source.as_bytes().to_vec();
    let capture_bytes = parser.reserve_scratch_table::<(usize, RustLogCapture)>(token_count)?;
    let mut captures = HashMap::with_capacity_and_hasher(token_count, Default::default());
    let tokens = &input.tokens[input.index..separator];
    for (index, candidate) in tokens.windows(3).enumerate() {
        if candidate[1].kind() != ":"
            || (index != 0 && tokens[index - 1].kind() != ",")
            || tokens
                .get(index + 3)
                .is_some_and(|next| !matches!(next.kind(), "=" | ","))
        {
            continue;
        }
        // A capture is a complete token-tree preamble, not a type-name
        // prefix. In particular, `debug::Type` and `debug<T, U>` in values
        // must retain their colon and type tokens.
        let capture = match candidate[2].text() {
            "?" | "debug" => RustLogCapture::Debug,
            "%" | "display" => RustLogCapture::Display,
            "value" => RustLogCapture::ToValue,
            "err" => RustLogCapture::Error,
            "sval" => RustLogCapture::Sval,
            "serde" => RustLogCapture::Serde,
            _ => continue,
        };
        captures.insert(candidate[0].start_byte(), capture);
        rewritten[candidate[1].start_byte() - input.source_start
            ..candidate[2].end_byte() - input.source_start]
            .fill(b' ');
    }
    let keys_bytes = parser.reserve_scratch_table::<usize>(token_count)?;
    let mut rewritten_keys = brokk_bifrost_core::hash::HashSet::with_capacity_and_hasher(
        token_count,
        Default::default(),
    );
    for (index, token) in tokens.iter().enumerate() {
        if token.kind() != "=" || index == 0 {
            continue;
        }
        let key_index = if index >= 3
            && tokens[index - 2].kind() == ":"
            && captures.contains_key(&tokens[index - 3].start_byte())
        {
            index - 3
        } else {
            index - 1
        };
        // Only preamble candidates may be rewritten. In particular, an
        // assignment inside a value must retain its call/group/type syntax.
        if key_index != 0 && tokens[key_index - 1].kind() != "," {
            continue;
        }
        let key = tokens[key_index];
        let range = key.start_byte() - input.source_start..key.end_byte() - input.source_start;
        rewritten[range.clone()].fill(b' ');
        rewritten[range.start] = b'k';
        rewritten_keys.insert(key.start_byte());
    }
    let saved_end = input.end_byte;
    input.end_byte = input.tokens[separator].start_byte();
    let parsed = parse_operand_list_tree(
        input,
        std::str::from_utf8(&rewritten).expect("token rewrites preserve UTF-8"),
    );
    input.end_byte = saved_end;
    let (tree, prefix, start) = parsed?;
    let array = named_descendant(tree.root_node(), "array_expression")?;
    let mut cursor = array.walk();
    let mut spans = Vec::new();
    for node in array
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
    {
        let (key, value_start) = if node.kind() == "assignment_expression" {
            // The released grammar groups chained assignments to the left.
            // The original value starts at the first assignment's right field
            // and extends through the whole list element.
            let mut assignment = node;
            while let Some(left) = assignment.child_by_field_name("left") {
                if left.kind() != "assignment_expression" {
                    break;
                }
                assignment = left;
            }
            (
                assignment.child_by_field_name("left")?,
                assignment.child_by_field_name("right")?.start_byte(),
            )
        } else if node.kind() == "identifier" {
            (node, node.start_byte())
        } else {
            return None;
        };
        let key_start = start + key.start_byte() - prefix;
        let key_end = start + key.end_byte() - prefix;
        let original_end = *key_ends.get(&key_start)?;
        let expected_end = if rewritten_keys.contains(&key_start) {
            key_start + 1
        } else {
            original_end
        };
        if key_end != expected_end {
            return None;
        }
        let capture = captures
            .remove(&key_start)
            .unwrap_or(RustLogCapture::ToValue);
        parser.reserve_scratch_vec(roles, 1)?;
        roles.push(RustLogOperandRole::KeyValue { capture });
        parser.reserve_scratch_vec(&mut spans, 1)?;
        spans.push((
            start + value_start - prefix,
            start + node.end_byte() - prefix,
        ));
    }
    input.index = separator + 1;
    drop(key_ends);
    drop(captures);
    drop(rewritten_keys);
    drop(rewritten);
    parser.release_scratch_bytes(key_bytes);
    parser.release_scratch_bytes(capture_bytes);
    parser.release_scratch_bytes(keys_bytes);
    parser.release_scratch_bytes(rewritten_bytes);
    Some(spans)
}

#[cfg(test)]
fn parse_macro_operands_reference(
    invocation: Node<'_>,
    source: &str,
) -> Option<Vec<ParsedMacroOperand>> {
    let arguments = crate::declarations::rust_macro_invocation_arguments(invocation)?;
    let path = invocation.child_by_field_name("macro")?;
    let matches_macro = invocation_names_matches(invocation, source);
    let captured = capture_macro_input(arguments, source, &|| true).ok()?;
    let input_tree = MacroInputTree::new(&captured, &|| true).ok()?;
    let (tokens, end_byte) = input_tree.root().interior(&|| true).ok()?;
    let mut input = TokenCursor {
        tokens,
        index: 0,
        end_byte,
        source_start: captured.start_byte,
    };
    let segments = crate::graph_support::rust_path_segments(path)?;
    let bare = segments.len() == 1;
    let log_name = segments
        .last()
        .copied()
        .map(|name| rust_node_text(name, source))
        .filter(|name| {
            (bare || rust_node_text(segments[0], source) == "log")
                && crate::format_args::rust_logging_macro("log", name).is_some()
        });
    let mut roles = Vec::new();
    let log_spans = if let Some(name) = log_name {
        let saved_index = input.index;
        match parse_log_operand_spans_reference(&mut input, &captured.source, name, &mut roles) {
            Some(spans) => Some(spans),
            None if bare => {
                input.index = saved_index;
                roles.clear();
                None
            }
            None => return None,
        }
    } else {
        None
    };
    // Set only when an explicit `if` separated a matches! pattern from its guard.
    let mut guarded = false;
    let spans = if let Some(spans) = log_spans {
        spans
    } else {
        let mut spans = Vec::new();
        while input.current().is_some() {
            let fragment = if matches_macro && spans.len() == 1 {
                MacroFragmentKind::Pat
            } else {
                MacroFragmentKind::Expr
            };
            // `matches!(scrutinee, pattern if guard)`: a top-level `if` token ends
            // the pattern. Nested groups are single tokens, so this scan is
            // structural.
            if fragment == MacroFragmentKind::Pat
                && let Some(guard_index) = input.tokens[input.index..]
                    .iter()
                    .position(|token| token.text() == "if")
                    .map(|offset| input.index + offset)
            {
                let after_pattern_end = input.end_byte;
                input.end_byte = input.tokens[guard_index].start_byte();
                let pattern = consume_parsed_fragment(fragment, &mut input, &captured.source);
                input.end_byte = after_pattern_end;
                spans.push(pattern?);
                if input.index != guard_index {
                    return None;
                }
                input.advance();
                spans.push(consume_parsed_fragment(
                    MacroFragmentKind::Expr,
                    &mut input,
                    &captured.source,
                )?);
                // One optional trailing comma, then nothing.
                if let Some(separator) = input.current() {
                    if separator.kind() != "," {
                        return None;
                    }
                    input.advance();
                }
                if input.current().is_some() {
                    return None;
                }
                guarded = true;
                break;
            }
            spans.push(consume_parsed_fragment(
                fragment,
                &mut input,
                &captured.source,
            )?);
            if let Some(separator) = input.current() {
                if (matches_macro && separator.kind() != ",")
                    || !matches!(separator.kind(), "," | ";")
                {
                    return None;
                }
                input.advance();
            }
        }
        spans
    };
    // Scrutinee and pattern, plus a guard only after an explicit `if`: a third
    // comma-separated operand is malformed, not a guard.
    if matches_macro && spans.len() != if guarded { 3 } else { 2 } {
        return None;
    }
    // Recomputing each operand's point from the file start is quadratic for a
    // large file with many macro invocations; advance from the invocation.
    let mut point = invocation.start_position();
    let mut point_byte = invocation.start_byte();
    spans
        .into_iter()
        .enumerate()
        .map(|(index, (start_byte, end_byte))| {
            let binding = MacroBinding {
                name: String::new(),
                fragment: if matches_macro && index == 1 {
                    MacroFragmentKind::Pat
                } else {
                    MacroFragmentKind::Expr
                },
                start_byte,
                end_byte,
                repetition_path: Vec::new(),
                ident_role: None,
            };
            point = advance_point(
                point,
                source
                    .get(point_byte..start_byte)
                    .expect("macro operand starts after the invocation"),
            );
            point_byte = start_byte;
            let tree = parse_bound_fragment_at(&binding, source, point)?;
            let node = tree
                .root_node()
                .descendant_for_byte_range(start_byte, end_byte)?;
            if tree.root_node().has_error()
                || node.start_byte() != start_byte
                || node.end_byte() != end_byte
                || crate::declarations::rust_node_is_item(node)
            {
                return None;
            }
            Some(ParsedMacroOperand {
                binding,
                tree,
                role: roles.get(index).copied(),
            })
        })
        .collect()
}

// Separators and keys come from the captured token tree; all values use the
// same native expression parser as ordinary macro operands.
#[cfg(test)]
fn parse_log_operand_spans_reference(
    input: &mut TokenCursor<'_>,
    source: &str,
    name: &str,
    roles: &mut Vec<RustLogOperandRole>,
) -> Option<Vec<(usize, usize)>> {
    use RustLogOperandRole::*;
    let mut spans = Vec::new();
    if matches!(input.tokens.as_slice(), [key, colon, ..]
        if key.kind() == "identifier" && key.text() == "target" && colon.kind() == ":")
    {
        input.advance();
        input.advance();
        spans.push(consume_parsed_fragment(
            MacroFragmentKind::Expr,
            input,
            source,
        )?);
        roles.push(Target);
        if input.current()?.kind() != "," {
            return None;
        }
        input.advance();
    }
    if name == "log" {
        spans.push(consume_parsed_fragment(
            MacroFragmentKind::Expr,
            input,
            source,
        )?);
        roles.push(Level);
        if input.current()?.kind() != "," {
            return None;
        }
        input.advance();
    }
    if input.tokens[input.index..]
        .iter()
        .any(|token| token.kind() == ";")
    {
        loop {
            let key = input.current()?;
            // A key is one token tree; shorthand keys must be identifiers.
            input.advance();
            let mut capture = RustLogCapture::ToValue;
            if input.current().is_some_and(|token| token.kind() == ":") {
                input.advance();
                capture = match input.current()?.text() {
                    "?" | "debug" => RustLogCapture::Debug,
                    "%" | "display" => RustLogCapture::Display,
                    "value" => RustLogCapture::ToValue,
                    "err" => RustLogCapture::Error,
                    "sval" => RustLogCapture::Sval,
                    "serde" => RustLogCapture::Serde,
                    _ => return None,
                };
                input.advance();
            }
            let span = if input.current().is_some_and(|token| token.kind() == "=") {
                input.advance();
                consume_parsed_fragment(MacroFragmentKind::Expr, input, source)?
            } else {
                if key.kind() != "identifier" {
                    return None;
                }
                (key.start_byte(), key.end_byte())
            };
            spans.push(span);
            roles.push(KeyValue { capture });
            match input.current()?.kind() {
                ";" => {
                    input.advance();
                    break;
                }
                "," => input.advance(),
                _ => return None,
            }
        }
    }
    spans.push(consume_parsed_fragment(
        MacroFragmentKind::Expr,
        input,
        source,
    )?);
    roles.push(Format);
    while let Some(separator) = input.current() {
        if separator.kind() != "," {
            return None;
        }
        input.advance();
        if input.current().is_none() {
            break;
        }
        spans.push(consume_parsed_fragment(
            MacroFragmentKind::Expr,
            input,
            source,
        )?);
        roles.push(FormatArgument);
    }
    Some(spans)
}

/// Parse a captured fragment and retain its original source coordinates.
/// The edit changes only the synthetic wrapper before the fragment; every
/// fragment node can therefore be lowered against the original source bytes.
pub fn parse_bound_fragment(binding: &MacroBinding, source: &str) -> Option<tree_sitter::Tree> {
    let before = &source[..binding.start_byte];
    let row = before.matches('\n').count();
    let column = before
        .rfind('\n')
        .map_or(before.len(), |last| before.len() - last - 1);
    parse_bound_fragment_at(binding, source, tree_sitter::Point::new(row, column))
}

fn parse_bound_fragment_at(
    binding: &MacroBinding,
    source: &str,
    start_position: tree_sitter::Point,
) -> Option<tree_sitter::Tree> {
    let (wrapped, prefix) = wrap_fragment(
        binding.fragment,
        &source[binding.start_byte..binding.end_byte],
    );
    // Source collectors key live nodes by identity. Cached Tree clones share
    // subtree IDs, even after edits shift their coordinates. Each invocation
    // therefore needs fresh nodes before rebasing, or a repeated closure's
    // parameter can inherit the previous invocation's declaration occurrence.
    let mut tree = parse_rust_tree_for_fragment(&wrapped)?;
    tree.edit(&tree_sitter::InputEdit {
        start_byte: 0,
        old_end_byte: prefix,
        new_end_byte: binding.start_byte,
        start_position: tree_sitter::Point::new(0, 0),
        old_end_position: tree_sitter::Point::new(0, prefix),
        new_end_position: start_position,
    });
    Some(tree)
}

pub(crate) fn parse_bound_fragment_at_admitted(
    binding: &MacroBinding,
    source: &str,
    start_position: tree_sitter::Point,
    admission: &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
) -> Result<
    Option<(tree_sitter::Tree, usize)>,
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
> {
    // Canonical-resolution fragment reparses do not yet carry a memory budget.
    let wrapped = wrapped_fragment_len(binding.fragment, binding.end_byte - binding.start_byte);
    let native = rust_fragment_retained_bytes(wrapped);
    let wrapper = brokk_bifrost_core::allocation_size::conservative_heap_bytes(wrapped);
    if wrapped == usize::MAX || native == usize::MAX || wrapper == usize::MAX {
        return Err(fragment_allocation_overflow());
    }
    let scratch = rust_fragment_scratch_bytes(wrapped);
    if scratch == usize::MAX {
        return Err(fragment_allocation_overflow());
    }
    let mut frame = brokk_bifrost_core::analyzer::structural::spec::ForestAdmission::new(admission);
    frame.reserve(native)?;
    frame.reserve(scratch)?;
    frame.reserve(wrapper)?;
    let result = parse_bound_fragment_at(binding, source, start_position);
    if result.is_some() {
        frame.transfer(native);
    }
    Ok(result.map(|tree| (tree, native)))
}

pub(crate) fn fragment_allocation_overflow()
-> brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded {
    brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded {
        scope: brokk_bifrost_core::execution_memory_budget::MemoryBudgetScope::Request,
        attempted_bytes: usize::MAX,
        live_bytes: 0,
        capacity_bytes: usize::MAX,
    }
}

#[cfg(test)]
fn parse_bound_fragment_at_reference(
    binding: &MacroBinding,
    source: &str,
    start_position: tree_sitter::Point,
) -> Option<tree_sitter::Tree> {
    let (wrapped, prefix) = wrap_fragment(
        binding.fragment,
        &source[binding.start_byte..binding.end_byte],
    );
    // Source collectors key live nodes by identity. Cached Tree clones share
    // subtree IDs, even after edits shift their coordinates. Each invocation
    // therefore needs fresh nodes before rebasing, or a repeated closure's
    // parameter can inherit the previous invocation's declaration occurrence.
    let mut tree = parse_rust_tree_for_fragment(&wrapped)?;
    tree.edit(&tree_sitter::InputEdit {
        start_byte: 0,
        old_end_byte: prefix,
        new_end_byte: binding.start_byte,
        start_position: tree_sitter::Point::new(0, 0),
        old_end_position: tree_sitter::Point::new(0, prefix),
        new_end_position: start_position,
    });
    Some(tree)
}

/// Parse the static paths in a transcriber while retaining source offsets.
/// Repetition markers and metavariables are rewritten from their AST nodes;
/// placeholder ranges are excluded by the reference producer.
pub(crate) struct ParsedMacroTranscriber {
    pub tree: tree_sitter::Tree,
    pub metavariables: Vec<(usize, usize)>,
    pub definition_crate_anchors: Vec<usize>,
    pub ordinary_crate_anchors: Vec<usize>,
}

pub(crate) fn parse_macro_transcriber(node: Node<'_>, source: &str) -> ParsedMacroTranscriber {
    let start = node.start_byte();
    let mut bytes = source.as_bytes()[node.byte_range()].to_vec();
    let mut metavariables = Vec::new();
    let mut definition_crate_anchors = Vec::new();
    let mut ordinary_crate_anchors = Vec::new();
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if current.kind() == "token_repetition" {
            let (contents, _) = interior_tokens(current);
            for byte in &mut bytes[current.start_byte() - start..current.end_byte() - start] {
                if *byte != b'\n' {
                    *byte = b' ';
                }
            }
            for child in &contents {
                bytes[child.start_byte() - start..child.end_byte() - start]
                    .copy_from_slice(&source.as_bytes()[child.byte_range()]);
            }
            pending.extend(contents);
            continue;
        }
        if current.kind() == "crate" {
            ordinary_crate_anchors.push(current.start_byte());
        }
        if current.kind() == "metavariable" {
            if rust_node_text(current, source) == "$crate" {
                bytes[current.start_byte() - start] = b' ';
                definition_crate_anchors.push(current.start_byte() + 1);
            } else {
                bytes[current.start_byte() - start..current.end_byte() - start].fill(b'_');
                metavariables.push((current.start_byte(), current.end_byte()));
            }
            continue;
        }
        let mut cursor = current.walk();
        pending.extend(current.named_children(&mut cursor));
    }
    let mut rewritten = source.to_owned();
    rewritten.replace_range(
        node.byte_range(),
        std::str::from_utf8(&bytes).expect("AST token rewrites preserve UTF-8"),
    );
    let binding = MacroBinding {
        name: String::new(),
        fragment: MacroFragmentKind::Expr,
        start_byte: start,
        end_byte: node.end_byte(),
        repetition_path: Vec::new(),
        ident_role: None,
    };
    let tree = parse_bound_fragment(&binding, &rewritten)
        .expect("transcriber token tree parses with recovery");
    ParsedMacroTranscriber {
        tree,
        metavariables,
        definition_crate_anchors,
        ordinary_crate_anchors,
    }
}

fn fragment_wrapper(fragment: MacroFragmentKind) -> (&'static str, &'static str) {
    match fragment {
        MacroFragmentKind::Ty | MacroFragmentKind::Path => ("type __BifrostFrag = ", ";"),
        MacroFragmentKind::Expr | MacroFragmentKind::Stmt => ("fn __bifrost_frag() { ", " }"),
        MacroFragmentKind::Pat => ("fn __bifrost_frag(", ": ()) {}"),
        MacroFragmentKind::Meta => ("#[", "]\nstruct __BifrostFrag;"),
        _ => ("", ""),
    }
}

pub(crate) fn wrapped_fragment_len(fragment: MacroFragmentKind, source_len: usize) -> usize {
    let (prefix, suffix) = fragment_wrapper(fragment);
    source_len
        .saturating_add(prefix.len())
        .saturating_add(suffix.len())
}

fn wrap_fragment(fragment: MacroFragmentKind, rest: &str) -> (String, usize) {
    let (prefix, suffix) = fragment_wrapper(fragment);
    let mut wrapped = String::with_capacity(wrapped_fragment_len(fragment, rest.len()));
    wrapped.push_str(prefix);
    wrapped.push_str(rest);
    wrapped.push_str(suffix);
    (wrapped, prefix.len())
}

fn parsed_prefix_len(
    fragment: MacroFragmentKind,
    root: Node<'_>,
    wrapped: &str,
    prefix_len: usize,
) -> Option<usize> {
    let expected_start = prefix_len + leading_ws_len(&wrapped[prefix_len..]);
    match fragment {
        MacroFragmentKind::Ty | MacroFragmentKind::Path => {
            let node = largest_clean_node_starting_at(root, expected_start)?;
            let fragment_source = wrapped.get(expected_start..node.end_byte())?;
            let (fragment_wrapper, fragment_prefix) = wrap_fragment(fragment, fragment_source);
            let fragment_tree = parse_rust_tree_for_fragment(&fragment_wrapper)?;
            let wrapper = fragment_tree.root_node().named_child(0)?;
            if wrapper.kind() != "type_item" {
                return None;
            }
            let ty = wrapper.child_by_field_name("type")?;
            if ty.start_byte() != fragment_prefix
                || ty.end_byte() != fragment_prefix + fragment_source.len()
                || ty.has_error()
            {
                return None;
            }
            Some(node.end_byte() - prefix_len)
        }
        MacroFragmentKind::Expr | MacroFragmentKind::Stmt => {
            let node = largest_clean_node_starting_at(root, expected_start)?;
            let node =
                if fragment == MacroFragmentKind::Expr && node.kind() == "expression_statement" {
                    node.named_child(0)?
                } else {
                    node
                };
            Some(node.end_byte() - prefix_len)
        }
        MacroFragmentKind::Pat => {
            let parameters =
                named_descendant(root, "function_item")?.child_by_field_name("parameters")?;
            let parameter = named_child_of_kind(parameters, "parameter")?;
            let pat = parameter.child_by_field_name("pattern")?;
            if pat.start_byte() != expected_start || pat.has_error() {
                return None;
            }
            Some(pat.end_byte() - prefix_len)
        }
        MacroFragmentKind::Item => {
            let item = first_source_item(root)?;
            if item.start_byte() != expected_start || item.has_error() {
                return None;
            }
            Some(item.end_byte() - prefix_len)
        }
        MacroFragmentKind::Block => {
            let block = named_descendant(root, "block")?;
            if block.start_byte() != expected_start || block.has_error() {
                return None;
            }
            Some(block.end_byte() - prefix_len)
        }
        MacroFragmentKind::Meta => {
            let meta = named_descendant(root, "attribute")?;
            if meta.start_byte() != expected_start {
                return None;
            }
            let path = meta.named_child(0)?;
            if path.start_byte() != expected_start || path.has_error() {
                return None;
            }
            let mut pending = vec![meta];
            let mut arguments_end = None;
            while let Some(node) = pending.pop() {
                if node.start_byte() == path.end_byte() && node.kind() == "token_tree" {
                    if node.has_error() {
                        return None;
                    }
                    arguments_end = Some(node.end_byte());
                }
                let mut cursor = node.walk();
                pending.extend(node.children(&mut cursor));
            }
            let end = arguments_end
                .or_else(|| {
                    meta.child_by_field_name("value").and_then(|value| {
                        largest_clean_node_starting_at(value, value.start_byte())
                            .map(|value| value.end_byte())
                    })
                })
                .unwrap_or(path.end_byte());
            Some(end - prefix_len)
        }
        _ => None,
    }
}

pub(crate) use brokk_bifrost_core::analyzer::rust_facts::RustMacroRepetitionOperator as RepetitionOp;

pub(crate) struct RepetitionSpec<'a> {
    pub(crate) contents: Vec<Node<'a>>,
    pub(crate) separator: Option<String>,
    pub(crate) operator: RepetitionOp,
}

pub(crate) fn parse_repetition<'a>(
    repetition: Node<'a>,
    source: &str,
) -> Option<RepetitionSpec<'a>> {
    let mut cursor = repetition.walk();
    let children: Vec<_> = repetition.children(&mut cursor).collect();
    let mut index = 0;
    if children.get(index).is_some_and(|child| child.kind() == "$") {
        index += 1;
    }
    if children.get(index).is_none_or(|child| child.kind() != "(") {
        return None;
    }
    index += 1;
    let close = children
        .iter()
        .rposition(|child| child.kind() == ")")
        .filter(|&close| close > index.saturating_sub(1))?;
    let contents = children[index..close].to_vec();
    let operator_node = children
        .get(close + 1..)?
        .iter()
        .find(|token| matches!(token.kind(), "*" | "+" | "?"))?;
    let operator = match operator_node.kind() {
        "*" => RepetitionOp::Star,
        "+" => RepetitionOp::Plus,
        "?" => RepetitionOp::Optional,
        _ => return None,
    };
    // tree-sitter-rust matches the separator as /[^+*?]+/ and does not emit a
    // child node for it. The separator is the source between `)` and the operator.
    let gap = source.get(children[close].end_byte()..operator_node.start_byte())?;
    let separator = {
        let trimmed = gap.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    };
    Some(RepetitionSpec {
        contents,
        separator,
        operator,
    })
}

#[derive(Clone, Debug)]
pub(crate) struct MacroTranscriber {
    instructions: Vec<MacroTranscriberInstruction>,
}

#[derive(Clone, Debug)]
enum MacroTranscriberInstruction {
    Literal {
        text: String,
        source_start: usize,
    },
    Binding(String),
    RepeatStart {
        end: usize,
        separator: Option<String>,
        operator: RepetitionOp,
        names: Vec<String>,
    },
    RepeatEnd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MacroTranscribedPathRole {
    Type,
    Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MacroTranscriberParseContext {
    Item,
    Expression,
    Type,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MacroTranscribedSource {
    Definition,
    Invocation,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum MacroTranscribedReferenceRole {
    Type,
    Call,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MacroTranscribedPath {
    pub(crate) segments: Vec<(usize, usize)>,
    pub(crate) role: MacroTranscribedPathRole,
    pub(crate) is_call: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct MacroTranscribedOutput {
    pub(crate) paths: Vec<MacroTranscribedPath>,
    pub(crate) fragments: Vec<MacroTranscribedFragment>,
    /// A completely replayed AST contains no construct that can introduce
    /// unindexed members or change which traits supply them.
    pub(crate) member_surface_closed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MacroTranscribedFragment {
    pub(crate) start_byte: usize,
    pub(crate) end_byte: usize,
    pub(crate) syntax_kind: String,
    pub(crate) fragment: MacroFragmentKind,
    pub(crate) source: MacroTranscribedSource,
    pub(crate) reference_role: Option<MacroTranscribedReferenceRole>,
}

struct TranscribedSourceChunk {
    output_start: usize,
    output_end: usize,
    input_start: usize,
    source: MacroTranscribedSource,
}

struct TranscriberRepeatFrame {
    body_start: usize,
    end: usize,
    indices: Vec<usize>,
    next_index: usize,
    prefix_path: Vec<usize>,
    separator: Option<String>,
}

enum TranscriberCaptureStep<'tree> {
    Node(Node<'tree>),
    EndRepeat(usize),
}

impl MacroTranscriber {
    fn capture(right: Node<'_>, source: &str) -> Option<Self> {
        let (interior, _) = interior_tokens(right);
        let mut pending = interior
            .into_iter()
            .rev()
            .map(TranscriberCaptureStep::Node)
            .collect::<Vec<_>>();
        let mut instructions = Vec::new();
        while let Some(step) = pending.pop() {
            match step {
                TranscriberCaptureStep::EndRepeat(start) => {
                    let end = instructions.len();
                    instructions.push(MacroTranscriberInstruction::RepeatEnd);
                    let names = instructions[start + 1..end]
                        .iter()
                        .filter_map(|instruction| match instruction {
                            MacroTranscriberInstruction::Binding(name) => Some(name.clone()),
                            _ => None,
                        })
                        .collect::<Vec<_>>();
                    let MacroTranscriberInstruction::RepeatStart {
                        end: repeat_end,
                        names: repeat_names,
                        ..
                    } = &mut instructions[start]
                    else {
                        unreachable!("transcriber repetition start owns its end marker")
                    };
                    *repeat_end = end;
                    *repeat_names = names;
                }
                TranscriberCaptureStep::Node(node) if node.is_extra() => {}
                TranscriberCaptureStep::Node(node) if node.kind() == "token_repetition" => {
                    let spec = parse_repetition(node, source)?;
                    let start = instructions.len();
                    instructions.push(MacroTranscriberInstruction::RepeatStart {
                        end: usize::MAX,
                        separator: spec.separator,
                        operator: spec.operator,
                        names: Vec::new(),
                    });
                    pending.push(TranscriberCaptureStep::EndRepeat(start));
                    pending.extend(
                        spec.contents
                            .into_iter()
                            .rev()
                            .map(TranscriberCaptureStep::Node),
                    );
                }
                TranscriberCaptureStep::Node(node) if node.kind() == "metavariable" => {
                    instructions.push(MacroTranscriberInstruction::Binding(
                        metavar_spelling(rust_node_text(node, source)).to_string(),
                    ));
                }
                TranscriberCaptureStep::Node(node) if node.child_count() == 0 => {
                    instructions.push(MacroTranscriberInstruction::Literal {
                        text: rust_node_text(node, source).to_string(),
                        source_start: node.start_byte(),
                    });
                }
                TranscriberCaptureStep::Node(node) => {
                    let mut cursor = node.walk();
                    pending.extend(
                        node.children(&mut cursor)
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .map(TranscriberCaptureStep::Node),
                    );
                }
            }
        }
        Some(Self { instructions })
    }

    pub(crate) fn replayed_tt_output(
        &self,
        bindings: &[MacroBinding],
        source: &str,
        context: MacroTranscriberParseContext,
    ) -> MacroTranscribedOutput {
        let Some((output, chunks)) = self.replay(bindings, source) else {
            return MacroTranscribedOutput::default();
        };
        let (prefix, suffix) = match context {
            MacroTranscriberParseContext::Item => ("", ""),
            MacroTranscriberParseContext::Expression => ("fn __bifrost_macro_expansion() { ", " }"),
            MacroTranscriberParseContext::Type => ("type __BifrostMacroExpansion = ", ";"),
        };
        let mut expanded = String::with_capacity(prefix.len() + output.len() + suffix.len());
        expanded.push_str(prefix);
        expanded.push_str(&output);
        expanded.push_str(suffix);
        let Some(tree) = parse_rust_tree_for_fragment(&expanded) else {
            return MacroTranscribedOutput::default();
        };
        if tree.root_node().has_error() {
            return MacroTranscribedOutput::default();
        }
        let mut paths = Vec::<MacroTranscribedPath>::new();
        let mut fragments = Vec::<MacroTranscribedFragment>::new();
        let mut conflicts = Vec::<Vec<(usize, usize)>>::new();
        let mut member_surface_closed = true;
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if matches!(
                node.kind(),
                "impl_item"
                    | "macro_invocation"
                    | "attribute_item"
                    | "inner_attribute_item"
                    | "mod_item"
                    | "use_declaration"
                    | "extern_crate_declaration"
                    | "trait_item"
                    | "macro_definition"
            ) {
                member_surface_closed = false;
            }
            if node.start_byte() >= prefix.len()
                && node.end_byte() <= prefix.len() + output.len()
                && let Some((source, start_byte, end_byte)) = transcriber_source_span(
                    node.start_byte(),
                    node.end_byte(),
                    prefix.len(),
                    &expanded,
                    &chunks,
                )
            {
                // A literal crate-qualified path is resolved in the same
                // crate as this source-local invocation, even for an exported
                // macro. This relies on source-local replay: literal `crate::`
                // and `$crate::` have the same crate only when definition and
                // invocation belong to that crate. Cross-crate replay must use
                // ordinary_crate_anchors and definition_crate_anchors separately.
                // This transcriber carries no crate identities to assert here.
                // The definition by itself supplied no such authority.
                let crate_qualified =
                    matches!(node.kind(), "scoped_identifier" | "scoped_type_identifier")
                        && crate::graph_support::rust_path_segments(node).is_some_and(|segments| {
                            segments.first().is_some_and(|head| head.kind() == "crate")
                        });
                let reference_role =
                    if crate::resolution::rust_enclosing_item_generic_parameter_namespace(
                        node, &expanded,
                    )
                    .is_some()
                    {
                        None
                    } else if crate_qualified {
                        if node.kind() == "scoped_type_identifier" {
                            Some(MacroTranscribedReferenceRole::Type)
                        } else if node.parent().is_some_and(|parent| {
                            parent.kind() == "call_expression"
                                && parent.child_by_field_name("function") == Some(node)
                        }) {
                            Some(MacroTranscribedReferenceRole::Call)
                        } else {
                            None
                        }
                    } else {
                        match crate::structural::rust_occurrence_role(node) {
                        Some(brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole::TypeOperand)
                            if node.kind() == "type_identifier"
                                && !node.parent().is_some_and(|parent| {
                                    matches!(
                                        parent.kind(),
                                        "scoped_identifier" | "scoped_type_identifier"
                                    )
                                }) =>
                        {
                            Some(MacroTranscribedReferenceRole::Type)
                        }
                        Some(brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole::CalleePosition)
                            if node.kind() == "identifier"
                                && node.parent().is_some_and(|parent| {
                                    parent.kind() == "call_expression"
                                        && parent.child_by_field_name("function") == Some(node)
                                }) =>
                        {
                            Some(MacroTranscribedReferenceRole::Call)
                        }
                        _ => None,
                    }
                    };
                for fragment in [MacroFragmentKind::Expr, MacroFragmentKind::Ty] {
                    let candidate = MacroTranscribedFragment {
                        start_byte,
                        end_byte,
                        syntax_kind: node.kind().to_owned(),
                        fragment,
                        source,
                        reference_role,
                    };
                    if !fragments.contains(&candidate) {
                        fragments.push(candidate);
                    }
                }
            }
            if matches!(node.kind(), "scoped_identifier" | "scoped_type_identifier")
                && !node.has_error()
                && let Some(segments) = crate::graph_support::rust_path_segments(node)
            {
                let Some(segments) = segments
                    .into_iter()
                    .map(|segment| {
                        transcriber_source_range(
                            segment.start_byte(),
                            segment.end_byte(),
                            prefix.len(),
                            &chunks,
                        )
                    })
                    .collect::<Option<Vec<_>>>()
                else {
                    let mut cursor = node.walk();
                    pending.extend(node.named_children(&mut cursor));
                    continue;
                };
                let all_tt_bindings = segments.iter().all(|&(start, end)| {
                    bindings.iter().any(|binding| {
                        binding.fragment == MacroFragmentKind::Tt && binding.contains(start, end)
                    })
                });
                let ordered = segments.windows(2).all(|pair| pair[0].1 <= pair[1].0);
                if all_tt_bindings && ordered {
                    let candidate = MacroTranscribedPath {
                        segments,
                        role: if node.kind() == "scoped_type_identifier" {
                            MacroTranscribedPathRole::Type
                        } else {
                            MacroTranscribedPathRole::Value
                        },
                        is_call: node.parent().is_some_and(|parent| {
                            parent.kind() == "call_expression"
                                && parent.child_by_field_name("function") == Some(node)
                        }),
                    };
                    if let Some(existing) = paths
                        .iter()
                        .find(|existing| existing.segments == candidate.segments)
                    {
                        if existing != &candidate && !conflicts.contains(&candidate.segments) {
                            conflicts.push(candidate.segments.clone());
                        }
                    } else {
                        paths.push(candidate);
                    }
                }
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        paths.retain(|path| !conflicts.contains(&path.segments));
        MacroTranscribedOutput {
            paths,
            fragments,
            member_surface_closed,
        }
    }

    fn replay(
        &self,
        bindings: &[MacroBinding],
        source: &str,
    ) -> Option<(String, Vec<TranscribedSourceChunk>)> {
        let mut output = String::new();
        let mut chunks = Vec::new();
        let mut path = Vec::new();
        let mut repeats = Vec::<TranscriberRepeatFrame>::new();
        let mut pc = 0;
        while pc < self.instructions.len() {
            match &self.instructions[pc] {
                MacroTranscriberInstruction::Literal { text, source_start } => {
                    let output_start = output.len();
                    output.push_str(text);
                    let output_end = output.len();
                    if output_start < output_end {
                        chunks.push(TranscribedSourceChunk {
                            output_start,
                            output_end,
                            input_start: *source_start,
                            source: MacroTranscribedSource::Definition,
                        });
                    }
                    output.push(' ');
                    pc += 1;
                }
                MacroTranscriberInstruction::Binding(name) => {
                    let binding = transcriber_binding(name, &path, bindings)?;
                    let text = source.get(binding.start_byte..binding.end_byte)?;
                    let output_start = output.len();
                    output.push_str(text);
                    let output_end = output.len();
                    if output_start < output_end {
                        chunks.push(TranscribedSourceChunk {
                            output_start,
                            output_end,
                            input_start: binding.start_byte,
                            source: MacroTranscribedSource::Invocation,
                        });
                    }
                    output.push(' ');
                    pc += 1;
                }
                MacroTranscriberInstruction::RepeatStart {
                    end,
                    separator,
                    operator,
                    names,
                } => {
                    assert!(pc < *end, "transcriber repetition closes after it opens");
                    let indices = transcriber_repeat_indices(names, &path, bindings)?;
                    if indices.is_empty() {
                        if *operator == RepetitionOp::Plus {
                            return None;
                        }
                        pc = end + 1;
                        continue;
                    }
                    if *operator == RepetitionOp::Optional && indices.len() != 1 {
                        return None;
                    }
                    let mut next_path = path.clone();
                    next_path.push(indices[0]);
                    repeats.push(TranscriberRepeatFrame {
                        body_start: pc + 1,
                        end: *end,
                        indices,
                        next_index: 1,
                        prefix_path: path.clone(),
                        separator: separator.clone(),
                    });
                    path = next_path;
                    pc += 1;
                }
                MacroTranscriberInstruction::RepeatEnd => {
                    let frame = repeats
                        .last_mut()
                        .expect("transcriber repetition end has an active frame");
                    assert_eq!(frame.end, pc, "transcriber repetition frame owns its end");
                    if frame.next_index < frame.indices.len() {
                        if let Some(separator) = &frame.separator {
                            output.push_str(separator);
                            output.push(' ');
                        }
                        let mut next_path = frame.prefix_path.clone();
                        next_path.push(frame.indices[frame.next_index]);
                        frame.next_index += 1;
                        path = next_path;
                        pc = frame.body_start;
                    } else {
                        path.clone_from(&frame.prefix_path);
                        repeats.pop();
                        pc += 1;
                    }
                }
            }
        }
        assert!(
            repeats.is_empty(),
            "transcriber replay closes every repetition"
        );
        Some((output, chunks))
    }
}

pub(crate) fn capture_macro_transcribers(
    definition: Node<'_>,
    source: &str,
) -> Vec<Option<MacroTranscriber>> {
    let mut cursor = definition.walk();
    definition
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "macro_rule")
        .map(|arm| {
            arm.child_by_field_name("right")
                .and_then(|right| MacroTranscriber::capture(right, source))
        })
        .collect()
}

fn transcriber_source_range(
    output_start: usize,
    output_end: usize,
    prefix_len: usize,
    chunks: &[TranscribedSourceChunk],
) -> Option<(usize, usize)> {
    let output_start = output_start.checked_sub(prefix_len)?;
    let output_end = output_end.checked_sub(prefix_len)?;
    chunks.iter().find_map(|chunk| {
        (chunk.source == MacroTranscribedSource::Invocation
            && output_start >= chunk.output_start
            && output_end <= chunk.output_end)
            .then(|| {
                (
                    chunk.input_start + output_start - chunk.output_start,
                    chunk.input_start + output_end - chunk.output_start,
                )
            })
    })
}

fn transcriber_source_span(
    expanded_start: usize,
    expanded_end: usize,
    prefix_len: usize,
    expanded: &str,
    chunks: &[TranscribedSourceChunk],
) -> Option<(MacroTranscribedSource, usize, usize)> {
    let start = expanded_start.checked_sub(prefix_len)?;
    let end = expanded_end.checked_sub(prefix_len)?;
    if start >= end {
        return None;
    }
    let mut cursor = start;
    let mut source_start = None;
    let mut source_end = None;
    let mut source = None;
    for chunk in chunks
        .iter()
        .filter(|chunk| chunk.output_start < end && start < chunk.output_end)
    {
        let output_start = start.max(chunk.output_start);
        let output_end = end.min(chunk.output_end);
        if output_start > cursor
            && !expanded
                .get(prefix_len + cursor..prefix_len + output_start)?
                .trim()
                .is_empty()
        {
            return None;
        }
        let input_start = chunk.input_start + output_start - chunk.output_start;
        let input_end = chunk.input_start + output_end - chunk.output_start;
        if source.is_some_and(|previous| previous != chunk.source)
            || source_end.is_some_and(|previous_end| input_start < previous_end)
        {
            return None;
        }
        source = Some(chunk.source);
        source_start.get_or_insert(input_start);
        source_end = Some(input_end);
        cursor = output_end;
    }
    if cursor < end
        && !expanded
            .get(prefix_len + cursor..prefix_len + end)?
            .trim()
            .is_empty()
    {
        return None;
    }
    Some((source?, source_start?, source_end?))
}

fn transcriber_binding<'a>(
    name: &str,
    path: &[usize],
    bindings: &'a [MacroBinding],
) -> Option<&'a MacroBinding> {
    let mut selected = None;
    let mut selected_depth = None;
    for binding in bindings
        .iter()
        .filter(|binding| binding.name == name && path.starts_with(&binding.repetition_path))
    {
        let depth = binding.repetition_path.len();
        match selected_depth {
            Some(selected_depth) if depth < selected_depth => {}
            Some(selected_depth) if depth == selected_depth => return None,
            _ => {
                selected = Some(binding);
                selected_depth = Some(depth);
            }
        }
    }
    selected
}

fn transcriber_repeat_indices(
    names: &[String],
    path: &[usize],
    bindings: &[MacroBinding],
) -> Option<Vec<usize>> {
    let mut indices = Vec::new();
    for binding in bindings.iter().filter(|binding| {
        names.contains(&binding.name)
            && binding.repetition_path.starts_with(path)
            && binding.repetition_path.len() > path.len()
    }) {
        indices.push(binding.repetition_path[path.len()]);
    }
    indices.sort_unstable();
    indices.dedup();
    if indices
        .iter()
        .enumerate()
        .any(|(expected, &actual)| expected != actual)
    {
        return None;
    }
    Some(indices)
}

fn match_separator(
    separator: &str,
    input: &mut TokenCursor<'_>,
    keep_going: &dyn Fn() -> bool,
) -> Result<bool, MacroMatchError> {
    let wanted = separator.trim();
    if wanted.is_empty() {
        return Ok(true);
    }
    let saved = input.index;
    let mut acc = String::new();
    while let Some(token) = input.current() {
        if !keep_going() {
            return Err(MacroMatchError::Interrupted);
        }
        acc.push_str(token.text().trim());
        input.advance();
        if acc == wanted {
            return Ok(true);
        }
        if !wanted.starts_with(&acc) {
            break;
        }
    }
    input.index = saved;
    Ok(false)
}

fn identifier_like(node: MacroInputNode<'_>) -> bool {
    crate::syntax::rust_token_is_identifier(node.kind(), node.text().trim())
}

fn identifier_kind_like(kind: &str) -> bool {
    crate::syntax::rust_identifier_kind_like(kind)
        || matches!(kind, "type_identifier" | "primitive_type" | "_")
}

pub(crate) fn macro_children_from_parents(
    child_count: usize,
    parent_at: impl FnMut(usize) -> Result<Option<usize>, MacroMatchError>,
) -> Result<Vec<Vec<usize>>, MacroMatchError> {
    match macro_children_from_parents_with_admission(child_count, parent_at, &mut None) {
        Ok(children) => Ok(children),
        Err(MacroCaptureStop::Work(error)) => Err(error),
        Err(MacroCaptureStop::Memory(_)) => {
            unreachable!("unbounded macro tree has no memory admission")
        }
    }
}

fn macro_children_from_parents_with_admission(
    child_count: usize,
    mut parent_at: impl FnMut(usize) -> Result<Option<usize>, MacroMatchError>,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<Vec<Vec<usize>>, MacroCaptureStop> {
    assert!(child_count > 0, "a macro tree has one root node");
    let mut children = Vec::new();
    reserve_capture_vec(&mut children, child_count, admission)?;
    children.resize_with(child_count, Vec::new);
    for child in 0..child_count {
        if let Some(parent) = parent_at(child).map_err(MacroCaptureStop::Work)? {
            assert!(parent < child, "macro parent precedes its children");
            reserve_capture_vec(&mut children[parent], 1, admission)?;
            children[parent].push(child);
        } else {
            assert_eq!(child, 0, "a macro tree has one root node");
        }
    }
    Ok(children)
}

pub(crate) fn macro_delimiter(
    node: Node<'_>,
) -> Option<brokk_bifrost_core::analyzer::rust_facts::RustMacroDelimiter> {
    rust_macro_delimiter_from_opening(node.child(0)?.kind())
}

fn rust_macro_delimiter_from_opening(
    opening: &str,
) -> Option<brokk_bifrost_core::analyzer::rust_facts::RustMacroDelimiter> {
    use brokk_bifrost_core::analyzer::rust_facts::RustMacroDelimiter;
    match opening {
        "(" => Some(RustMacroDelimiter::Parenthesis),
        "[" => Some(RustMacroDelimiter::Bracket),
        "{" => Some(RustMacroDelimiter::Brace),
        _ => None,
    }
}

pub(crate) fn interior_tokens(node: Node<'_>) -> (Vec<Node<'_>>, usize) {
    interior_tokens_while(node, &|| true).expect("uninterruptible source capture")
}

fn interior_tokens_while<'tree>(
    node: Node<'tree>,
    keep_going: &dyn Fn() -> bool,
) -> Result<(Vec<Node<'tree>>, usize), MacroMatchError> {
    let mut cursor = node.walk();
    let mut children = Vec::new();
    for child in node.children(&mut cursor) {
        if !keep_going() {
            return Err(MacroMatchError::Interrupted);
        }
        children.push(child);
    }
    if children.len() < 2 {
        return Ok((Vec::new(), node.end_byte()));
    }
    let close = children[children.len() - 1];
    children.pop();
    children.remove(0);
    Ok((children, close.start_byte()))
}

/// Capture token structure while the source producer owns the syntax tree.
/// The matcher uses this same representation for live and persisted inputs.
pub fn capture_macro_input(
    arguments: Node<'_>,
    source: &str,
    keep_going: &dyn Fn() -> bool,
) -> Result<brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree, MacroMatchError> {
    capture_macro_input_with(arguments, source, keep_going, |_| ()).map(|(tree, _)| tree)
}

pub(crate) fn capture_macro_input_with<T>(
    arguments: Node<'_>,
    source: &str,
    keep_going: &dyn Fn() -> bool,
    capture: impl FnMut(Node<'_>) -> T,
) -> Result<
    (
        brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree,
        Vec<T>,
    ),
    MacroMatchError,
> {
    match capture_macro_input_with_admission(arguments, source, keep_going, capture, &mut None) {
        Ok(result) => Ok(result),
        Err(MacroCaptureStop::Work(error)) => Err(error),
        Err(MacroCaptureStop::Memory(_)) => {
            unreachable!("unbounded capture has no memory admission")
        }
    }
}

enum MacroCaptureStop {
    Work(MacroMatchError),
    Memory(brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded),
}

fn reserve_capture_vec<T>(
    vec: &mut Vec<T>,
    additional: usize,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<(), MacroCaptureStop> {
    if let Some(admission) = admission.as_deref_mut() {
        brokk_bifrost_core::analyzer::structural::spec::forest_vec_reserve(
            vec, additional, admission,
        )
        .map_err(MacroCaptureStop::Memory)
    } else {
        vec.reserve(additional);
        Ok(())
    }
}

fn reserve_capture_bytes(
    bytes: usize,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<(), MacroCaptureStop> {
    if let Some(admission) = admission.as_deref_mut() {
        let bytes = brokk_bifrost_core::allocation_size::conservative_heap_bytes(bytes);
        if bytes == usize::MAX {
            return Err(MacroCaptureStop::Memory(fragment_allocation_overflow()));
        }
        admission.reserve(bytes).map_err(MacroCaptureStop::Memory)?;
    }
    Ok(())
}

fn capture_macro_input_with_admission<T>(
    arguments: Node<'_>,
    source: &str,
    keep_going: &dyn Fn() -> bool,
    mut capture: impl FnMut(Node<'_>) -> T,
    admission: &mut Option<
        &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
    >,
) -> Result<
    (
        brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree,
        Vec<T>,
    ),
    MacroCaptureStop,
> {
    use brokk_bifrost_core::analyzer::rust_facts::{RustMacroInputToken, RustMacroTokenTree};
    let mut tokens = Vec::new();
    let mut captured = Vec::new();
    let mut pending = Vec::new();
    reserve_capture_vec(&mut pending, 1, admission)?;
    pending.push((arguments, None));
    while let Some((node, parent)) = pending.pop() {
        if !keep_going() {
            return Err(MacroCaptureStop::Work(MacroMatchError::Interrupted));
        }
        let index = u32::try_from(tokens.len()).expect("macro token count exceeds u32");
        reserve_capture_vec(&mut captured, 1, admission)?;
        captured.push(capture(node));
        reserve_capture_vec(&mut tokens, 1, admission)?;
        reserve_capture_bytes(node.kind().len(), admission)?;
        tokens.push(RustMacroInputToken {
            parent,
            syntax_kind: node.kind().to_owned(),
            start_byte: node.start_byte(),
            end_byte: node.end_byte(),
        });
        let mut cursor = node.walk();
        reserve_capture_vec(&mut pending, node.child_count(), admission)?;
        let first = pending.len();
        pending.extend(node.children(&mut cursor).map(|child| (child, Some(index))));
        pending[first..].reverse();
    }
    if let Some(admission) = admission.as_deref_mut() {
        let bytes = brokk_bifrost_core::analyzer::structural::spec::forest_vec_bytes::<(
            Node<'_>,
            Option<u32>,
        )>(pending.capacity())
        .expect("admitted pending capacity fits");
        drop(pending);
        admission.release(bytes);
    }
    reserve_capture_bytes(rust_node_text(arguments, source).len(), admission)?;
    Ok((
        RustMacroTokenTree {
            start_byte: arguments.start_byte(),
            source: rust_node_text(arguments, source).to_owned(),
            tokens,
        },
        captured,
    ))
}

struct MacroInputTree<'a> {
    source: &'a brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree,
    children: Vec<Vec<usize>>,
}

impl<'a> MacroInputTree<'a> {
    fn new(
        source: &'a brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<Self, MacroMatchError> {
        match Self::new_with_admission(source, keep_going, &mut None) {
            Ok(tree) => Ok(tree),
            Err(MacroCaptureStop::Work(error)) => Err(error),
            Err(MacroCaptureStop::Memory(_)) => {
                unreachable!("unbounded macro tree has no memory admission")
            }
        }
    }

    fn new_with_admission(
        source: &'a brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree,
        keep_going: &dyn Fn() -> bool,
        admission: &mut Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
        >,
    ) -> Result<Self, MacroCaptureStop> {
        let children = macro_children_from_parents_with_admission(
            source.tokens.len(),
            |index| {
                if !keep_going() {
                    return Err(MacroMatchError::Interrupted);
                }
                let token = &source.tokens[index];
                assert!(
                    source.start_byte <= token.start_byte
                        && token.start_byte <= token.end_byte
                        && token.end_byte <= source.start_byte + source.source.len()
                );
                if let Some(parent) = token.parent {
                    let parent = parent as usize;
                    assert!(parent < index, "macro input parent precedes its children");
                    let bounds = &source.tokens[parent];
                    assert!(
                        bounds.start_byte <= token.start_byte && token.end_byte <= bounds.end_byte
                    );
                    Ok(Some(parent))
                } else {
                    assert_eq!(index, 0, "macro input has one root");
                    Ok(None)
                }
            },
            admission,
        )?;
        Ok(Self { source, children })
    }
    fn root(&self) -> MacroInputNode<'_> {
        MacroInputNode {
            tree: self,
            index: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct MacroInputNode<'a> {
    tree: &'a MacroInputTree<'a>,
    index: usize,
}

impl<'a> MacroInputNode<'a> {
    fn kind(self) -> &'a str {
        &self.tree.source.tokens[self.index].syntax_kind
    }
    fn start_byte(self) -> usize {
        self.tree.source.tokens[self.index].start_byte
    }
    fn end_byte(self) -> usize {
        self.tree.source.tokens[self.index].end_byte
    }
    fn text(self) -> &'a str {
        self.tree
            .source
            .token_text(&self.tree.source.tokens[self.index])
    }
    fn is_ordinary_comment(self) -> bool {
        matches!(self.kind(), "line_comment" | "block_comment") && !self.is_doc_comment()
    }
    fn is_outer_doc_comment(self) -> bool {
        let text = self.text().trim_start();
        match self.kind() {
            "line_comment" => text.starts_with("///") && !text.starts_with("////"),
            "block_comment" => text.starts_with("/**") && !text.starts_with("/***"),
            _ => false,
        }
    }
    fn is_inner_doc_comment(self) -> bool {
        let text = self.text().trim_start();
        match self.kind() {
            "line_comment" => text.starts_with("//!"),
            "block_comment" => text.starts_with("/*!"),
            _ => false,
        }
    }
    fn is_doc_comment(self) -> bool {
        self.is_outer_doc_comment() || self.is_inner_doc_comment()
    }
    fn child(self, index: usize) -> Option<Self> {
        self.tree.children[self.index]
            .get(index)
            .map(|&index| Self {
                tree: self.tree,
                index,
            })
    }
    fn delimiter(self) -> Option<brokk_bifrost_core::analyzer::rust_facts::RustMacroDelimiter> {
        rust_macro_delimiter_from_opening(self.child(0)?.kind())
    }
    fn has_balanced_delimiters(self) -> bool {
        let children = &self.tree.children[self.index];
        let Some((&first_index, rest)) = children.split_first() else {
            return false;
        };
        let Some(&last_index) = rest.last() else {
            return false;
        };
        let first = Self {
            tree: self.tree,
            index: first_index,
        };
        let last = Self {
            tree: self.tree,
            index: last_index,
        };
        let closes_with = match first.kind() {
            "(" => ")",
            "[" => "]",
            "{" => "}",
            _ => return false,
        };
        last.kind() == closes_with && last.end_byte() > last.start_byte()
    }
    fn interior(
        self,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<(Vec<Self>, usize), MacroMatchError> {
        match self.interior_with_admission(keep_going, &mut None) {
            Ok(tokens) => Ok(tokens),
            Err(MacroCaptureStop::Work(error)) => Err(error),
            Err(MacroCaptureStop::Memory(_)) => {
                unreachable!("unbounded macro tree has no memory admission")
            }
        }
    }

    fn interior_with_admission(
        self,
        keep_going: &dyn Fn() -> bool,
        admission: &mut Option<
            &mut dyn brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission,
        >,
    ) -> Result<(Vec<Self>, usize), MacroCaptureStop> {
        let children = &self.tree.children[self.index];
        if children.len() < 2 {
            return Ok((Vec::new(), self.end_byte()));
        }
        let close = self
            .child(children.len() - 1)
            .expect("macro delimiter child exists");
        let mut tokens = Vec::new();
        reserve_capture_vec(&mut tokens, children.len() - 2, admission)?;
        for &index in &children[1..children.len() - 1] {
            if !keep_going() {
                return Err(MacroCaptureStop::Work(MacroMatchError::Interrupted));
            }
            let token = Self {
                tree: self.tree,
                index,
            };
            if !token.is_ordinary_comment() {
                tokens.push(token);
            }
        }
        Ok((tokens, close.start_byte()))
    }
}

struct TokenCursor<'a> {
    tokens: Vec<MacroInputNode<'a>>,
    index: usize,
    end_byte: usize,
    source_start: usize,
}

impl<'a> TokenCursor<'a> {
    fn current(&self) -> Option<MacroInputNode<'a>> {
        self.tokens.get(self.index).copied()
    }

    fn remaining_start(&self) -> Option<usize> {
        self.current()
            .map(|node| node.start_byte())
            .or_else(|| (self.index == self.tokens.len()).then_some(self.end_byte))
    }

    fn advance(&mut self) {
        if self.index < self.tokens.len() {
            self.index += 1;
        }
    }

    fn advance_through(&mut self, end_byte: usize) -> bool {
        let start_index = self.index;
        while self.index < self.tokens.len() {
            let token = self.tokens[self.index];
            if token.end_byte() <= end_byte {
                self.index += 1;
                continue;
            }
            if token.start_byte() < end_byte {
                return false;
            }
            break;
        }
        self.index > start_index || end_byte == self.remaining_start().unwrap_or(self.end_byte)
    }
}

pub(crate) fn metavar_spelling(text: &str) -> String {
    text.trim().trim_start_matches('$').to_string()
}

fn leading_ws_len(text: &str) -> usize {
    text.len() - text.trim_start().len()
}

fn named_descendant<'a>(root: Node<'a>, kind: &str) -> Option<Node<'a>> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_descendant_of_kind_inclusive(root, kind)
}

use brokk_bifrost_core::analyzer::tree_walk::first_named_child_of_kind as named_child_of_kind;

fn first_source_item(root: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        // Retain the grammar's attribute wrapper: an item fragment owns its
        // outer attributes as well as the declaration they decorate.
        .find(|child| {
            crate::declarations::rust_is_indexable_item_kind(
                crate::syntax::unwrap_attributes(*child).kind(),
            )
        })
}

fn largest_clean_node_starting_at(root: Node<'_>, start: usize) -> Option<Node<'_>> {
    let mut best = None;
    brokk_bifrost_core::analyzer::tree_walk::walk_tree_preorder(root, true, |node| {
        if node.start_byte() == start
            && node.kind() != "ERROR"
            && node.kind() != "source_file"
            && !node.has_error()
        {
            let span = node.end_byte().saturating_sub(node.start_byte());
            if span > 0 && best.is_none_or(|(_, best_span)| span > best_span) {
                best = Some((node, span));
            }
        }
        brokk_bifrost_core::analyzer::tree_walk::WalkControl::Continue
    });
    best.map(|(node, _)| node)
}

fn ident_role_from_siblings(node: Node<'_>) -> MacroIdentRole {
    let previous = node.prev_sibling();
    if previous.is_some_and(|token| {
        matches!(
            token.kind(),
            "struct"
                | "enum"
                | "union"
                | "trait"
                | "type"
                | "fn"
                | "mod"
                | "const"
                | "static"
                | "let"
        )
    }) {
        return MacroIdentRole::Declaration;
    }
    if previous.is_some_and(|token| matches!(token.kind(), ":" | "->")) {
        return MacroIdentRole::Type;
    }
    MacroIdentRole::Value
}

fn ident_role_from_reparsed_transcriber(
    arm_right: Node<'_>,
    source: &str,
    metavar: &str,
) -> Option<MacroIdentRole> {
    let dummy = "DummyIdent";
    let mut rewritten = String::new();
    let mut saw_metavar = false;
    let (interior, _) = interior_tokens(arm_right);
    for child in interior {
        emit_transcriber_for_ident_role_reparse(
            child,
            source,
            metavar,
            dummy,
            &mut rewritten,
            &mut saw_metavar,
        );
    }
    if !saw_metavar {
        return Some(MacroIdentRole::Unused);
    }
    // `Self` in an impl transcriber may not produce a clean module-level
    // parse. Keep the ordinary parse first, then provide that item context
    // while still letting Tree-sitter determine the placeholder role.
    let wrapped = format!(
        "impl __BifrostMacroExpansion {{ fn __bifrost_macro_expansion() {{ {rewritten} }} }}"
    );
    let (parsed_source, tree) = parse_rust_tree_for_fragment(&rewritten)
        .filter(|tree| !tree.root_node().has_error())
        .map(|tree| (rewritten.as_str(), tree))
        .or_else(|| {
            parse_rust_tree_for_fragment(&wrapped)
                .filter(|tree| !tree.root_node().has_error())
                .map(|tree| (wrapped.as_str(), tree))
        })?;
    let mut roles = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "identifier" | "type_identifier")
            && parsed_source.get(node.byte_range()) == Some(dummy)
        {
            roles.push(parsed_dummy_ident_role(node));
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    if roles.is_empty() {
        return None;
    }
    Some(collapse_ident_roles(&roles))
}

#[cfg(test)]
fn emit_transcriber_for_reparse(
    node: Node<'_>,
    source: &str,
    metavar: &str,
    dummy: &str,
    out: &mut String,
    saw_metavar: &mut bool,
) {
    emit_transcriber_with_repetition(node, source, metavar, dummy, out, saw_metavar, |node| {
        interior_tokens(node).0
    });
}

fn emit_transcriber_for_ident_role_reparse(
    node: Node<'_>,
    source: &str,
    metavar: &str,
    dummy: &str,
    out: &mut String,
    saw_metavar: &mut bool,
) {
    emit_transcriber_with_repetition(
        node,
        source,
        metavar,
        dummy,
        out,
        saw_metavar,
        repetition_body_for_ident_role_reparse,
    );
}

fn repetition_body_for_ident_role_reparse(node: Node<'_>) -> Vec<Node<'_>> {
    let (interior, _) = interior_tokens(node);
    // The repetition delimiters group the transcriber body; they do not
    // belong to the expanded syntax used for identifier-role classification.
    // A comment, or a token that error recovery skipped, can stand between
    // either delimiter and the `$` or the operator.
    let open = interior.iter().position(|token| token.kind() == "(");
    let close = interior.iter().rposition(|token| token.kind() == ")");
    match (open, close) {
        (Some(open), Some(close)) if open < close => interior[open + 1..close].to_vec(),
        // Keep every token: the rewritten text then does not parse cleanly.
        _ => interior,
    }
}

fn emit_transcriber_with_repetition<'tree>(
    node: Node<'tree>,
    source: &str,
    metavar: &str,
    dummy: &str,
    out: &mut String,
    saw_metavar: &mut bool,
    mut repetition_body: impl FnMut(Node<'tree>) -> Vec<Node<'tree>>,
) {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if node.kind() == "token_repetition" {
            pending.extend(repetition_body(node).into_iter().rev());
            continue;
        }
        if node.kind() == "metavariable" {
            if metavar_spelling(rust_node_text(node, source)) == metavar {
                *saw_metavar = true;
                out.push_str(dummy);
                out.push(' ');
            } else {
                out.push_str("DummyOther ");
            }
            continue;
        }
        if node.child_count() == 0 {
            let text = rust_node_text(node, source).trim();
            if !text.is_empty() {
                out.push_str(text);
                out.push(' ');
            }
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        pending.extend(children.into_iter().rev());
    }
}

#[cfg(test)]
#[path = "macro_transcriber_tests.rs"]
mod transcriber_tests;

#[cfg(test)]
#[path = "macro_matcher_stack_tests.rs"]
mod stack_tests;

fn match_syntax_macro_rules(
    definition: Node<'_>,
    definition_source: &str,
    arguments: Node<'_>,
    invocation_source: &str,
) -> Result<MacroArmMatch, MacroMatchError> {
    let facts = capture_syntax_macro_definition(definition, definition_source);
    match_macro_rules(&facts, arguments, invocation_source, &|| true)
}

pub(crate) fn capture_syntax_macro_definition(
    definition: Node<'_>,
    definition_source: &str,
) -> brokk_bifrost_core::analyzer::rust_facts::RustMacroDefinitionSourceFact {
    use brokk_bifrost_core::analyzer::source_facts::{
        PrimarySourceFactCollector, SourceDeclarationId, SourceOccurrenceId,
        SourceOccurrenceProvenance, SourceOccurrenceSink,
    };
    struct Sink<'a>(PrimarySourceFactCollector<'a>);
    impl SourceOccurrenceSink for Sink<'_> {
        fn intern_node(&mut self, node: Node<'_>) -> SourceOccurrenceId {
            self.0.intern_node(node)
        }
        fn intern_subspan_bytes(
            &mut self,
            start: usize,
            end: usize,
            provenance: SourceOccurrenceProvenance,
        ) -> SourceOccurrenceId {
            self.0.intern_subspan_bytes(start, end, provenance)
        }
    }
    impl crate::item_sources::RustItemSourceSink for Sink<'_> {
        fn declare_node(&mut self, node: Node<'_>) -> SourceDeclarationId {
            crate::item_sources::declare_primary_node(&mut self.0, node)
        }
    }
    let mut sink = Sink(PrimarySourceFactCollector::new(definition_source));
    let context = sink.0.intern_node(
        definition
            .parent()
            .expect("macro definition has a containing context"),
    );
    crate::macro_source_capture::capture_macro_definition(
        definition,
        definition_source,
        &mut sink,
        context,
    )
}

fn parsed_dummy_ident_role(node: Node<'_>) -> MacroIdentRole {
    let Some(parent) = node.parent() else {
        return MacroIdentRole::Undetermined;
    };
    // Reparse turns `&$receiver` into a reference type with no parameter
    // pattern. It is a self receiver placeholder, not a type reference.
    if node.kind() == "type_identifier"
        && parent.kind() == "reference_type"
        && parent
            .child_by_field_name("type")
            .is_some_and(|ty| ty.id() == node.id())
        && parent
            .parent()
            .is_some_and(|parameters| parameters.kind() == "parameters")
    {
        return MacroIdentRole::Unused;
    }
    // A type_identifier can still be the receiver operand of a field
    // expression in macro output. Use the same structural role as source
    // lowering before falling back to the token kind.
    if crate::structural::rust_occurrence_role(node)
        == Some(
            brokk_bifrost_core::analyzer::structural::occurrences::OccurrenceRole::ValueReference,
        )
    {
        return MacroIdentRole::Value;
    }
    if parent
        .child_by_field_name("name")
        .is_some_and(|name| name.id() == node.id())
        && matches!(
            parent.kind(),
            "function_item"
                | "struct_item"
                | "enum_item"
                | "union_item"
                | "trait_item"
                | "type_item"
                | "mod_item"
                | "const_item"
                | "static_item"
                | "field_declaration"
                | "enum_variant"
                | "macro_definition"
                | "type_parameter"
                | "const_parameter"
        )
    {
        return MacroIdentRole::Declaration;
    }
    if node.kind() == "type_identifier"
        || matches!(
            parent.kind(),
            "generic_type"
                | "reference_type"
                | "pointer_type"
                | "bounded_type"
                | "abstract_type"
                | "dynamic_type"
                | "trait_bounds"
        )
    {
        return MacroIdentRole::Type;
    }
    if matches!(parent.kind(), "parameters" | "parameter")
        && parent
            .child_by_field_name("type")
            .is_some_and(|ty| node_within(ty, node))
    {
        return MacroIdentRole::Type;
    }
    if parent.kind() == "parameter"
        && parent
            .child_by_field_name("type")
            .is_some_and(|ty| node_within(ty, node))
    {
        return MacroIdentRole::Type;
    }
    if let Some(function) = find_ancestor(node, |parent| parent.kind() == "function_item")
        && function
            .child_by_field_name("return_type")
            .is_some_and(|ty| node_within(ty, node))
    {
        return MacroIdentRole::Type;
    }
    MacroIdentRole::Value
}

fn collapse_ident_roles(roles: &[MacroIdentRole]) -> MacroIdentRole {
    if roles.contains(&MacroIdentRole::Declaration) {
        return MacroIdentRole::Declaration;
    }
    let interesting: Vec<_> = roles
        .iter()
        .copied()
        .filter(|role| !matches!(role, MacroIdentRole::Unused | MacroIdentRole::Undetermined))
        .collect();
    if interesting.is_empty() {
        return if roles.contains(&MacroIdentRole::Undetermined) {
            MacroIdentRole::Undetermined
        } else {
            MacroIdentRole::Unused
        };
    }
    if interesting.iter().all(|role| *role == MacroIdentRole::Type) {
        return MacroIdentRole::Type;
    }
    if interesting
        .iter()
        .all(|role| *role == MacroIdentRole::Value)
    {
        return MacroIdentRole::Value;
    }
    if interesting
        .iter()
        .all(|role| *role == MacroIdentRole::Pattern)
    {
        return MacroIdentRole::Pattern;
    }
    MacroIdentRole::Mixed
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::resolution_facts::{
        ResolutionIdentifierRole, ResolutionNamespace,
    };
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#17822: nested macro fragments require native parse scratch before allocation")]
    fn dense_fragment_refuses_scratch_before_parse_and_releases_it() {
        use brokk_bifrost_core::analyzer::structural::spec::EmbeddedSyntaxAdmission;
        use brokk_bifrost_core::execution_memory_budget::{
            MemoryBudgetExceeded, MemoryBudgetScope,
        };
        struct Budget {
            live: usize,
            peak: usize,
            limit: usize,
        }
        impl EmbeddedSyntaxAdmission for Budget {
            fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
                if bytes > self.limit.saturating_sub(self.live) {
                    return Err(MemoryBudgetExceeded {
                        scope: MemoryBudgetScope::Request,
                        attempted_bytes: bytes,
                        live_bytes: self.live,
                        capacity_bytes: self.limit,
                    });
                }
                self.live += bytes;
                self.peak = self.peak.max(self.live);
                Ok(())
            }
            fn release(&mut self, bytes: usize) {
                self.live -= bytes;
            }
        }
        let fragment = format!("{}x{}", "(".repeat(256), ")".repeat(256));
        let wrapped = wrapped_fragment_len(MacroFragmentKind::Expr, fragment.len());
        let binding = MacroBinding {
            name: "x".into(),
            fragment: MacroFragmentKind::Expr,
            start_byte: 0,
            end_byte: fragment.len(),
            repetition_path: Vec::new(),
            ident_role: None,
        };
        let retained = rust_fragment_retained_bytes(wrapped);
        let scratch = rust_fragment_scratch_bytes(wrapped);
        let mut budget = Budget {
            live: 0,
            peak: 0,
            limit: retained + scratch - 1,
        };
        FRAGMENT_PARSED_BYTES.with(|v| v.set(0));
        assert!(
            parse_bound_fragment_at_admitted(
                &binding,
                &fragment,
                tree_sitter::Point::new(0, 0),
                &mut budget
            )
            .is_err()
        );
        assert_eq!(FRAGMENT_PARSED_BYTES.with(|v| v.get()), 0);
        assert_eq!(budget.live, 0);
        budget.limit = usize::MAX;
        let (tree, charge) = parse_bound_fragment_at_admitted(
            &binding,
            &fragment,
            tree_sitter::Point::new(0, 0),
            &mut budget,
        )
        .unwrap()
        .unwrap();
        assert!(!tree.root_node().has_error());
        assert!(tree.root_node().descendant_count() > 256);
        assert_eq!(charge, retained);
        assert_eq!(
            budget.live, retained,
            "scratch and wrapper were released while the tree remains live"
        );
        drop(tree);
        budget.release(charge);
        assert_eq!(budget.live, 0);
        assert!(budget.peak >= retained + scratch);
    }

    #[test]
    #[hardwon("#17822: nested fragment scratch released live span and logging role allocations")]
    fn fragment_scratch_preserves_returned_vector_charges() {
        use brokk_bifrost_core::analyzer::structural::spec::{
            EmbeddedSyntaxAdmission, ForestAdmission, forest_vec_bytes,
        };
        use brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded;
        use std::cell::Cell;

        struct Budget<'a> {
            live: &'a Cell<usize>,
        }
        impl EmbeddedSyntaxAdmission for Budget<'_> {
            fn reserve(&mut self, bytes: usize) -> Result<(), MemoryBudgetExceeded> {
                self.live.set(self.live.get().checked_add(bytes).unwrap());
                Ok(())
            }
            fn release(&mut self, bytes: usize) {
                self.live.set(
                    self.live
                        .get()
                        .checked_sub(bytes)
                        .expect("parent admission underflow"),
                );
            }
        }
        let dense = format!("{}x{}", "(".repeat(32), ")".repeat(32));
        let list = std::iter::repeat_n(dense.as_str(), 24)
            .collect::<Vec<_>>()
            .join(", ");
        let keys = (0..24)
            .map(|i| format!("key{i} = x"))
            .collect::<Vec<_>>()
            .join(", ");
        for (source, kind) in [
            (format!("fn f() {{ vec![{list}]; }}"), 0),
            (
                format!("fn f() {{ matches!({dense}, Some(v) if v > 0); }}"),
                1,
            ),
            (format!("fn f() {{ info!({keys}; \"{{}}\", x); }}"), 2),
        ] {
            let syntax = parse(&source);
            let invocation = named_descendant(syntax.root_node(), "macro_invocation").unwrap();
            let arguments =
                crate::declarations::rust_macro_invocation_arguments(invocation).unwrap();
            let captured = capture_macro_input(arguments, &source, &|| true).unwrap();
            let tree = MacroInputTree::new(&captured, &|| true).unwrap();
            let (tokens, end_byte) = tree.root().interior(&|| true).unwrap();
            let mut input = TokenCursor {
                tokens,
                index: 0,
                end_byte,
                source_start: captured.start_byte,
            };
            let live = Cell::new(0);
            let mut budget = Budget { live: &live };
            budget.reserve(8192).unwrap(); // Unrelated parent charge must not be debited.
            {
                let mut parent = ForestAdmission::new(&mut budget);
                let mut parser = OperandParser {
                    admission: Some(&mut parent),
                    failure: None,
                    retained: 0,
                };
                let mut roles = Vec::new();
                if kind == 2 {
                    parser.reserve_scratch_vec(&mut roles, 1).unwrap();
                    roles.push(RustLogOperandRole::Format);
                }
                let spans = match kind {
                    0 => parse_comma_list_with(&mut input, &captured.source, &mut parser),
                    1 => parse_matches_operands(&mut input, &captured.source, &mut parser),
                    _ => parse_log_operand_spans(
                        &mut input,
                        &captured.source,
                        "info",
                        &mut roles,
                        &mut parser,
                    ),
                }
                .expect("production operand parse");
                assert!(!spans.is_empty());
                if kind == 2 {
                    assert!(roles.len() > 24);
                }
                let span_bytes = forest_vec_bytes::<(usize, usize)>(spans.capacity()).unwrap();
                let role_bytes = forest_vec_bytes::<RustLogOperandRole>(roles.capacity()).unwrap();
                assert_eq!(
                    live.get(),
                    8192 + span_bytes + role_bytes,
                    "live returned vectors for {source}"
                );
                parser.drop_scratch_vec(spans);
                parser.drop_scratch_vec(roles);
                assert_eq!(live.get(), 8192, "vectors released once for {source}");
            }
            assert_eq!(live.get(), 8192);
            budget.release(8192);
            assert_eq!(live.get(), 0);
        }
    }

    #[test]
    fn forward_cursor_walk_preserves_stack_order_and_subtree_boundary() {
        use brokk_bifrost_core::analyzer::tree_walk::{WalkControl, walk_tree_preorder};
        let tree = parse("fn f() { alpha(beta(), gamma()); } fn sibling() {}");
        let root = tree.root_node().named_child(0).unwrap();
        let mut expected = Vec::new();
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            expected.push(node.id());
            let mut cursor = node.walk();
            let children: Vec<_> = node.children(&mut cursor).collect();
            pending.extend(children.into_iter().rev());
        }
        let mut actual = Vec::new();
        walk_tree_preorder(root, true, |node| {
            actual.push(node.id());
            WalkControl::Continue
        });
        assert_eq!(actual, expected);
    }

    #[test]
    fn source_definition_debug_renders_a_workspace_relative_slash_path() {
        use brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId;

        let identity = StandardMacroIdentity::SourceDefinition {
            file: std::path::Path::new("loose").join("macros.rs"),
            source_oid: git2::Oid::zero(),
            declaration: SourceDeclarationId::new(0),
        };
        assert_eq!(
            format!("{identity:?}"),
            "SourceDefinition { file: \"loose/macros.rs\", declaration: SourceDeclarationId(0) }",
        );
    }

    #[test]
    #[hardwon("#10972: repeated embedded fragments must retain distinct source IDs and ordinals")]
    fn operand_primary_rows_ids_ordinals() {
        let temp = tempfile::tempdir().unwrap();
        let file = brokk_bifrost_core::analyzer::ProjectFile::new(
            temp.path().canonicalize().unwrap(),
            "src/lib.rs",
        );
        let source = r###"
            fn f(value: i32, count: usize) {
                take!(0xff, 1.5, true, 'x', b'x', "str", r#"raw"#, b"bytes", br#"raw"#, c"cstr", cr#"raw"#, -1);
                take!(|x,y| x+y, target::<A,B>(), nested!(value, count));
                take!(|x| x+1, |x| x+1);
                vec![value; count];
                matches!(value, Some(x) | Other(x) if x > 0);
                matches!(compute(), _);
                matches!(compute(), _ if predicate());
                log::info!(target: destination(), key:? = value, count; "{}", value);
                log::info!(type = compute(), "key":? = value, (grouped) = other(); "message");
                log::info!(key = |x: debug::Type| x, other = |a, x: debug<T, U>| x; "message");
            }
        "###;
        let tree = parse(source);
        let new = crate::declarations::parse_rust_file(&file, source, &tree);
        struct ReferenceReset;
        impl Drop for ReferenceReset {
            fn drop(&mut self) {
                REFERENCE_OPERANDS.with(|reference| reference.set(false));
            }
        }
        REFERENCE_OPERANDS.with(|reference| reference.set(true));
        let reset = ReferenceReset;
        let old = crate::declarations::parse_rust_file(&file, source, &tree);
        drop(reset);
        assert!(new.source_facts.is_some());
        assert_eq!(
            old.source_facts, new.source_facts,
            "source and structural rows, IDs and ordinals"
        );
        assert_eq!(old.rust_usage_facts, new.rust_usage_facts);
        assert_eq!(old.resolution_facts, new.resolution_facts);
        assert_eq!(old.source_declaration_units, new.source_declaration_units);
        assert_eq!(
            old.source_declaration_metadata,
            new.source_declaration_metadata
        );
        assert_eq!(old.top_level_declarations, new.top_level_declarations);
        assert_eq!(old.imports, new.imports);
        assert_eq!(old.ranges, new.ranges);
    }

    #[test]
    fn operand_finalization_polls_cancellation() {
        let source = "fn f() { take!(1, 2, 3); }";
        let tree = parse(source);
        let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
        let polls = std::cell::Cell::new(0usize);
        assert!(
            parse_macro_operands_while(invocation, source, &|| {
                let n = polls.get() + 1;
                polls.set(n);
                n < 3
            })
            .is_none()
        );
    }

    fn fragment_tree_snapshot(tree: &tree_sitter::Tree) -> Vec<String> {
        let mut result = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            result.push(format!(
                "{} {:?} {:?} {:?} {} {} {} {}",
                node.kind(),
                node.byte_range(),
                node.start_position(),
                node.end_position(),
                node.is_named(),
                node.is_missing(),
                node.is_error(),
                node.has_error()
            ));
            let mut cursor = node.walk();
            stack.extend(
                node.children(&mut cursor)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev(),
            );
        }
        result
    }

    fn operand_snapshot(operands: &Option<Vec<ParsedMacroOperand>>) -> Option<Vec<String>> {
        operands.as_ref().map(|operands| {
            operands
                .iter()
                .map(|operand| {
                    format!(
                        "{:?} {:?} {:?}",
                        operand.binding,
                        operand.role,
                        fragment_tree_snapshot(&operand.tree)
                    )
                })
                .collect()
        })
    }

    fn macro_differential_fixture_sources() -> Vec<String> {
        let mut sources = Vec::new();
        for body in [
            "",
            "1",
            "1,2,",
            "0xff, 23u8, 1_000",
            "1,,2",
            ",",
            "1;2",
            "1;2;",
            "left, right; flags, caps;",
            "|x,y| x+y; f::<A,B>(), [value; count]",
            "{let x=1;x}; [value;count], || {first();second()};",
            "1;;2",
            ";1",
            "1;,",
            "left,; right",
            "left,;",
            "left; middle,; right",
            "left; middle, right,",
            ";",
            ";;",
            "1 /* hi */,2",
            "-1,-2",
            "true,false",
            "\"\u{e9}\",r#\"raw\"#",
            "b'a',b\"abc\"",
            "1.0,2e3",
            "'a','b'",
            "c\"abc\",cr#\"raw\"#",
            "nested!(1,2),3",
            "|x,y| x+y, 1",
            "f::<A,B>(),1",
            "{let x=1;x},2",
            "#[cfg(a)] 1,2",
            "1,+",
            "1,(",
        ] {
            for name in ["vec", "qualified::list", "matches"] {
                sources.push(format!("fn f() {{\n {name}![{body}];\n}}"));
            }
        }
        for invocation in [
            "matches!(value, Some(x) | Other(x) if x > 0)",
            "matches!(value, Some(x), guard)",
            "matches!(compute(), _)",
            "matches!(compute(), _ if predicate())",
            "matches!(value, Some(x) => dangerous(), None)",
            "matches!(value, _ => dangerous(), _ if predicate())",
            "matches!(value, #[attribute] _)",
            "matches!(value, _ if match value { _ => true })",
            "assert!(matches!(compute(), _))",
            "assert!(matches!(compute(), _ if predicate()))",
            "matches!(value, Some(x) if pred::<A,B>(x),)",
            "matches!(value, Some(x) if |x,y| x+y)",
            "info!(value; count;)",
            "info!(value(); count)",
            "log::info!(target: destination(), key:? = value, count; \"{}\", f::<A,B>())",
            "log::info!(key = |x:debug,y| x+y; \"{}\", value)",
            "log::info!(key = |x: debug::Type| x; \"message\")",
            "log::info!(key = |x: debug<T, U>| x; \"message\")",
            "log::info!(key:? = |x:debug,y| x+y; \"{}\", value)",
            "log::info!(type = compute(); \"message\")",
            "log::info!(type:? = compute(), \"key\":display = other(); \"message\")",
            "log::info!((grouped) = compute(); \"message\")",
            "log::info!(;:? = compute(); \"message\")",
            "log::info!(key = value,; \"message\")",
            "log::info!(\"key\"; \"message\")",
            "log::info!(key:unknown = value; \"message\")",
            "log::info!(key = ; \"message\")",
            "log::info!(logger: logger, \"message\")",
        ] {
            sources.push(format!("fn f() {{ {invocation}; }}"));
        }
        sources
    }

    // This explicitly invoked development census is intentionally excluded from
    // routine tests: its input is the current repository, including malformed
    // fixtures, rather than a versioned expected output.
    #[test]
    #[ignore = "repository-wide development differential for #12363"]
    fn macro_operand_corpus_differential() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let mut pending = vec![root.join("crates"), root.join("tests/fixtures")];
        let mut files = Vec::new();
        while let Some(path) = pending.pop() {
            if path.is_dir() {
                for entry in std::fs::read_dir(&path).unwrap() {
                    let entry = entry.unwrap();
                    if entry.file_type().unwrap().is_symlink() {
                        continue;
                    }
                    if entry.file_name() == "target" || entry.file_name() == ".git" {
                        continue;
                    }
                    pending.push(entry.path());
                }
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
        files.sort();
        let mut counts = [0usize; 5];
        let mut report = String::new();
        let mut inputs = files
            .iter()
            .map(|path| (path.clone(), std::fs::read_to_string(path).unwrap()))
            .collect::<Vec<_>>();
        inputs.extend(
            macro_differential_fixture_sources()
                .into_iter()
                .enumerate()
                .map(|(index, source)| {
                    (root.join(format!("synthetic-recovery/{index}.rs")), source)
                }),
        );
        for (path, source) in inputs {
            let mut trees = vec![parse(&source)];
            let mut seen = brokk_bifrost_core::hash::HashSet::default();
            while let Some(tree) = trees.pop() {
                let mut pending = vec![tree.root_node()];
                while let Some(node) = pending.pop() {
                    if node.kind() == "macro_invocation"
                        && seen.insert((node.start_byte(), node.end_byte()))
                    {
                        let old = parse_macro_operands_reference(node, &source);
                        let new = parse_macro_operands(node, &source);
                        let class = match (&old, &new) {
                            (None, None) => 0,
                            (Some(_), Some(_))
                                if operand_snapshot(&old) == operand_snapshot(&new) =>
                            {
                                1
                            }
                            (Some(_), Some(_)) => 2,
                            (Some(_), None) => 3,
                            (None, Some(_)) => 4,
                        };
                        counts[class] += 1;
                        // Also discover invocations hidden inside opaque token
                        // trees, through whichever operand path can expose them.
                        for operand in new.as_ref().or(old.as_ref()).into_iter().flatten() {
                            trees.push(operand.tree.clone());
                        }
                        if class >= 2 {
                            report.push_str(&format!(
                                "class={class} {}:{}:{} {:?}\nold={:?}\nnew={:?}\n",
                                path.strip_prefix(root).unwrap().display(),
                                node.start_position().row + 1,
                                node.start_position().column + 1,
                                &source[node.byte_range()],
                                operand_snapshot(&old),
                                operand_snapshot(&new)
                            ));
                        }
                    }
                    let mut cursor = node.walk();
                    pending.extend(node.named_children(&mut cursor));
                }
            }
        }
        let output = std::env::var_os("MACRO_DIFFERENTIAL_REPORT")
            .expect("set MACRO_DIFFERENTIAL_REPORT to an evidence path");
        std::fs::write(
            output,
            format!(
                "files={} counts [both-none,equal,differ,lost,gained]={counts:?}\n{report}",
                files.len()
            ),
        )
        .unwrap();
        eprintln!("files={} counts={counts:?}", files.len());
        assert_eq!(counts[2], 0, "both successful paths must agree");
    }

    #[test]
    #[hardwon("#12363: list discovery must preserve recovered operand fragment contracts")]
    fn literal_list_recovery_equivalence() {
        for body in [
            "",
            "1",
            "1,2,",
            "0xff, 23u8, 1_000",
            "1,,2",
            ",",
            "1;2",
            "1 /* hi */,2",
            "-1,-2",
            "true,false",
            "\"\u{e9}\",r#\"raw\"#",
            "b'a',b\"abc\"",
            "1.0,2e3",
            "'a','b'",
            "c\"abc\",c\"def\"",
            "nested!(1,2),3",
            "|x,y| x+y, 1",
            "f::<A,B>(),1",
            "{let x=1;x},2",
            "#[cfg(a)] 1,2",
            "1,+",
            "1,(",
        ] {
            for name in ["vec", "qualified::list", "matches"] {
                let source = format!("fn f() {{\n    {name}![{body}];\n}}");
                let tree = parse(&source);
                let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
                let old = parse_macro_operands_reference(invocation, &source);
                let new = parse_macro_operands(invocation, &source);
                // Recovery may fail closed under the new list context. When
                // both succeed, all tree fields and operand metadata agree.
                if old.is_some() && new.is_some() {
                    assert_eq!(operand_snapshot(&old), operand_snapshot(&new), "{source}");
                }
                if name != "matches"
                    && [
                        "1",
                        "1,2,",
                        "0xff, 23u8, 1_000",
                        "-1,-2",
                        "true,false",
                        "\"\u{e9}\",r#\"raw\"#",
                        "b'a',b\"abc\"",
                        "1.0,2e3",
                        "'a','b'",
                        "c\"abc\",c\"def\"",
                    ]
                    .contains(&body)
                {
                    assert!(new.is_some(), "{source}");
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#11221+#10972: operand discovery must preserve public fragment trees and coordinates"
    )]
    fn bound_fragment_tree_contract() {
        for text in [
            "0xff",
            "-1",
            "foo",
            "\"\u{e9}\"",
            "true",
            "1.0",
            "'x'",
            "b'x'",
            "b\"x\"",
            "r#\"x\"#",
            "c\"x\"",
            "f::<A,B>()",
            "|x,y| x+y",
            "{1}",
            "",
            "(",
            ",",
            "1 +",
        ] {
            for fragment in [
                MacroFragmentKind::Expr,
                MacroFragmentKind::Pat,
                MacroFragmentKind::Stmt,
            ] {
                let source = format!("// \u{e9}\n  {text}\n");
                let prefix = "// \u{e9}\n  ";
                let binding = MacroBinding {
                    name: String::new(),
                    fragment,
                    start_byte: prefix.len(),
                    end_byte: prefix.len() + text.len(),
                    repetition_path: vec![],
                    ident_role: None,
                };
                let expected = parse_bound_fragment_at_reference(
                    &binding,
                    &source,
                    tree_sitter::Point::new(1, 2),
                );
                assert_eq!(
                    parse_bound_fragment(&binding, &source)
                        .as_ref()
                        .map(fragment_tree_snapshot),
                    expected.as_ref().map(fragment_tree_snapshot),
                    "{fragment:?}: {text}"
                );
            }
        }
    }

    fn parse(source: &str) -> tree_sitter::Tree {
        parse_rust_tree_for_fragment(source).expect("parse rust fixture")
    }

    fn definition_and_invocation<'a>(
        tree: &'a tree_sitter::Tree,
        _source: &str,
    ) -> (Node<'a>, Node<'a>) {
        let root = tree.root_node();
        let definition = named_descendant(root, "macro_definition").expect("macro definition");
        let invocation = named_descendant(root, "macro_invocation").expect("macro invocation");
        let arguments = crate::declarations::rust_macro_invocation_arguments(invocation)
            .expect("invocation arguments");
        (definition, arguments)
    }

    fn binding_text<'a>(source: &'a str, binding: &MacroBinding) -> &'a str {
        &source[binding.start_byte..binding.end_byte]
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12363: macro operand discovery reparsed the remaining suffix for each operand"
    )]
    fn macro_operand_parsed_bytes() {
        for n in [64, 128, 256] {
            let source = format!("fn f() {{ vec![{}, ]; }}", vec!["0xff"; n].join(", "));
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            FRAGMENT_PARSED_BYTES.with(|bytes| bytes.set(0));
            let operands = parse_macro_operands(invocation, &source).unwrap();
            let bytes = FRAGMENT_PARSED_BYTES.with(|bytes| bytes.get());
            assert_eq!(operands.len(), n);
            eprintln!("macro_operand_parsed_bytes n={n} bytes={bytes}");
            assert!(bytes <= 40 * n + 64, "n={n} bytes={bytes}");
        }
        for expression in [
            "-123",
            "1.25",
            "true",
            "'x'",
            "b'x'",
            "\"x\"",
            "r#\"raw\"#",
            "b\"x\"",
            "c\"x\"",
            "|x,y| x+y",
            "f::<A,B>()",
        ] {
            for n in [64, 128, 256] {
                let source = format!("fn f() {{ take![{}]; }}", vec![expression; n].join(", "));
                let tree = parse(&source);
                let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
                FRAGMENT_PARSED_BYTES.with(|bytes| bytes.set(0));
                assert_eq!(parse_macro_operands(invocation, &source).unwrap().len(), n);
                let bytes = FRAGMENT_PARSED_BYTES.with(|bytes| bytes.get());
                assert!(
                    bytes <= 2 * source.len() + 40 * n + 64,
                    "{expression} n={n} bytes={bytes}"
                );
                eprintln!(
                    "macro_operand_parsed_bytes expression={expression:?} n={n} bytes={bytes}"
                );
            }
        }
        for n in [64, 128, 256] {
            let body = (0..n)
                .map(|index| if index % 2 == 0 { "0xff, " } else { "0xff; " })
                .collect::<String>();
            let source = format!("fn f() {{ take![{body}]; }}");
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            FRAGMENT_PARSED_BYTES.with(|bytes| bytes.set(0));
            let new = parse_macro_operands(invocation, &source);
            let new_bytes = FRAGMENT_PARSED_BYTES.with(|bytes| bytes.get());
            assert_eq!(new.as_ref().unwrap().len(), n);
            assert!(new_bytes <= 60 * n + 64, "mixed n={n} bytes={new_bytes}");
            FRAGMENT_PARSED_BYTES.with(|bytes| bytes.set(0));
            let old = parse_macro_operands_reference(invocation, &source);
            let old_bytes = FRAGMENT_PARSED_BYTES.with(|bytes| bytes.get());
            assert_eq!(operand_snapshot(&old), operand_snapshot(&new));
            eprintln!("macro_operand_parsed_bytes mixed n={n} old={old_bytes} new={new_bytes}");
        }
        let source = "fn f() { vec![value; count]; }";
        let tree = parse(source);
        let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
        FRAGMENT_PARSED_BYTES.with(|bytes| bytes.set(0));
        assert_eq!(parse_macro_operands(invocation, source).unwrap().len(), 2);
        eprintln!(
            "macro_operand_parsed_bytes repeat bytes={}",
            FRAGMENT_PARSED_BYTES.with(|bytes| bytes.get())
        );
    }

    #[test]
    #[ignore = "finds real bug (#6861): expression fragment accepts a lone comma argument outside an opaque macro"]
    #[hardwon("#6861: the pinned Rust grammar accepts a lone comma in call arguments")]
    fn grammar_macro_expression_lone_comma_argument() {
        let direct = parse("fn f() { nested!().method(,); }");
        assert!(
            direct.root_node().has_error(),
            "the pinned grammar accepted a lone comma outside opaque macro input: {}",
            direct.root_node().to_sexp()
        );
        let source = "macro_rules! take { ($e:expr) => {}; } take!(nested!().method(,));";
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        assert_eq!(
            match_syntax_macro_rules(definition, source, arguments, source),
            Err(MacroMatchError::NoArmMatched)
        );
    }

    #[test]
    fn grammar_macro_expression_recovery_boundary() {
        for (expression, accepted) in [
            ("nested!(,)", true),
            ("nested!().method()", true),
            ("nested!(,).method()", true),
            ("nested!().method(, value)", false),
        ] {
            let source = format!("macro_rules! take {{ ($e:expr) => {{}}; }} take!({expression});");
            let tree = parse(&source);
            let (definition, arguments) = definition_and_invocation(&tree, &source);
            if !accepted {
                let (wrapped, prefix) = wrap_fragment(MacroFragmentKind::Expr, expression);
                let recovered = parse(&wrapped);
                let node = recovered
                    .root_node()
                    .descendant_for_byte_range(prefix, prefix + expression.len())
                    .unwrap();
                assert_ne!(node.kind(), "macro_invocation");
                assert!(node.has_error(), "{}", node.to_sexp());
            }
            let result = match_syntax_macro_rules(definition, &source, arguments, &source);
            if accepted {
                let matched = result.unwrap();
                assert_eq!(binding_text(&source, &matched.bindings[0]), expression);
            } else {
                assert_eq!(result, Err(MacroMatchError::NoArmMatched));
            }
        }
    }

    #[test]
    fn grammar_macro_identifier_role_positions() {
        for (body, role) in [
            ("fn generated(&$t) {}", MacroIdentRole::Unused),
            ("fn generated(_: &$t) {}", MacroIdentRole::Type),
            ("fn generated() -> $t { loop {} }", MacroIdentRole::Type),
            ("fn generated() { $t(); }", MacroIdentRole::Value),
        ] {
            let source = format!("macro_rules! take {{ ($t:ident) => {{ {body} }}; }}");
            let tree = parse(&source);
            let right = named_descendant(tree.root_node(), "macro_rule")
                .unwrap()
                .child_by_field_name("right")
                .unwrap();
            assert_eq!(
                ident_transcriber_role(right, &source, "t"),
                role,
                "{source}"
            );
            if body == "fn generated() -> $t { loop {} }" {
                let metavar = named_descendant(right, "metavariable").unwrap();
                assert_eq!(metavar.prev_sibling().unwrap().kind(), "->");
                assert_eq!(ident_role_from_siblings(metavar), MacroIdentRole::Type);
            }
        }
    }

    #[test]
    fn grammar_exported_macro_inventory() {
        let source = "mod hidden { #[macro_export] macro_rules! yes { () => {}; } macro_rules! no { () => {}; } } #[cfg(any())] mod disabled { #[macro_export] macro_rules! absent { () => {}; } }";
        let tree = parse(source);
        assert!(!tree.root_node().has_error());
        let exports = ExportedMacroDefinitions::from_root(tree.root_node(), source);
        assert_eq!(exports.definitions.len(), 1);
        let exported = exports.unique_named("yes", source).unwrap();
        assert_eq!(exported.kind(), "macro_definition");
        assert!(exports.unique_named("no", source).is_none());
        assert!(exports.unique_named("absent", source).is_none());
    }

    #[test]
    fn rooted_fragment_scopes_keep_physical_coverage_and_typed_cancellation() {
        let source = "#[macro_export] macro_rules! pick { () => {outer}; } fn run() { outer!({ macro_rules! pick { () => {inner}; } pick!(); }); }";
        let primary = parse(source);
        let root = primary.root_node();
        let outer = named_descendant(root, "macro_invocation").unwrap();
        let context = crate::declarations::rust_macro_invocation_arguments(outer).unwrap();
        let start = source.find("outer!({").unwrap() + "outer!(".len();
        let end = source.rfind("});").unwrap() + 1;
        let fragment = parse_bound_fragment(
            &MacroBinding {
                name: "e".into(),
                fragment: MacroFragmentKind::Expr,
                start_byte: start,
                end_byte: end,
                repetition_path: Vec::new(),
                ident_role: None,
            },
            source,
        )
        .unwrap();
        let invocation = named_descendant(fragment.root_node(), "macro_invocation").unwrap();
        let exports = ExportedMacroDefinitions::from_root(root, source);
        assert!(!exports.covers_root(fragment.root_node()));
        let mut polls = 0;
        let winner = local_macro_definition_with_roots(
            invocation,
            fragment.root_node(),
            source,
            Some(&exports),
            context,
            root,
            &mut || {
                polls += 1;
                Ok::<_, usize>(())
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(winner.into_raw().tree, fragment.root_node().into_raw().tree);
        assert!(rust_node_text(winner, source).contains("inner"));
        // Every check cutpoint must return the typed interruption, never a
        // partially accumulated outer winner or an absent-binding verdict.
        for stop in 0..polls {
            let mut checked = 0;
            assert_eq!(
                local_macro_definition_with_roots(
                    invocation,
                    fragment.root_node(),
                    source,
                    Some(&exports),
                    context,
                    root,
                    &mut || {
                        let index = checked;
                        checked += 1;
                        if index == stop { Err(stop) } else { Ok(()) }
                    }
                ),
                Err(stop)
            );
        }
    }

    #[test]
    fn grammar_macro_fragment_inherits_source_scope() {
        let source = "macro_rules! inner { ($t:ty) => {}; } fn run() { outer!(inner!(Item)); }";
        let tree = parse(source);
        let outer = named_descendant(tree.root_node(), "macro_invocation").unwrap();
        let arguments = crate::declarations::rust_macro_invocation_arguments(outer).unwrap();
        let start = source.find("inner!(Item)").unwrap();
        let binding = MacroBinding {
            name: "e".to_owned(),
            fragment: MacroFragmentKind::Expr,
            start_byte: start,
            end_byte: start + "inner!(Item)".len(),
            repetition_path: Vec::new(),
            ident_role: None,
        };
        let fragment = parse_bound_fragment(&binding, source).unwrap();
        let inner = named_descendant(fragment.root_node(), "macro_invocation").unwrap();
        let matched =
            match_local_macro_invocation_using_definitions(inner, source, None, arguments)
                .expect("lexical source scope supplies inner")
                .unwrap();
        assert_eq!(binding_text(source, &matched.bindings[0]), "Item");
    }

    #[test]
    fn grammar_transcriber_repetition_static_path_coordinates() {
        let source = "macro_rules! take { ($($t:ty),*) => {\n    $(\n        fn generated(_: $t) {\n            crate::target();\n        }\n    )*\n}; }";
        let tree = parse(source);
        let definition = named_descendant(tree.root_node(), "macro_definition").unwrap();
        let rule = named_descendant(definition, "macro_rule").unwrap();
        let right = rule.child_by_field_name("right").unwrap();
        let parsed = parse_macro_transcriber(right, source);
        // The static reparse tolerates surrounding recovery; selected clean
        // paths must still retain their original byte and point coordinates.
        let path = named_descendant(parsed.tree.root_node(), "scoped_identifier").unwrap();
        let start = source.find("crate::target").unwrap();
        assert_eq!(path.byte_range(), start..start + "crate::target".len());
        assert_eq!(path.start_position(), tree_sitter::Point::new(3, 12));
    }

    #[test]
    fn grammar_tt_replay_reference_spans() {
        let source = "macro_rules! take { ($($t:tt)*) => { fn generated() { $($t)* } }; } take!(target(); crate::other());";
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched = match_syntax_macro_rules(definition, source, arguments, source).unwrap();
        let transcriber = capture_macro_transcribers(definition, source)
            .remove(0)
            .unwrap();
        let output = transcriber.replayed_tt_output(
            &matched.bindings,
            source,
            MacroTranscriberParseContext::Item,
        );
        let target = source.rfind("target").unwrap();
        assert!(
            output
                .fragments
                .iter()
                .any(|fragment| fragment.start_byte == target
                    && fragment.end_byte == target + 6
                    && fragment.source == MacroTranscribedSource::Invocation
                    && fragment.reference_role == Some(MacroTranscribedReferenceRole::Call)),
            "{output:#?}"
        );
        assert!(
            output
                .fragments
                .iter()
                .any(|fragment| fragment.start_byte == target
                    && fragment.end_byte == target + "target()".len()
                    && fragment.syntax_kind == "call_expression"
                    && fragment.source == MacroTranscribedSource::Invocation),
            "{output:#?}"
        );
        let other = source.rfind("other").unwrap();
        assert!(
            output
                .paths
                .iter()
                .any(|path| path.segments.contains(&(other, other + 5))),
            "{output:#?}"
        );
    }

    #[test]
    fn grammar_macro_replay_substitution() {
        // Each expected expansion is authored independently from the macro
        // substitution rules. Compare grammar trees, so trivia is irrelevant.
        for (rule, input, expected) in [
            (
                "(#![$m:meta]) => { fn generated() {} }",
                "#![doc = \"text\"]",
                "fn generated() {}",
            ),
            (
                "(#[$m:meta]) => { fn generated() {} }",
                "#[doc = \"text\"]",
                "fn generated() {}",
            ),
            (
                "($v:vis $t:ty) => { $v fn generated(_: $t) {} }",
                "pub(crate) Item",
                "pub(crate) fn generated(_: Item) {}",
            ),
            (
                "($v:vis $t:ty) => { $v fn generated(_: $t) {} }",
                "Item",
                "fn generated(_: Item) {}",
            ),
            ("($($t:ty),*) => { $(fn generated(_: $t) {})* }", "", ""),
            (
                "($($t:ty),*) => { $(fn generated(_: $t) {})* }",
                "Item, Other",
                "fn generated(_: Item) {} fn generated(_: Other) {}",
            ),
            ("($($t:ty)?) => { $(fn generated(_: $t) {})? }", "", ""),
            (
                "($($t:ty)?) => { $(fn generated(_: $t) {})? }",
                "Item",
                "fn generated(_: Item) {}",
            ),
            (
                "($($t:ty),+) => { $(fn generated(_: $t) {})+ }",
                "Item, Other",
                "fn generated(_: Item) {} fn generated(_: Other) {}",
            ),
            (
                "($($t:tt)*) => { fn generated() { $($t)* } }",
                "target();",
                "fn generated() { target(); }",
            ),
            (
                "($t:ident) => { fn generated() -> $t { loop {} } }",
                "Item",
                "fn generated() -> Item { loop {} }",
            ),
            (
                "($t:ident) => { fn generated(&$t) {} }",
                "self",
                "fn generated(&self) {}",
            ),
        ] {
            let source = format!("macro_rules! take {{ {rule}; }} take!({input});");
            let tree = parse(&source);
            let (definition, arguments) = definition_and_invocation(&tree, &source);
            let matched =
                match_syntax_macro_rules(definition, &source, arguments, &source).unwrap();
            let transcriber = capture_macro_transcribers(definition, &source)
                .remove(0)
                .unwrap();
            let (expanded, _) = transcriber
                .replay(&matched.bindings, &source)
                .expect("valid substitution");
            let actual = parse(&expanded);
            assert!(!actual.root_node().has_error(), "{expanded}");
            assert_eq!(
                actual.root_node().to_sexp(),
                parse(expected).root_node().to_sexp(),
                "{source}"
            );
        }
    }

    #[test]
    fn grammar_macro_binding_coordinates_and_namespaces() {
        for (matcher, argument, fragment, evidence) in [
            (
                "$t:ty",
                "Item",
                MacroFragmentKind::Ty,
                MacroNamespaceEvidence::Type,
            ),
            (
                "$t:expr",
                "target()",
                MacroFragmentKind::Expr,
                MacroNamespaceEvidence::Value,
            ),
            (
                "$t:ident",
                "true",
                MacroFragmentKind::Ident,
                MacroNamespaceEvidence::Value,
            ),
        ] {
            let source = format!(
                "// non-ASCII: \u{e9}\nmacro_rules! take {{ ({matcher}) => {{ $t }}; }}\nfn f() {{\n    take!({argument});\n}} "
            );
            let tree = parse(&source);
            let (definition, arguments) = definition_and_invocation(&tree, &source);
            let matched =
                match_syntax_macro_rules(definition, &source, arguments, &source).unwrap();
            let binding = &matched.bindings[0];
            assert_eq!(binding.fragment, fragment);
            assert_eq!(binding_text(&source, binding), argument);
            if fragment != MacroFragmentKind::Ident {
                assert_eq!(
                    token_namespace_evidence(&matched, binding.start_byte, binding.end_byte),
                    Some(evidence)
                );
                let parsed = parse_bound_fragment(binding, &source).unwrap();
                let node = parsed
                    .root_node()
                    .descendant_for_byte_range(binding.start_byte, binding.end_byte)
                    .unwrap();
                assert_eq!(node.start_position(), tree_sitter::Point::new(3, 10));
                assert_eq!(node.byte_range(), binding.start_byte..binding.end_byte);
                let input = capture_macro_input(arguments, &source, &|| true).unwrap();
                let lowered = lower_selected_macro_input_with_sources(
                    &input,
                    &matched,
                    RustMacroItemContainer::Lexical,
                );
                let occurrences = lowered
                    .sources
                    .occurrences()
                    .iter()
                    .filter(|row| {
                        row.range.start_byte == binding.start_byte
                            && row.range.end_byte == binding.end_byte
                    })
                    .collect::<Vec<_>>();
                assert!(
                    !occurrences.is_empty(),
                    "selected fragment publishes its source span"
                );
                assert!(occurrences.iter().all(|row| row.provenance == brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceProvenance::Embedded), "{occurrences:?}");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#10930: unrelated logging-shaped macros lost their operands"
    )]
    fn unrelated_logging_names_keep_generic_operands() {
        for input in ["other::log!(value)", "info!(value; count;)"] {
            let source = format!("fn f() {{ {input}; }}");
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            let operands = parse_macro_operands(invocation, &source).unwrap();
            assert_eq!(
                operands.len(),
                if input.starts_with("other") { 1 } else { 2 }
            );
            assert_eq!(operands[0].node().kind(), "identifier");
            assert_eq!(
                &source[operands[0].binding.start_byte..operands[0].binding.end_byte],
                "value"
            );
            assert!(operands.iter().all(|operand| operand.role.is_none()));
        }
    }

    #[test]
    #[hardwon("#12363: logging token-tree keys were parsed as Rust expressions")]
    fn logging_token_tree_key_equivalence() {
        for key in [
            "type",
            "match",
            "true",
            "42",
            "\"key\"",
            "(grouped)",
            "[grouped, key]",
            "{grouped}",
            "+",
            ",",
            ";",
        ] {
            for modifier in ["", ":?", ":display"] {
                for value in [
                    "compute()",
                    "make() = rhs",
                    "make::<T> = rhs",
                    "(left) = rhs",
                    "|x,y| x+y",
                    "|x:debug,y| x+y",
                    "|x: debug::Type| x",
                    "|x: debug<T, U>| x",
                    "|a, x: debug::Type| x",
                    "|a, x: debug<T, U>| x",
                    "|a, x: debug, y| x",
                ] {
                    let source =
                        format!("fn f() {{ log::info!({key}{modifier} = {value}; \"message\"); }}");
                    let tree = parse(&source);
                    let invocation =
                        named_descendant(tree.root_node(), "macro_invocation").unwrap();
                    let old = parse_macro_operands_reference(invocation, &source);
                    let new = parse_macro_operands(invocation, &source);
                    assert!(old.is_some(), "{source}");
                    assert_eq!(operand_snapshot(&old), operand_snapshot(&new), "{source}");
                }
            }
        }
    }

    #[test]
    #[hardwon("#12363: matches wildcard patterns are anonymous grammar children")]
    fn matches_pattern_operand_equivalence() {
        for pattern in [
            "_",
            "_ if predicate()",
            "_ if match value { _ => true }",
            "Some(_) | Other(_) if predicate()",
            "Some(x)",
            "true",
            "-1",
        ] {
            let source = format!("fn f() {{ matches!(compute(), {pattern}); }}");
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            let old = parse_macro_operands_reference(invocation, &source);
            let new = parse_macro_operands(invocation, &source);
            assert!(old.is_some(), "{source}");
            assert_eq!(operand_snapshot(&old), operand_snapshot(&new), "{source}");
        }
    }

    #[test]
    #[hardwon("#12363: synthetic matches arms must not hide supplied input")]
    fn matches_rejects_supplied_arms() {
        for pattern in [
            "Some(x) => dangerous(), None",
            "_ => dangerous(), _ if predicate()",
            "_ => dangerous(), _ => other(), _",
            "#[attribute] _",
        ] {
            let source = format!("fn f() {{ matches!(value, {pattern}); }}");
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            assert!(
                parse_macro_operands_reference(invocation, &source).is_none(),
                "{source}"
            );
            assert!(
                parse_macro_operands(invocation, &source).is_none(),
                "{source}"
            );
        }
    }

    #[test]
    #[hardwon("#12363: valid mixed-separator lists must preserve every expression")]
    fn mixed_separator_operand_equivalence() {
        for body in [
            "left, right; flags, caps",
            "left; middle, right;",
            "|x,y| x+y; f::<A,B>(), [value; count]",
            "{let x=1;x}; [value;count], || {first();second()};",
            "value; count",
            "value; count;",
            "left; middle, right,",
        ] {
            let source = format!("fn f() {{ take!({body}); }}");
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            let old = parse_macro_operands_reference(invocation, &source);
            let new = parse_macro_operands(invocation, &source);
            assert!(old.is_some(), "{source}");
            assert_eq!(operand_snapshot(&old), operand_snapshot(&new), "{source}");
        }
        for body in [
            ",",
            ",,",
            ";",
            ";;",
            "1;;2",
            ";1",
            "1;,",
            "1;;",
            "left,; right",
            "left,;",
            "left; middle,; right",
        ] {
            let source = format!("fn f() {{ take!({body}); }}");
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            assert!(
                parse_macro_operands(invocation, &source).is_none(),
                "{source}"
            );
        }
    }

    #[test]
    fn logging_key_value_grammar_roles() {
        use RustLogOperandRole::*;
        for (input, expected) in [
            (
                r#"log::info!(key = compute(); "{}", value)"#,
                vec![
                    KeyValue {
                        capture: RustLogCapture::ToValue,
                    },
                    Format,
                    FormatArgument,
                ],
            ),
            (
                r#"log::info!(target: destination(), key = compute(); "{}", value)"#,
                vec![
                    Target,
                    KeyValue {
                        capture: RustLogCapture::ToValue,
                    },
                    Format,
                    FormatArgument,
                ],
            ),
            (
                r#"log::info!(key; "message")"#,
                vec![
                    KeyValue {
                        capture: RustLogCapture::ToValue,
                    },
                    Format,
                ],
            ),
            (
                r#"log::log!(level(), key = compute(); "message")"#,
                vec![
                    Level,
                    KeyValue {
                        capture: RustLogCapture::ToValue,
                    },
                    Format,
                ],
            ),
        ] {
            let source = format!("fn f() {{ {input}; }}");
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            let operands = parse_macro_operands(invocation, &source).unwrap();
            assert_eq!(
                operands
                    .iter()
                    .map(|operand| operand.role.unwrap())
                    .collect::<Vec<_>>(),
                expected
            );
            assert_eq!(
                operands[0].node().kind(),
                if input.contains("target:")
                    || input.contains("level()")
                    || input.contains("compute()")
                {
                    "call_expression"
                } else {
                    "identifier"
                }
            );
        }
    }

    #[test]
    fn logging_capture_tokens_are_native_value_fragments() {
        for (modifier, capture) in [
            ("?", RustLogCapture::Debug),
            ("debug", RustLogCapture::Debug),
            ("%", RustLogCapture::Display),
            ("display", RustLogCapture::Display),
            ("value", RustLogCapture::ToValue),
            ("err", RustLogCapture::Error),
            ("sval", RustLogCapture::Sval),
            ("serde", RustLogCapture::Serde),
        ] {
            let source =
                format!(r#"fn f() {{ log::info!(key:{modifier} = compute(); "message"); }}"#);
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            let operands = parse_macro_operands(invocation, &source).unwrap();
            assert_eq!(
                operands[0].role,
                Some(RustLogOperandRole::KeyValue { capture })
            );
            assert_eq!(operands[0].node().kind(), "call_expression");
        }
    }

    #[test]
    fn malformed_logging_key_value_lists_stay_opaque() {
        for input in [
            r#"log::info!(key = value,; "message")"#,
            r#"log::info!("key"; "message")"#,
            r#"log::info!(key:unknown = value; "message")"#,
            r#"log::info!(key = ; "message")"#,
            r#"log::info!(logger: logger, "message")"#,
        ] {
            let source = format!("fn f() {{ {input}; }}");
            let tree = parse(&source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            assert!(
                parse_macro_operands(invocation, &source).is_none(),
                "{input}"
            );
        }
    }

    #[test]
    fn logging_target_and_level_are_native_expression_fragments() {
        let source =
            "fn f() { log::log!(target: destination(), log::Level::Info, \"{}\", value); }";
        let tree = parse(source);
        let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
        let operands = parse_macro_operands(invocation, source).unwrap();
        assert_eq!(
            operands
                .iter()
                .map(|operand| operand.node().kind())
                .collect::<Vec<_>>(),
            [
                "call_expression",
                "scoped_identifier",
                "string_literal",
                "identifier"
            ]
        );
        assert_eq!(
            rust_node_text(operands[1].node(), source),
            "log::Level::Info"
        );
        for source in [
            "fn f() { log::info!(other: destination(), \"{}\", value); }",
            "fn f() { println!(target: destination(), \"{}\", value); }",
        ] {
            let tree = parse(source);
            let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
            assert!(parse_macro_operands(invocation, source).is_none());
        }
    }

    #[test]
    fn parsed_macro_operands_keep_multiline_source_points() {
        let source = "fn f() {\n    take!(\n        first,\n        second,\n    );\n}";
        let tree = parse(source);
        let invocation = named_descendant(tree.root_node(), "macro_invocation").unwrap();
        let operands = parse_macro_operands(invocation, source).unwrap();
        assert_eq!(operands.len(), 2);
        for (operand, (spelling, point)) in operands.iter().zip([
            ("first", tree_sitter::Point::new(2, 8)),
            ("second", tree_sitter::Point::new(3, 8)),
        ]) {
            let node = operand.node();
            assert_eq!(&source[node.start_byte()..node.end_byte()], spelling);
            assert_eq!(node.start_position(), point);
        }
    }

    #[test]
    fn grammar_macro_fragment_offsets() {
        use MacroFragmentKind::{Expr, Item, Pat, Ty};
        use MacroNamespaceEvidence::{Declaration, Type, Value};

        let source = "// \u{e9}\nty!(&Caf\u{e9});\nexpr!(<Caf\u{e9} as Trait>::make(nested!(value)));\npat!(Some(ref caf\u{e9}));\nitem!(struct Caf\u{e9};);\n";
        let tree = parse(source);
        assert!(!tree.root_node().has_error());
        // Fragment interior, original token, wrapped token, grammar parent and
        // field. These coordinates are literal UTF-8 byte counts, not outputs
        // from the wrapper or namespace classifier.
        for (fragment, interior, original, wrapped_span, kind, parent_kind, field, evidence) in [
            (
                Ty,
                10..16,
                11..16,
                22..27,
                "type_identifier",
                "reference_type",
                Some("type"),
                Type,
            ),
            (
                Expr,
                25..63,
                26..31,
                23..28,
                "type_identifier",
                "qualified_type",
                Some("type"),
                Type,
            ),
            (
                Expr,
                25..63,
                35..40,
                32..37,
                "type_identifier",
                "qualified_type",
                Some("alias"),
                Type,
            ),
            (
                Expr,
                25..63,
                43..47,
                40..44,
                "identifier",
                "scoped_identifier",
                Some("name"),
                Value,
            ),
            (
                Pat,
                71..86,
                80..85,
                27..32,
                "identifier",
                "ref_pattern",
                None,
                Value,
            ),
            (
                Item,
                95..108,
                102..107,
                7..12,
                "type_identifier",
                "struct_item",
                Some("name"),
                Declaration,
            ),
        ] {
            let token = tree
                .root_node()
                .descendant_for_byte_range(original.start, original.end)
                .unwrap();
            let invocation =
                enclosing_macro_invocation_for_argument(token).expect("argument invocation");
            let name = invocation.child_by_field_name("macro").unwrap();
            assert!(enclosing_macro_invocation_for_argument(name).is_none());
            let arguments =
                crate::declarations::rust_macro_invocation_arguments(invocation).unwrap();
            assert_eq!(arguments.child(0).unwrap().end_byte(), interior.start);
            assert_eq!(
                arguments
                    .child(arguments.child_count() - 1)
                    .unwrap()
                    .start_byte(),
                interior.end
            );
            let fragment_source = &source[interior.clone()];
            let (wrapped, prefix) = wrap_fragment(fragment, fragment_source);
            let parsed = parse(&wrapped);
            assert!(
                !parsed.root_node().has_error(),
                "{}",
                parsed.root_node().to_sexp()
            );
            let node = parsed
                .root_node()
                .descendant_for_byte_range(wrapped_span.start, wrapped_span.end)
                .unwrap();
            assert_eq!(node.kind(), kind);
            assert_eq!(node.byte_range(), wrapped_span);
            assert_eq!(node.parent().unwrap().kind(), parent_kind);
            if let Some(field) = field {
                assert_eq!(
                    node.parent().unwrap().child_by_field_name(field),
                    Some(node)
                );
            } else {
                assert_eq!(node.parent().unwrap().named_child(0), Some(node));
            }
            assert_eq!(&wrapped[wrapped_span.clone()], &source[original.clone()]);
            assert_eq!(wrapped_span.start - prefix + interior.start, original.start);
            assert_eq!(wrapped_span.end - prefix + interior.start, original.end);
            assert_eq!(
                classify_fragment_interior(
                    fragment,
                    fragment_source,
                    original.start - interior.start,
                    original.end - interior.start
                ),
                Some(evidence)
            );
            if fragment == Expr {
                // The inner invocation is syntax only after the outer argument
                // is reparsed. Its name is still excluded from its arguments.
                let nested = parsed
                    .root_node()
                    .descendant_for_byte_range(45, 51)
                    .unwrap();
                assert_eq!(nested.kind(), "identifier");
                assert_eq!(nested.utf8_text(wrapped.as_bytes()).unwrap(), "nested");
                assert!(enclosing_macro_invocation_for_argument(nested).is_none());
                let value = parsed
                    .root_node()
                    .descendant_for_byte_range(53, 58)
                    .unwrap();
                assert_eq!(
                    enclosing_macro_invocation_for_argument(value)
                        .unwrap()
                        .child_by_field_name("macro"),
                    Some(nested)
                );
            }
        }
    }

    #[test]
    #[hardwon(
        "c355a27ef45c: Repeated transcriber expansion retains definition-owned type-reference ranges for literal tokens."
    )]
    fn transcriber_replay_maps_repeated_literals_to_definition_source() {
        let source = r#"
macro_rules! gen_tuple {
    ($($M:ident),*) => {
        fn generated<$($M,)* EC>()
        where
            $(TestOutput<EC>: Adaptor<$M>,)*
        {}
    };
}

gen_tuple!(Metric);
"#;
        let tree = parse(source);
        let definition =
            named_descendant(tree.root_node(), "macro_definition").expect("macro definition");
        let invocation =
            named_descendant(tree.root_node(), "macro_invocation").expect("macro invocation");
        let arguments = crate::declarations::rust_macro_invocation_arguments(invocation)
            .expect("invocation arguments");
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("matching arm");
        let transcriber = capture_macro_transcribers(definition, source)
            .into_iter()
            .next()
            .flatten()
            .expect("captured transcriber");
        let output = transcriber.replayed_tt_output(
            &matched.bindings,
            source,
            MacroTranscriberParseContext::Item,
        );
        assert!(
            output.fragments.iter().any(|fragment| {
                fragment.source == MacroTranscribedSource::Definition
                    && fragment.syntax_kind == "type_identifier"
                    && fragment.reference_role == Some(MacroTranscribedReferenceRole::Type)
                    && source.get(fragment.start_byte..fragment.end_byte) == Some("TestOutput")
            }),
            "replayed where-clause literal must retain its definition range: {output:#?}"
        );
    }

    #[test]
    fn ty_fragment_binds_the_type_argument() {
        let source =
            "macro_rules! convert { ($t:ty) => { fn decode(_: $t) {} }; } convert!(Timestamp);";
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(matched.arm_index, 0);
        assert_eq!(matched.bindings.len(), 1);
        assert_eq!(matched.bindings[0].name, "t");
        assert_eq!(matched.bindings[0].fragment, MacroFragmentKind::Ty);
        assert_eq!(binding_text(source, &matched.bindings[0]), "Timestamp");
    }

    #[test]
    #[hardwon("6dc4d18752fb: tree-sitter recovery accepted a lifetime as a path fragment")]
    fn recovered_lifetime_uses_the_lifetime_arm_instead_of_the_path_arm() {
        let source = r#"//@ check-pass

macro_rules! foo {
    ($(: $p:path)? $(: $l:lifetime)? ) => { bar! {$(: $p)? $(: $l)? } };
}

macro_rules! bar {
    ($(: $p:path)? $(: $l:lifetime)? ) => {};
}

foo! {: 'a }

fn main() {}
"#;
        assert_eq!(source.len(), 206);
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match arm");

        assert!(matched.bindings.iter().any(|binding| {
            binding.name == "l"
                && binding.fragment == MacroFragmentKind::Lifetime
                && binding_text(source, binding) == "'a"
        }));
        assert!(!matched.bindings.iter().any(|binding| binding.name == "p"));
    }

    #[test]
    fn keyword_ident_capture_does_not_take_the_type_role() {
        // rustc_metadata's parameterized_over_tcx! and rust-analyzer's
        // quote.rs: an `ident` capture whose transcriber role is a type can
        // receive `crate` or `self`, which is not a type.
        let source = r#"macro_rules! parameterized_over_tcx {
    ($($( $fake_path:ident )::+ ),+ $(,)?) => {
        $( impl ParameterizedOverTcx for $( $fake_path )::+ <'static> {
            type Value<'tcx> = $( $fake_path )::+ <'tcx>;
        } )*
    }
}
parameterized_over_tcx! { crate::rmeta::DefPathHashMapRef, rustc_middle::ty::Ty }

macro_rules! impl_to_tokens {
    ($($ty:ty => $this:ident $im:block;)*) => {
        $( impl ToTokenTree for $ty { fn to_tokens($this, span: Span) { $im } } )*
    }
}
impl_to_tokens! { u32 => self { self.to_string() }; }
"#;
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match arm");
        let roles = matched
            .bindings
            .iter()
            .map(|binding| (binding_text(source, binding), binding.ident_role))
            .collect::<Vec<_>>();
        assert_eq!(roles[0], ("crate", Some(MacroIdentRole::Unused)));
        assert_eq!(roles[1], ("rmeta", Some(MacroIdentRole::Type)));

        crate::test_helpers::parse_rust_fixture(source);
    }

    #[test]
    #[hardwon("6dc4d18752fb: a valid path before trailing macro arguments must remain matched")]
    fn path_fragment_stops_before_issue_7911_trailing_arguments() {
        let source = r#"macro_rules! generate_test { ($type_:path, $slf:ident, $field:expr) => (
    impl Test for $type_ {
        fn get_immut(&$slf) -> &dyn FooBar { &$field as &dyn FooBar }
        fn get_mut(&mut $slf) -> &mut dyn FooBar { &mut $field as &mut dyn FooBar }
    }
)}
generate_test!(Foo, self, self.bar);
"#;
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match arm");

        let ty = matched
            .bindings
            .iter()
            .find(|binding| binding.name == "type_")
            .expect("path binding");
        assert_eq!(ty.fragment, MacroFragmentKind::Path);
        assert_eq!(binding_text(source, ty), "Foo");
        assert_eq!(
            matched
                .bindings
                .iter()
                .find(|binding| binding.name == "slf")
                .expect("self receiver binding")
                .ident_role,
            Some(MacroIdentRole::Unused)
        );
    }

    #[test]
    fn serde_conv_doc_binds_ty_not_the_closure_types() {
        let source = concat!(
            "macro_rules! serde_conv_doc { ($(#[$meta:meta])* $vis:vis $m:ident, $t:ty, $ser:expr, $de:expr) => {}; } ",
            "serde_conv_doc!(pub Convert, Timestamp, |value: &Timestamp| -> Result<u32, String> { Ok(0) }, ",
            "|value: u32| -> Result<Timestamp, String> { Ok(Timestamp { time: value }) });"
        );
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        let ty = matched
            .bindings
            .iter()
            .find(|binding| binding.name == "t")
            .expect("t binding");
        assert_eq!(ty.fragment, MacroFragmentKind::Ty);
        assert_eq!(binding_text(source, ty), "Timestamp");
        let ident = matched
            .bindings
            .iter()
            .find(|binding| binding.name == "m")
            .expect("m binding");
        assert_eq!(binding_text(source, ident), "Convert");
    }

    #[test]
    fn repeated_ident_tt_ident_binds_each_slot() {
        let source = concat!(
            "macro_rules! adapters { ($( $ty:ident, $ser:tt, $de:ident );* $(;)?) => { $( fn generated(value: $ty) -> $ty { value } )* }; } ",
            "adapters! { Timestamp, {}, decode; }"
        );
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        let ty = matched
            .bindings
            .iter()
            .find(|binding| binding.name == "ty")
            .expect("ty binding");
        assert_eq!(ty.fragment, MacroFragmentKind::Ident);
        assert_eq!(binding_text(source, ty), "Timestamp");
        let ser = matched
            .bindings
            .iter()
            .find(|binding| binding.name == "ser")
            .expect("ser binding");
        assert_eq!(binding_text(source, ser), "{}");
        let de = matched
            .bindings
            .iter()
            .find(|binding| binding.name == "de")
            .expect("de binding");
        assert_eq!(binding_text(source, de), "decode");
        let right = definition
            .named_children(&mut definition.walk())
            .find(|child| child.kind() == "macro_rule")
            .and_then(|rule| rule.child_by_field_name("right"))
            .expect("transcriber");
        assert_eq!(
            ident_transcriber_role(right, source, "ty"),
            MacroIdentRole::Type
        );
    }

    #[test]
    fn first_matching_arm_wins() {
        let source = concat!(
            "macro_rules! take { ($e:expr) => { $e }; ($t:ty) => { let _: $t; }; } ",
            "take!(Timestamp);"
        );
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(matched.arm_index, 0);
        assert_eq!(matched.bindings[0].fragment, MacroFragmentKind::Expr);
    }

    #[test]
    #[hardwon("#4482: expr macro calls followed by an optional comma failed to match")]
    fn expr_macro_call_and_optional_trailing_comma_match() {
        let source = r#"
macro_rules! cut_error { ($message:expr, $span:expr $(,)?) => {}; }
cut_error!(format!("only expected `{allowed}` digits for `0{base}` integers, found `{digit}`"), span,);
"#;
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(matched.bindings.len(), 2);
        assert_eq!(
            binding_text(source, &matched.bindings[0]),
            "format!(\"only expected `{allowed}` digits for `0{base}` integers, found `{digit}`\")"
        );
        assert_eq!(binding_text(source, &matched.bindings[1]), "span");

        let with_suffix = r#"
macro_rules! cut_error { ($message:expr, $span:expr $(,)?) => {}; }
cut_error!(format!("bad").to_owned(), span);
"#;
        let tree = parse(with_suffix);
        let (definition, arguments) = definition_and_invocation(&tree, with_suffix);
        let matched = match_syntax_macro_rules(definition, with_suffix, arguments, with_suffix)
            .expect("match full macro expression");
        assert_eq!(
            binding_text(with_suffix, &matched.bindings[0]),
            "format!(\"bad\").to_owned()"
        );

        let nonmatching = r#"
macro_rules! cut_error { ($message:expr, $span:expr $(,)?) => {}; }
cut_error!(format!("bad"),);
"#;
        let tree = parse(nonmatching);
        let (definition, arguments) = definition_and_invocation(&tree, nonmatching);
        assert_eq!(
            match_syntax_macro_rules(definition, nonmatching, arguments, nonmatching),
            Err(MacroMatchError::NoArmMatched)
        );
    }

    #[test]
    #[hardwon("#4482: expr fragments in semicolon-terminated repetitions failed to match")]
    fn expr_fragments_followed_by_fat_arrow_match_in_semicolon_repetitions() {
        let source = concat!(
            "macro_rules! ensure_spanned { ",
            "($($condition:expr, $span:expr => $msg:expr;)*) => {}; } ",
            "ensure_spanned!(c1, s1 => m1; c2, s2 => m2;);"
        );
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(
            matched
                .bindings
                .iter()
                .map(|binding| (binding.name.as_str(), binding_text(source, binding)))
                .collect::<Vec<_>>(),
            [
                ("condition", "c1"),
                ("span", "s1"),
                ("msg", "m1"),
                ("condition", "c2"),
                ("span", "s2"),
                ("msg", "m2"),
            ]
        );

        let nonmatching = concat!(
            "macro_rules! ensure_spanned { ",
            "($($condition:expr, $span:expr => $msg:expr;)*) => {}; } ",
            "ensure_spanned!(c1, s1 => m1 c2, s2 => m2;);"
        );
        let tree = parse(nonmatching);
        let (definition, arguments) = definition_and_invocation(&tree, nonmatching);
        assert_eq!(
            match_syntax_macro_rules(definition, nonmatching, arguments, nonmatching),
            Err(MacroMatchError::NoArmMatched)
        );
    }

    #[test]
    #[hardwon("#4482: ident fragments rejected the self keyword in an identifier position")]
    fn ident_fragment_matches_keyword_self() {
        let source = "macro_rules! m { ($name:ident) => {}; } m!(self);";
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(matched.bindings.len(), 1);
        assert_eq!(binding_text(source, &matched.bindings[0]), "self");

        let nonmatching = "macro_rules! m { ($name:ident) => {}; } m!(_);";
        let tree = parse(nonmatching);
        let (definition, arguments) = definition_and_invocation(&tree, nonmatching);
        assert_eq!(
            match_syntax_macro_rules(definition, nonmatching, arguments, nonmatching),
            Err(MacroMatchError::NoArmMatched)
        );
    }

    #[test]
    #[hardwon("#4482: meta fragments stopped before parenthesized meta arguments")]
    fn meta_fragments_include_nested_arguments_in_repetitions() {
        let source = concat!(
            "macro_rules! m { ",
            "($src:ty { $($(#[$cfg:meta])? $variant:ident => $value:literal),* $(,)? }) => {}; } ",
            "m!(Scheme { #[cfg(feature = \"services-a\")] A => \"a\", B => \"b\", });"
        );
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(
            matched
                .bindings
                .iter()
                .map(|binding| (binding.name.as_str(), binding_text(source, binding)))
                .collect::<Vec<_>>(),
            [
                ("src", "Scheme"),
                ("cfg", "cfg(feature = \"services-a\")"),
                ("variant", "A"),
                ("value", "\"a\""),
                ("variant", "B"),
                ("value", "\"b\""),
            ]
        );

        let nonmatching = concat!(
            "macro_rules! m { ",
            "($src:ty { $($(#[$cfg:meta])? $variant:ident => $value:literal),* $(,)? }) => {}; } ",
            "m!(Scheme { A => \"a\" B => \"b\" });"
        );
        let tree = parse(nonmatching);
        let (definition, arguments) = definition_and_invocation(&tree, nonmatching);
        assert_eq!(
            match_syntax_macro_rules(definition, nonmatching, arguments, nonmatching),
            Err(MacroMatchError::NoArmMatched)
        );
    }

    #[test]
    #[hardwon("#4482: meta fragments consumed a following fat-arrow arm separator")]
    fn meta_fragments_stop_before_fat_arrow() {
        let source = concat!(
            "macro_rules! select { ($cfg:meta => $($rest:tt)*) => {}; } ",
            "select! { not(any(Py_LIMITED_API, PyPy, GraalPy)) => { unsafe {} } }"
        );
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(matched.bindings[0].name, "cfg");
        assert_eq!(
            binding_text(source, &matched.bindings[0]),
            "not(any(Py_LIMITED_API, PyPy, GraalPy))"
        );
        assert_eq!(
            matched
                .bindings
                .iter()
                .filter(|binding| binding.name == "rest")
                .map(|binding| binding_text(source, binding))
                .collect::<Vec<_>>(),
            ["{ unsafe {} }"]
        );

        let name_value = concat!(
            "macro_rules! select { ($cfg:meta => $tail:tt) => {}; } ",
            "select! { feature = \"limited\" => {} }"
        );
        let tree = parse(name_value);
        let (definition, arguments) = definition_and_invocation(&tree, name_value);
        let matched =
            match_syntax_macro_rules(definition, name_value, arguments, name_value).expect("match");
        assert_eq!(
            binding_text(name_value, &matched.bindings[0]),
            "feature = \"limited\""
        );
        assert_eq!(binding_text(name_value, &matched.bindings[1]), "{}");

        let nonmatching = concat!(
            "macro_rules! select { ($cfg:meta => $($rest:tt)*) => {}; } ",
            "select! { not(any(Py_LIMITED_API, PyPy, GraalPy)) { unsafe {} } }"
        );
        let tree = parse(nonmatching);
        let (definition, arguments) = definition_and_invocation(&tree, nonmatching);
        assert_eq!(
            match_syntax_macro_rules(definition, nonmatching, arguments, nonmatching),
            Err(MacroMatchError::NoArmMatched)
        );
    }

    #[test]
    #[hardwon(
        "#4482: item fragments rejected use declarations; #6861: dropped meta prefixes admitted item replay"
    )]
    #[hardwon("#6912: item fragments rejected leading outer attributes")]
    fn item_fragments_match_use_declarations() {
        let source = "macro_rules! m { ($item:item) => {}; } m!(use alloc::vec::Vec;);";
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(matched.bindings.len(), 1);
        assert_eq!(
            binding_text(source, &matched.bindings[0]),
            "use alloc::vec::Vec;"
        );

        // The inventory and selected-arm paths must agree when an arm drops
        // an input attribute instead of replaying it as part of the item, and
        // when a separated repetition consumes a comma that no Item capture
        // holds (the grammar emits no node for the separator).
        for (pattern, expansion, input, admitted) in [
            ("$item:item", "$item", "fn ordinary() {}", true),
            (
                "$item:item",
                "$item",
                "#[derive(Debug)] pub struct Carried;",
                true,
            ),
            (
                "$($item:item)*",
                "$($item)*",
                "#[allow(dead_code)] /* between */ #[derive(Debug)] pub struct First; #[derive(Clone)] struct Second;",
                true,
            ),
            (
                "#[$m:meta] $item:item",
                "$item",
                "#[cfg(any())] fn hidden() {}",
                false,
            ),
            (
                "$($item:item)*",
                "$($item)*",
                "fn a() {} /* extra */ fn b() {}",
                true,
            ),
            (
                "$($item:item),*",
                "$($item)*",
                "fn a() {}, fn b() {}",
                false,
            ),
        ] {
            let source =
                format!("macro_rules! m {{ ({pattern}) => {{ {expansion} }}; }} m!({input});");
            let tree = parse(&source);
            let (definition, arguments) = definition_and_invocation(&tree, &source);
            match_syntax_macro_rules(definition, &source, arguments, &source).unwrap_or_else(
                |error| panic!("arm must match before admission: {error:?}: {source}"),
            );
            assert_eq!(
                crate::declarations::rust_macro_definition_expands_to_its_arguments_only(
                    definition, &source,
                ),
                admitted,
                "inventory: {source}",
            );
            let exports = ExportedMacroDefinitions::from_root(tree.root_node(), &source);
            assert_eq!(
                local_macro_invocation_replays_items_only(
                    arguments.parent().expect("invocation"),
                    &source,
                    &exports,
                ),
                admitted,
                "selected arm: {source}",
            );
        }

        let nonmatching = "macro_rules! m { ($item:item) => {}; } m!(let value = 1;);";
        let tree = parse(nonmatching);
        let (definition, arguments) = definition_and_invocation(&tree, nonmatching);
        assert_eq!(
            match_syntax_macro_rules(definition, nonmatching, arguments, nonmatching),
            Err(MacroMatchError::NoArmMatched)
        );
    }

    #[test]
    #[hardwon("#4482: doc comments in macro input were not matched as doc attributes")]
    fn doc_comments_match_meta_attribute_repetitions() {
        let source = concat!(
            "macro_rules! m { ($(#[$doc:meta])* fn $name:ident() $body:block) => {}; } ",
            "m! { /// line docs\n fn answer() {} }"
        );
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        assert_eq!(matched.bindings.len(), 3);
        assert_eq!(matched.bindings[0].name, "doc");
        assert_eq!(
            binding_text(source, &matched.bindings[0]),
            "/// line docs\n"
        );
        assert_eq!(matched.bindings[1].name, "name");
        assert_eq!(binding_text(source, &matched.bindings[1]), "answer");
        assert_eq!(matched.bindings[2].name, "body");
        assert_eq!(binding_text(source, &matched.bindings[2]), "{}");

        let block_docs = concat!(
            "macro_rules! m { ($(#[$doc:meta])* fn $name:ident() $body:block) => {}; } ",
            "m! { /** block docs */ fn answer() {} }"
        );
        let tree = parse(block_docs);
        let (definition, arguments) = definition_and_invocation(&tree, block_docs);
        let matched =
            match_syntax_macro_rules(definition, block_docs, arguments, block_docs).expect("match");
        assert_eq!(
            binding_text(block_docs, &matched.bindings[0]),
            "/** block docs */"
        );

        let ordinary_comment = concat!(
            "macro_rules! m { ($(#[$doc:meta])* fn $name:ident() $body:block) => {}; } ",
            "m! { // ordinary comment\n fn answer() {} }"
        );
        let tree = parse(ordinary_comment);
        let (definition, arguments) = definition_and_invocation(&tree, ordinary_comment);
        assert!(
            match_syntax_macro_rules(definition, ordinary_comment, arguments, ordinary_comment)
                .is_ok()
        );

        let inner_macro = concat!(
            "macro_rules! m { (#![$doc:meta] fn $name:ident() $body:block) => {}; } ",
            "m! { //! inner docs\n fn answer() {} }"
        );
        let tree = parse(inner_macro);
        let (definition, arguments) = definition_and_invocation(&tree, inner_macro);
        let matched = match_syntax_macro_rules(definition, inner_macro, arguments, inner_macro)
            .expect("match");
        assert_eq!(matched.bindings[0].name, "doc");
        assert_eq!(
            binding_text(inner_macro, &matched.bindings[0]),
            "//! inner docs\n"
        );

        let inner_doc = concat!(
            "macro_rules! m { ($(#[$doc:meta])* fn $name:ident() $body:block) => {}; } ",
            "m! { //! inner docs\n fn answer() {} }"
        );
        let tree = parse(inner_doc);
        let (definition, arguments) = definition_and_invocation(&tree, inner_doc);
        assert_eq!(
            match_syntax_macro_rules(definition, inner_doc, arguments, inner_doc),
            Err(MacroMatchError::NoArmMatched)
        );
    }

    #[test]
    fn generated_declaration_ident_is_declaration() {
        let source = "macro_rules! make { ($name:ident) => { struct $name; }; } make!(Item);";
        let tree = parse(source);
        let (definition, arguments) = definition_and_invocation(&tree, source);
        let matched =
            match_syntax_macro_rules(definition, source, arguments, source).expect("match");
        let evidence = token_namespace_evidence(
            &matched,
            matched.bindings[0].start_byte,
            matched.bindings[0].end_byte,
        );
        assert_eq!(evidence, Some(MacroNamespaceEvidence::Declaration));
    }

    #[test]
    fn captured_type_and_expression_fragments_retain_original_reference_ranges() {
        let source = "macro_rules! take { ($t:ty, $e:expr) => {}; }\nfn run() { take!(crate::Row, value + 1); }";
        let tree = parse_rust_tree_for_fragment(source).expect("fixture syntax");
        let mut pending = vec![tree.root_node()];
        let mut invocation = None;
        while let Some(node) = pending.pop() {
            if node.kind() == "macro_invocation" {
                invocation = Some(node);
                break;
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        let invocation = invocation.expect("fixture invocation");
        let arguments = crate::declarations::rust_macro_invocation_arguments(invocation)
            .expect("invocation arguments");
        let input = capture_macro_input(arguments, source, &|| true).expect("canonical input");
        let arm = match_local_macro_invocation(invocation, source)
            .expect("visible definition")
            .expect("matching arm");
        let facts = lower_selected_macro_input(&input, &arm, RustMacroItemContainer::Lexical);
        for (name, namespace) in [
            ("Row", ResolutionNamespace::Type),
            ("value", ResolutionNamespace::Value),
        ] {
            let identifier = facts
                .identifiers
                .iter()
                .find(|identifier| {
                    identifier.role == ResolutionIdentifierRole::Reference
                        && identifier.namespace == namespace
                        && facts.names[identifier.name.index()].spelling == name
                })
                .expect("captured reference");
            let site = facts
                .sites
                .iter()
                .find(|site| site.id == identifier.site)
                .expect("reference site");
            assert_eq!(&source[site.start_byte..site.end_byte], name);
            assert!(input.tokens.iter().any(
                |token| token.start_byte == site.start_byte && token.end_byte == site.end_byte
            ));
        }
    }

    #[test]
    #[hardwon("671de562afc1: lowering a selected type fragment interned its synthetic alias name")]
    fn selected_generic_type_fragment_does_not_lower_its_synthetic_alias() {
        let source = "macro_rules! take { ($ty:ty,) => {}; }\ntake!(Vec::<String>,);";
        let tree = parse(source);
        let invocation =
            named_descendant(tree.root_node(), "macro_invocation").expect("fixture invocation");
        let arguments = crate::declarations::rust_macro_invocation_arguments(invocation)
            .expect("invocation arguments");
        let input = capture_macro_input(arguments, source, &|| true).expect("canonical input");
        let type_text = "Vec::<String>";
        let type_start = input.start_byte + input.source.find(type_text).unwrap();
        let arm = MacroArmMatch {
            arm_index: 0,
            bindings: vec![MacroBinding {
                name: "ty".to_owned(),
                fragment: MacroFragmentKind::Ty,
                start_byte: type_start,
                end_byte: type_start + type_text.len(),
                repetition_path: Vec::new(),
                ident_role: None,
            }],
        };

        let facts = lower_selected_macro_input(&input, &arm, RustMacroItemContainer::Lexical);

        assert!(facts.names.iter().all(|name| !name.spelling.is_empty()));
        assert!(facts.identifiers.iter().any(|identifier| {
            identifier.role == ResolutionIdentifierRole::Reference
                && facts.names[identifier.name.index()].spelling == "Vec"
        }));
        assert!(
            facts
                .identifiers
                .iter()
                .all(|identifier| { identifier.role != ResolutionIdentifierRole::Declaration })
        );
    }

    #[test]
    #[hardwon("#4848: each macro invocation rescanned the source tree for exported definitions")]
    fn indexed_exported_macro_definitions_match_repeated_crate_root_calls() {
        let source = concat!(
            "#[macro_export] macro_rules! exported { ($value:expr) => { $value }; }\n",
            "#[cfg(any())] #[macro_export] macro_rules! disabled { ($value:expr) => { $value }; }\n",
            "fn first() { crate::exported!(1); }\n",
            "fn second() { crate::exported!(2); }\n",
            "fn inactive() { crate::disabled!(3); }\n",
        );
        let tree = parse(source);
        let mut macro_definitions = Vec::new();
        let mut invocations = Vec::new();
        let mut pending = vec![tree.root_node()];
        while let Some(node) = pending.pop() {
            if node.kind() == "macro_definition" {
                macro_definitions.push(node);
            } else if node.kind() == "macro_invocation" {
                invocations.push(node);
            }
            let mut cursor = node.walk();
            pending.extend(node.named_children(&mut cursor));
        }
        let definitions = ExportedMacroDefinitions::from_candidates(macro_definitions, source);
        assert_eq!(definitions.definitions.len(), 1);

        let mut matches = 0;
        for invocation in invocations {
            match match_local_macro_invocation_with_definitions(
                invocation,
                source,
                &definitions,
                invocation,
            ) {
                Some(Ok(_)) => matches += 1,
                None if crate::declarations::rust_node_text(
                    invocation.child_by_field_name("macro").expect("macro path"),
                    source,
                ) == "crate::disabled" => {}
                other => panic!("unexpected indexed macro match: {other:?}"),
            }
        }
        assert_eq!(matches, 2);
    }
}

/// Where a matched invocation's `item` fragments land once it is expanded.
///
/// Declaration replay records this structurally: the invocation's item context
/// and that context's parent. An invocation written in the body of an `impl`
/// or a trait expands to that owner's associated items, which Rust never puts
/// in unqualified lexical scope, so a capsule must not bind their names there.
/// Everywhere else (a file root, a module body, a block) the expansion's items
/// are ordinary items, and their names are lexical binders of that scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RustMacroItemContainer {
    Lexical,
    Associated,
}

impl RustMacroItemContainer {
    /// The container of an expansion whose item context has kind `context`
    /// and whose context's parent has kind `parent`. An `impl` or trait body
    /// is a `DeclarationBody` whose parent is the `impl` or trait; a module
    /// body is a `DeclarationBody` too, and its items are lexical.
    pub fn of_expansion_context(
        context: brokk_bifrost_core::analyzer::rust_facts::RustSourceContextKind,
        parent: Option<brokk_bifrost_core::analyzer::rust_facts::RustSourceContextKind>,
    ) -> Self {
        use brokk_bifrost_core::analyzer::rust_facts::RustSourceContextKind as Kind;
        match (context, parent) {
            (Kind::DeclarationBody, Some(Kind::Impl | Kind::Trait)) => Self::Associated,
            _ => Self::Lexical,
        }
    }
}

/// Instantiate native fragment facts after the selected consumer has matched a
/// canonical definition. Only the invocation snapshot is parsed. The returned
/// root scope must be attached to the invocation's native lexical scope before
/// these operation-local facts can answer a query.
pub fn lower_selected_macro_input(
    input: &brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree,
    arm: &MacroArmMatch,
    container: RustMacroItemContainer,
) -> brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts {
    lower_selected_macro_input_with_sources(input, arm, container).facts
}

pub struct SelectedMacroInputLowering {
    pub facts: brokk_bifrost_core::analyzer::resolution_facts::FileResolutionFacts,
    pub sources: brokk_bifrost_core::analyzer::source_facts::SourceFactRows,
    pub declarations: Vec<(
        brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId,
        brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
    )>,
}

pub fn lower_selected_macro_input_with_sources(
    input: &brokk_bifrost_core::analyzer::rust_facts::RustMacroTokenTree,
    arm: &MacroArmMatch,
    container: RustMacroItemContainer,
) -> SelectedMacroInputLowering {
    let mut source = " ".repeat(input.start_byte);
    source.push_str(&input.source);
    let tree =
        parse_rust_tree_for_fragment(&source).expect("Rust parser accepts an invocation capsule");
    let mut builder = crate::resolution::RustResolutionBuilder::new_for_macro_input(
        tree.root_node(),
        &source,
        input,
    );
    builder.lower_capsule_macro_bindings(tree.root_node(), arm, container);
    let output = builder.finish();
    SelectedMacroInputLowering {
        facts: output.facts,
        sources: output.source_facts,
        declarations: output.declaration_sources,
    }
}

/// Root prelude evidence obtained from the selected root syntax.
#[derive(Clone, Copy, Debug)]
pub struct RootMacroPrelude {
    pub enabled: bool,
    pub conditional_no_std: bool,
    pub conditional_no_core: bool,
    pub conditional_no_implicit_prelude: bool,
}

/// Compiler-injected macro bindings that can compete with a block-local glob.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RustImplicitMacroTier {
    StdOnly,
    CorePrelude,
    SurvivesNoImplicitPrelude,
    MacroUseStdOnly,
    NeverConflicts,
}

pub fn rust_implicit_macro_tier(member: &str) -> RustImplicitMacroTier {
    use RustImplicitMacroTier::*;
    match member {
        "println" | "eprintln" | "print" | "eprint" | "format" | "vec" | "dbg" | "thread_local" => {
            StdOnly
        }
        "todo" | "unimplemented" | "assert_eq" | "assert_ne" | "debug_assert"
        | "debug_assert_eq" | "debug_assert_ne" | "matches" | "write" | "writeln" => CorePrelude,
        "format_args" | "unreachable" | "panic" | "assert" | "cfg" | "env" | "option_env"
        | "include" | "include_str" | "include_bytes" | "concat" | "stringify" | "file"
        | "line" | "column" | "module_path" | "compile_error" | "concat_bytes" | "trace_macros"
        | "log_syntax" | "cfg_select" => SurvivesNoImplicitPrelude,
        "format_args_nl" | "assert_matches" => MacroUseStdOnly,
        _ => NeverConflicts,
    }
}

pub fn rust_standard_macro_prelude_owner(member: &str) -> Option<&'static str> {
    match member {
        "format" => Some("alloc"),
        "format_args" | "write" | "writeln" | "panic" | "assert" | "assert_eq" | "assert_ne"
        | "debug_assert" | "debug_assert_eq" | "debug_assert_ne" | "unreachable" | "todo"
        | "unimplemented" | "matches" => Some("core"),
        "print" | "println" | "eprint" | "eprintln" => Some("std"),
        "dbg" => Some("std"),
        "vec" => Some("alloc"),
        _ => None,
    }
}

/// A differing glob-imported macro is E0659 ambiguous with a std prelude macro
/// in valid code (#16450), except `panic`, where rustc's panic hack can let the
/// glob win.
pub fn rust_glob_cannot_shadow_prelude_macro(member: &str) -> bool {
    member != "panic" && rust_standard_macro_prelude_owner(member).is_some()
}

pub fn rust_standard_macro_in_crate(owner: &str, member: &str) -> bool {
    match owner {
        "std" => {
            rust_standard_macro_prelude_owner(member).is_some()
                || matches!(member, "addr_of" | "addr_of_mut")
        }
        "core" => matches!(
            member,
            "format_args"
                | "write"
                | "writeln"
                | "panic"
                | "assert"
                | "assert_eq"
                | "assert_ne"
                | "debug_assert"
                | "debug_assert_eq"
                | "debug_assert_ne"
                | "unreachable"
                | "todo"
                | "unimplemented"
                | "matches"
                | "addr_of"
                | "addr_of_mut"
        ),
        "alloc" => matches!(member, "format" | "vec"),
        _ => false,
    }
}

/// Qualified standard macro path spellings recognized by canonical root proof.
/// `ptr` address macros require `std::ptr::*` / `core::ptr::*` and are never
/// root-exported as `std::addr_of!` / `core::addr_of!`.
pub fn rust_standard_macro_qualified_path<'a>(names: &[&'a str]) -> Option<(&'a str, &'a str)> {
    match names {
        [
            owner @ ("std" | "core"),
            "ptr",
            member @ ("addr_of" | "addr_of_mut"),
        ] => Some((*owner, *member)),
        [owner, member]
            if rust_standard_macro_in_crate(owner, member)
                && !matches!(*member, "addr_of" | "addr_of_mut") =>
        {
            Some((*owner, *member))
        }
        _ => None,
    }
}

/// Source scopes supplied by native operand parsing retain original offsets.
pub struct RustMacroSourceScope<'a> {
    pub byte: usize,
    pub leading_absolute: bool,
    pub fragments: &'a [tree_sitter::Tree],
    pub source: &'a str,
}

/// Lexical root-binding shadows found in enclosing scopes of the primary tree.
///
/// A `mod_item` can legitimately re-export a standard macro and is indexed as a
/// module start, so callers keep exact certification for it. A non-module
/// type-namespace item (`struct`/`enum`/`union`/`trait`/`type`) can never be a
/// macro path root in Rust, so its innermost enclosing scope blocks exact
/// certification unless a strictly inner `use` binder rebinds the root name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RustMacroPrimaryRootShadow {
    pub mod_shadow: bool,
    pub non_module_scope: Option<(usize, usize)>,
}

/// Bindings written in the physical file are authoritative without treating
/// every neighboring macro invocation as a possible new path binding.
pub fn rust_macro_primary_root_shadow(
    root: Node<'_>,
    source: &str,
    byte: usize,
    root_name: &str,
) -> RustMacroPrimaryRootShadow {
    let mut shadow = RustMacroPrimaryRootShadow::default();
    let mut crossed_module = false;
    let mut inner_mod_shadow = false;
    let mut node = root.named_descendant_for_byte_range(byte, byte + 1);
    while let Some(current) = node {
        if current.kind() == "mod_item" {
            crossed_module = true;
        }
        let is_non_module_scope = !crossed_module
            && (current.kind() == "block"
                || (current.kind() == "declaration_list"
                    && current
                        .parent()
                        .is_some_and(|parent| parent.kind() == "mod_item")));
        if matches!(current.kind(), "block" | "declaration_list") {
            let mut has_mod = false;
            let mut has_non_module = false;
            let mut cursor = current.walk();
            for child in current.named_children(&mut cursor) {
                if child.kind() == "mod_item"
                    && rust_macro_item_name_matches(child, source, root_name)
                {
                    has_mod = true;
                } else if rust_macro_non_module_type_item_binds_root(child, source, root_name) {
                    has_non_module = true;
                }
            }
            if has_mod && !crossed_module {
                shadow.mod_shadow = true;
            }
            if is_non_module_scope {
                if has_non_module {
                    if !inner_mod_shadow && shadow.non_module_scope.is_none() {
                        shadow.non_module_scope = Some((current.start_byte(), current.end_byte()));
                    }
                } else if has_mod {
                    inner_mod_shadow = true;
                }
            }
        }
        node = current.parent();
    }
    shadow
}

/// Parsed operand fragments retain their conservative opaque-expansion guard.
pub fn rust_macro_fragment_root_shadow(
    root: Node<'_>,
    source: &str,
    byte: usize,
    root_name: &str,
) -> bool {
    rust_macro_scope_shadow(root, byte, |child| {
        if rust_macro_item_binds_root(child, source, root_name) {
            return true;
        }
        let expression = if child.kind() == "expression_statement" {
            child.named_child(0).unwrap_or(child)
        } else {
            child
        };
        expression.kind() == "macro_invocation"
            && !(expression.start_byte() <= byte && byte < expression.end_byte())
    })
}

fn rust_macro_item_name_matches(child: Node<'_>, source: &str, root_name: &str) -> bool {
    child.child_by_field_name("name").is_some_and(|name| {
        brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
            crate::declarations::rust_node_text(name, source),
        ) == root_name
    })
}

fn rust_macro_non_module_type_item_binds_root(
    child: Node<'_>,
    source: &str,
    root_name: &str,
) -> bool {
    matches!(
        child.kind(),
        "struct_item" | "enum_item" | "union_item" | "trait_item" | "type_item"
    ) && rust_macro_item_name_matches(child, source, root_name)
}

fn rust_macro_item_binds_root(child: Node<'_>, source: &str, root_name: &str) -> bool {
    (child.kind() == "mod_item" && rust_macro_item_name_matches(child, source, root_name))
        || rust_macro_non_module_type_item_binds_root(child, source, root_name)
}

fn rust_macro_scope_shadow(
    root: Node<'_>,
    byte: usize,
    shadows: impl Fn(Node<'_>) -> bool,
) -> bool {
    let mut node = root.named_descendant_for_byte_range(byte, byte + 1);
    while let Some(current) = node {
        if matches!(current.kind(), "block" | "declaration_list") {
            let mut cursor = current.walk();
            if current.named_children(&mut cursor).any(&shadows) {
                return true;
            }
        }
        node = current.parent();
    }
    false
}

/// Like [`rust_macro_root_is_shadowed_in_scopes`], for callers proving a
/// standard-library (`std`/`core`/`alloc`) root: an explicit non-standard Cargo
/// dependency under that extern name shadows the sysroot crate (#14956), and an
/// undecidable target-specific dependency fails closed as `Unavailable`.
pub fn rust_standard_macro_root_is_shadowed_in_scopes(
    rust: &dyn crate::graph_support::RustFactSource,
    walks: &crate::usage_walks::RustUsageWalks<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    root_name: &str,
    scope: &RustMacroSourceScope<'_>,
) -> Result<bool, crate::graph_support::RustCargoRouteError> {
    if matches!(root_name, "std" | "core" | "alloc")
        && rust.selected_declares_non_standard_dependency(file, root_name)?
    {
        return Ok(true);
    }
    rust_macro_root_is_shadowed_in_scopes(rust, walks, file, root_name, scope)
}

pub fn rust_macro_root_is_shadowed_in_scopes(
    rust: &dyn crate::graph_support::RustFactSource,
    walks: &crate::usage_walks::RustUsageWalks<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    root_name: &str,
    scope: &RustMacroSourceScope<'_>,
) -> Result<bool, crate::graph_support::RustCargoRouteError> {
    let byte = scope.byte;
    let leading_absolute = scope.leading_absolute;
    let legacy_paths = walks.uses_rust_2015_edition(file);
    if !leading_absolute {
        for fragment in scope.fragments {
            let root = fragment.root_node();
            if root.has_error() {
                return Ok(true);
            }
            // Full-source lexical caches cannot hold rebased fragment roots.
            // Project imports directly with their parser-owned scope extents.
            for import in crate::imports::rust_import_projection(root, scope.source, "") {
                use crate::imports::RustImportOwner;
                let (start, end) = match import.owner {
                    RustImportOwner::Module { start, end, .. }
                    | RustImportOwner::LocalOnly { start, end, .. } => (start, end),
                };
                // Conservative by design: even identity-preserving fragment imports refuse.
                if start <= byte
                    && byte < end
                    && import.import.binding_name().named() == Some(root_name)
                {
                    return Ok(true);
                }
            }
            if rust_macro_fragment_root_shadow(root, scope.source, byte, root_name) {
                return Ok(true);
            }
        }
    }
    let extern_only = leading_absolute && !legacy_paths;
    let modules = if leading_absolute {
        let roots = walks.target_roots_of(file);
        if roots.is_empty() {
            return Ok(true);
        }
        let mut modules = Vec::with_capacity(roots.len());
        for root in &roots {
            let Some(module) = walks.physical_root_of(root) else {
                return Ok(true);
            };
            modules.push(module);
        }
        modules
    } else {
        walks
            .queries()
            .module_at_byte(file, byte)?
            .into_iter()
            .collect()
    };
    if modules.is_empty() {
        return Ok(true);
    }
    for module in &modules {
        // Import extents are byte offsets in the file that owns the module.
        // A leading absolute path in an out-of-line module is rooted in the
        // target root file, so test the root module's scope at its start.
        let scope_byte = if leading_absolute { 0 } else { byte };
        for candidate_file in walks.files_for_module(module).iter() {
            let facts = walks.queries().declaration_facts_of(candidate_file)?;
            if !extern_only
                && facts.identities.iter().any(|(_, identity)| {
                    identity.module == *module
                        && identity.name == root_name
                        && identity
                            .namespace
                            .accepts(crate::rust_paths::RustReferenceNamespace::PathPrefix)
                })
            {
                return Ok(true);
            }
            let bindings = walks.bindings_at(candidate_file, module)?;
            // In 2018+, a glob competing with an extern-prelude name during
            // macro resolution is rustc E0659. Under the analyzer's assumption
            // that the program compiles, a glob cannot shadow that crate name.
            for binding in walks.import_bindings_of(candidate_file)?.iter() {
                if binding.importer_module != *module || !binding.extent.contains(scope_byte) {
                    continue;
                }
                if extern_only && !binding.is_extern_crate {
                    continue;
                }
                if binding.local_name.named() == Some(root_name) {
                    // Canonical import segments retain the extern-crate name field.
                    // A direct crate import preserves identity only when Cargo selects
                    // that exposed name (or it is the corresponding standard crate).
                    let same_external_crate = binding.path.as_slice() == [root_name]
                        && (matches!(root_name, "std" | "core" | "alloc")
                            || rust
                                .selected_dependency_package(candidate_file, root_name)
                                .map_err(|_| {
                                    crate::graph_support::RustCargoRouteError::Unavailable
                                })?
                                .as_str()
                                == root_name)
                        && (binding.is_extern_crate
                            || walks
                                .resolve_segments(candidate_file, &module.package(), &binding.path)?
                                .is_empty());
                    if same_external_crate {
                        continue;
                    }
                    // A known log macro export binds only the macro namespace.
                    // External macro declarations need not be mounted, so absence
                    // from `bindings` alone cannot make this a path-prefix shadow.
                    let macro_only = matches!(binding.path.as_slice(), [exposed, member]
                        if exposed == root_name
                            && crate::format_args::rust_logging_macro("log", member).is_some())
                        && rust
                            .selected_dependency_package(candidate_file, root_name)
                            .map_err(|_| crate::graph_support::RustCargoRouteError::Unavailable)?
                            .as_str()
                            == "log"
                        && !bindings.iter().any(|bound| {
                            bound.name == root_name
                                && bound
                                    .namespace
                                    .accepts(crate::rust_paths::RustReferenceNamespace::PathPrefix)
                        });
                    if macro_only {
                        continue;
                    }
                    if binding.is_extern_crate
                        || !bindings.iter().any(|bound| bound.name == root_name)
                        || bindings.iter().any(|bound| {
                            bound.name == root_name
                                && bound
                                    .namespace
                                    .accepts(crate::rust_paths::RustReferenceNamespace::PathPrefix)
                        })
                    {
                        return Ok(true);
                    }
                } else if legacy_paths && binding.local_name.is_glob() {
                    return Ok(true);
                }
            }
        }
        if extern_only {
            continue;
        }
        let root = vec![root_name.to_owned()];
        if !walks
            .resolve_segments(file, &module.package(), &root)?
            .is_empty()
        {
            return Ok(true);
        }
        let routes = walks.origin_routes_of(file)?;
        if routes.get(root_name).is_some_and(|routes| {
            routes.iter().any(|route| {
                route.importer_module == *module
                    && route.extent.contains(scope_byte)
                    && route
                        .namespace
                        .accepts(crate::rust_paths::RustReferenceNamespace::PathPrefix)
            })
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The library crate that owns a standard macro.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum StandardMacroOwner {
    Std,
    Core,
    Alloc,
}

impl StandardMacroOwner {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Std => "std",
            Self::Core => "core",
            Self::Alloc => "alloc",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum StandardMacroIdentityUnknown {
    Route(crate::graph_support::RustCargoRouteError),
    ExternalGlobInventoryUnavailable,
    Ambiguous,
    PreludeDisabled,
    Unresolved,
}

#[derive(Clone, Eq, PartialEq, Hash)]
pub enum StandardMacroIdentity {
    Standard {
        owner: StandardMacroOwner,
        member: String,
    },
    NotStandard,
    LocallyBound,
    /// A nonstandard macro selected by its canonical source declaration.
    SourceDefinition {
        file: std::path::PathBuf,
        source_oid: git2::Oid,
        declaration: brokk_bifrost_core::analyzer::source_facts::SourceDeclarationId,
    },
    Shadowed,
    Unknown(StandardMacroIdentityUnknown),
}

/// Debug a workspace-relative path with `/` separators on every host.
///
/// These identities reach platform-independent diagnostic prose, so the
/// host's native separator must not leak into it.
struct SlashPathDebug<'a>(&'a std::path::Path);

impl std::fmt::Debug for SlashPathDebug<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(
            &brokk_bifrost_core::path_utils::workspace_relative_slash_path(self.0),
            f,
        )
    }
}

impl std::fmt::Debug for StandardMacroIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Standard { owner, member } => f
                .debug_struct("Standard")
                .field("owner", owner)
                .field("member", member)
                .finish(),
            Self::NotStandard => f.write_str("NotStandard"),
            Self::LocallyBound => f.write_str("LocallyBound"),
            Self::SourceDefinition {
                file, declaration, ..
            } => {
                // The OID is pinned-read evidence, not rendered identity. Keep
                // checkout line endings out of platform-independent output.
                f.debug_struct("SourceDefinition")
                    .field("file", &SlashPathDebug(file))
                    .field("declaration", declaration)
                    .finish()
            }
            Self::Shadowed => f.write_str("Shadowed"),
            Self::Unknown(reason) => f.debug_tuple("Unknown").field(reason).finish(),
        }
    }
}

/// Exact source revision of nightly-2026-08-24's standard library, audited for
/// enclosing-scope item freedom (#11532). Other selected libraries fail closed.
pub const ITEM_FREE_MACRO_STDLIB_REVISION: &str = "fb6531d550e0075b9eb9a51464f404805eec87d9";

/// The lexical item effect a reviewed macro expansion has on the enclosing
/// scope. The standard-library audit answers only this question.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StandardMacroLexicalEffect {
    NoItemsIntroduced,
    Unknown,
}

/// One reviewed macro's audited effects.
///
/// This is analysis-completeness capability, not product policy: a record
/// carries no sources, sinks, rules or semantic models. Each consumer reads
/// only the field its own question names, and a missing field or missing
/// record stays open or unproven for that consumer.
///
/// Consumers:
/// - the reverse macro-frontier proof (`rust_reverse_rows` in the store) reads
///   `emitted_identifiers`, `call_site_names` and `synthesizes`;
/// - the standard-library item-free and lexical discharge
///   (`standard_macro_lexical_effect`, `rust_std_macro_expands_to_no_items`
///   and the name-only `rust_item_free_macro_candidate` pre-filter) reads only
///   `lexical_item_effect`;
/// - the future #16476 store discharge and #16117 family records read the
///   fields their own questions require.
///
/// A new audited effect, such as #15748's standard-macro result type, is one
/// more optional field on this record, not a second table keyed by effect.
/// New reviews extend this module instead of adding another table.
#[derive(Clone, Copy, Debug)]
pub struct ReviewedMacro {
    pub identity: ReviewedMacroIdentity,
    pub lexical_item_effect: StandardMacroLexicalEffect,
    /// Every non-metavariable identifier the expansion writes, transitively.
    /// `None` means this question was not reviewed.
    pub emitted_identifiers: Option<&'static [&'static str]>,
    /// Unqualified names the expansion resolves at the invocation site.
    /// `None` means this question was not reviewed.
    pub call_site_names: Option<&'static [ReviewedCallSiteName]>,
    /// Whether the expansion can invent an identifier. `None` means this
    /// question was not reviewed.
    pub synthesizes: Option<bool>,
    /// Inner directives the expansion consumes from its own input. The reverse
    /// frontier proof walks invocation input tokens and rejects every other
    /// attribute. `None` means this question was not reviewed.
    pub input_directives: Option<&'static [ReviewedInputDirective]>,
}

/// One inner input directive a reviewed expansion consumes itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewedInputDirective {
    pub name: &'static str,
    pub inner: bool,
}

/// How a reviewed macro is identified: a standard-library revision plus its
/// path, or a Cargo package plus its audited exact versions and module path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewedMacroIdentity {
    StandardLibrary {
        revision: &'static str,
        path: &'static str,
    },
    Package {
        package: &'static str,
        versions: &'static [&'static str],
        /// crates.io checksum the audit was performed against.
        checksum: &'static str,
        module: &'static str,
        name: &'static str,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewedCallSiteNamespace {
    Value,
    Macro,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewedCallSiteName {
    pub name: &'static str,
    pub namespace: ReviewedCallSiteNamespace,
}

/// The complete export inventory of a reviewed glob-exporting module. A name
/// absent from one of these lists cannot be supplied by that module's glob.
#[derive(Clone, Copy, Debug)]
pub struct ReviewedMacroModule {
    pub package: &'static str,
    pub versions: &'static [&'static str],
    pub module: &'static str,
    pub macros: &'static [&'static str],
    pub values: &'static [&'static str],
    pub types: &'static [&'static str],
}

const fn standard_reviewed_macro(path: &'static str) -> ReviewedMacro {
    ReviewedMacro {
        identity: ReviewedMacroIdentity::StandardLibrary {
            revision: ITEM_FREE_MACRO_STDLIB_REVISION,
            path,
        },
        lexical_item_effect: StandardMacroLexicalEffect::NoItemsIntroduced,
        emitted_identifiers: None,
        call_site_names: None,
        synthesizes: None,
        input_directives: None,
    }
}

/// The standard-library audit's member list. Every member below was read at
/// ITEM_FREE_MACRO_STDLIB_REVISION (#11532 for the first ten, #13259 for the
/// rest). A member qualifies only if every arm and every owner (std, core,
/// alloc) expands to no items:
/// - print/eprint create a block with an I/O formatting call; println/eprintln
///   delegate their empty arm to those macros and otherwise create the same
///   block.
/// - assert is a compiler expression (rustc_builtin_macros/src/assert.rs).
/// - assert_eq/assert_ne create block-wrapped match expressions; all locals stay
///   in the match arms.
/// - debug_assert/debug_assert_eq/debug_assert_ne create an if expression whose
///   block invokes the corresponding hygienic assertion macro.
/// - format (alloc) is `must_use({ fmt::format(format_args!(..)) })`: a call
///   around a block holding one expression.
/// - vec (alloc) has three arms: `Vec::new()`, `from_elem(e, n)`, and the list
///   arm `box_assume_init_into_vec_unsafe(write_box_via_move(Box::new_uninit(),
///   [..]))`, a call chain with no `let` and no `unsafe` block (the source
///   comment says so because an unsafe block would wrap the operands).
/// - dbg (std) has three arms: zero arguments is an eprintln call; one argument
///   is `match $val { tmp => { eprintln!(..); tmp } }`, whose only binding is a
///   match-arm pattern; several arguments are a tuple of single-argument dbg
///   calls. No arm declares an item.
/// - write (core) is `$dst.write_fmt(format_args!(..))`; its fallback arm is
///   compile_error!, which produces no expansion. writeln (core) is the same
///   with format_args_nl!, its empty arm delegates to write!, and its fallback
///   is compile_error!.
/// - panic is a compiler built-in (core_panic and std_panic) that expands to
///   panic_2015 or panic_2021 by the caller's edition. Every arm of core's
///   panic_2015/panic_2021 and std's panic_2015 (std's 2021 arm re-exports
///   core's) is a call or a block of one call statement
///   (panicking::panic, panic_str_2015, panic_display, panic_fmt,
///   rt::begin_panic, rt::panic_display, rt::panic_fmt over const_format_args!).
pub const REVIEWED_MACROS: &[ReviewedMacro] = &[
    standard_reviewed_macro("print"),
    standard_reviewed_macro("println"),
    standard_reviewed_macro("eprint"),
    standard_reviewed_macro("eprintln"),
    standard_reviewed_macro("assert"),
    standard_reviewed_macro("assert_eq"),
    standard_reviewed_macro("assert_ne"),
    standard_reviewed_macro("debug_assert"),
    standard_reviewed_macro("debug_assert_eq"),
    standard_reviewed_macro("debug_assert_ne"),
    standard_reviewed_macro("format"),
    standard_reviewed_macro("vec"),
    standard_reviewed_macro("dbg"),
    standard_reviewed_macro("write"),
    standard_reviewed_macro("writeln"),
    standard_reviewed_macro("panic"),
    PROPTEST_MACRO_PROP_ASSERT,
    PROPTEST_MACRO_PROP_ASSERT_EQ,
    PROPTEST_MACRO_PROP_ASSERT_NE,
    PROPTEST_MACRO_PROP_ASSUME,
    PROPTEST_MACRO_PROP_COMPOSE,
    PROPTEST_MACRO_PROP_ONEOF,
    PROPTEST_MACRO_PROPTEST,
];

const PROPTEST_VERSIONS: &[&str] = &["1.11.0"];
/// crates.io sha256 of the reviewed tarball, also recorded in Cargo.lock.
const PROPTEST_CRATES_IO_CHECKSUM: &str =
    "4b45fcc2344c680f5025fe57779faef368840d0bd1f42f216291f0dc4ace4744";
const PROPTEST_PRELUDE_PATH: &str = "prelude";
const PROPTEST_PRELUDE_MACROS: &[&str] = &[
    "prop_assert",
    "prop_assert_eq",
    "prop_assert_ne",
    "prop_assume",
    "prop_compose",
    "prop_oneof",
    "proptest",
];

/// Reviewed external macro capabilities by Cargo package.
///
/// proptest 1.11.0 was reviewed from the crates.io tarball whose sha256 is
/// `4b45fcc2344c680f5025fe57779faef368840d0bd1f42f216291f0dc4ace4744`,
/// the checksum its Cargo.lock entry records. `src/prelude.rs:27-30` exports
/// exactly the macro list above; `src/prelude.rs:23-37` exports the value,
/// type and module names. Only the prelude's macros are reviewed: a macro
/// imported from any other module stays open.
pub const REVIEWED_MACRO_MODULES: &[ReviewedMacroModule] = &[ReviewedMacroModule {
    package: "proptest",
    versions: PROPTEST_VERSIONS,
    module: PROPTEST_PRELUDE_PATH,
    macros: PROPTEST_PRELUDE_MACROS,
    // src/prelude.rs:23 (any, any_with), :24 (Just).
    values: &["Just", "any", "any_with"],
    // src/prelude.rs:23-32 plus the re-exported `prop` module at :37-53.
    types: &[
        "Arbitrary",
        "BoxedStrategy",
        "ProptestConfig",
        "ProptestResultExt",
        "Rng",
        "RngCore",
        "SBoxedStrategy",
        "Strategy",
        "TestCaseError",
        "prop",
    ],
}];

/// The reviewed macro a glob-importing package and module exports.
pub fn reviewed_package_macro(
    package: &str,
    module: &str,
    name: &str,
) -> Option<&'static ReviewedMacro> {
    REVIEWED_MACROS.iter().find(|record| {
        matches!(
            record.identity,
            ReviewedMacroIdentity::Package {
                package: record_package,
                module: record_module,
                name: record_name,
                ..
            } if record_package == package
                && record_module == module
                && record_name == name
        )
    })
}

/// The audited exact versions of a reviewed package.
pub fn reviewed_package_versions(package: &str) -> Option<&'static [&'static str]> {
    REVIEWED_MACROS
        .iter()
        .find_map(|record| match record.identity {
            ReviewedMacroIdentity::Package {
                package: record_package,
                versions,
                ..
            } if record_package == package => Some(versions),
            _ => None,
        })
}

/// The crates.io checksum of a reviewed package's audited version.
pub fn reviewed_package_checksum(package: &str) -> Option<&'static str> {
    REVIEWED_MACROS
        .iter()
        .find_map(|record| match record.identity {
            ReviewedMacroIdentity::Package {
                package: record_package,
                checksum,
                ..
            } if record_package == package => Some(checksum),
            _ => None,
        })
}

/// The complete export inventory of a reviewed glob-exporting module.
pub fn reviewed_package_module(
    package: &str,
    module: &str,
) -> Option<&'static ReviewedMacroModule> {
    REVIEWED_MACRO_MODULES
        .iter()
        .find(|record| record.package == package && record.module == module)
}

/// Whether the standard-library audit reviewed a macro's lexical item effect at
/// `selected_stdlib_revision`. A missing record or a different revision answers
/// [`StandardMacroLexicalEffect::Unknown`].
pub fn reviewed_standard_macro_lexical_item_effect(
    owner: &str,
    member: &str,
    selected_stdlib_revision: &str,
) -> StandardMacroLexicalEffect {
    if selected_stdlib_revision != ITEM_FREE_MACRO_STDLIB_REVISION
        || !rust_standard_macro_in_crate(owner, member)
    {
        return StandardMacroLexicalEffect::Unknown;
    }
    REVIEWED_MACROS
        .iter()
        .find(|record| {
            matches!(
                record.identity,
                ReviewedMacroIdentity::StandardLibrary { revision, path }
                    if revision == ITEM_FREE_MACRO_STDLIB_REVISION && path == member
            )
        })
        .map_or(StandardMacroLexicalEffect::Unknown, |record| {
            record.lexical_item_effect
        })
}

/// Audited expansion shapes at ITEM_FREE_MACRO_STDLIB_REVISION. An item inside
/// an argument block remains inside that block, not this scope.
pub fn standard_macro_lexical_effect(
    identity: &StandardMacroIdentity,
    selected_stdlib_revision: &str,
) -> StandardMacroLexicalEffect {
    let StandardMacroIdentity::Standard { owner, member } = identity else {
        return StandardMacroLexicalEffect::Unknown;
    };
    reviewed_standard_macro_lexical_item_effect(owner.as_str(), member, selected_stdlib_revision)
}

/// The audit table's name-only pre-filter: the one place the item-free member
/// names live. The only name-only caller is the lowering-time guard
/// pre-filter, which has no resolver; every admission goes through
/// `rust_std_macro_expands_to_no_items`. A syntax candidate only: identity and
/// selected-library audit are required before any consumer can use the guarded
/// alternate.
pub fn rust_item_free_macro_candidate(member: &str) -> bool {
    REVIEWED_MACROS.iter().any(|record| {
        matches!(
            record.identity,
            ReviewedMacroIdentity::StandardLibrary { revision, path }
                if revision == ITEM_FREE_MACRO_STDLIB_REVISION && path == member
        ) && record.lexical_item_effect == StandardMacroLexicalEffect::NoItemsIntroduced
    })
}

const PROPTEST_MACRO_PROP_ASSERT: ReviewedMacro = ReviewedMacro {
    identity: ReviewedMacroIdentity::Package {
        package: "proptest",
        versions: PROPTEST_VERSIONS,
        checksum: PROPTEST_CRATES_IO_CHECKSUM,
        module: PROPTEST_PRELUDE_PATH,
        name: "prop_assert",
    },
    lexical_item_effect: StandardMacroLexicalEffect::Unknown,
    emitted_identifiers: Some(&[
        "Err",
        "Result",
        "TestCaseError",
        "alloc",
        "concat",
        "core",
        "fail",
        "file",
        "fmt",
        "format",
        "line",
        "message",
        "prop_assert",
        "result",
        "stringify",
        "test_runner",
    ]),
    call_site_names: Some(&[]),
    synthesizes: Some(false),
    input_directives: None,
};

const PROPTEST_MACRO_PROP_ASSERT_EQ: ReviewedMacro = ReviewedMacro {
    identity: ReviewedMacroIdentity::Package {
        package: "proptest",
        versions: PROPTEST_VERSIONS,
        checksum: PROPTEST_CRATES_IO_CHECKSUM,
        module: PROPTEST_PRELUDE_PATH,
        name: "prop_assert_eq",
    },
    lexical_item_effect: StandardMacroLexicalEffect::Unknown,
    emitted_identifiers: Some(&[
        "Err",
        "Result",
        "TestCaseError",
        "alloc",
        "concat",
        "core",
        "eq",
        "fail",
        "file",
        "fmt",
        "format",
        "left",
        "line",
        "message",
        "prop_assert",
        "result",
        "right",
        "stringify",
        "test_runner",
    ]),
    call_site_names: Some(&[ReviewedCallSiteName {
        name: "concat",
        namespace: ReviewedCallSiteNamespace::Macro,
    }]),
    synthesizes: Some(false),
    input_directives: None,
};

const PROPTEST_MACRO_PROP_ASSERT_NE: ReviewedMacro = ReviewedMacro {
    identity: ReviewedMacroIdentity::Package {
        package: "proptest",
        versions: PROPTEST_VERSIONS,
        checksum: PROPTEST_CRATES_IO_CHECKSUM,
        module: PROPTEST_PRELUDE_PATH,
        name: "prop_assert_ne",
    },
    lexical_item_effect: StandardMacroLexicalEffect::Unknown,
    emitted_identifiers: Some(&[
        "Err",
        "Result",
        "TestCaseError",
        "alloc",
        "concat",
        "core",
        "fail",
        "file",
        "fmt",
        "format",
        "left",
        "line",
        "message",
        "ne",
        "prop_assert",
        "result",
        "right",
        "stringify",
        "test_runner",
    ]),
    call_site_names: Some(&[ReviewedCallSiteName {
        name: "concat",
        namespace: ReviewedCallSiteNamespace::Macro,
    }]),
    synthesizes: Some(false),
    input_directives: None,
};

const PROPTEST_MACRO_PROP_ASSUME: ReviewedMacro = ReviewedMacro {
    identity: ReviewedMacroIdentity::Package {
        package: "proptest",
        versions: PROPTEST_VERSIONS,
        checksum: PROPTEST_CRATES_IO_CHECKSUM,
        module: PROPTEST_PRELUDE_PATH,
        name: "prop_assume",
    },
    lexical_item_effect: StandardMacroLexicalEffect::Unknown,
    emitted_identifiers: Some(&[
        "Err",
        "Result",
        "TestCaseError",
        "alloc",
        "column",
        "concat",
        "core",
        "file",
        "fmt",
        "format",
        "line",
        "prop_assume",
        "reject",
        "result",
        "stringify",
        "test_runner",
    ]),
    call_site_names: Some(&[]),
    synthesizes: Some(false),
    input_directives: None,
};

const PROPTEST_MACRO_PROP_COMPOSE: ReviewedMacro = ReviewedMacro {
    identity: ReviewedMacroIdentity::Package {
        package: "proptest",
        versions: PROPTEST_VERSIONS,
        checksum: PROPTEST_CRATES_IO_CHECKSUM,
        module: PROPTEST_PRELUDE_PATH,
        name: "prop_compose",
    },
    lexical_item_effect: StandardMacroLexicalEffect::Unknown,
    emitted_identifiers: Some(&[
        "Strategy",
        "Value",
        "_EXT",
        "_PAT",
        "_STRAT",
        "_WRAP",
        "_WRAPPAT",
        "any",
        "arbitrary",
        "must_use",
        "prop_flat_map",
        "prop_map",
        "proptest_helper",
        "strat",
        "strategy",
    ]),
    call_site_names: Some(&[]),
    synthesizes: Some(false),
    input_directives: None,
};

const PROPTEST_MACRO_PROP_ONEOF: ReviewedMacro = ReviewedMacro {
    identity: ReviewedMacroIdentity::Package {
        package: "proptest",
        versions: PROPTEST_VERSIONS,
        checksum: PROPTEST_CRATES_IO_CHECKSUM,
        module: PROPTEST_PRELUDE_PATH,
        name: "prop_oneof",
    },
    lexical_item_effect: StandardMacroLexicalEffect::Unknown,
    emitted_identifiers: Some(&[
        "Arc",
        "Strategy",
        "TupleUnion",
        "Union",
        "allow",
        "arc_with_non_send_sync",
        "boxed",
        "clippy",
        "new",
        "new_weighted",
        "prop_oneof",
        "std_facade",
        "strategy",
        "vec",
    ]),
    call_site_names: Some(&[ReviewedCallSiteName {
        name: "vec",
        namespace: ReviewedCallSiteNamespace::Macro,
    }]),
    synthesizes: Some(false),
    input_directives: None,
};

const PROPTEST_MACRO_PROPTEST: ReviewedMacro = ReviewedMacro {
    identity: ReviewedMacroIdentity::Package {
        package: "proptest",
        versions: PROPTEST_VERSIONS,
        checksum: PROPTEST_CRATES_IO_CHECKSUM,
        module: PROPTEST_PRELUDE_PATH,
        name: "proptest",
    },
    lexical_item_effect: StandardMacroLexicalEffect::Unknown,
    emitted_identifiers: Some(&[
        "Config",
        "Err",
        "NamedArguments",
        "Ok",
        "Option",
        "Result",
        "Some",
        "Strategy",
        "TestRunner",
        "_BODY",
        "_BODY2",
        "_EXT",
        "_PAT",
        "_STR",
        "_STRAT",
        "_WRAP",
        "_WRAPPAT",
        "_WRAPSTR",
        "__sugar_to_owned",
        "any",
        "arbitrary",
        "clone",
        "concat",
        "config",
        "contextualize_config",
        "core",
        "default",
        "e",
        "eq",
        "file",
        "fmt",
        "force_no_fork",
        "module_path",
        "names",
        "ne",
        "new",
        "option",
        "panic",
        "prop_map",
        "proptest",
        "proptest_config",
        "proptest_helper",
        "result",
        "run",
        "runner",
        "source_file",
        "strategy",
        "stringify",
        "sugar",
        "test_name",
        "test_runner",
        "values",
    ]),
    call_site_names: Some(&[
        ReviewedCallSiteName {
            name: "Some",
            namespace: ReviewedCallSiteNamespace::Value,
        },
        ReviewedCallSiteName {
            name: "file",
            namespace: ReviewedCallSiteNamespace::Macro,
        },
    ]),
    synthesizes: Some(false),
    // `proptest!` consumes exactly one `#![proptest_config(expr)]` arm
    // (proptest 1.11.0 src/sugar.rs:152 and :167); the other macro records do
    // not read an inner directive.
    input_directives: Some(&[ReviewedInputDirective {
        name: "proptest_config",
        inner: true,
    }]),
};

#[cfg(test)]
mod reviewed_macro_tests {
    use super::*;

    #[test]
    fn reviewed_package_macro_lookup_is_exact() {
        assert!(reviewed_package_macro("proptest", "prelude", "proptest").is_some());
        assert!(reviewed_package_macro("proptest", "prelude", "prop_assert_eq").is_some());
        assert!(reviewed_package_macro("proptest", "prelude", "not_a_macro").is_none());
        assert!(reviewed_package_macro("proptest", "other", "proptest").is_none());
        assert!(reviewed_package_macro("proptest_helper", "prelude", "proptest").is_none());
        assert_eq!(
            reviewed_package_versions("proptest"),
            Some(["1.11.0"].as_slice()),
            "only the audited exact version is reviewed"
        );
        assert!(reviewed_package_versions("serde").is_none());
        assert_eq!(
            reviewed_package_checksum("proptest"),
            Some("4b45fcc2344c680f5025fe57779faef368840d0bd1f42f216291f0dc4ace4744"),
            "the audited crates.io checksum is part of package identity"
        );
        assert!(reviewed_package_checksum("serde").is_none());
        assert!(reviewed_package_module("proptest", "prelude").is_some());
        assert!(reviewed_package_module("proptest", "other").is_none());
    }

    #[test]
    fn reviewed_macro_facts_are_ordered_and_consistent() {
        for record in REVIEWED_MACROS {
            if let ReviewedMacroIdentity::StandardLibrary { revision, path } = record.identity {
                assert_eq!(revision, ITEM_FREE_MACRO_STDLIB_REVISION);
                assert_eq!(
                    record.emitted_identifiers, None,
                    "the std audit never reviewed emitted identifiers"
                );
                assert_eq!(record.call_site_names, None);
                assert_eq!(record.synthesizes, None);
                assert_eq!(record.input_directives, None);
                assert_eq!(
                    rust_item_free_macro_candidate(path),
                    record.lexical_item_effect == StandardMacroLexicalEffect::NoItemsIntroduced,
                    "a standard record's candidate answer follows its lexical item effect"
                );
            }
        }
        for module in REVIEWED_MACRO_MODULES {
            assert!(!module.package.is_empty());
            assert!(!module.versions.is_empty());
            assert!(!module.module.is_empty());
            assert!(is_sorted_and_unique(module.macros));
            assert!(is_sorted_and_unique(module.values));
            assert!(is_sorted_and_unique(module.types));
            for name in module.macros {
                let record = reviewed_package_macro(module.package, module.module, name)
                    .expect("every reviewed module macro has a record");
                let ReviewedMacroIdentity::Package { versions, .. } = record.identity else {
                    panic!("a reviewed module macro has a package identity");
                };
                assert_eq!(versions, module.versions);
                let emitted = record
                    .emitted_identifiers
                    .expect("a package record states its emitted identifiers");
                assert!(is_sorted_and_unique(emitted));
                if *name == "proptest" {
                    assert_eq!(
                        record.input_directives,
                        Some(
                            [ReviewedInputDirective {
                                name: "proptest_config",
                                inner: true,
                            }]
                            .as_slice()
                        ),
                        "proptest! consumes #![proptest_config(..)]"
                    );
                } else {
                    assert_eq!(
                        record.input_directives, None,
                        "{name} does not consume an input directive"
                    );
                }
                let call_sites = record
                    .call_site_names
                    .expect("a package record states its call-site names");
                assert_eq!(record.synthesizes, Some(false));
                for call_site in call_sites {
                    assert!(
                        emitted.contains(&call_site.name),
                        "{name} resolves {} but does not list it as emitted",
                        call_site.name
                    );
                    match call_site.namespace {
                        ReviewedCallSiteNamespace::Value => assert!(
                            !module.macros.contains(&call_site.name),
                            "{} is a reviewed macro, not a value",
                            call_site.name
                        ),
                        ReviewedCallSiteNamespace::Macro => assert!(
                            !module.values.contains(&call_site.name),
                            "{} is a value, not a macro",
                            call_site.name
                        ),
                    }
                }
            }
        }
    }

    #[test]
    fn reviewed_macro_proptest_emits_its_unqualified_names() {
        let proptest = reviewed_package_macro("proptest", "prelude", "proptest")
            .expect("reviewed proptest macro");
        let emitted = proptest.emitted_identifiers.expect("emitted identifiers");
        for name in ["Some", "file", "eq", "fmt", "ne"] {
            assert!(
                emitted.contains(&name),
                "proptest! writes {name} and must list it"
            );
        }
        for (macro_name, unqualified) in [("prop_assert_eq", "concat"), ("prop_oneof", "vec")] {
            let record = reviewed_package_macro("proptest", "prelude", macro_name)
                .expect("reviewed proptest prelude macro");
            assert!(
                record
                    .emitted_identifiers
                    .expect("emitted identifiers")
                    .contains(&unqualified),
                "{macro_name} writes {unqualified} and must list it"
            );
        }
        assert_eq!(
            proptest.call_site_names.expect("call-site names").len(),
            2,
            "proptest! resolves Some and file at the call site"
        );
    }

    fn is_sorted_and_unique<T: Ord + std::fmt::Debug>(values: &[T]) -> bool {
        values.windows(2).all(|window| window[0] < window[1])
    }
}

/// Source candidates of this spelling that cannot be ruled out at the site.
pub fn macro_candidate_roots(
    walks: &crate::usage_walks::RustUsageWalks<'_>,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    member: &str,
) -> Result<
    std::collections::BTreeSet<brokk_bifrost_core::analyzer::model::CodeUnit>,
    crate::graph_support::RustCargoRouteError,
> {
    use crate::graph_support::RustCargoRouteError;
    let declarations = walks.macro_declarations_named(member)?;
    // Read the site's routes only when there is a candidate to check.
    let site_roots = (!declarations.is_empty())
        .then(|| walks.macro_visibility_roots(file))
        .flatten();
    let mut roots = std::collections::BTreeSet::new();
    for declaration in declarations {
        if walks.cancelled() {
            return Err(RustCargoRouteError::Cancelled);
        }
        if walks.macro_declaration_may_be_visible_from(file, site_roots.as_deref(), &declaration)? {
            roots.insert(declaration);
        }
    }
    Ok(roots)
}

/// Prove standard macro identity independently of a caller's supported operands.
/// Qualified paths deliberately do not require the implicit prelude: explicit
/// library paths remain usable when the implicit prelude is disabled.
/// `tree` is the physical source tree; parsed operand trees belong in
/// `enclosing_fragments`, even when `invocation` belongs to one of them.
#[allow(clippy::too_many_arguments)]
pub fn standard_macro_identity<'tree>(
    analyzer: &dyn crate::graph_support::RustFactSource,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    keep_going: &dyn Fn() -> bool,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    invocation: Node<'tree>,
    source: &str,
    tree: &tree_sitter::Tree,
    exported: Option<&ExportedMacroDefinitions<'tree>>,
    lexical_context: Node<'tree>,
    enclosing_fragments: &[tree_sitter::Tree],
) -> StandardMacroIdentity {
    // Certify enclosing opaque wrappers iteratively. Their token trees do not
    // expose nested invocations until the operand parser supplies fragments.
    let mut wrappers = Vec::new();
    let mut context = Some(lexical_context);
    while let Some(node) = context {
        if node.kind() == "macro_invocation"
            && node.id() != invocation.id()
            && node.start_byte() <= invocation.start_byte()
            && invocation.end_byte() <= node.end_byte()
        {
            wrappers.push(node);
        }
        context = node.parent();
    }
    for fragment in enclosing_fragments {
        if fragment.root_node().has_error() {
            return StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::Unresolved);
        }
        let mut context = fragment
            .root_node()
            .named_descendant_for_byte_range(invocation.start_byte(), invocation.start_byte() + 1);
        while let Some(node) = context {
            if node.kind() == "macro_invocation"
                && (node.start_byte() < invocation.start_byte()
                    || invocation.end_byte() < node.end_byte())
                && node.start_byte() <= invocation.start_byte()
                && invocation.end_byte() <= node.end_byte()
            {
                wrappers.push(node);
            }
            context = node.parent();
        }
    }
    for wrapper in wrappers {
        match standard_macro_identity_in_scope(
            analyzer,
            token,
            keep_going,
            file,
            wrapper,
            source,
            tree,
            exported,
            lexical_context,
            enclosing_fragments,
        ) {
            StandardMacroIdentity::Standard { .. } => {}
            StandardMacroIdentity::Unknown(reason) => {
                return StandardMacroIdentity::Unknown(reason);
            }
            StandardMacroIdentity::NotStandard
            | StandardMacroIdentity::LocallyBound
            | StandardMacroIdentity::SourceDefinition { .. }
            | StandardMacroIdentity::Shadowed => {
                return StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::Unresolved);
            }
        }
    }
    standard_macro_identity_in_scope(
        analyzer,
        token,
        keep_going,
        file,
        invocation,
        source,
        tree,
        exported,
        lexical_context,
        enclosing_fragments,
    )
}

#[allow(clippy::too_many_arguments)]
fn standard_macro_identity_in_scope<'tree>(
    analyzer: &dyn crate::graph_support::RustFactSource,
    token: brokk_bifrost_core::analyzer::query_token::QueryToken<'_>,
    keep_going: &dyn Fn() -> bool,
    file: &brokk_bifrost_core::analyzer::model::ProjectFile,
    invocation: Node<'tree>,
    source: &str,
    tree: &tree_sitter::Tree,
    exported: Option<&ExportedMacroDefinitions<'tree>>,
    lexical_context: Node<'tree>,
    enclosing_fragments: &[tree_sitter::Tree],
) -> StandardMacroIdentity {
    if !keep_going() {
        return StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::Route(
            crate::graph_support::RustCargoRouteError::Cancelled,
        ));
    }
    let enclosing_fragments = enclosing_fragments.iter().collect::<Vec<_>>();
    analyzer.selected_standard_macro_identity(
        file,
        &StandardMacroInvocation {
            lexical_caches: analyzer.lexical_caches(),
            tree,
            primary_tree: Some(tree),
            token: Some(token),
            invocation,
            source,
            exported,
            lexical_context,
            enclosing_fragments: &enclosing_fragments,
            import_inventories: &[],
        },
        &mut |statements| {
            use brokk_bifrost_core::analyzer::carried_context::{
                RustProducerDimension, charge_rust_producer_work,
            };
            keep_going()
                && charge_rust_producer_work(RustProducerDimension::InventoryStatements, statements)
        },
    )
}

/// Selected authority for the shared standard-macro classifier. A native
/// implementation must prove complete routes; legacy partial-route exceptions
/// belong to the adapter that opts into them.
pub trait StandardMacroAuthority {
    fn resolution(&self) -> StandardMacroResolution<'_>;
    fn exact_is_locally_bound(&self) -> bool;
    fn lexical_shadow(&self, member: &str) -> Option<StandardMacroIdentity>;
    fn prelude_shadow(&self, member: &str) -> Option<StandardMacroIdentity>;
    fn root_shadow(&self, root: &str) -> Option<StandardMacroIdentity>;
}

pub enum StandardMacroResolution<'a> {
    Exact {
        crate_root: &'a str,
        member: &'a str,
        is_macro: bool,
        /// True only when the resolved crate carries verified Rust standard-library
        /// (sysroot) provenance. Workspace or registry crates merely named `std`,
        /// `core`, or `alloc` must pass `false` (#14956).
        is_sysroot: bool,
    },
    Ambiguous,
    Unresolved,
}

/// One classifier for standard macro identity, independent of route storage.
pub fn certify_standard_macro(
    names: &[&str],
    authority: &impl StandardMacroAuthority,
) -> StandardMacroIdentity {
    use StandardMacroIdentity::{LocallyBound, NotStandard, Shadowed, Standard, Unknown};
    use StandardMacroIdentityUnknown::Ambiguous;
    let owner = |name| match name {
        "std" => StandardMacroOwner::Std,
        "core" => StandardMacroOwner::Core,
        "alloc" => StandardMacroOwner::Alloc,
        _ => unreachable!("standard owner table contains only library crates"),
    };
    match authority.resolution() {
        StandardMacroResolution::Ambiguous => return Unknown(Ambiguous),
        StandardMacroResolution::Exact {
            crate_root,
            member,
            is_macro,
            is_sysroot,
        } => {
            return if is_sysroot && is_macro && rust_standard_macro_in_crate(crate_root, member) {
                Standard {
                    owner: owner(crate_root),
                    member: member.to_owned(),
                }
            } else if authority.exact_is_locally_bound() {
                LocallyBound
            } else {
                Shadowed
            };
        }
        StandardMacroResolution::Unresolved => {}
    }
    let (fallback_owner, member) = match names {
        [member] => {
            let Some(owner) = rust_standard_macro_prelude_owner(member) else {
                return NotStandard;
            };
            (owner, *member)
        }
        qualified => {
            let Some((owner, member)) = rust_standard_macro_qualified_path(qualified) else {
                return NotStandard;
            };
            (owner, member)
        }
    };
    if names.len() == 1 {
        if let Some(identity) = authority.lexical_shadow(member) {
            return identity;
        }
        if let Some(identity) = authority.prelude_shadow(member) {
            return identity;
        }
    } else if let Some(identity) = authority.root_shadow(fallback_owner) {
        return identity;
    }
    Standard {
        owner: owner(fallback_owner),
        member: member.to_owned(),
    }
}

/// Borrowed syntax authority. Native selected operations and legacy usage
/// readers supply the same invocation to the selected identity owner.
pub struct StandardMacroInvocation<'a, 'tree> {
    pub tree: &'a tree_sitter::Tree,
    /// Physical source owner, absent only for legacy operand-only callers.
    pub primary_tree: Option<&'a tree_sitter::Tree>,
    pub lexical_caches: &'a crate::lexical_scope::RustLexicalCaches,
    pub token: Option<brokk_bifrost_core::analyzer::query_token::QueryToken<'a>>,
    pub invocation: Node<'tree>,
    pub source: &'a str,
    pub exported: Option<&'a ExportedMacroDefinitions<'tree>>,
    pub lexical_context: Node<'tree>,
    pub enclosing_fragments: &'a [&'a tree_sitter::Tree],
    pub import_inventories: &'a [(&'a tree_sitter::Tree, &'a MacroDefinitionInventory)],
}

impl StandardMacroInvocation<'_, '_> {
    /// The file/operand owner supplies immutable inventories for this forest.
    /// The retained Tree validates the borrow; no global cache key uses its ID.
    pub fn projected_imports(
        &self,
        tree: &tree_sitter::Tree,
    ) -> Option<&[crate::imports::RustProjectedImport]> {
        // This compares live borrowed Tree objects in one invocation forest,
        // never a copied Tree's root or a retained global identity key.
        let inventory = self
            .import_inventories
            .iter()
            .find_map(|(prepared_tree, inventory)| {
                std::ptr::eq(*prepared_tree, tree).then_some(*inventory)
            })
            .or_else(|| {
                std::ptr::eq(self.tree, tree)
                    .then(|| self.exported.and_then(|exports| exports.inventory))
                    .flatten()
            })?;
        brokk_bifrost_core::profile_count!("rust.macro_identity.prepared_import_reads", 1);
        Some(inventory.projected_imports())
    }

    pub fn path(&self) -> Option<(Vec<&str>, bool)> {
        let path = self.invocation.child_by_field_name("macro")?;
        let segments = crate::graph_support::rust_path_segments(path)?;
        Some((
            segments
                .iter()
                .map(|node| {
                    brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(
                        rust_node_text(*node, self.source),
                    )
                })
                .collect(),
            crate::graph_support::rust_path_is_leading_absolute(path),
        ))
    }

    /// A binder introduced by an operand fragment has no physical-file
    /// declaration ID. Keep its local evidence instead of selecting an outer
    /// declaration from the file's separately parsed facts.
    pub fn has_fragment_textual_definition(
        &self,
        keep_going: &dyn Fn() -> bool,
    ) -> Result<bool, crate::graph_support::RustCargoRouteError> {
        for tree in std::iter::once(self.tree).chain(self.enclosing_fragments.iter().copied()) {
            let fragment = self.primary_tree.map_or_else(
                || {
                    let root = tree.root_node();
                    self.enclosing_fragments.iter().any(|host| {
                        let outer = host.root_node();
                        outer.start_byte() <= root.start_byte()
                            && root.end_byte() <= outer.end_byte()
                            && (outer.start_byte() != root.start_byte()
                                || outer.end_byte() != root.end_byte())
                    })
                },
                |primary| !std::ptr::eq(tree, primary),
            );
            if !fragment {
                continue;
            }
            let Some(context) = tree.root_node().named_descendant_for_byte_range(
                self.invocation.start_byte(),
                self.invocation.start_byte() + 1,
            ) else {
                continue;
            };
            // Keep the original invocation's name while walking each operand
            // host. Its wrapper name (e.g. dbg) is not the queried binder.
            if macro_invocation_has_textual_definition_while(
                self.invocation,
                self.source,
                self.exported,
                context,
                &mut || {
                    keep_going()
                        .then_some(())
                        .ok_or(crate::graph_support::RustCargoRouteError::Cancelled)
                },
            )? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Textual macro_rules scope is not represented by module binding rows.
    /// Preserve the existing conservative file-wide exported-definition check.
    pub fn textual_shadow(&self, keep_going: &dyn Fn() -> bool) -> Option<StandardMacroIdentity> {
        let (names, absolute) = self.path()?;
        if names.len() != 1 || absolute {
            return None;
        }
        let root = brokk_bifrost_core::analyzer::tree_walk::root_node(self.lexical_context);
        debug_assert!(
            root.end_byte() <= self.source.len(),
            "lexical context from another source"
        );
        if root.has_error() {
            return Some(StandardMacroIdentity::Unknown(
                StandardMacroIdentityUnknown::Unresolved,
            ));
        }
        let fallback;
        let definitions = if let Some(exported) = self.exported {
            exported
        } else {
            fallback =
                match ExportedMacroDefinitions::from_root_while(root, self.source, keep_going) {
                    Ok(definitions) => definitions,
                    Err(error) => {
                        return Some(StandardMacroIdentity::Unknown(
                            StandardMacroIdentityUnknown::Route(error),
                        ));
                    }
                };
            &fallback
        };
        (macro_invocation_has_textual_definition(
            self.invocation,
            self.source,
            Some(definitions),
            self.lexical_context,
        ) || local_macro_definition(
            self.invocation,
            self.source,
            Some(definitions),
            self.lexical_context,
        )
        .is_some())
        .then_some(StandardMacroIdentity::LocallyBound)
    }
}

#[cfg(test)]
mod lexical_effect_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11532: lexical macro admission must bind identity and audited stdlib"
    )]
    fn lexical_effect_requires_standard_identity_and_exact_audit() {
        for member in [
            "print",
            "println",
            "eprint",
            "eprintln",
            "assert",
            "assert_eq",
            "assert_ne",
            "debug_assert",
            "debug_assert_eq",
            "debug_assert_ne",
        ] {
            let standard = StandardMacroIdentity::Standard {
                owner: StandardMacroOwner::Std,
                member: member.to_owned(),
            };
            assert_eq!(
                standard_macro_lexical_effect(&standard, ITEM_FREE_MACRO_STDLIB_REVISION),
                StandardMacroLexicalEffect::NoItemsIntroduced
            );
            assert_eq!(
                standard_macro_lexical_effect(&standard, "other-revision"),
                StandardMacroLexicalEffect::Unknown
            );
        }
        for identity in [
            StandardMacroIdentity::Shadowed,
            StandardMacroIdentity::LocallyBound,
            StandardMacroIdentity::NotStandard,
            StandardMacroIdentity::Unknown(StandardMacroIdentityUnknown::Unresolved),
            StandardMacroIdentity::Standard {
                owner: StandardMacroOwner::Std,
                member: "include".to_owned(),
            },
        ] {
            assert_eq!(
                standard_macro_lexical_effect(&identity, ITEM_FREE_MACRO_STDLIB_REVISION),
                StandardMacroLexicalEffect::Unknown
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14956: certify_standard_macro must require sysroot provenance for Exact endpoints"
    )]
    fn certify_standard_macro_requires_sysroot_provenance_for_exact_endpoints() {
        struct ExactAuthority {
            crate_root: &'static str,
            member: &'static str,
            is_sysroot: bool,
            locally_bound: bool,
        }
        impl StandardMacroAuthority for ExactAuthority {
            fn resolution(&self) -> StandardMacroResolution<'_> {
                StandardMacroResolution::Exact {
                    crate_root: self.crate_root,
                    member: self.member,
                    is_macro: true,
                    is_sysroot: self.is_sysroot,
                }
            }
            fn exact_is_locally_bound(&self) -> bool {
                self.locally_bound
            }
            fn lexical_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
                None
            }
            fn prelude_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
                None
            }
            fn root_shadow(&self, _: &str) -> Option<StandardMacroIdentity> {
                None
            }
        }
        for (crate_root, member, owner) in [
            ("std", "println", StandardMacroOwner::Std),
            ("core", "assert", StandardMacroOwner::Core),
            ("alloc", "vec", StandardMacroOwner::Alloc),
        ] {
            assert_eq!(
                certify_standard_macro(
                    &[crate_root, member],
                    &ExactAuthority {
                        crate_root,
                        member,
                        is_sysroot: false,
                        locally_bound: false,
                    },
                ),
                StandardMacroIdentity::Shadowed,
                "non-sysroot {crate_root}::{member} must never certify Standard"
            );
            assert_eq!(
                certify_standard_macro(
                    &[member],
                    &ExactAuthority {
                        crate_root,
                        member,
                        is_sysroot: false,
                        locally_bound: true,
                    },
                ),
                StandardMacroIdentity::LocallyBound,
                "locally bound non-sysroot {crate_root}::{member} must stay LocallyBound"
            );
            assert_eq!(
                certify_standard_macro(
                    &[crate_root, member],
                    &ExactAuthority {
                        crate_root,
                        member,
                        is_sysroot: true,
                        locally_bound: false,
                    },
                ),
                StandardMacroIdentity::Standard {
                    owner,
                    member: member.to_owned(),
                },
                "verified sysroot {crate_root}::{member} certifies Standard"
            );
        }
    }
}
