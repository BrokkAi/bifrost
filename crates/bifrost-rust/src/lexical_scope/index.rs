//! Byte-keyed lexical projections. No syntax node or tree identity is retained.
use super::*;
use crate::item_free::{ScopeItemFree, collect_item_free_child_bounded};
use std::ops::ControlFlow;

type ByteKey = (usize, usize);

#[derive(Debug, Clone, Copy)]
pub struct SyntaxRange {
    bytes: ByteKey,
    kind: &'static str,
}
impl SyntaxRange {
    pub fn byte_range(self) -> std::ops::Range<usize> {
        self.bytes.0..self.bytes.1
    }
    pub fn start_byte(self) -> usize {
        self.bytes.0
    }

    /// Rebind against the exact retained parser tree that supplied this range.
    pub fn resolve(self, root: Node<'_>) -> Node<'_> {
        self.resolve_bounded(root, &mut |_| Ok::<_, std::convert::Infallible>(()))
            .expect("an unbounded range resolution cannot stop")
    }

    fn resolve_bounded<'tree, E>(
        self,
        root: Node<'tree>,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<Node<'tree>, E> {
        charge(1)?;
        let mut node = root
            .descendant_for_byte_range(self.bytes.0, self.bytes.1)
            .expect("indexed range belongs to paired tree");
        // Single-child grammar wrappers can have the same byte range.
        while node.kind() != self.kind {
            charge(1)?;
            let Some(parent) = node
                .parent()
                .filter(|parent| (parent.start_byte(), parent.end_byte()) == self.bytes)
            else {
                break;
            };
            node = parent;
        }
        debug_assert_eq!(
            (node.start_byte(), node.end_byte(), node.kind()),
            (self.bytes.0, self.bytes.1, self.kind)
        );
        Ok(node)
    }

    pub fn of(node: Node<'_>) -> Self {
        Self {
            bytes: (node.start_byte(), node.end_byte()),
            kind: node.kind(),
        }
    }
}

#[derive(Debug)]
enum IndexedEvent {
    Parameter(SyntaxRange),
    Item(SyntaxRange),
    Import(SyntaxRange, crate::imports::RustUseBinding),
    Unknown,
    Macro(SyntaxRange),
    /// A bare-builtin-derive item: it names no generated item unless the
    /// query's own guards name it.
    GuardedItem(SyntaxRange),
    End,
}

#[derive(Debug)]
struct ScopeEvents {
    syntax: SyntaxRange,
    parent: Option<usize>,
    ancestor_known: bool,
    inner_known: bool,
    prelude_known: Result<(), RustTypeAuthorityUnknown>,
    module_boundary: bool,
    /// The cfg of each glob import or macro invocation among the scope's
    /// direct children that could supply a root name.
    hazards: Vec<RustCfgCondition>,
    /// The item-free inventory of this scope's direct children.
    item_free: ScopeItemFree,
    tables: Option<Box<ScopeTables>>,
}

#[derive(Debug, Default)]
struct ScopeTables {
    events: Vec<IndexedEvent>,
    child_indices: Vec<usize>,
    // All positions are needed by the type selector's ambiguity check.
    named: HashMap<String, Vec<usize>>,
    every: Vec<usize>,
    later_opaque: HashMap<ByteKey, bool>,
    foreign: HashMap<ByteKey, HashSet<String>>,
    macros: HashMap<String, Vec<usize>>,
    macro_imports: HashSet<String>,
}

/// The binders a local scope introduces, by name, each list sorted by where
/// the binding becomes visible.
type LocalBindings = HashMap<String, Vec<LocalBinding>>;

#[derive(Debug)]
struct LocalBinding {
    owner: SyntaxRange,
    start: usize,
    end: usize,
}

// Match the walk's pattern classification, including its attribute behavior.
fn local_names<E>(
    pattern: Node<'_>,
    source: &str,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<HashSet<String>, E> {
    let charge: &mut dyn FnMut(usize) -> Result<(), E> = charge;
    let mut names = HashSet::default();
    // One traversal per owner pattern answers every identifier's climb.
    let mut reachable: HashMap<usize, HashSet<usize>> = HashMap::default();
    let mut pending = vec![pattern];
    while let Some(node) = pending.pop() {
        charge(1)?;
        if matches!(node.kind(), "identifier" | "shorthand_field_identifier")
            && pattern_binding_identifier_with(node, charge, &mut |owner, target, charge| {
                let ids = match reachable.entry(owner.id()) {
                    std::collections::hash_map::Entry::Occupied(ids) => ids.into_mut(),
                    std::collections::hash_map::Entry::Vacant(slot) => {
                        slot.insert(pattern_binding_identifier_ids(owner, charge)?)
                    }
                };
                Ok(ids.contains(&target.id()))
            })?
        {
            names.insert(crate::declarations::rust_node_text(node, source).to_owned());
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    Ok(names)
}

fn prepare_locals<E>(
    scope: Node<'_>,
    source: &str,
    charge: &mut impl FnMut(usize) -> Result<(), E>,
) -> Result<HashMap<String, Vec<LocalBinding>>, E> {
    let mut candidates = Vec::new();
    match scope.kind() {
        "block" => {
            for raw in scope.named_children(&mut scope.walk()) {
                charge(1)?;
                let binding = unwrap_attributes(raw);
                if binding.kind() == "let_declaration"
                    && let Some(pattern) = binding.child_by_field_name("pattern")
                {
                    candidates.push((binding, pattern, binding.end_byte(), usize::MAX));
                }
            }
        }
        "function_item" | "closure_expression" => {
            if let Some(parameters) = scope.child_by_field_name("parameters") {
                for raw in parameters.named_children(&mut parameters.walk()) {
                    charge(1)?;
                    let parameter = unwrap_attributes(raw);
                    candidates.push((
                        parameter,
                        parameter
                            .child_by_field_name("pattern")
                            .unwrap_or(parameter),
                        0,
                        usize::MAX,
                    ));
                }
            }
        }
        "match_arm" | "for_expression" => {
            if let Some(pattern) = scope.child_by_field_name("pattern") {
                let interval = if scope.kind() == "for_expression" {
                    scope
                        .child_by_field_name("body")
                        .map(|body| (body.start_byte(), body.end_byte()))
                } else {
                    Some((pattern.end_byte(), usize::MAX))
                };
                if let Some((start, end)) = interval {
                    candidates.push((scope, pattern, start, end));
                }
            }
        }
        "if_expression" | "while_expression" => {
            if let Some(body) = scope
                .child_by_field_name("consequence")
                .or_else(|| scope.child_by_field_name("body"))
                && let Some(condition) = scope.child_by_field_name("condition")
            {
                let mut pending = vec![condition];
                while let Some(node) = pending.pop() {
                    charge(1)?;
                    if node.kind() == "let_condition" {
                        if let Some(pattern) = node.child_by_field_name("pattern") {
                            candidates.push((node, pattern, body.start_byte(), body.end_byte()));
                        }
                    } else if matches!(node.kind(), "let_chain" | "parenthesized_expression") {
                        pending.extend(node.named_children(&mut node.walk()));
                    }
                }
            }
        }
        _ => {}
    }
    let mut result: HashMap<String, Vec<LocalBinding>> = HashMap::default();
    for (owner, pattern, start, end) in candidates {
        let mut names = local_names(pattern, source, charge)?;
        if owner.kind() == "self_parameter" {
            names.insert("self".into());
        }
        for name in names {
            let entries = result.entry(name).or_default();
            if scope.kind() == "block" || entries.is_empty() {
                entries.push(LocalBinding {
                    owner: SyntaxRange::of(owner),
                    start,
                    end,
                });
            }
        }
    }
    Ok(result)
}

impl std::ops::Deref for ScopeEvents {
    type Target = ScopeTables;
    fn deref(&self) -> &Self::Target {
        static EMPTY: std::sync::OnceLock<ScopeTables> = std::sync::OnceLock::new();
        self.tables
            .as_deref()
            .unwrap_or_else(|| EMPTY.get_or_init(ScopeTables::default))
    }
}

#[derive(Debug, Default)]
pub(super) struct ScopeArena {
    scopes: Vec<ScopeEvents>,
    /// Local scopes that introduce at least one binder, keyed by the scope
    /// node's range and kind. A query climbs the use site's own ancestors, as
    /// the walk does, so its cost follows the site's depth.
    locals: HashMap<(ByteKey, &'static str), LocalBindings>,
}

fn normalized(name: &str) -> &str {
    brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name)
}

impl ScopeArena {
    // This table is separate from the selection scopes. Local-only scopes must
    // not change the compact selection chains or their bounded proof costs.
    pub(super) fn add_locals<E>(
        &mut self,
        node: Node<'_>,
        source: &str,
        charge: &mut impl FnMut(usize) -> Result<(), E>,
    ) -> Result<(), E> {
        if !matches!(
            node.kind(),
            "source_file"
                | "block"
                | "function_item"
                | "closure_expression"
                | "match_arm"
                | "for_expression"
                | "if_expression"
                | "while_expression"
        ) {
            return Ok(());
        }
        charge(1)?;
        let bindings = prepare_locals(node, source, charge)?;
        if !bindings.is_empty() {
            let syntax = SyntaxRange::of(node);
            self.locals.insert((syntax.bytes, syntax.kind), bindings);
        }
        Ok(())
    }

    pub(super) fn add<F, E, A>(
        &mut self,
        node: Node<'_>,
        parent: Option<usize>,
        source: &str,
        charge: &mut F,
        attributes_known: &mut A,
    ) -> Result<usize, E>
    where
        F: FnMut(usize) -> Result<(), E>,
        A: FnMut(Node<'_>, &mut F) -> Result<bool, E>,
    {
        let syntax = SyntaxRange::of(node);
        let mut scope = ScopeEvents {
            syntax,
            parent,
            ancestor_known: !node.is_error()
                && !node.is_missing()
                && !matches!(node.kind(), "macro_invocation" | "macro_definition")
                && type_site_attributes_unconditional_bounded(node, source, charge)?,
            inner_known: rust_scope_inner_attributes_known_bounded(node, source, charge)?,
            prelude_known: rust_scope_prelude_attributes_bounded(node, source, charge)?,
            module_boundary: rust_lexical_scope_is_module_boundary(node),
            hazards: Vec::new(),
            item_free: ScopeItemFree::default(),
            tables: None,
        };
        let mut tables = ScopeTables::default();
        // Record direct root-binding hazards during the existing child walk.
        // Impl/trait declaration lists and expression-position macros do not
        // introduce items into one of these lexical scopes.
        let hazard_scope = node.kind() == "block" || scope.module_boundary;
        // The visitor only turns declarations into selection events for these
        // three scope kinds, so only they need an item-free inventory.
        let item_free_scope = matches!(node.kind(), "block" | "declaration_list" | "source_file");
        let mut item_free = ScopeItemFree::default();
        let mut derive_candidates: HashSet<usize> = HashSet::default();
        let mut use_bindings: std::collections::HashMap<
            (usize, usize),
            Vec<crate::imports::RustUseBinding>,
        > = std::collections::HashMap::default();
        let mut child_positions = HashMap::default();
        for (index, raw_child) in node.named_children(&mut node.walk()).enumerate() {
            let child = unwrap_attributes(raw_child);
            if hazard_scope {
                charge(1)?;
                // One classifier per position: a block holds statements, a module
                // holds items.
                let mut hazard = if node.kind() == "block" {
                    rust_block_statement_macro(raw_child)
                } else {
                    rust_item_macro_invocation(child)
                };
                if !hazard && child.kind() == "use_declaration" {
                    let leaves =
                        crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
                            child,
                            source,
                            &mut *charge,
                        )?;
                    hazard = leaves
                        .iter()
                        .any(|leaf| leaf.import.binding_name().is_glob());
                    if item_free_scope {
                        // One parse feeds both the hazard and the item-free
                        // inventory of this child.
                        use_bindings.insert(
                            (child.start_byte(), child.end_byte()),
                            leaves
                                .into_iter()
                                .map(|leaf| {
                                    crate::imports::RustUseBinding::from_import(leaf.import)
                                })
                                .collect(),
                        );
                    }
                }
                if hazard {
                    // A hazard sits in a scope that also holds the path being
                    // resolved, so every ancestor of the hazard's scope is an
                    // ancestor of the path and its cfg is already part of the
                    // path's own activation. Relative to that path only the
                    // hazard's own attributes matter: the statement's, plus the
                    // one on an attributed expression inside it (`m!();` with
                    // the attribute on the call). This reads O(own attributes)
                    // and charges them, instead of walking every ancestor.
                    let mut condition = hazard_own_cfg_condition(child, source, &mut *charge)?;
                    if child.kind() == "expression_statement"
                        && let Some(expression) = child.named_child(0)
                        && unwrap_attributes(expression).id() != expression.id()
                    {
                        condition = RustCfgCondition::conjunction([
                            condition,
                            hazard_own_cfg_condition(
                                unwrap_attributes(expression),
                                source,
                                &mut *charge,
                            )?,
                        ]);
                    }
                    scope.hazards.push(condition);
                }
            }
            if item_free_scope {
                collect_item_free_child_bounded(
                    raw_child,
                    node.kind() == "block",
                    source,
                    &mut *charge,
                    &mut item_free,
                    &mut derive_candidates,
                    &mut use_bindings,
                )?;
            }
            child_positions.insert((child.start_byte(), child.end_byte()), index);
        }
        let no_items: HashSet<_> = node
            .named_children(&mut node.walk())
            .map(unwrap_attributes)
            .filter(|item| rust_item_macro_invocation(*item))
            .map(|item| item.id())
            .collect();
        let mut accept_attributes = |item: Node<'_>, charge: &mut F| -> Result<bool, E> {
            // A bare-builtin-derive item is indexed as a guarded position
            // instead of aborting the scope. The query decides from its own
            // guards whether that item is admissible, so an unguarded caller
            // still stops at the same position with the same answer.
            if derive_candidates.contains(&item.id()) {
                charge(1)?;
                return Ok(true);
            }
            attributes_known(item, charge)
        };
        let mut last_child = 0;
        let result = visit_rust_lexical_scope_with_attributes(
            node,
            charge,
            &mut |event, poll| {
                let child_index = match &event {
                    RustLexicalSelectionEvent::Item(item)
                    | RustLexicalSelectionEvent::Import(item, _) => {
                        let index = child_positions[&(item.start_byte(), item.end_byte())];
                        last_child = index + 1;
                        index
                    }
                    RustLexicalSelectionEvent::ScopeEnd => node.named_child_count(),
                    _ => 0,
                };
                let (name, event) = match event {
                    RustLexicalSelectionEvent::Ancestor(_) => unreachable!(),
                    RustLexicalSelectionEvent::Parameter(parameter) => (
                        parameter.child_by_field_name("name").map(|name| {
                            normalized(crate::declarations::rust_node_text(name, source)).to_owned()
                        }),
                        IndexedEvent::Parameter(SyntaxRange::of(parameter)),
                    ),
                    RustLexicalSelectionEvent::Item(item) if rust_item_macro_invocation(item) => {
                        (None, IndexedEvent::Macro(SyntaxRange::of(item)))
                    }
                    RustLexicalSelectionEvent::Item(item)
                        if derive_candidates.contains(&item.id()) =>
                    {
                        // Every-name position only: a guarded item is checked
                        // for every queried name, in source order, exactly like
                        // a macro invocation.
                        (None, IndexedEvent::GuardedItem(SyntaxRange::of(item)))
                    }
                    RustLexicalSelectionEvent::Item(item) => {
                        if item.kind() == "foreign_mod_item" {
                            let mut names = HashSet::new();
                            if let Some(body) = item.child_by_field_name("body") {
                                for member in body.named_children(&mut body.walk()) {
                                    poll(0)?;
                                    let member = unwrap_attributes(member);
                                    if matches!(
                                        member.kind(),
                                        "function_signature_item" | "static_item"
                                    ) && let Some(name) = member.child_by_field_name("name")
                                    {
                                        names.insert(
                                            normalized(crate::declarations::rust_node_text(
                                                name, source,
                                            ))
                                            .to_owned(),
                                        );
                                    }
                                }
                            }
                            tables
                                .foreign
                                .insert((item.start_byte(), item.end_byte()), names);
                        }

                        let name = item.child_by_field_name("name").map(|name| {
                            normalized(crate::declarations::rust_node_text(name, source)).to_owned()
                        });
                        // Macro definitions block the flat binding proof for every name.
                        let name = if matches!(item.kind(), "macro_definition" | "foreign_mod_item")
                        {
                            None
                        } else {
                            name
                        };
                        if name.is_none()
                            && !matches!(item.kind(), "macro_definition" | "foreign_mod_item")
                        {
                            return Ok(ControlFlow::<()>::Continue(()));
                        }
                        (name, IndexedEvent::Item(SyntaxRange::of(item)))
                    }
                    RustLexicalSelectionEvent::Import(item, leaf) => {
                        let name = match leaf.binding_name() {
                            RustImportBindingName::Named(name) => {
                                Some(normalized(&name).to_owned())
                            }
                            _ => None,
                        };
                        (
                            name,
                            IndexedEvent::Import(SyntaxRange::of(item), leaf.clone()),
                        )
                    }
                    RustLexicalSelectionEvent::ScopeEnd => (None, IndexedEvent::End),
                };
                let position = tables.events.len();
                if let Some(name) = name {
                    tables.named.entry(name).or_default().push(position);
                } else {
                    tables.every.push(position);
                }
                tables.child_indices.push(child_index);
                tables.events.push(event);
                Ok(ControlFlow::<()>::Continue(()))
            },
            &no_items,
            &mut accept_attributes,
            &mut |parameter, charge| {
                type_site_attributes_unconditional_bounded(parameter, source, charge)
            },
            &mut |item, charge| {
                crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
                    item, source, charge,
                )
                .map(|leaves| {
                    leaves
                        .into_iter()
                        .map(|leaf| crate::imports::RustUseBinding::from_import(leaf.import))
                        .collect()
                })
            },
            &mut |_| {},
        )?;
        scope.item_free = item_free;
        if matches!(result, ControlFlow::Break(RustLexicalSelection::Unknown)) {
            tables.every.push(tables.events.len());
            tables.child_indices.push(last_child);
            tables.events.push(IndexedEvent::Unknown);
        }
        // Only true suffix flags on named items can affect selection. Absence
        // means false; other children still contribute to the suffix verdict.
        if node.kind() == "block" {
            let children: Vec<_> = node.named_children(&mut node.walk()).collect();
            let mut opaque = false;
            for child in children.iter().rev() {
                if child.child_by_field_name("name").is_some() && opaque {
                    tables
                        .later_opaque
                        .insert((child.start_byte(), child.end_byte()), true);
                }
                opaque |= child.has_error()
                    || child.kind() == "macro_invocation"
                    || (child.kind() == "expression_statement"
                        && child
                            .named_child(0)
                            .is_some_and(|n| n.kind() == "macro_invocation"));
            }
        }
        // Macro lookup inspects direct children of every ancestor, not only item scopes.
        for item in node.named_children(&mut node.walk()) {
            if item.kind() == "macro_definition" {
                if let Some(name) = item.child_by_field_name("name") {
                    tables
                        .macros
                        .entry(
                            normalized(crate::declarations::rust_node_text(name, source))
                                .to_owned(),
                        )
                        .or_default()
                        .push(item.end_byte());
                }
            } else if item.kind() == "use_declaration" {
                for import in
                    crate::imports::rust_imports_with_visibility_from_use_declaration_bounded(
                        item,
                        source,
                        &mut *charge,
                    )?
                {
                    if !import.import.module_self
                        && let RustImportBindingName::Named(name) = import.import.binding_name()
                    {
                        tables.macro_imports.insert(normalized(&name).to_owned());
                    }
                }
            }
        }
        // A foreign block contributes only to names it actually declares.
        // This avoids replaying unrelated foreign blocks for each value use.
        for position in 0..tables.events.len() {
            if let IndexedEvent::Item(range) = &tables.events[position]
                && range.kind == "foreign_mod_item"
            {
                for name in &tables.foreign[&range.bytes] {
                    tables
                        .named
                        .entry(normalized(name).to_owned())
                        .or_default()
                        .push(position);
                }
            }
        }
        tables.every.retain(|position| !matches!(&tables.events[*position], IndexedEvent::Item(range) if range.kind == "foreign_mod_item"));
        for positions in tables.named.values_mut() {
            positions.sort_unstable();
        }
        if matches!(tables.events.as_slice(), [IndexedEvent::End]) {
            tables.events = Vec::new();
            tables.child_indices = Vec::new();
            tables.every = Vec::new();
        }
        if !tables.events.is_empty()
            || !tables.later_opaque.is_empty()
            || !tables.macros.is_empty()
            || !tables.macro_imports.is_empty()
            || !tables.foreign.is_empty()
        {
            scope.tables = Some(Box::new(tables));
        }
        if scope.tables.is_none()
            && scope.hazards.is_empty()
            && scope.item_free.is_empty()
            && scope.ancestor_known
            && scope.inner_known
            && scope.prelude_known.is_ok()
            && !scope.module_boundary
            && !matches!(node.kind(), "impl_item" | "trait_item")
            && let Some(parent) = parent
        {
            return Ok(parent);
        }
        let id = self.scopes.len();
        self.scopes.push(scope);
        Ok(id)
    }

    fn positions<'a>(&'a self, id: usize, name: &str) -> impl Iterator<Item = usize> + 'a {
        let scope = &self.scopes[id];
        let mut named = scope
            .named
            .get(normalized(name))
            .into_iter()
            .flatten()
            .copied()
            .peekable();
        let mut every = scope.every.iter().copied().peekable();
        std::iter::from_fn(move || {
            if every.peek().is_none() || (named.peek().is_some() && named.peek() < every.peek()) {
                named.next()
            } else {
                every.next()
            }
        })
    }

    // Named AST ranges are nested or disjoint, and construction is preorder.
    // The last scope starting before the site either contains it or has a
    // containing ancestor. Ordinary syntax nodes need no retained entry.
    fn containing(&self, bytes: ByteKey) -> usize {
        let mut id = self
            .scopes
            .partition_point(|scope| scope.syntax.bytes.0 <= bytes.0)
            .checked_sub(1)
            .expect("site starts inside the indexed root");
        while self.scopes[id].syntax.bytes.1 < bytes.1 {
            id = self.scopes[id]
                .parent
                .expect("site ends inside the indexed root");
        }
        id
    }

    /// The innermost retained scope that contains `node` itself. A retained
    /// node scope (an impl or trait item) would return itself, so an item query
    /// starts from its parent instead.
    fn containing_scope_of(&self, node: Node<'_>) -> usize {
        let id = self.containing((node.start_byte(), node.end_byte()));
        let scope = &self.scopes[id];
        if scope.syntax.bytes == (node.start_byte(), node.end_byte())
            && scope.syntax.kind == node.kind()
        {
            scope.parent.unwrap_or(id)
        } else {
            id
        }
    }

    /// The retained scopes from the one holding `byte` outward, ending with the
    /// enclosing module's own scope (child modules do not inherit their parent's
    /// root bindings): each scope's byte range and the cfg of every glob import
    /// or macro invocation in it that could supply a name.
    pub(super) fn scope_hazards_at(
        &self,
        byte: usize,
    ) -> Vec<((usize, usize), Vec<RustCfgCondition>)> {
        let mut scopes = Vec::new();
        let mut current = Some(self.containing((byte, byte + 1)));
        while let Some(id) = current {
            let scope = &self.scopes[id];
            scopes.push((scope.syntax.bytes, scope.hazards.clone()));
            if scope.module_boundary {
                break;
            }
            current = scope.parent;
        }
        scopes
    }

    fn node_id(&self, node: Node<'_>) -> usize {
        let key = (node.start_byte(), node.end_byte());
        let mut id = self.containing(key);
        while self.scopes[id].syntax.kind != node.kind() {
            id = self.scopes[id]
                .parent
                .expect("retained wrapper is an ancestor");
            debug_assert_eq!(self.scopes[id].syntax.bytes, key);
        }
        id
    }

    pub(super) fn retained_bytes(&self) -> usize {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::{allocated_table_slot_bytes, allocated_vec_slot_bytes};
        let string = |value: &String| allocation_size(value.capacity());
        allocated_table_slot_bytes::<(String, Vec<LocalBinding>)>(self.locals.capacity())
            + self
                .locals
                .values()
                .map(|bindings| {
                    allocated_table_slot_bytes::<(String, Vec<LocalBinding>)>(bindings.capacity())
                        + bindings
                            .values()
                            .map(allocated_vec_slot_bytes)
                            .sum::<usize>()
                        + bindings.keys().map(string).sum::<usize>()
                })
                .sum::<usize>()
            // ScopeEvents includes the inline external-root hazard flag.
            + allocated_vec_slot_bytes(&self.scopes)
            + self
                .scopes
                .iter()
                .map(|scope| {
                    scope
                        .tables
                        .as_ref()
                        .map_or(0, |_| allocation_size(std::mem::size_of::<ScopeTables>()))
                        + allocated_vec_slot_bytes(&scope.events)
                        + allocated_vec_slot_bytes(&scope.child_indices)
                        + allocated_table_slot_bytes::<(String, Vec<usize>)>(scope.named.capacity())
                        + scope
                            .named
                            .values()
                            .map(allocated_vec_slot_bytes)
                            .sum::<usize>()
                        + scope.named.keys().map(string).sum::<usize>()
                        + allocated_vec_slot_bytes(&scope.every)
                        + hazard_bytes(&scope.hazards)
                        + scope.item_free.retained_bytes()
                        + allocated_table_slot_bytes::<(ByteKey, bool)>(
                            scope.later_opaque.capacity(),
                        )
                        + allocated_table_slot_bytes::<(ByteKey, HashSet<String>)>(
                            scope.foreign.capacity(),
                        )
                        + scope
                            .foreign
                            .values()
                            .map(|names| {
                                allocated_table_slot_bytes::<String>(names.capacity())
                                    + names.iter().map(string).sum::<usize>()
                            })
                            .sum::<usize>()
                        + allocated_table_slot_bytes::<(String, Vec<usize>)>(
                            scope.macros.capacity(),
                        )
                        + scope
                            .macros
                            .values()
                            .map(allocated_vec_slot_bytes)
                            .sum::<usize>()
                        + scope.macros.keys().map(string).sum::<usize>()
                        + allocated_table_slot_bytes::<String>(scope.macro_imports.capacity())
                        + scope.macro_imports.iter().map(string).sum::<usize>()
                        + scope
                            .events
                            .iter()
                            .map(|event| match event {
                                IndexedEvent::Import(_, leaf) => leaf.retained_bytes(),
                                _ => 0,
                            })
                            .sum::<usize>()
                })
                .sum::<usize>()
    }
    #[cfg(test)]
    fn breakdown(&self) -> Vec<(&'static str, usize)> {
        use brokk_bifrost_core::allocation_size::allocation_size;
        use brokk_bifrost_core::hash::{allocated_table_slot_bytes, allocated_vec_slot_bytes};
        let string = |value: &String| allocation_size(value.capacity());
        let mut result = vec![
            ("arena", allocated_vec_slot_bytes(&self.scopes)),
            ("links (implicit in sorted arena)", 0),
            ("table headers", 0),
            ("event rows", 0),
            ("child indices", 0),
            ("per-name map slots", 0),
            ("per-name strings", 0),
            ("per-name position lists", 0),
            ("all-name positions", 0),
            ("suffix slots", 0),
            ("foreign map/set slots", 0),
            ("foreign strings", 0),
            ("macro map/set slots", 0),
            ("macro strings", 0),
            ("macro ends", 0),
            ("import projections", 0),
            ("local binding tables", 0),
            ("item-free inventory", 0),
        ];
        result[16].1 =
            allocated_table_slot_bytes::<(String, Vec<LocalBinding>)>(self.locals.capacity())
                + self
                    .locals
                    .values()
                    .map(|bindings| {
                        allocated_table_slot_bytes::<(String, Vec<LocalBinding>)>(
                            bindings.capacity(),
                        ) + bindings
                            .values()
                            .map(allocated_vec_slot_bytes)
                            .sum::<usize>()
                            + bindings.keys().map(string).sum::<usize>()
                    })
                    .sum::<usize>();
        for scope in &self.scopes {
            result[17].1 += scope.item_free.retained_bytes();
            result[2].1 += scope
                .tables
                .as_ref()
                .map_or(0, |_| allocation_size(std::mem::size_of::<ScopeTables>()));
            result[3].1 += allocated_vec_slot_bytes(&scope.events);
            result[4].1 += allocated_vec_slot_bytes(&scope.child_indices);
            result[5].1 +=
                allocated_table_slot_bytes::<(String, Vec<usize>)>(scope.named.capacity());
            result[6].1 += scope.named.keys().map(string).sum::<usize>();
            result[7].1 += scope
                .named
                .values()
                .map(allocated_vec_slot_bytes)
                .sum::<usize>();
            result[8].1 += allocated_vec_slot_bytes(&scope.every) + hazard_bytes(&scope.hazards);
            result[9].1 +=
                allocated_table_slot_bytes::<(ByteKey, bool)>(scope.later_opaque.capacity());
            result[10].1 +=
                allocated_table_slot_bytes::<(ByteKey, HashSet<String>)>(scope.foreign.capacity())
                    + scope
                        .foreign
                        .values()
                        .map(|names| allocated_table_slot_bytes::<String>(names.capacity()))
                        .sum::<usize>();
            result[11].1 += scope.foreign.values().flatten().map(string).sum::<usize>();
            result[12].1 +=
                allocated_table_slot_bytes::<(String, Vec<usize>)>(scope.macros.capacity())
                    + allocated_table_slot_bytes::<String>(scope.macro_imports.capacity());
            result[13].1 += scope
                .macros
                .keys()
                .chain(scope.macro_imports.iter())
                .map(string)
                .sum::<usize>();
            result[14].1 += scope
                .macros
                .values()
                .map(allocated_vec_slot_bytes)
                .sum::<usize>();
            result[15].1 += scope
                .events
                .iter()
                .map(|event| match event {
                    IndexedEvent::Import(_, leaf) => leaf.retained_bytes(),
                    _ => 0,
                })
                .sum::<usize>();
        }
        assert_eq!(
            result.iter().map(|(_, bytes)| *bytes).sum::<usize>(),
            self.retained_bytes()
        );
        result
    }
}

/// The cfg a node's own outer attributes write, with `cfg_attr` unknown. Each
/// attribute visited is charged to the builder's budget.
fn hazard_own_cfg_condition<F, E>(
    node: Node<'_>,
    source: &str,
    charge: &mut F,
) -> Result<RustCfgCondition, E>
where
    F: FnMut(usize) -> Result<(), E>,
{
    charge(outer_attributes(node).count())?;
    Ok(
        if crate::syntax::item_has_path_attribute(node, source, "cfg_attr") {
            RustCfgCondition::Unknown
        } else {
            rust_cfg_condition(node, source)
        },
    )
}

fn hazard_bytes(hazards: &Vec<RustCfgCondition>) -> usize {
    brokk_bifrost_core::hash::allocated_vec_slot_bytes(hazards)
        + hazards
            .iter()
            .map(RustCfgCondition::allocated_retained_bytes)
            .sum::<usize>()
}

/// A borrowed plain parse and its matching projection. Production preparation
/// will construct this pairing rather than looking up the source per query.
pub struct RustPlainScope<'tree> {
    root: Node<'tree>,
    source: &'tree str,
    index: PlainIndex<'tree>,
}

/// The existing byte-keyed projection, held by a request's native file owner.
#[derive(Clone)]
pub struct RustPlainScopeProjection {
    index: Arc<Accounted<SourceCached<RustLexicalScopeIndex>>>,
    source_sha256: [u8; 32],
}
impl RustPlainScopeProjection {
    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + scope_index_retained_bytes(&self.index)
    }
}

enum PlainIndex<'tree> {
    Cached(Arc<Accounted<SourceCached<RustLexicalScopeIndex>>>),
    #[cfg_attr(not(test), allow(dead_code))]
    Oracle(&'tree RustLexicalScopeIndex),
}

impl std::ops::Deref for PlainIndex<'_> {
    type Target = RustLexicalScopeIndex;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Cached(index) => index,
            Self::Oracle(index) => index,
        }
    }
}

impl std::fmt::Debug for RustPlainScope<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RustPlainScope")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl<'tree> RustPlainScope<'tree> {
    /// Keep the already built index with the immutable source that owns it.
    pub fn projection(
        &self,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
    ) -> RustPlainScopeProjection {
        assert_eq!(
            self.root.id(),
            prepared.tree().root_node().id(),
            "scope projection belongs to this prepared tree"
        );
        let index = match &self.index {
            PlainIndex::Cached(index) => index,
            PlainIndex::Oracle(_) => {
                unreachable!("the walk oracle is never retained as prepared inputs")
            }
        };
        RustPlainScopeProjection {
            index: Arc::clone(index),
            source_sha256: prepared.source_sha256(),
        }
    }

    pub fn from_projection(
        prepared: &'tree brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        projection: &RustPlainScopeProjection,
    ) -> Self {
        assert_eq!(
            prepared.source_sha256(),
            projection.source_sha256,
            "retained scope projection belongs to this source content"
        );
        Self {
            root: prepared.tree().root_node(),
            source: prepared.source(),
            index: PlainIndex::Cached(Arc::clone(&projection.index)),
        }
    }

    /// Seal a source-keyed projection to an admitted whole-file parse.
    /// Ranges are resolved in this prepared tree's node identity space.
    pub fn new(
        prepared: &'tree brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        caches: &RustLexicalCaches,
    ) -> Self {
        Self::new_bounded(prepared, caches, &mut |_| {
            Ok::<_, std::convert::Infallible>(())
        })
        .unwrap()
    }

    pub fn new_bounded<F, E>(
        prepared: &'tree brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        caches: &RustLexicalCaches,
        charge: &mut F,
    ) -> Result<Self, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        Ok(Self {
            root: prepared.tree().root_node(),
            source: prepared.source(),
            index: PlainIndex::Cached(rust_lexical_scope_index_for_prepared(
                caches, prepared, charge,
            )?),
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        root: Node<'tree>,
        source: &'tree str,
        index: &'tree RustLexicalScopeIndex,
    ) -> Self {
        Self {
            root,
            source,
            index: PlainIndex::Oracle(index),
        }
    }

    pub fn root(&self) -> Node<'tree> {
        self.root
    }

    pub fn source(&self) -> &'tree str {
        self.source
    }

    /// The item-free facts of the item's containing scopes, innermost first,
    /// ending with and including the nearest module boundary.
    pub fn item_free_scope_chain(
        &self,
        item: Node<'_>,
    ) -> Vec<crate::item_free::RustItemFreeScopeStep<'_>> {
        self.index.item_free_scope_chain(item)
    }

    /// The same facts for every scope enclosing the item, up to the file root.
    pub fn item_free_enclosing_chain(
        &self,
        item: Node<'_>,
    ) -> Vec<crate::item_free::RustItemFreeScopeStep<'_>> {
        self.index.item_free_enclosing_chain(item)
    }

    /// Fragment queries retain the walk until their owners carry indexes.
    /// The constructor already establishes the whole-file parse identity.
    pub fn contains(&self, node: Node<'_>) -> bool {
        brokk_bifrost_core::analyzer::tree_walk::root_node(node).id() == self.root.id()
    }

    /// Select the nearest local with one charged scope and binary search per level.
    pub fn local_binding_at<E>(
        &self,
        site: Node<'tree>,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<Node<'tree>>, E> {
        if !self.contains(site) {
            return rust_value_binding_at_bounded(site, self.source, charge);
        }
        let arena = &self.index.arena;
        let name = crate::declarations::rust_node_text(site, self.source);
        let byte = site.start_byte();
        let mut current = site.parent();
        while let Some(scope) = current {
            charge(1)?;
            if let Some(bindings) = arena
                .locals
                .get(&((scope.start_byte(), scope.end_byte()), scope.kind()))
                .and_then(|bindings| bindings.get(name))
            {
                charge(1)?;
                let end = bindings.partition_point(|binding| binding.start <= byte);
                if end > 0 && byte < bindings[end - 1].end {
                    return Ok(Some(self.resolve(bindings[end - 1].owner)));
                }
            }
            // Nested function items cannot capture an enclosing value scope.
            if scope.kind() == "function_item" {
                return Ok(None);
            }
            current = scope.parent();
        }
        Ok(None)
    }

    /// Resolve a local binding while treating raw and ordinary Rust names as
    /// the same name. A foreign node is conservatively treated as occupied.
    pub fn local_binding_at_normalized<E>(
        &self,
        site: Node<'tree>,
        charge: &mut dyn FnMut(usize) -> Result<(), E>,
    ) -> Result<Option<Node<'tree>>, E> {
        if !self.contains(site) {
            return Ok(Some(site));
        }
        let name = normalized(crate::declarations::rust_node_text(site, self.source));
        charge(name.len().saturating_add(2))?;
        let raw_name = format!("r#{name}");
        let byte = site.start_byte();
        let mut current = site.parent();
        while let Some(scope) = current {
            charge(1)?;
            if let Some(bindings) = self
                .index
                .arena
                .locals
                .get(&((scope.start_byte(), scope.end_byte()), scope.kind()))
            {
                let mut selected: Option<&LocalBinding> = None;
                for spelling in [name, raw_name.as_str()] {
                    charge(spelling.len().saturating_add(1))?;
                    if normalized(spelling) != name {
                        continue;
                    }
                    let Some(rows) = bindings.get(spelling) else {
                        continue;
                    };
                    let (mut start, mut end) = (0, rows.len());
                    while start < end {
                        charge(1)?;
                        let middle = start + (end - start) / 2;
                        if rows[middle].start <= byte {
                            start = middle + 1;
                        } else {
                            end = middle;
                        }
                    }
                    let end = start;
                    if end > 0 {
                        let candidate = &rows[end - 1];
                        if byte < candidate.end
                            && selected.is_some_and(|previous| {
                                candidate.start == previous.start
                                    && (candidate.owner.bytes != previous.owner.bytes
                                        || candidate.owner.kind != previous.owner.kind)
                            })
                        {
                            return Ok(Some(site));
                        }
                        if byte < candidate.end
                            && selected.is_none_or(|previous| candidate.start > previous.start)
                        {
                            selected = Some(candidate);
                        }
                    }
                }
                if let Some(binding) = selected {
                    return Ok(Some(binding.owner.resolve_bounded(self.root, charge)?));
                }
            }
            if scope.kind() == "function_item" {
                return Ok(None);
            }
            current = scope.parent();
        }
        Ok(None)
    }

    pub fn pattern_name<F, E>(
        &self,
        node: Node<'tree>,
        charge: &mut F,
    ) -> Result<RustPatternName, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if !self.contains(node) {
            return rust_pattern_name_bounded(self.root, self.source, node, charge);
        }
        rust_pattern_name_bounded_with_feed(self.root, self.source, node, charge, self)
    }

    pub fn value_at<F, E>(
        &self,
        node: Node<'tree>,
        charge: &mut F,
    ) -> Result<RustValueName<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.value_at_with_import_path(node, charge, &mut |_| {})
    }

    /// Observe only the import chosen by the same indexed/walk value selector.
    /// This exposes its structured path without a second inventory scan.
    pub fn value_at_with_import_path<F, E>(
        &self,
        node: Node<'tree>,
        charge: &mut F,
        on_import: &mut dyn FnMut(&[String]),
    ) -> Result<RustValueName<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if self.contains(node) {
            rust_value_name_bounded_with_feed(self.root, self.source, node, charge, self, on_import)
        } else {
            rust_value_name_bounded_with_feed(
                self.root,
                self.source,
                node,
                charge,
                &RustWalkScope,
                on_import,
            )
        }
    }

    pub fn flat_binding_at<F, E>(&self, node: Node<'tree>, charge: &mut F) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if self.contains(node) {
            self.flat_binding(node.byte_range(), charge)
        } else {
            rust_pattern_identifier_binding_bounded(self.root, self.source, node, charge)
        }
    }

    pub fn primitive_at<F, E>(&self, node: Node<'tree>, charge: &mut F) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if self.contains(node) {
            self.primitive(node.byte_range(), charge)
        } else {
            rust_primitive_type_is_unbound_bounded(self.root, self.source, node, charge)
        }
    }

    pub fn owner_item_at<F, E>(
        &self,
        node: Node<'tree>,
        name: &str,
        charge: &mut F,
    ) -> Result<Option<Node<'tree>>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if !self.contains(node) {
            return rust_value_owner_item_bounded(self.root, self.source, node, name, charge);
        }
        Ok(match self.type_head(node, name, charge)? {
            RustTypeHead::Item(item) => Some(item),
            _ => None,
        })
    }

    pub(crate) fn type_head<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        charge: &mut F,
    ) -> Result<RustTypeHead<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.type_head_with_memo(site, name, &RustTypeHeadMemo::default(), charge)
    }

    pub(crate) fn type_head_with_memo<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        memo: &RustTypeHeadMemo,
        charge: &mut F,
    ) -> Result<RustTypeHead<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.type_head_selection_with_memo(site, name, memo, charge, None)
            .map(|selection| selection.head)
    }

    pub(crate) fn type_head_selection_with_memo<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        memo: &RustTypeHeadMemo,
        charge: &mut F,
        mut glob_absence: Option<RustGlobAbsenceOracle<'_>>,
    ) -> Result<RustTypeHeadSelection<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.type_head_selection_with_memo_ref(site, name, memo, charge, &mut glob_absence)
    }

    /// The same selection with the glob oracle borrowed, so one selected
    /// oracle can serve every lookup of one standard-path proof.
    pub(crate) fn type_head_selection_with_memo_ref<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        memo: &RustTypeHeadMemo,
        charge: &mut F,
        glob_absence: &mut Option<RustGlobAbsenceOracle<'_>>,
    ) -> Result<RustTypeHeadSelection<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.type_head_with_attributes(site, name, charge, memo, glob_absence, |scope| {
            scope
                .inner_known
                .then_some(())
                .ok_or(RustTypeAuthorityUnknown::OpaqueScope)
        })
    }

    pub(crate) fn prelude_type_head<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        charge: &mut F,
    ) -> Result<RustTypeHeadSelection<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.type_head_with_attributes(
            site,
            name,
            charge,
            &RustTypeHeadMemo::default(),
            &mut None,
            |scope| scope.prelude_known,
        )
    }

    fn type_head_with_attributes<F, E>(
        &self,
        site: Node<'tree>,
        name: &str,
        charge: &mut F,
        memo: &RustTypeHeadMemo,
        glob_absence: &mut Option<RustGlobAbsenceOracle<'_>>,
        attributes: impl Fn(&ScopeEvents) -> Result<(), RustTypeAuthorityUnknown>,
    ) -> Result<RustTypeHeadSelection<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        charge(0)?;
        let arena = &self.index.arena;
        if site.has_error() || site.is_missing() {
            return Ok(type_head_unknown(RustTypeAuthorityUnknown::OpaqueScope));
        }
        let mut current = Some(arena.containing((site.start_byte(), site.end_byte())));
        let mut chain = Vec::new();
        while let Some(id) = current {
            charge(1)?;
            let scope = &arena.scopes[id];
            if !scope.ancestor_known {
                return Ok(type_head_unknown(RustTypeAuthorityUnknown::OpaqueScope));
            }
            chain.push(id);
            current = scope.parent;
        }
        for &id in &chain {
            if let Err(reason) = attributes(&arena.scopes[id]) {
                return Ok(type_head_unknown(reason));
            }
        }
        for id in chain {
            let scope = &arena.scopes[id];
            if let Some(head) = rust_scope_type_head_with_feed(
                self.resolve(scope.syntax),
                self.source,
                name,
                memo,
                charge,
                glob_absence,
                self,
            )? {
                return Ok(head);
            }
            if scope.module_boundary {
                break;
            }
        }
        Ok(unbound_type_head(name))
    }

    fn resolve(&self, syntax: SyntaxRange) -> Node<'tree> {
        syntax.resolve(self.root)
    }

    fn site(&self, bytes: std::ops::Range<usize>) -> Node<'tree> {
        let node = self
            .root
            .descendant_for_byte_range(bytes.start, bytes.end)
            .expect("site belongs to paired parse");
        debug_assert_eq!(node.byte_range(), bytes);
        node
    }

    pub fn value<F, E>(
        &self,
        bytes: std::ops::Range<usize>,
        charge: &mut F,
    ) -> Result<RustValueName<'tree>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        rust_value_name_bounded_with_feed(
            self.root,
            self.source,
            self.site(bytes),
            charge,
            self,
            &mut |_| {},
        )
    }
    pub fn flat_binding<F, E>(
        &self,
        bytes: std::ops::Range<usize>,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        rust_pattern_identifier_binding_bounded_with_feed(
            self.root,
            self.source,
            self.site(bytes),
            charge,
            self,
        )
    }
    pub fn pattern<F, E>(
        &self,
        bytes: std::ops::Range<usize>,
        charge: &mut F,
    ) -> Result<(RustLexicalSelection<RustPatternName>, bool, bool), E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        rust_pattern_name_selection_bounded_with_feed(
            self.root,
            self.source,
            self.site(bytes),
            charge,
            self,
        )
    }
    pub fn primitive<F, E>(&self, bytes: std::ops::Range<usize>, charge: &mut F) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        self.primitive_unbound(self.root, self.source, self.site(bytes), charge)
    }

    /// All-ancestor macro chain, unlike item lookup which stops at a module.
    pub fn macro_bound(&self, bytes: std::ops::Range<usize>, name: &str) -> bool {
        let arena = &self.index.arena;
        let mut current = arena.scopes[arena.containing((bytes.start, bytes.end))].parent;
        while let Some(id) = current {
            let scope = &arena.scopes[id];
            if scope
                .macros
                .get(normalized(name))
                .is_some_and(|ends| ends.partition_point(|end| *end <= bytes.start) > 0)
                || (crate::format_args::rust_logging_macro("log", name).is_none()
                    && scope.macro_imports.contains(normalized(name)))
            {
                return true;
            }
            current = scope.parent;
        }
        false
    }
}

impl RustLexicalScopeIndex {
    /// The item-free facts of every scope enclosing the item, innermost first,
    /// up to the file root. A module attribute macro can rewrite a whole
    /// subtree, so callers that certify an item need the whole chain.
    pub fn item_free_enclosing_chain(
        &self,
        item: Node<'_>,
    ) -> Vec<crate::item_free::RustItemFreeScopeStep<'_>> {
        let arena = &self.arena;
        let mut current = Some(arena.containing_scope_of(item));
        let mut steps = Vec::new();
        while let Some(id) = current {
            let scope = &arena.scopes[id];
            steps.push(crate::item_free::RustItemFreeScopeStep {
                item_free: &scope.item_free,
                module_boundary: scope.module_boundary,
            });
            current = scope.parent;
        }
        steps
    }

    /// The same chain ending with and including the nearest module boundary:
    /// the scopes whose bindings the item can see.
    pub fn item_free_scope_chain(
        &self,
        item: Node<'_>,
    ) -> Vec<crate::item_free::RustItemFreeScopeStep<'_>> {
        let mut chain = self.item_free_enclosing_chain(item);
        if let Some(end) = chain.iter().position(|step| step.module_boundary) {
            chain.truncate(end + 1);
        }
        chain
    }
}

// Generic methods keep the callback bodies identical across the walk and index.
#[allow(clippy::too_many_arguments)]
pub(super) trait RustScopeFeed<'tree> {
    fn visit<F, E, T>(
        &self,
        root: Node<'tree>,
        source: &str,
        site: Node<'tree>,
        name: &str,
        charge: &mut F,
        select: impl for<'p> FnMut(
            RustLexicalSelectionEvent<'tree, 'p>,
            &mut F,
        ) -> Result<ControlFlow<T>, E>,
    ) -> Result<RustLexicalSelection<T>, E>
    where
        F: FnMut(usize) -> Result<(), E>;
    fn scope<F, E, T>(
        &self,
        scope: Node<'tree>,
        source: &str,
        name: &str,
        charge: &mut F,
        select: &mut impl for<'p> FnMut(
            RustLexicalSelectionEvent<'tree, 'p>,
            &mut F,
        ) -> Result<ControlFlow<T>, E>,
        no_items: &HashSet<usize>,
    ) -> Result<ControlFlow<RustLexicalSelection<T>>, E>
    where
        F: FnMut(usize) -> Result<(), E>;
    fn foreign_occupied<F, E>(
        &self,
        item: Node<'tree>,
        source: &str,
        name: &str,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>;
    fn later_opaque<F, E>(&self, item: Node<'tree>, charge: &mut F) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>;
    fn primitive_unbound<F, E>(
        &self,
        root: Node<'tree>,
        source: &str,
        ty: Node<'tree>,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>;
    fn glob_head_may_be_block_local<F, E>(
        &self,
        use_declaration: Node<'tree>,
        path: &[String],
        leading_absolute: bool,
        no_items: &HashSet<usize>,
        source: &str,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>;
}

pub(super) struct RustWalkScope;
impl<'tree> RustScopeFeed<'tree> for RustWalkScope {
    fn visit<F, E, T>(
        &self,
        root: Node<'tree>,
        source: &str,
        site: Node<'tree>,
        _name: &str,
        charge: &mut F,
        select: impl for<'p> FnMut(
            RustLexicalSelectionEvent<'tree, 'p>,
            &mut F,
        ) -> Result<ControlFlow<T>, E>,
    ) -> Result<RustLexicalSelection<T>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        visit_rust_lexical_selection_bounded(root, source, site, charge, select)
    }
    fn scope<F, E, T>(
        &self,
        scope: Node<'tree>,
        source: &str,
        _name: &str,
        charge: &mut F,
        select: &mut impl for<'p> FnMut(
            RustLexicalSelectionEvent<'tree, 'p>,
            &mut F,
        ) -> Result<ControlFlow<T>, E>,
        no_items: &HashSet<usize>,
    ) -> Result<ControlFlow<RustLexicalSelection<T>>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        visit_rust_lexical_scope_with_no_items(scope, source, charge, select, no_items)
    }
    fn foreign_occupied<F, E>(
        &self,
        item: Node<'tree>,
        source: &str,
        name: &str,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if let Some(body) = item.child_by_field_name("body") {
            for member in body.named_children(&mut body.walk()) {
                charge(1)?;
                let member = unwrap_attributes(member);
                if matches!(member.kind(), "function_signature_item" | "static_item")
                    && member.child_by_field_name("name").is_some_and(|n| {
                        crate::imports::rust_binding_name_matches(
                            crate::declarations::rust_node_text(n, source),
                            name,
                        )
                    })
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    fn later_opaque<F, E>(&self, item: Node<'tree>, charge: &mut F) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if item.parent().is_some_and(|scope| scope.kind() == "block") {
            let mut later = item.next_named_sibling();
            while let Some(statement) = later {
                charge(1)?;
                if statement.has_error()
                    || statement.kind() == "macro_invocation"
                    || (statement.kind() == "expression_statement"
                        && statement
                            .named_child(0)
                            .is_some_and(|child| child.kind() == "macro_invocation"))
                {
                    return Ok(true);
                }
                later = statement.next_named_sibling();
            }
        }
        Ok(false)
    }
    fn primitive_unbound<F, E>(
        &self,
        root: Node<'tree>,
        source: &str,
        ty: Node<'tree>,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        rust_primitive_type_is_unbound_bounded(root, source, ty, charge)
    }
    fn glob_head_may_be_block_local<F, E>(
        &self,
        use_declaration: Node<'tree>,
        path: &[String],
        leading_absolute: bool,
        no_items: &HashSet<usize>,
        source: &str,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        rust_glob_head_may_be_block_local_bounded(
            use_declaration,
            path,
            leading_absolute,
            no_items,
            source,
            charge,
        )
    }
}

impl<'tree> RustScopeFeed<'tree> for RustPlainScope<'tree> {
    fn visit<F, E, T>(
        &self,
        _root: Node<'tree>,
        _source: &str,
        site: Node<'tree>,
        name: &str,
        charge: &mut F,
        mut select: impl for<'p> FnMut(
            RustLexicalSelectionEvent<'tree, 'p>,
            &mut F,
        ) -> Result<ControlFlow<T>, E>,
    ) -> Result<RustLexicalSelection<T>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        charge(0)?;
        let arena = &self.index.arena;
        if site.has_error() || site.is_missing() {
            return Ok(RustLexicalSelection::Unknown);
        }
        let start = arena.containing((site.start_byte(), site.end_byte()));
        let mut current = Some(start);
        let mut chain = Vec::new();
        while let Some(id) = current {
            charge(1)?;
            let scope = &arena.scopes[id];
            if !scope.ancestor_known {
                return Ok(RustLexicalSelection::Unknown);
            }
            if let ControlFlow::Break(value) = select(
                RustLexicalSelectionEvent::Ancestor(self.resolve(scope.syntax)),
                charge,
            )? {
                return Ok(RustLexicalSelection::Selected(value));
            }
            chain.push(id);
            current = scope.parent;
        }
        if chain.iter().any(|id| !arena.scopes[*id].inner_known) {
            return Ok(RustLexicalSelection::Unknown);
        }
        for id in chain {
            let scope = &arena.scopes[id];
            if let ControlFlow::Break(selection) = self.scope(
                self.resolve(scope.syntax),
                self.source,
                name,
                charge,
                &mut select,
                &HashSet::new(),
            )? {
                return Ok(selection);
            }
            if scope.module_boundary {
                break;
            }
        }
        charge(0)?;
        Ok(RustLexicalSelection::Complete)
    }
    fn scope<F, E, T>(
        &self,
        scope: Node<'tree>,
        _source: &str,
        name: &str,
        charge: &mut F,
        select: &mut impl for<'p> FnMut(
            RustLexicalSelectionEvent<'tree, 'p>,
            &mut F,
        ) -> Result<ControlFlow<T>, E>,
        no_items: &HashSet<usize>,
    ) -> Result<ControlFlow<RustLexicalSelection<T>>, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let scope_node = scope;
        let arena = &self.index.arena;
        let scope = &arena.scopes[arena.node_id(scope)];
        for position in arena.positions(arena.node_id(scope_node), name) {
            charge(1)?;
            let event = match &scope.events[position] {
                IndexedEvent::Unknown => {
                    return Ok(ControlFlow::Break(RustLexicalSelection::Unknown));
                }
                IndexedEvent::Macro(range) => {
                    let item = self.resolve(*range);
                    if !no_items.contains(&item.id())
                        && !item
                            .named_child(0)
                            .is_some_and(|child| no_items.contains(&child.id()))
                    {
                        return Ok(ControlFlow::Break(RustLexicalSelection::Unknown));
                    }
                    RustLexicalSelectionEvent::Item(item)
                }
                IndexedEvent::Parameter(range) => {
                    RustLexicalSelectionEvent::Parameter(self.resolve(*range))
                }
                IndexedEvent::Item(range) => RustLexicalSelectionEvent::Item(self.resolve(*range)),
                IndexedEvent::GuardedItem(range) => {
                    let item = self.resolve(*range);
                    if !no_items.contains(&item.id()) {
                        return Ok(ControlFlow::Break(RustLexicalSelection::Unknown));
                    }
                    RustLexicalSelectionEvent::Item(item)
                }
                IndexedEvent::Import(range, leaf) => {
                    RustLexicalSelectionEvent::Import(self.resolve(*range), leaf)
                }
                IndexedEvent::End => RustLexicalSelectionEvent::ScopeEnd,
            };
            if let ControlFlow::Break(value) = select(event, charge)? {
                return Ok(ControlFlow::Break(RustLexicalSelection::Selected(value)));
            }
        }
        Ok(ControlFlow::Continue(()))
    }
    fn foreign_occupied<F, E>(
        &self,
        item: Node<'tree>,
        _source: &str,
        name: &str,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        charge(1)?;
        let arena = &self.index.arena;
        let id = arena.containing((item.start_byte(), item.end_byte()));
        let mut parent = Some(id);
        while let Some(id) = parent {
            if let Some(names) = arena.scopes[id]
                .foreign
                .get(&(item.start_byte(), item.end_byte()))
            {
                return Ok(names.contains(normalized(name)));
            }
            parent = arena.scopes[id].parent;
        }
        unreachable!("foreign event retains its declared member names")
    }

    fn later_opaque<F, E>(&self, item: Node<'tree>, charge: &mut F) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        charge(1)?;
        let arena = &self.index.arena;
        if !item.parent().is_some_and(|parent| parent.kind() == "block") {
            return Ok(false);
        }
        let key = (item.start_byte(), item.end_byte());
        let mut current = Some(arena.containing(key));
        while let Some(id) = current {
            if let Some(opaque) = arena.scopes[id].later_opaque.get(&key) {
                return Ok(*opaque);
            }
            current = arena.scopes[id].parent;
        }
        Ok(false)
    }

    fn primitive_unbound<F, E>(
        &self,
        _root: Node<'tree>,
        _source: &str,
        ty: Node<'tree>,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        let name = crate::declarations::rust_node_text(ty, self.source);
        Ok(matches!(
            self.type_head(ty, name, charge)?,
            RustTypeHead::Unbound
        ))
    }

    fn glob_head_may_be_block_local<F, E>(
        &self,
        use_declaration: Node<'tree>,
        path: &[String],
        leading_absolute: bool,
        no_items: &HashSet<usize>,
        source: &str,
        charge: &mut F,
    ) -> Result<bool, E>
    where
        F: FnMut(usize) -> Result<(), E>,
    {
        if brokk_bifrost_core::analyzer::tree_walk::root_node(use_declaration).id()
            != self.root.id()
        {
            return rust_glob_head_may_be_block_local_bounded(
                use_declaration,
                path,
                leading_absolute,
                no_items,
                source,
                charge,
            );
        }
        charge(1)?;
        if leading_absolute {
            return Ok(false);
        }
        let Some(head) = path.first().map(String::as_str) else {
            return Ok(false);
        };
        if head == "crate" {
            return Ok(false);
        }
        let anchored_relative = matches!(head, "super" | "self");
        let arena = &self.index.arena;
        let use_bytes = use_declaration.byte_range();
        let mut current = Some(arena.containing((use_bytes.start, use_bytes.end)));
        while let Some(id) = current {
            charge(1)?;
            let scope = &arena.scopes[id];
            if scope.module_boundary {
                if scope.syntax.kind == "declaration_list" {
                    let mut ancestor = self.resolve(scope.syntax).parent();
                    while let Some(node) = ancestor {
                        charge(1)?;
                        if node.kind() == "block" {
                            return Ok(true);
                        }
                        ancestor = node.parent();
                    }
                }
                break;
            }
            if anchored_relative {
                current = scope.parent;
                continue;
            }
            if matches!(scope.syntax.kind, "block" | "declaration_list") {
                let scope_node = self.resolve(scope.syntax);
                if scope_node.has_error() || scope_node.is_missing() {
                    return Ok(true);
                }
                if let Some(tables) = scope.tables.as_deref() {
                    let mut skipped_self = false;
                    for position in arena.positions(id, head) {
                        charge(1)?;
                        match &tables.events[position] {
                            IndexedEvent::Unknown => return Ok(true),
                            IndexedEvent::Macro(range) => {
                                let item = self.resolve(*range);
                                if !no_items.contains(&item.id())
                                    && !item
                                        .named_child(0)
                                        .is_some_and(|child| no_items.contains(&child.id()))
                                {
                                    return Ok(true);
                                }
                            }
                            IndexedEvent::Item(range) => {
                                if is_type_namespace_item(self.resolve(*range)) {
                                    return Ok(true);
                                }
                            }
                            IndexedEvent::GuardedItem(range) => {
                                let item = self.resolve(*range);
                                if !no_items.contains(&item.id()) {
                                    return Ok(true);
                                }
                                if is_type_namespace_item(item)
                                    && item.child_by_field_name("name").is_some_and(|name| {
                                        crate::imports::rust_binding_name_matches(
                                            crate::declarations::rust_node_text(name, source),
                                            head,
                                        )
                                    })
                                {
                                    return Ok(true);
                                }
                            }
                            IndexedEvent::Import(range, leaf) => match leaf.binding_name() {
                                RustImportBindingName::Glob => {
                                    if !skipped_self
                                        && range.byte_range() == use_bytes
                                        && leaf.path() == path
                                        && leaf.leading_absolute() == leading_absolute
                                    {
                                        skipped_self = true;
                                    } else {
                                        return Ok(true);
                                    }
                                }
                                RustImportBindingName::Named(_) => return Ok(true),
                                _ => {}
                            },
                            IndexedEvent::Parameter(_) | IndexedEvent::End => {}
                        }
                    }
                }
            }
            current = scope.parent;
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized_local_lookup_selects_raw_and_ordinary_bindings() {
        let source = "fn f(r#depth: usize, cb: fn(usize)) { let r#cb = cb; cb(depth); }";
        let tree = parse_rust_tree_uncached(source).unwrap();
        let root = tree.root_node();
        let index = RustLexicalScopeIndex::new(root, source);
        let scope = RustPlainScope::for_test(root, source, &index);
        for (text, expected) in [("cb(depth)", "let_declaration"), ("depth)", "parameter")] {
            let start = source.rfind(text).unwrap();
            let length = if text.starts_with("cb") { 2 } else { 5 };
            let site = root
                .descendant_for_byte_range(start, start + length)
                .unwrap();
            let binding = scope
                .local_binding_at_normalized(site, &mut |_| Ok::<_, ()>(()))
                .unwrap()
                .unwrap();
            assert_eq!(binding.kind(), expected);
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "20c05cc4767d: normalized lookup scanned every unrelated local binding"
    )]
    fn normalized_local_lookup_uses_both_spelling_keys_without_scanning_the_scope() {
        let unrelated = (0..512)
            .map(|index| format!("let p{index} = 0;"))
            .collect::<String>();
        let source =
            format!("fn f() {{ {unrelated} let r#depth = 0; let depth = 1; r#depth; depth; }}");
        let tree = parse_rust_tree_uncached(&source).unwrap();
        let root = tree.root_node();
        let index = RustLexicalScopeIndex::new(root, &source);
        let scope = RustPlainScope::for_test(root, &source, &index);
        let expected = source.find("let depth = 1").unwrap();
        for spelling in ["r#depth;", "depth;"] {
            let start = source.rfind(spelling).unwrap();
            let site = root
                .descendant_for_byte_range(start, start + spelling.len() - 1)
                .unwrap();
            let mut work = 0usize;
            let binding = scope
                .local_binding_at_normalized(site, &mut |entries| {
                    work += entries;
                    Ok::<_, ()>(())
                })
                .unwrap()
                .unwrap();
            assert_eq!(binding.start_byte(), expected);
            assert!(work < 128, "unrelated locals increased lookup work: {work}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14334: glob absence lost primitive identity and guarded results could leak into base proofs"
    )]
    fn primitive_glob_guards_preserve_leaf_identity_and_restore_base_proofs() {
        for (source, proved, asks_glob) in [
            ("use crate::clean::*; fn f(v: u8) {}", true, true),
            (
                "use crate::{clean::*, other::*}; fn f(v: u8) {}",
                true,
                true,
            ),
            (
                "#[cfg(any())] use crate::clean::*; fn f(v: u8) {}",
                false,
                false,
            ),
            (
                "use crate::clean::*; type u8 = u32; fn f(v: u8) {}",
                false,
                false,
            ),
            ("use crate::clean::*; fn f<u8>(v: u8) {}", false, false),
            (
                "use crate::clean::*; fn f(v: u8) { println!(\"hello\"); }",
                true,
                true,
            ),
        ] {
            let tree = parse_rust_tree_uncached(source).unwrap();
            let root = tree.root_node();
            let index = RustLexicalScopeIndex::new(root, source);
            let paired = RustPlainScope::for_test(root, source, &index);
            let mut pending = vec![root];
            let mut site = None;
            let mut guards = HashSet::new();
            let mut absences = HashSet::new();
            while let Some(node) = pending.pop() {
                if node.kind() == "primitive_type"
                    && crate::declarations::rust_node_text(node, source) == "u8"
                    && node
                        .parent()
                        .is_some_and(|parent| parent.kind() == "parameter")
                {
                    site = Some(node);
                }
                if node.kind() == "macro_invocation" {
                    guards.insert(node.id());
                }
                if node.kind() == "use_declaration" {
                    for import in crate::imports::rust_imports_from_use_declaration(node, source) {
                        if import.is_wildcard {
                            let path = import.path.expect("structured glob path");
                            absences.insert(RustGlobTypeName {
                                declaration_start_byte: path.declaration_start_byte,
                                path: path.segments,
                                name: "u8".to_owned(),
                            });
                        }
                    }
                }
                pending.extend(node.named_children(&mut node.walk()));
            }
            let site = site.expect("parameter primitive");
            let memo = RustTypeHeadMemo::default();
            let check = |absences: Option<&HashSet<RustGlobTypeName>>| {
                let mut charge = |_| Ok::<_, std::convert::Infallible>(());
                let asked = std::cell::Cell::new(false);
                let mut prove = |_: usize, key: &RustGlobTypeName| {
                    asked.set(true);
                    absences.is_some_and(|keys| keys.contains(key))
                };
                let walked = rust_type_head_selection_at_bounded(
                    root,
                    source,
                    site,
                    "u8",
                    &memo,
                    &mut charge,
                    absences
                        .map(|_| &mut prove as &mut dyn FnMut(usize, &RustGlobTypeName) -> bool),
                )
                .unwrap();
                let indexed = paired
                    .type_head_selection_with_memo(
                        site,
                        "u8",
                        &memo,
                        &mut charge,
                        absences.map(|_| {
                            &mut prove as &mut dyn FnMut(usize, &RustGlobTypeName) -> bool
                        }),
                    )
                    .unwrap();
                if absences.is_some() {
                    assert_eq!(asked.get(), asks_glob, "irrelevant glob proof: {source}");
                }
                let unbound = matches!(walked.head, RustTypeHead::Unbound);
                assert_eq!(
                    unbound,
                    matches!(indexed.head, RustTypeHead::Unbound),
                    "{source}"
                );
                unbound
            };
            assert!(!check(None), "native proof: {source}");
            let wrong_name: HashSet<_> = absences
                .iter()
                .cloned()
                .map(|mut absence| {
                    absence.name = "u16".to_owned();
                    absence
                })
                .collect();
            memo.with_no_items_macros(guards.clone(), || {
                assert!(!check(Some(&wrong_name)), "different type name: {source}");
            });
            let mut partial = absences.clone();
            partial.remove(absences.iter().next().expect("at least one glob"));
            memo.with_no_items_macros(guards.clone(), || {
                assert!(!check(Some(&partial)), "one unproved leaf: {source}");
            });
            memo.with_no_items_macros(guards, || {
                assert!(!check(None), "warm source-only refusal: {source}");
                assert_eq!(check(Some(&absences)), proved, "guarded proof: {source}");
                assert_eq!(
                    check(Some(&absences)),
                    proved,
                    "guarded repeated proof: {source}"
                );
                assert!(
                    !check(None),
                    "selected proof did not enter native memo: {source}"
                );
            });
            assert!(!check(None), "base memo restored: {source}");
        }
    }

    // Building the index must not re-prove test-attribute unshadowing for each
    // #[test] item: that walk scans the whole module, so per-item calls make
    // the build quadratic in the number of tests.
    #[test]
    fn lexical_scope_test_attribute_build_is_linear() {
        let measure = |n| {
            let source = (0..n)
                .map(|i| format!("#[test] fn t{i}() {{}}"))
                .collect::<String>();
            let tree = parse_rust_tree_uncached(&source).unwrap();
            let mut work = 0;
            RustLexicalScopeIndex::new_bounded(tree.root_node(), &source, &mut |amount| {
                work += amount;
                Ok::<_, ()>(())
            })
            .unwrap();
            work
        };
        let small = measure(100);
        let large = measure(200);
        assert!(
            large > small * 19 / 10 && large < small * 21 / 10,
            "{small} -> {large}"
        );
    }

    #[test]
    fn lexical_scope_index_resolves_independent_prepared_tree() {
        use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect};
        use brokk_bifrost_core::analyzer::prepared_syntax::{
            PreparedSourceOrigin, PreparedSyntaxSource, PreparedSyntaxTree,
        };
        let source = "const C:i32=1; fn f(){ f(); C; let x=0; x; }";
        let tree = parse_rust_tree_uncached(source).unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::from(source)),
            tree,
            brokk_bifrost_core::text_utils::compute_line_starts(source),
            LanguageDialect::Standard(Language::Rust),
            PreparedSourceOrigin::Disk,
        );
        let caches = RustLexicalCaches::new(&RetentionBudget::for_tests());
        // Warm the cache from its own parse of the same source, so the handle
        // must resolve another parse's index into this prepared tree.
        rust_lexical_scope_index_with(&caches, source);
        let scope = RustPlainScope::new(&prepared, &caches);
        let root = prepared.tree().root_node();
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            pending.extend(node.named_children(&mut node.walk()));
            if node.kind() != "identifier" {
                continue;
            }
            let mut free = |_| Ok::<_, ()>(());
            assert_eq!(
                scope
                    .local_binding_at(node, &mut free)
                    .unwrap()
                    .map(|n| n.id()),
                rust_value_binding_at_bounded(node, source, &mut free)
                    .unwrap()
                    .map(|n| n.id()),
                "local binding at {node:?}"
            );
            let name = crate::declarations::rust_node_text(node, source);
            assert_eq!(
                rust_value_owner_item_bounded(root, source, node, name, &mut free)
                    .unwrap()
                    .map(|n| n.id()),
                scope
                    .owner_item_at(node, name, &mut free)
                    .unwrap()
                    .map(|n| n.id()),
            );
            let before = rust_value_name_bounded(root, source, node, &mut free).unwrap();
            let after = scope.value(node.byte_range(), &mut free).unwrap();
            assert_eq!(format!("{before:?}"), format!("{after:?}"));
            if let RustValueName::Callable(item) = after {
                assert_eq!(
                    brokk_bifrost_core::analyzer::tree_walk::root_node(item).id(),
                    root.id()
                );
            }
            assert_eq!(
                rust_pattern_name_selection_bounded(root, source, node, &mut free).unwrap(),
                scope.pattern(node.byte_range(), &mut free).unwrap(),
            );
            assert_eq!(
                rust_pattern_identifier_binding_bounded(root, source, node, &mut free).unwrap(),
                scope.flat_binding(node.byte_range(), &mut free).unwrap(),
            );
        }
    }

    // Build only the unchanged M2 selection projection, omitting M3a's
    // independent local table. This checks the integration's parent links.
    fn m2_arena_without_locals(root: Node<'_>, source: &str) -> ScopeArena {
        let mut free = |_| Ok::<_, ()>(());
        let mut nodes = Vec::new();
        let mut parents = Vec::new();
        let mut ids = HashMap::default();
        let mut pending = vec![(root, None)];
        while let Some((node, parent)) = pending.pop() {
            let id = nodes.len();
            nodes.push(node);
            parents.push(parent);
            ids.insert(node.id(), id);
            pending.extend(
                node.named_children(&mut node.walk())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .map(|child| (child, Some(id))),
            );
        }
        let attributes = crate::syntax::RustAttributeGroups::prepare(&nodes, &mut free).unwrap();
        let test_scopes = canonical_test_scopes(&nodes, &parents, &ids, source, &mut free).unwrap();
        let ancestry = RustCanonicalParents {
            nodes: &nodes,
            parents: &parents,
            ids: &ids,
        };
        let mut arena = ScopeArena::default();
        let mut pending = vec![(root, None)];
        while let Some((node, parent)) = pending.pop() {
            let id = arena
                .add(node, parent, source, &mut free, &mut |item, charge| {
                    canonical_scope_attributes_known(
                        item,
                        source,
                        &test_scopes,
                        &ancestry,
                        &attributes,
                        charge,
                    )
                })
                .unwrap();
            pending.extend(
                node.named_children(&mut node.walk())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .map(|child| (child, Some(id))),
            );
        }
        arena
    }

    #[test]
    fn lexical_scope_index_matches_walk_oracle() {
        let corpus = [
            "const C:i32=1; fn f(){let x=C; {const C:i32=2; let C=0; C;} C;}",
            "fn f(){before(); fn before(){} after(); fn after(){} let x=0;}",
            "use dep::*; const C:i32=1; fn f(){let C=1; C; let x=0;}",
            "const C:i32=1; use dep::*; fn f(){let C=1; C; let x=0;}",
            "extern crate dep; fn f(){let x=0; x;}",
            "use dep::{C, f as call, self as d}; fn f(){let C=0; call(); let x=0;}",
            "use dep::C as r#type; fn f(){let r#type=0; r#type;}",
            "#[cfg(feature=\"x\")] const C:i32=1; fn f(){C;let x=0;}",
            "#[inline] fn call(){} #[doc=\"a\"] const C:i32=1; fn f(){call(); C;let x=0;}",
            "#[unknown] fn call(){} fn f(){call(); let x=0;}",
            "mod m{#![cfg(feature=\"x\")] fn f(){let x=0;x;}}",
            "#![allow(dead_code)] fn f(){let x=0;x;}",
            "fn f(){const C:i32=1; m!(); C; let x=0;}",
            "fn f(){const C:i32=1; let broken = ; C; let x=0;}",
            "m!{} const C:i32=1;fn f(){C;let x=0;}",
            "const C:i32=1;m!{} fn f(){C;let x=0;}",
            "const C:i32=1; mod m{fn f(){C;let x=0;} mod n{fn g(){let x=0; C;}}}",
            "struct S; impl S{const C:i32=1; fn f(){let C=0;C;let x=0;}}",
            "trait T{const C:i32; fn f(){let C=0;C;let x=0;}}",
            "fn f<T,const C:usize>(){C;let C=0;let x=0;}",
            "fn f<i32>(){const C:i32=1; C; let x=0;}",
            "type i32=u32; const C:i32=1;fn f(){C;let x=0;}",
            "type i32=u32; type i32=u64; const C:i32=1;fn f(){C;let x=0;}",
            "extern \"C\" {fn foreign(); static S:i32;} fn f(){foreign();S;let x=0;}",
            "#[cfg(feature=\"x\")] extern \"C\" {fn foreign(); static S:i32;} fn f(){foreign();S;let x=0;}",
            "fn f(){before!(); macro_rules! before{()=>{}} before!(); after!(); macro_rules! after{()=>{}} after!();}",
            "use dep::named; fn f(){named!(); missing!();} mod m{fn g(){named!();}}",
            "fn f(){macro_rules! local{()=>{}} mod m{fn g(){local!();}}}",
            "fn f(){let (mut x,y)=(0,1); match y{None=>(),C=>(),z=>()} x;}",
            "fn f(){struct C{} C;let C=0;} const C:i32=1;",
            "fn f(){macro_rules! m{()=>{}} let unrelated=0;}",
            "fn f(mut x:i32){let x=x; #[cfg(any())] let x=x; m!(); {let Some(x)=Some(x) else {x;return;}; x;} if let Some(x)=Some(x) && let Some(y)=Some(x){x;y;}else{x;} while let Some(x)=Some(x) && let Some(y)=Some(x){x;y;} for (x,y) in xs{x;y;} match x{Some(x)|Some(x) if x>0=>{x;}, _=>x}; let c=|x|{let y=x; move |z|{x;y;z;}}; fn inner(){x;} }",
            "const C:(i32,bool)=(1,true); fn f(){C;let x=0;}",
            "struct S; m!(); struct T; fn f(){S;T;}",
        ];
        let mut sites = 0usize;
        let mut macros = 0usize;
        let mut fragments = 0usize;
        let tests = (0..32)
            .map(|i| format!("#[test] fn t{i}() {{ C; let x=0; }}"))
            .collect::<String>();
        let extra = [
            format!("const C:i32=1; {tests} mod nested {{ {tests} }}"),
            format!(
                "macro_rules! test {{()=>{{}}}} const C:i32=1; {tests} mod nested {{ {tests} }}"
            ),
            format!("use dep::*; const C:i32=1; {tests} mod nested {{ {tests} }}"),
        ];
        for source in corpus.into_iter().chain(extra.iter().map(String::as_str)) {
            let tree = parse_rust_tree_uncached(source).unwrap();
            let fragment = tree
                .root_node()
                .named_children(&mut tree.root_node().walk())
                .find(|node| node.kind() == "function_item")
                .map(|node| parse_rust_range_tree(source, node.range()).unwrap());
            fragments += usize::from(fragment.is_some());
            for tree in std::iter::once(&tree).chain(fragment.as_ref()) {
                let root = tree.root_node();
                let index = RustLexicalScopeIndex::new(root, source);
                let m2 = m2_arena_without_locals(root, source);
                let shape = |arena: &ScopeArena| {
                    arena
                        .scopes
                        .iter()
                        .map(|scope| (scope.syntax.bytes, scope.syntax.kind, scope.parent))
                        .collect::<Vec<_>>()
                };
                assert_eq!(
                    shape(&index.arena),
                    shape(&m2),
                    "M2 scope count/ranges/parents changed: {source}"
                );
                let paired = RustPlainScope::for_test(root, source, &index);
                let exports = crate::macro_matcher::ExportedMacroDefinitions::from_candidates(
                    Vec::new(),
                    source,
                );
                let mut pending = vec![root];
                while let Some(node) = pending.pop() {
                    if matches!(
                        node.kind(),
                        "identifier"
                            | "shorthand_field_identifier"
                            | "primitive_type"
                            | "mut_pattern"
                    ) {
                        sites += 1;
                        assert_eq!(paired.local_binding_at(node, &mut |_| Err(())), Err(()));
                        let mut free = |_| Ok::<_, ()>(());
                        assert_eq!(
                            paired
                                .local_binding_at(node, &mut free)
                                .unwrap()
                                .map(|n| n.id()),
                            rust_value_binding_at_bounded(node, source, &mut free)
                                .unwrap()
                                .map(|n| n.id()),
                            "local binding {source} at {node:?}"
                        );
                        let name = crate::declarations::rust_node_text(node, source);
                        let exemptions = root
                            .named_children(&mut root.walk())
                            .filter(|item| rust_item_macro_invocation(*item))
                            .map(|item| item.id())
                            .collect();
                        let memo = RustTypeHeadMemo::default();
                        memo.with_no_items_macros(exemptions, || {
                            let walk = rust_type_head_at_bounded(
                                root, source, node, name, &memo, &mut free,
                            )
                            .unwrap();
                            let indexed = paired
                                .type_head_with_memo(node, name, &memo, &mut free)
                                .unwrap();
                            assert_eq!(
                                format!("{walk:?}"),
                                format!("{indexed:?}"),
                                "guarded {source}"
                            );
                        });

                        let walk = rust_type_head_at_bounded(
                            root,
                            source,
                            node,
                            name,
                            &RustTypeHeadMemo::default(),
                            &mut free,
                        )
                        .unwrap();
                        let indexed = paired.type_head(node, name, &mut free).unwrap();
                        assert_eq!(
                            format!("{walk:?}"),
                            format!("{indexed:?}"),
                            "type head {source}"
                        );
                        let walk = rust_type_prelude_authority_at_bounded(
                            root,
                            source,
                            node,
                            name,
                            &RustTypeHeadMemo::default(),
                            &mut free,
                        )
                        .unwrap();
                        let indexed = paired.prelude_type_head(node, name, &mut free).unwrap();
                        assert_eq!(
                            format!("{walk:?}"),
                            format!("{indexed:?}"),
                            "prelude {source}"
                        );

                        assert_eq!(
                            rust_value_name_bounded(root, source, node, &mut free).unwrap(),
                            paired.value(node.byte_range(), &mut free).unwrap(),
                            "value {source}: {node:?}"
                        );
                        assert_eq!(
                            rust_pattern_identifier_binding_bounded(root, source, node, &mut free)
                                .unwrap(),
                            paired.flat_binding(node.byte_range(), &mut free).unwrap(),
                            "flat {source}: {node:?}"
                        );
                        assert_eq!(
                            rust_pattern_name_selection_bounded(root, source, node, &mut free)
                                .unwrap(),
                            paired.pattern(node.byte_range(), &mut free).unwrap(),
                            "pattern {source}: {node:?}"
                        );
                        assert_eq!(
                            rust_primitive_type_is_unbound_bounded(root, source, node, &mut free)
                                .unwrap(),
                            paired.primitive(node.byte_range(), &mut free).unwrap(),
                            "primitive {source}: {node:?}"
                        );
                    }
                    if node.kind() == "macro_invocation"
                        && let Some(name) =
                            crate::declarations::rust_unqualified_macro_invocation_name(
                                node, source,
                            )
                    {
                        macros += 1;
                        assert_eq!(
                            crate::macro_matcher::macro_invocation_is_locally_bound(
                                node, source, &exports, node
                            ),
                            paired.macro_bound(node.byte_range(), name),
                            "macro {source}: {node:?}"
                        );
                    }
                    pending.extend(node.named_children(&mut node.walk()));
                }
            }
        }
        // Measure retained capacities on a real large file without querying all
        // of its sites through the deliberately quadratic reference walk.
        let large = include_str!("../lexical_scope.rs");
        let tree = parse_rust_tree_uncached(large).unwrap();
        let mut build_charges = Vec::new();
        let index = RustLexicalScopeIndex::new_bounded(tree.root_node(), large, &mut |amount| {
            build_charges.push(amount);
            Ok::<_, ()>(())
        })
        .unwrap();
        // The build charges as it runs, so a budget below its total stops it
        // partway instead of after the whole index exists.
        let total: usize = build_charges.iter().sum();
        let largest = build_charges.iter().copied().max().unwrap();
        assert!(largest < total / 2, "{largest} of {total}");
        let mut charged = 0;
        assert!(
            RustLexicalScopeIndex::new_bounded(tree.root_node(), large, &mut |amount| {
                charged += amount;
                if charged > total / 2 { Err(()) } else { Ok(()) }
            })
            .is_err()
        );
        assert!(charged <= total / 2 + largest, "{charged} of {total}");
        let mut polls = 0;
        assert!(
            RustLexicalScopeIndex::new_bounded(tree.root_node(), large, &mut |_| {
                polls += 1;
                if polls == 2 { Err(()) } else { Ok(()) }
            })
            .is_err()
        );
        eprintln!("lexical_scope.rs breakdown: {:?}", index.arena.breakdown());
        let other = include_str!("../macro_matcher.rs");
        let other_tree = parse_rust_tree_uncached(other).unwrap();
        let other_index = RustLexicalScopeIndex::new(other_tree.root_node(), other);
        eprintln!(
            "macro_matcher.rs {} source bytes, {} table bytes; breakdown: {:?}",
            other.len(),
            other_index.arena.retained_bytes(),
            other_index.arena.breakdown()
        );
        eprintln!(
            "oracle: {} snippets plus {fragments} region fragments, {sites} selector sites, {macros} macro sites; lexical_scope.rs {} source bytes, {} new table bytes",
            corpus.len(),
            large.len(),
            index.arena.retained_bytes()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15679: block-local glob head consulted module-store absence oracle"
    )]
    fn block_local_glob_heads_refuse_module_store_oracle_before_consulting_it() {
        let refused_cases = [
            (
                "local enum shadows module",
                "mod E {} fn f() { enum E { A, B } use E::*; let _: i32 = 0; }",
            ),
            (
                "local mod shadows module and shadows i32",
                "mod m {} fn f() { mod m { pub type i32 = (); } use m::*; let _: i32 = 0; }",
            ),
            (
                "nested impl/fn inside block sees outer block enum (B3)",
                "mod E {} fn outer() { enum E { A } struct S; impl S { fn m() { use E::*; let _: i32 = 0; } } }",
            ),
            (
                "two unanchored globs in one block refuse each other (B5)",
                "mod a {} mod b {} fn f() { use a::*; use b::*; let _: i32 = 0; }",
            ),
            (
                "grouped sibling globs in one use refuse each other (B5)",
                "mod a {} mod b {} fn f() { use {a::*, b::*}; let _: i32 = 0; }",
            ),
            (
                "block-local named use binds head",
                "mod other { pub mod E {} } fn f() { use other::E; use E::*; let _: i32 = 0; }",
            ),
            (
                "outer block extern crate alias binds head across nested fn",
                "fn outer() { extern crate foo as E; fn inner() { use E::*; let _: i32 = 0; } }",
            ),
            (
                "block-local mod self-anchored glob refuses module oracle",
                "mod E {} fn outer() { mod local { pub enum E { A } use self::E::*; fn inner() { let _: i32 = 0; } } }",
            ),
            (
                "outer block item-position macro can define head",
                "mod E {} fn outer() { make_items!(); fn inner() { use E::*; let _: i32 = 0; } }",
            ),
            (
                "edition 2015 crate-relative unanchored glob refused conservatively when local item matches (B4)",
                "fn f() { struct E; use E::*; let _: i32 = 0; }",
            ),
        ];

        let allowed_cases = [
            (
                "single block-level glob with no local head consults oracle (B2)",
                "mod m { pub struct T; } fn f() { use m::*; let _: i32 = 0; }",
            ),
            (
                "crate-anchored glob bypasses block-local head",
                "mod E {} fn f() { enum E { A } use crate::E::*; let _: i32 = 0; }",
            ),
            (
                "leading-colon absolute glob bypasses block-local head",
                "mod E {} fn f() { enum E { A } use ::E::*; let _: i32 = 0; }",
            ),
            (
                "self-anchored glob bypasses block-local head",
                "mod E {} fn f() { enum E { A } use self::E::*; let _: i32 = 0; }",
            ),
            (
                "super-anchored glob bypasses block-local head",
                "mod outer { pub mod E {} pub fn f() { enum E { A } use super::E::*; let _: i32 = 0; } }",
            ),
        ];

        let run_case = |label: &str, source: &str, expect_consulted: bool| {
            let tree = parse_rust_tree_uncached(source).expect("valid Rust fixture");
            let root = tree.root_node();
            let index = RustLexicalScopeIndex::new(root, source);
            let paired = RustPlainScope::for_test(root, source, &index);
            let mut site = None;
            let mut pending = vec![root];
            while let Some(node) = pending.pop() {
                if node.kind() == "primitive_type"
                    && crate::declarations::rust_node_text(node, source) == "i32"
                {
                    site = Some(node);
                }
                pending.extend(node.named_children(&mut node.walk()));
            }
            let site = site.expect("i32 type site");
            let memo_walk = RustTypeHeadMemo::default();
            let mut charge = |_| Ok::<_, std::convert::Infallible>(());
            let asked_walk = std::cell::Cell::new(false);
            let mut prove_walk = |_: usize, _: &RustGlobTypeName| {
                asked_walk.set(true);
                true
            };
            let walked = rust_type_head_selection_at_bounded(
                root,
                source,
                site,
                "i32",
                &memo_walk,
                &mut charge,
                Some(&mut prove_walk as &mut dyn FnMut(usize, &RustGlobTypeName) -> bool),
            )
            .unwrap();
            let memo_index = RustTypeHeadMemo::default();
            let asked_index = std::cell::Cell::new(false);
            let mut prove_index = |_: usize, _: &RustGlobTypeName| {
                asked_index.set(true);
                true
            };
            let indexed = paired
                .type_head_selection_with_memo(
                    site,
                    "i32",
                    &memo_index,
                    &mut charge,
                    Some(&mut prove_index as &mut dyn FnMut(usize, &RustGlobTypeName) -> bool),
                )
                .unwrap();

            assert_eq!(
                asked_walk.get(),
                expect_consulted,
                "{label} (walk oracle consultation): {source}"
            );
            assert_eq!(
                asked_index.get(),
                expect_consulted,
                "{label} (indexed oracle consultation): {source}"
            );
            if expect_consulted {
                assert!(
                    matches!(walked.head, RustTypeHead::Unbound),
                    "{label}: walked should prove Unbound via oracle: {walked:?}"
                );
                assert!(
                    matches!(indexed.head, RustTypeHead::Unbound),
                    "{label}: indexed should prove Unbound via oracle: {indexed:?}"
                );
            } else {
                assert!(
                    matches!(
                        walked.authority,
                        RustTypeAuthority::Unknown(RustTypeAuthorityUnknown::OpenGlobInventory)
                    ),
                    "{label}: walked must refuse with OpenGlobInventory: {walked:?}"
                );
                assert!(
                    matches!(
                        indexed.authority,
                        RustTypeAuthority::Unknown(RustTypeAuthorityUnknown::OpenGlobInventory)
                    ),
                    "{label}: indexed must refuse with OpenGlobInventory: {indexed:?}"
                );
            }
        };

        for (label, source) in refused_cases {
            run_case(label, source, false);
        }
        for (label, source) in allowed_cases {
            run_case(label, source, true);
        }

        // A standalone macro invocation proven via `no_items_macros` to introduce
        // no items must not force the glob-head check to reject before consulting
        // the store oracle (both same-block and outer-block).
        for source in [
            "mod m { pub struct T; } fn f() { println!(\"hi\"); use m::*; let _: i32 = 0; }",
            "mod m { pub struct T; } fn outer() { println!(\"hi\"); fn inner() { use m::*; let _: i32 = 0; } }",
        ] {
            let tree = parse_rust_tree_uncached(source).expect("valid Rust fixture");
            let root = tree.root_node();
            let index = RustLexicalScopeIndex::new(root, source);
            let paired = RustPlainScope::for_test(root, source, &index);
            let mut site = None;
            let mut macro_id = None;
            let mut pending = vec![root];
            while let Some(node) = pending.pop() {
                if node.kind() == "primitive_type"
                    && crate::declarations::rust_node_text(node, source) == "i32"
                {
                    site = Some(node);
                }
                if node.kind() == "macro_invocation" {
                    macro_id = Some(node.id());
                }
                pending.extend(node.named_children(&mut node.walk()));
            }
            let site = site.expect("i32 type site");
            let macro_id = macro_id.expect("macro invocation");
            let memo_walk = RustTypeHeadMemo::default();
            memo_walk.no_items_macros.borrow_mut().insert(macro_id);
            let mut charge = |_| Ok::<_, std::convert::Infallible>(());
            let asked_walk = std::cell::Cell::new(false);
            let mut prove_walk = |_: usize, _: &RustGlobTypeName| {
                asked_walk.set(true);
                true
            };
            let walked = rust_type_head_selection_at_bounded(
                root,
                source,
                site,
                "i32",
                &memo_walk,
                &mut charge,
                Some(&mut prove_walk as &mut dyn FnMut(usize, &RustGlobTypeName) -> bool),
            )
            .unwrap();
            let memo_index = RustTypeHeadMemo::default();
            memo_index.no_items_macros.borrow_mut().insert(macro_id);
            let asked_index = std::cell::Cell::new(false);
            let mut prove_index = |_: usize, _: &RustGlobTypeName| {
                asked_index.set(true);
                true
            };
            let indexed = paired
                .type_head_selection_with_memo(
                    site,
                    "i32",
                    &memo_index,
                    &mut charge,
                    Some(&mut prove_index as &mut dyn FnMut(usize, &RustGlobTypeName) -> bool),
                )
                .unwrap();
            assert!(
                asked_walk.get(),
                "walk should consult oracle when macro is proven no-items: {source}"
            );
            assert!(
                asked_index.get(),
                "index should consult oracle when macro is proven no-items: {source}"
            );
            assert!(matches!(walked.head, RustTypeHead::Unbound), "{walked:?}");
            assert!(matches!(indexed.head, RustTypeHead::Unbound), "{indexed:?}");
        }

        // Large block with one unanchored glob and many type annotations: indexed
        // lookup stays O(1) per annotation (no O(N^2) sibling scan) and shared
        // memo keeps walked lookups linear as well.
        let mut large_block = String::from("mod m { pub struct T; }\nfn big() {\n    use m::*;\n");
        for i in 0..200 {
            large_block.push_str(&format!("    let _x{i}: i32 = {i};\n"));
        }
        large_block.push_str("}\n");
        let tree = parse_rust_tree_uncached(&large_block).expect("valid Rust fixture");
        let root = tree.root_node();
        let index = RustLexicalScopeIndex::new(root, &large_block);
        let paired = RustPlainScope::for_test(root, &large_block, &index);
        let mut sites = Vec::new();
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == "primitive_type"
                && crate::declarations::rust_node_text(node, &large_block) == "i32"
            {
                sites.push(node);
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        assert_eq!(sites.len(), 200);
        let memo_index = RustTypeHeadMemo::default();
        let mut index_work = 0usize;
        let mut charge_index = |n: usize| {
            index_work += n;
            Ok::<_, std::convert::Infallible>(())
        };
        let mut prove_index = |_: usize, _: &RustGlobTypeName| true;
        for &site in &sites {
            let sel = paired
                .type_head_selection_with_memo(
                    site,
                    "i32",
                    &memo_index,
                    &mut charge_index,
                    Some(&mut prove_index as &mut dyn FnMut(usize, &RustGlobTypeName) -> bool),
                )
                .unwrap();
            assert!(matches!(sel.head, RustTypeHead::Unbound), "{sel:?}");
        }
        // Without indexed glob-head lookup + memoization, 200 sites x 200 siblings
        // would charge > 40,000 units. Indexed + memoized stays well under 4,000.
        assert!(
            index_work < 4_000,
            "indexed glob-head lookup charged O(N^2) work: {index_work}"
        );
    }

    fn head_rank(head: &RustTypeHead<'_>) -> u8 {
        match head {
            RustTypeHead::Item(_) => 0,
            RustTypeHead::Import { .. } => 1,
            RustTypeHead::Unbound => 2,
            RustTypeHead::Unknown => 3,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a bare-builtin-derive item aborted the indexed scope where the walk oracle kept going"
    )]
    fn bare_builtin_derives_are_guarded_positions_in_index_and_walk() {
        for (source, site_text, names) in [
            (
                "#[derive(Clone)] struct Mutex; fn f() { let _v: std::sync::Mutex; }",
                "std::sync::Mutex",
                &["std", "Mutex"][..],
            ),
            (
                "#[derive(Clone)] struct Guarded; struct After; fn f() { let _v: After; }",
                "After",
                &["After", "Guarded"][..],
            ),
            (
                "struct Plain; fn f() { let _v: Plain; }",
                "Plain",
                &["Plain"][..],
            ),
        ] {
            let tree = parse_rust_tree_uncached(source).unwrap();
            let root = tree.root_node();
            let index = RustLexicalScopeIndex::new(root, source);
            let paired = RustPlainScope::for_test(root, source, &index);
            let mut site = None;
            let mut derive_guards = HashSet::new();
            let mut pending = vec![root];
            while let Some(node) = pending.pop() {
                if matches!(node.kind(), "type_identifier" | "scoped_type_identifier")
                    && crate::declarations::rust_node_text(node, source) == site_text
                    && node
                        .parent()
                        .is_none_or(|parent| parent.kind() != "struct_item")
                {
                    site = Some(node);
                }
                if matches!(node.kind(), "struct_item" | "enum_item" | "union_item")
                    && outer_attributes(node).next().is_some()
                {
                    derive_guards.insert(node.id());
                }
                pending.extend(node.named_children(&mut node.walk()));
            }
            let site = site.expect("annotated site");
            for guards in [HashSet::new(), derive_guards.clone()] {
                for name in names {
                    let walk_memo = RustTypeHeadMemo::default();
                    let mut charge = |_| Ok::<_, std::convert::Infallible>(());
                    let walked = walk_memo.with_no_items_macros(guards.clone(), || {
                        rust_type_head_selection_at_bounded(
                            root,
                            source,
                            site,
                            name,
                            &walk_memo,
                            &mut charge,
                            None,
                        )
                        .unwrap()
                    });
                    let index_memo = RustTypeHeadMemo::default();
                    let indexed = index_memo.with_no_items_macros(guards.clone(), || {
                        paired
                            .type_head_selection_with_memo(
                                site,
                                name,
                                &index_memo,
                                &mut charge,
                                None,
                            )
                            .unwrap()
                    });
                    assert_eq!(
                        head_rank(&walked.head),
                        head_rank(&indexed.head),
                        "{source} name {name} guards {}",
                        guards.len()
                    );
                    if let (RustTypeHead::Item(walked_item), RustTypeHead::Item(indexed_item)) =
                        (&walked.head, &indexed.head)
                    {
                        assert_eq!(
                            crate::declarations::rust_node_text(*walked_item, source),
                            crate::declarations::rust_node_text(*indexed_item, source),
                            "{source} name {name}"
                        );
                    }
                }
            }
            if names.contains(&"Mutex") || names.contains(&"Guarded") {
                assert!(!derive_guards.is_empty(), "{source} names a derived item");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a no_items guard named an opaque derive item and the walk admitted it"
    )]
    fn opaque_derive_guards_stay_unknown_in_walk_and_index() {
        let source = "#[derive(Custom)] struct X; struct After; fn f() { let _v: After; }";
        let tree = parse_rust_tree_uncached(source).unwrap();
        let root = tree.root_node();
        let index = RustLexicalScopeIndex::new(root, source);
        let paired = RustPlainScope::for_test(root, source, &index);
        let mut derive = None;
        let mut site = None;
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == "struct_item"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| crate::declarations::rust_node_text(name, source) == "X")
            {
                derive = Some(node);
            }
            if node.kind() == "type_identifier"
                && crate::declarations::rust_node_text(node, source) == "After"
                && node
                    .parent()
                    .is_none_or(|parent| parent.kind() != "struct_item")
            {
                site = Some(node);
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        let derive = derive.expect("opaque derive item");
        let site = site.expect("annotation site");
        for guards in [HashSet::new(), HashSet::from([derive.id()])] {
            let walk_memo = RustTypeHeadMemo::default();
            let mut charge = |_| Ok::<_, std::convert::Infallible>(());
            let walked = walk_memo.with_no_items_macros(guards.clone(), || {
                rust_type_head_selection_at_bounded(
                    root,
                    source,
                    site,
                    "After",
                    &walk_memo,
                    &mut charge,
                    None,
                )
                .unwrap()
            });
            let index_memo = RustTypeHeadMemo::default();
            let indexed = index_memo.with_no_items_macros(guards.clone(), || {
                paired
                    .type_head_selection_with_memo(site, "After", &index_memo, &mut charge, None)
                    .unwrap()
            });
            assert!(
                matches!(walked.head, RustTypeHead::Unknown),
                "{source} guards {}",
                guards.len()
            );
            assert!(
                matches!(indexed.head, RustTypeHead::Unknown),
                "{source} guards {}",
                guards.len()
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16486: a derived item's guarded position was not accounted for in retained bytes"
    )]
    fn item_free_inventory_is_accounted_and_bounded() {
        let plain = "fn f() { let _v: u8; }";
        let globbed = "use external::*; fn f() { let _v: u8; }";
        let mut bytes = Vec::new();
        for source in [plain, globbed] {
            let tree = parse_rust_tree_uncached(source).unwrap();
            let index = RustLexicalScopeIndex::new(tree.root_node(), source);
            bytes.push(index.arena.retained_bytes());
        }
        assert!(
            bytes[1] > bytes[0],
            "a scope glob adds its item-free inventory: {bytes:?}"
        );
        assert!(
            bytes[1] <= bytes[0] + 2 * 1024,
            "the inventory stays within a per-scope constant: {bytes:?}"
        );
        let tree = parse_rust_tree_uncached(globbed).unwrap();
        let root = tree.root_node();
        let index = RustLexicalScopeIndex::new(root, globbed);
        let paired = RustPlainScope::for_test(root, globbed, &index);
        let mut site = None;
        let mut pending = vec![root];
        while let Some(node) = pending.pop() {
            if node.kind() == "primitive_type" {
                site = Some(node);
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        let chain = paired.item_free_scope_chain(site.expect("primitive site"));
        assert!(
            chain.iter().any(|step| !step.item_free.globs().is_empty()),
            "the chain retains the source glob"
        );
        let item_free = index
            .arena
            .breakdown()
            .into_iter()
            .find(|(name, _)| *name == "item-free inventory")
            .expect("item-free bucket")
            .1;
        assert!(item_free > 0, "item-free inventory is accounted");
        assert!(
            bytes[1] < 128 * globbed.len() + 16 * 1024,
            "retained bytes stay linear in the source"
        );
    }
}
