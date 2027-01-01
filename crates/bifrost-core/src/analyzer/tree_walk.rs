//! The language-blind half of the analyzer's tree-sitter traversal helpers.
//!
//! Stack-based (non-recursive) preorder and enter/exit walks plus the two
//! byte-range readers that every language adapter needs and none of them can
//! specialize: the leading-comment expansion behind chunk text, and the
//! parse-error collector.
//! Nothing here needs a grammar, an analyzer handle, or a store -- the budgeted
//! walk charges its own counter against a caller-supplied limit and reads this
//! crate's own cancellation token, so it belongs here too. The traversal helpers
//! that do need those -- the per-language extractors -- stay in
//! `brokk-bifrost-analysis`, which re-exports these at their original paths.

use crate::analyzer::CodeUnit;
use crate::analyzer::model::{Language, ParseError, ParseErrorKind, Range};
use crate::cancellation::CancellationToken;
use crate::hash::HashMap;
#[cfg(any(test, feature = "test-support"))]
use std::sync::atomic::{AtomicUsize, Ordering};
use tree_sitter::Node;

/// Counts normalized leaves during a caller's existing iterative syntax walk.
/// The caller supplies language-specific comment, atomic literal and outer
/// delimiter rules. `enter` and `exit` must receive balanced traversal events.
#[derive(Debug)]
pub struct BodyLeafCounter {
    count: Option<u32>,
    suppressed_depth: usize,
}

impl Default for BodyLeafCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl BodyLeafCounter {
    pub fn new() -> Self {
        Self {
            count: Some(0),
            suppressed_depth: 0,
        }
    }

    fn enter(&mut self, node: Node<'_>, content: Option<bool>, skip: bool, atomic: bool) {
        if node.is_missing() || node.is_error() || node.has_error() {
            self.count = None;
        }
        if self.suppressed_depth != 0 {
            self.suppressed_depth += 1;
            return;
        }
        if skip {
            self.suppressed_depth = 1;
        } else if atomic || node.child_count() == 0 {
            let countable = if atomic {
                true
            } else if let Some(content) = content {
                content
            } else {
                self.count = None;
                false
            };
            if countable {
                self.count = self.count.and_then(|count| count.checked_add(1));
            }
            if atomic {
                self.suppressed_depth = 1;
            }
        }
    }

    pub fn exit(&mut self) {
        if self.suppressed_depth != 0 {
            self.suppressed_depth -= 1;
        }
    }

    pub fn finish(self) -> Option<u32> {
        self.count
    }
}

fn body_leaf_content(node: Node<'_>, source: &str, atomic: bool) -> Option<bool> {
    if atomic || node.child_count() != 0 || matches!(node.kind(), "," | ";") {
        Some(false)
    } else {
        source
            .get(node.byte_range())
            .map(|text| !text.trim().is_empty())
    }
}

fn walk_body_subtree<'tree>(root: Node<'tree>, mut visit: impl FnMut(Node<'tree>, bool)) {
    let mut stack = vec![(root, false)];
    while let Some((node, exiting)) = stack.pop() {
        visit(node, exiting);
        if !exiting {
            stack.push((node, true));
            let mut cursor = node.walk();
            let children: Vec<_> = node.children(&mut cursor).collect();
            stack.extend(children.into_iter().rev().map(|child| (child, false)));
        }
    }
}

/// Counts normalized body tokens in a balanced subtree traversal.
pub fn count_body_tokens<'tree>(
    body: Node<'tree>,
    source: &str,
    skip: impl Fn(Node<'tree>, Node<'tree>) -> bool,
    atomic: impl Fn(Node<'tree>) -> bool,
) -> Option<u32> {
    let mut counter = BodyLeafCounter::new();
    walk_body_subtree(body, |node, exiting| {
        if exiting {
            counter.exit();
        } else {
            let is_atomic = atomic(node);
            counter.enter(
                node,
                body_leaf_content(node, source, is_atomic),
                skip(node, body),
                is_atomic,
            );
        }
    });
    counter.finish()
}

/// Whether this token is an outer brace of the selected body.
pub fn is_outer_body_brace(
    node: Node<'_>,
    body: Node<'_>,
    is_comment: impl Fn(Node<'_>) -> bool,
) -> bool {
    if node.is_named() || !matches!(node.kind(), "{" | "}") {
        return false;
    }
    if !node.parent().is_some_and(|parent| parent.id() == body.id()) {
        return false;
    }
    let mut cursor = body.walk();
    let mut children = body
        .children(&mut cursor)
        .filter(|child| !is_comment(*child));
    let Some(first) = children.next() else {
        return false;
    };
    let Some(last) = children.last() else {
        return false;
    };
    first.id() != last.id()
        && !first.is_named()
        && first.kind() == "{"
        && !last.is_named()
        && last.kind() == "}"
}

/// Counts all live callable bodies during an existing balanced tree walk.
#[derive(Default)]
pub struct ActiveBodyCounts<'tree> {
    entries: Vec<(Node<'tree>, usize, CodeUnit, Range, BodyLeafCounter, bool)>,
}

impl<'tree> ActiveBodyCounts<'tree> {
    pub fn register(
        &mut self,
        body: Node<'tree>,
        declaration: Node<'tree>,
        unit: CodeUnit,
        range: Range,
    ) {
        self.entries.push((
            body,
            declaration.id(),
            unit,
            range,
            BodyLeafCounter::new(),
            false,
        ));
    }

    pub fn has_active(&self) -> bool {
        self.entries.iter().any(|entry| entry.5)
    }

    pub fn enter_node(
        &mut self,
        node: Node<'tree>,
        source: &str,
        skip: impl Fn(Node<'tree>, Node<'tree>) -> bool,
        atomic: bool,
    ) {
        if self.entries.is_empty() {
            return;
        }
        let content = body_leaf_content(node, source, atomic);
        for (body, _, _, _, counter, active) in &mut self.entries {
            *active |= body.id() == node.id();
            if *active {
                counter.enter(node, content, skip(node, *body), atomic);
            }
        }
    }

    pub fn visit_anonymous(
        &mut self,
        node: Node<'tree>,
        source: &str,
        skip: impl Fn(Node<'tree>, Node<'tree>) -> bool,
        atomic: impl Fn(Node<'tree>) -> bool,
    ) {
        if node.child_count() == 0 {
            let is_atomic = atomic(node);
            let content = body_leaf_content(node, source, is_atomic);
            for (body, _, _, _, counter, active) in &mut self.entries {
                if *active {
                    counter.enter(node, content, skip(node, *body), is_atomic);
                    counter.exit();
                }
            }
            return;
        }
        walk_body_subtree(node, |current, exiting| {
            if exiting {
                for (_, _, _, _, counter, active) in &mut self.entries {
                    if *active {
                        counter.exit();
                    }
                }
            } else {
                let is_atomic = atomic(current);
                let content = body_leaf_content(current, source, is_atomic);
                for (body, _, _, _, counter, active) in &mut self.entries {
                    if *active {
                        counter.enter(current, content, skip(current, *body), is_atomic);
                    }
                }
            }
        });
    }

    pub fn exit_node(&mut self, node: Node<'tree>, output: &mut HashMap<(CodeUnit, Range), u32>) {
        for (_, _, _, _, counter, active) in &mut self.entries {
            if *active {
                counter.exit();
            }
        }
        let mut index = 0;
        while index < self.entries.len() {
            let (body, decl, _, _, _, active) = &self.entries[index];
            if !((*active && body.id() == node.id()) || *decl == node.id()) {
                index += 1;
                continue;
            }
            let (body, _, unit, range, counter, active) = self.entries.remove(index);
            if active
                && body.id() == node.id()
                && let Some(count) = counter.finish()
            {
                output.insert((unit, range), count);
            }
        }
    }
}

/// Structured identity of one synthetic declaration within its named owner.
#[derive(Debug, Clone, Copy)]
pub struct SyntheticName {
    pub kind: &'static str,
    pub rank: usize,
}

/// The label of the segment that scopes a synthetic declaration to its
/// enclosing callable: `owner$<declaration id>$<kind>$<rank>`.
pub const OWNER_SCOPE_MARKER: &str = "owner";

impl std::fmt::Display for SyntheticName {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "${}${}", self.kind, self.rank)
    }
}

/// Name a synthetic node by its source-order rank within its nearest named owner.
/// Language hooks classify nodes; the walk never interprets source text. Nested
/// anonymous scopes remain in the owner's rank space, so they cannot collide.
/// #8387: producer epochs rotate when these structured identities change.
pub fn synthetic_name(
    node: Node<'_>,
    kind: impl Fn(Node<'_>) -> Option<&'static str>,
    named_owner: impl Fn(Node<'_>) -> bool,
) -> SyntheticName {
    let label = kind(node).expect("synthetic node has a kind");
    let mut owner = node;
    while let Some(parent) = owner.parent() {
        owner = parent;
        if named_owner(owner) {
            break;
        }
    }
    let mut rank = 0;
    let mut found = false;
    walk_tree_preorder(owner, false, |candidate| {
        if candidate == node {
            found = true;
            return WalkControl::Break;
        }
        if kind(candidate) == Some(label) {
            rank += 1;
        }
        if named_owner(candidate) {
            return WalkControl::SkipChildren;
        }
        WalkControl::Continue
    });
    assert!(found, "synthetic node belongs to its named owner");
    SyntheticName { kind: label, rank }
}

/// Whether a tree-sitter node kind represents a comment in one of Bifrost's
/// supported grammars.
pub fn is_comment_kind(kind: &str) -> bool {
    matches!(
        kind,
        "comment" | "line_comment" | "block_comment" | "multiline_comment"
    )
}

/// The byte and 1-based line span a node covers. Language-blind: every adapter
/// that records a range for a node reads it exactly this way.
pub fn node_range(node: Node<'_>) -> Range {
    Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: node.start_position().row + 1,
        end_line: node.end_position().row + 1,
    }
}

/// Whether `node` is the direct child selected by `parent`'s grammar field.
pub fn is_field_child(parent: Node<'_>, node: Node<'_>, field: &str) -> bool {
    parent
        .child_by_field_name(field)
        .is_some_and(|field_node| field_node.id() == node.id())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkControl {
    Continue,
    SkipChildren,
    Break,
}

pub fn walk_tree_preorder<'tree>(
    root: Node<'tree>,
    include_root: bool,
    mut visit: impl FnMut(Node<'tree>) -> WalkControl,
) {
    let result: Result<(), std::convert::Infallible> =
        try_walk_tree_preorder(root, include_root, |node| Ok(visit(node)));
    match result {
        Ok(()) => {}
        Err(error) => match error {},
    }
}

/// One language's grammar tables for the nodes whose bytes are data rather
/// than code. Source admission excludes such nodes from line-length
/// accounting, so a long string or numeric table does not refuse an ordinary
/// file. Every language declares its tables; [`maximal_data_subtrees`] owns
/// the walk.
#[derive(Debug, Clone, Copy)]
pub struct LineDataKinds {
    /// String, raw string, number and character literals. A literal is data
    /// when no node under it is an interpolation, an extra (a comment), an
    /// error or a missing node.
    pub literals: &'static [&'static str],
    /// Nodes inside a literal that hold executable expressions.
    pub interpolations: &'static [&'static str],
    /// Composite nodes, such as array, tuple and initializer-list literals and
    /// signed numbers, each with the anonymous tokens it may contain. A
    /// composite is data when every named child is data and every anonymous
    /// child is one of its tokens. A comment is not data: a composite that
    /// holds one is not excluded whole, so the comment's bytes stay counted
    /// while its data elements are still excluded one by one.
    pub composites: &'static [(&'static str, &'static [&'static str])],
}

impl LineDataKinds {
    /// Every kind the tables name, anonymous tokens included, with whether the
    /// grammar must know it as a named node.
    pub fn kinds(&self) -> impl Iterator<Item = (&'static str, bool)> + '_ {
        let named = self
            .literals
            .iter()
            .chain(self.interpolations)
            .chain(self.composites.iter().map(|(kind, _)| kind))
            .map(|kind| (*kind, true));
        let tokens = self
            .composites
            .iter()
            .flat_map(|(_, tokens)| tokens.iter().map(|token| (*token, false)));
        named.chain(tokens)
    }
}

/// A maximal data subtree that [`maximal_data_subtrees`] selected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSubtree {
    pub range: std::ops::Range<usize>,
    /// Nodes in the subtree, anonymous nodes included.
    pub nodes: usize,
}

/// The maximal data subtrees under `root` that `wanted` selects, in source
/// order. A node is data by `kinds`; it is selected when `wanted` accepts it,
/// no ancestor is an error or missing node, and no selected node contains it.
/// One postorder pass decides every node, so the cost is linear in the tree.
/// `should_stop` is polled once per node and breaks the walk for cancellation
/// or a deadline.
pub fn maximal_data_subtrees(
    root: Node<'_>,
    kinds: &LineDataKinds,
    mut wanted: impl FnMut(Node<'_>) -> bool,
    should_stop: &mut dyn FnMut() -> bool,
) -> std::ops::ControlFlow<(), Vec<DataSubtree>> {
    use std::ops::ControlFlow;
    struct Frame {
        /// Selected subtrees recorded before this node was entered.
        mark: usize,
        nodes: usize,
        /// This node is an error or missing node.
        self_bad: bool,
        /// This node or a descendant is an error or missing node.
        bad: bool,
        /// A descendant is an interpolation or an extra (a comment).
        interpolated: bool,
        /// Every named child is data and every anonymous child is a
        /// token of this node's composite entry.
        children_data: bool,
        under_bad: bool,
        composite_tokens: Option<&'static [&'static str]>,
    }
    let enter = |node: Node<'_>, mark: usize, under_bad: bool| Frame {
        mark,
        nodes: 1,
        self_bad: node.is_error() || node.is_missing(),
        bad: node.is_error() || node.is_missing(),
        interpolated: false,
        children_data: true,
        under_bad,
        composite_tokens: kinds
            .composites
            .iter()
            .find(|(kind, _)| *kind == node.kind())
            .map(|(_, tokens)| *tokens),
    };
    let mut selected = Vec::new();
    let mut cursor = root.walk();
    let mut frames = vec![enter(root, 0, false)];
    loop {
        if should_stop() {
            return ControlFlow::Break(());
        }
        if cursor.goto_first_child() {
            let parent = frames.last().expect("a visited node has a frame");
            let under_bad = parent.under_bad || parent.self_bad;
            frames.push(enter(cursor.node(), selected.len(), under_bad));
            continue;
        }
        loop {
            let node = cursor.node();
            let frame = frames.pop().expect("a visited node has a frame");
            let data = !frame.bad
                && if kinds.literals.contains(&node.kind()) {
                    !frame.interpolated
                } else {
                    frame.composite_tokens.is_some() && frame.children_data
                };
            if data && !frame.under_bad && wanted(node) {
                selected.truncate(frame.mark);
                selected.push(DataSubtree {
                    range: node.byte_range(),
                    nodes: frame.nodes,
                });
            }
            let Some(parent) = frames.last_mut() else {
                return ControlFlow::Continue(selected);
            };
            parent.nodes += frame.nodes;
            parent.bad |= frame.bad;
            parent.interpolated |= frame.interpolated
                || node.is_extra()
                || kinds.interpolations.contains(&node.kind());
            parent.children_data &= if node.is_named() {
                data
            } else {
                parent
                    .composite_tokens
                    .is_some_and(|tokens| tokens.contains(&node.kind()))
            };
            if cursor.goto_next_sibling() {
                let parent = frames.last().expect("the parent frame is live");
                let under_bad = parent.under_bad || parent.self_bad;
                frames.push(enter(cursor.node(), selected.len(), under_bad));
                break;
            }
            assert!(cursor.goto_parent(), "a non-root node has a parent");
        }
    }
}

pub fn try_walk_tree_preorder<'tree, Error>(
    root: Node<'tree>,
    include_root: bool,
    mut visit: impl FnMut(Node<'tree>) -> Result<WalkControl, Error>,
) -> Result<(), Error> {
    try_walk_preorder_tracking(root, include_root, &mut NoParentPath, |node, _| visit(node))
}

/// Preorder walk that hands each visited node its parent from the cursor's
/// path. `parent.get() == node.parent()` holds for every visited node,
/// including a subtree root. The root lookup happens only on `get()`.
/// Plain walks do not pay for the parent path.
pub fn try_walk_tree_preorder_with_parent<'tree, Error>(
    root: Node<'tree>,
    include_root: bool,
    visit: impl FnMut(Node<'tree>, PreorderParent<'tree>) -> Result<WalkControl, Error>,
) -> Result<(), Error> {
    let mut path = ParentStack {
        root,
        nodes: Vec::new(),
    };
    try_walk_preorder_tracking(root, include_root, &mut path, visit)
}

/// A tracked parent, or a walk root whose parent is resolved on demand.
#[derive(Clone, Copy)]
pub struct PreorderParent<'tree> {
    tracked: Option<Node<'tree>>,
    root: Node<'tree>,
}

impl<'tree> PreorderParent<'tree> {
    pub fn get(self) -> Option<Node<'tree>> {
        self.tracked.or_else(|| self.root.parent())
    }
}

/// What a preorder walk remembers about the nodes above the current one.
trait PreorderPath<'tree> {
    type Parent;
    fn descend(&mut self, node: Node<'tree>);
    fn ascend(&mut self);
    fn parent(&self) -> Self::Parent;
}

struct NoParentPath;

impl<'tree> PreorderPath<'tree> for NoParentPath {
    type Parent = ();
    fn descend(&mut self, _node: Node<'tree>) {}
    fn ascend(&mut self) {}
    fn parent(&self) {}
}

struct ParentStack<'tree> {
    root: Node<'tree>,
    nodes: Vec<Node<'tree>>,
}

impl<'tree> PreorderPath<'tree> for ParentStack<'tree> {
    type Parent = PreorderParent<'tree>;
    fn descend(&mut self, node: Node<'tree>) {
        self.nodes.push(node);
    }
    fn ascend(&mut self) {
        self.nodes.pop();
    }
    fn parent(&self) -> PreorderParent<'tree> {
        PreorderParent {
            tracked: self.nodes.last().copied(),
            root: self.root,
        }
    }
}

fn try_walk_preorder_tracking<'tree, Error, Path: PreorderPath<'tree>>(
    root: Node<'tree>,
    include_root: bool,
    path: &mut Path,
    mut visit: impl FnMut(Node<'tree>, Path::Parent) -> Result<WalkControl, Error>,
) -> Result<(), Error> {
    let mut cursor = root.walk();
    let mut is_root = true;

    loop {
        let node = cursor.node();
        let should_descend = if include_root || !is_root {
            match visit(node, path.parent())? {
                WalkControl::Continue => true,
                WalkControl::SkipChildren => false,
                WalkControl::Break => return Ok(()),
            }
        } else {
            true
        };

        if should_descend && cursor.goto_first_child() {
            path.descend(node);
            is_root = false;
            continue;
        }

        loop {
            if cursor.goto_next_sibling() {
                is_root = false;
                break;
            }
            if !cursor.goto_parent() {
                return Ok(());
            }
            path.ascend();
        }
    }
}

pub fn walk_named_tree_preorder<'tree>(
    root: Node<'tree>,
    include_root: bool,
    mut visit: impl FnMut(Node<'tree>) -> WalkControl,
) {
    let result: Result<(), std::convert::Infallible> =
        try_walk_named_tree_preorder(root, include_root, |node| Ok(visit(node)));
    match result {
        Ok(()) => {}
        Err(error) => match error {},
    }
}

/// Visit named nodes in source preorder, charging once per visited node before
/// the visitor and once per named child after a Continue. SkipChildren and
/// Break incur no child enumeration charge. Any denied charge or visitor
/// denial stops the walk and returns None; the visitor may charge extra work.
pub fn walk_named_tree_preorder_with_scope<'tree, Step: FnMut() -> bool>(
    root: Node<'tree>,
    scope_step: &mut Step,
    mut visit: impl FnMut(Node<'tree>, &mut Step) -> Option<WalkControl>,
) -> Option<()> {
    try_walk_named_tree_preorder(root, true, |node| {
        if !scope_step() {
            return Err(());
        }
        let control = visit(node, scope_step).ok_or(())?;
        if matches!(control, WalkControl::Continue) {
            for _ in 0..node.named_child_count() {
                if !scope_step() {
                    return Err(());
                }
            }
        }
        Ok(control)
    })
    .ok()
}

/// Collect trimmed text from named nodes selected by `include`.
pub fn collect_trimmed_node_texts<'tree>(
    root: Node<'tree>,
    source: &str,
    output: &mut impl Extend<String>,
    mut include: impl FnMut(Node<'tree>) -> bool,
) {
    walk_named_tree_preorder(root, true, |node| {
        if include(node) {
            let text = crate::analyzer::common::node_source_text(node, source).trim();
            if !text.is_empty() {
                output.extend(std::iter::once(text.to_string()));
            }
        }
        WalkControl::Continue
    });
}

/// Fallible counterpart to [`walk_named_tree_preorder`]. Both helpers retain
/// source-order preorder traversal while allowing visitors to prune or stop.
pub fn try_walk_named_tree_preorder<'tree, Error>(
    root: Node<'tree>,
    include_root: bool,
    mut visit: impl FnMut(Node<'tree>) -> Result<WalkControl, Error>,
) -> Result<(), Error> {
    try_walk_tree_preorder(root, include_root, |node| {
        if node.is_named() {
            visit(node)
        } else {
            Ok(WalkControl::Continue)
        }
    })
}

/// Named-node preorder walk that hands each visited node its parent; see
/// `try_walk_tree_preorder_with_parent`.
pub fn try_walk_named_tree_preorder_with_parent<'tree, Error>(
    root: Node<'tree>,
    include_root: bool,
    mut visit: impl FnMut(Node<'tree>, PreorderParent<'tree>) -> Result<WalkControl, Error>,
) -> Result<(), Error> {
    try_walk_tree_preorder_with_parent(root, include_root, |node, parent| {
        if node.is_named() {
            visit(node, parent)
        } else {
            Ok(WalkControl::Continue)
        }
    })
}

/// Visit the root and descendants reached through named children only.
/// Anonymous children are pruned, matching a walk that pushes named children
/// onto an explicit stack.
pub fn try_walk_named_children_preorder<'tree, Error>(
    root: Node<'tree>,
    mut visit: impl FnMut(Node<'tree>) -> Result<(), Error>,
) -> Result<(), Error> {
    try_walk_named_children_preorder_control(root, |node| {
        visit(node)?;
        Ok(WalkControl::Continue)
    })
}

/// Fallible named-child preorder with explicit subtree pruning and early exit.
pub fn try_walk_named_children_preorder_control<'tree, Error>(
    root: Node<'tree>,
    mut visit: impl FnMut(Node<'tree>) -> Result<WalkControl, Error>,
) -> Result<(), Error> {
    let mut first = true;
    try_walk_tree_preorder(root, true, |node| {
        let root = std::mem::replace(&mut first, false);
        if !root && !node.is_named() {
            return Ok(WalkControl::SkipChildren);
        }
        visit(node)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancellableNamedTreeWalk {
    Complete { visited: usize },
    Cancelled,
}

/// Visit named nodes in source-order preorder, stopping only on cancellation.
/// Visiting syntax is work and never refuses (#13216).
pub fn walk_named_tree_preorder_cancellable<'tree>(
    root: Node<'tree>,
    include_root: bool,
    cancellation: Option<&CancellationToken>,
    mut visit: impl FnMut(Node<'tree>),
) -> CancellableNamedTreeWalk {
    struct Cancelled;

    let mut visited = 0usize;
    let result = try_walk_named_tree_preorder(root, include_root, |node| {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return Err(Cancelled);
        }
        visited = visited.saturating_add(1);
        visit(node);
        Ok(WalkControl::Continue)
    });
    match result {
        Ok(()) => CancellableNamedTreeWalk::Complete { visited },
        Err(Cancelled) => CancellableNamedTreeWalk::Cancelled,
    }
}

/// Expand `start_byte` upward to include the declaration's own leading comment
/// block (its docstring / JSDoc / Rust attributes).
///
/// Only a comment block *contiguously attached* to the declaration counts: a
/// blank line terminates the walk. This is what keeps a file-level license
/// header -- separated from the first declaration by a blank line -- from being
/// misattributed as that declaration's docstring, which previously made chunk
/// `text` start at the file header while `start_line`/`end_line` still pointed
/// at the declaration body.
///
/// `language` decides what a leading `#` means, which is not a detail the walk
/// can guess: in Python, Ruby, and PHP it opens a line comment, while in C and
/// C++ it opens a preprocessor directive (see [`hash_starts_line_comment`]).
pub fn expanded_comment_start(language: Language, source: &str, start_byte: usize) -> usize {
    // Tree-sitter can report a byte offset inside a UTF-8 code point for a
    // malformed or generated source file. The caller's later `str::get` already
    // rejects that range, so do not panic while trying to add comments. This
    // occurred while prewarming Envoy's generated C++ sources.
    if start_byte > source.len() || !source.is_char_boundary(start_byte) {
        return start_byte.min(source.len());
    }

    // Walk backward from the declaration instead of building a line index for
    // the whole file. Semantic indexing asks for every function body in a
    // file; rescanning a multi-megabyte generated file once per function made
    // that extraction path effectively quadratic.
    let bytes = source.as_bytes();
    let mut next_line_start = bytes[..start_byte]
        .iter()
        .rposition(|byte| matches!(byte, b'\n' | b'\r'))
        .map_or(0, |separator| separator + 1);

    let mut comment_start = start_byte;
    while next_line_start > 0 {
        let mut line_end = next_line_start;
        if bytes[line_end - 1] == b'\n' {
            line_end -= 1;
            if line_end > 0 && bytes[line_end - 1] == b'\r' {
                line_end -= 1;
            }
        } else {
            debug_assert_eq!(bytes[line_end - 1], b'\r');
            line_end -= 1;
        }
        let line_start = bytes[..line_end]
            .iter()
            .rposition(|byte| matches!(byte, b'\n' | b'\r'))
            .map_or(0, |separator| separator + 1);
        let line = &source[line_start..line_end];
        let trimmed = line.trim_start();
        next_line_start = line_start;

        // A blank line separates the declaration (or its attached comment block)
        // from whatever precedes it; stop rather than reaching across the gap.
        if trimmed.trim().is_empty() {
            break;
        }

        if is_comment_like(trimmed, language) {
            comment_start = line_start;
            continue;
        }

        if let Some(offset) = first_comment_offset(line, language) {
            comment_start = line_start + offset;
        }
        break;
    }

    comment_start
}

/// Whether a leading `#` opens a line comment in `language`.
///
/// The three that say yes are the analyzable languages whose `#` runs to end
/// of line. Everywhere else `#` is either a preprocessor directive (C, C++,
/// C#) or not a comment at all, and a `#`-prefixed line only continues a
/// comment block when what follows the `#` is itself comment text -- which is
/// what [`is_comment_like`] then requires.
///
/// Boost's preprocessor limit headers are why this is a language decision and
/// not a spelling one (#1775). They write their license preamble as null
/// directives (`# /* Copyright ... */`, then a bare `#`) and their bodies as
/// spaced directives (`# define BOOST_PP_BOOL_176 1`). Reading every `# `
/// line as a comment made the backward walk run from any one macro through
/// every preceding `# define` and `# ifndef` up to line 1, so
/// `get_symbol_sources` answered a one-line macro with the whole 193-line
/// preamble.
fn hash_starts_line_comment(language: Language) -> bool {
    match language {
        Language::Python | Language::Ruby | Language::Php => true,
        Language::None
        | Language::Java
        | Language::Go
        | Language::Cpp
        | Language::JavaScript
        | Language::TypeScript
        | Language::Rust
        | Language::Scala
        | Language::CSharp
        | Language::Kotlin => false,
    }
}

fn is_comment_like(trimmed_line: &str, language: Language) -> bool {
    if trimmed_line.starts_with("/**")
        || trimmed_line.starts_with("/*")
        || trimmed_line.starts_with("*/")
        || trimmed_line.starts_with('*')
        || trimmed_line.starts_with("//")
        || trimmed_line.starts_with("#[")
    {
        return true;
    }
    let Some(rest) = trimmed_line.strip_prefix('#') else {
        return false;
    };
    if hash_starts_line_comment(language) {
        return rest.is_empty() || rest.chars().next().is_some_and(char::is_whitespace);
    }
    // A directive line continues an attached comment block only when the
    // directive itself is null and carries nothing but comment text: boost's
    // `# /* Revised by Paul Mensonides (2002) */` and its bare `#` spacers
    // stay attached, while `# define` and `# ifndef` terminate the walk.
    let rest = rest.trim_start();
    rest.is_empty()
        || rest.starts_with("/*")
        || rest.starts_with("*/")
        || rest.starts_with('*')
        || rest.starts_with("//")
}

fn first_comment_offset(line: &str, language: Language) -> Option<usize> {
    let markers = ["/**", "/*", "//", "#["]
        .into_iter()
        .filter_map(|marker| line.find(marker));
    if hash_starts_line_comment(language) {
        markers.chain(line.find("# ")).min()
    } else {
        markers.min()
    }
}

/// The direct named children of `node`, in source order, without borrowing a
/// caller-supplied cursor.
///
/// This is the shape every "visit each named child" loop must use.
/// `Node::named_child(index)` resolves a child by stepping a fresh cursor from
/// the first child, so `for index in 0..node.named_child_count()` costs
/// `O(k^2)` in the number of children -- and a C++ translation unit or a
/// generated JavaScript bundle puts tens of thousands of siblings under one
/// node (#2369, #3097). The iterator below advances one cursor across the
/// sibling list exactly once, so the same loop costs `O(k)`.
///
/// `tree_sitter::Node::named_children` already walks a cursor, but it borrows
/// one from the caller, which forces every call site to declare a `let mut
/// cursor` whose only purpose is to satisfy the borrow. This owns its cursor,
/// so it drops into an expression position and into `Vec::extend`.
pub fn named_children_iter<'tree>(node: Node<'tree>) -> NamedChildren<'tree> {
    let (cursor, active) = first_child_cursor(node);
    NamedChildren { cursor, active }
}

/// Push each node onto `output` only while `step` permits it to be visited.
pub fn push_bounded_nodes<'tree>(
    nodes: impl IntoIterator<Item = Node<'tree>>,
    output: &mut Vec<Node<'tree>>,
    mut step: impl FnMut() -> bool,
) -> bool {
    for node in nodes {
        if !step() {
            return false;
        }
        output.push(node);
    }
    true
}

/// Collect direct named children of `node` with syntax kind `kind`, in source order.
pub fn named_children_of_kind<'tree>(node: Node<'tree>, kind: &str) -> Vec<Node<'tree>> {
    named_children_iter(node)
        .filter(|child| child.kind() == kind)
        .collect()
}

/// Return the sole direct named child matching `predicate`, if exactly one matches.
pub fn single_named_child_matching<'tree>(
    node: Node<'tree>,
    mut predicate: impl FnMut(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    let mut children = named_children_iter(node).filter(|child| predicate(*child));
    let only = children.next()?;
    children.next().is_none().then_some(only)
}

pub fn named_children_vec<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    named_children_iter(node).collect()
}

/// The direct children of `node`, named and anonymous alike, in source order.
///
/// [`named_children_iter`] for the visible-child relation grammars usually
/// mean; this one is for the walks that must see keyword tokens too.
pub fn children_iter<'tree>(node: Node<'tree>) -> Children<'tree> {
    let (cursor, active) = first_child_cursor(node);
    Children { cursor, active }
}

fn first_child_cursor<'tree>(node: Node<'tree>) -> (tree_sitter::TreeCursor<'tree>, bool) {
    let mut cursor = node.walk();
    let active = cursor.goto_first_child();
    (cursor, active)
}

fn advance_child<'tree>(
    cursor: &mut tree_sitter::TreeCursor<'tree>,
    active: &mut bool,
) -> Option<Node<'tree>> {
    if !*active {
        return None;
    }
    let node = cursor.node();
    *active = cursor.goto_next_sibling();
    Some(node)
}

/// Iterator returned by [`named_children_iter`].
pub struct NamedChildren<'tree> {
    cursor: tree_sitter::TreeCursor<'tree>,
    active: bool,
}

impl<'tree> Iterator for NamedChildren<'tree> {
    type Item = Node<'tree>;

    fn next(&mut self) -> Option<Node<'tree>> {
        while let Some(node) = advance_child(&mut self.cursor, &mut self.active) {
            if node.is_named() {
                return Some(node);
            }
        }
        None
    }
}

/// Iterator returned by [`children_iter`].
pub struct Children<'tree> {
    cursor: tree_sitter::TreeCursor<'tree>,
    active: bool,
}

impl<'tree> Iterator for Children<'tree> {
    type Item = Node<'tree>;

    fn next(&mut self) -> Option<Node<'tree>> {
        advance_child(&mut self.cursor, &mut self.active)
    }
}

/// The direct named children of `node`, in source order.
///
/// Prefer [`named_children_iter`] unless the caller needs random access or a
/// count; this allocates.
pub fn named_children<'tree>(node: Node<'tree>) -> Vec<Node<'tree>> {
    named_children_iter(node).collect()
}

/// The named direct children of a grammar field, or an empty vector when the
/// field is absent.
pub fn named_children_by_field<'tree>(node: Node<'tree>, field: &str) -> Vec<Node<'tree>> {
    node.child_by_field_name(field)
        .map(named_children)
        .unwrap_or_default()
}

/// The direct children assigned to `field`, in source order.
pub fn children_by_field_name<'tree>(node: Node<'tree>, field: &str) -> Vec<Node<'tree>> {
    let mut cursor = node.walk();
    node.children_by_field_name(field, &mut cursor).collect()
}

/// Count the direct named children in a grammar field, or return zero when the
/// field is absent.
pub fn named_child_count_by_field(node: Node<'_>, field: &str) -> usize {
    node.child_by_field_name(field)
        .map_or(0, |field_node| field_node.named_child_count())
}

/// Whether a strict ancestor is an error or missing node.
pub fn has_recovery_ancestor(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if parent.is_error() || parent.is_missing() {
            return true;
        }
        node = parent;
    }
    false
}

/// Whether a strict named descendant is an error or missing node.
pub fn has_recovery_descendant(root: Node<'_>) -> bool {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.id() != root.id() && (node.is_error() || node.is_missing()) {
            return true;
        }
        push_named_children_reversed(node, &mut stack);
    }
    false
}

/// Whether a strict ancestor has one of the given kinds.
pub fn has_ancestor_of_kinds(mut node: Node<'_>, kinds: &[&str]) -> bool {
    while let Some(parent) = node.parent() {
        if kinds.contains(&parent.kind()) {
            return true;
        }
        node = parent;
    }
    false
}

/// Push `node`'s named children onto a LIFO `stack` so that popping visits
/// them in source order.
///
/// This replaces `for index in (0..node.named_child_count()).rev() { stack
/// .push(node.named_child(index)) }`, which is the same walk written as a
/// quadratic indexed loop. Nothing is allocated beyond the stack the caller
/// already owns: the children are appended through one cursor and the freshly
/// appended span is reversed in place.
pub fn push_named_children_reversed<'tree>(node: Node<'tree>, stack: &mut Vec<Node<'tree>>) {
    push_named_children_reversed_as(node, stack, |child| child);
}

/// [`push_named_children_reversed`] over every child, named and anonymous.
pub fn push_children_reversed<'tree>(node: Node<'tree>, stack: &mut Vec<Node<'tree>>) {
    let first_pushed = stack.len();
    stack.extend(children_iter(node));
    stack[first_pushed..].reverse();
}

/// [`push_named_children_reversed`] for a stack whose element is a walk frame
/// rather than a bare node.
pub fn push_named_children_reversed_as<'tree, Frame>(
    node: Node<'tree>,
    stack: &mut Vec<Frame>,
    frame: impl FnMut(Node<'tree>) -> Frame,
) {
    push_named_children_reversed_where_as(node, stack, |_| true, frame);
}

/// Push selected named children onto a LIFO `stack`, mapped to frames, so
/// popping visits them in source order.
pub fn push_named_children_reversed_where_as<'tree, Frame>(
    node: Node<'tree>,
    stack: &mut Vec<Frame>,
    predicate: impl FnMut(Node<'tree>) -> bool,
    frame: impl FnMut(Node<'tree>) -> Frame,
) {
    push_named_children_reversed_where_as_with_scope(node, stack, || true, predicate, frame)
        .expect("an unmetered child push is never denied");
}

/// Metered [`push_named_children_reversed_where_as`]: `scope_step` is charged
/// once for every enumerated named child before `predicate` sees it, so
/// rejected children are charged too. Accepted children pop in source order.
/// On denial the stack is restored to its original length and `None` returned.
pub fn push_named_children_reversed_where_as_with_scope<'tree, Frame>(
    node: Node<'tree>,
    stack: &mut Vec<Frame>,
    mut scope_step: impl FnMut() -> bool,
    mut predicate: impl FnMut(Node<'tree>) -> bool,
    mut frame: impl FnMut(Node<'tree>) -> Frame,
) -> Option<()> {
    let first = stack.len();
    for child in named_children_iter(node) {
        if !scope_step() {
            stack.truncate(first);
            return None;
        }
        if predicate(child) {
            stack.push(frame(child));
        }
    }
    stack[first..].reverse();
    Some(())
}

/// The first direct named child of `node` accepted by `predicate`.
pub fn first_named_child_matching<'tree>(
    node: Node<'tree>,
    mut predicate: impl FnMut(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    named_children_iter(node).find(|child| predicate(*child))
}

/// The first direct named child of `node` whose kind is `kind`.
///
/// Distinct from a bare "first named child": this selects by kind, which is how
/// declaration walks reach a specific grammar slot (a `class_body`, a
/// `type_identifier`) without assuming child order.
pub fn first_named_child_of_kind<'tree>(node: Node<'tree>, kind: &str) -> Option<Node<'tree>> {
    first_named_child_matching(node, |child| child.kind() == kind)
}

/// The first named node in the subtree rooted at `node` whose kind is `kind`.
/// Preorder search includes `node` itself and stops at the first match.
pub fn first_named_descendant_of_kind_inclusive<'tree>(
    node: Node<'tree>,
    kind: &str,
) -> Option<Node<'tree>> {
    let mut found = None;
    walk_named_tree_preorder(node, true, |candidate| {
        if candidate.kind() == kind {
            found = Some(candidate);
            WalkControl::Break
        } else {
            WalkControl::Continue
        }
    });
    found
}

/// Return the root node that owns `node` by following its parent links.
pub fn root_node(mut node: Node<'_>) -> Node<'_> {
    while let Some(parent) = node.parent() {
        node = parent;
    }
    node
}

/// Visit the inclusive path from a known physical root to a canonical node.
///
/// `root` must be the physical root obtained from the owning Tree, and both
/// nodes must have that tree's ordinary coordinate context. In particular,
/// normalize a possibly shifted input with `Node::parent` before supplying its
/// parent as `target`; range containment cannot normalize shifted nodes.
/// Equal-range wrappers remain distinct steps. The physical tree is checked
/// before cancellation or a visitor can return early. A broken construction or
/// unreachable target panics; only caller-supplied checks/visits can interrupt.
/// No ancestor vector or Rust recursion is used.
pub fn try_walk_ancestor_path<'tree, E, Check: FnMut() -> Result<(), E>>(
    root: Node<'tree>,
    target: Node<'tree>,
    check: &mut Check,
    mut visit: impl FnMut(Node<'tree>, &mut Check) -> Result<std::ops::ControlFlow<()>, E>,
) -> Result<std::ops::ControlFlow<()>, E> {
    assert_eq!(
        root.into_raw().tree,
        target.into_raw().tree,
        "ancestor path has one physical owner"
    );
    assert!(
        root.parent().is_none(),
        "ancestor path starts at the physical root"
    );
    let mut node = root;
    loop {
        if node == target {
            assert_eq!(
                node.range(),
                target.range(),
                "ancestor target has canonical coordinates"
            );
        }
        check()?;
        if visit(node, check)?.is_break() {
            return Ok(std::ops::ControlFlow::Break(()));
        }
        if node == target {
            return Ok(std::ops::ControlFlow::Continue(()));
        }
        let child = node
            .child_with_descendant(target)
            .expect("canonical target is reachable from its physical root");
        assert_ne!(child, node, "ancestor descent makes progress");
        node = child;
    }
}

/// The first named child that is not an extra, such as a comment.
pub fn first_non_extra_named_child(node: Node<'_>) -> Option<Node<'_>> {
    named_children_iter(node).find(|child| !child.is_extra())
}

/// Whether `node` is a comment the grammar attached as an extra.
///
/// `Node::is_extra` alone is not enough: error recovery can also mark an
/// `ERROR` node as an extra. A walk that skipped every extra would drop that
/// node and read a damaged list, such as `Pair<A,, B>`, as complete. This
/// test skips only comments, so `ERROR` and `MISSING` nodes stay visible.
pub fn is_comment_extra(node: Node<'_>) -> bool {
    node.is_extra() && is_comment_kind(node.kind())
}

/// The direct named children of `node` that are not comment extras, in
/// source order. Recovery `ERROR` and `MISSING` nodes are kept.
pub fn non_comment_named_children<'tree>(node: Node<'tree>) -> impl Iterator<Item = Node<'tree>> {
    named_children_iter(node).filter(|child| !is_comment_extra(*child))
}

/// The next named sibling of `node` that is not a comment extra.
pub fn next_non_comment_named_sibling(node: Node<'_>) -> Option<Node<'_>> {
    std::iter::successors(node.next_named_sibling(), |sibling| {
        sibling.next_named_sibling()
    })
    .find(|sibling| !is_comment_extra(*sibling))
}

/// The number of direct named children of `node` that are not comment
/// extras. Recovery `ERROR` and `MISSING` nodes are counted.
pub fn non_comment_named_child_count(node: Node<'_>) -> usize {
    non_comment_named_children(node).count()
}

/// Unwrap expression wrappers that contain one named child.
pub fn expression_target_node(mut node: Node<'_>) -> Node<'_> {
    while matches!(node.kind(), "expression" | "parenthesized_expression") {
        let Some(child) = first_non_extra_named_child(node) else {
            break;
        };
        node = child;
    }
    node
}

/// Reduce nested `parenthesized_expression` nodes to their innermost named child.
pub fn unwrap_parenthesized_expression(node: Node<'_>) -> Node<'_> {
    unwrap_parenthesized_expression_with(node, first_non_extra_named_child)
}

/// Unwrap parentheses using a language-specific first-child selector.
pub fn unwrap_parenthesized_expression_with<'tree>(
    mut node: Node<'tree>,
    mut first_child: impl FnMut(Node<'tree>) -> Option<Node<'tree>>,
) -> Node<'tree> {
    while node.kind() == "parenthesized_expression" {
        let Some(child) = first_child(node) else {
            break;
        };
        node = child;
    }
    node
}

/// The last direct named child of `node`.
pub fn last_named_child<'tree>(node: Node<'tree>) -> Option<Node<'tree>> {
    named_children_iter(node).last()
}

/// Return `node`'s parent when it occupies `field` on a parent of `parent_kind`.
pub fn parent_if_field<'tree>(
    node: Node<'tree>,
    parent_kind: &str,
    field: &str,
) -> Option<Node<'tree>> {
    let parent = node.parent()?;
    (parent.kind() == parent_kind && parent.child_by_field_name(field) == Some(node))
        .then_some(parent)
}

/// Prefer `field` on `node`, then find the first named direct child of an allowed kind.
pub fn child_by_field_or_named_child_of_kinds<'tree>(
    node: Node<'tree>,
    field: &str,
    kinds: &[&str],
) -> Option<Node<'tree>> {
    node.child_by_field_name(field)
        .or_else(|| first_named_child_matching(node, |child| kinds.contains(&child.kind())))
}

/// The last direct named child of `node` associated with field `field`.
pub fn last_named_field_child<'tree>(node: Node<'tree>, field: &str) -> Option<Node<'tree>> {
    let mut cursor = node.walk();
    node.children_by_field_name(field, &mut cursor)
        .filter(|child| child.is_named())
        .last()
}

/// Whether any direct child of `node`, named or anonymous, has kind `kind`.
pub fn has_child_of_kind(node: Node<'_>, kind: &str) -> bool {
    children_iter(node).any(|child| child.kind() == kind)
}

/// The nearest ancestor of `node` matching `predicate`.
///
/// The node itself is not considered.
pub fn find_ancestor<'tree>(
    node: Node<'tree>,
    mut predicate: impl FnMut(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    let mut current = node.parent();
    while let Some(parent) = current {
        if predicate(parent) {
            return Some(parent);
        }
        current = parent.parent();
    }
    None
}

/// The node itself or its nearest ancestor matching `predicate`.
pub fn find_node_or_ancestor<'tree>(
    node: Node<'tree>,
    mut predicate: impl FnMut(Node<'tree>) -> bool,
) -> Option<Node<'tree>> {
    if predicate(node) {
        Some(node)
    } else {
        find_ancestor(node, predicate)
    }
}

/// Whether an ancestor of `node` has kind `kind`.
pub fn has_ancestor_kind(node: Node<'_>, kind: &str) -> bool {
    find_ancestor(node, |ancestor| ancestor.kind() == kind).is_some()
}

/// Whether `node` has an anonymous (token) child spelled `token`.
///
/// Restricted to anonymous children on purpose: grammars can spell the same
/// text as either a keyword token or a named node, and callers asking this
/// question want the keyword.
pub fn has_token_child(node: Node<'_>, token: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor)
        .any(|child| !child.is_named() && child.kind() == token)
}

/// Whether a grammar-selected operand is a numeric literal wrapped by a sign
/// token. Each language supplies its own operand and operator extraction.
/// Whether `node` is a `unary_kind` node spelling a signed numeric literal
/// (`-1`, `+2.5`): its leading token is `+` or `-` and its single named child
/// satisfies `is_numeric_literal`. For grammars whose unary node has no
/// operator/operand fields.
pub fn is_signed_numeric_literal(
    node: Node<'_>,
    unary_kind: &str,
    is_numeric_literal: impl FnOnce(Node<'_>) -> bool,
) -> bool {
    node.kind() == unary_kind
        && node.named_child_count() == 1
        && is_signed_numeric_operand(
            node.named_child(0),
            node.child(0).map(|token| token.kind()),
            is_numeric_literal,
        )
}

pub fn is_signed_numeric_operand(
    operand: Option<Node<'_>>,
    operator: Option<&str>,
    is_numeric_literal: impl FnOnce(Node<'_>) -> bool,
) -> bool {
    matches!(operator, Some("+") | Some("-")) && operand.is_some_and(is_numeric_literal)
}

/// Whether the subtree rooted at `node` (including `node` itself) contains a
/// descendant matching `predicate`, short-circuiting on the first match. Iterative
/// (explicit stack) depth-first search; visit order does not affect the result.
pub fn subtree_contains(node: Node<'_>, predicate: impl Fn(Node<'_>) -> bool) -> bool {
    let mut cursor = node.walk();
    let mut stack = vec![node];
    while let Some(candidate) = stack.pop() {
        if predicate(candidate) {
            return true;
        }
        stack.extend(candidate.named_children(&mut cursor));
    }
    false
}

/// Find the node whose byte span exactly equals `range`. When several nested
/// nodes share that exact span, return the deepest one. The shallow wrapper
/// often carries no `name` field, so returning it would defeat declaration-name
/// resolution.
pub fn node_for_exact_range<'tree>(root: Node<'tree>, range: &Range) -> Option<Node<'tree>> {
    node_for_exact_range_with_step(root, range, || true)
}

/// Metered exact-span lookup. `None` means either no matching node or that
/// `scope_step` stopped the walk; the caller retains its own typed stop reason.
pub fn node_for_exact_range_with_step<'tree>(
    root: Node<'tree>,
    range: &Range,
    mut scope_step: impl FnMut() -> bool,
) -> Option<Node<'tree>> {
    let mut best: Option<Node<'tree>> = None;
    // One cursor for the whole descent. `Node::walk` allocates, and this
    // function is called once per declaration range against the same file, so
    // a cursor per visited node was a malloc per node (#3097).
    let mut cursor = root.walk();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if !scope_step() {
            return None;
        }
        if node.start_byte() > range.start_byte || node.end_byte() < range.end_byte {
            continue;
        }
        if node.start_byte() == range.start_byte && node.end_byte() == range.end_byte {
            // Exact-span nodes form a nested chain; overwriting keeps the
            // deepest node encountered so far.
            best = Some(node);
        }
        if range.start_byte < range.end_byte {
            // Siblings never overlap, so a child containing a non-empty range
            // covers its start byte, and every earlier sibling ends at or
            // before that byte. The seek lands on the first child ending after
            // `start_byte`: that child is the only candidate, and `None`
            // proves no child contains the range. Tree-sitter's seek does not
            // back out of a hidden node, so it can return `None` while later
            // children exist; that happens only when no visible child covers
            // the goal byte. The goal is therefore `start_byte` itself, never
            // `start_byte - 1`, which often lies in such a gap (whitespace
            // after a terminator). The parser balances repetitions, so the
            // seek is logarithmic in a wide child list where a scan from the
            // first child made one lookup per declaration quadratic (#23203).
            cursor.reset(node);
            if cursor.goto_first_child_for_byte(range.start_byte).is_some() {
                let child = cursor.node();
                if child.is_named() {
                    if !scope_step() {
                        return None;
                    }
                    if child.start_byte() <= range.start_byte && child.end_byte() >= range.end_byte
                    {
                        stack.push(child);
                    }
                }
            }
            continue;
        }
        // An empty range can lie in several siblings: one ending at it, empty
        // ones, and one starting at it. The seek can skip those, so scan.
        for child in node.named_children(&mut cursor) {
            if !scope_step() {
                return None;
            }
            // Named siblings are in source order, so once a child starts after
            // the range there is no later child that can contain it.
            if child.start_byte() > range.start_byte {
                break;
            }
            if child.end_byte() >= range.end_byte {
                stack.push(child);
            }
        }
    }
    best
}

/// Walk `node` and append every `ERROR` / `MISSING` span into `out`. Does NOT
/// recurse into `ERROR` nodes: every descendant would also report as errored
/// and the diagnostic list would explode. Used by `analyze_file` (to populate
/// the per-file cache), by `lsp::handlers::diagnostic` (for the fallback path
/// when the analyzer has no cached state) and by the structural fact collector
/// (for its recovered regions, #3777), so the paths share one source of truth
/// for the walk semantics and the `end_byte.max(start_byte)` clamp.
///
/// The walk enters only subtrees that `has_error`: tree-sitter adds every
/// child's error cost, a `MISSING` leaf's included, to its parent, so a
/// subtree without one holds neither kind of node. A clean file costs one
/// visit.
pub fn collect_parse_errors(node: Node, out: &mut Vec<ParseError>) {
    walk_tree_preorder(node, true, |node| {
        if !node.has_error() {
            return WalkControl::SkipChildren;
        }
        if node.is_error() || node.is_missing() {
            let kind = if node.is_missing() {
                ParseErrorKind::Missing(node.kind().to_string())
            } else {
                ParseErrorKind::Error
            };
            out.push(ParseError {
                range: parse_error_range(node),
                kind,
            });
            if node.is_error() {
                return WalkControl::SkipChildren;
            }
        }
        WalkControl::Continue
    });
}

/// Append one [`ParseErrorKind::Unclosed`] error per opening token in
/// `openers`, in the coordinates [`collect_parse_errors`] reports (#3501).
pub fn push_unclosed_construct_errors<'tree>(
    openers: impl IntoIterator<Item = Node<'tree>>,
    out: &mut Vec<ParseError>,
) {
    out.extend(openers.into_iter().map(|opener| ParseError {
        range: parse_error_range(opener),
        kind: ParseErrorKind::Unclosed(opener.kind().to_string()),
    }));
}

fn parse_error_range(node: Node<'_>) -> Range {
    Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte().max(node.start_byte()),
        start_line: node.start_position().row,
        end_line: node.end_position().row,
    }
}

/// What [`walk_tree_iterative`] should do after visiting a node on entry.
pub enum TreeWalkAction {
    /// Descend into the node's named children; do not call `exit` for this node.
    Descend,
    /// Descend into the node's named children, then call `exit` once all
    /// descendants have been visited.
    DescendWithExit,
    /// Do not descend into this node's children.
    Skip,
    /// Stop the entire traversal immediately without firing pending exits.
    Stop,
}

enum TreeWalkFrame<'tree> {
    Enter(Node<'tree>),
    Exit,
}

/// Iterative (stack-based) enter/exit tree-sitter walk over `root`'s named
/// descendants (root included). `enter` is called on the way down and decides
/// whether to descend and whether an `exit` callback should fire on the way back
/// up (`DescendWithExit`) once all of that node's descendants have been visited.
///
/// Children are visited in source order; `exit` calls nest correctly with
/// `enter`/`exit` pairs from descendants firing before their ancestor's `exit`.
pub fn walk_tree_iterative<State>(
    root: Node<'_>,
    state: &mut State,
    mut enter: impl FnMut(Node<'_>, &mut State) -> TreeWalkAction,
    mut exit: impl FnMut(&mut State),
) {
    let mut stack = vec![TreeWalkFrame::Enter(root)];
    while let Some(frame) = stack.pop() {
        match frame {
            TreeWalkFrame::Enter(node) => match enter(node, state) {
                TreeWalkAction::Descend => push_named_children(node, &mut stack),
                TreeWalkAction::DescendWithExit => {
                    stack.push(TreeWalkFrame::Exit);
                    push_named_children(node, &mut stack);
                }
                TreeWalkAction::Skip => {}
                TreeWalkAction::Stop => break,
            },
            TreeWalkFrame::Exit => exit(state),
        }
    }
}

/// Push `node`'s named children so the walk pops them in source order.
///
/// Collected through a cursor rather than by `named_child(index)`: tree-sitter
/// resolves a child by index by stepping a fresh cursor from the first child, so
/// an index loop over `k` children costs `O(k^2)`. A generated source file whose
/// program node holds tens of thousands of statements pays that once per level
/// (#2369). The cursor walks each child exactly once instead, and the reversal
/// of the freshly pushed span keeps the original visit order.
fn push_named_children<'tree>(node: Node<'tree>, stack: &mut Vec<TreeWalkFrame<'tree>>) {
    push_named_children_reversed_as(node, stack, TreeWalkFrame::Enter);
}

/// The grammar symbol ids that spell one node kind.
///
/// `Node::kind` costs a table lookup plus a `strlen` and a `strncmp` per
/// comparison, and a scan that asks it once per visited node pays that for the
/// whole file (#3097). `Node::kind_id` is a `u16` load, so the same question
/// asked against resolved ids is a register compare.
///
/// The ids are a set rather than the single answer `Language::id_for_node_kind`
/// gives, because a grammar may spell several distinct symbols with the same
/// name -- tree-sitter-cpp does so for 29 of them, `argument_list` and
/// `qualified_identifier` among them, because an alias and a rule can share a
/// name. Matching one id would therefore answer a narrower question than
/// `node.kind() == kind` does. Namedness is not part of the question for the
/// same reason: `kind()` does not consider it, so neither does this.
///
/// Resolve once per language and hold it for the walk.
#[derive(Debug, Clone)]
pub struct NodeKindIds {
    ids: Vec<u16>,
}

impl NodeKindIds {
    pub fn new(language: &tree_sitter::Language, kind: &str) -> Self {
        let ids = (0..u16::try_from(language.node_kind_count()).unwrap_or(u16::MAX))
            .filter(|id| language.node_kind_for_id(*id) == Some(kind))
            .collect::<Vec<_>>();
        Self { ids }
    }

    /// Whether `node.kind()` is the kind this set was resolved for.
    pub fn matches(&self, node: Node<'_>) -> bool {
        self.ids.contains(&node.kind_id())
    }
}

/// The parent of every node in one tree, recorded by a single downward pass.
///
/// A tree-sitter node carries no parent pointer. `ts_node_parent` recovers one
/// by re-descending from the root, scanning each level's children until it finds
/// the one that contains the node, so a single call costs the node's position in
/// the tree. A file whose translation unit holds thousands of siblings therefore
/// makes one parent question cost thousands of steps, and asking it once per
/// declaration is quadratic in the file (#2361, and #2369 for the same shape in
/// JavaScript).
///
/// The relation the question asks about is fixed for the tree, so one preorder
/// pass records all of it and every later question is a hash lookup.
/// [`Self::parent`] answers exactly what [`Node::parent`] answers -- it is built
/// from the same visible-child relation `ts_node_parent` descends through -- so
/// substituting it cannot change a walk's result.
///
/// The index owns one entry per node, so it costs memory proportional to the
/// tree. Build it for the tree a walk is about to traverse and drop it with the
/// walk.
pub struct ParentIndex<'tree> {
    parents: crate::hash::HashMap<usize, Node<'tree>>,
    #[cfg(any(test, feature = "test-support"))]
    parent_queries: AtomicUsize,
}

impl<'tree> ParentIndex<'tree> {
    /// Record the parent of every node beneath `root`.
    pub fn new(root: Node<'tree>) -> Self {
        Self::new_with_visit(root, |_| {})
    }

    /// Build an index while admitting both the traversal stack and its table.
    /// The caller keeps the table's admission alive until the index is dropped.
    pub fn try_new(
        root: Node<'tree>,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<Self, crate::execution_memory_budget::MemoryBudgetExceeded> {
        let mut index = Self::unindexed();
        let mut stack = Vec::new();
        crate::analyzer::structural::admission::try_push(&mut stack, root, admission)?;
        let mut cursor = root.walk();
        while let Some(node) = stack.pop() {
            cursor.reset(node);
            let before = stack.len();
            for child in node.children(&mut cursor) {
                index.try_record_parent(child, node, admission)?;
                crate::analyzer::structural::admission::try_push(&mut stack, child, admission)?;
            }
            stack[before..].reverse();
        }
        let stack_charge = crate::allocation_size::conservative_heap_bytes(
            stack
                .capacity()
                .saturating_mul(std::mem::size_of::<Node<'tree>>()),
        );
        drop(stack);
        admission.release(stack_charge);
        Ok(index)
    }

    /// Build the parent index while visiting each node once in AST preorder.
    pub fn new_with_visit(root: Node<'tree>, mut visit: impl FnMut(Node<'tree>)) -> Self {
        let mut parents = crate::hash::HashMap::default();
        let mut cursor = root.walk();
        let mut stack = vec![root];
        while let Some(node) = stack.pop() {
            visit(node);
            // Visible children, named and anonymous alike: that is the relation
            // `ts_node_parent` walks, so an index built from anything narrower
            // would answer a different question for an anonymous node.
            cursor.reset(node);
            let before = stack.len();
            stack.extend(node.children(&mut cursor));
            for child in &stack[before..] {
                parents.insert(child.id(), node);
            }
            stack[before..].reverse();
        }
        Self {
            parents,
            #[cfg(any(test, feature = "test-support"))]
            parent_queries: AtomicUsize::new(0),
        }
    }

    /// An index that records nothing, so every question is answered by
    /// [`Node::parent`] itself.
    ///
    /// This is what a caller outside a traversal passes: it asks a bounded
    /// number of parent questions about a tree it does not otherwise walk, so
    /// indexing the tree would cost more than the questions do. It allocates
    /// nothing. A per-node caller inside a walk must pass a real index instead
    /// -- that is the shape this type exists to remove.
    pub fn unindexed() -> Self {
        Self {
            parents: crate::hash::HashMap::default(),
            #[cfg(any(test, feature = "test-support"))]
            parent_queries: AtomicUsize::new(0),
        }
    }

    /// Record an edge supplied by a coordinated primary traversal. Record
    /// visible named and anonymous children before visiting them, so ancestry
    /// consumers need no independent whole-tree indexing pass.
    pub fn record_parent(&mut self, child: Node<'tree>, parent: Node<'tree>) {
        if let Some(previous) = self.parents.insert(child.id(), parent) {
            assert_eq!(previous.id(), parent.id(), "a parser node has one parent");
        }
    }

    /// Record an edge after admitting a replacement table. Start with an empty
    /// index and use this method for every insertion. The same admission owner
    /// must hold the table's charge until this index is dropped.
    pub fn try_record_parent(
        &mut self,
        child: Node<'tree>,
        parent: Node<'tree>,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let previous = crate::analyzer::structural::admission::try_insert(
            &mut self.parents,
            child.id(),
            parent,
            admission,
        )?;
        if let Some(previous) = previous {
            assert_eq!(previous.id(), parent.id(), "a parser node has one parent");
        }
        Ok(())
    }

    /// Admit and record each visible child in the index.
    pub fn try_record_children(
        &mut self,
        node: Node<'tree>,
        admission: &mut dyn crate::analyzer::structural::admission::StructuralAdmission,
    ) -> Result<(), crate::execution_memory_budget::MemoryBudgetExceeded> {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.try_record_parent(child, node, admission)?;
        }
        Ok(())
    }

    /// Record `node` as the parent of each of its visible children.
    ///
    /// A traversal that already reaches every node calls this as it enters one
    /// and pays no second whole-tree pass. Visible children, named and
    /// anonymous alike: that is the relation `ts_node_parent` walks, so an
    /// index built from anything narrower would answer a different question
    /// for an anonymous node.
    pub fn record_children(&mut self, node: Node<'tree>) {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.record_parent(child, node);
        }
    }

    /// The parent of `node`, or `None` for the root.
    ///
    /// A node the index does not hold -- the indexed root, a node of another
    /// tree, or any node at all when the index is [`Self::unindexed`] -- falls
    /// back to [`Node::parent`], which answers the same question and pays the
    /// walk this index exists to avoid.
    pub fn parent(&self, node: Node<'tree>) -> Option<Node<'tree>> {
        #[cfg(any(test, feature = "test-support"))]
        self.parent_queries.fetch_add(1, Ordering::Relaxed);
        match self.parents.get(&node.id()) {
            Some(parent) => Some(*parent),
            None => node.parent(),
        }
    }

    /// Whether this index contains a descendant of its indexed root.
    /// The root itself is deliberately excluded; callers compare its identity separately.
    pub fn contains(&self, node: Node<'_>) -> bool {
        self.parents.contains_key(&node.id())
    }

    /// Conservative backing-table weight for an admission-owned index.
    pub fn admitted_heap_bytes(&self) -> usize {
        crate::allocation_size::hash_table_heap_bytes(
            self.parents.capacity(),
            std::mem::size_of::<(usize, Node<'tree>)>(),
        )
    }

    /// Every ancestor of `node`, innermost first, ending at the root.
    ///
    /// This is the shape an ancestor climb must take. Written as repeated
    /// `Node::parent` calls the same walk is quadratic in depth, because each
    /// step re-descends from the root (#1927); through the index each step is a
    /// hash lookup.
    pub fn ancestors(&self, node: Node<'tree>) -> Ancestors<'_, 'tree> {
        Ancestors {
            index: self,
            current: Some(node),
        }
    }

    /// Reset the number of parent questions answered by this index.
    #[cfg(any(test, feature = "test-support"))]
    pub fn reset_parent_query_count_for_test(&self) {
        self.parent_queries.store(0, Ordering::Relaxed);
    }

    /// Return the number of parent questions answered since construction or reset.
    #[cfg(any(test, feature = "test-support"))]
    pub fn parent_query_count_for_test(&self) -> usize {
        self.parent_queries.load(Ordering::Relaxed)
    }
}

/// Iterator returned by [`ParentIndex::ancestors`].
pub struct Ancestors<'index, 'tree> {
    index: &'index ParentIndex<'tree>,
    current: Option<Node<'tree>>,
}

impl<'tree> Iterator for Ancestors<'_, 'tree> {
    type Item = Node<'tree>;

    fn next(&mut self) -> Option<Node<'tree>> {
        let parent = self.index.parent(self.current?)?;
        self.current = Some(parent);
        Some(parent)
    }
}

/// Canonical leaf tokens for overload identity. Traversal is iterative and
/// excludes comment subtrees, missing recovery tokens and source trivia.
pub fn canonical_type_tokens(node: Node<'_>, source: &str) -> Vec<String> {
    canonical_type_tokens_redirecting(node, source, &|_| None)
}

/// Canonical tokens with a language hook selecting a replacement subtree.
pub fn canonical_type_tokens_redirecting<'tree>(
    node: Node<'tree>,
    source: &str,
    redirect: &dyn Fn(Node<'tree>) -> Option<Node<'tree>>,
) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        if node.is_extra() || is_comment_kind(node.kind()) || node.is_missing() {
            continue;
        }
        if let Some(replacement) = redirect(node) {
            pending.push(replacement);
        } else if node.child_count() == 0 {
            if node.end_byte() > node.start_byte() {
                tokens.push(source[node.byte_range()].to_owned());
            }
        } else {
            push_children_reversed(node, &mut pending);
        }
    }
    tokens
}

/// Length-delimited tokens keep punctuation and explicit structural markers
/// unambiguous without depending on whitespace or parameter names.
pub fn overload_discriminator(tokens: impl IntoIterator<Item = String>) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(b"bifrost.overload-discriminator.v1");
    for token in tokens {
        digest.update((token.len() as u64).to_le_bytes());
        digest.update(token.as_bytes());
    }
    digest.finalize().into()
}

/// A parameter boundary and its type; incomplete syntax keeps the slot.
pub fn overload_parameter_tokens(node: Option<Node<'_>>, source: &str) -> Vec<String> {
    let mut tokens = vec!["<parameter>".to_owned()];
    // Type punctuation is emitted as separate tree-sitter leaves; identifiers
    // cannot contain angle brackets (escaped names retain their delimiters).
    // Thus a real canonical type leaf cannot equal the single <untyped> token.
    tokens.extend(
        node.map(|node| canonical_type_tokens(node, source))
            .filter(|tokens| !tokens.is_empty())
            .unwrap_or_else(|| vec!["<untyped>".to_owned()]),
    );
    tokens
}

#[cfg(test)]
mod tests {
    use super::expanded_comment_start;
    use crate::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn named_preorder_parent_for_subtree_and_control_flow() {
        use super::{
            WalkControl, try_walk_named_tree_preorder, try_walk_named_tree_preorder_with_parent,
        };
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser
            .parse("fn example() { let x = 1; let y = 2; return x + y; }", None)
            .unwrap();
        let root = tree.root_node().named_child(0).unwrap();
        assert!(root.parent().is_some());
        for include_root in [false, true] {
            for stop in [false, true] {
                let control = |node: tree_sitter::Node<'_>| {
                    if stop && node.kind() == "return_expression" {
                        WalkControl::Break
                    } else if node.kind() == "let_declaration" {
                        WalkControl::SkipChildren
                    } else {
                        WalkControl::Continue
                    }
                };
                let mut old = Vec::new();
                try_walk_named_tree_preorder(root, include_root, |node| {
                    old.push(node.id());
                    Ok::<_, ()>(control(node))
                })
                .unwrap();
                let mut new = Vec::new();
                try_walk_named_tree_preorder_with_parent(root, include_root, |node, parent| {
                    assert_eq!(parent.get(), node.parent());
                    new.push(node.id());
                    Ok::<_, ()>(control(node))
                })
                .unwrap();
                assert_eq!(old, new);
                assert!(new.len() > 1);
            }
        }
        let result = try_walk_named_tree_preorder_with_parent(root, true, |_, _| {
            Err::<WalkControl, _>("stop")
        });
        assert_eq!(result, Err("stop"));
    }

    #[test]
    #[hardwon("#19158: parenthesized expressions selected comment extras instead of operands")]
    fn parenthesized_expression_skips_comments() {
        use super::{expression_target_node, unwrap_parenthesized_expression};
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        for expression in [
            "(/* c */ a)",
            "(// c\n a)",
            "((/* c1 */ (/* c2 */ a)))",
            "(a /* trailing */)",
        ] {
            let source = format!("fn f() {{ let _ = {expression}; }}");
            let tree = parser.parse(&source, None).unwrap();
            let mut stack = vec![tree.root_node()];
            let wrapper = loop {
                let node = stack.pop().expect("parenthesized expression");
                if node.kind() == "parenthesized_expression" {
                    break node;
                }
                stack.extend(super::named_children_iter(node));
            };
            for result in [
                expression_target_node(wrapper),
                unwrap_parenthesized_expression(wrapper),
            ] {
                assert_eq!(
                    result.utf8_text(source.as_bytes()).unwrap(),
                    "a",
                    "{expression}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#9440: Tree-sitter 0.25 reverse cursor skipped earlier siblings at raw index 255")]
    fn preorder_preserves_all_wide_siblings() {
        use super::{WalkControl, walk_tree_preorder};
        let source: String = (0..320).map(|i| format!("fn f{i}() {{}}\n")).collect();
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(&source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error());
        assert_eq!(root.named_child_count(), 320);
        let mut visited = Vec::new();
        walk_tree_preorder(root, true, |node| {
            if node == root {
                WalkControl::Continue
            } else {
                visited.push(node.utf8_text(source.as_bytes()).unwrap());
                WalkControl::SkipChildren
            }
        });
        let expected: Vec<_> = (0..320).map(|i| format!("fn f{i}() {{}}")).collect();
        assert_eq!(visited, expected);
        let child = root.named_child(255).unwrap();
        let mut count = 0;
        walk_tree_preorder(child, true, |_| {
            count += 1;
            WalkControl::SkipChildren
        });
        assert_eq!(count, 1, "a subtree walk must not escape its root");
    }

    /// The boost preprocessor limit-header shape from #1775.
    const BOOST_SHAPE: &str = "\
# /* Copyright (C) 2001
#  * Housemarque Oy
#  */
#
# ifndef GUARD_HPP
# define GUARD_HPP
#
# define BOOST_PP_BOOL_0 0
# define BOOST_PP_BOOL_1 1
";

    #[test]
    #[hardwon("#1775: C++ spaced preprocessor directives were mistaken for attached comments")]
    fn cpp_spaced_directive_lines_terminate_the_walk() {
        let declaration = BOOST_SHAPE.find("# define BOOST_PP_BOOL_1 1").unwrap();

        assert_eq!(
            expanded_comment_start(Language::Cpp, BOOST_SHAPE, declaration),
            declaration,
            "`# define`/`# ifndef` are directives, so the macro has no attached comment"
        );
    }

    #[test]
    #[hardwon("#1775: applying C++ directive rules detached hash comments in Python, Ruby and PHP")]
    fn hash_comment_languages_still_attach_every_hash_line() {
        // The same bytes read as a hash-comment language: every `# ` line is a
        // comment, so the whole block above the declaration attaches.
        let declaration = BOOST_SHAPE.find("# define BOOST_PP_BOOL_1 1").unwrap();

        for language in [Language::Python, Language::Ruby, Language::Php] {
            assert_eq!(
                expanded_comment_start(language, BOOST_SHAPE, declaration),
                0,
                "{language:?} spells a line comment with `#`"
            );
        }
    }

    #[test]
    #[hardwon("#1775: comment text in C++ null directives was lost from the macro documentation")]
    fn cpp_null_directives_carrying_comment_text_stay_attached() {
        let source = "\
# /* Fast path toggle.
#  * Second line.
#  */
#
# define FAST 1
";
        let declaration = source.find("# define FAST 1").unwrap();

        assert_eq!(
            expanded_comment_start(Language::Cpp, source, declaration),
            0,
            "a null directive whose payload is comment text is the macro's docstring"
        );
    }

    #[test]
    #[hardwon("#1775: the directive after a block comment caused the comment walk to stop early")]
    fn cpp_directive_after_a_block_comment_keeps_the_comment() {
        let source = "/** Fast path toggle. */\n# define FAST 1\n";
        let declaration = source.find("# define FAST 1").unwrap();

        assert_eq!(
            expanded_comment_start(Language::Cpp, source, declaration),
            0
        );
    }

    #[test]
    #[hardwon("#1775: the C++ directive gate treated an inline hash in Python inconsistently")]
    fn python_inline_comment_boundary_survives_the_language_gate() {
        // The `# ` fallback on a terminating code line is a hash-comment-only
        // rule: it must not fire for a C++ line that merely contains `# `.
        let python = "value = 1  # nearby\ndef work():\n";
        let declaration = python.find("def work").unwrap();
        assert_eq!(
            expanded_comment_start(Language::Python, python, declaration),
            python.find("# nearby").unwrap()
        );

        let cpp = "int value = 1;  # not a comment\nvoid work() {}\n";
        let declaration = cpp.find("void work").unwrap();
        assert_eq!(
            expanded_comment_start(Language::Cpp, cpp, declaration),
            declaration
        );
    }

    fn parse_rust(source: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        parser.parse(source, None).unwrap()
    }

    fn byte_span(start_byte: usize, end_byte: usize) -> crate::analyzer::model::Range {
        crate::analyzer::model::Range {
            start_byte,
            end_byte,
            start_line: 0,
            end_line: 0,
        }
    }

    #[test]
    fn exact_range_seek_matches_every_named_span() {
        use super::node_for_exact_range;
        // A comment before the first item, trivia between items and an
        // unterminated item give the seek extras, gaps and ERROR nodes.
        let source = "// head\n\n/// doc\nfn a(x: i32) -> i32 { (x) }\n\n\
                      struct S { f: u8 }\n\nfn broken( {\n  let y = ;\n}\n";
        let tree = parse_rust(source);
        let root = tree.root_node();
        assert!(root.has_error());
        // The reference reaches nodes the way the walk does: through named
        // children from the root.
        let mut named = Vec::new();
        let mut stack = vec![(root, 0usize)];
        let mut cursor = root.walk();
        while let Some((node, depth)) = stack.pop() {
            named.push((node, depth));
            stack.extend(node.named_children(&mut cursor).map(|c| (c, depth + 1)));
        }
        let mut ranges: Vec<(usize, usize)> = named
            .iter()
            .map(|(node, _)| (node.start_byte(), node.end_byte()))
            .collect();
        for offset in 0..=source.len() {
            ranges.push((offset, offset));
            ranges.push((offset, (offset + 1).min(source.len())));
        }
        for (start, end) in ranges {
            let exact: Vec<_> = named
                .iter()
                .filter(|(node, _)| node.start_byte() == start && node.end_byte() == end)
                .collect();
            let found = node_for_exact_range(root, &byte_span(start, end));
            assert_eq!(found.is_some(), !exact.is_empty(), "{start}..{end}");
            let Some(found) = found else { continue };
            assert_eq!(found.byte_range(), start..end);
            if start < end {
                // Non-empty exact spans form one nested chain.
                let deepest = exact.iter().max_by_key(|(_, depth)| *depth).unwrap().0;
                assert_eq!(found, deepest, "{start}..{end}");
            }
        }
    }

    #[test]
    #[hardwon("#23203: exact-range lookup scanned every earlier sibling, quadratic per file")]
    fn exact_range_lookup_steps_do_not_grow_with_earlier_siblings() {
        use super::node_for_exact_range_with_step;
        let source: String = (0..2000).map(|i| format!("fn f{i}() {{}}\n")).collect();
        let tree = parse_rust(&source);
        let root = tree.root_node();
        assert_eq!(root.named_child_count(), 2000);
        let mut cursor = root.walk();
        for item in root.named_children(&mut cursor) {
            let name = item.child_by_field_name("name").unwrap();
            for target in [item, name] {
                let range = super::node_range(target);
                let mut steps = 0usize;
                let found = node_for_exact_range_with_step(root, &range, || {
                    steps += 1;
                    true
                });
                assert_eq!(found, Some(target));
                assert!(steps <= 8, "{steps} steps for {range:?}");
                // A meter that refuses the last step stops the lookup.
                let mut remaining = steps - 1;
                let stopped = node_for_exact_range_with_step(root, &range, || {
                    let admitted = remaining > 0;
                    remaining = remaining.saturating_sub(1);
                    admitted
                });
                assert_eq!(stopped, None, "{range:?}");
            }
        }
    }
}
