//! The shared closed-world identifier accounting of the JVM lowerers.
//!
//! The algorithm is one depth-first walk over the finished tree plus a
//! deferred emission phase. A node whose subtree the lowering walk refused
//! as recovered syntax is skipped whole. Every other named node is
//! census-classified: a kind the producer does not model (`Unsupported` or
//! `Absent`) opens the file with a reference enumeration gap while the walk
//! still descends below it. An identifier-kind token must then be accounted
//! for in exactly one of three ways: it was published (a reference or
//! declaration row, or a site the language counts as its row), it matches an
//! explicitly listed non-reference role, or an existing enumeration gap
//! already covers its range. Anything else is collected and, once the walk
//! ends, opened with a reference enumeration gap. Emission is deferred so
//! publishing a gap site cannot disturb the immutable published/covered
//! lookups the collection phase indexed before the walk.
//!
//! Everything that differs by language is a hook on [`ClosedWorldAudit`]:
//! the identifier token kinds, the census table behind the classification,
//! the recovered-subtree predicate, how a published identifier is
//! recognized, the listed non-reference roles, whether an existing gap
//! range covers a token, the scope a gap site is allocated in, and how a
//! gap site is created and deduplicated. The census tables and role rules
//! stay in each language's resolution module; this module owns only the
//! walk, the classification order, and the gap emission.

use crate::member_type_coverage::NodeKindClass;
use brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId;
use brokk_bifrost_core::hash::HashSet;
use tree_sitter::Node;

/// The per-language rules the shared closed-world audit consults. A builder
/// implements this trait next to its census table; the audit itself is
/// [`audit_closed_world`].
pub(crate) trait ClosedWorldAudit<'source> {
    /// The grammar kinds that spell identifier tokens.
    fn identifier_kinds(&self) -> &'static [&'static str];
    /// The census class of one node kind under this language's table.
    fn census_class(&self, kind: &str) -> NodeKindClass;
    /// Whether the lowering walk refused this subtree as recovered syntax,
    /// so the audit must not descend into it either.
    fn skip_recovered_subtree(&self, node: Node<'source>) -> bool;
    /// Whether this identifier token already carries its published row (or
    /// the site this language counts as that row).
    fn identifier_is_published(&self, node: Node<'source>) -> bool;
    /// Whether this token matches an explicitly listed non-reference role
    /// of this language.
    fn identifier_is_listed_non_reference(&self, node: Node<'source>) -> bool;
    /// Whether an enumeration gap published before the audit already covers
    /// this byte range.
    fn gap_already_covers(&self, start_byte: usize, end_byte: usize) -> bool;
    /// The scope a new enumeration gap site for this node is allocated in.
    fn enumeration_gap_scope(&self, node: Node<'source>) -> ResolutionScopeId;
    /// Index the builder's published facts for the collection phase. Runs
    /// once, before the walk; the predicates above then read only indexes.
    fn prepare_closed_world_audit(&mut self);
    /// Allocate the gap site for one collected node and publish its
    /// `UnsupportedRoute` reference enumeration gap, deduplicated per site.
    fn open_enumeration_gap(&mut self, node: Node<'source>, scope: ResolutionScopeId);
}

/// The closed-world backstop shared by the JVM lowerers: census-check every
/// node and account for every identifier token, opening a reference
/// enumeration gap for anything unaccounted. See the module docs for the
/// algorithm and [`ClosedWorldAudit`] for the language rules.
pub(crate) fn audit_closed_world<'source, B>(builder: &mut B, root: Node<'source>)
where
    B: ClosedWorldAudit<'source>,
{
    builder.prepare_closed_world_audit();
    let identifier_kinds = builder.identifier_kinds();
    // Phase 1 (immutable): collect every node that needs an enumeration
    // gap, with all lookups reads against indexes prepared before the walk.
    let mut needs_gap: Vec<Node<'source>> = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if builder.skip_recovered_subtree(node) {
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
        if !node.is_named() {
            continue;
        }
        let (start, end) = (node.start_byte(), node.end_byte());
        if matches!(
            builder.census_class(node.kind()),
            NodeKindClass::Unsupported | NodeKindClass::Absent
        ) && !builder.gap_already_covers(start, end)
        {
            needs_gap.push(node);
            continue;
        }
        if identifier_kinds.contains(&node.kind())
            && !builder.identifier_is_published(node)
            && !builder.identifier_is_listed_non_reference(node)
            && !builder.gap_already_covers(start, end)
        {
            needs_gap.push(node);
        }
    }
    // Phase 2 (mutable): open each collected node's enumeration.
    for node in needs_gap {
        let scope = builder.enumeration_gap_scope(node);
        builder.open_enumeration_gap(node, scope);
    }
}

/// Mark every identifier-kind token under `node` as accounted for by a
/// listed non-reference role. Import clauses use this: their tokens are
/// accounted by the route, reference, and gap facts import publishing
/// emits, and a token that also carries a reference row keeps it (the
/// publisher check runs before the listed-role check).
pub(crate) fn mark_identifier_tokens<'tree>(
    node: Node<'tree>,
    identifier_kinds: &[&str],
    tokens: &mut HashSet<usize>,
) {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if identifier_kinds.contains(&current.kind()) {
            tokens.insert(current.id());
        }
        let mut cursor = current.walk();
        stack.extend(current.named_children(&mut cursor));
    }
}
