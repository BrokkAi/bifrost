//! Which lowered exception dispatchers provably receive every exception.
//!
//! A lowered `try` with handlers has one dispatcher: a switch-case edge to each
//! handler and one exceptional edge that rethrows out of the statement. The
//! guarded-path analysis reads that exceptional successor as propagation out of
//! the protected statement, so a handler that catches everything still looks
//! non-exhaustive there. [`exhaustive_handler_dispatchers`] asks each language
//! hook whether the dispatcher's clauses cover every exception, and the
//! guarded-path analysis uses that answer to resume in the single handler.
//!
//! The hook is a query-time fact. Lowering stays per file and keeps the
//! propagation edge; a language without the hook answers `false`, so the
//! guarded-path analysis keeps its previous fail-closed answer.

use crate::analyzer::Language;
use crate::analyzer::ProjectFile;
use crate::analyzer::i_analyzer::IAnalyzer;
use crate::analyzer::languages::language_support_for_hook;
use crate::analyzer::semantic::type_flow::source_span_for_node;
use crate::analyzer::semantic::{
    ControlEdgeKind, ProcedureSemantics, ProgramPointId, SourceMappingKind,
};
use crate::hash::HashSet;
use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;
use tree_sitter::Node;

/// The handler dispatchers of `semantics` whose language hook proves every
/// exception enters a handler.
///
/// The answer depends on the workspace when a language's hook resolves handler
/// types, so only a caller that records its reads may consume it. Guarded
/// paths read it per event continuation, within the query that resolves the
/// call as well.
pub fn exhaustive_handler_dispatchers(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    syntax: &PreparedSyntaxTree,
    semantics: &ProcedureSemantics,
    language: Language,
) -> HashSet<ProgramPointId> {
    let Some(support) = language_support_for_hook(language, "handler_dispatcher_is_exhaustive")
    else {
        return HashSet::default();
    };
    semantics
        .points()
        .iter()
        .filter(|point| is_handler_dispatcher(semantics, point.id))
        .filter(|point| {
            support.handler_dispatcher_is_exhaustive(analyzer, file, syntax, semantics, point.id)
        })
        .map(|point| point.id)
        .collect()
}

/// The dispatcher shape a `try` with handlers lowers to: at least one
/// switch-case successor and exactly one exceptional successor that rethrows
/// out of the statement.
///
/// The shape alone does not prove the point is a handler dispatcher. Each
/// language hook checks the dispatcher's exact syntax before answering.
fn is_handler_dispatcher(semantics: &ProcedureSemantics, point: ProgramPointId) -> bool {
    let mut enters_handler = false;
    let mut uncaught = 0usize;
    for (_, edge) in semantics.successor_edges(point) {
        match edge.kind {
            ControlEdgeKind::SwitchCase => enters_handler = true,
            ControlEdgeKind::Exceptional => uncaught += 1,
            _ => {}
        }
    }
    enters_handler && uncaught == 1
}

/// The exact syntax node that `dispatcher`'s source mapping anchors, when the
/// mapping is an exact one.
///
/// A language hook reads the try statement's clauses from this node, so a
/// synthetic or stale mapping answers `None` and the hook fails closed.
pub fn exact_dispatcher_node<'tree>(
    semantics: &ProcedureSemantics,
    syntax: &'tree PreparedSyntaxTree,
    dispatcher: ProgramPointId,
) -> Option<Node<'tree>> {
    let mapping = semantics.source_mapping(semantics.point(dispatcher)?.source)?;
    if mapping.kind != SourceMappingKind::Exact {
        return None;
    }
    let span = mapping.locator.anchor().span();
    let root = syntax.tree().root_node();
    let node =
        root.named_descendant_for_byte_range(span.start_byte() as usize, span.end_byte() as usize)?;
    (source_span_for_node(node) == span).then_some(node)
}
