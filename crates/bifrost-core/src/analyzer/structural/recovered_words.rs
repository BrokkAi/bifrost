//! The parser-token words of a file whose parse is malformed or not proven
//! complete (#21856).
//!
//! A name tool that finds no declaration may report "absent" only when no file
//! could hold a declaration the parser lost. Error recovery loses declarations
//! without a trace in the fact rows, so a malformed file persists the distinct
//! words of the text the parser tree owns. A queried name is possible in that
//! file when the last word run of its terminal is one of those words.
//!
//! The walk covers EVERY node of the tree, whatever its kind: a mis-paired
//! `"""` or comment opener can swallow a declaration into a well-formed string
//! or comment, and an `ERROR` subtree is exactly where the structural walk
//! admitted no fact. Splitting the text a node owns into runs is value matching
//! on text the tree already assigned to a node.

use super::collector::StructuralFactCollectorStop;
use super::facts::StructuralFactRows;
use crate::analyzer::tree_walk::{WalkControl, try_walk_tree_preorder};
use crate::cancellation::{CancellationToken, is_cancelled_at_checkpoint};
use crate::hash::HashSet;
use tree_sitter::Node;

/// The maximal runs of letters, digits and `_` in `text`. Everything else,
/// including `$`, operators, quotes and whitespace, separates runs.
pub fn word_runs(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|run| !run.is_empty())
}

/// The words of every byte of `source` the tree gives to a node: distinct,
/// sorted.
///
/// A node's own text is its whole text when it is a leaf, and the bytes its
/// children leave uncovered otherwise. The second case is not empty in
/// practice: a grammar's external scanner can hide the body of a comment or a
/// string inside a parent whose only child is the delimiter token (#21856: a
/// Scala `comment` node has the single child `//`). Every byte belongs to
/// exactly one node's own text, and the root's own text includes the bytes
/// outside its span, so no byte escapes the walk. A run that a token boundary
/// splits (Kotlin `1L` is the leaves `1` and `L`) contributes its pieces, which
/// are the words the parser itself sees.
///
/// Residual (#21856): a name is matched by its last whole word run, so a word
/// that a token boundary cuts is stored only as pieces and can be missed. This
/// affects literal pieces only: a Kotlin `1L` is the tokens `1` and `L`, and a
/// Java string literal can hold an escape such as `\n` as its own node. An
/// identifier is one token in each grammar, so a declaration name is never cut.
pub fn tree_words(
    root: Node<'_>,
    source: &str,
    cancellation: Option<&CancellationToken>,
) -> Result<Vec<Box<str>>, StructuralFactCollectorStop> {
    let mut words: HashSet<Box<str>> = HashSet::default();
    let mut add = |range: std::ops::Range<usize>| {
        if range.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(&source.as_bytes()[range]);
        for run in word_runs(&text) {
            if !words.contains(run) {
                words.insert(run.into());
            }
        }
    };
    let mut visited = 0usize;
    let root_id = root.id();
    try_walk_tree_preorder(root, true, |node| {
        visited += 1;
        if is_cancelled_at_checkpoint(cancellation, visited) {
            return Err(StructuralFactCollectorStop::Cancelled);
        }
        let is_root = node.id() == root_id;
        let mut position = if is_root { 0 } else { node.start_byte() };
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            add(position..child.start_byte());
            position = position.max(child.end_byte());
        }
        // A zero-width MISSING leaf has empty text and contributes nothing.
        add(position..if is_root {
            source.len()
        } else {
            node.end_byte()
        });
        Ok(WalkControl::Continue)
    })?;
    let mut words: Vec<Box<str>> = words.into_iter().collect();
    words.sort_unstable();
    Ok(words)
}

/// Attach the tree words to `rows` when the file is malformed or not proven
/// complete: the rows record recovered regions, or `parse_is_partial`. A
/// healthy file keeps no words, so it pays for no walk.
pub fn attach_recovered_words(
    rows: StructuralFactRows,
    root: Node<'_>,
    source: &str,
    parse_is_partial: bool,
    cancellation: Option<&CancellationToken>,
) -> Result<StructuralFactRows, StructuralFactCollectorStop> {
    if rows.recovered_regions().is_empty() && !parse_is_partial {
        return Ok(rows);
    }
    Ok(rows.with_recovered_words(tree_words(root, source, cancellation)?))
}
