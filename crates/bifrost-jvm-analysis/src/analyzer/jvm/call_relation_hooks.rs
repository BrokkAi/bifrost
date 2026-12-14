//! Per-language call-syntax hooks for the shared JVM incoming-call
//! projection in `super::native_call_relations`.
//!
//! The projection owns target identity (selected inverse rows) and source
//! admission; this module owns how a caller file's grammar recognizes an
//! invocation at an already-confirmed reference site. Dispatch is by caller
//! file language: a file is parsed only under a grammar with an
//! `accept_reference` hook, never under another language's grammar.
//!
//! PR1 wired the Java grammar; PR2 adds Kotlin; PR3 adds Scala. Languages
//! without a hook fail closed: no parse, no accepted reference, and the
//! shared projection lowers the caller inventory to Incomplete.

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;
use brokk_bifrost_analysis::analyzer::usages::get_definition::parse_tree_for_language;
use brokk_bifrost_core::analyzer::model::{CodeUnit, Language, ProjectFile};
use tree_sitter::{Node, Tree};

/// A caller file's parsed tree, retained for accept checks. Scala also
/// retains its source text: the value-apply guard compares the selected
/// terminal identifier's own spelling against the edge target, which
/// needs the bytes the tree was parsed from.
pub(crate) enum CallerTree {
    Java(Tree),
    Kotlin(Tree),
    Scala(Tree, String),
}

/// Recover the call owned by an exact convention anchor. A token or index
/// suffix must be an immediate child of the producer's call expression.
pub(crate) fn convention_call_syntax(
    tree: &CallerTree,
    anchor: brokk_bifrost_core::analyzer::model::Range,
    target: &CodeUnit,
) -> Option<brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSiteSyntax> {
    convention_call_syntax_for_name(tree, anchor, target.terminal_name())
}

#[cfg(test)]
thread_local! {
    static OPERAND_COLLECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn convention_call_syntax_for_name(
    tree: &CallerTree,
    anchor: brokk_bifrost_core::analyzer::model::Range,
    name: &str,
) -> Option<brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSiteSyntax> {
    use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::{
        CallArgumentSyntax, CallSiteSyntax, CallSyntaxKind,
    };
    use brokk_bifrost_core::analyzer::usages::reference_site::node_range;
    let CallerTree::Kotlin(tree) = tree else {
        return None;
    };
    let mut node = tree
        .root_node()
        .descendant_for_byte_range(anchor.start_byte, anchor.end_byte)?;
    while node.start_byte() != anchor.start_byte || node.end_byte() != anchor.end_byte {
        node = node.parent()?;
        if node.start_byte() < anchor.start_byte || node.end_byte() > anchor.end_byte {
            return None;
        }
    }
    let call = node.parent()?;
    // Reject unsupported constructs before walking their children: a destructuring
    // declaration has one convention anchor per component and a shared parent.
    if !matches!(
        call.kind(),
        "additive_expression"
            | "multiplicative_expression"
            | "comparison_expression"
            | "range_expression"
            | "assignment"
            | "check_expression"
            | "prefix_expression"
            | "postfix_expression"
            | "indexing_expression"
            | "directly_assignable_expression"
    ) {
        return None;
    }
    #[cfg(test)]
    OPERAND_COLLECTIONS.with(|count| count.set(count.get() + 1));
    let mut cursor = call.walk();
    let operands: Vec<_> = call
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .collect();
    let mut call_range = node_range(call);
    let (receiver, arguments): (Node<'_>, Vec<Node<'_>>) = match call.kind() {
        "additive_expression"
        | "multiplicative_expression"
        | "comparison_expression"
        | "range_expression"
        | "assignment"
            if !node.is_named() && operands.len() == 2 =>
        {
            (operands[0], vec![operands[1]])
        }
        "check_expression" if !node.is_named() && operands.len() == 2 => {
            (operands[1], vec![operands[0]])
        }
        "prefix_expression" | "postfix_expression" if !node.is_named() && operands.len() == 1 => {
            (operands[0], vec![])
        }
        "indexing_expression" | "directly_assignable_expression"
            if node.is_named() && operands.len() >= 2 && operands[1].id() == node.id() =>
        {
            let written_value = if name == "set" {
                let assignment = call
                    .parent()
                    .filter(|parent| parent.kind() == "assignment")?;
                let mut cursor = assignment.walk();
                if !assignment
                    .children(&mut cursor)
                    .any(|child| child.kind() == "=")
                {
                    return None;
                }
                let mut cursor = assignment.walk();
                let written: Vec<_> = assignment
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra())
                    .collect();
                let [left, right] = written.as_slice() else {
                    return None;
                };
                if left.id() != call.id() {
                    return None;
                }
                call_range = node_range(assignment);
                Some(*right)
            } else {
                None
            };
            let mut args: Vec<_> = operands[1..]
                .iter()
                .flat_map(|suffix| {
                    let mut cursor = suffix.walk();
                    suffix
                        .named_children(&mut cursor)
                        .filter(|child| !child.is_extra())
                        .collect::<Vec<_>>()
                })
                .collect();
            args.extend(written_value);
            (operands[0], args)
        }
        _ => return None,
    };
    Some(CallSiteSyntax {
        range: call_range,
        callee_range: anchor,
        receiver: Some(node_range(receiver)),
        arguments: arguments
            .into_iter()
            .enumerate()
            .map(|(position, arg)| CallArgumentSyntax {
                range: node_range(arg),
                name: None,
                position: Some(position),
                spread: false,
            })
            .collect(),
        kind: CallSyntaxKind::Method,
    })
}

/// Whether caller files in `language` have an accept-reference grammar hook.
pub(crate) fn caller_language_has_hook(language: Language) -> bool {
    matches!(
        language,
        Language::Java | Language::Kotlin | Language::Scala
    )
}

/// Parse a caller file under its own language's grammar. Languages without
/// a hook return `None` without parsing: their source is never interpreted
/// as another language, and the projection rejects the file fail-closed.
/// Java keeps its pre-move parse entry so Java trees stay identical;
/// Kotlin and Scala go through the shared per-language parse helper.
pub(crate) fn parse_caller_tree(
    file: &ProjectFile,
    language: Language,
    source: &str,
) -> Option<CallerTree> {
    match language {
        Language::Java => {
            brokk_bifrost_jvm::java::declarations::parse_tree(source).map(CallerTree::Java)
        }
        Language::Kotlin => {
            parse_tree_for_language(file, Language::Kotlin, source).map(CallerTree::Kotlin)
        }
        Language::Scala => parse_tree_for_language(file, Language::Scala, source)
            .map(|tree| CallerTree::Scala(tree, source.to_string())),
        _ => None,
    }
}

/// Whether the reference at `[start_byte, end_byte)` invokes `target`
/// (`None` in grammar-only tests), per the grammar of the file it was
/// found in. The target matters only for Scala: value-apply sugar is
/// grammar-identical to companion-apply sugar, so the terminal test
/// reads the already-resolved edge target (and the terminal token's own
/// spelling) to tell sugar from an explicit call.
pub(crate) fn accepts_invocation(
    tree: &CallerTree,
    start_byte: usize,
    end_byte: usize,
    target: Option<&CodeUnit>,
) -> bool {
    match tree {
        CallerTree::Java(java_tree) => is_invocation_reference(
            java_tree.root_node(),
            start_byte,
            end_byte,
            &JAVA_GRAMMAR,
            target,
            None,
        ),
        CallerTree::Kotlin(kotlin_tree) => is_invocation_reference(
            kotlin_tree.root_node(),
            start_byte,
            end_byte,
            &KOTLIN_GRAMMAR,
            target,
            None,
        ),
        CallerTree::Scala(scala_tree, source) => is_invocation_reference(
            scala_tree.root_node(),
            start_byte,
            end_byte,
            &SCALA_GRAMMAR,
            target,
            Some(source.as_str()),
        ),
    }
}

/// Per-language grammar hooks for the shared invocation walk below. Each
/// language is one grammar value; the walk itself never changes.
struct InvocationGrammar {
    /// Node kinds that can spell an invocation (or, for reference kinds,
    /// spell a callable value without invoking it).
    candidate_kinds: &'static [&'static str],
    /// Terminal test on the smallest enclosing candidate. `target` is the
    /// edge's already-resolved target and `source` the caller file's text
    /// (Scala only); only Scala's value-apply guard reads them, the other
    /// grammars ignore both.
    accepts_terminal: fn(Node<'_>, usize, usize, Option<&CodeUnit>, Option<&str>) -> bool,
}

fn is_invocation_reference(
    root: Node<'_>,
    start_byte: usize,
    end_byte: usize,
    grammar: &InvocationGrammar,
    target: Option<&CodeUnit>,
    source: Option<&str>,
) -> bool {
    smallest_enclosing_invocation(root, start_byte, end_byte, grammar.candidate_kinds)
        .is_some_and(|node| (grammar.accepts_terminal)(node, start_byte, end_byte, target, source))
}

/// The smallest grammar candidate containing `[start_byte, end_byte)`.
/// Traversal, containment and smallest-node selection are grammar-neutral;
/// only `candidate_kinds` and the terminal test differ per language.
fn smallest_enclosing_invocation<'tree>(
    root: Node<'tree>,
    start_byte: usize,
    end_byte: usize,
    candidate_kinds: &[&str],
) -> Option<Node<'tree>> {
    let mut candidates = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() <= start_byte && end_byte <= node.end_byte() {
            if candidate_kinds.contains(&node.kind()) {
                candidates.push(node);
            }
            let mut children = (0..node.named_child_count())
                .filter_map(|index| node.named_child(index))
                .filter(|child| child.start_byte() <= start_byte && end_byte <= child.end_byte())
                .collect::<Vec<_>>();
            children.reverse();
            stack.extend(children);
        }
    }
    candidates
        .into_iter()
        .min_by_key(|node| node.end_byte().saturating_sub(node.start_byte()))
}

const JAVA_GRAMMAR: InvocationGrammar = InvocationGrammar {
    candidate_kinds: &[
        "method_invocation",
        "object_creation_expression",
        "method_reference",
    ],
    accepts_terminal: java_accepts_terminal,
};

fn java_accepts_terminal(
    node: Node<'_>,
    start_byte: usize,
    end_byte: usize,
    _target: Option<&CodeUnit>,
    _source: Option<&str>,
) -> bool {
    match node.kind() {
        "method_invocation" => node
            .child_by_field_name("name")
            .is_some_and(|name| name.start_byte() <= start_byte && end_byte <= name.end_byte()),
        "object_creation_expression" => {
            // Producer parity: the Java structural producer names the
            // constructed type through `expression_name_node` (generic
            // type arguments and qualifier segments excluded).
            let Some(ty) = node.child_by_field_name("type") else {
                return false;
            };
            brokk_bifrost_jvm::java::structural::expression_name_node(ty)
                .is_some_and(|name| name.start_byte() <= start_byte && end_byte <= name.end_byte())
        }
        // A method reference names a callable value; it does not invoke it.
        "method_reference" => false,
        _ => unreachable!("Java invocation candidates were restricted by the grammar"),
    }
}

// Kotlin delegation (`this(...)` / `super(...)`) is deliberately absent:
// `constructor_delegation_call` has no NormalizedKind::Call entry in the
// Kotlin structural kind table (bifrost-jvm, B2-owned), so the shared
// projection discards delegation ranges in call_site_syntax_for_reference
// before this hook ever runs. A discarded edge whose target is the
// constructor function carries no TypeReference/Inheritance facet and a
// Reference/SelfReceiver usage kind, so the projection's non-value gate
// does not apply and the inventory lowers to Incomplete (never a silent
// Complete). Delegation projection needs the kind-table entry first.
const KOTLIN_GRAMMAR: InvocationGrammar = InvocationGrammar {
    candidate_kinds: &[
        "call_expression",
        "constructor_invocation",
        "callable_reference",
    ],
    accepts_terminal: kotlin_accepts_terminal,
};

/// Whether `node` sits inside an annotation application (`@Mark(1)`,
/// `@file:Mark(1)`, `@get:Mark(1)`, parameter/type/expression annotations,
/// and annotation arguments such as the `Mark(1)` in `@Outer(Mark(1))`).
/// Grammar kinds only: an annotation subtree contains just its
/// `constructor_invocation` (or a nested argument `call_expression`) and
/// constant arguments, so any `annotation`/`file_annotation` ancestor is
/// proof of annotation context. Sibling annotations (an annotated
/// expression `@Mark(1) g()`) are never ancestors, and superclass
/// delegation sits under `delegation_specifier`, so neither is affected.
fn under_annotation_context(node: Node<'_>) -> bool {
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if matches!(parent.kind(), "annotation" | "file_annotation") {
            return true;
        }
        ancestor = parent.parent();
    }
    false
}

fn kotlin_accepts_terminal(
    node: Node<'_>,
    start_byte: usize,
    end_byte: usize,
    _target: Option<&CodeUnit>,
    _source: Option<&str>,
) -> bool {
    use brokk_bifrost_jvm::kotlin::structural::expression_name_node;
    use brokk_bifrost_jvm::kotlin::syntax::kotlin_callee;
    // An annotation application names an annotation instance; it does
    // not invoke a constructor or function, however it is spelled
    // (`constructor_invocation` for the application itself, a nested
    // `call_expression` for an annotation argument). Rejecting here
    // keeps the site out of the call relation and lowers the shared
    // inventory to Incomplete instead of fabricating a Constructor site.
    if under_annotation_context(node) {
        return false;
    }
    let contains_leaf =
        |leaf: Node<'_>| leaf.start_byte() <= start_byte && end_byte <= leaf.end_byte();
    match node.kind() {
        "call_expression" => {
            let Some(callee) = kotlin_callee(node) else {
                return false;
            };
            // Producer parity: the Kotlin structural producer names a
            // call's callee through `expression_name_node(kotlin_callee(..))`
            // — transparent parentheses, navigation members, and
            // constructed-type terminal segments all reduce there, and
            // shapes it cannot name (lambda, chained result) fail closed.
            // Convention references use convention_call_syntax instead of
            // this spelled-callee grammar gate.
            expression_name_node(callee).is_some_and(contains_leaf)
        }
        "constructor_invocation" => {
            // Supertype delegation (`: Base(1)`): the constructed type's
            // terminal segment names the constructor.
            let Some(callee) = kotlin_callee(node) else {
                return false;
            };
            expression_name_node(callee).is_some_and(contains_leaf)
        }
        // A callable reference (`::f`, `A::f`) names a callable value; it
        // does not invoke it (Java `method_reference` parity).
        "callable_reference" => false,
        _ => unreachable!("Kotlin invocation candidates were restricted by the grammar"),
    }
}

// Scala candidates: `call_expression` (function field, generic-wrapped or
// not), `instance_expression` (`new T(...)`), and `extends_clause`
// (`extends Base(5)` superclass construction). Everything else that
// invokes by convention or sugar — `infix_expression` (`a + b`, `a foo b`,
// `xs(0) += v`), postfix field access, `prefix_expression`, eta-expansion
// (`method_value`), extractor `case_class_pattern`s — has no candidate
// here, so a range inside it finds no terminal (or an enclosing call whose
// callee does not contain the range) and the shared projection lowers the
// inventory to Incomplete. `extends_clause` has no NormalizedKind::Call
// entry in the Scala structural kind table (bifrost-jvm, B2-owned), so
// superclass edges are discarded before this hook runs today, exactly
// like Kotlin delegation; the candidate still pins the grammar shape so
// the site projects as soon as the kind table lowers the row.
const SCALA_GRAMMAR: InvocationGrammar = InvocationGrammar {
    candidate_kinds: &["call_expression", "instance_expression", "extends_clause"],
    accepts_terminal: scala_accepts_terminal,
};

fn scala_accepts_terminal(
    node: Node<'_>,
    start_byte: usize,
    end_byte: usize,
    target: Option<&CodeUnit>,
    source: Option<&str>,
) -> bool {
    // An annotation application `@Mark(1)` names an annotation instance:
    // its name has no candidate at all, and a nested argument call
    // (`@Outer(Mark(3))`) has an `annotation` ancestor. Reject both,
    // mirroring the Kotlin annotation rejection. Sibling annotations on
    // a real call are never ancestors and keep their site.
    if under_annotation_context(node) {
        return false;
    }
    let contains_leaf =
        |leaf: Node<'_>| leaf.start_byte() <= start_byte && end_byte <= leaf.end_byte();
    match node.kind() {
        "call_expression" => {
            let Some(function) = node.child_by_field_name("function") else {
                return false;
            };
            scala_call_terminal(function, target, source).is_some_and(contains_leaf)
        }
        "instance_expression" => {
            // `new T(...)`: the constructed type's terminal segment names
            // the constructor. Type arguments (`new Box[Int](2)`) are
            // outside the terminal segment by construction.
            let Some(written) = scala_written_type_node(node) else {
                return false;
            };
            scala_type_terminal(written).is_some_and(contains_leaf)
        }
        "extends_clause" => {
            let Some(written) = node.child_by_field_name("type") else {
                return false;
            };
            scala_type_terminal(written).is_some_and(contains_leaf)
        }
        _ => unreachable!("Scala invocation candidates were restricted by the grammar"),
    }
}

/// The invoked-name leaf of a Scala call's `function` node. Callee
/// reduction is the Scala structural producer's own pipeline
/// (`call_site_facts`): the `function` field through
/// `expression_target_node` (transparent parentheses), then
/// `callable_target_node` (`generic_function` unwrapping, each step
/// parenthesized-transparent again) — so `(obj.method)(x)` and
/// `f[T](x)` reduce exactly as the producer names them, while chained
/// call results and lambdas fail closed. The leaf is then read through
/// the producer's `expression_name_node` terminal classification
/// (identifier, operator identifier, type identifier, field member).
/// A bare callee is also the shape of
/// value-apply sugar (`xs(0)`), which the target guard rejects unless
/// the edge already targets a companion `apply` or the constructor
/// itself; explicit `xs.apply(0)` spells its member and is a plain
/// field call here.
fn scala_call_terminal<'tree>(
    function: Node<'tree>,
    target: Option<&CodeUnit>,
    source: Option<&str>,
) -> Option<Node<'tree>> {
    use brokk_bifrost_core::analyzer::tree_walk::expression_target_node;
    use brokk_bifrost_jvm::scala::structural::{callable_target_node, expression_name_node};
    let current = callable_target_node(expression_target_node(function))?;
    // The producer's terminal classification names the leaf: identifier,
    // operator_identifier (an explicit symbolic call like `++(1)`, never
    // the infix/prefix/postfix sugar shapes, which have no call callee),
    // type_identifier, the field member, or a qualified type's last
    // segment. Shapes it cannot name fail closed.
    let leaf = expression_name_node(current)?;
    // Sugar spells the receiver (`xs(0)`, `holder.values(0)`), an explicit
    // call spells the member: unqualified `apply(0)` inside the class
    // resolves to `this.apply` but its terminal token still reads `apply`,
    // and `holder.values.apply(0)` ends in the member itself. The
    // structurally selected terminal's own spelling, compared to the
    // target's identifier, decides which shape this is — for qualified
    // callees too, where the terminal may spell the receiver field
    // (`values`) rather than the target member (`apply`).
    let spelled = source
        .and_then(|source| leaf.utf8_text(source.as_bytes()).ok())
        .is_some_and(|text| {
            target
                .is_some_and(|target| text == target.identifier() || text == target.terminal_name())
        });
    if scala_is_value_apply_sugar_target(target) && !spelled {
        None
    } else {
        Some(leaf)
    }
}

/// Whether `target` is an instance `apply`/`update` method: `xs(0)`
/// desugars to `xs.apply(0)` and `xs(0) = v` to `xs.update(0, v)`, so a
/// call to such a target whose terminal token spells the receiver
/// (`xs(0)`, `holder.xs(0)`) is sugar unless the terminal spells the
/// member (decided in `scala_call_terminal`). A
/// companion or object `apply` (owner segment kind `Companion`) is the
/// factory spelling `Foo(x)` and stays eligible either way; constructor
/// targets never carry these terminal names. Without an edge target
/// (grammar-only tests) nothing is rejected here.
fn scala_is_value_apply_sugar_target(target: Option<&CodeUnit>) -> bool {
    use brokk_bifrost_core::analyzer::fq_name::{SegmentKind, segment_interner};
    let Some(target) = target else {
        return false;
    };
    if !matches!(target.terminal_name(), "apply" | "update") {
        return false;
    }
    let segments = target.fq().segments();
    let owner_is_object = segments.len() >= 2
        && segment_interner().resolve(segments[segments.len() - 2]).1 == SegmentKind::Companion;
    !owner_is_object
}

/// The written type node of an `instance_expression`: its first named
/// child that is not the arguments or an anonymous template body. The
/// grammar gives the type child no field name, so selection is by kind.
fn scala_written_type_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor).find(|child| {
        // Comment extras are named children; skipping them (and the
        // non-type children) keeps a comment before the type from
        // shifting the selection onto the wrong node.
        !matches!(
            child.kind(),
            "arguments"
                | "template_body"
                | "early_defs"
                | "end_marker"
                | "comment"
                | "block_comment"
                | "line_comment"
        )
    })
}

/// The terminal segment of a written type: the type identifier itself,
/// a generic type's `type` (type arguments excluded), or the last
/// segment of a qualified stable type (`a.b.Gadget` names `Gadget`).
fn scala_type_terminal(mut written: Node<'_>) -> Option<Node<'_>> {
    // Iterative descent: wrapper nesting depth comes from source, so it
    // must not come from the call stack.
    loop {
        match written.kind() {
            "type_identifier" | "identifier" => return Some(written),
            "generic_type" => written = written.child_by_field_name("type")?,
            "stable_type_identifier" | "stable_identifier" => {
                let mut cursor = written.walk();
                written = written
                    .named_children(&mut cursor)
                    .filter(|child| {
                        !matches!(child.kind(), "comment" | "block_comment" | "line_comment")
                    })
                    .last()?;
            }
            "field_expression" => return written.child_by_field_name("field"),
            _ => return None,
        }
    }
}

/// Whether dispatch can reach `target` without a named selected-inverse row
/// (virtual dispatch, functional values, external callbacks). The selected
/// inverse carries no closed-dispatch proof, so a non-static, non-constructor
/// function target stays explicitly unenumerable on every JVM language;
/// missing signature metadata cannot certify a direct-only call either.
pub(crate) fn unenumerable_dispatch(analyzer: &dyn IAnalyzer, target: &CodeUnit) -> bool {
    if !target.is_function() {
        return false;
    }
    let metadata = analyzer.signature_metadata(target);
    metadata.is_empty()
        || !metadata
            .iter()
            .all(|signature| signature.callable_is_constructor() || signature.callable_is_static())
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    fn kotlin_tree(source: &str) -> (ProjectFile, CallerTree) {
        let file = ProjectFile::new(std::env::temp_dir(), "Caller.kt");
        let tree =
            parse_caller_tree(&file, Language::Kotlin, source).expect("Kotlin source parses");
        (file, tree)
    }

    fn java_tree(source: &str) -> (ProjectFile, CallerTree) {
        let file = ProjectFile::new(std::env::temp_dir(), "Caller.java");
        let tree = parse_caller_tree(&file, Language::Java, source).expect("Java source parses");
        (file, tree)
    }

    fn scala_tree(source: &str) -> (ProjectFile, CallerTree) {
        let file = ProjectFile::new(std::env::temp_dir(), "Caller.scala");
        let tree = parse_caller_tree(&file, Language::Scala, source).expect("Scala source parses");
        (file, tree)
    }

    /// A Scala `apply`/`update` target under a type-owned (`Box.apply`)
    /// or object-owned (`Gadget$.apply`) owner, for the value-apply guard.
    fn scala_member_target(
        owner: &str,
        owner_kind: brokk_bifrost_core::analyzer::fq_name::SegmentKind,
        member: &str,
    ) -> CodeUnit {
        use brokk_bifrost_core::analyzer::fq_name::{FqName, segment_interner};
        use brokk_bifrost_core::analyzer::model::CodeUnitType;
        let rendered_owner =
            if owner_kind == brokk_bifrost_core::analyzer::fq_name::SegmentKind::Companion {
                format!("{owner}$")
            } else {
                owner.to_string()
            };
        let fq = FqName::new()
            .with_pushed(segment_interner().intern(
                "sample",
                brokk_bifrost_core::analyzer::fq_name::SegmentKind::Package,
            ))
            .with_pushed(segment_interner().intern(owner, owner_kind))
            .with_pushed(segment_interner().intern(
                member,
                brokk_bifrost_core::analyzer::fq_name::SegmentKind::Member,
            ));
        CodeUnit::with_signature_and_fq(
            ProjectFile::new(std::env::temp_dir(), "Caller.scala"),
            CodeUnitType::Function,
            "sample",
            format!("{rendered_owner}.{member}"),
            Some("(Int)".to_string()),
            false,
            fq,
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20770: shared index anchors must retain per-target arguments and spans"
    )]
    fn kotlin_index_write_shapes_are_per_target() {
        use brokk_bifrost_analysis::analyzer::structural::reference_edges::{
            EdgeSite, ReferenceEdgeRow,
        };
        use brokk_bifrost_core::analyzer::fq_name::SegmentKind;
        use brokk_bifrost_core::analyzer::model::Range;
        use brokk_bifrost_core::analyzer::structural::edges::{
            EdgeProvenance, OwnerRelation, SiteClass,
        };
        use brokk_bifrost_core::analyzer::usages::model::{
            UsageHitKind, UsageProof, facets_from_classified,
        };
        let get = scala_member_target("Box", SegmentKind::Type, "get");
        let set = scala_member_target("Box", SegmentKind::Type, "set");
        for source in [
            "fun f(a: Box, b: Box) { a[0] = b }",
            "fun f(a: Box, b: Box) { a[0] += b }",
        ] {
            let (file, tree) = kotlin_tree(source);
            let start = source.find("[0]").unwrap();
            let anchor = Range {
                start_byte: start,
                end_byte: start + 3,
                start_line: 0,
                end_line: 0,
            };
            for (target, expected_call, expected_args) in [
                (&get, Some("a[0]"), vec!["0"]),
                (
                    &set,
                    if source.contains("+=") {
                        None
                    } else {
                        Some("a[0] = b")
                    },
                    vec!["0", "b"],
                ),
            ] {
                let edge = ReferenceEdgeRow {
                    dispatch_extensibility: None,
                    site: EdgeSite { file: file.clone(), range: anchor, ast_id: None, enclosing: None, site_kind: Some(brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind::ConventionReference) },
                    target: target.clone(), reference_kind: facets_from_classified(None), proof: UsageProof::Unproven,
                    ambiguous_candidate: false, usage_kind: UsageHitKind::Reference, site_class: SiteClass::UseSite,
                    owner_relation: OwnerRelation::Unknown, provenance: EdgeProvenance::Forward, generation: 0,
                };
                let syntax = convention_call_syntax(&tree, edge.site.range, &edge.target);
                let Some(expected_call) = expected_call else {
                    assert!(syntax.is_none(), "compound write has no written set value");
                    continue;
                };
                let syntax = syntax.expect("indexed convention shape");
                assert_eq!(
                    &source[syntax.range.start_byte..syntax.range.end_byte],
                    expected_call
                );
                let args: Vec<_> = syntax
                    .arguments
                    .iter()
                    .map(|arg| {
                        assert!(
                            syntax.range.start_byte <= arg.range.start_byte
                                && arg.range.end_byte <= syntax.range.end_byte
                        );
                        &source[arg.range.start_byte..arg.range.end_byte]
                    })
                    .collect();
                assert_eq!(args, expected_args);
            }
        }
        let source = "fun f(a: Box) { a[0]++ }";
        let (_, tree) = kotlin_tree(source);
        let start = source.find("[0]").unwrap();
        let anchor = Range {
            start_byte: start,
            end_byte: start + 3,
            start_line: 0,
            end_line: 0,
        };
        assert!(convention_call_syntax(&tree, anchor, &get).is_some());
        assert!(
            convention_call_syntax(&tree, anchor, &set).is_none(),
            "implicit increment value has no written argument"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20770: unsupported destructuring must not repeatedly walk its component list"
    )]
    fn unsupported_destructuring_does_not_collect_operands() {
        use brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteKind;
        let source = "class P { operator fun component1()=1; operator fun component2()=2; operator fun component3()=3; operator fun component4()=4; operator fun component5()=5; operator fun component6()=6 }\nfun f(p:P) { val (a,b,c,d,e,f) = p }";
        let (file, tree) = kotlin_tree(source);
        let CallerTree::Kotlin(parsed) = &tree else {
            panic!("Kotlin tree")
        };
        let facts =
            brokk_bifrost_jvm::kotlin::declarations::parse_kotlin_file(&file, source, parsed)
                .resolution_facts;
        let sites: Vec<_> = facts
            .identifiers
            .iter()
            .filter_map(|id| {
                let site = &facts.sites[id.site.index()];
                (site.kind == ResolutionSiteKind::ConventionReference
                    && facts.names[id.name.index()]
                        .spelling
                        .starts_with("component"))
                .then_some((site, &facts.names[id.name.index()].spelling))
            })
            .collect();
        assert_eq!(sites.len(), 6);
        OPERAND_COLLECTIONS.with(|count| count.set(0));
        for (site, name) in sites {
            let anchor = brokk_bifrost_core::analyzer::model::Range {
                start_byte: site.start_byte,
                end_byte: site.end_byte,
                start_line: 0,
                end_line: 0,
            };
            assert!(convention_call_syntax_for_name(&tree, anchor, name).is_none());
        }
        OPERAND_COLLECTIONS.with(|count| assert_eq!(count.get(), 0));
    }

    #[test]
    fn scala_callers_have_a_hook() {
        assert!(caller_language_has_hook(Language::Java));
        assert!(caller_language_has_hook(Language::Kotlin));
        assert!(caller_language_has_hook(Language::Scala));
        assert!(!caller_language_has_hook(Language::None));
        let file = ProjectFile::new(std::env::temp_dir(), "Caller.scala");
        assert!(parse_caller_tree(&file, Language::Scala, "class A { def f() { g() } }").is_some());
        assert!(parse_caller_tree(&file, Language::None, "class A").is_none());
    }

    #[test]
    fn java_hook_accepts_invocation_names_only() {
        let source = "class A { static void f() {} void g() { f(); Runnable r = A::f; } }";
        let (_file, tree) = java_tree(source);
        let call = source.find("f();").expect("call spelling present");
        assert!(accepts_invocation(&tree, call, call + 1, None));
        let reference = source.find("::f").expect("method reference present") + 2;
        assert!(!accepts_invocation(&tree, reference, reference + 1, None));
        // Object creation follows the producer's `expression_name_node`:
        // only the constructed type's terminal segment names the
        // constructor; qualifiers and type arguments do not.
        let created = "class A { void f() { Object o = new a.b.Widget(1); Object p = new java.util.ArrayList<String>(2); } }";
        let (_file, tree) = java_tree(created);
        let widget = created.find("Widget(1)").expect("constructed type present");
        assert!(accepts_invocation(&tree, widget, widget + 6, None));
        let qualifier = created.find("new a.b").expect("qualifier present") + 4;
        assert!(!accepts_invocation(&tree, qualifier, qualifier + 1, None));
        let array_list = created
            .find("ArrayList<String>")
            .expect("generic constructed type present");
        assert!(accepts_invocation(&tree, array_list, array_list + 9, None));
        let type_arg = created.find("String>").expect("type argument present");
        assert!(!accepts_invocation(&tree, type_arg, type_arg + 6, None));
    }

    #[test]
    fn kotlin_hook_accepts_call_callee_leaves_only() {
        let source =
            "fun f() { g(); a.g(); a.b.c(); a?.g(); g<Int>(); val w = W(1); val q = sample.W(2) }";
        let (_file, tree) = kotlin_tree(source);
        for needle in ["g()", "a.g()", "c()", "?.g()", "g<Int>()", "W(1)", "W(2)"] {
            let at = source.find(needle).expect("call spelling present");
            let name = if needle.contains("?.") || needle == "a.g()" {
                at + 2
            } else {
                at
            };
            assert!(
                accepts_invocation(&tree, name, name + 1, None),
                "{needle} callee leaf must accept"
            );
        }
        // The receiver of a navigation call is not the invoked member.
        let receiver = source.find("a.g()").expect("navigation call present");
        assert!(!accepts_invocation(&tree, receiver, receiver + 1, None));
        let chained_receiver = source.find("a.b.c()").expect("chained call present") + 2;
        assert!(!accepts_invocation(
            &tree,
            chained_receiver,
            chained_receiver + 1,
            None,
        ));
        // Transparent parentheses reduce exactly as the producer's
        // `expression_name_node` reduces them.
        let parenthesized = "fun f() { (a.g)(); ((g))() }";
        let (_file, tree) = kotlin_tree(parenthesized);
        let member = parenthesized
            .find("(a.g)")
            .expect("parenthesized navigation present")
            + 3;
        assert!(accepts_invocation(&tree, member, member + 1, None));
        let receiver = parenthesized
            .find("(a.g)")
            .expect("parenthesized navigation present")
            + 1;
        assert!(!accepts_invocation(&tree, receiver, receiver + 1, None));
        let inner = parenthesized
            .find("((g))")
            .expect("nested parentheses present")
            + 2;
        assert!(accepts_invocation(&tree, inner, inner + 1, None));
    }

    #[test]
    fn kotlin_hook_rejects_callable_refs_and_convention_sites() {
        let source = "fun f() { val r = ::g; val s = A::g; val x = a + b; val y = a[i]; val z = a plus b; for (q in xs) { h(q) } }";
        let (_file, tree) = kotlin_tree(source);
        let plain_ref = source.find("::g").expect("callable reference present") + 2;
        assert!(!accepts_invocation(&tree, plain_ref, plain_ref + 1, None));
        let qualified_ref = source
            .find("A::g")
            .expect("qualified callable reference present")
            + 3;
        assert!(!accepts_invocation(
            &tree,
            qualified_ref,
            qualified_ref + 1,
            None
        ));
        // Operator, indexing, infix and iterator sites invoke by convention
        // (B2 S3b, not lowered yet): no call callee contains them.
        for needle in ["a + b", "a[i]", "plus", "xs"] {
            let at = source.find(needle).expect("convention spelling present");
            assert!(
                !accepts_invocation(&tree, at, at + 1, None),
                "{needle} must not accept as a call site"
            );
        }
        let inner_call = source.find("h(q)").expect("ordinary call present");
        assert!(accepts_invocation(&tree, inner_call, inner_call + 1, None));
    }

    #[test]
    fn kotlin_hook_rejects_annotation_applications() {
        // Every annotation spelling whose name leaf sits in a
        // constructor_invocation (or nested argument call) under
        // annotation/file_annotation must reject; the delegation_specifier
        // superclass call below must still accept.
        let cases: &[(&str, &str)] = &[
            ("@Mark(1) fun caller() {}", "Mark"),
            ("@file:Mark(1) fun caller() {}", "Mark"),
            ("@get:Mark(1) val x: Int = 1", "Mark"),
            ("fun f(@Mark(1) x: Int) {}", "Mark"),
            ("fun f() { val x = @Mark(1) 5 }", "Mark"),
            ("@Outer(Mark(1)) fun caller() {}", "Mark"),
            ("@Outer(Mark(1)) fun caller() {}", "Outer"),
        ];
        for (source, name) in cases {
            let (_file, tree) = kotlin_tree(source);
            let at = source.find(name).expect("annotation name present");
            assert!(
                !accepts_invocation(&tree, at, at + name.len(), None),
                "{name} in {source:?} is an annotation application, not a call"
            );
        }
        let supertype = "class D : sample.B(1)";
        let (_file, tree) = kotlin_tree(supertype);
        let base_at = supertype.find("B(1)").expect("supertype call present");
        assert!(accepts_invocation(&tree, base_at, base_at + 1, None));
        // An annotated real call keeps its site: the annotation is a
        // sibling prefix, never an ancestor of the call node.
        let annotated_call = "fun f() { @Mark(1) g() }";
        let (_file, tree) = kotlin_tree(annotated_call);
        let g_at = annotated_call.find("g()").expect("call present");
        assert!(accepts_invocation(&tree, g_at, g_at + 1, None));
    }

    #[test]
    fn kotlin_hook_accepts_supertype_constructor_invocation() {
        let supertype = "class D : sample.B(1)";
        let (_file, tree) = kotlin_tree(supertype);
        let base_at = supertype.find("B(1)").expect("supertype call present");
        assert!(accepts_invocation(&tree, base_at, base_at + 1, None));
    }

    #[test]
    fn scala_hook_accepts_call_terminals_only() {
        let source = "object C { def f(): Int = { val a = new Gadget(1); val b = new Box[Int](2); val c = new a.b.Widget(3); val d = g(1); val e = obj.m(1); val h = obj.sub.m(1); val i = id[Int](2); val j = obj.id[Long](3); val k = Gadget.apply(\"four\"); val l = a.describe(); 0 } }";
        let (_file, tree) = scala_tree(source);
        // (needle, byte offset of the invoked-name leaf inside the needle)
        let accepted: &[(&str, usize)] = &[
            ("new Gadget(1)", 4),
            ("new Box[Int](2)", 4),
            ("Widget(3)", 0),
            ("val d = g(1)", 8),
            ("obj.m(1)", 4),
            ("sub.m(1)", 4),
            ("id[Int](2)", 0),
            ("id[Long](3)", 0),
            ("Gadget.apply(", 7),
            ("a.describe()", 2),
        ];
        for (needle, offset) in accepted {
            let at = source.find(needle).expect("call spelling present") + offset;
            assert!(
                accepts_invocation(&tree, at, at + 1, None),
                "{needle} callee leaf must accept"
            );
        }
        // Type arguments are not the invoked name.
        for needle in ["Box[Int]", "id[Int]", "id[Long]"] {
            let at = source.find(needle).expect("type arguments present");
            let arg = if needle.starts_with("Box") {
                at + 4
            } else {
                at + 3
            };
            assert!(
                !accepts_invocation(&tree, arg, arg + 1, None),
                "{needle} type argument must not accept"
            );
        }
        // Receivers and qualifiers are not the invoked member.
        for (needle, offset) in [("new a.b.Widget(3)", 4usize), ("obj.m(1)", 0usize)] {
            let at = source.find(needle).expect("receiver present") + offset;
            assert!(
                !accepts_invocation(&tree, at, at + 1, None),
                "{needle} receiver must not accept"
            );
        }
        // A comment extra before the constructed type shifts nothing.
        let commented = "object C { def f(): Int = { val x = new /* note */ Gadget(1); 0 } }";
        let (_file, tree) = scala_tree(commented);
        let at = commented
            .find("Gadget(1)")
            .expect("constructed type present");
        assert!(accepts_invocation(&tree, at, at + 6, None));
        // Transparent parentheses around the callee reduce exactly as
        // the producer's pipeline reduces them; a lambda callee does not.
        let parenthesized = "object C { def f(): Int = { val a = (obj.m)(1); val b = ((g))(2); val c = (obj.sub.m)(3); val d = ((x: Int) => x)(4); 0 } }";
        let (_file, tree) = scala_tree(parenthesized);
        for (needle, offset) in [("(obj.m)", 5usize), ("((g))", 2), ("sub.m)", 4)] {
            let at = parenthesized
                .find(needle)
                .expect("parenthesized callee present")
                + offset;
            assert!(
                accepts_invocation(&tree, at, at + 1, None),
                "{needle} parenthesized callee leaf must accept"
            );
        }
        let receiver = parenthesized
            .find("(obj.m)")
            .expect("parenthesized callee present")
            + 1;
        assert!(!accepts_invocation(&tree, receiver, receiver + 1, None));
        let lambda_body = parenthesized.find("=> x").expect("lambda callee present") + 3;
        assert!(!accepts_invocation(
            &tree,
            lambda_body,
            lambda_body + 1,
            None
        ));
        // An explicit symbolic call spells its operator identifier as
        // the callee terminal, exactly as the producer classifies it.
        let symbolic = "class C { def ++(i: Int): Int = i; def use(): Int = ++(1) }";
        let (_file, tree) = scala_tree(symbolic);
        let at = symbolic.find("++(1)").expect("symbolic call present");
        assert!(accepts_invocation(&tree, at, at + 2, None));
    }

    #[test]
    fn scala_hook_rejects_convention_sites() {
        let cases: &[(&str, &str)] = &[
            ("object C { def f(a: Int, b: Int): Int = a + b }", "+"),
            ("object C { def f(a: Int, b: Int): Int = a foo b }", "foo"),
            (
                "object C { def f(xs: List[Int]) = xs.headOption }",
                "headOption",
            ),
            ("object C { def f(a: Int): Int = -a }", "-"),
            ("object C { def f(): Int = { val x = g _; 0 } }", "g _"),
            (
                "object C { def f(x: Any): Int = x match { case Gadget(v) => v } }",
                "Gadget",
            ),
            ("object C { def f(a: Int, b: Int): Int = a ++ b }", "++"),
        ];
        for (source, needle) in cases {
            let (_file, tree) = scala_tree(source);
            let at = source.find(needle).expect("convention spelling present");
            assert!(
                !accepts_invocation(&tree, at, at + 1, None),
                "{needle} in {source:?} must not accept as a call site"
            );
        }
        // An explicit call inside a for-comprehension body is a real call.
        let for_source = "object C { def f(xs: List[Int]) = for (i <- xs) yield g(i) }";
        let (_file, tree) = scala_tree(for_source);
        let g_at = for_source.find("g(i)").expect("body call present");
        assert!(accepts_invocation(&tree, g_at, g_at + 1, None));
        // Currying: the inner call's member accepts, its receiver does not.
        let chained = "object C { def f(): Int = { val x = a.b(1)(2); x } }";
        let (_file, tree) = scala_tree(chained);
        let b_at = chained.find(".b(1)").expect("inner call present") + 1;
        assert!(accepts_invocation(&tree, b_at, b_at + 1, None));
        let a_at = chained.find("a.b(1)").expect("receiver present");
        assert!(!accepts_invocation(&tree, a_at, a_at + 1, None));
    }

    #[test]
    fn scala_hook_value_apply_sugar_reads_the_edge_target() {
        use brokk_bifrost_core::analyzer::fq_name::SegmentKind;
        let instance_apply = scala_member_target("Box", SegmentKind::Type, "apply");
        let instance_update = scala_member_target("Box", SegmentKind::Type, "update");
        let companion_apply = scala_member_target("Gadget", SegmentKind::Companion, "apply");
        let source = "object C { def f(xs: List[Int]): Int = { val a = xs(0); xs(0) = 5; a } }";
        let (_file, tree) = scala_tree(source);
        let read_at = source.find("xs(0)").expect("value-apply spelling present");
        // Grammar alone cannot tell `xs(0)` from companion sugar `Foo(1)`;
        // the resolved edge target decides.
        assert!(!accepts_invocation(
            &tree,
            read_at,
            read_at + 2,
            Some(&instance_apply)
        ));
        assert!(accepts_invocation(
            &tree,
            read_at,
            read_at + 2,
            Some(&companion_apply)
        ));
        assert!(accepts_invocation(&tree, read_at, read_at + 2, None));
        let write_at = source
            .find("xs(0) =")
            .expect("value-update spelling present");
        assert!(!accepts_invocation(
            &tree,
            write_at,
            write_at + 2,
            Some(&instance_update)
        ));
        // The explicit member spelling stays a plain field call.
        let explicit = "object C { def f(xs: List[Int]): Int = xs.apply(0) }";
        let (_file, tree) = scala_tree(explicit);
        let apply_at = explicit.find("apply(0)").expect("explicit apply present");
        assert!(accepts_invocation(
            &tree,
            apply_at,
            apply_at + 5,
            Some(&instance_apply)
        ));
        // A qualified receiver spells the same sugar: `holder.values(0)`
        // desugars to `holder.values.apply(0)`, so its terminal token
        // (`values`) does not spell the target member and must reject,
        // while the explicit `holder.values.apply(0)` accepts.
        let qualified = "object C { def f(holder: H): Int = { val a = holder.values(0); \
            holder.values.apply(0) } }";
        let (_file, tree) = scala_tree(qualified);
        let values_at = qualified
            .find("values(0)")
            .expect("qualified value-apply present");
        assert!(
            !accepts_invocation(
                &tree,
                values_at,
                values_at + "values".len(),
                Some(&instance_apply)
            ),
            "holder.values(0) is sugar for Values.apply: {qualified:?}"
        );
        let qualified_apply_at = qualified
            .find("values.apply(0)")
            .expect("explicit qualified apply present")
            + "values.".len();
        assert!(
            accepts_invocation(
                &tree,
                qualified_apply_at,
                qualified_apply_at + "apply".len(),
                Some(&instance_apply)
            ),
            "holder.values.apply(0) spells its member: {qualified:?}"
        );
        // An unqualified `apply(0)` inside the class spells the member
        // itself (it resolves to `this.apply`), so it is an explicit
        // call, not sugar: the terminal token reads `apply`.
        for (source, needle, member_len, target) in [
            (
                "class Box { def apply(i: Int): Int = i; def use(): Int = apply(1) }",
                "apply(1)",
                5,
                &instance_apply,
            ),
            (
                "class Box { def update(i: Int, v: Int): Unit = {}; def use(): Unit = update(0, 5) }",
                "update(0",
                6,
                &instance_update,
            ),
        ] {
            let (_file, tree) = scala_tree(source);
            let at = source
                .find(needle)
                .expect("unqualified member call present");
            assert!(
                accepts_invocation(&tree, at, at + member_len, Some(target)),
                "{needle} spells its member and must accept: {source:?}"
            );
        }
    }

    #[test]
    fn scala_hook_rejects_annotations_and_accepts_extends() {
        let cases: &[(&str, &str)] = &[
            ("@Mark(1) def f(): Unit = {}", "Mark"),
            ("@Mark(1) class Foo(val x: Int)", "Mark"),
            ("@Outer(Mark(3)) def f(): Unit = {}", "Mark"),
            ("@Outer(Mark(3)) def f(): Unit = {}", "Outer"),
        ];
        for (source, name) in cases {
            let (_file, tree) = scala_tree(source);
            let at = source.find(name).expect("annotation name present");
            assert!(
                !accepts_invocation(&tree, at, at + name.len(), None),
                "{name} in {source:?} is an annotation application, not a call"
            );
        }
        // A sibling annotation never blocks a real call in the body.
        let annotated_call = "@Mark(1) def f(): Unit = { g() }";
        let (_file, tree) = scala_tree(annotated_call);
        let g_at = annotated_call.find("g()").expect("call present");
        assert!(accepts_invocation(&tree, g_at, g_at + 1, None));
        // Superclass construction stays eligible at its terminal segment.
        for (source, name, arg) in [
            ("class Sub extends Base(5)", "Base", None),
            ("class Sub extends Base[Int](5)", "Base", Some("Int")),
            ("class Sub extends a.b.Base(5)", "Base", None),
        ] {
            let (_file, tree) = scala_tree(source);
            let at = source.find(name).expect("superclass name present");
            assert!(
                accepts_invocation(&tree, at, at + name.len(), None),
                "{name} in {source:?} must accept"
            );
            if let Some(arg_name) = arg {
                let arg_at = source.find(arg_name).expect("type argument present");
                assert!(
                    !accepts_invocation(&tree, arg_at, arg_at + arg_name.len(), None),
                    "{arg_name} in {source:?} is a type argument, not the constructor"
                );
            }
        }
    }

    #[test]
    fn scala_extends_has_no_structured_call_syntax() {
        // Like Kotlin delegation: `extends_clause` has no NormalizedKind::Call
        // entry in SCALA_KIND_TABLE (bifrost-jvm, B2-owned), so the shared
        // projection discards superclass ranges before the hook runs. A
        // discarded edge to the superclass constructor carries no
        // TypeReference/Inheritance facet on the function unit, so the
        // inventory lowers to Incomplete rather than silently completing.
        use brokk_bifrost_analysis::analyzer::structural::extract::extract_file_facts;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::call_site_syntax_for_reference;
        let grammar = brokk_bifrost_jvm::scala::language::LANGUAGE.into();
        let plain = "object C { def f(): Int = g() }";
        let facts = extract_file_facts(
            &brokk_bifrost_jvm::scala::structural::SCALA_STRUCTURAL_SPEC,
            &grammar,
            plain,
        )
        .expect("Scala facts extract");
        let g_at = plain.find("g()").expect("plain call present");
        assert!(
            call_site_syntax_for_reference(&facts, g_at, g_at + 1).is_some(),
            "ordinary Scala calls keep structured syntax (harness sanity)"
        );
        let extending = "class Sub extends Base(5)";
        let facts = extract_file_facts(
            &brokk_bifrost_jvm::scala::structural::SCALA_STRUCTURAL_SPEC,
            &grammar,
            extending,
        )
        .expect("Scala facts extract");
        let base_at = extending.find("Base").expect("superclass present");
        assert!(
            call_site_syntax_for_reference(&facts, base_at, base_at + 4).is_none(),
            "extends ranges have no structured call syntax until the \
             Scala kind table gains extends_clause"
        );
    }

    #[test]
    fn kotlin_delegation_has_no_structured_call_syntax() {
        // The shared projection calls call_site_syntax_for_reference before
        // accept_reference; it needs a NormalizedKind::Call node whose name
        // contains the range. `constructor_delegation_call` is absent from
        // KOTLIN_KIND_TABLE, so a delegation range yields no syntax and the
        // edge is discarded before this hook runs — the delegation branch
        // therefore cannot exist here. Discarding is not silent-Complete:
        // a delegation edge targets the constructor function, whose facets
        // carry no TypeReference/Inheritance and whose usage kind is
        // Reference/SelfReceiver, so the projection's non-value gate does
        // not apply and the inventory lowers to Incomplete.
        use brokk_bifrost_analysis::analyzer::structural::extract::extract_file_facts;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::call_site_syntax_for_reference;
        let grammar = brokk_bifrost_jvm::kotlin::language::LANGUAGE.into();
        let plain = "fun f() { g() }";
        let facts = extract_file_facts(
            &brokk_bifrost_jvm::kotlin::structural::KOTLIN_STRUCTURAL_SPEC,
            &grammar,
            plain,
        )
        .expect("Kotlin facts extract");
        let g_at = plain.find("g()").expect("plain call present");
        assert!(
            call_site_syntax_for_reference(&facts, g_at, g_at + 1).is_some(),
            "ordinary Kotlin calls keep structured syntax (harness sanity)"
        );
        let delegating = "class W(val v: Int) { constructor(s: String) : this(s.length) {} }";
        let facts = extract_file_facts(
            &brokk_bifrost_jvm::kotlin::structural::KOTLIN_STRUCTURAL_SPEC,
            &grammar,
            delegating,
        )
        .expect("Kotlin facts extract");
        let this_at = delegating.find("this(").expect("delegation present");
        assert!(
            call_site_syntax_for_reference(&facts, this_at, this_at + 4).is_none(),
            "delegation ranges have no structured call syntax until the \
             Kotlin kind table gains constructor_delegation_call"
        );
    }
}
