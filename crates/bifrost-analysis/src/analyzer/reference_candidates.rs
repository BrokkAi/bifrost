use crate::analyzer::{Language, Range};
use brokk_bifrost_cpp::graph::resolver::is_cpp_template_argument_type_leaf;
use brokk_bifrost_cpp::graph::syntax::is_cpp_recovered_callable_declaration_reference;
use brokk_bifrost_cpp::identity::cpp_is_range_for_binding_name;
use brokk_bifrost_csharp::graph::extractor::{
    is_declaration_name as csharp_declaration_name, is_statement_label as csharp_is_statement_label,
};
use brokk_bifrost_csharp::syntax::{
    csharp_implicit_accessor_value, csharp_is_type_position, csharp_local_binder_name,
    is_receiver_only_keyword as csharp_is_receiver_only_keyword,
};
use brokk_bifrost_go::syntax::is_clause_binding_identifier as go_is_clause_binding_identifier;
use brokk_bifrost_js_ts::syntax::{
    JsTsLexicalBindingIndex, is_catch_clause_binder as jsts_catch_clause_binder,
    is_declaration_identifier as jsts_declaration_identifier, is_export_alias_identifier,
    is_named_function_expression_declaration as jsts_named_function_expression_declaration,
    is_static_subscript_property_name as jsts_is_static_subscript_property_name,
};
use brokk_bifrost_jvm::java::graph::resolver::is_declaration_name as java_is_declaration_name;
use brokk_bifrost_jvm::scala::bare_name_scopes::ScalaBareNameDeclarationScopes;
use brokk_bifrost_jvm::scala::graph::syntax::is_recovered_membership_reference as scala_is_recovered_membership_reference;
use brokk_bifrost_jvm::scala::graph::syntax::named_argument_label_owner as scala_named_argument_owner;
use brokk_bifrost_php::bare_name_scopes::PhpBareNameFunctionScopes;
use brokk_bifrost_php::graph::resolver::is_declaration_name as php_declaration_name;
use brokk_bifrost_php::graph::resolver::is_recovered_membership_reference as php_is_recovered_membership_reference;
use brokk_bifrost_python::syntax::{
    is_declaration_identifier as python_declaration_identifier,
    python_deferred_annotation_identifier_ranges,
    python_keyword_argument_label as python_keyword_label,
};
use brokk_bifrost_rust::declarations::rust_node_text;
use brokk_bifrost_rust::graph_support::is_rust_declaration_name;
use brokk_bifrost_rust::lexical_scope::is_pattern_binding_identifier;
use tree_sitter::Node;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReferenceCandidateRanges {
    Complete(Vec<Range>),
    LimitExceeded { limit: usize, ranges: Vec<Range> },
}

/// Collect grammar-derived terminal nodes that may denote source references.
///
/// The traversal is iterative so deeply nested generated source cannot exhaust the
/// Rust stack. A zero limit is valid and reports overflow as soon as a candidate is
/// encountered.
pub fn reference_candidate_ranges(
    root: Node<'_>,
    language: Language,
    limit: usize,
) -> ReferenceCandidateRanges {
    collect_candidate_ranges(
        root,
        language,
        limit,
        CandidateFrontier::References,
        &|| false,
    )
    .expect("non-cancellable collection cannot be cancelled")
}

/// Return whether a structured reference range must use a point lookup.
///
/// Some C++ names are composite grammar nodes that begin with the lexical
/// token `operator`. Definition lookup must receive a point inside that token,
/// while callers retain the complete structured range as the reference
/// identity.
pub fn reference_candidate_requires_point_lookup(
    root: Node<'_>,
    language: Language,
    range: &Range,
) -> bool {
    if language != Language::Cpp {
        return false;
    }
    let Some(mut node) = root.named_descendant_for_byte_range(range.start_byte, range.end_byte)
    else {
        return false;
    };
    loop {
        if matches!(
            node.kind(),
            "operator_name" | "operator_cast" | "literal_operator_name"
        ) {
            return true;
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        if parent.start_byte() != range.start_byte || parent.end_byte() != range.end_byte {
            return false;
        }
        node = parent;
    }
}

pub fn reference_candidate_ranges_cancellable(
    root: Node<'_>,
    language: Language,
    limit: usize,
    is_cancelled: &dyn Fn() -> bool,
) -> Option<ReferenceCandidateRanges> {
    collect_candidate_ranges(
        root,
        language,
        limit,
        CandidateFrontier::References,
        is_cancelled,
    )
}

/// Preserve the LSP's identifier-only token frontier. Semantic tokens resolve
/// declarations for coloring, so receiver keywords and compound callable names
/// must not become tokens merely because the differential engine scans them.
pub fn semantic_token_candidate_ranges(
    root: Node<'_>,
    language: Language,
    limit: usize,
) -> ReferenceCandidateRanges {
    collect_candidate_ranges(
        root,
        language,
        limit,
        CandidateFrontier::SemanticTokens,
        &|| false,
    )
    .expect("non-cancellable collection cannot be cancelled")
}

/// The raw tree-sitter identifier census: every identifier-class leaf token plus
/// the receiver keywords and compound callable names, with NO per-language
/// reference exclusions. This is the census-seeded FIRD probe frontier
/// (`--probe-seed census`): it is deliberately ignorant of the analyzer's
/// declaration index, so it proposes occurrences the index-filtered
/// [`reference_candidate_ranges`] frontier never surfaces. Comment and string
/// contents are excluded structurally, because they are not identifier-class
/// leaf nodes. Declaration and local-binding occurrences are recorded here and
/// filtered downstream by the engine (they are not usage probes). Tree-sitter
/// ERROR subtrees are excluded, because their identifiers are artifacts of
/// error recovery rather than source occurrences the engine can grade.
pub fn census_identifier_ranges(
    root: Node<'_>,
    language: Language,
    limit: usize,
) -> ReferenceCandidateRanges {
    collect_candidate_ranges(root, language, limit, CandidateFrontier::Census, &|| false)
        .expect("non-cancellable collection cannot be cancelled")
}

/// The identifier membership used to validate inverse hits independently of
/// probe eligibility. It retains the census contract and additionally includes
/// grammar nodes that are simultaneous source references and binders, such as
/// JS/TS shorthand destructuring properties (#2037), and the structured
/// property-name nodes a language spells outside its identifier grammar, such
/// as the string interior of a JS/TS `data["prop"]` subscript (#3215). Membership
/// for Java (#2086), C# (#3212), PHP (#1867), Scala (#2085), C++ (#2248), JS/TS
/// (#3215), and Go (#3209) descends parser-recovery subtrees: valid inverse
/// references stay backed without proposing recovery tokens as forward census
/// sites. C++, PHP and Scala admit only the terminals whose reference role the
/// grammar still states there; Java drops the declaration and label roles; C#
/// drops the declaration and local-binder roles; JS/TS and Go keep the frontier
/// they use everywhere else, because recovery leaves their references no
/// structured parent to read a role from.
///
/// Every one of those recovery tests belongs to recovery alone. Outside an ERROR
/// subtree the grammar states every role, so membership is a superset of the
/// census probe frontier for each language, and a range the census proposes and
/// grades can never be reported as an unbacked inverse hit (#2185).
pub fn census_membership_identifier_ranges(
    root: Node<'_>,
    language: Language,
    limit: usize,
) -> ReferenceCandidateRanges {
    collect_candidate_ranges(
        root,
        language,
        limit,
        CandidateFrontier::CensusMembership,
        &|| false,
    )
    .expect("non-cancellable collection cannot be cancelled")
}

/// Collect structured identifier occurrences inside Python deferred
/// annotations for inverse membership. Arbitrary strings and `Literal[...]`
/// values remain absent, and the ordinary census probe frontier is unchanged.
pub fn python_deferred_annotation_membership_ranges(
    root: Node<'_>,
    source: &str,
    limit: usize,
) -> ReferenceCandidateRanges {
    let mut ranges = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.kind() == "string"
            && let Some(deferred) = python_deferred_annotation_identifier_ranges(node, source, None)
        {
            for range in deferred {
                if ranges.len() == limit {
                    ranges.sort_unstable();
                    ranges.dedup();
                    return ReferenceCandidateRanges::LimitExceeded { limit, ranges };
                }
                ranges.push(range);
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            stack.push(child);
        }
    }
    ranges.sort_unstable();
    ranges.dedup();
    ReferenceCandidateRanges::Complete(ranges)
}

/// Per-file answer to "could a BARE occurrence of this name, at this byte, bind
/// to something declared in this file?".
///
/// The census grades a forward-unresolvable occurrence by asking whether the
/// file declares the name (#1783). A name match alone is too weak for a bare
/// call: in JavaScript a `Lexer.prototype.isNumber` member is reachable only
/// through a receiver, so it is not evidence for a bare `isNumber(value)` that
/// could never bind to it. Scope, not name, decides -- and scope is a
/// per-language question, so a language without a scope index says so by
/// answering `None` here instead of pretending nothing is bound.
pub struct CensusBareNameBindings {
    scopes: CensusBareNameScopes,
}

/// The per-language index that answers the bindability question. Each language
/// contributes the notion of scope its own binding rules use: a lexical binder
/// index where a bare name binds lexically and nothing else, a
/// declaration-visibility index where it also reaches the enclosing type's
/// members.
enum CensusBareNameScopes {
    JsTsLexical(Box<JsTsLexicalBindingIndex>),
    ScalaDeclarations(ScalaBareNameDeclarationScopes),
    PhpFreeFunctions(PhpBareNameFunctionScopes),
}

impl CensusBareNameBindings {
    /// `None` when the language has no scope index. JavaScript and TypeScript
    /// share the lexical one the forward resolver already uses, so the census
    /// grades bare calls against the same notion of scope the resolver binds
    /// them with. Scala answers with declaration visibility instead, because a
    /// bare Scala call also reaches the enclosing template's own, inherited,
    /// self-typed and imported members (#1858). PHP answers with the file's free
    /// FUNCTION declarations and nothing else, because it has no
    /// implicit-receiver call at all (#1867).
    pub fn build(root: Node<'_>, source: &str, language: Language) -> Option<Self> {
        let scopes = match language {
            Language::JavaScript | Language::TypeScript => CensusBareNameScopes::JsTsLexical(
                Box::new(JsTsLexicalBindingIndex::build(root, source)),
            ),
            Language::Scala => CensusBareNameScopes::ScalaDeclarations(
                ScalaBareNameDeclarationScopes::build(root, source),
            ),
            Language::Php => CensusBareNameScopes::PhpFreeFunctions(
                PhpBareNameFunctionScopes::build(root, source),
            ),
            _ => return None,
        };
        Some(Self { scopes })
    }

    pub fn is_bound_at(&self, name: &str, byte: usize) -> bool {
        match &self.scopes {
            CensusBareNameScopes::JsTsLexical(lexical) => lexical.is_bound_at(name, byte),
            CensusBareNameScopes::ScalaDeclarations(scopes) => scopes.is_bound_at(name, byte),
            CensusBareNameScopes::PhpFreeFunctions(scopes) => scopes.is_bound_at(name, byte),
        }
    }
}

#[derive(Clone, Copy)]
enum CandidateFrontier {
    References,
    SemanticTokens,
    Census,
    CensusMembership,
}

fn collect_candidate_ranges(
    root: Node<'_>,
    language: Language,
    limit: usize,
    frontier: CandidateFrontier,
    is_cancelled: &dyn Fn() -> bool,
) -> Option<ReferenceCandidateRanges> {
    let mut ranges = Vec::new();
    let mut stack = vec![(root, false, false)];
    while let Some((node, inside_error, rust_token_tree_member)) = stack.pop() {
        if is_cancelled() {
            return None;
        }
        // Tree-sitter error recovery destroys the enclosing declaration nodes,
        // so the identifiers it leaves behind describe the recovery, not the
        // source: a Flow class-property name recovers as a bare
        // `property_identifier` and a Flow type keyword recovers as an
        // object-pattern binding. The census grades what it proposes, so it
        // must stop at the ERROR subtree instead of grading misparse fallout.
        // The test is per-subtree, not per-file: a locally recoverable ERROR
        // leaves the rest of the file proposed. The index-filtered and
        // semantic-token frontiers keep their existing reach, because the LSP
        // still colors and resolves inside a broken edit. Inverse membership
        // descends recovery for the languages listed here, because an inverse
        // hit still lands on the exact terminal the recovered tree kept.
        if (matches!(frontier, CandidateFrontier::Census)
            || (matches!(frontier, CandidateFrontier::CensusMembership)
                && !matches!(
                    language,
                    Language::Cpp
                        | Language::CSharp
                        | Language::Go
                        | Language::Java
                        | Language::JavaScript
                        | Language::Php
                        | Language::Scala
                        | Language::TypeScript
                )))
            && node.is_error()
        {
            continue;
        }
        let inside_error = inside_error || node.is_error();
        let compound = matches!(
            frontier,
            CandidateFrontier::References
                | CandidateFrontier::Census
                | CandidateFrontier::CensusMembership
        ) && is_compound_reference_candidate(language, node.kind());
        let candidate = match frontier {
            CandidateFrontier::References => is_reference_candidate_node(language, node.kind()),
            CandidateFrontier::SemanticTokens => {
                is_semantic_token_identifier_node(language, node.kind())
            }
            // The census is the maximal grammar-only identifier frontier: the
            // identifier-class leaves the semantic-token frontier keeps, unioned
            // with the receiver keywords and compound callable names the
            // reference frontier adds. No index knowledge, no exclusions.
            CandidateFrontier::Census | CandidateFrontier::CensusMembership => {
                is_semantic_token_identifier_node(language, node.kind())
                    || is_reference_candidate_node(language, node.kind())
                    || (matches!(frontier, CandidateFrontier::CensusMembership)
                        && language == Language::Rust
                        && rust_token_tree_member)
                    || (matches!(frontier, CandidateFrontier::CensusMembership)
                        && matches!(language, Language::JavaScript | Language::TypeScript)
                        && (node.kind() == "shorthand_property_identifier_pattern"
                            || jsts_is_static_subscript_property_name(node)))
            }
        };
        // Inside recovery, C++ (#2248), PHP (#1867), and Scala (#2085) admit only the
        // terminals whose reference role the grammar still spells out, and Java
        // (#2086) admits its whole identifier frontier there minus the
        // declaration and label roles. C# (#3212) takes Java's shape: the
        // frontier minus the declaration and local-binder roles, which are the
        // binder positions the usage extractor itself refuses -- a `$@"..."`
        // verbatim interpolation or a `return ref *...` pointer dereference
        // wraps following code in an ERROR node while leaving its invocations
        // and member accesses intact, and the inverse scan proves those
        // references there. C# statement labels need no dropping: they never
        // enter membership on any frontier. These tests are recovery's alone:
        // outside an ERROR subtree the grammar still states every role, and
        // dropping a role there costs membership occurrences the census itself
        // proposes and grades (#2185).
        //
        // JS/TS (#3215) and Go (#3209) need no such test, and would be wrong to
        // have one: recovery leaves the reference no structured parent to read a
        // role from -- a JSX element name derailed by a reserved-word attribute
        // becomes a direct child of the ERROR node, and so does the conversion
        // type name in Go's `new(PackageURL(p))` -- and both frontiers already
        // admit declaration names everywhere else, so there is no role for
        // recovery to remove. What membership asserts is that the inverse hit
        // landed on an identifier-class terminal the tree really holds, and
        // recovery does not move those bytes.
        let candidate = candidate
            && (!inside_error
                || !matches!(frontier, CandidateFrontier::CensusMembership)
                || match language {
                    Language::Cpp => {
                        is_cpp_template_argument_type_leaf(node)
                            || is_cpp_recovered_callable_declaration_reference(node)
                    }
                    Language::CSharp => {
                        !csharp_is_declaration_name(node) && !csharp_local_binder_name(node)
                    }
                    Language::Java => !java_is_declaration_name(node) && !java_is_label_name(node),
                    Language::Php => php_is_recovered_membership_reference(node),
                    Language::Scala => scala_is_recovered_membership_reference(node),
                    _ => true,
                });
        if candidate
            && !is_excluded_reference_candidate(language, node, frontier)
            && (node.named_child_count() == 0 || compound)
            && node.start_byte() < node.end_byte()
        {
            if ranges.len() == limit {
                ranges.sort_unstable();
                ranges.dedup();
                return Some(ReferenceCandidateRanges::LimitExceeded { limit, ranges });
            }
            ranges.push(Range {
                start_byte: node.start_byte(),
                end_byte: node.end_byte(),
                start_line: node.start_position().row,
                end_line: node.end_position().row,
            });
        }

        let mut cursor = node.walk();
        // A member terminal the Rust inverse scanner can prove inside a raw
        // macro token tree may be an anonymous contextual keyword or a named
        // primitive-type leaf. Carry the preceding separator while visiting
        // every direct child so those nodes occupy the same structured member
        // role as an ordinary identifier without rescanning parent siblings.
        if matches!(frontier, CandidateFrontier::CensusMembership)
            && language == Language::Rust
            && node.kind() == "token_tree"
        {
            let mut member_separator = false;
            for child in node.children(&mut cursor) {
                stack.push((child, inside_error, member_separator));
                member_separator = matches!(child.kind(), "." | "::");
            }
        } else {
            for child in node.named_children(&mut cursor) {
                stack.push((child, inside_error, false));
            }
        }
    }
    ranges.sort_unstable();
    ranges.dedup();
    Some(ReferenceCandidateRanges::Complete(ranges))
}

fn is_excluded_reference_candidate(
    language: Language,
    node: Node<'_>,
    frontier: CandidateFrontier,
) -> bool {
    // A C# statement label (`Render:`, `goto Render;`) is not an occurrence any
    // frontier can grade. Labels live in the method's own label namespace, so no
    // declaration index will ever hold one, and the census grades what it
    // proposes: left in, every label sharing a name with a same-file member
    // becomes a tier-2 "same-file declaration exists but forward returned
    // no_definition" gap that no analyzer change can close (#1799). This is the
    // same reason the census stops at ERROR subtrees. Semantic tokens keep the
    // label, because the editor still colors it.
    if language == Language::CSharp
        && matches!(
            frontier,
            CandidateFrontier::References
                | CandidateFrontier::Census
                | CandidateFrontier::CensusMembership
        )
        && csharp_is_statement_label(node)
    {
        return true;
    }
    if !matches!(frontier, CandidateFrontier::References) {
        return false;
    }

    match language {
        Language::Cpp => cpp_is_range_for_binding_name(node),
        Language::Go => go_is_declaration_or_import_name(node),
        // A this/base receiver is syntax, not a usage (#12013); standalone this stays.
        Language::CSharp => {
            is_csharp_tuple_element_name(node) || csharp_is_receiver_only_keyword(node)
        }
        Language::Rust => is_rust_associated_type_declaration_name(node),
        Language::JavaScript | Language::TypeScript => is_export_alias_identifier(node),
        _ => false,
    }
}

fn java_is_label_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        matches!(
            parent.kind(),
            "labeled_statement" | "break_statement" | "continue_statement"
        )
    })
}

/// Whether a Go identifier occupies a declaration or import binding role.
///
/// The reference frontier excludes these roles directly. The census keeps its
/// raw identifier superset, then the differential engine uses this helper to
/// remove declaration sites that have no indexed CodeUnit name range (#969).
pub fn go_is_declaration_or_import_name(node: Node<'_>) -> bool {
    if go_is_clause_binding_identifier(node) {
        return true;
    }
    node.parent().is_some_and(|parent| {
        (matches!(
            parent.kind(),
            "field_declaration"
                | "function_declaration"
                | "method_declaration"
                | "method_elem"
                | "type_alias"
                | "type_spec"
                | "var_spec"
                | "const_spec"
                | "import_spec"
                | "package_clause"
                | "parameter_declaration"
                | "variadic_parameter_declaration"
                | "type_parameter_declaration"
        ) && node_is_field(parent, node, "name"))
            || (parent.kind() == "package_clause"
                && matches!(node.kind(), "identifier" | "package_identifier"))
    })
}

/// Whether a JavaScript/TypeScript terminal names a binding the language
/// declares at this occurrence: a variable, function, class, interface, enum,
/// type alias, method, field, parameter, pattern binder, label, import binder
/// or export alias.
///
/// The census keeps its raw identifier superset, so the differential engine
/// needs the same structural test the forward resolver applies before it
/// decides whether a site is a reference probe at all (#2067).
pub fn jsts_is_declaration_name(node: Node<'_>) -> bool {
    jsts_declaration_identifier(node)
}

/// Whether a Python identifier occupies a structured binding position.
///
/// Keep the census on the same predicate as forward and inverse Python usage
/// resolution. In particular, tuple targets and PEP 695 type parameters are
/// nested below their owning assignment/declaration node.
pub fn python_is_declaration_name(node: Node<'_>) -> bool {
    python_declaration_identifier(node)
}

/// Whether a JavaScript/TypeScript terminal is an object property key: the
/// `key` field of an object-literal `pair` or of a destructuring
/// `pair_pattern`.
pub use brokk_bifrost_js_ts::syntax::is_object_property_key as jsts_is_object_property_key;

/// Whether a JavaScript/TypeScript terminal names a function expression, whose
/// binding is visible only inside that expression's own body.
pub fn jsts_is_named_function_expression_name(node: Node<'_>) -> bool {
    jsts_named_function_expression_declaration(node)
}

/// Whether a JavaScript/TypeScript terminal is the exception binder of a
/// `catch` clause.
pub fn jsts_is_catch_binder(node: Node<'_>) -> bool {
    jsts_catch_clause_binder(node)
}

/// Whether a JS/TS terminal is the lowercase name of a JSX intrinsic element.
pub use brokk_bifrost_js_ts::syntax::is_jsx_intrinsic_element_name as jsts_is_jsx_intrinsic_element_name;

/// Whether a C# terminal is a bare occurrence of the implicit `value` parameter
/// of a `set`, `init`, `add` or `remove` accessor. The language-owned helper
/// stays the source of truth; this analysis facade keeps the root corpus runner
/// independent of language crates.
pub fn csharp_is_implicit_accessor_value(node: Node<'_>, source: &str) -> bool {
    csharp_implicit_accessor_value(node, source)
}

/// Whether a C# terminal names a binding the grammar introduces at this
/// occurrence and that C# analysis publishes no CodeUnit for.
pub fn csharp_is_local_binder_name(node: Node<'_>) -> bool {
    csharp_local_binder_name(node)
}

/// Whether a C# terminal occupies a type position, so that only a type
/// declaration can be its target.
pub fn csharp_is_type_reference(node: Node<'_>) -> bool {
    csharp_is_type_position(node)
}

pub fn csharp_is_declaration_name(node: Node<'_>) -> bool {
    csharp_declaration_name(node)
}

/// Whether a PHP terminal is a namespace or constant declaration name rather
/// than a definition probe. The language-owned helper remains the source of
/// truth; this analysis facade keeps the root runner independent of language
/// crate dependencies.
pub fn php_is_declaration_name(node: Node<'_>) -> bool {
    php_declaration_name(node)
}

/// Whether a Python terminal is the label of a keyword argument: the `x` in
/// `f(x=1)`. The language-owned helper stays the source of truth; this analysis
/// facade keeps the root corpus runner independent of language crates.
pub fn python_is_keyword_argument_label(node: Node<'_>) -> bool {
    python_keyword_label(node)
}

/// Whether a Scala terminal is the label of a named argument: the `a` in
/// `Foo(a = 3)` or `new Foo(a = 3)`. The forward resolver's own predicate stays
/// the source of truth -- it is what sorts the site into
/// `ScalaReferenceNode::NamedArgument`, whose target is a member or parameter of
/// the callee rather than a name in scope.
pub fn scala_is_named_argument_label(node: Node<'_>) -> bool {
    scala_named_argument_owner(node).is_some()
}

/// Whether a Rust identifier is the name field of an indexed item declaration.
///
/// The language-owned AST helper is shared with diagnostics and usage scans;
/// the analysis facade exposes it to the corpus runner without duplicating the
/// Rust grammar's declaration-kind list.
pub fn rust_is_declaration_name(node: Node<'_>) -> bool {
    is_rust_declaration_name(node)
}

/// Whether the Rust parser reads this identifier as a local binding pattern.
///
/// Bare enum variants in match patterns share this syntax, so callers must
/// retain a site when indexed enum-variant evidence exists for the spelling.
pub fn rust_is_pattern_binding_name(node: Node<'_>) -> bool {
    is_pattern_binding_identifier(node)
}

/// Canonical source spelling for one Rust identifier-like node.
pub fn rust_identifier_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    rust_node_text(node, source)
}

fn is_csharp_tuple_element_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        parent.kind() == "tuple_element" && node_is_field(parent, node, "name")
    })
}

fn is_rust_associated_type_declaration_name(node: Node<'_>) -> bool {
    let Some(declaration) = node.parent() else {
        return false;
    };
    node_is_field(declaration, node, "name")
        && match declaration.kind() {
            "associated_type" => true,
            "type_item" => rust_type_item_is_associated(declaration),
            _ => false,
        }
}

fn rust_type_item_is_associated(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "impl_item" | "trait_item" => return true,
            "function_item" | "mod_item" | "source_file" => return false,
            _ => node = parent,
        }
    }
    false
}

fn node_is_field(parent: Node<'_>, node: Node<'_>, field: &str) -> bool {
    brokk_bifrost_core::analyzer::structural::adapter_helpers::is_field_of(parent, node, field)
}

fn is_semantic_token_identifier_node(language: Language, kind: &str) -> bool {
    if language == Language::None {
        return false;
    }
    if kind == "identifier" || kind.ends_with("_identifier") {
        return true;
    }
    match language {
        Language::Php => kind == "name",
        Language::Ruby => matches!(
            kind,
            "constant" | "instance_variable" | "class_variable" | "global_variable"
        ),
        _ => false,
    }
}

pub fn is_reference_candidate_node(language: Language, kind: &str) -> bool {
    if is_semantic_token_identifier_node(language, kind) {
        return true;
    }
    match language {
        Language::None => false,
        Language::Java
        | Language::Go
        | Language::Python
        | Language::Php
        | Language::Scala
        | Language::Kotlin => false,
        Language::Cpp => matches!(kind, "operator_name" | "destructor_name" | "this"),
        Language::JavaScript | Language::TypeScript => matches!(kind, "this"),
        Language::Rust => matches!(kind, "self" | "super" | "crate"),
        Language::CSharp => matches!(kind, "this" | "base"),
        Language::Ruby => kind == "self",
    }
}

fn is_compound_reference_candidate(language: Language, kind: &str) -> bool {
    language == Language::Cpp && matches!(kind, "operator_name" | "destructor_name")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::ProjectFile;
    use crate::analyzer::usages::get_definition::parse_tree_for_language;
    use brokk_bifrost_test_macros::hardwon;

    fn parsed_candidate_ranges(
        language: Language,
        path: &str,
        source: &str,
        collect: impl FnOnce(Node<'_>, Language) -> Vec<Range>,
    ) -> Vec<Range> {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(&root, path);
        let tree = parse_tree_for_language(&file, language, source)
            .unwrap_or_else(|| panic!("failed to parse {language:?}"));
        collect(tree.root_node(), language)
    }

    fn parsed_candidate_offsets(
        language: Language,
        path: &str,
        source: &str,
        collect: impl FnOnce(Node<'_>, Language) -> Vec<Range>,
    ) -> Vec<usize> {
        parsed_candidate_ranges(language, path, source, collect)
            .into_iter()
            .map(|range| range.start_byte)
            .collect()
    }

    fn reference_candidate_offsets(language: Language, path: &str, source: &str) -> Vec<usize> {
        parsed_candidate_offsets(language, path, source, |root, language| {
            let ReferenceCandidateRanges::Complete(ranges) =
                reference_candidate_ranges(root, language, 100)
            else {
                panic!("reference candidate budget exceeded for {language:?}");
            };
            ranges
        })
    }

    fn census_ranges(language: Language, path: &str, source: &str) -> Vec<Range> {
        parsed_candidate_ranges(language, path, source, |root, language| {
            let ReferenceCandidateRanges::Complete(ranges) =
                census_identifier_ranges(root, language, 1000)
            else {
                panic!("census budget exceeded for {language:?}");
            };
            ranges
        })
    }

    fn census_offsets(language: Language, path: &str, source: &str) -> Vec<usize> {
        census_ranges(language, path, source)
            .into_iter()
            .map(|range| range.start_byte)
            .collect()
    }

    fn census_membership_offsets(language: Language, path: &str, source: &str) -> Vec<usize> {
        parsed_candidate_offsets(language, path, source, |root, language| {
            let ReferenceCandidateRanges::Complete(ranges) =
                census_membership_identifier_ranges(root, language, 1000)
            else {
                panic!("census membership budget exceeded for {language:?}");
            };
            ranges
        })
    }

    fn census_texts<'a>(language: Language, path: &str, source: &'a str) -> Vec<&'a str> {
        census_ranges(language, path, source)
            .into_iter()
            .map(|range| &source[range.start_byte..range.end_byte])
            .collect()
    }

    /// The bindability answer the census grades bare calls with (#1783): a
    /// module-scope binder is reachable by bare name anywhere it is in scope,
    /// while a prototype/object-literal member of the same name is reachable
    /// only through a receiver and therefore is not bound at a bare call site.
    #[test]
    #[hardwon(
        "#1783: JavaScript same-file evidence counted lexical declarations a bare call cannot bind"
    )]
    fn census_bare_name_bindings_answer_js_lexical_scope() {
        let source = concat!(
            "var toBigNumber = function(value) { return value; };\n",
            "function Lexer() {}\n",
            "Lexer.prototype = {\n",
            "  isNumber: function(ch) { return ch >= '0'; },\n",
            "};\n",
            "function parseValue(value) {\n",
            "  return isNumber(toBigNumber(value));\n",
            "}\n",
        );
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(&root, "parse.js");
        let tree = parse_tree_for_language(&file, Language::JavaScript, source).expect("js tree");
        let bindings =
            CensusBareNameBindings::build(tree.root_node(), source, Language::JavaScript)
                .expect("JavaScript answers bare-name bindability");

        let bound_site = source.find("toBigNumber(value)").expect("bound call site");
        assert!(
            bindings.is_bound_at("toBigNumber", bound_site),
            "a module-scope `var` binder is bound at a bare call inside a later function"
        );

        let member_site = source
            .find("isNumber(toBigNumber")
            .expect("member call site");
        assert!(
            !bindings.is_bound_at("isNumber", member_site),
            "an object-literal member is not a lexical binding of its bare name"
        );

        // Languages without a scope index say so, rather than answering
        // "not bound" and pruning their evidence.
        assert!(
            CensusBareNameBindings::build(tree.root_node(), source, Language::Java).is_none(),
            "Java has no scope index and must not answer bare-name bindability"
        );
    }

    /// PHP's arm (#1867): a bare call binds to a free FUNCTION the file
    /// publishes and to nothing else. It has no implicit-receiver call, so a
    /// method or property of the enclosing class is not evidence -- the premise
    /// that grouped PHP with Ruby and over-graded all 59 census sites.
    #[test]
    #[hardwon("#1783: PHP same-file evidence counted implicit-receiver methods as free functions")]
    fn census_bare_name_bindings_answer_php_free_functions_only() {
        let source = concat!(
            "<?php\n",
            "namespace Demo\\Support;\n",
            "function local_helper(string $name): string { return $name; }\n",
            "class Utils {\n",
            "    private $time = 0;\n",
            "    public static function substr(string $s): string { return substr($s, 0, 2); }\n",
            "    public function go(): string { return local_helper('a') . time(); }\n",
            "}\n",
        );
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(&root, "Utils.php");
        let tree = parse_tree_for_language(&file, Language::Php, source).expect("php tree");
        let bindings = CensusBareNameBindings::build(tree.root_node(), source, Language::Php)
            .expect("PHP answers bare-name bindability");

        assert!(
            bindings.is_bound_at(
                "local_helper",
                source.find("local_helper('a')").expect("site")
            ),
            "a same-file free function is reachable from a bare call"
        );
        assert!(
            !bindings.is_bound_at("substr", source.find("substr($s, 0, 2)").expect("site")),
            "a method needs a receiver, so it is not a bare-call binding"
        );
        assert!(
            !bindings.is_bound_at("time", source.find("time()").expect("site")),
            "a property is not callable at all"
        );
    }

    #[test]
    fn census_frontier_is_a_superset_of_the_reference_frontier() {
        // The census keeps identifier occurrences the index-filtered reference
        // frontier deliberately drops: the JS export alias and the Go field and
        // type declaration names. This is the whole point of census seeding -
        // it proposes sites the analyzer's own frontier never surfaces.
        let js = "const value = 1; export { value as renamed };\n";
        let js_census = census_offsets(Language::JavaScript, "index.js", js);
        let alias_start = js.find("renamed").expect("export alias");
        assert!(
            js_census.contains(&alias_start),
            "census must keep the JS export alias the reference frontier drops: {js_census:?}"
        );

        let go = "package sample\n\ntype Repository struct {\n    Query Query\n}\n";
        let go_census = census_offsets(Language::Go, "sample.go", go);
        let field_decl = go.find("Query Query").expect("field declaration");
        assert!(
            go_census.contains(&field_decl),
            "census must keep the Go field declaration name: {go_census:?}"
        );
        // And the census is a strict superset: every reference candidate is a
        // census candidate.
        let go_reference = reference_candidate_offsets(Language::Go, "sample.go", go);
        for offset in go_reference {
            assert!(
                go_census.contains(&offset),
                "census dropped a reference-frontier candidate at {offset}: {go_census:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "5ff28afcc765: Rust census accounting omitted matcher-aware macro member and keyword terminals"
    )]
    fn rust_census_membership_backs_macro_member_keyword_terminals() {
        let source = concat!(
            "macro_rules! wrap { ($e:expr) => { $e } }\n",
            "wrap!(tensor.bool());\n",
            "wrap!(Type::default());\n",
            "wrap!(bool);\n",
            "wrap!(default);\n",
        );
        let membership = census_membership_offsets(Language::Rust, "lib.rs", source);
        let bool_member = source.find("tensor.bool").expect("bool member") + "tensor.".len();
        let default_member = source.find("Type::default").expect("default member") + "Type::".len();
        let bare_bool = source.rfind("wrap!(bool)").expect("bare bool") + "wrap!(".len();
        let bare_default = source.rfind("wrap!(default)").expect("bare default") + "wrap!(".len();

        for member in [bool_member, default_member] {
            assert!(
                membership.contains(&member),
                "Rust macro member terminal at byte {member} must back an inverse hit: {membership:?}"
            );
        }
        for non_member in [bare_bool, bare_default] {
            assert!(
                !membership.contains(&non_member),
                "an unqualified keyword token at byte {non_member} has no structured reference role: {membership:?}"
            );
        }
    }

    /// The JS/TS membership additions, and only them: the shorthand
    /// destructuring property that is a reference and a binder at once (#2037),
    /// and the string interior a statically keyed subscript spells the accessed
    /// property with (#3215). An object-literal string key is a declaration
    /// name, not a keyed access, and stays out.
    #[test]
    #[hardwon(
        "#3215: JavaScript and TypeScript inverse hits lacked structured backing for shorthand and string-keyed writes"
    )]
    fn js_ts_census_membership_adds_shorthand_and_static_subscript_properties() {
        let source = concat!(
            "const plain = 1;\n",
            "const { shorthand } = owner;\n",
            "const { renamed: local } = owner;\n",
            "const literal = { \"quoted\": 1 };\n",
            "owner[\"keyed\"] = plain;\n",
            "owner[dynamic] = plain;\n",
            "owner[\"esc\\naped\"] = plain;\n",
        );
        for (language, path) in [
            (Language::JavaScript, "index.js"),
            (Language::TypeScript, "index.ts"),
        ] {
            let census = census_offsets(language, path, source);
            let membership = census_membership_offsets(language, path, source);
            let shorthand = source.find("shorthand").expect("shorthand property");
            let renamed = source.find("renamed").expect("renamed property");
            let local = source.find("local").expect("renamed local binder");
            let plain = source.find("plain").expect("ordinary declaration");
            let quoted = source.find("quoted").expect("quoted key");
            let keyed = source.find("keyed").expect("static subscript key");
            let dynamic = source.find("dynamic").expect("dynamic subscript key");
            let escaped = source.find("esc\\naped").expect("escaped subscript key");

            assert!(!census.contains(&shorthand), "{language:?}: {census:?}");
            assert!(!census.contains(&keyed), "{language:?}: {census:?}");
            for offset in [shorthand, keyed] {
                assert!(
                    membership.contains(&offset),
                    "{language:?} at {offset}: {membership:?}"
                );
            }
            for offset in [renamed, local, plain, dynamic] {
                assert_eq!(
                    census.contains(&offset),
                    membership.contains(&offset),
                    "only the exact added grammar nodes differ for {language:?} at {offset}"
                );
            }
            for offset in [quoted, escaped] {
                assert!(
                    !membership.contains(&offset),
                    "{language:?} at {offset}: {membership:?}"
                );
            }

            let mut added = membership
                .iter()
                .copied()
                .filter(|offset| !census.contains(offset))
                .collect::<Vec<_>>();
            added.sort_unstable();
            assert_eq!(added, vec![shorthand, keyed], "{language:?}");
        }
    }

    /// The prettier witness's shape: a JSX attribute named by a reserved word
    /// (`class=`, as Preact and plain DOM JSX spell it).
    const RESERVED_JSX_ATTRIBUTE: &str = concat!(
        "import { Button, Panel } from './parts.js';\n",
        "export const App = (settings) => (\n",
        "  <div class=\"bar\">\n",
        "    {settings.showFirst ? (\n",
        "      <Panel name=\"first\" />\n",
        "    ) : null}\n",
        "    <Button onClick={settings.reset}>Clear</Button>\n",
        "  </div>\n",
        ");\n",
    );

    fn assert_reserved_jsx_references_are_graded(path: &str, grammar: &str) {
        let source = RESERVED_JSX_ATTRIBUTE;
        let census = census_offsets(Language::JavaScript, path, source);
        let membership = census_membership_offsets(Language::JavaScript, path, source);
        let element = source.find("<Button onClick").expect("JSX element name") + 1;
        let read = source.find("{settings.reset}").expect("JSX attribute read") + 1;
        let intact = source.find("(settings)").expect("parameter binder") + 1;

        for offset in [element, read, intact] {
            assert!(
                census.contains(&offset) && membership.contains(&offset),
                "the {grammar} grades {offset} on both frontiers: {census:?} {membership:?}"
            );
        }
    }

    /// Brokk's JavaScript grammar accepts `class=` without recovery, so a `.js`
    /// file carrying JSX grades the later element names and expression reads
    /// on both reference frontiers (#3342). This preserves the JavaScript
    /// grammar's ordinary-language behavior instead of parsing `.js` as TSX.
    #[test]
    #[hardwon(
        "#3342: reserved-word JSX attributes disappeared from JavaScript census grades after grammar repair"
    )]
    fn js_census_grades_references_after_reserved_jsx_attributes() {
        assert_reserved_jsx_references_are_graded("app.js", "repaired JavaScript grammar");
    }

    /// The same source as a `.jsx` file has no recovery fallout at all: #3322
    /// parses that dialect with the TSX grammar, so the element name and the
    /// attribute read are ordinary references both frontiers agree on, and
    /// nothing needs backing that the census cannot also grade.
    #[test]
    #[hardwon(
        "#3215: the JavaScript JSX grammar recovery dropped references after a reserved-word attribute"
    )]
    fn jsx_dialect_grades_the_references_a_reserved_attribute_used_to_derail() {
        assert_reserved_jsx_references_are_graded("app.jsx", "JSX dialect");
    }

    #[test]
    #[hardwon(
        "#2316: deferred annotation references were missed or ordinary strings were admitted as code"
    )]
    fn python_deferred_annotation_membership_excludes_ordinary_and_literal_strings() {
        let source = concat!(
            "from typing import Literal\n",
            "def deferred(value: \"pkg.Widget | list[Gadget]\") -> \"Result\": ...\n",
            "def ordinary(): return \"Widget\"\n",
            "def literal(value: Literal[\"Widget\"]): ...\n",
        );
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(&root, "models.py");
        let tree = parse_tree_for_language(&file, Language::Python, source)
            .expect("failed to parse Python");
        let ReferenceCandidateRanges::Complete(ranges) =
            python_deferred_annotation_membership_ranges(tree.root_node(), source, 100)
        else {
            panic!("deferred annotation membership budget exceeded");
        };
        let offsets = ranges
            .iter()
            .map(|range| range.start_byte)
            .collect::<Vec<_>>();
        for expected in ["pkg", "Widget |", "list[", "Gadget]", "Result\""] {
            let offset = source.find(expected).expect("expected deferred token");
            assert!(
                offsets.contains(&offset),
                "deferred token at {offset} is absent: {offsets:?}"
            );
        }
        for excluded in [
            source.find("return \"Widget\"").expect("ordinary string") + "return \"".len(),
            source.find("Literal[\"Widget\"]").expect("Literal string") + "Literal[\"".len(),
        ] {
            assert!(
                !offsets.contains(&excluded),
                "non-type string at {excluded} entered membership: {offsets:?}"
            );
        }
        assert!(matches!(
            python_deferred_annotation_membership_ranges(tree.root_node(), source, 4),
            ReferenceCandidateRanges::LimitExceeded { limit: 4, .. }
        ));
    }

    #[test]
    #[hardwon(
        "b3fdb1b0b54a: Java recovery census membership and semantic reference proposals diverged"
    )]
    fn java_census_membership_backs_recovered_references_without_proposing_them() {
        let source = concat!(
            "@interface Nullable {}\n",
            "class Ticket {}\n",
            "class Use {\n",
            "  void trigger(Ticket @Nullable [] tickets) {}\n",
            "  void recovered(Ticket @Nullable ... keys) {}\n",
            "}\n",
        );
        let census = census_offsets(Language::Java, "Use.java", source);
        let membership = census_membership_offsets(Language::Java, "Use.java", source);
        let recovered_type = source
            .find("Ticket @Nullable ...")
            .expect("recovered type reference");
        let recovered_parameter = source.find("keys)").expect("recovered parameter");

        assert!(
            !census.contains(&recovered_type),
            "the forward census must keep excluding the ERROR subtree: {census:?}"
        );
        assert!(
            membership.contains(&recovered_type),
            "the valid type reference must back inverse precision: {membership:?}"
        );
        assert!(
            !membership.contains(&recovered_parameter),
            "the recovered parameter declaration is not a reference: {membership:?}"
        );
    }

    /// Go 1.26 spells `new(expr)`, and #3325 taught the Go parse to read it:
    /// the bundled grammar's `special_argument_list` demands a type, so both of
    /// #3209's witness shapes used to land under an ERROR node -- trivy's
    /// `new(PackageURL(p))` conversion name as a bare `identifier` child of the
    /// ERROR, and etcd's following statement dragged in and re-read as a
    /// `qualified_type`. Neither is recovery fallout any more, so both must now
    /// reach the graded forward census as well as membership. The census cannot
    /// grade what the parser never gave it a role for; this is the test that
    /// says the parser gives it one.
    #[test]
    #[hardwon("#3325: Go 1.26 new(expr) parser recovery swallowed genuine reference expressions")]
    fn go_1_26_new_expression_regions_reach_the_graded_census() {
        let source = concat!(
            "package purl\n",
            "\n",
            "type PackageURL struct {\n",
            "\tName string\n",
            "}\n",
            "\n",
            "type Row struct {\n",
            "\tlimit int\n",
            "\tents  []int\n",
            "}\n",
            "\n",
            "func FromString(p PackageURL) *PackageURL {\n",
            "\treturn new(PackageURL(p))\n",
            "}\n",
            "\n",
            "func Len(r *Row) int { return len(r.ents) }\n",
            "\n",
            "func Build(rows []int, low int, high int) *Row {\n",
            "\tr := &Row{}\n",
            "\tr.limit = *new(max(low, high))\n",
            "\tr.ents = rows\n",
            "\treturn r\n",
            "}\n",
        );
        let census = census_offsets(Language::Go, "purl.go", source);
        let membership = census_membership_offsets(Language::Go, "purl.go", source);
        let conversion = source.find("new(PackageURL(p))").expect("conversion call") + "new(".len();
        let field_write = source.find("r.ents = rows").expect("following write") + "r.".len();
        let intact_read = source.find("len(r.ents)").expect("intact read") + "len(r.".len();

        for offset in [conversion, field_write, intact_read] {
            assert!(
                census.contains(&offset),
                "the repaired region is an ordinary reference at {offset}: {census:?}"
            );
            assert!(
                membership.contains(&offset),
                "membership keeps backing the reference at {offset}: {membership:?}"
            );
        }
    }

    /// The C# recovery shape from #3212. A `$@"..."` verbatim interpolation
    /// (the Rebus `FormatObject` witness) derails tree-sitter-c-sharp, and the
    /// code that follows survives only below an ERROR node. (The issue's other
    /// witness, a `return ref *...` pointer dereference, parses since grammar
    /// 0.23.8; see the next test.) The calls and member reads in that code keep their
    /// invocation and member-access structure, and the inverse usage scan
    /// proves them there, so membership must hold them. The forward census
    /// keeps refusing to propose a site it cannot grade, and an intact binder
    /// the recovered tree still states (the typed lambda parameter) stays out,
    /// matching the binder roles the usage extractor itself refuses.
    #[test]
    #[hardwon("#3212: C# self-receiver references in recovered syntax had no census backing")]
    fn csharp_census_membership_backs_recovered_references_without_proposing_them() {
        let source = concat!(
            "class Logger {\n",
            "    protected virtual string FormatObject(object obj, string format) {\n",
            "        if (obj is string) {\n",
            "            return $@\"\"\"{obj}\"\"\";\n",
            "        }\n",
            "        if (obj is System.Collections.IEnumerable enumerable) {\n",
            "            var valueStrings = enumerable.Cast<object>().Select((object o) => FormatObject(o, format));\n",
            "            return $\"[{string.Join(\", \", valueStrings)}]\";\n",
            "        }\n",
            "        return \"\";\n",
            "    }\n",
            "}\n",
        );
        let census = census_offsets(Language::CSharp, "Logger.cs", source);
        let membership = census_membership_offsets(Language::CSharp, "Logger.cs", source);
        let recovered_call = source
            .rfind("FormatObject(o, format)")
            .expect("recovered call");
        let recovered_binder = source
            .rfind("(object o) =>")
            .map(|offset| offset + "(object ".len())
            .expect("recovered lambda binder");
        let declaration = source.find("FormatObject(object").expect("declaration");

        assert!(
            !census.contains(&recovered_call) && !census.contains(&recovered_binder),
            "the forward census must keep excluding the ERROR subtree: {census:?}"
        );
        assert!(
            membership.contains(&recovered_call),
            "the recovered implicit-this call must back inverse precision: {membership:?}"
        );
        assert!(
            !membership.contains(&recovered_binder),
            "an intact binder inside recovery is not a reference: {membership:?}"
        );
        assert!(
            census.contains(&declaration) && membership.contains(&declaration),
            "the intact declaration keeps both frontiers: {census:?} {membership:?}"
        );
    }

    /// Unsafe pointer indirection over a cast parses as ordinary syntax since
    /// brokk-tree-sitter-c-sharp 0.23.8, so a `this` member read inside it is a
    /// graded forward reference rather than recovered syntax.
    #[test]
    #[hardwon("#4410: C# pointer indirection over a cast parsed as an ERROR subtree")]
    fn csharp_pointer_expression_member_reads_are_ordinary_census_sites() {
        let pointer = concat!(
            "unsafe class TextureView {\n",
            "    private readonly byte* pointer;\n",
            "    public ref int this[int x, int y] {\n",
            "        get {\n",
            "            return ref *((int*)((byte*)this.pointer + (y * 2)) + x);\n",
            "        }\n",
            "    }\n",
            "}\n",
        );
        let census = census_offsets(Language::CSharp, "TextureView.cs", pointer);
        let membership = census_membership_offsets(Language::CSharp, "TextureView.cs", pointer);
        let member = pointer.find("this.pointer").expect("member read") + "this.".len();

        assert!(
            census.contains(&member) && membership.contains(&member),
            "the `this` member read inside pointer indirection is an ordinary site: {census:?} {membership:?}"
        );
    }

    /// Control: outside recovery the C# membership frontier is exactly the
    /// forward census frontier, so nothing about an ordinary file moved (#3212).
    #[test]
    #[hardwon("#3212: C# census membership diverged from its own graded reference sites")]
    fn csharp_census_membership_matches_the_census_without_recovery() {
        let source = concat!(
            "class Logger {\n",
            "    protected virtual string FormatObject(object obj, string format) {\n",
            "        return FormatObject(obj, format);\n",
            "    }\n",
            "}\n",
        );
        let census = census_offsets(Language::CSharp, "Logger.cs", source);
        let membership = census_membership_offsets(Language::CSharp, "Logger.cs", source);
        assert_eq!(
            census, membership,
            "an error-free C# file must keep one identifier frontier"
        );
    }

    #[test]
    #[hardwon(
        "#2248: repeated C++ template type arguments produced inverse references without matching forward evidence"
    )]
    fn cpp_census_membership_backs_only_structured_template_types_inside_recovery() {
        let source = concat!(
            "class Arg {};\n",
            "template <typename A, typename B> int typed();\n",
            "int outer(int, int, int);\n",
            "class Target {\n",
            " public:\n",
            "  template <typename Fn>\n",
            "  Target probe(Fn&& fn) && {\n",
            "    auto p = fn;\n",
            "    return {outer(\n",
            "#if defined(USE_FIRST)\n",
            "        first(),\n",
            "#else\n",
            "        second(),\n",
            "#endif\n",
            "        &p,\n",
            "        typed<Target, Arg>).field};\n",
            "  }\n",
            "};\n",
        );
        let census = census_offsets(Language::Cpp, "use.cpp", source);
        let membership = census_membership_offsets(Language::Cpp, "use.cpp", source);
        let recovered_target = source.find("Target, Arg").expect("recovered target");
        let recovered_argument = source.find("Arg>).field").expect("recovered argument");
        let recovery_call = source.find("first()").expect("recovery call");

        assert!(
            !census.contains(&recovered_target) && !census.contains(&recovered_argument),
            "the forward census must keep excluding the ERROR subtree: {census:?}"
        );
        assert!(
            membership.contains(&recovered_target) && membership.contains(&recovered_argument),
            "structured template types must back inverse precision: {membership:?}"
        );
        assert!(
            !membership.contains(&recovery_call),
            "an arbitrary call token in recovery is not a membership reference: {membership:?}"
        );
    }

    /// Membership answers "is there a source occurrence here?", so it must hold
    /// every range the census proposes and grades as one. #2086's declaration
    /// and label test ran on the whole file rather than on recovery, and
    /// tree-sitter-java spells a `name` field on `method_invocation`,
    /// `marker_annotation`, `annotation` and `scoped_identifier` as well as on
    /// its declarations -- so every call name, annotation use and qualified-name
    /// tail left membership while staying a graded census probe. A whole-repo
    /// Guava census charged 3,781 valid inverse hits as
    /// `inverse_precision_unbacked_hits` for that reason, 608 of them at byte
    /// ranges the same run graded as census sites (#2185).
    #[test]
    #[hardwon("#2185: Java census probes were not all represented in inverse membership")]
    fn java_census_membership_holds_every_census_probe_outside_recovery() {
        let source = concat!(
            "import java.util.List;\n",
            "\n",
            "@interface Marker {}\n",
            "@interface Tagged { int value(); }\n",
            "class Helper {\n",
            "  static int compute(int value) { return value; }\n",
            "}\n",
            "class Use {\n",
            "  @Marker\n",
            "  @Tagged(value = 1)\n",
            "  int run(int seed) {\n",
            "    List<Integer> values = List.of(seed);\n",
            "    int total = Helper.compute(values.size());\n",
            "    loop:\n",
            "    for (int index = 0; index < total; index++) {\n",
            "      if (index > seed) {\n",
            "        break loop;\n",
            "      }\n",
            "    }\n",
            "    return total;\n",
            "  }\n",
            "}\n",
        );
        let census = census_offsets(Language::Java, "Use.java", source);
        let membership = census_membership_offsets(Language::Java, "Use.java", source);
        let missing = census
            .iter()
            .copied()
            .filter(|offset| !membership.contains(offset))
            .collect::<Vec<_>>();

        assert!(
            missing.is_empty(),
            "every graded census probe must be membership-backed; missing {missing:?} \
             from membership {membership:?}"
        );
        for role in [
            "compute(values.size())",
            "size())",
            "Marker\n  @Tagged",
            "Tagged(value = 1)",
            "List;",
            "loop:",
        ] {
            let offset = source.find(role).unwrap_or_else(|| panic!("{role}"));
            assert!(
                membership.contains(&offset),
                "the {role} reference role must stay in membership: {membership:?}"
            );
        }
    }

    #[test]
    #[hardwon("#4408: PHP clone-with arguments must stay backed by the normal census")]
    fn php_census_membership_matches_normally_parsed_clone_with() {
        let source = r#"<?php
namespace App\Demo;

class Id {
    public static function make(): self { return new self(); }
}

class Result {
    public ?Result $adjacent;
    public ?string $name;
    public function withInput(): self { return $this; }
    public function copy(): self {
        return clone($this, [
            'id' => Id::make(),
            'name' => $this->name ?? unknown_token,
            'next' => $this->adjacent?->withInput(),
        ]);
    }
    public function escaped(): self {
        return $this->adjacent?->withInput();
    }
}
"#;
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(&root, "Use.php");
        let tree = parse_tree_for_language(&file, Language::Php, source).expect("php tree");
        assert!(
            !tree.root_node().has_error(),
            "clone-with source must parse without recovery: {}",
            tree.root_node().to_sexp()
        );
        let census = census_offsets(Language::Php, "Use.php", source);
        let membership = census_membership_offsets(Language::Php, "Use.php", source);
        let static_scope = source.find("Id::make").expect("static scope");
        let nullsafe_member = source.find("withInput(),").expect("nullsafe member call");
        let same_owner_member =
            source.find("$this->name ??").expect("same-owner member") + "$this->".len();
        let escaped_pair = source
            .find("return $this->adjacent?->withInput()")
            .expect("escaped normal nullsafe member")
            + "return $this->adjacent?->".len();

        let missing = census
            .iter()
            .copied()
            .filter(|offset| !membership.contains(offset))
            .collect::<Vec<_>>();
        assert!(
            missing.is_empty(),
            "normally parsed clone-with census references must all be membership-backed: {missing:?} \
             from membership {membership:?}"
        );
        for role in [
            static_scope,
            nullsafe_member,
            same_owner_member,
            escaped_pair,
        ] {
            assert!(
                census.contains(&role) && membership.contains(&role),
                "normal clone-with reference at {role} must enter both frontiers: {census:?} \
                 {membership:?}"
            );
        }
    }

    /// #3167: PHP membership still descends a genuinely malformed subtree.
    /// The clone-with grammar now parses its argument list normally, so this
    /// fixture introduces a separate invalid token sequence. The recovered
    /// member-name fields remain precise inverse references, while the plain
    /// identifier in the same ERROR subtree is arbitrary recovery noise.
    #[test]
    #[hardwon("#3167: PHP recovered plain-member references were missing from inverse membership")]
    fn php_census_membership_backs_recovered_plain_member_references() {
        let source = r#"<?php
namespace App\Demo;

class Result {
    public ?Result $adjacent;
    public mixed $input;
    public ?string $name;
    public function withInput(): self { return $this; }
    public function asAdjacentOf(Result $result): self {
        return clone ($this, {
            $result->input,
            $validator->getName(),
            $this->name,
            $this->adjacent?->withInput(),
            unknown_token,
        });
    }
}
"#;
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let file = ProjectFile::new(&root, "Result.php");
        let tree = parse_tree_for_language(&file, Language::Php, source).expect("php tree");
        let mut stack = vec![tree.root_node()];
        let mut has_error = false;
        while let Some(node) = stack.pop() {
            if node.is_error() {
                has_error = true;
                break;
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert!(
            has_error,
            "the malformed PHP fixture must contain an actual ERROR node: {}",
            tree.root_node().to_sexp()
        );

        let census = census_offsets(Language::Php, "Result.php", source);
        let membership = census_membership_offsets(Language::Php, "Result.php", source);
        let member_access =
            source.find("$result->input").expect("plain member access") + "$result->".len();
        let member_call = source
            .find("$validator->getName()")
            .expect("plain member call")
            + "$validator->".len();
        let this_member = source.find("$this->name,").expect("same-owner member") + "$this->".len();
        let nullsafe_member = source.find("withInput(),").expect("nullsafe member call");
        let arbitrary_recovery = source.find("unknown_token").expect("recovery noise");

        for recovered in [member_access, member_call, this_member, nullsafe_member] {
            assert!(
                !census.contains(&recovered),
                "the forward census must keep excluding the ERROR subtree at {recovered}: {census:?}"
            );
            assert!(
                membership.contains(&recovered),
                "the structured member reference at {recovered} must back inverse precision: {membership:?}"
            );
        }
        assert!(
            !membership.contains(&arbitrary_recovery),
            "an arbitrary recovery leaf is not a membership reference: {membership:?}"
        );
    }

    /// tree-sitter-scala loses whole template bodies to recovery on Scala 3
    /// source it cannot parse. `def be_==/(...)` -- a method name that mixes
    /// alphanumeric and operator characters, which Scala admits -- wraps the
    /// enclosing trait's body in one ERROR node. Signature types inside that
    /// subtree are ordinary references the inverse usage scan reports, so
    /// membership must hold them (#2085), while declaration names stay out.
    /// The formerly recovered `Area.export(...)` selection parses normally
    /// after #3499: its owner and arguments must now enter both frontiers.
    #[test]
    #[hardwon(
        "#2085: Scala census omitted structured signature and owner references inside recovery"
    )]
    fn scala_census_membership_backs_only_structured_references_inside_recovery() {
        let signatures = concat!(
            "package probe\n",
            "\n",
            "trait Matchers:\n",
            "  type Alias = Int\n",
            "\n",
            "  def deep(node: Alias): XmlMatcher =\n",
            "    build(node)\n",
            "\n",
            "  def be_==/(node: Alias): XmlMatcher =\n",
            "    build(node)\n",
            "\n",
            "  def build(node: Alias): XmlMatcher =\n",
            "    XmlMatcher(node)\n",
        );
        let census = census_offsets(Language::Scala, "Matchers.scala", signatures);
        let membership = census_membership_offsets(Language::Scala, "Matchers.scala", signatures);
        let recovered_return_type = signatures
            .find("Alias): XmlMatcher")
            .expect("recovered return type")
            + "Alias): ".len();
        let recovered_parameter_type = signatures
            .find("node: Alias")
            .expect("recovered parameter type")
            + "node: ".len();
        let alias_binder = signatures.find("type Alias").expect("type alias") + "type ".len();
        let function_binder = signatures.find("def deep").expect("function binder") + "def ".len();
        for recovered in [recovered_return_type, recovered_parameter_type] {
            assert!(
                !census.contains(&recovered),
                "the forward census must keep excluding the ERROR subtree at {recovered}: {census:?}"
            );
            assert!(
                membership.contains(&recovered),
                "the recovered signature type at {recovered} must back inverse precision: {membership:?}"
            );
        }
        for excluded in [alias_binder, function_binder] {
            assert!(
                !membership.contains(&excluded),
                "the binder at byte {excluded} is not a reference: {membership:?}"
            );
        }

        let selection = concat!(
            "package probe\n",
            "\n",
            "class Task {\n",
            "  def second(value: String): String = {\n",
            "    val file = Area.export(value, value)\n",
            "    file\n",
            "  }\n",
            "}\n",
        );
        let census = census_offsets(Language::Scala, "Task.scala", selection);
        let membership = census_membership_offsets(Language::Scala, "Task.scala", selection);
        let owner = selection.find("Area.export").expect("selection owner");
        let argument = selection.find("export(value").expect("call argument") + "export(".len();
        for reference in [owner, argument] {
            assert!(
                census.contains(&reference),
                "the parsed reference at {reference} must enter the forward census: {census:?}"
            );
            assert!(
                membership.contains(&reference),
                "the parsed reference at {reference} must back inverse precision: {membership:?}"
            );
        }
        assert_eq!(
            census, membership,
            "a fully parsed selection must have the ordinary shared frontier"
        );
    }

    /// Control: outside recovery the Scala membership frontier is exactly the
    /// forward census frontier, so nothing about an ordinary file moved (#2085).
    #[test]
    #[hardwon("#2085: Scala inverse membership diverged from valid census sites outside recovery")]
    fn scala_census_membership_matches_the_census_without_recovery() {
        let source = concat!(
            "package probe\n",
            "\n",
            "trait Matchers:\n",
            "  type Alias = Int\n",
            "\n",
            "  def deep(node: Alias): XmlMatcher =\n",
            "    build(node)\n",
            "\n",
            "  def build(node: Alias): XmlMatcher =\n",
            "    XmlMatcher(node)\n",
        );
        let census = census_offsets(Language::Scala, "Matchers.scala", source);
        let membership = census_membership_offsets(Language::Scala, "Matchers.scala", source);
        assert_eq!(
            census, membership,
            "an error-free Scala file must keep one identifier frontier"
        );
    }

    /// Tree-sitter error recovery destroys enclosing declaration nodes: a
    /// Flow-typed `.js` file parsed with the plain JavaScript grammar loses the
    /// whole class declaration into one ERROR node. The identifiers inside it
    /// are misparse fallout, not source references, so the census must not
    /// propose them (#1784): `registries` is a Flow class-property declaration
    /// name that forward resolution would chase through an import binder into
    /// another module, and `boolean` is a Flow type keyword that the JavaScript
    /// grammar mistakes for an object-pattern binding.
    #[test]
    #[hardwon("#1784: tree-sitter ERROR descendants produced false reference-census sites")]
    fn census_skips_identifiers_inside_error_subtrees() {
        let source = concat!(
            "import {registries} from './registries.js';\n",
            "export default class Install {\n",
            "  registries: Array<RegistryNames>;\n",
            "  run(opts: {bailout: boolean}) {\n",
            "    return call(opts);\n",
            "  }\n",
            "}\n",
        );
        let offsets = census_offsets(Language::JavaScript, "install.js", source);
        let flow_property = source
            .find("registries: Array")
            .expect("flow class property");
        let flow_keyword = source.find("boolean").expect("misparsed flow type keyword");
        for excluded in [flow_property, flow_keyword] {
            assert!(
                !offsets.contains(&excluded),
                "identifier at byte {excluded} is inside an ERROR subtree and must not be proposed: {:?}",
                census_texts(Language::JavaScript, "install.js", source)
            );
        }

        // Recovery swallows everything from `export` through the closing brace
        // into a single ERROR node, so the import specifier is the only intact
        // identifier the file still has.
        let import_specifier = source.find("registries").expect("import specifier");
        assert_eq!(
            offsets,
            vec![import_specifier],
            "only the ERROR-free import specifier may be proposed: {:?}",
            census_texts(Language::JavaScript, "install.js", source)
        );
    }

    /// A locally recoverable ERROR must not disqualify the rest of the file.
    /// Here recovery consumes only `r:`; `P` recovers as a field definition and
    /// the method body parses cleanly, so every neighbor stays proposed.
    #[test]
    #[hardwon(
        "#1784: stopping at a recovered ERROR subtree also dropped valid neighboring references"
    )]
    fn census_keeps_neighbors_of_a_locally_recoverable_error() {
        let source = concat!(
            "class W {\n",
            "  r: P;\n",
            "  m() { return call(x); }\n",
            "}\n",
            "function after() { return other(); }\n",
        );
        let offsets = census_offsets(Language::JavaScript, "widget.js", source);
        let annotation_name = source.find("r: P").expect("flow annotation name");
        assert!(
            !offsets.contains(&annotation_name),
            "the annotation name inside the ERROR subtree must not be proposed: {:?}",
            census_texts(Language::JavaScript, "widget.js", source)
        );

        let expected = vec![
            source.find('W').expect("class name"),
            source.find("P;").expect("recovered field definition"),
            source.find("m()").expect("method name"),
            source.find("call(x)").expect("call callee"),
            source.find("x)").expect("call argument"),
            source.find("after").expect("following function name"),
            source.find("other()").expect("following call callee"),
        ];
        assert_eq!(
            offsets,
            expected,
            "a local ERROR must leave the surrounding file proposed: {:?}",
            census_texts(Language::JavaScript, "widget.js", source)
        );
    }

    /// Tree-sitter MISSING nodes are zero-width fabricated tokens with no
    /// source text. They need no dedicated frontier rule: the grammars insert
    /// them as anonymous leaves that the named-child walk never visits, and the
    /// non-empty range guard would reject them regardless. An inserted token
    /// also does not contaminate its neighbors, so the real identifiers around
    /// it stay proposed. Here the JavaScript grammar inserts a MISSING `)`.
    #[test]
    #[hardwon(
        "#1784: missing grammar tokens were graded as names or caused neighboring references to disappear"
    )]
    fn census_ignores_missing_tokens_without_dropping_their_neighbors() {
        let source = concat!(
            "function f() { return call(x; }\n",
            "function after() { return other(); }\n",
        );
        let ranges = census_ranges(Language::JavaScript, "missing.js", source);
        assert!(
            ranges.iter().all(|range| range.start_byte < range.end_byte),
            "a zero-width fabricated token must never become a candidate: {ranges:?}"
        );

        let offsets: Vec<usize> = ranges.iter().map(|range| range.start_byte).collect();
        let expected = vec![
            source.find("f()").expect("function name"),
            source.find("call").expect("call callee"),
            source.find("x;").expect("call argument"),
            source.find("after").expect("following function name"),
            source.find("other").expect("following call callee"),
        ];
        assert_eq!(
            offsets,
            expected,
            "an inserted MISSING token must not disqualify its neighbors: {:?}",
            census_texts(Language::JavaScript, "missing.js", source)
        );
    }

    #[test]
    #[hardwon(
        "1afd8b086e57: TypeScript export aliases were incorrectly sampled as source references"
    )]
    fn js_ts_reference_frontier_excludes_export_alias_but_semantic_frontier_keeps_it() {
        let temp = tempfile::tempdir().expect("tempdir");
        let root = temp.path().canonicalize().expect("canonical root");
        let cases = [
            (Language::JavaScript, "index.js"),
            (Language::TypeScript, "index.ts"),
        ];

        for (language, path) in cases {
            let source = "const value = 1; export { value as renamed };\n";
            let file = ProjectFile::new(&root, path);
            let tree = parse_tree_for_language(&file, language, source)
                .unwrap_or_else(|| panic!("failed to parse {language:?}"));
            let export_start = source.find("export").expect("export statement");
            let value_start = source[export_start..]
                .find("value")
                .map(|offset| export_start + offset)
                .expect("export value");
            let alias_start = source.find("renamed").expect("export alias");

            let ReferenceCandidateRanges::Complete(reference_ranges) =
                reference_candidate_ranges(tree.root_node(), language, 100)
            else {
                panic!("reference candidate budget exceeded for {language:?}");
            };
            assert!(
                reference_ranges
                    .iter()
                    .any(|range| range.start_byte == value_start),
                "export value must remain a reference candidate for {language:?}: {reference_ranges:?}"
            );
            assert!(
                reference_ranges
                    .iter()
                    .all(|range| range.start_byte != alias_start),
                "export alias must not be a reference candidate for {language:?}: {reference_ranges:?}"
            );

            let ReferenceCandidateRanges::Complete(semantic_ranges) =
                semantic_token_candidate_ranges(tree.root_node(), language, 100)
            else {
                panic!("semantic candidate budget exceeded for {language:?}");
            };
            assert!(
                semantic_ranges
                    .iter()
                    .any(|range| range.start_byte == value_start),
                "semantic tokens must retain the export value for {language:?}: {semantic_ranges:?}"
            );
            assert!(
                semantic_ranges
                    .iter()
                    .any(|range| range.start_byte == alias_start),
                "semantic tokens must retain the export alias for {language:?}: {semantic_ranges:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "e59c36b8a244: Go declaration names were sampled as references instead of only their uses"
    )]
    fn go_reference_frontier_excludes_field_and_type_names_but_keeps_type_and_member_uses() {
        let source = r#"package sample

type Repository struct {
    Query Query
}
type Query struct{}
type Alias = Query

func use(repository Repository) (result Alias) {
    return repository.Query
}
"#;
        let offsets = reference_candidate_offsets(Language::Go, "sample.go", source);
        let field_declaration = source.find("Query Query").expect("field declaration");
        let declarations = [
            source.find("Repository struct").expect("repository type"),
            field_declaration,
            source.find("Query struct").expect("query type"),
            source.find("Alias =").expect("type alias"),
            source.find("result Alias").expect("named result"),
        ];
        for declaration in declarations {
            assert!(
                !offsets.contains(&declaration),
                "Go declaration name at byte {declaration} must not enter the reference frontier: {offsets:?}"
            );
        }

        let references = [
            field_declaration + "Query ".len(),
            source.find("= Query").expect("alias target") + "= ".len(),
            source
                .find("repository Repository")
                .expect("parameter type")
                + "repository ".len(),
            source.find("result Alias").expect("result type") + "result ".len(),
            source.rfind("Query").expect("member reference"),
        ];
        for reference in references {
            assert!(
                offsets.contains(&reference),
                "neighboring Go type/reference at byte {reference} must remain in the frontier: {offsets:?}"
            );
        }
    }

    #[test]
    #[hardwon("0be673ef7747: C++ range-for binders created differential reference sites")]
    fn cpp_reference_frontier_excludes_range_for_binders_but_keeps_range_and_body_uses() {
        let source = r#"void consume(int);

void check() {
    for (auto value : values) {
        consume(value);
    }
    for (auto* pointer : pointers) {
        consume(pointer);
    }
    for (auto& reference : references) {
        consume(reference);
    }
    for (const auto& const_reference : const_references) {
        consume(const_reference);
    }
    for (auto [key, mapped] : entries) {
        consume(key);
        consume(mapped);
    }
    for (auto array_value[bound] : array_values) {
        consume(array_value);
    }
    for (auto attributed [[gnu::annotate(attr)]] : attributed_values) {
        consume(attributed);
    }
    for (auto (__cdecl *callback)() : callbacks) {
        consume(callback);
    }
}
"#;
        let offsets = reference_candidate_offsets(Language::Cpp, "sample.cpp", source);
        let cases = [
            ("value", "values"),
            ("pointer", "pointers"),
            ("reference", "references"),
            ("const_reference", "const_references"),
        ];

        for (binding, range) in cases {
            let binding_start = source
                .find(&format!("{binding} :"))
                .expect("range-for binding");
            let range_start = source.find(range).expect("range-for range expression");
            let body_start = source
                .rfind(&format!("consume({binding});"))
                .expect("range-for body use")
                + "consume(".len();
            assert!(
                !offsets.contains(&binding_start),
                "C++ range-for binding at byte {binding_start} must not enter the reference frontier: {offsets:?}"
            );
            for reference in [range_start, body_start] {
                assert!(
                    offsets.contains(&reference),
                    "C++ range-for use at byte {reference} must remain in the reference frontier: {offsets:?}"
                );
            }
        }

        let key_binding = source.find("[key").expect("structured binding key") + 1;
        let mapped_binding = source.find(", mapped").expect("structured binding mapped") + 2;
        let key_body = source.rfind("key").expect("structured binding key use");
        let mapped_body = source
            .rfind("mapped")
            .expect("structured binding mapped use");
        let entries = source
            .find("entries")
            .expect("structured binding range expression");
        for binding in [key_binding, mapped_binding] {
            assert!(
                !offsets.contains(&binding),
                "C++ structured binding at byte {binding} must not enter the reference frontier: {offsets:?}"
            );
        }
        for reference in [entries, key_body, mapped_body] {
            assert!(
                offsets.contains(&reference),
                "C++ structured binding use at byte {reference} must remain in the reference frontier: {offsets:?}"
            );
        }

        for (binding, range) in [
            (
                source.find("array_value[").expect("array binding"),
                source.find("array_values").expect("array range"),
            ),
            (
                source.find("attributed [[").expect("attributed binding"),
                source.find("attributed_values").expect("attributed range"),
            ),
            (
                source
                    .find("callback)()")
                    .expect("function-pointer binding"),
                source.find("callbacks").expect("function-pointer range"),
            ),
        ] {
            assert!(
                !offsets.contains(&binding),
                "C++ wrapped range-for binding at byte {binding} must not enter the reference frontier: {offsets:?}"
            );
            assert!(
                offsets.contains(&range),
                "C++ wrapped range expression at byte {range} must remain in the reference frontier: {offsets:?}"
            );
        }

        for (reference, description) in [
            (source.find("bound").expect("array bound"), "array bound"),
            (
                source.find("annotate(attr)").expect("attribute argument") + "annotate(".len(),
                "attribute argument",
            ),
        ] {
            assert!(
                offsets.contains(&reference),
                "C++ {description} at byte {reference} must remain in the reference frontier: {offsets:?}"
            );
        }
    }

    #[test]
    #[hardwon("#1271: Go package and import declaration heads were sampled as references")]
    fn go_reference_frontier_excludes_package_and_import_declaration_names() {
        let source = r#"package main

import alias "example.com/app/sub"
import _ "example.com/app/sidefx"
import . "example.com/app/dot"

func run() {
    alias.Helper()
    Helper()
}
"#;
        let offsets = reference_candidate_offsets(Language::Go, "main.go", source);
        let package_name = source.find("main").expect("package name");
        let alias_name = source.find("alias").expect("import alias");
        let blank_name = source.find("_ ").expect("blank import alias");
        let dot_name = source.find(". \"").expect("dot import alias");

        for declaration in [package_name, alias_name, blank_name, dot_name] {
            assert!(
                !offsets.contains(&declaration),
                "Go declaration name at byte {declaration} must not enter the reference frontier: {offsets:?}"
            );
        }

        let references = [
            source.rfind("alias").expect("alias qualifier in call"),
            source.rfind("Helper()").expect("dot-imported helper call"),
        ];
        for reference in references {
            assert!(
                offsets.contains(&reference),
                "Go reference at byte {reference} must remain in the frontier: {offsets:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "7b4b64862279: Go interface method and value declaration names were sampled as FIRD probes"
    )]
    fn go_reference_frontier_excludes_interface_methods_and_value_declarations() {
        let source = r#"package sample

type Reader interface {
    Read([]byte) (int, error)
    Close() error
}

const Ready, Waiting = 1, 2

func use(reader Reader) int {
    _, _ = reader.Read(nil)
    return Ready
}
"#;
        let references = reference_candidate_offsets(Language::Go, "sample.go", source);
        let census = census_offsets(Language::Go, "sample.go", source);
        let declaration_offsets = [
            source.find("Read([]byte)").expect("Read declaration"),
            source.find("Close() error").expect("Close declaration"),
            source.find("Ready, Waiting").expect("Ready declaration"),
            source.find("Waiting =").expect("Waiting declaration"),
        ];
        for declaration in declaration_offsets {
            assert!(
                census.contains(&declaration),
                "raw census must retain the declaration at {declaration}: {census:?}"
            );
            assert!(
                !references.contains(&declaration),
                "declaration at {declaration} entered the reference frontier: {references:?}"
            );
        }

        for reference in [
            source.rfind("Reader").expect("parameter type reference"),
            source.rfind("Read").expect("method reference"),
            source.rfind("Ready").expect("constant reference"),
        ] {
            assert!(
                references.contains(&reference),
                "reference at {reference} left the frontier: {references:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "e59c36b8a244: C# tuple element names were sampled as references while type and member uses must remain"
    )]
    fn csharp_reference_frontier_excludes_tuple_name_but_keeps_type_and_member_uses() {
        let source = r#"class StylesWriter {
    TableRegion? Read((TableRegion? TableRegion, int Count) value) {
        return value.TableRegion;
    }
}
"#;
        let offsets = reference_candidate_offsets(Language::CSharp, "StylesWriter.cs", source);
        let tuple = source
            .find("(TableRegion? TableRegion, int Count)")
            .expect("tuple declaration");
        let tuple_type = tuple + 1;
        let tuple_name = tuple_type + "TableRegion? ".len();
        let member_reference = source.rfind("TableRegion").expect("member reference");

        assert!(
            !offsets.contains(&tuple_name),
            "C# tuple element name must not enter the reference frontier: {offsets:?}"
        );
        for reference in [tuple_type, member_reference] {
            assert!(
                offsets.contains(&reference),
                "neighboring C# type/reference at byte {reference} must remain in the frontier: {offsets:?}"
            );
        }
    }

    #[test]
    #[hardwon("#12013: excluding indexer receiver keywords hid unenumerated indexer targets")]
    fn csharp_receiver_keywords_are_candidates_only_when_standalone() {
        let csharp = "class C { object Own; object M() { var a = this.Own; var b = base.M(); var c = this[0]; var d = base[0]; return this; } }";
        let offsets = reference_candidate_offsets(Language::CSharp, "C.cs", csharp);
        let this_receiver = csharp.find("this.Own").expect("this receiver");
        let base_receiver = csharp.find("base.M()").expect("base receiver");
        let standalone_this = csharp.rfind("this").expect("standalone this");
        assert!(!offsets.contains(&this_receiver));
        assert!(!offsets.contains(&base_receiver));
        assert!(offsets.contains(&standalone_this));
        assert!(offsets.contains(&csharp.find("this[0]").expect("this indexer")));
        assert!(offsets.contains(&csharp.find("base[0]").expect("base indexer")));

        let javascript = "this.x;";
        let offsets = reference_candidate_offsets(Language::JavaScript, "sample.js", javascript);
        assert!(
            offsets.contains(&0),
            "JavaScript this remains a candidate: {offsets:?}"
        );
    }

    // Both the reference frontier and the census must drop C# statement labels:
    // no declaration index holds a label, so a proposed label whose name matches
    // a same-file member can only be graded as a gap that never closes (#1799).
    // The `goto case <constant>;` expression is a real constant reference and
    // stays proposed.
    #[test]
    #[hardwon("#1799: C# statement labels were treated as same-spelled method references")]
    fn csharp_frontiers_exclude_statement_labels_but_keep_goto_case_constants() {
        let source = r#"class RendererBase {
    const int Retry = 1;

    object Render(object o) { return o; }

    object Write(object obj, bool flag) {
        if (flag) { goto Render; }
        switch (obj) { case 0: goto case Retry; }
    Render:
        return Render(obj);
    }
}
"#;
        let goto_label = source.find("goto Render;").expect("goto statement") + "goto ".len();
        let label = source.find("\n    Render:").expect("label declaration") + "\n    ".len();
        let goto_case = source.find("goto case Retry;").expect("goto case") + "goto case ".len();
        let call = source.find("return Render(obj);").expect("call") + "return ".len();

        for (frontier, offsets) in [
            (
                "reference",
                reference_candidate_offsets(Language::CSharp, "RendererBase.cs", source),
            ),
            (
                "census",
                census_offsets(Language::CSharp, "RendererBase.cs", source),
            ),
        ] {
            for excluded in [goto_label, label] {
                assert!(
                    !offsets.contains(&excluded),
                    "{frontier} frontier must drop the C# statement label at byte {excluded}: {offsets:?}"
                );
            }
            for kept in [goto_case, call] {
                assert!(
                    offsets.contains(&kept),
                    "{frontier} frontier must keep the C# reference at byte {kept}: {offsets:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#1282: Rust associated-type declaration heads were sampled as references")]
    fn rust_reference_frontier_excludes_associated_type_declaration_name_but_keeps_uses() {
        let source = r#"trait Service {
    type Item;

    fn make(&self) -> Self::Item;
}

impl Service for Worker {
    type Item = Output;

    fn make(&self) -> Self::Item {
        todo!()
    }
}
"#;
        let offsets = reference_candidate_offsets(Language::Rust, "lib.rs", source);
        let trait_decl = source.find("type Item;").expect("trait associated type");
        let impl_decl = source.find("type Item =").expect("impl associated type");
        let trait_use = source
            .find("Self::Item;")
            .expect("trait associated type use")
            + "Self::".len();
        let impl_use = source
            .rfind("Self::Item")
            .expect("impl associated type use")
            + "Self::".len();
        let impl_value = source.find("= Output").expect("impl value type") + "= ".len();

        for declaration in [trait_decl + "type ".len(), impl_decl + "type ".len()] {
            assert!(
                !offsets.contains(&declaration),
                "Rust associated type declaration name at byte {declaration} must not enter the reference frontier: {offsets:?}"
            );
        }

        for reference in [trait_use, impl_use, impl_value] {
            assert!(
                offsets.contains(&reference),
                "neighboring Rust associated type reference at byte {reference} must remain in the frontier: {offsets:?}"
            );
        }
    }
}
