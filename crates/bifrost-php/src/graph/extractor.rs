use crate::aliases::{
    PhpCallableCandidates, PhpFileContext, PhpFileContextIndex, php_use_aliases_from_node,
    resolve_php_constant, resolve_php_function, resolve_php_type, resolve_php_type_arms,
};
use crate::graph::PhpGraphSource;
use crate::graph::hits::{push_hit, push_hit_range, push_import_hit, push_self_receiver_hit_range};
use crate::graph::resolver::{
    PhpHierarchyIndex, TargetKind, TargetSpec, enclosing_owner_fq_name_at,
    is_bare_constant_reference, is_function_call_name, is_object_creation_type_name, node_text,
    qualified_candidate_text, receiver_type_matches, static_receiver_matches,
    static_scope_member_matches,
};
use crate::graph::syntax::{
    assignment_parts, assignment_value_type_fq_name, captured_local_scope_bindings,
    declared_instance_callable, declared_instance_field, direct_receiver_union_member,
    instance_receiver_type_fq_name, is_local_scope, is_relative_scope_keyword,
    literal_member_identifier, seed_assignment_binding, seed_parameter_types, static_member_parts,
    static_property_identifier, static_scope_type_fq_name,
};
use crate::graph_support::PhpSource;
use brokk_bifrost_core::analyzer::ProjectFile;
use brokk_bifrost_core::analyzer::tree_walk::subtree_contains;
use brokk_bifrost_core::analyzer::usages::local_inference::LocalInferenceEngine;
use brokk_bifrost_core::analyzer::usages::model::UsageHit;
use brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure;
use brokk_bifrost_core::analyzer::usages::parsed_tree::{
    ParseSpec, UsageCandidateParse, parse_usage_candidate,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use std::collections::BTreeSet;
use tree_sitter::Node;

/// Why [`scan_file`] could not scan a candidate file.
pub enum PhpScanStop {
    Omitted(SourceAcquisitionFailure),
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
pub fn scan_file(
    php: &dyn PhpSource,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    spec: &TargetSpec,
    hierarchy: &PhpHierarchyIndex,
    hits: &mut BTreeSet<UsageHit>,
    cancellation: &CancellationToken,
) -> Result<(), PhpScanStop> {
    let source = php
        .project()
        .read_source(file)
        .map_err(|error| format!("project source read failed: {error}"));
    if source.as_ref().is_ok_and(String::is_empty) && !cancellation.is_cancelled() {
        return Ok(());
    }

    let language = tree_sitter_php::LANGUAGE_PHP.into();
    let parsed = match parse_usage_candidate(
        analyzer.index,
        file,
        source.map(std::borrow::Cow::Owned),
        "php:whole",
        ParseSpec::whole(&language),
        cancellation,
    ) {
        UsageCandidateParse::Parsed(parsed) => parsed,
        UsageCandidateParse::Omitted(failure) => return Err(PhpScanStop::Omitted(failure)),
        UsageCandidateParse::Cancelled => return Err(PhpScanStop::Cancelled),
    };
    let source = parsed.source();
    let tree = parsed.tree();

    if matches!(spec.kind, TargetKind::Method | TargetKind::Field)
        && !contains_member_reference_candidate(tree.root_node(), source, spec)
    {
        return Ok(());
    }

    let Some(contexts) =
        PhpFileContextIndex::from_tree(tree.root_node(), source, || !cancellation.is_cancelled())
    else {
        return Err(if cancellation.is_cancelled() {
            PhpScanStop::Cancelled
        } else {
            PhpScanStop::Omitted(SourceAcquisitionFailure {
                file: file.clone(),
                detail: "PHP file context unavailable".into(),
            })
        });
    };

    let line_starts = parsed.line_starts();
    if matches!(
        spec.kind,
        TargetKind::Constructor | TargetKind::Method | TargetKind::Field
    ) {
        scan_member_patterns(
            php,
            tree.root_node(),
            analyzer,
            file,
            source,
            line_starts,
            &contexts,
            hierarchy,
            spec,
            hits,
        );
    }
    if !matches!(spec.kind, TargetKind::Method | TargetKind::Field) {
        scan_node(
            php,
            tree.root_node(),
            analyzer,
            file,
            source,
            line_starts,
            &contexts,
            spec,
            hits,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_node(
    php: &dyn PhpSource,
    node: Node<'_>,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    spec: &TargetSpec,
    hits: &mut BTreeSet<UsageHit>,
) {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if node.kind() == "namespace_use_declaration" {
            record_namespace_use_import_hit(node, analyzer, file, source, line_starts, spec, hits);
            continue;
        }
        if node.kind() == "comment" {
            continue;
        }

        if matches!(
            node.kind(),
            "namespace_name" | "qualified_name" | "relative_scope"
        ) {
            handle_candidate(
                php,
                node,
                analyzer,
                file,
                source,
                line_starts,
                contexts,
                spec,
                hits,
            );
            continue;
        }

        if matches!(node.kind(), "name" | "variable_name") {
            handle_candidate(
                php,
                node,
                analyzer,
                file,
                source,
                line_starts,
                contexts,
                spec,
                hits,
            );
        }

        for i in (0..node.named_child_count()).rev() {
            stack.push(node.named_child(i).expect("valid named child"));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_namespace_use_import_hit(
    node: Node<'_>,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    spec: &TargetSpec,
    hits: &mut BTreeSet<UsageHit>,
) {
    if !matches!(spec.kind, TargetKind::Type) {
        return;
    }
    let Some(aliases) = php_use_aliases_from_node(node, source, &mut || true) else {
        return;
    };
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.kind() == "namespace_use_clause" {
            let Some(binding) = namespace_use_binding_node(current) else {
                continue;
            };
            let local = node_text(binding, source);
            if aliases
                .type_aliases
                .get(local)
                .is_some_and(|fq| fq == &spec.target_fq_name)
            {
                push_import_hit(binding, analyzer, file, source, line_starts, spec, hits);
            }
            continue;
        }
        for index in (0..current.named_child_count()).rev() {
            if let Some(child) = current.named_child(index) {
                stack.push(child);
            }
        }
    }
}

fn namespace_use_binding_node(clause: Node<'_>) -> Option<Node<'_>> {
    if let Some(alias) = clause.child_by_field_name("alias") {
        return Some(alias);
    }
    let mut stack = vec![clause];
    let mut last_name = None;
    while let Some(current) = stack.pop() {
        if current.kind() == "name" {
            last_name = Some(current);
            continue;
        }
        for index in (0..current.named_child_count()).rev() {
            if let Some(child) = current.named_child(index) {
                stack.push(child);
            }
        }
    }
    last_name
}

#[allow(clippy::too_many_arguments)]
fn handle_candidate(
    php: &dyn PhpSource,
    node: Node<'_>,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    spec: &TargetSpec,
    hits: &mut BTreeSet<UsageHit>,
) {
    let ctx = contexts.context_at(node.start_byte());
    match spec.kind {
        TargetKind::Type => {
            if candidate_resolves_to_type(
                php,
                analyzer,
                file,
                node,
                source,
                line_starts,
                contexts,
                &spec.target_fq_name,
            ) {
                push_hit(node, analyzer, file, source, line_starts, spec, hits);
            }
        }
        TargetKind::Constructor => {
            if is_constructor_reference(node, source, contexts, spec) {
                push_hit(node, analyzer, file, source, line_starts, spec, hits);
            }
        }
        TargetKind::Method | TargetKind::Field => {}
        TargetKind::Constant => {
            if node.kind() != "namespace_name"
                && is_constant_reference(node, analyzer, source, ctx, spec)
            {
                push_hit(node, analyzer, file, source, line_starts, spec, hits);
            }
        }
        TargetKind::Function => {
            if node.kind() != "namespace_name"
                && is_function_reference(node, analyzer, source, ctx, spec)
            {
                push_hit(node, analyzer, file, source, line_starts, spec, hits);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn candidate_resolves_to_type(
    php: &dyn PhpSource,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    node: Node<'_>,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    target_fq_name: &str,
) -> bool {
    let ctx = contexts.context_at(node.start_byte());
    if !is_reference_context(node) {
        return false;
    }
    let raw = qualified_candidate_text(node, source);
    let relative = is_relative_scope_keyword(&raw);
    if relative && node_is_within_trait(node) {
        // Trait-relative scopes resolve in each consuming class. The trait
        // declaration itself is never the type denoted by these keywords.
        return false;
    }
    let enclosing_owner = relative
        .then(|| {
            enclosing_owner_fq_name_at(
                analyzer,
                file,
                node.start_byte(),
                node.end_byte(),
                line_starts,
            )
        })
        .flatten();
    // PHP class names are ASCII case-insensitive: `new service()` constructs
    // `Service`.
    static_scope_type_fq_name(php, analyzer, &raw, ctx, enclosing_owner.as_deref())
        .is_some_and(|fq| fq.eq_ignore_ascii_case(target_fq_name))
}

fn node_is_within_trait(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if parent.kind() == "trait_declaration" {
            return true;
        }
        if matches!(
            parent.kind(),
            "class_declaration" | "interface_declaration" | "enum_declaration"
        ) {
            return false;
        }
        node = parent;
    }
    false
}

fn is_constructor_reference(
    node: Node<'_>,
    source: &str,
    contexts: &PhpFileContextIndex,
    spec: &TargetSpec,
) -> bool {
    let ctx = contexts.context_at(node.start_byte());
    let Some(owner) = spec.owner_fq_name.as_deref() else {
        return false;
    };
    if !is_reference_context(node) {
        return false;
    }
    if !is_object_creation_type_name(node) {
        return false;
    }
    let raw = qualified_candidate_text(node, source);
    resolve_php_type(&raw, ctx).is_some_and(|fq| fq.eq_ignore_ascii_case(owner))
}

fn is_constant_reference(
    node: Node<'_>,
    analyzer: PhpGraphSource<'_>,
    source: &str,
    ctx: &PhpFileContext,
    spec: &TargetSpec,
) -> bool {
    if !is_reference_context(node) || !is_bare_constant_reference(node) {
        return false;
    }
    let raw = qualified_candidate_text(node, source);
    resolve_php_constant(&raw, ctx)
        .is_some_and(|candidates| bound_callable(&candidates, analyzer) == spec.target_fq_name)
}

fn is_function_reference(
    node: Node<'_>,
    analyzer: PhpGraphSource<'_>,
    source: &str,
    ctx: &PhpFileContext,
    spec: &TargetSpec,
) -> bool {
    if !is_reference_context(node) {
        return false;
    }
    let raw = qualified_candidate_text(node, source);
    if !is_function_call_name(node) {
        return false;
    }
    resolve_php_function(&raw, ctx)
        .is_some_and(|candidates| bound_callable(&candidates, analyzer) == spec.target_fq_name)
}

/// The one name a PHP function or constant reference binds to: the shadowing
/// namespace candidate when the workspace declares it, otherwise the global
/// fallback (#1866). Resolving the pair to a single answer here is what keeps
/// the shadowed global declaration from also claiming the site.
fn bound_callable<'a>(
    candidates: &'a PhpCallableCandidates,
    analyzer: PhpGraphSource<'_>,
) -> &'a str {
    candidates.first_indexed(|candidate| analyzer.index.definitions(candidate).next().is_some())
}

fn is_reference_context(node: Node<'_>) -> bool {
    let mut parent = node.parent();
    while let Some(current) = parent {
        if matches!(
            current.kind(),
            "namespace_use_declaration"
                | "comment"
                | "string"
                | "encapsed_string"
                | "string_value"
                | "heredoc"
                | "nowdoc"
                // A `name` inside a `variable_name` is part of the variable:
                // `$self` is a value binding named "self", never the `self`
                // class-scope keyword a type reference spells (#3390).
                | "variable_name"
        ) {
            return false;
        }
        parent = current.parent();
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn scan_member_patterns(
    php: &dyn PhpSource,
    root: Node<'_>,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    hierarchy: &PhpHierarchyIndex,
    spec: &TargetSpec,
    hits: &mut BTreeSet<UsageHit>,
) {
    if !matches!(
        spec.kind,
        TargetKind::Constructor | TargetKind::Method | TargetKind::Field
    ) {
        return;
    }
    let Some(owner) = spec.owner_fq_name.as_deref() else {
        return;
    };
    scan_member_tree(
        root,
        analyzer,
        file,
        source,
        line_starts,
        contexts,
        hierarchy,
        owner,
        spec,
        php,
        hits,
    );
}

#[allow(clippy::too_many_arguments)]
fn scan_member_tree<'tree>(
    node: Node<'tree>,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    hierarchy: &PhpHierarchyIndex,
    owner: &str,
    spec: &TargetSpec,
    php: &dyn PhpSource,
    hits: &mut BTreeSet<UsageHit>,
) {
    let mut scopes = vec![(node, LocalInferenceEngine::default())];
    while let Some((scope_root, mut engine)) = scopes.pop() {
        scan_member_scope(
            scope_root,
            analyzer,
            file,
            source,
            line_starts,
            contexts,
            hierarchy,
            owner,
            spec,
            php,
            &mut engine,
            &mut scopes,
            hits,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_member_scope<'tree>(
    root: Node<'tree>,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    hierarchy: &PhpHierarchyIndex,
    owner: &str,
    spec: &TargetSpec,
    php: &dyn PhpSource,
    engine: &mut LocalInferenceEngine<String>,
    scopes: &mut Vec<(Node<'tree>, LocalInferenceEngine<String>)>,
    hits: &mut BTreeSet<UsageHit>,
) {
    enum Visit<'tree> {
        Node(Node<'tree>),
        ApplyAssignment(Node<'tree>),
    }

    let mut stack = vec![Visit::Node(root)];
    while let Some(visit) = stack.pop() {
        let node = match visit {
            Visit::Node(node) => node,
            Visit::ApplyAssignment(node) => {
                apply_receiver_assignment(
                    node,
                    php,
                    analyzer,
                    file,
                    source,
                    line_starts,
                    contexts,
                    engine,
                );
                continue;
            }
        };
        if node != root && is_local_scope(node) {
            let mut scoped = captured_local_scope_bindings(node, source, engine);
            seed_parameter_receivers(
                node,
                php,
                analyzer,
                file,
                source,
                line_starts,
                contexts,
                &mut scoped,
            );
            scopes.push((node, scoped));
            continue;
        }
        record_member_hit(
            node,
            analyzer,
            file,
            source,
            line_starts,
            contexts,
            hierarchy,
            owner,
            spec,
            php,
            engine,
            hits,
        );
        if assignment_parts(node).is_some() {
            stack.push(Visit::ApplyAssignment(node));
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        stack.extend(children.into_iter().rev().map(Visit::Node));
    }
}

fn contains_member_reference_candidate(root: Node<'_>, source: &str, spec: &TargetSpec) -> bool {
    subtree_contains(root, |node| match node.kind() {
        "member_access_expression"
        | "nullsafe_member_access_expression"
        | "member_call_expression"
        | "nullsafe_member_call_expression" => spec.matches_member_name(
            node.child_by_field_name("name")
                .and_then(|member| literal_member_identifier(member, source)),
        ),
        "class_constant_access_expression"
        | "scoped_call_expression"
        | "scoped_property_access_expression" => {
            static_member_parts(node).is_some_and(|(_, member)| {
                spec.matches_member_name(static_member_identifier(node, member, source))
            })
        }
        _ => false,
    })
}

#[allow(clippy::too_many_arguments)]
fn seed_parameter_receivers(
    node: Node<'_>,
    php: &dyn PhpSource,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    engine: &mut LocalInferenceEngine<String>,
) {
    let ctx = contexts.context_at(node.start_byte());
    seed_parameter_types(node, source, engine, |_name, raw| {
        if is_relative_scope_keyword(raw) {
            let owner = enclosing_owner_fq_name_at(
                analyzer,
                file,
                node.start_byte(),
                node.end_byte(),
                line_starts,
            );
            static_scope_type_fq_name(php, analyzer, raw, ctx, owner.as_deref())
                .into_iter()
                .collect()
        } else {
            resolve_php_type_arms(raw, ctx)
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn apply_receiver_assignment(
    node: Node<'_>,
    php: &dyn PhpSource,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    engine: &mut LocalInferenceEngine<String>,
) {
    seed_assignment_binding(node, source, engine, |right, bindings| {
        let ctx = contexts.context_at(right.start_byte());
        assignment_value_type_fq_name(php, analyzer, right, source, ctx, bindings, |start, end| {
            enclosing_owner_fq_name_at(analyzer, file, start, end, line_starts)
        })
    });
}

#[allow(clippy::too_many_arguments)]
fn record_member_hit(
    node: Node<'_>,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    hierarchy: &PhpHierarchyIndex,
    owner: &str,
    spec: &TargetSpec,
    php: &dyn PhpSource,
    engine: &LocalInferenceEngine<String>,
    hits: &mut BTreeSet<UsageHit>,
) {
    let ctx = contexts.context_at(node.start_byte());
    match node.kind() {
        "member_access_expression"
        | "nullsafe_member_access_expression"
        | "member_call_expression"
        | "nullsafe_member_call_expression" => {
            let (Some(receiver_node), Some(member_node)) = (
                node.child_by_field_name("object"),
                node.child_by_field_name("name"),
            ) else {
                return;
            };
            if !spec.matches_member_name(literal_member_identifier(member_node, source)) {
                return;
            }
            if receiver_expression_type(
                receiver_node,
                php,
                analyzer,
                file,
                source,
                line_starts,
                contexts,
                engine,
            )
            .is_some_and(|fq| receiver_type_matches(php, &fq, owner, hierarchy))
                || direct_receiver_union_resolves_to_target(
                    receiver_node,
                    php,
                    analyzer,
                    source,
                    engine,
                    spec,
                )
            {
                // `$this->m()` is a same-owner instance call on the current
                // object; a call through another object of the same type is not.
                let same_owner = node_text(receiver_node, source) == "$this";
                push_member_hit(
                    member_node,
                    analyzer,
                    file,
                    source,
                    line_starts,
                    spec,
                    hits,
                    same_owner,
                );
            }
        }
        "class_constant_access_expression"
        | "scoped_call_expression"
        | "scoped_property_access_expression" => {
            let Some((receiver_node, member_node)) = static_member_parts(node) else {
                return;
            };
            if !spec.matches_member_name(static_member_identifier(node, member_node, source)) {
                return;
            }
            let receiver_text = node_text(receiver_node, source);
            let reaches_target = if matches!(
                receiver_node.kind(),
                "name" | "qualified_name" | "relative_scope"
            ) {
                static_receiver_matches(
                    php,
                    analyzer,
                    file,
                    member_node.start_byte(),
                    member_node.end_byte(),
                    line_starts,
                    receiver_text,
                    spec,
                    ctx,
                    hierarchy,
                )
            } else {
                // `$obj::m()`, `$obj::$count` and `$obj::C` reach the class of
                // the object the scope expression evaluates to.
                receiver_expression_type(
                    receiver_node,
                    php,
                    analyzer,
                    file,
                    source,
                    line_starts,
                    contexts,
                    engine,
                )
                .is_some_and(|scope| {
                    static_scope_member_matches(php, analyzer, &scope, spec, hierarchy)
                })
            };
            if !reaches_target {
                return;
            }
            // `self::m()` / `static::m()` are same-owner own-type static calls;
            // `parent::m()` and an explicit class name are external.
            let same_owner = receiver_text.eq_ignore_ascii_case("self")
                || receiver_text.eq_ignore_ascii_case("static");
            push_member_hit(
                member_node,
                analyzer,
                file,
                source,
                line_starts,
                spec,
                hits,
                same_owner,
            );
        }
        _ => {}
    }
}

pub(crate) fn static_member_identifier<'a>(
    parent: Node<'_>,
    member: Node<'_>,
    source: &'a str,
) -> Option<&'a str> {
    if parent.kind() == "scoped_property_access_expression" {
        static_property_identifier(member, source)
    } else {
        literal_member_identifier(member, source)
    }
}

#[allow(clippy::too_many_arguments)]
fn receiver_expression_type(
    node: Node<'_>,
    php: &dyn PhpSource,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    contexts: &PhpFileContextIndex,
    engine: &LocalInferenceEngine<String>,
) -> Option<String> {
    let ctx = contexts.context_at(node.start_byte());
    instance_receiver_type_fq_name(php, analyzer, node, source, ctx, engine, |start, end| {
        enclosing_owner_fq_name_at(analyzer, file, start, end, line_starts)
    })
}

fn direct_receiver_union_resolves_to_target(
    receiver: Node<'_>,
    php: &dyn PhpSource,
    analyzer: PhpGraphSource<'_>,
    source: &str,
    bindings: &LocalInferenceEngine<String>,
    spec: &TargetSpec,
) -> bool {
    direct_receiver_union_member(receiver, source, bindings, |owner| match spec.kind {
        TargetKind::Method => declared_instance_callable(php, analyzer, owner, &spec.member_name),
        TargetKind::Field => declared_instance_field(php, analyzer, owner, &spec.member_name),
        _ => None,
    })
    .is_some_and(|candidate| candidate.fq_name() == spec.target_fq_name)
}

#[allow(clippy::too_many_arguments)]
fn push_member_hit(
    node: Node<'_>,
    analyzer: PhpGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    spec: &TargetSpec,
    hits: &mut BTreeSet<UsageHit>,
    same_owner: bool,
) {
    // PHP writes the sigil at a static property usage (`self::$sent`) and not at
    // an instance one (`$this->last`), so the member token's own extent is the
    // usage range in both shapes. Intelephense and phpactor report it that way,
    // and php_declaration_name_range already restores it on the declaration
    // side; skipping the `$` here left static usages one column short.
    let start = node.start_byte();
    if same_owner {
        push_self_receiver_hit_range(
            start,
            node.end_byte(),
            analyzer,
            file,
            source,
            line_starts,
            spec,
            hits,
        );
    } else {
        push_hit_range(
            start,
            node.end_byte(),
            analyzer,
            file,
            source,
            line_starts,
            spec,
            hits,
        );
    }
}
