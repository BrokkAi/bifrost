use crate::graph::CSharpGraphSource;
use crate::graph::hits::{push_hit, push_self_receiver_hit, push_unproven_hit};
use crate::graph::membership_scope::{DoubtMemo, MembershipScopedSource, Obligation, SiteMark};
use crate::graph::resolver::method_generic_arity_for_unit;
use crate::graph::resolver::{
    CSharpBuiltinValueArguments, CSharpCallArgumentOwners, CSharpInitializerOwnerLookups,
    TargetKind, TargetSpec, UnqualifiedMethodGroupResolution,
    applicable_member_candidates_for_owner, argument_count, binding_scope_node,
    callable_arity_for_unit, callable_parameter_type_fq_name, class_unit_for_fq_name,
    collection_target_element_type_node, csharp_invocation_member, enclosing_declared_type,
    extension_visibility_site_key, filter_call_argument_method_candidates, first_type_child,
    is_type_reference_node, member_declared_collection_element_type_fq_name,
    member_name_is_locally_bound, nearest_member_candidates_for_owner, node_text,
    normalize_type_text, object_initializer_for_label, object_initializer_owners,
    receiver_targets_owner, reference_type_text, resolve_arity_free_type_fq_name_at,
    resolve_call_argument_owners, resolve_type_fq_name_at,
    resolve_unqualified_method_group_for_owner, resolves_to_target, resolves_to_target_at,
    same_node, seed_visible_bindings_at, type_identity_matches,
    unqualified_member_has_local_binding, unqualified_member_has_structured_shadow,
    unqualified_member_resolves_to_owner, usage_attribute_type_candidates,
    usage_extension_unknown_competitor, usage_member_declared_type_fq_name,
    usage_relational_generic_call_has_type_argument, usage_static_import_has_competitor,
    usage_unqualified_value_member_shadows_type, usage_visible_extension_competitor,
    usage_visible_extension_method_candidates,
};
use crate::graph_support::CSharpSource;
use crate::syntax::{
    CSharpNamedArgumentLabel, csharp_attribute_terminal_name,
    csharp_cast_relational_generic_call_for_name, csharp_conditional_member_access,
    csharp_constant_pattern_type_candidate, csharp_implicit_accessor_value,
    csharp_local_binder_name, csharp_member_access_receiver, csharp_member_access_type_receiver,
    csharp_member_name, csharp_named_argument_label, csharp_nameof_type_candidates,
    csharp_relational_generic_call, csharp_relational_generic_call_for_argument,
    csharp_transparent_expression_parent, csharp_type_leftmost_identifier,
    csharp_type_reference_root, csharp_type_terminal_identifier,
    csharp_unqualified_invocation_for_name,
};
use brokk_bifrost_core::analyzer::common::is_unparseable_source;
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::usages::accumulator::UsageAccumulator;
use brokk_bifrost_core::analyzer::usages::inverted_edges::ClassRangeIndex;
use brokk_bifrost_core::analyzer::usages::local_inference::SymbolResolution;
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::outcome::SourceAcquisitionFailure;
use brokk_bifrost_core::analyzer::usages::parsed_tree::{
    ParsedTreeHandle, UsageCandidateParse, parse_usage_candidate,
};
use brokk_bifrost_core::analyzer::{CodeUnit, CodeUnitIndex, ProjectFile};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::HashMap;
use std::cell::RefCell;
use std::sync::Arc;
use tree_sitter::Node;

/// Query-owned conservative extension inventory. It deliberately includes
/// declarations outside the current file's compilation, so a cache hit never
/// assumes visibility proved for a different file.
type ExtensionInventoryKey = (String, Option<usize>, Option<usize>);

#[derive(Default)]
pub struct ExtensionInventory {
    by_name_arity: RefCell<HashMap<ExtensionInventoryKey, Vec<CodeUnit>>>,
}

pub struct BatchScanState<'a> {
    pub spec: &'a TargetSpec,
    pub usages: &'a mut UsageAccumulator,
}

pub struct PreparedCSharpFile {
    parsed: Arc<dyn ParsedTreeHandle>,
    class_ranges: ClassRangeIndex,
    using_aliases: Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>>,
}

pub enum PrepareCSharpFile {
    Prepared(PreparedCSharpFile),
    Empty,
    Omitted(SourceAcquisitionFailure),
    Cancelled,
}

pub fn prepare_file(
    csharp: &dyn CSharpSource,
    index: &dyn CodeUnitIndex,
    file: &ProjectFile,
    source: Result<String, String>,
    cancellation: &CancellationToken,
) -> PrepareCSharpFile {
    if cancellation.is_cancelled() {
        return PrepareCSharpFile::Cancelled;
    }
    if let Ok(source) = &source {
        if source.is_empty() {
            return PrepareCSharpFile::Empty;
        }
        if is_unparseable_source(source) {
            // The safety limit is configurable, so the refusal is operational.
            return PrepareCSharpFile::Omitted(SourceAcquisitionFailure::operational(
                file.clone(),
                "source is not safe to parse",
            ));
        }
    }
    let language = tree_sitter_c_sharp::LANGUAGE.into();
    let parsed = match parse_usage_candidate(
        index,
        file,
        source.map(std::borrow::Cow::Owned),
        "csharp:scan",
        crate::preprocessor::csharp_parse_spec(&language),
        cancellation,
    ) {
        UsageCandidateParse::Parsed(parsed) => parsed,
        UsageCandidateParse::Omitted(failure) => return PrepareCSharpFile::Omitted(failure),
        UsageCandidateParse::Cancelled => return PrepareCSharpFile::Cancelled,
    };
    let class_ranges = ClassRangeIndex::build(csharp, file);
    let using_aliases = csharp.using_aliases_of(file);
    PrepareCSharpFile::Prepared(PreparedCSharpFile {
        parsed,
        class_ranges,
        using_aliases,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn scan_prepared_file(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &CSharpGraphSource<'_>,
    file: &ProjectFile,
    prepared: &PreparedCSharpFile,
    spec: &TargetSpec,
    usages: &mut UsageAccumulator,
    extensions: &ExtensionInventory,
) {
    if usages.limit_reached() {
        return;
    }

    // Every lookup this file's scan makes is held to the file's compilation
    // membership.
    let membership = MembershipScopedSource::new(csharp, file);
    let mut ctx = ScanCtx::new(
        &membership,
        &membership,
        graph,
        file,
        prepared,
        spec,
        usages,
        extensions,
    );
    scan_nodes(
        prepared.parsed.tree().root_node(),
        token,
        std::slice::from_mut(&mut ctx),
    );
}

pub fn scan_prepared_file_batch<'a>(
    csharp: &'a dyn CSharpSource,
    token: QueryToken<'_>,
    graph: &'a CSharpGraphSource<'a>,
    file: &'a ProjectFile,
    prepared: &'a PreparedCSharpFile,
    scans: &'a mut [BatchScanState<'a>],
    extensions: &'a ExtensionInventory,
) {
    let membership = MembershipScopedSource::new(csharp, file);
    let mut contexts: Vec<_> = scans
        .iter_mut()
        .map(|scan| {
            ScanCtx::new(
                &membership,
                &membership,
                graph,
                file,
                prepared,
                scan.spec,
                &mut *scan.usages,
                extensions,
            )
        })
        .collect();
    scan_nodes(prepared.parsed.tree().root_node(), token, &mut contexts);
}

/// A receiver type, explicit generic arity and call arity.
type NearestMemberTargetKey = (String, Option<usize>, Option<usize>);

pub(super) struct ScanCtx<'a> {
    pub(super) csharp: &'a dyn CSharpSource,
    /// The same source as `csharp`, for its doubt accounting.
    pub(super) membership: &'a MembershipScopedSource<'a>,
    /// Doubt admitted before the node now being scanned: a hit whose
    /// derivation admitted more is not proven.
    pub(super) site_mark: SiteMark,
    pub(super) graph: &'a CSharpGraphSource<'a>,
    pub(super) file: &'a ProjectFile,
    pub(super) source: &'a str,
    pub(super) line_starts: &'a [usize],
    pub(super) spec: &'a TargetSpec,
    pub(super) usages: &'a mut UsageAccumulator,
    pub(super) enclosing_cache: HashMap<(usize, usize), Option<CodeUnit>>,
    nearest_member_target_cache: DoubtMemo<NearestMemberTargetKey, TargetMemberResolution>,
    /// The type each call-argument target parameter declares, by callee and
    /// parameter index, with whether deriving it admitted doubt. A derivation
    /// parses the callee's file, so a scan with many sites that pass the same
    /// callee a target-typed `new()` reads that file once.
    callable_parameter_type_cache: DoubtMemo<(CodeUnit, usize), Option<String>>,
    extension_target_cache: DoubtMemo<ExtensionTargetCacheKey, ExtensionTargetResolution>,
    extensions: &'a ExtensionInventory,
    owner_competitor_cache: DoubtMemo<(String, Option<usize>, Option<usize>), bool>,
    static_competitor_cache: DoubtMemo<(usize, usize, Option<usize>, Option<usize>), bool>,
    pub(super) class_ranges: ClassRangeIndex,
    using_aliases: &'a HashMap<String, String>,
    /// Whether this file's compilation sees the target's identity, read once.
    pub(super) target_visibility: Option<Option<crate::graph_support::CSharpCompilationVisibility>>,
}

impl<'a> ScanCtx<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        csharp: &'a dyn CSharpSource,
        membership: &'a MembershipScopedSource<'a>,
        graph: &'a CSharpGraphSource<'a>,
        file: &'a ProjectFile,
        prepared: &'a PreparedCSharpFile,
        spec: &'a TargetSpec,
        usages: &'a mut UsageAccumulator,
        extensions: &'a ExtensionInventory,
    ) -> Self {
        Self {
            csharp,
            membership,
            site_mark: SiteMark::default(),
            graph,
            file,
            source: prepared.parsed.source(),
            line_starts: prepared.parsed.line_starts(),
            spec,
            usages,
            enclosing_cache: HashMap::default(),
            nearest_member_target_cache: DoubtMemo::default(),
            callable_parameter_type_cache: DoubtMemo::default(),
            extension_target_cache: DoubtMemo::default(),
            extensions,
            owner_competitor_cache: DoubtMemo::default(),
            static_competitor_cache: DoubtMemo::default(),
            target_visibility: None,
            class_ranges: prepared.class_ranges.clone(),
            using_aliases: &prepared.using_aliases,
        }
    }
}

type ExtensionTargetCacheKey = (
    Vec<String>,
    usize,
    Option<usize>,
    usize,
    usize,
    CSharpBuiltinValueArguments,
);

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetMemberResolution {
    MatchesTarget,
    MatchesEnclosingTarget,
    KnownOther,
    NotFound,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtensionTargetResolution {
    MatchesTarget,
    AmbiguousTarget,
    KnownOther,
    NotFound,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeCandidateRole {
    Ordinary,
    Nameof,
    Pattern,
    Receiver,
}

fn scan_nodes<'tree>(root: Node<'tree>, token: QueryToken<'_>, contexts: &mut [ScanCtx<'_>]) {
    let mut contexts_by_name: HashMap<String, Vec<usize>> = HashMap::default();
    let mut alias_fallback_contexts = Vec::new();
    if contexts.len() > 1 {
        for (index, ctx) in contexts.iter().enumerate() {
            contexts_by_name
                .entry(ctx.spec.member_name.clone())
                .or_default()
                .push(index);
            if matches!(ctx.spec.kind, TargetKind::Type | TargetKind::Constructor) {
                alias_fallback_contexts.push(index);
            }
        }
    }
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        let context_indexes = if contexts.len() == 1 {
            vec![0]
        } else {
            batch_context_indexes_for_node(
                node,
                contexts[0].source,
                contexts[0].using_aliases,
                &contexts_by_name,
                &alias_fallback_contexts,
            )
        };
        for context_index in context_indexes {
            let ctx = &mut contexts[context_index];
            if ctx.usages.limit_reached() {
                continue;
            }
            ctx.site_mark = ctx.membership.site();
            match ctx.spec.kind {
                TargetKind::Type => scan_type_reference(node, token, ctx),
                TargetKind::Constructor => scan_constructor_reference(node, token, ctx),
                TargetKind::Method | TargetKind::Field => {
                    scan_member_reference(node, token, ctx);
                    scan_unqualified_member_reference(node, token, ctx);
                }
            }
        }
        if contexts.iter().all(|ctx| ctx.usages.limit_reached()) {
            return;
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.named_children(&mut cursor).collect();
        pending.extend(children.into_iter().rev());
    }
}

fn batch_context_indexes_for_node(
    node: Node<'_>,
    source: &str,
    using_aliases: &HashMap<String, String>,
    contexts_by_name: &HashMap<String, Vec<usize>>,
    alias_fallback_contexts: &[usize],
) -> Vec<usize> {
    let mut names = Vec::new();

    if node.kind() == "identifier" {
        let name = node_text(node, source).to_string();
        if !name.is_empty() {
            names.push(name);
        }
    }
    match node.kind() {
        "member_access_expression" => {
            if let Some(name) = member_access_name(node).and_then(csharp_member_name) {
                let name = node_text(name.identifier, source).to_string();
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        "conditional_access_expression" => {
            if let Some(access) = csharp_conditional_member_access(node)
                && let Some(name) = csharp_member_name(access.name)
            {
                let name = node_text(name.identifier, source).to_string();
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        "object_creation_expression" => {
            if let Some(type_node) = node
                .child_by_field_name("type")
                .or_else(|| first_type_child(node))
            {
                push_batch_type_candidate_name(&mut names, type_node, source);
            }
        }
        "attribute" => {
            if let Some(name) = node.child_by_field_name("name")
                && let Some(raw) = csharp_attribute_terminal_name(name, source)
            {
                let terminal = raw.strip_prefix('@').unwrap_or(raw);
                let exact = terminal.to_string();
                if !names.contains(&exact) {
                    names.push(exact);
                }
                let shorthand = format!("{terminal}Attribute");
                if !names.contains(&shorthand) {
                    names.push(shorthand);
                }
            }
        }
        _ => {}
    }
    if let Some(candidate) = csharp_constant_pattern_type_candidate(node) {
        push_batch_type_candidate_name(&mut names, candidate, source);
    }
    if let Some(receiver) = csharp_member_access_type_receiver(node) {
        push_batch_type_candidate_name(&mut names, receiver, source);
    }
    if let Some((operand, qualified_owner)) = csharp_nameof_type_candidates(node, source) {
        push_batch_type_candidate_name(&mut names, operand, source);
        if let Some(owner) = qualified_owner {
            push_batch_type_candidate_name(&mut names, owner, source);
        }
    }
    if let Some(type_root) = csharp_type_reference_root(node)
        && same_node(type_root, node)
        && !is_declaration_name(type_root)
    {
        push_batch_type_candidate_name(&mut names, type_root, source);
    }

    let alias_seen = names.iter().any(|name| using_aliases.contains_key(name));
    let mut indexes = Vec::new();
    for name in names {
        if let Some(matching) = contexts_by_name.get(&name) {
            for index in matching {
                if !indexes.contains(index) {
                    indexes.push(*index);
                }
            }
        }
    }
    if alias_seen {
        for index in alias_fallback_contexts {
            if !indexes.contains(index) {
                indexes.push(*index);
            }
        }
    }
    indexes
}

fn push_batch_type_candidate_name(names: &mut Vec<String>, candidate: Node<'_>, source: &str) {
    let Some(terminal) = csharp_type_terminal_identifier(candidate) else {
        return;
    };
    let name = normalize_type_text(node_text(terminal, source));
    if !name.is_empty() && !names.contains(&name) {
        names.push(name);
    }
}

fn scan_type_reference(node: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    if node.kind() == "attribute" {
        scan_attribute_reference(node, token, ctx);
        return;
    }
    if let Some(candidate) = csharp_constant_pattern_type_candidate(node) {
        scan_structured_type_candidate(candidate, token, TypeCandidateRole::Pattern, true, ctx);
    }
    if let Some(receiver) = csharp_member_access_type_receiver(node) {
        scan_structured_type_candidate(receiver, token, TypeCandidateRole::Receiver, true, ctx);
    }
    if let Some((operand, qualified_owner)) = csharp_nameof_type_candidates(node, ctx.source)
        && !scan_structured_type_candidate(operand, token, TypeCandidateRole::Nameof, false, ctx)
        && let Some(owner) = qualified_owner
    {
        scan_structured_type_candidate(owner, token, TypeCandidateRole::Nameof, false, ctx);
    }
    let Some(root) = csharp_type_reference_root(node) else {
        return;
    };
    if !same_node(root, node) || is_declaration_name(root) {
        return;
    }
    scan_structured_type_candidate(root, token, TypeCandidateRole::Ordinary, true, ctx);
}

fn scan_structured_type_candidate(
    candidate: Node<'_>,
    token: QueryToken<'_>,
    role: TypeCandidateRole,
    filter_by_target_name: bool,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let Some(terminal) = csharp_type_terminal_identifier(candidate) else {
        return false;
    };
    let raw_name = normalize_type_text(node_text(terminal, ctx.source));
    if filter_by_target_name
        && raw_name != ctx.spec.member_name
        && !ctx.using_aliases.contains_key(&raw_name)
    {
        return false;
    }

    if role != TypeCandidateRole::Ordinary {
        let Some(leftmost) = csharp_type_leftmost_identifier(candidate) else {
            return false;
        };
        let left_name = normalize_type_text(node_text(leftmost, ctx.source));
        let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
        seed_visible_bindings_at(
            binding_scope_node(candidate),
            candidate,
            ctx.csharp,
            token,
            ctx.file,
            ctx.source,
            &mut bindings,
        );
        if member_name_is_locally_bound(&left_name, &bindings)
            || unqualified_member_has_structured_shadow(leftmost, ctx.source)
            || usage_unqualified_value_member_shadows_type(
                leftmost, &left_name, ctx.graph, ctx.csharp, token, ctx.file, ctx.source,
            )
        {
            return false;
        }
    }

    let reference = reference_type_text(candidate, ctx.source);
    let resolved = match role {
        TypeCandidateRole::Nameof => resolve_arity_free_type_fq_name_at(
            ctx.csharp,
            token,
            ctx.file,
            &ctx.class_ranges,
            &reference,
            candidate,
            ctx.source,
        ),
        TypeCandidateRole::Ordinary | TypeCandidateRole::Pattern | TypeCandidateRole::Receiver => {
            resolve_type_fq_name_at(
                ctx.csharp,
                token,
                ctx.file,
                &ctx.class_ranges,
                &reference,
                candidate,
                ctx.source,
            )
        }
    };
    match resolved {
        Some(resolved) if type_identity_matches(&resolved, &ctx.spec.target.fq_name()) => {
            push_hit(candidate, ctx);
            true
        }
        Some(_) => true,
        None if role == TypeCandidateRole::Receiver => {
            push_unproven_hit(candidate, ctx);
            false
        }
        None => false,
    }
}

fn scan_attribute_reference(node: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(name) = node.child_by_field_name("name") else {
        return;
    };
    let Some(raw_terminal) = csharp_attribute_terminal_name(name, ctx.source) else {
        return;
    };
    let terminal = raw_terminal.strip_prefix('@').unwrap_or(raw_terminal);
    let target_name = ctx.spec.member_name.as_str();
    let exact_or_shorthand = terminal == target_name
        || target_name
            .strip_suffix("Attribute")
            .is_some_and(|stem| stem == terminal);
    let alias =
        ctx.using_aliases.contains_key(raw_terminal) || ctx.using_aliases.contains_key(terminal);
    if !exact_or_shorthand && !alias {
        return;
    }
    if usage_attribute_type_candidates(
        ctx.csharp,
        token,
        ctx.file,
        &ctx.class_ranges,
        name,
        ctx.source,
    )
    .into_iter()
    .any(|candidate| type_identity_matches(&candidate.fq_name(), &ctx.spec.target.fq_name()))
    {
        push_hit(name, ctx);
    }
}

fn scan_constructor_reference(node: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    if node.kind() != "object_creation_expression" {
        return;
    }
    let Some(type_node) = node
        .child_by_field_name("type")
        .or_else(|| first_type_child(node))
    else {
        return;
    };
    let reference = reference_type_text(type_node, ctx.source);
    let resolved = resolves_to_target_at(
        ctx.file,
        &ctx.class_ranges,
        &reference,
        type_node,
        ctx.source,
        &ctx.spec.owner,
        ctx.csharp,
        token,
    );
    if !resolved {
        return;
    }
    if ctx
        .spec
        .callable_arity
        .is_some_and(|arity| !arity.accepts(argument_count(node, ctx.source)))
    {
        return;
    }
    if owner_has_competitor(
        &ctx.spec.owner.clone(),
        token,
        Some(argument_count(node, ctx.source)),
        None,
        ctx,
    ) {
        push_unproven_hit(type_node, ctx);
    } else {
        push_hit(type_node, ctx);
    }
}

fn scan_member_reference(node: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    let access = match node.kind() {
        "member_access_expression" => member_access_receiver(node).zip(member_access_name(node)),
        "conditional_access_expression" => {
            csharp_conditional_member_access(node).map(|access| (access.receiver, access.name))
        }
        _ => None,
    };
    let Some((receiver_node, name_node)) = access else {
        return;
    };
    let Some(name) = csharp_member_name(name_node) else {
        return;
    };
    let recovered_shape = csharp_relational_generic_call(node);
    let recovered_bindings = recovered_shape.map(|_| {
        let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
        seed_visible_bindings_at(
            binding_scope_node(node),
            node,
            ctx.csharp,
            token,
            ctx.file,
            ctx.source,
            &mut bindings,
        );
        bindings
    });
    let recovered_call = recovered_shape.filter(|call| {
        usage_relational_generic_call_has_type_argument(
            *call,
            ctx.graph,
            ctx.csharp,
            token,
            ctx.file,
            &ctx.class_ranges,
            ctx.source,
            recovered_bindings
                .as_ref()
                .expect("recovered call bindings were seeded"),
        )
    });
    let explicit_generic_arity = name
        .explicit_generic_arity
        .or_else(|| recovered_call.map(|call| call.explicit_generic_arity));
    if node_text(name.identifier, ctx.source) != ctx.spec.member_name
        || (ctx.spec.kind == TargetKind::Method
            && !ctx
                .spec
                .accepts_explicit_generic_arity(explicit_generic_arity))
    {
        return;
    }
    // `nameof(receiver.Member)` is a compile-time string, not a member reference.
    if is_nameof_argument(node, ctx.source) {
        return;
    }
    let call_arity = enclosing_invocation(node)
        .map(|invocation| argument_count(invocation, ctx.source))
        .or_else(|| recovered_call.map(|call| call.call_arity));
    let ordinary_call_arity_matches = call_arity.is_none_or(|call_arity| {
        ctx.spec
            .callable_arity
            .is_none_or(|arity| arity.accepts(call_arity))
    });
    let member_call_arity = call_arity.filter(|_| ctx.spec.kind == TargetKind::Method);
    if ctx.spec.kind == TargetKind::Method
        && !ctx.spec.is_extension_method()
        && !ordinary_call_arity_matches
    {
        return;
    }

    let receiver = node_text(receiver_node, ctx.source);
    if receiver.is_empty() {
        push_unproven_hit(name.identifier, ctx);
        return;
    }

    if resolves_to_target(ctx.csharp, token, ctx.file, receiver, &ctx.spec.owner) {
        if ctx.spec.kind == TargetKind::Method && !ordinary_call_arity_matches {
            return;
        }
        // A `this.Member` receiver is the current instance, and an own-type
        // static `Owner.Member` (from within `Owner`) is the own type — both are
        // same-owner sites (#1014 facet B). `base.Member` (an inherited override)
        // and a call through another variable of the same type stay external.
        // Reaching here means the receiver resolved *as a type* to the owner, so a
        // local/parameter value never lands on this branch (it takes the
        // `receiver_targets_owner` path below, where only `this` is same-owner).
        if ctx.spec.kind == TargetKind::Method
            && owner_has_competitor(
                &ctx.spec.owner.clone(),
                token,
                member_call_arity,
                explicit_generic_arity,
                ctx,
            )
        {
            push_unproven_hit(name.identifier, ctx);
        } else if csharp_static_receiver_is_same_owner(receiver_node, ctx) {
            push_self_receiver_hit(name.identifier, ctx);
        } else {
            push_hit(name.identifier, ctx);
        }
        return;
    }

    let bindings = recovered_bindings.unwrap_or_else(|| {
        let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
        seed_visible_bindings_at(
            binding_scope_node(node),
            node,
            ctx.csharp,
            token,
            ctx.file,
            ctx.source,
            &mut bindings,
        );
        bindings
    });
    if ctx.spec.kind == TargetKind::Method && ctx.spec.is_extension_method() {
        match receiver_targets_owner(
            receiver_node,
            ctx.graph,
            ctx.csharp,
            token,
            ctx.file,
            ctx.source,
            &bindings,
        ) {
            SymbolResolution::Precise(targets) => {
                let receiver_type_names = targets.into_iter().collect::<Vec<_>>();
                let resolution = extension_call_resolution(
                    name.identifier,
                    token,
                    explicit_generic_arity,
                    member_call_arity,
                    &receiver_type_names,
                    ctx,
                );
                if matches!(
                    resolution,
                    ExtensionTargetResolution::MatchesTarget
                        | ExtensionTargetResolution::AmbiguousTarget
                ) {
                    // Receiver-typed extension resolution already selected among visible extensions.
                    if resolution == ExtensionTargetResolution::AmbiguousTarget
                        || has_unknown_extension_competitor(
                            name.identifier,
                            token,
                            member_call_arity,
                            explicit_generic_arity,
                            &receiver_type_names,
                            ctx,
                        )
                        || receiver_type_names.iter().any(|name| {
                            class_unit_for_fq_name(ctx.csharp, token, name).is_some_and(|owner| {
                                owner_has_competitor(
                                    &owner,
                                    token,
                                    member_call_arity,
                                    explicit_generic_arity,
                                    ctx,
                                )
                            })
                        })
                    {
                        push_unproven_hit(name.identifier, ctx);
                    } else {
                        push_hit(name.identifier, ctx);
                    }
                }
            }
            SymbolResolution::Ambiguous | SymbolResolution::Unknown => {
                if matches!(
                    extension_call_resolution(
                        name.identifier,
                        token,
                        explicit_generic_arity,
                        member_call_arity,
                        &[],
                        ctx,
                    ),
                    ExtensionTargetResolution::MatchesTarget
                        | ExtensionTargetResolution::AmbiguousTarget
                ) {
                    push_unproven_hit(name.identifier, ctx);
                }
            }
        }
        return;
    }
    match receiver_targets_owner(
        receiver_node,
        ctx.graph,
        ctx.csharp,
        token,
        ctx.file,
        ctx.source,
        &bindings,
    ) {
        SymbolResolution::Precise(targets)
            if targets.iter().any(|target| {
                receiver_fqn_target_member_resolution(
                    target,
                    token,
                    explicit_generic_arity,
                    member_call_arity,
                    ctx,
                ) == TargetMemberResolution::MatchesTarget
            }) =>
        {
            // A `this.Member` receiver resolves to the enclosing type as the
            // current instance — a same-owner site (#1014 facet B).
            if ctx.spec.kind == TargetKind::Method
                && (targets.iter().any(|name| {
                    class_unit_for_fq_name(ctx.csharp, token, name).is_some_and(|owner| {
                        owner_has_competitor(
                            &owner,
                            token,
                            member_call_arity,
                            explicit_generic_arity,
                            ctx,
                        )
                    })
                }) || has_indexed_extension_competitor(
                    name.identifier,
                    token,
                    member_call_arity,
                    explicit_generic_arity,
                    ctx,
                ))
            {
                push_unproven_hit(name.identifier, ctx);
            } else if receiver_node.kind() == "this_expression" || receiver_node.kind() == "this" {
                push_self_receiver_hit(name.identifier, ctx);
            } else {
                push_hit(name.identifier, ctx);
            }
        }
        SymbolResolution::Ambiguous => {
            push_unproven_hit(name.identifier, ctx);
        }
        SymbolResolution::Unknown => {
            push_unproven_hit(name.identifier, ctx);
        }
        SymbolResolution::Precise(_) => {}
    }
}

/// Whether a member-access receiver that already resolved *as a type* to the
/// target owner is a same-owner receiver: an explicit `this`, or the owner type
/// named directly from within the owner (`Owner.StaticMember` inside `Owner`).
/// `base` and a static reference to the same type from a *different* enclosing
/// type stay external. Mirrors Java's `method_receiver_object_is_same_owner`.
fn csharp_static_receiver_is_same_owner(receiver_node: Node<'_>, ctx: &ScanCtx<'_>) -> bool {
    ctx.class_ranges
        .enclosing(receiver_node.start_byte())
        .is_some_and(|enclosing| enclosing == ctx.spec.owner.fq_name())
}

fn enclosing_owner_has_competitor(
    node: Node<'_>,
    token: QueryToken<'_>,
    call_arity: Option<usize>,
    generic_arity: Option<usize>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let Some(name) = ctx.class_ranges.enclosing(node.start_byte()) else {
        return true;
    };
    let Some(mut owner) = class_unit_for_fq_name(ctx.csharp, token, name) else {
        return true;
    };
    loop {
        if owner_has_competitor(&owner, token, call_arity, generic_arity, ctx) {
            return true;
        }
        if owner.fq_name() == ctx.spec.owner.fq_name() {
            return false;
        }
        match ctx.csharp.parent_of(&owner) {
            Some(parent) if parent.is_class() => owner = parent,
            _ => return false,
        }
    }
}

fn static_import_has_competitor(
    node: Node<'_>,
    token: QueryToken<'_>,
    call_arity: Option<usize>,
    generic_arity: Option<usize>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let (start, end) = extension_visibility_site_key(node);
    let (csharp, source, spec) = (ctx.csharp, ctx.source, ctx.spec);
    *ctx.static_competitor_cache.get_or_derive(
        (start, end, call_arity, generic_arity),
        ctx.membership,
        || {
            usage_static_import_has_competitor(
                csharp,
                token,
                source,
                node,
                spec,
                call_arity,
                generic_arity,
            )
        },
    )
}

fn is_same_callable_or_override(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    candidate: &CodeUnit,
    target: &CodeUnit,
) -> bool {
    if candidate == target {
        return true;
    }
    if !candidate
        .signature()
        .is_some_and(|signature| Some(signature) == target.signature())
    {
        return false;
    }
    if candidate.fq_name() == target.fq_name() {
        return true;
    }
    // Same-signature members in one hierarchy represent the same dispatch chain.
    for (derived, base) in [(candidate, target), (target, candidate)] {
        let (Some(derived_owner), Some(base_owner)) =
            (csharp.parent_of(derived), csharp.parent_of(base))
        else {
            continue;
        };
        let mut pending = vec![derived_owner];
        let mut seen = brokk_bifrost_core::hash::HashSet::default();
        while let Some(owner) = pending.pop() {
            if !seen.insert(owner.clone()) {
                continue;
            }
            for ancestor in
                crate::hierarchy::logical_direct_ancestors(csharp, token, &owner, true).resolved
            {
                if ancestor.fq_name() == base_owner.fq_name() {
                    return true;
                }
                pending.push(ancestor);
            }
        }
    }
    false
}

fn owner_has_competitor(
    owner: &CodeUnit,
    token: QueryToken<'_>,
    call_arity: Option<usize>,
    generic_arity: Option<usize>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let key = (owner.fq_name(), call_arity, generic_arity);
    let (csharp, spec) = (ctx.csharp, ctx.spec);
    *ctx.owner_competitor_cache
        .get_or_derive(key, ctx.membership, || {
            let constructors = spec.kind == TargetKind::Constructor;
            let mut pending = vec![owner.clone()];
            let mut seen = brokk_bifrost_core::hash::HashSet::default();
            while let Some(current) = pending.pop() {
                if !seen.insert(current.clone()) {
                    continue;
                }
                let mut parts =
                    crate::graph_support::usage_partial_type_parts(csharp, token, &current);
                if parts.is_empty() {
                    parts.push(current.clone());
                }
                for part in parts {
                    let candidates = crate::graph_support::usage_member_candidates_for_owner(
                        csharp,
                        token,
                        &part.fq_name(),
                        &spec.member_name,
                    );
                    if candidates.iter().any(|candidate| {
                        candidate.fq().parent().as_ref() == Some(part.fq())
                            && !is_same_callable_or_override(csharp, token, candidate, &spec.target)
                            && (candidate.is_function() || generic_arity.is_none())
                            && generic_arity.is_none_or(|count| {
                                method_generic_arity_for_unit(csharp, candidate, None)
                                    .is_none_or(|arity| arity == count)
                            })
                            && (!candidate.is_function()
                                || call_arity.is_none_or(|count| {
                                    callable_arity_for_unit(csharp, candidate, None)
                                        .is_none_or(|arity| arity.accepts(count))
                                }))
                    }) {
                        return true;
                    }
                }
                if constructors {
                    continue;
                }
                let ancestors =
                    crate::hierarchy::logical_direct_ancestors(csharp, token, &current, true);
                if !ancestors.ambiguous.is_empty()
                    || !ancestors.unindexed.is_empty()
                    || !ancestors.unread.is_empty()
                {
                    return true;
                }
                pending.extend(ancestors.resolved);
            }
            false
        })
}

// Unindexed library extension and static-import scopes are outside this
// workspace inventory, matching the existing binder boundary (#18409).
// The members of an unindexed library receiver type contribute no competitor (#18409).
// A reported gap in a workspace receiver's own hierarchy is a known unknown,
// while an unindexed library type is the declared boundary; Java's equivalent
// rule rarely fires on external supertypes today (#18282).
fn has_indexed_extension_competitor(
    site: Node<'_>,
    token: QueryToken<'_>,
    call_arity: Option<usize>,
    generic_arity: Option<usize>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let key = (ctx.spec.member_name.clone(), call_arity, generic_arity);
    let mut inventory = ctx.extensions.by_name_arity.borrow_mut();
    let candidates = inventory
        .entry(key)
        .or_insert_with(|| indexed_extension_candidates(token, call_arity, generic_arity, ctx));
    usage_visible_extension_competitor(
        ctx.csharp,
        token,
        ctx.source,
        site,
        candidates,
        &ctx.spec.target,
    )
}

fn indexed_extension_candidates(
    token: QueryToken<'_>,
    call_arity: Option<usize>,
    generic_arity: Option<usize>,
    ctx: &ScanCtx<'_>,
) -> Vec<CodeUnit> {
    crate::graph_support::usage_declaration_candidates_by_identifier(
        ctx.membership.unscoped(),
        token,
        &ctx.spec.member_name,
    )
    .into_iter()
    .filter(|candidate| {
        let metadata = ctx.csharp.signature_metadata(candidate);
        candidate.is_function()
            && (metadata.is_empty()
                || metadata.iter().any(|metadata| {
                    metadata.extension_receiver_type_identity().is_some()
                        || metadata.extension_receiver_type().is_some()
                }))
            && generic_arity.is_none_or(|count| {
                method_generic_arity_for_unit(ctx.csharp, candidate, None)
                    .is_none_or(|arity| arity == count)
            })
            && call_arity.is_none_or(|count| {
                count.checked_add(1).is_none_or(|count| {
                    callable_arity_for_unit(ctx.csharp, candidate, None)
                        .is_none_or(|arity| arity.accepts(count))
                })
            })
    })
    .collect()
}

fn has_unknown_extension_competitor(
    site: Node<'_>,
    token: QueryToken<'_>,
    call_arity: Option<usize>,
    generic_arity: Option<usize>,
    receiver_types: &[String],
    ctx: &ScanCtx<'_>,
) -> bool {
    let key = (ctx.spec.member_name.clone(), call_arity, generic_arity);
    let mut inventory = ctx.extensions.by_name_arity.borrow_mut();
    let candidates = inventory
        .entry(key)
        .or_insert_with(|| indexed_extension_candidates(token, call_arity, generic_arity, ctx));
    usage_extension_unknown_competitor(
        ctx.csharp,
        token,
        ctx.graph,
        ctx.source,
        site,
        candidates,
        &ctx.spec.target,
        receiver_types,
        generic_arity,
    )
}

fn extension_call_resolution(
    name: Node<'_>,
    token: QueryToken<'_>,
    explicit_generic_arity: Option<usize>,
    call_arity: Option<usize>,
    receiver_type_names: &[String],
    ctx: &mut ScanCtx<'_>,
) -> ExtensionTargetResolution {
    let Some(call_arity) = call_arity else {
        return ExtensionTargetResolution::NotFound;
    };
    let mut normalized_receivers = receiver_type_names.to_vec();
    normalized_receivers.sort();
    normalized_receivers.dedup();
    let (scope_start, scope_end) = extension_visibility_site_key(name);
    // The scan can refute a candidate on an argument's proven type (#2225), so
    // two sites that agree on receiver, arity and visibility scope can still
    // reach different answers. The evidence that decides it belongs in the key.
    let cache_key = (
        normalized_receivers,
        call_arity,
        explicit_generic_arity,
        scope_start,
        scope_end,
        CSharpBuiltinValueArguments::at_site(name, ctx.source),
    );
    *ctx.extension_target_cache
        .get_or_derive(cache_key, ctx.membership, || {
            derive_extension_target_resolution(
                name,
                token,
                receiver_type_names,
                call_arity,
                explicit_generic_arity,
                ctx.csharp,
                ctx.graph,
                ctx.source,
                ctx.membership,
                ctx.spec,
            )
        })
}

#[allow(clippy::too_many_arguments)]
fn derive_extension_target_resolution(
    name: Node<'_>,
    token: QueryToken<'_>,
    receiver_type_names: &[String],
    call_arity: usize,
    explicit_generic_arity: Option<usize>,
    csharp: &dyn CSharpSource,
    graph: &CSharpGraphSource<'_>,
    source: &str,
    membership: &MembershipScopedSource<'_>,
    spec: &TargetSpec,
) -> ExtensionTargetResolution {
    let ordinary_member_is_applicable = receiver_type_names.iter().any(|receiver_fqn| {
        class_unit_for_fq_name(csharp, token, receiver_fqn).is_some_and(|owner| {
            applicable_member_candidates_for_owner(
                graph,
                csharp,
                token,
                &owner,
                &spec.member_name,
                explicit_generic_arity,
                call_arity,
            )
            .into_iter()
            .any(|candidate| candidate.is_function())
        })
    });
    if ordinary_member_is_applicable {
        return ExtensionTargetResolution::KnownOther;
    }
    let candidates = usage_visible_extension_method_candidates(
        csharp,
        token,
        graph,
        source,
        name,
        receiver_type_names,
        &spec.member_name,
        Some(call_arity),
        explicit_generic_arity,
    );
    if candidates.open.is_some() {
        membership.record(Obligation::NoExtensionMember {
            receiver_type: format!("{receiver_type_names:?}"),
        });
    }
    if candidates.candidates.contains(&spec.target) {
        if candidates.candidates.iter().any(|candidate| {
            candidate.fq_name() != spec.target.fq_name()
                || !candidate
                    .signature()
                    .is_some_and(|sig| Some(sig) == spec.target.signature())
        }) {
            ExtensionTargetResolution::AmbiguousTarget
        } else {
            ExtensionTargetResolution::MatchesTarget
        }
    } else if candidates.candidates.is_empty() {
        ExtensionTargetResolution::NotFound
    } else {
        ExtensionTargetResolution::KnownOther
    }
}

fn scan_unqualified_member_reference(node: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    if node.kind() != "identifier" || is_declaration_name(node) {
        return;
    }
    if node_text(node, ctx.source) != ctx.spec.member_name {
        return;
    }
    if identifier_is_member_access_name(node) {
        return;
    }
    // A binder name and the implicit `value` of a write accessor name a binding
    // the grammar introduces at the occurrence itself, so neither can be a usage
    // of the target member however the spellings line up. `is_declaration_name`
    // answers only for the declarations the analyzer indexes; these are the rest,
    // and forward lookup refuses the same two roles through the same helpers
    // (#2164).
    if csharp_local_binder_name(node) || csharp_implicit_accessor_value(node, ctx.source) {
        return;
    }
    match ctx.spec.kind {
        TargetKind::Method if unqualified_call_shape(node, ctx.source).is_some() => {
            let (call_arity, explicit_generic_arity) =
                unqualified_call_shape(node, ctx.source).expect("call shape was checked");
            match unqualified_method_call_resolution(
                node,
                token,
                call_arity,
                explicit_generic_arity,
                ctx,
            ) {
                // A bare `Member(..)` is an implicit-this call on the current
                // instance — a same-owner site (#1014 facet B), now that csharp's
                // inverted builder routes same-owner calls to unproven inbound
                // (#1138). Mirrors Java's `bare_method_context_matches_target`.
                TargetMemberResolution::MatchesTarget
                | TargetMemberResolution::MatchesEnclosingTarget
                    if enclosing_owner_has_competitor(
                        node,
                        token,
                        Some(call_arity),
                        explicit_generic_arity,
                        ctx,
                    ) || static_import_has_competitor(
                        node,
                        token,
                        Some(call_arity),
                        explicit_generic_arity,
                        ctx,
                    ) =>
                {
                    push_unproven_hit(node, ctx)
                }
                TargetMemberResolution::MatchesTarget => push_self_receiver_hit(node, ctx),
                TargetMemberResolution::MatchesEnclosingTarget => push_hit(node, ctx),
                TargetMemberResolution::KnownOther => {}
                TargetMemberResolution::NotFound => push_unproven_hit(node, ctx),
            }
        }
        TargetKind::Method
            if is_unqualified_method_group_value(node, ctx.source)
                || relational_generic_call_argument_is_method_group(node, token, ctx) =>
        {
            let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
            seed_visible_bindings_at(
                binding_scope_node(node),
                node,
                ctx.csharp,
                token,
                ctx.file,
                ctx.source,
                &mut bindings,
            );
            if unqualified_member_has_local_binding(node, ctx.source, &bindings)
                || unqualified_member_has_structured_shadow(node, ctx.source)
            {
                return;
            }
            let Some(owner_fqn) = ctx
                .class_ranges
                .enclosing(node.start_byte())
                .map(str::to_string)
            else {
                return;
            };
            let Some(owner) = class_unit_for_fq_name(ctx.csharp, token, &owner_fqn) else {
                return;
            };
            match resolve_unqualified_method_group_for_owner(
                ctx.graph,
                ctx.csharp,
                token,
                &owner,
                node_text(node, ctx.source),
            ) {
                UnqualifiedMethodGroupResolution::Unique(candidate)
                    if candidate == ctx.spec.target =>
                {
                    // A bare method-group *value* (delegate capture / event handler)
                    // is a genuine usage even within the owning type — it is not a
                    // self-receiver *call*, so it stays on the external surface,
                    // matching Java (which reclassifies only method invocations).
                    if enclosing_owner_has_competitor(node, token, None, None, ctx)
                        || static_import_has_competitor(node, token, None, None, ctx)
                    {
                        push_unproven_hit(node, ctx);
                    } else {
                        push_hit(node, ctx);
                    }
                }
                UnqualifiedMethodGroupResolution::Ambiguous(candidates)
                    if candidates.contains(&ctx.spec.target) =>
                {
                    push_unproven_hit(node, ctx);
                }
                UnqualifiedMethodGroupResolution::Unique(_)
                | UnqualifiedMethodGroupResolution::Ambiguous(_)
                | UnqualifiedMethodGroupResolution::NoMember => {}
            }
        }
        TargetKind::Field if !is_type_reference_node(node) => {
            // `nameof(Field)` is a compile-time string, not a member reference.
            if is_nameof_argument(node, ctx.source) {
                return;
            }
            let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
            seed_visible_bindings_at(
                binding_scope_node(node),
                node,
                ctx.csharp,
                token,
                ctx.file,
                ctx.source,
                &mut bindings,
            );
            match member_label_owner_resolution(node, token, ctx, &bindings) {
                LabelOwnerResolution::MatchesTarget => {
                    push_hit(node, ctx);
                    return;
                }
                LabelOwnerResolution::KnownOther => return,
                LabelOwnerResolution::Unknown => {
                    push_unproven_hit(node, ctx);
                    return;
                }
                LabelOwnerResolution::NotLabel => {}
            }
            // A local or parameter of the same name is provably not the field. Skip
            // it silently — treating it as an unproven match would force the whole
            // file's result to a fallback and discard genuinely proven hits.
            if member_name_is_locally_bound(&ctx.spec.member_name, &bindings) {
                return;
            }
            if unqualified_member_resolves_to_owner(
                node,
                &ctx.spec.member_name,
                &ctx.spec.owner,
                ctx.graph,
                ctx.csharp,
                token,
                ctx.file,
                ctx.source,
                &bindings,
            ) {
                push_hit(node, ctx);
            } else {
                push_unproven_hit(node, ctx);
            }
        }
        _ => {}
    }
}

fn unqualified_call_shape(node: Node<'_>, source: &str) -> Option<(usize, Option<usize>)> {
    if let Some((invocation, explicit_generic_arity)) = csharp_unqualified_invocation_for_name(node)
    {
        return Some((argument_count(invocation, source), explicit_generic_arity));
    }
    csharp_cast_relational_generic_call_for_name(node)
        .map(|call| (call.call_arity, Some(call.explicit_generic_arity)))
}

pub(super) fn is_unqualified_method_group_value(node: Node<'_>, source: &str) -> bool {
    if node.kind() != "identifier"
        || is_declaration_name(node)
        || is_type_reference_node(node)
        || is_nameof_argument(node, source)
    {
        return false;
    }
    containing_method_group_value_context(node)
}

fn relational_generic_call_argument_is_method_group(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> bool {
    let Some(call) = csharp_relational_generic_call_for_argument(node) else {
        return false;
    };
    let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
    seed_visible_bindings_at(
        binding_scope_node(call.member_access),
        call.member_access,
        ctx.csharp,
        token,
        ctx.file,
        ctx.source,
        &mut bindings,
    );
    usage_relational_generic_call_has_type_argument(
        call,
        ctx.graph,
        ctx.csharp,
        token,
        ctx.file,
        &ctx.class_ranges,
        ctx.source,
        &bindings,
    )
}

fn containing_method_group_value_context(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "argument" => return parent.child_by_field_name("name") != Some(node),
            "assignment_expression" => {
                return parent.child_by_field_name("right") == Some(current)
                    && parent
                        .child_by_field_name("operator")
                        .is_some_and(|operator| matches!(operator.kind(), "=" | "+=" | "-="));
            }
            "switch_expression_arm" => {
                return parent.named_child(parent.named_child_count().saturating_sub(1))
                    == Some(current);
            }
            "variable_declarator" => {
                return parent.child_by_field_name("name") != Some(current)
                    && parent.named_child(parent.named_child_count().saturating_sub(1))
                        == Some(current);
            }
            "property_declaration" => {
                return parent.child_by_field_name("value") == Some(current);
            }
            // Collection, dictionary, and array initializer entries are
            // expression children. A bare method name in one of these entries
            // is a delegate value, including entries in a nested dictionary
            // element initializer (#1798).
            "initializer_expression" => return true,
            "binary_expression" => return is_delegate_binary_operand(current, parent),
            // Both ternary arms are delegate value positions (#1798). The
            // condition is not: an identifier there is a boolean expression,
            // never a method group.
            "conditional_expression" => {
                return parent.child_by_field_name("consequence") == Some(current)
                    || parent.child_by_field_name("alternative") == Some(current);
            }
            _ => {}
        }
        if transparent_expression_parent(current, parent) {
            current = parent;
        } else {
            return false;
        }
    }
    false
}

fn transparent_expression_parent(current: Node<'_>, parent: Node<'_>) -> bool {
    csharp_transparent_expression_parent(current, parent)
        || is_delegate_binary_operand(current, parent)
        || (parent.kind() == "postfix_unary_expression"
            && parent.named_child(0) == Some(current)
            && parent
                .child(parent.child_count().saturating_sub(1))
                .is_some_and(|operator| operator.kind() == "!"))
}

/// `+ - ??` combine delegates and `== !=` compare them, as in the common
/// `if (Hook != base.Hook)` guard (#1798). Every one of those operands reads
/// the method group as a value.
fn is_delegate_binary_operand(current: Node<'_>, parent: Node<'_>) -> bool {
    parent.kind() == "binary_expression"
        && parent
            .child_by_field_name("operator")
            .is_some_and(|operator| matches!(operator.kind(), "+" | "-" | "??" | "==" | "!="))
        && (parent.child_by_field_name("left") == Some(current)
            || parent.child_by_field_name("right") == Some(current))
}

fn unqualified_method_call_resolution(
    node: Node<'_>,
    token: QueryToken<'_>,
    call_arity: usize,
    explicit_generic_arity: Option<usize>,
    ctx: &mut ScanCtx<'_>,
) -> TargetMemberResolution {
    if !ctx
        .spec
        .accepts_explicit_generic_arity(explicit_generic_arity)
    {
        return TargetMemberResolution::NotFound;
    }
    if ctx
        .spec
        .callable_arity
        .is_some_and(|arity| !arity.accepts(call_arity))
    {
        // A signature-specific target is incompatible, but FQN-grouped callers
        // still need conservative cross-overload evidence rather than a proof of
        // absence for the sibling declaration.
        return TargetMemberResolution::NotFound;
    }
    let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
    seed_visible_bindings_at(
        binding_scope_node(node),
        node,
        ctx.csharp,
        token,
        ctx.file,
        ctx.source,
        &mut bindings,
    );
    if unqualified_member_has_local_binding(node, ctx.source, &bindings)
        || unqualified_member_has_structured_shadow(node, ctx.source)
    {
        return TargetMemberResolution::KnownOther;
    }
    let Some(mut owner) = ctx
        .class_ranges
        .enclosing(node.start_byte())
        .and_then(|name| class_unit_for_fq_name(ctx.csharp, token, name))
    else {
        return TargetMemberResolution::NotFound;
    };
    let call_arity = Some(call_arity);
    let direct = receiver_fqn_target_member_resolution(
        &owner.fq_name(),
        token,
        explicit_generic_arity,
        call_arity,
        ctx,
    );
    if direct != TargetMemberResolution::NotFound {
        return direct;
    }

    while let Some(parent) = ctx.csharp.parent_of(&owner) {
        let resolution = receiver_fqn_target_member_resolution(
            &parent.fq_name(),
            token,
            explicit_generic_arity,
            call_arity,
            ctx,
        );
        match resolution {
            TargetMemberResolution::MatchesTarget => {
                return TargetMemberResolution::MatchesEnclosingTarget;
            }
            TargetMemberResolution::KnownOther => return TargetMemberResolution::KnownOther,
            TargetMemberResolution::NotFound => owner = parent,
            TargetMemberResolution::MatchesEnclosingTarget => {
                unreachable!("receiver lookup cannot classify an enclosing-type relationship")
            }
        }
    }
    TargetMemberResolution::NotFound
}

fn receiver_fqn_target_member_resolution(
    receiver_fqn: &str,
    token: QueryToken<'_>,
    explicit_generic_arity: Option<usize>,
    call_arity: Option<usize>,
    ctx: &mut ScanCtx<'_>,
) -> TargetMemberResolution {
    let key = (receiver_fqn.to_string(), explicit_generic_arity, call_arity);
    let (csharp, graph, spec) = (ctx.csharp, ctx.graph, ctx.spec);
    *ctx.nearest_member_target_cache
        .get_or_derive(key, ctx.membership, || {
            class_unit_for_fq_name(csharp, token, receiver_fqn)
                .map(|receiver_owner| {
                    call_arity.map_or_else(
                        || {
                            nearest_member_candidates_for_owner(
                                graph,
                                csharp,
                                token,
                                &receiver_owner,
                                &spec.member_name,
                                explicit_generic_arity,
                            )
                        },
                        |arity| {
                            applicable_member_candidates_for_owner(
                                graph,
                                csharp,
                                token,
                                &receiver_owner,
                                &spec.member_name,
                                explicit_generic_arity,
                                arity,
                            )
                        },
                    )
                })
                .map(|candidates| {
                    if candidates.contains(&spec.target) {
                        TargetMemberResolution::MatchesTarget
                    } else if candidates.is_empty() {
                        TargetMemberResolution::NotFound
                    } else {
                        TargetMemberResolution::KnownOther
                    }
                })
                .unwrap_or(TargetMemberResolution::NotFound)
        })
}

fn identifier_is_member_access_name(node: Node<'_>) -> bool {
    let name_node = node
        .parent()
        .filter(|parent| parent.kind() == "generic_name")
        .unwrap_or(node);
    name_node
        .parent()
        .is_some_and(|parent| match parent.kind() {
            "member_access_expression" => member_access_name(parent) == Some(name_node),
            "member_binding_expression" => parent.child_by_field_name("name") == Some(name_node),
            _ => false,
        })
}

/// The class that parameter `parameter_index` of `method` declares, which a
/// target-typed `new()` passed to it constructs.
fn call_argument_parameter_owner(
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
    method: &CodeUnit,
    parameter_index: usize,
) -> Option<CodeUnit> {
    let key = (method.clone(), parameter_index);
    let csharp = ctx.csharp;
    let fqn = ctx
        .callable_parameter_type_cache
        .get_or_derive(key, ctx.membership, || {
            callable_parameter_type_fq_name(csharp, token, method, parameter_index)
        })
        .clone();
    class_unit_for_fq_name(ctx.csharp, token, &fqn?)
}

enum LabelOwnerResolution {
    NotLabel,
    MatchesTarget,
    KnownOther,
    Unknown,
}

/// The owner resolution for a label that writes a member: an object-initializer
/// label (`new Foo { Bar = .. }`) or an attribute named-argument label
/// (`[Foo(Bar = ..)]`), whose owner is the attribute type (#1796). A plain
/// `name:` argument label names a parameter, so it is provably not this member.
fn member_label_owner_resolution(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> LabelOwnerResolution {
    if let Some(crate::structural::CSharpInitializerLabel::With { typed_receiver, .. }) =
        crate::structural::csharp_initializer_label(node)
    {
        let Some(receiver) = typed_receiver else {
            return LabelOwnerResolution::Unknown;
        };
        return match receiver_targets_owner(
            receiver, ctx.graph, ctx.csharp, token, ctx.file, ctx.source, bindings,
        ) {
            SymbolResolution::Precise(targets) => {
                if targets.iter().any(|owner| {
                    matches!(
                        receiver_fqn_target_member_resolution(owner, token, None, None, ctx),
                        TargetMemberResolution::MatchesTarget
                            | TargetMemberResolution::MatchesEnclosingTarget
                    )
                }) {
                    LabelOwnerResolution::MatchesTarget
                } else if targets.iter().all(|owner| {
                    receiver_fqn_target_member_resolution(owner, token, None, None, ctx)
                        == TargetMemberResolution::KnownOther
                }) {
                    LabelOwnerResolution::KnownOther
                } else {
                    LabelOwnerResolution::Unknown
                }
            }
            SymbolResolution::Ambiguous | SymbolResolution::Unknown => {
                LabelOwnerResolution::Unknown
            }
        };
    }
    let Some(shape) = csharp_named_argument_label(node) else {
        return object_initializer_label_owner_resolution(node, token, ctx);
    };
    let CSharpNamedArgumentLabel::AttributeMember { attribute_name } = shape else {
        return LabelOwnerResolution::KnownOther;
    };
    let owners = usage_attribute_type_candidates(
        ctx.csharp,
        token,
        ctx.file,
        &ctx.class_ranges,
        attribute_name,
        ctx.source,
    );
    let mut resolution = LabelOwnerResolution::Unknown;
    for owner in owners {
        match receiver_fqn_target_member_resolution(&owner.fq_name(), token, None, None, ctx) {
            TargetMemberResolution::MatchesTarget
            | TargetMemberResolution::MatchesEnclosingTarget => {
                return LabelOwnerResolution::MatchesTarget;
            }
            TargetMemberResolution::KnownOther => resolution = LabelOwnerResolution::KnownOther,
            TargetMemberResolution::NotFound => {}
        }
    }
    resolution
}

fn object_initializer_label_owner_resolution(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
) -> LabelOwnerResolution {
    let Some(initializer) = object_initializer_for_label(node) else {
        return LabelOwnerResolution::NotLabel;
    };
    let owners = {
        let mut lookups = InverseInitializerOwnerLookups { token, ctx };
        match object_initializer_owners(initializer, lookups.ctx.source, &mut lookups) {
            Some(resolved) => resolved.owners,
            None => return LabelOwnerResolution::Unknown,
        }
    };
    // A target the index resolved to several types names no owner: the forward
    // direction reports that ambiguity with its candidates, and the inverse
    // must not pick one of them as a proven usage.
    let [owner] = owners.as_slice() else {
        return LabelOwnerResolution::Unknown;
    };
    match receiver_fqn_target_member_resolution(&owner.fq_name(), token, None, None, ctx) {
        TargetMemberResolution::MatchesTarget | TargetMemberResolution::MatchesEnclosingTarget => {
            LabelOwnerResolution::MatchesTarget
        }
        TargetMemberResolution::KnownOther => LabelOwnerResolution::KnownOther,
        TargetMemberResolution::NotFound => LabelOwnerResolution::Unknown,
    }
}

/// The inverse side of the shared object-initializer owner ladder. The ladder
/// itself lives in `resolver::object_initializer_owners`; only these probes,
/// which read the usage index rather than the definition provider's session,
/// are direction-specific (#2173).
struct InverseInitializerOwnerLookups<'a, 'ctx> {
    token: QueryToken<'a>,
    ctx: &'a mut ScanCtx<'ctx>,
}

impl CSharpInitializerOwnerLookups for InverseInitializerOwnerLookups<'_, '_> {
    fn written_type_owners(&mut self, reference: &str, type_node: Node<'_>) -> Vec<CodeUnit> {
        resolve_type_fq_name_at(
            self.ctx.csharp,
            self.token,
            self.ctx.file,
            &self.ctx.class_ranges,
            reference,
            type_node,
            self.ctx.source,
        )
        .and_then(|fqn| class_unit_for_fq_name(self.ctx.csharp, self.token, &fqn))
        .into_iter()
        .collect()
    }

    fn call_argument_owners(&mut self, call: Node<'_>, index: usize) -> CSharpCallArgumentOwners {
        let candidates = inverse_call_argument_method_candidates(call, self.token, self.ctx);
        let token = self.token;
        let (csharp, source) = (self.ctx.csharp, self.ctx.source);
        resolve_call_argument_owners(
            call,
            index,
            source,
            candidates,
            |method| csharp.signature_metadata(method),
            |method, parameter_index| {
                call_argument_parameter_owner(token, self.ctx, method, parameter_index)
                    .into_iter()
                    .collect()
            },
        )
    }

    fn collection_target_owners(&mut self, target: Node<'_>) -> Vec<CodeUnit> {
        if let Some(type_node) = collection_target_element_type_node(target, self.ctx.source) {
            let reference = reference_type_text(type_node, self.ctx.source);
            return self.written_type_owners(&reference, type_node);
        }
        // The collection is a member rather than a local, so its element type
        // comes from the indexed declaration the way it does forward. The walk
        // stops at the first enclosing type that has the member: a member that
        // states no unique element type fails closed there rather than letting
        // a same-named member of an outer type answer.
        let name = node_text(target, self.ctx.source);
        let Some(mut owner) = enclosing_declared_type(
            target,
            self.ctx.csharp,
            self.token,
            self.ctx.file,
            self.ctx.source,
        ) else {
            return Vec::new();
        };
        loop {
            if !nearest_member_candidates_for_owner(
                self.ctx.graph,
                self.ctx.csharp,
                self.token,
                &owner,
                name,
                None,
            )
            .is_empty()
            {
                return self.member_element_type_owners(&owner, name);
            }
            match self.ctx.csharp.parent_of(&owner) {
                Some(parent) => owner = parent,
                None => return Vec::new(),
            }
        }
    }

    fn expression_owners(&mut self, target: Node<'_>) -> Vec<CodeUnit> {
        let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
        seed_visible_bindings_at(
            binding_scope_node(target),
            target,
            self.ctx.csharp,
            self.token,
            self.ctx.file,
            self.ctx.source,
            &mut bindings,
        );
        match receiver_targets_owner(
            target,
            self.ctx.graph,
            self.ctx.csharp,
            self.token,
            self.ctx.file,
            self.ctx.source,
            &bindings,
        ) {
            SymbolResolution::Precise(targets) => targets
                .iter()
                .filter_map(|fqn| class_unit_for_fq_name(self.ctx.csharp, self.token, fqn))
                .collect(),
            SymbolResolution::Ambiguous | SymbolResolution::Unknown => Vec::new(),
        }
    }

    fn member_type_owners(&mut self, owner: &CodeUnit, member: &str) -> Vec<CodeUnit> {
        usage_member_declared_type_fq_name(self.ctx.csharp, self.token, owner, member)
            .and_then(|fqn| class_unit_for_fq_name(self.ctx.csharp, self.token, &fqn))
            .into_iter()
            .collect()
    }

    fn member_element_type_owners(&mut self, owner: &CodeUnit, member: &str) -> Vec<CodeUnit> {
        member_declared_collection_element_type_fq_name(self.ctx.csharp, self.token, owner, member)
            .and_then(|fqn| class_unit_for_fq_name(self.ctx.csharp, self.token, &fqn))
            .into_iter()
            .collect()
    }
}

fn inverse_call_argument_method_candidates(
    call: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
) -> Vec<CodeUnit> {
    let Some(function) = call.child_by_field_name("function") else {
        return Vec::new();
    };
    let Some(invocation) = csharp_invocation_member(function, ctx.source) else {
        return Vec::new();
    };
    let method_name = node_text(invocation.name.identifier, ctx.source);
    if method_name.is_empty() {
        return Vec::new();
    }
    let call_arity = argument_count(call, ctx.source);
    let mut candidates = Vec::new();
    if let Some(receiver) = invocation.receiver {
        let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
        seed_visible_bindings_at(
            binding_scope_node(call),
            call,
            ctx.csharp,
            token,
            ctx.file,
            ctx.source,
            &mut bindings,
        );
        let types = match receiver_targets_owner(
            receiver, ctx.graph, ctx.csharp, token, ctx.file, ctx.source, &bindings,
        ) {
            SymbolResolution::Precise(types) => types,
            SymbolResolution::Ambiguous => return Vec::new(),
            SymbolResolution::Unknown => {
                // A receiver can name a static type, but a value binding that
                // shadows its first identifier must suppress that reading.
                let Some(leftmost) = csharp_type_leftmost_identifier(receiver) else {
                    return Vec::new();
                };
                let name = node_text(leftmost, ctx.source);
                if member_name_is_locally_bound(name, &bindings)
                    || unqualified_member_has_structured_shadow(leftmost, ctx.source)
                    || usage_unqualified_value_member_shadows_type(
                        leftmost, name, ctx.graph, ctx.csharp, token, ctx.file, ctx.source,
                    )
                {
                    return Vec::new();
                }
                resolve_type_fq_name_at(
                    ctx.csharp,
                    token,
                    ctx.file,
                    &ctx.class_ranges,
                    &reference_type_text(receiver, ctx.source),
                    receiver,
                    ctx.source,
                )
                .into_iter()
                .collect()
            }
        };
        for fqn in types {
            let Some(owner) = class_unit_for_fq_name(ctx.csharp, token, &fqn) else {
                continue;
            };
            let raw = nearest_member_candidates_for_owner(
                ctx.graph,
                ctx.csharp,
                token,
                &owner,
                method_name,
                None,
            );
            candidates.extend(filter_call_argument_method_candidates(
                ctx.csharp,
                raw,
                call_arity,
                invocation.name.explicit_generic_arity,
            ));
        }
    } else {
        let Some(mut owner) =
            enclosing_declared_type(call, ctx.csharp, token, ctx.file, ctx.source)
        else {
            return Vec::new();
        };
        loop {
            let raw = nearest_member_candidates_for_owner(
                ctx.graph,
                ctx.csharp,
                token,
                &owner,
                method_name,
                None,
            );
            if !raw.is_empty() {
                candidates = filter_call_argument_method_candidates(
                    ctx.csharp,
                    raw,
                    call_arity,
                    invocation.name.explicit_generic_arity,
                );
                break;
            }
            let Some(parent) = ctx.csharp.parent_of(&owner) else {
                break;
            };
            if !parent.is_class() {
                break;
            }
            owner = parent;
        }
    }
    candidates.sort();
    candidates.dedup();
    candidates
}

/// Whether `node` is the argument of a `nameof(...)` expression.
/// Walks up through the argument wrappers to the nearest invocation and checks the
/// invoked expression is `nameof`. `nameof(X)` evaluates to a compile-time string,
/// so its argument is not a runtime member reference.
fn is_nameof_argument(node: Node<'_>, source: &str) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "argument" | "argument_list" => current = parent,
            "invocation_expression" => {
                return parent
                    .child_by_field_name("function")
                    .or_else(|| parent.named_child(0))
                    .is_some_and(|function| node_text(function, source) == "nameof");
            }
            _ if transparent_expression_parent(current, parent) => current = parent,
            _ => return false,
        }
    }
    false
}

pub fn is_declaration_name(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    // An explicitly named anonymous-object member (`new { Name = value }`)
    // declares the output member name. The grammar leaves that name as a
    // direct identifier child rather than wrapping it in a declarator node;
    // the following `=` token distinguishes it from shorthand
    // `new { value }`, where the identifier remains a real value reference.
    if parent.kind() == "anonymous_object_creation_expression"
        && node
            .next_sibling()
            .is_some_and(|sibling| sibling.kind() == "=")
    {
        return true;
    }
    if matches!(
        parent.kind(),
        "class_declaration"
            | "interface_declaration"
            | "struct_declaration"
            | "enum_declaration"
            | "enum_member_declaration"
            | "record_declaration"
            | "record_struct_declaration"
            | "method_declaration"
            | "local_function_statement"
            | "delegate_declaration"
            | "constructor_declaration"
            | "property_declaration"
            | "variable_declarator"
            | "using_directive"
    ) && parent
        .child_by_field_name("name")
        .is_some_and(|name| same_node(name, node))
    {
        return true;
    }
    false
}

/// Whether `node` names a C# statement label: the label of a `labeled_statement`
/// (`Render:`) or the target of a bare `goto Render;`.
///
/// A label lives in the method's own label namespace, so it is not a reference
/// to a declaration. It must never resolve against the enclosing class the way
/// a bare member reference does, and no declaration index will ever hold one
/// (#1799).
///
/// `goto case <constant>;` and `goto default;` are deliberately not labels: the
/// grammar admits any expression after `case`, and that expression names a real
/// constant.
pub fn is_statement_label(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        // `labeled_statement: seq($.identifier, ':', $.statement)` - the label is
        // the first named child, the labelled statement is the second.
        "labeled_statement" => parent
            .named_child(0)
            .is_some_and(|label| same_node(label, node)),
        // `goto_statement: seq('goto', optional(choice('case', 'default')),
        // optional($.expression), ';')`.
        "goto_statement" => {
            let mut cursor = parent.walk();
            !parent
                .children(&mut cursor)
                .any(|child| matches!(child.kind(), "case" | "default"))
        }
        _ => false,
    }
}

pub fn member_access_receiver(node: Node<'_>) -> Option<Node<'_>> {
    csharp_member_access_receiver(node)
}

pub fn member_access_name(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("name").or_else(|| {
        let mut cursor = node.walk();
        let mut last = None;
        for child in node.named_children(&mut cursor) {
            if child.kind() == "identifier" {
                last = Some(child);
            }
        }
        last
    })
}

fn enclosing_invocation(node: Node<'_>) -> Option<Node<'_>> {
    let parent = node.parent()?;
    (parent.kind() == "invocation_expression").then_some(parent)
}
