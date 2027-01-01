//! Whole-workspace inverted edge builder for Java.
//!
//! Walks each file once and resolves every reference to the callee fqn it names,
//! via the shared [`build_edges`] driver. Java node fqns are dotted and
//! package-qualified (`com.example.Service`, `com.example.Service.run`). Unlike
//! the import-binder languages, Java references resolve through type-name
//! resolution ([`JavaAnalyzer::resolve_type_name_in_file`], which honors imports,
//! the file's package, and on-demand hierarchy) plus a [`LocalInferenceEngine`]
//! that records every local/parameter/field's declared type so a method
//! invocation's receiver can be typed:
//!
//! - a `type_identifier`/`scoped_type_identifier` resolves to the type's fqn;
//! - `recv.method(..)` resolves `recv`'s type to `Owner`, giving `Owner.method`;
//! - `Type.method(..)` (static) resolves the type directly;
//! - a bare `method(..)` attributes to the enclosing class (`this`/inherited).
//!
//! Receivers that need field-access typing are not resolved — a recall gap, not
//! a wrong edge. Method-invocation receivers are typed from the callee's declared
//! return type, matching the same inference used when seeding locals.

use super::JavaGraphSource;
use super::resolver::{
    TerminalType, TypeSegments, argument_list_arity, constructor_method_reference_receiver,
    is_ignored_type_context, is_module_type_reference, is_non_type_module_reference,
    is_record_pattern_type_reference, java_callable_arity, method_reference_parts, node_text,
    resolve_field_access_type_segments, resolve_full_type_from_node, resolve_nested_type_for_owner,
    resolve_non_nested_type_resolution_for_graph, resolve_type_segments_with_ambiguity,
    selector_to_record, super_member_is_accessible, super_receiver_superclass,
    terminal_selector_type,
};
use super::return_type::{
    FileReturnCache, JavaReturnTypeContext, METHOD_RECEIVER_CHAIN_LIMIT,
    METHOD_RECEIVER_CHAIN_LIMIT_NAME, MethodAnonymousReturnCache, MethodReturnCache,
    merge_receiver_type_outcomes, method_return_type_for_owner_fqn,
};
use super::value_scope::{Binding, JavaValueName, JavaValueName::*, ValueScope, ValueSite};
use crate::java::declarations::{
    JavaScopeDeclaration, is_java_record_component, is_java_type_body, is_java_variable_scope_node,
    java_declared_binding_type, java_enhanced_for_of_body, java_enhanced_for_value_type,
    java_field_access_is_selector_object, java_record_body_parameters, java_scope_declarations,
};
use crate::java::graph_support::{
    JavaSource, JavaUsageTypeResolution, java_member_types_named,
    resolve_java_usage_type_resolution_in,
};
use crate::java::hierarchy::{
    JavaHierarchyFactError, JavaSuperclass, java_nearest_declaring_ancestors,
};
use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::analyzer::capabilities::Cancelled;
use brokk_bifrost_core::analyzer::model::{CodeUnit, ProjectFile};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::{TreeWalkAction, walk_tree_iterative};
use brokk_bifrost_core::analyzer::usages::inverted_edges::{
    ClassRangeIndex, FileEdgeScanInput, PerFileEdges, UsageReferenceKind, classify_reference_node,
};
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisOutcome;
use brokk_bifrost_core::analyzer::usages::same_owner::route_same_owner;
use tree_sitter::Node;

/// Closed graph keys grouped by structurally indexed owner and member.
pub type AnnotationOwnerIndex = brokk_bifrost_core::hash::HashMap<
    String,
    brokk_bifrost_core::hash::HashMap<String, Vec<String>>,
>;

pub trait AnnotationOwnerLookup: Sync {
    fn get(&self) -> &AnnotationOwnerIndex;
}

fn annotation_owner_candidates<'a>(
    index: &'a AnnotationOwnerIndex,
    owner: &str,
    member: &str,
) -> &'a [String] {
    use brokk_bifrost_core::analyzer::language_knowledge::LanguageKnowledge;
    use brokk_bifrost_core::analyzer::model::CodeUnitType;
    let member = crate::JavaKnowledge.normalize_terminal_name(member, CodeUnitType::Function);
    index
        .get(owner)
        .and_then(|members| members.get(member.as_ref()))
        .map_or(&[], Vec::as_slice)
}

/// The per-scan caches the walk shares across files.
pub struct JavaEdgeScanCaches<'a> {
    pub annotation_owners: Option<&'a dyn AnnotationOwnerLookup>,
    pub reads: &'a brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    pub method_return: &'a MethodReturnCache,
    pub method_anonymous_return: &'a MethodAnonymousReturnCache,
    pub file_return: &'a FileReturnCache,
}

/// The per-file half of the whole-workspace inverted pass.
///
/// The parallel fan-out, the on-demand parse, and the per-file declaration and
/// class-range indexes stay in `brokk-bifrost-analysis`: two of the three are
/// decoded from a persisted `FileState`, whose type is crate-private there.
/// This is everything downstream of them -- the walk that turns one parsed file
/// into its outbound edges. Cancellation discards the entire file and returns
/// `Err(Cancelled)` even when the last annotation proof was interrupted.
#[allow(clippy::too_many_arguments)]
pub fn scan_file(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    graph: &JavaGraphSource<'_>,
    file: &ProjectFile,
    input: &FileEdgeScanInput<'_>,
    class_ranges: ClassRangeIndex,
    caches: &JavaEdgeScanCaches<'_>,
    // False keeps the pre-evidence Java graph path.
    retains_non_graph_inbound: bool,
    cancellation: &CancellationToken,
) -> Result<PerFileEdges, Cancelled> {
    let mut ctx = JavaScan {
        cancellation,
        values: ValueScope::default(),
        annotation_owners: caches.annotation_owners,
        reads: caches.reads,
        java,
        graph,
        file,
        source: input.source,
        root: input.root(),
        class_ranges,
        return_type_cache: caches.method_return,
        anonymous_return_cache: caches.method_anonymous_return,
        file_return_cache: caches.file_return,
        input,
        retains_non_graph_inbound,
        edges: PerFileEdges::default(),
    };
    let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
    walk(input.root(), token, &mut ctx, &mut bindings);
    if cancellation.is_cancelled() {
        return Err(Cancelled);
    }
    Ok(ctx.edges)
}

struct JavaScan<'a> {
    cancellation: &'a CancellationToken,
    values: ValueScope,
    annotation_owners: Option<&'a dyn AnnotationOwnerLookup>,
    reads: &'a brokk_bifrost_core::analyzer::project_reads::ReadCapability,
    java: &'a dyn JavaSource,
    graph: &'a JavaGraphSource<'a>,
    file: &'a ProjectFile,
    source: &'a str,
    root: Node<'a>,
    class_ranges: ClassRangeIndex,
    return_type_cache: &'a MethodReturnCache,
    anonymous_return_cache: &'a MethodAnonymousReturnCache,
    file_return_cache: &'a FileReturnCache,
    input: &'a FileEdgeScanInput<'a>,
    retains_non_graph_inbound: bool,
    edges: PerFileEdges,
}

impl JavaScan<'_> {
    pub(super) fn value_name(
        &self,
        node: Node<'_>,
        bindings: &LocalInferenceEngine<String>,
    ) -> JavaValueName {
        self.values.classify(
            ValueSite {
                reads: self.reads,
                graph: self.graph,
                java: self.java,
                file: self.file,
                source: self.source,
                ranges: &self.class_ranges,
                bindings,
            },
            node,
        )
    }

    /// Resolve the nominal identity carried by a structured type node to its fqn.
    fn resolve_type_fqn(&self, token: QueryToken<'_>, node: Node<'_>) -> Option<String> {
        self.resolve_type(token, node)
            .into_unique()
            .map(|unit| unit.fq_name())
    }

    /// The fqn of an object creation's value type. An erroneous creation, whose
    /// own constructor call has no applicable target, has no value (#10089).
    fn creation_value_type_fqn(&self, token: QueryToken<'_>, creation: Node<'_>) -> Option<String> {
        let resolved = self.resolve_type_fqn(token, creation.child_by_field_name("type")?)?;
        (!self
            .java
            .creation_constructor_refused(self.file, self.source, creation))
        .then_some(resolved)
    }

    fn resolve_type<'tree>(&self, token: QueryToken<'_>, node: Node<'tree>) -> TerminalType<'tree> {
        resolve_full_type_from_node(
            node,
            self.source,
            |candidate| self.resolve_non_nested_type_resolution(token, candidate),
            |owner, name| self.resolve_nested_type(owner, name),
        )
    }

    fn resolve_non_nested_type_resolution(
        &self,
        token: QueryToken<'_>,
        node: Node<'_>,
    ) -> JavaUsageTypeResolution {
        resolve_non_nested_type_resolution_for_graph(
            self.java,
            token,
            self.graph,
            self.file,
            self.source,
            node,
        )
    }

    /// Record every class a type reference names. A segment that resolves
    /// uniquely is a proven edge; each viable candidate of a segment that
    /// competing bindings leave ambiguous is an unproven edge, so a type whose
    /// only reference is ambiguous is never reported dead (#22061). A candidate
    /// that cannot be the reference is never recorded.
    fn record_type_reference(&mut self, token: QueryToken<'_>, node: Node<'_>) {
        let segments = resolve_type_segments_with_ambiguity(
            node,
            self.source,
            |candidate| self.resolve_non_nested_type_resolution(token, candidate),
            |owner, name| self.resolve_nested_type(owner, name),
        );
        self.record_segments(segments);
    }

    fn selector_segments<'t>(
        &self,
        node: Node<'t>,
        token: QueryToken<'_>,
        bindings: Option<&LocalInferenceEngine<String>>,
    ) -> TypeSegments<'t> {
        let mut open = false;
        let mut segments = resolve_field_access_type_segments(
            node,
            self.source,
            self.java,
            self.graph,
            |base| {
                if bindings.is_some_and(|b| {
                    let value = self.value_name(base, b);
                    open = value == Open;
                    matches!(value, Bound(_)) || b.is_shadowed(node_text(base, self.source))
                }) {
                    Err(())
                } else {
                    Ok(self.resolve_non_nested_type_resolution(token, base))
                }
            },
            |qualified| self.resolve_realm_type_name(qualified),
        );
        if open {
            segments.demote_resolved_to_ambiguous();
        }
        segments
    }

    fn record_segments(&mut self, segments: TypeSegments<'_>) {
        for (resolved, segment) in &segments.resolved {
            self.record(resolved.fq_name(), *segment);
        }
        self.record_unproven_segments(segments);
    }

    /// Record an expression selector's type prefix. Its segments are
    /// `identifier` nodes in field or object slots, which the syntax
    /// classifier reads as members, so the proven type role is explicit.
    fn record_selector_segments(&mut self, segments: TypeSegments<'_>) {
        for (resolved, segment) in &segments.resolved {
            let (start, end) = (segment.start_byte(), segment.end_byte());
            let callee = resolved.fq_name();
            let Some(caller) = self.input.enclosing(start, end) else {
                continue;
            };
            if self.retains_non_graph_inbound && !self.input.is_caller(caller) {
                self.edges
                    .record_non_graph_inbound(self.input, callee.clone(), start, end);
            }
            self.edges
                .record_kind(self.input, callee, UsageReferenceKind::Type, start, end);
        }
        self.record_unproven_segments(segments);
    }

    fn record_unproven_segments(&mut self, mut segments: TypeSegments<'_>) {
        segments.expand_open(self.graph, self.source);
        for (candidate, segment) in segments.ambiguous {
            self.edges.record_unproven(
                self.input,
                candidate.fq_name(),
                segment.start_byte(),
                segment.end_byte(),
            );
        }
    }

    /// Resolve a spelled type name through Java's own import and package tiers,
    /// but against the *realm-aware* declaration index.
    ///
    /// `JavaAnalyzer::resolve_usage_type_name` resolves against the Java-only
    /// index, so a Java file naming a Kotlin or Scala class declared in the same
    /// workspace resolves to nothing and the reference is silently lost. Kotlin
    /// source could already resolve onto Java declarations; passing the merged
    /// index here is the return direction, and it is what makes a mixed
    /// Java/Kotlin workspace report call relationships both ways (#1239
    /// milestone 4). Java's visibility rules are unchanged — only the universe
    /// of declarations those rules search.
    fn resolve_realm_type_name(&self, components: &[String]) -> JavaUsageTypeResolution {
        resolve_java_usage_type_resolution_in(
            self.java,
            self.graph.token,
            self.graph.relational_definitions,
            self.file,
            components,
        )
    }

    fn resolve_nested_type(&self, owner: &CodeUnit, name: &str) -> JavaUsageTypeResolution {
        resolve_nested_type_for_owner(self.graph, owner, name)
    }

    fn record(&mut self, callee: String, node: Node<'_>) {
        let kind = if is_module_type_reference(node) {
            UsageReferenceKind::Type
        } else {
            classify_reference_node(node)
        };
        self.record_with_kind(callee, kind, node);
    }

    fn record_with_kind(&mut self, callee: String, kind: UsageReferenceKind, node: Node<'_>) {
        let start = node.start_byte();
        let end = node.end_byte();
        if let Some(caller) = self.input.enclosing(start, end) {
            if self.retains_non_graph_inbound && !self.input.is_caller(caller) {
                self.edges
                    .record_non_graph_inbound(self.input, callee.clone(), start, end);
            }
            self.edges.record_kind(self.input, callee, kind, start, end);
        } else if is_module_type_reference(node) {
            self.edges.record_with_caller_kind(
                self.input,
                CodeUnit::file_scope(self.file.clone()).fq_name(),
                callee,
                kind,
                start,
                end,
            );
        }
    }

    fn record_unproven(&mut self, name: &str, node: Node<'_>) {
        self.edges
            .record_unproven_name_at_node(self.input, name, node);
    }
}

impl JavaReturnTypeContext for JavaScan<'_> {
    fn read_capability(&self) -> &brokk_bifrost_core::analyzer::project_reads::ReadCapability {
        self.reads
    }

    fn java(&self) -> &dyn JavaSource {
        self.java
    }

    fn relational_definitions(
        &self,
    ) -> &dyn brokk_bifrost_core::analyzer::RelationalDefinitionFrontier {
        self.graph.relational_definitions
    }

    fn call_answering_units(&self, owner: &str, name: &str, arity: usize) -> Vec<CodeUnit> {
        let Some(owner) = self.graph.index.definitions(owner).next() else {
            return Vec::new();
        };
        self.graph
            .structural_members(owner.fq(), name)
            .into_iter()
            .filter(|unit| {
                unit.is_function()
                    && java_callable_arity(self.java, unit)
                        .is_none_or(|declared| declared.accepts(arity))
            })
            .collect()
    }

    fn file(&self) -> &ProjectFile {
        self.file
    }

    fn source(&self) -> &str {
        self.source
    }

    fn root(&self) -> Node<'_> {
        self.root
    }

    fn method_return_cache(&self) -> &MethodReturnCache {
        self.return_type_cache
    }

    fn method_anonymous_return_cache(&self) -> &MethodAnonymousReturnCache {
        self.anonymous_return_cache
    }

    fn file_return_cache(&self) -> &FileReturnCache {
        self.file_return_cache
    }
}

fn walk(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut JavaScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let mut state = (ctx, bindings, Vec::new());
    walk_tree_iterative(
        node,
        &mut state,
        |node, (ctx, bindings, exits)| {
            if ctx.cancellation.is_cancelled() {
                return TreeWalkAction::Stop;
            }
            if walk_enter(node, token, ctx, bindings) {
                exits.push(is_java_type_body(node.kind()));
                TreeWalkAction::DescendWithExit
            } else {
                TreeWalkAction::Descend
            }
        },
        |(ctx, bindings, exits)| {
            bindings.exit_scope();
            if exits.pop().unwrap() {
                ctx.values.depths.pop();
            }
        },
    );
}

fn walk_enter(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut JavaScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) -> bool {
    if let Some(statement) = java_enhanced_for_of_body(node) {
        seed_enhanced_for_binding(statement, token, ctx, bindings);
    }
    let enters_scope = is_java_variable_scope_node(node.kind());
    if enters_scope {
        bindings.enter_scope();
        if is_java_type_body(node.kind()) {
            ctx.values.depths.push(bindings.scope_depth());
        }
        seed_declarations(node, token, ctx, bindings);
    } else {
        seed_inline_declarations(node, token, ctx, bindings);
    }

    record_reference(node, token, ctx, bindings);
    enters_scope
}

fn record_reference(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) {
    match node.kind() {
        "annotation" | "marker_annotation" => {
            // A marker annotation has no elements, so it skips the element proof.
            let elements = (node.kind() == "annotation")
                .then(|| {
                    super::annotation_references_with_proof(
                        ctx.java,
                        ctx.graph,
                        ctx.file,
                        ctx.source,
                        node,
                        |owner, member| {
                            ctx.annotation_owners.is_none_or(|index| {
                                !annotation_owner_candidates(index.get(), owner, member).is_empty()
                            })
                        },
                        &|| !ctx.cancellation.is_cancelled(),
                    )
                })
                .flatten();
            if ctx.cancellation.is_cancelled() {
                return;
            }
            // Qualified names already go through the scoped type arm. For bare
            // names the ordinary import resolver can miss inherited members or
            // static imports. Use the same owner proof as the elements.
            if let Some(name) = super::annotation_name(node).filter(|n| n.kind() == "identifier") {
                let candidates = crate::java::graph_support::java_class_identifier_candidates(
                    ctx.graph.relational_definitions,
                    node_text(name, ctx.source),
                );
                if !candidates.is_empty() {
                    let proof;
                    let owner = match &elements {
                        Some(elements) => &elements.proof,
                        None => {
                            proof = super::annotation_owner_proof(
                                ctx.java,
                                ctx.graph,
                                ctx.file,
                                ctx.source,
                                node,
                                &|| !ctx.cancellation.is_cancelled(),
                            );
                            if ctx.cancellation.is_cancelled() {
                                return;
                            }
                            &proof
                        }
                    };
                    match owner {
                        super::AnnotationOwnerProof::Source { owner, .. } => {
                            // A bare annotation name is a type reference, whatever
                            // its syntactic parent classifies it as.
                            ctx.record_with_kind(owner.fq_name(), UsageReferenceKind::Type, name);
                        }
                        super::AnnotationOwnerProof::Gap { .. } => {
                            // The name can bind only what the file's own type
                            // tiers read, or a member type of that spelling
                            // (inherited, static-imported or local), which those
                            // tiers do not search. Each is an unproven edge, like
                            // the open tokens of `record_type_reference`.
                            let mut possible =
                                match ctx.resolve_non_nested_type_resolution(token, name) {
                                    JavaUsageTypeResolution::Unique(candidate) => vec![candidate],
                                    JavaUsageTypeResolution::Ambiguous(candidates) => candidates,
                                    JavaUsageTypeResolution::Missing => Vec::new(),
                                };
                            possible.extend(java_member_types_named(
                                ctx.graph.relational_definitions,
                                node_text(name, ctx.source),
                            ));
                            let mut possible =
                                possible.iter().map(CodeUnit::fq_name).collect::<Vec<_>>();
                            possible.sort();
                            possible.dedup();
                            for candidate in possible {
                                ctx.edges.record_unproven(
                                    ctx.input,
                                    candidate,
                                    name.start_byte(),
                                    name.end_byte(),
                                );
                            }
                        }
                        // Only a qualified name is provenance-only (mod.rs
                        // `provenance_only = components.len() > 1`).
                        super::AnnotationOwnerProof::ProvenanceOnly { .. } => {
                            unreachable!("a bare annotation name has one component")
                        }
                        // A route is a single-type import that no workspace
                        // declaration answers: the type is external.
                        super::AnnotationOwnerProof::Route { .. } => {}
                    }
                }
            }
            let Some(super::AnnotationReferences {
                owner_terminal,
                references,
                proof,
            }) = elements
            else {
                return;
            };
            for (anchor, implied) in references {
                if ctx.cancellation.is_cancelled() {
                    return;
                }
                let member = if implied {
                    "value"
                } else {
                    node_text(anchor, ctx.source)
                };
                let element = match &proof {
                    super::AnnotationOwnerProof::Source { owner, .. } => {
                        super::direct_annotation_element(ctx.graph, owner, member)
                    }
                    super::AnnotationOwnerProof::ProvenanceOnly { .. }
                    | super::AnnotationOwnerProof::Route { .. }
                    | super::AnnotationOwnerProof::Gap { .. } => {
                        super::AnnotationElement::Ambiguous
                    }
                };
                match element {
                    super::AnnotationElement::Unique(child) => {
                        let callee = child.fq_name();
                        let caller = ctx.input.enclosing(anchor.start_byte(), anchor.end_byte());
                        if let Some(caller) = caller {
                            let is_caller = ctx.input.is_caller(caller);
                            ctx.edges.record_with_caller_kind(
                                ctx.input,
                                caller.clone(),
                                callee.clone(),
                                classify_reference_node(anchor),
                                anchor.start_byte(),
                                anchor.end_byte(),
                            );
                            if !is_caller {
                                ctx.edges.record_unproven(
                                    ctx.input,
                                    callee,
                                    anchor.start_byte(),
                                    anchor.end_byte(),
                                );
                            }
                        } else {
                            ctx.edges.record_callee_site(
                                ctx.input,
                                None,
                                &callee,
                                anchor.start_byte(),
                            );
                            ctx.edges.record_unproven(
                                ctx.input,
                                callee,
                                anchor.start_byte(),
                                anchor.end_byte(),
                            );
                        }
                    }
                    super::AnnotationElement::Missing => {}
                    super::AnnotationElement::Ambiguous => {
                        ctx.edges.record_unproven_name_owner_filtered(
                            ctx.input,
                            member,
                            anchor.start_byte(),
                            anchor.end_byte(),
                            owner_terminal,
                            ctx.annotation_owners.map_or(&[], |index| {
                                annotation_owner_candidates(index.get(), owner_terminal, member)
                            }),
                        );
                    }
                }
            }
        }
        "object_creation_expression" => record_constructor_reference(node, token, ctx),
        // `new Foo()` and generics resolve via the type_identifier children, so
        // a scoped parent handles all of its semantic type segments (avoids
        // double counting while retaining outer-owner references).
        "type_identifier" | "scoped_identifier" | "scoped_type_identifier" => {
            if is_non_type_module_reference(node) {
                return;
            }
            if node.parent().is_some_and(|parent| {
                matches!(
                    parent.kind(),
                    "scoped_type_identifier" | "scoped_identifier"
                )
            }) || is_ignored_type_context(node)
            {
                return;
            }
            ctx.record_type_reference(token, node);
        }
        "identifier" if is_module_type_reference(node) => {
            ctx.record_type_reference(token, node);
        }
        "identifier" if is_record_pattern_type_reference(node) => {
            ctx.record_type_reference(token, node);
        }
        "identifier"
            if java_field_access_is_selector_object(node)
                || node.parent().is_some_and(|parent| {
                    method_reference_parts(parent).is_some_and(|(receiver, _)| receiver == node)
                }) =>
        {
            // A bare selector has no field-access segments to demote.
            // Retain its possible type even in graph-only scans.
            let open = !bindings.is_shadowed(node_text(node, ctx.source))
                && ctx.value_name(node, bindings) == Open;
            if !open && !ctx.retains_non_graph_inbound {
                return;
            }
            // Treat a bare qualifier as a name in a type position.
            // Ignore value bindings: missing evidence would report the type dead.
            let resolution = ctx.resolve_non_nested_type_resolution(token, node);
            let candidates = match resolution {
                JavaUsageTypeResolution::Unique(candidate) => vec![candidate],
                JavaUsageTypeResolution::Ambiguous(candidates) => candidates,
                JavaUsageTypeResolution::Missing => Vec::new(),
            };
            for candidate in candidates {
                if open {
                    ctx.edges.record_unproven(
                        ctx.input,
                        candidate.fq_name(),
                        node.start_byte(),
                        node.end_byte(),
                    );
                    continue;
                }
                ctx.edges.record_non_graph_inbound(
                    ctx.input,
                    candidate.fq_name(),
                    node.start_byte(),
                    node.end_byte(),
                );
            }
        }
        "method_invocation" => {
            let Some(name_node) = node.child_by_field_name("name") else {
                return;
            };
            let name = node_text(name_node, ctx.source);
            if name.is_empty() {
                return;
            }
            // Same-owner (self/this receiver, implicit-this, or own-type static)
            // calls are excluded from proven usage-graph / dead-code inbound
            // edges, uniformly with Rust/C++/JS-TS (#1014 facet B). They are
            // recorded as unproven inbound rather than dropped, matching Rust: a
            // method reachable only through same-owner calls is reported as
            // inconclusive (its receivers could not be proven external), never
            // confidently dead.
            let is_same_owner =
                method_invocation_receiver_is_same_owner(node, token, ctx, bindings);
            route_same_owner(
                ctx,
                is_same_owner,
                |ctx| ctx.record_unproven(name, name_node),
                |ctx| {
                    // The receiver's nominal type is where the *name* is
                    // written, not necessarily where the method is declared.
                    // Formatting `{receiver owner}.{name}` therefore named a
                    // type that declares nothing whenever the receiver inherits
                    // the method, and `record` drops a callee that is not a
                    // node -- so the call left the graph entirely (#2044:
                    // Guava's `ImmutableSupplier.get` and
                    // `ImmutableList.internalArray`).
                    let object = node.child_by_field_name("object");
                    match method_owner_fqn(node, token, ctx, bindings) {
                        Some(owner) => match method_callee(&owner, name, ctx) {
                            MethodCallee::Resolved(callee) => {
                                let arity = argument_list_arity(node);
                                if object.is_none_or(|object| {
                                    receiver_binds_callee(object, &callee, ctx, |unit| {
                                        unit.is_function()
                                            && java_callable_arity(ctx.java, unit)
                                                .is_none_or(|declared| declared.accepts(arity))
                                    })
                                }) {
                                    ctx.record(callee, name_node);
                                } else {
                                    ctx.record_unproven(name, name_node);
                                }
                            }
                            // No workspace declaration answers the name: the
                            // receiver's type is known, but the method comes
                            // from outside the workspace. Keeping the nominal
                            // callee is what it always was, and it names no
                            // node, so it invents nothing.
                            MethodCallee::Undeclared => {
                                ctx.record(format!("{owner}.{name}"), name_node)
                            }
                            MethodCallee::Ambiguous | MethodCallee::Unresolved => {
                                ctx.record_unproven(name, name_node)
                            }
                        },
                        None => ctx.record_unproven(name, name_node),
                    }
                },
            );
        }
        "method_reference" => {
            if let Some(receiver) = constructor_method_reference_receiver(node) {
                record_constructor_reference_for_type(receiver, token, node, ctx);
                return;
            }
            let Some((receiver, member_node)) = method_reference_parts(node) else {
                return;
            };
            if receiver.kind() == "field_access" {
                ctx.record_selector_segments(ctx.selector_segments(
                    receiver,
                    token,
                    Some(bindings),
                ));
            }
            let member = node_text(member_node, ctx.source);
            if member.is_empty() {
                return;
            }
            // The same resolution as an invocation. A method reference names no
            // arguments, so it can only ever bind what the receiver's static
            // type provides -- exactly the question `method_callee` answers.
            // Unlike an invocation, a reference whose member no workspace
            // declaration answers stays unproven rather than nominal: there is
            // no receiver-typed call to attribute to an outside declaration.
            if let Some(owner) = receiver_type_fqn(receiver, token, ctx, bindings)
                && let MethodCallee::Resolved(callee) = method_callee(&owner, member, ctx)
                && receiver_binds_callee(receiver, &callee, ctx, CodeUnit::is_function)
            {
                ctx.record(callee, member_node);
            } else {
                ctx.record_unproven(member, member_node);
            }
        }
        "field_access" => {
            let Some(field_node) = node.child_by_field_name("field") else {
                return;
            };
            let field = node_text(field_node, ctx.source);
            let Some(object) = node.child_by_field_name("object") else {
                return;
            };
            if let Some(selector) = selector_to_record(node)
                && selector.kind() == "field_access"
            {
                ctx.record_selector_segments(ctx.selector_segments(
                    selector,
                    token,
                    Some(bindings),
                ));
            }
            if !field.is_empty()
                && receiver_type_fqn(object, token, ctx, bindings).is_none()
                && node
                    .parent()
                    .and_then(constructor_method_reference_receiver)
                    != Some(node)
            {
                ctx.record_unproven(field, field_node);
            }
        }
        _ => {}
    }
}

impl TypeSegments<'_> {
    // A token after an ambiguous prefix has no known owner. It may
    // name any member type of that spelling, including inherited types.
    fn expand_open(&mut self, graph: &JavaGraphSource<'_>, source: &str) {
        for segment in self.open.drain(..) {
            self.ambiguous.extend(
                java_member_types_named(graph.relational_definitions, node_text(segment, source))
                    .into_iter()
                    .map(|unit| (unit, segment)),
            );
        }
    }
}

fn record_constructor_reference(node: Node<'_>, token: QueryToken<'_>, ctx: &mut JavaScan<'_>) {
    let Some(type_node) = node.child_by_field_name("type") else {
        return;
    };
    record_constructor_reference_for_type(type_node, token, node, ctx);
}

fn record_constructor_reference_for_type(
    type_node: Node<'_>,
    token: QueryToken<'_>,
    reference_node: Node<'_>,
    ctx: &mut JavaScan<'_>,
) {
    let resolution = if type_node.kind() == "field_access" {
        let Some(field) = type_node.child_by_field_name("field") else {
            return;
        };
        let mut segments = ctx.selector_segments(type_node, token, None);
        // Retain every prefix as type evidence. Only the terminal can name a constructor.
        let mut terminal = TypeSegments::default();
        if segments
            .resolved
            .last()
            .is_some_and(|(_, part)| *part == field)
        {
            terminal.resolved.extend(segments.resolved.last().cloned());
        }
        segments.ambiguous.retain(|(unit, part)| {
            if *part == field {
                terminal.ambiguous.push((unit.clone(), *part));
                false
            } else {
                true
            }
        });
        if segments.open.last() == Some(&field) {
            terminal.open.extend(segments.open.pop());
        }
        ctx.record_selector_segments(segments);
        terminal.terminal(field)
    } else {
        ctx.resolve_type(token, type_node)
    };
    let owner = match resolution {
        TerminalType::Unique(owner) => owner,
        TerminalType::Missing => return,
        TerminalType::Ambiguous(mut segments) => {
            // A constructor reference may be the only inbound site for
            // both the class and its declared constructor.
            segments.expand_open(ctx.graph, ctx.source);
            for (candidate, segment) in segments.ambiguous {
                ctx.edges.record_unproven(
                    ctx.input,
                    candidate.fq_name(),
                    segment.start_byte(),
                    segment.end_byte(),
                );
                if let Some(constructor) = declared_constructor(&candidate, ctx) {
                    ctx.edges.record_unproven(
                        ctx.input,
                        constructor,
                        reference_node.start_byte(),
                        reference_node.end_byte(),
                    );
                }
            }
            return;
        }
    };
    if type_node.kind() != "field_access" {
        ctx.record(owner.fq_name(), type_node);
    }
    if let Some(constructor) = declared_constructor(&owner, ctx) {
        ctx.record(constructor, reference_node);
    }
}

fn declared_constructor(owner: &CodeUnit, ctx: &JavaScan<'_>) -> Option<String> {
    ctx.graph
        .structural_members(owner.fq(), owner.identifier())
        .iter()
        .any(|candidate| {
            if !candidate.is_function() || candidate.is_synthetic() {
                return false;
            }
            // The edge targets the constructor family. Its alternatives need
            // not agree on a single callable signature.
            let metadata = ctx.java.signature_metadata(candidate);
            metadata.is_empty()
                || metadata
                    .iter()
                    .any(|alternative| alternative.callable_is_constructor())
        })
        .then(|| format!("{}.{}", owner.fq_name(), owner.identifier()))
}

/// Which declaration a member named on a receiver of a given static type
/// actually is -- the one seam both the invocation and the method-reference
/// arms resolve through.
enum MethodCallee {
    /// Exactly one declaration answers the member.
    Resolved(String),
    /// The receiver's own type declares nothing of that name and more than one
    /// supertype at the nearest declaring level does, so no owner can be
    /// chosen without guessing.
    Ambiguous,
    /// No declaration in this workspace answers the member. The receiver's
    /// type resolved; the method it names did not.
    Undeclared,
    /// Canonical owner metadata was missing or conflicting, so hierarchy
    /// preference could not establish a safe callee.
    Unresolved,
}

/// Java binds a member to the nearest declaration the receiver's static type
/// provides (JLS 15.12.2): the type's own declaration first, and only then the
/// one it inherits. The per-symbol inverse scan already applies exactly this
/// rule -- `receiver_type_matches_target` answers `Incompatible` as soon as the
/// receiver's own type declares a matching method -- so an override binds the
/// override, and the declaration it overrides keeps only its
/// override-declaration link, never the call.
///
/// Ancestors are compared by fully qualified name because that is the identity
/// an edge is keyed by. One declaration compiled into two source trees (Guava
/// ships `com.google.common.base.Supplier` under both `guava/` and
/// `android/guava/`) is one callee, not an ambiguity.
fn method_callee(owner_fq_name: &str, member: &str, ctx: &JavaScan<'_>) -> MethodCallee {
    let Some(owner) = ctx.graph.index.definitions(owner_fq_name).next() else {
        return MethodCallee::Undeclared;
    };
    if ctx
        .graph
        .structural_members(owner.fq(), member)
        .iter()
        .any(CodeUnit::is_function)
    {
        return MethodCallee::Resolved(format!("{owner_fq_name}.{member}"));
    }
    let Some(provider) = ctx.graph.hierarchy else {
        return MethodCallee::Unresolved;
    };
    let declares = |scope: &CodeUnit| {
        Ok(ctx
            .graph
            .structural_members(scope.fq(), member)
            .iter()
            .any(CodeUnit::is_function))
    };
    let declaring =
        match java_nearest_declaring_ancestors(ctx.graph.index, provider, &owner, declares) {
            Ok(Some(declaring)) => declaring,
            Ok(None) => return MethodCallee::Undeclared,
            Err(JavaHierarchyFactError::MetadataUnavailable) => return MethodCallee::Unresolved,
        };
    let mut owners: Vec<String> = declaring.iter().map(CodeUnit::fq_name).collect();
    owners.sort();
    owners.dedup();
    match owners.len() {
        1 => MethodCallee::Resolved(format!("{}.{member}", owners[0])),
        _ => MethodCallee::Ambiguous,
    }
}

/// Whether a method invocation's receiver is a same-owner receiver: an
/// unqualified (implicit-this) call, an explicit `this` receiver, or the owner
/// type itself for an own-type static call. A `super` receiver, or a call
/// through a differently-named variable/type, stays external (#1014 facet B).
///
/// A `super` receiver is never same-owner: it reads the direct superclass of
/// the class body holding the call (JLS 15.12.1, #9703), and a class cannot
/// extend itself, so the callee is always another type's member.
fn method_invocation_receiver_is_same_owner(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    let Some(enclosing_owner) = ctx.class_ranges.enclosing(node.start_byte()) else {
        return false;
    };
    match node.child_by_field_name("object") {
        // Unqualified call: implicit-this on the current instance.
        None => true,
        Some(object) => match object.kind() {
            "this" => true,
            "super" => false,
            "identifier" | "type_identifier" | "scoped_type_identifier" | "generic_type" => {
                if ctx.value_name(object, bindings) != Absent
                    || bindings.is_shadowed(node_text(object, ctx.source))
                {
                    return false;
                }
                // Own-type static call: the receiver resolves to the enclosing
                // class's own type.
                ctx.resolve_type_fqn(token, object)
                    .is_some_and(|receiver_fqn| receiver_fqn == enclosing_owner)
            }
            _ => false,
        },
    }
}

/// The fqn of the type that owns a method invocation: the receiver's type, or —
/// for an unqualified call — the enclosing class (`this`/inherited).
fn method_owner_fqn(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> Option<String> {
    method_owner_fqn_at_depth(node, token, ctx, bindings, 0)
}

fn method_owner_fqn_at_depth(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
    depth: usize,
) -> Option<String> {
    match node.child_by_field_name("object") {
        Some(object) => receiver_type_fqn_at_depth(object, token, ctx, bindings, depth + 1),
        None => ctx
            .class_ranges
            .enclosing(node.start_byte())
            .map(str::to_string),
    }
}

/// The fqn of a receiver expression's type, for the shapes that resolve without
/// return-type inference.
fn receiver_type_fqn(
    object: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> Option<String> {
    receiver_type_fqn_at_depth(object, token, ctx, bindings, 0)
}

fn receiver_type_fqn_at_depth(
    object: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
    depth: usize,
) -> Option<String> {
    match object.kind() {
        "identifier" => {
            let name = node_text(object, ctx.source);
            match ctx.value_name(object, bindings) {
                Bound(Binding::Engine) => single_precise_binding(bindings, name),
                // A typed local resolves to its type; a root seed that value
                // classification ignores still blocks the type reading.
                Absent => single_precise_binding(bindings, name).or_else(|| {
                    (!bindings.is_shadowed(name))
                        .then(|| ctx.resolve_type_fqn(token, object))
                        .flatten()
                }),
                _ => None,
            }
        }
        "this" => ctx
            .class_ranges
            .enclosing(object.start_byte())
            .map(str::to_string),
        "super" => superclass_fqn(object, ctx),
        "type_identifier" | "scoped_identifier" | "scoped_type_identifier" | "generic_type" => {
            ctx.resolve_type_fqn(token, object)
        }
        "field_access" => {
            terminal_selector_type(object, ctx.selector_segments(object, token, Some(bindings)))
                .ok()
                .flatten()
                .map(|owner| owner.fq_name())
        }
        "object_creation_expression" => ctx.creation_value_type_fqn(token, object),
        "method_invocation" => {
            match receiver_type_outcome_at_depth(object, token, ctx, bindings, depth) {
                ReceiverAnalysisOutcome::Precise(values) if values.len() == 1 => {
                    values.into_iter().next()
                }
                ReceiverAnalysisOutcome::Precise(_)
                | ReceiverAnalysisOutcome::Incomplete { .. }
                | ReceiverAnalysisOutcome::Ambiguous(_)
                | ReceiverAnalysisOutcome::Unsupported { .. }
                | ReceiverAnalysisOutcome::Stopped { .. }
                | ReceiverAnalysisOutcome::ExceededBudget { .. }
                | ReceiverAnalysisOutcome::Unknown => None,
            }
        }
        _ => None,
    }
}

/// The fqn of the class an explicit `super` receiver reads (#9703).
///
/// `super.m()`, `super.f` and `super::m` read the direct superclass of the
/// class body that lexically contains them (JLS 15.11.2, 15.12.1, 15.13.1),
/// never the enclosing class itself. `java.lang.Object`, `java.lang.Enum`,
/// `java.lang.Record` and a superclass declared outside the workspace name no
/// class whose members this workspace can attribute, so they type nothing.
fn superclass_fqn(object: Node<'_>, ctx: &JavaScan<'_>) -> Option<String> {
    let site_class = ctx.class_ranges.enclosing_unit(object.start_byte())?;
    let hierarchy = ctx.graph.hierarchy?;
    match super_receiver_superclass(object, site_class, ctx.graph.index, hierarchy)? {
        JavaSuperclass::Indexed(superclass) => Some(superclass.fq_name()),
        JavaSuperclass::Implicit | JavaSuperclass::Open => None,
    }
}

/// Whether the receiver at `receiver` binds `callee_fqn` as a proven callee
/// (#9703).
///
/// A `super` receiver reads the direct superclass of the class body that holds
/// it (JLS 15.12.1, 15.13.1), and JLS 6.6.1 still decides what that body may
/// name: an inaccessible nearest declaration is not a callee the site binds, so
/// the edge stays unproven instead of proven. Every other receiver is
/// unchanged, and so is a callee the workspace indexes no declaration for -- a
/// nominal callee that names no node is dropped anyway, so only a declaration
/// that really exists and really is inaccessible turns into unproven evidence.
///
/// This graph names a callee by its fqn, so every overload of the name is the
/// same callee here. `applicable` keeps the declarations the site could select
/// (a call's arity, a method reference's methods, a field access's fields), and
/// the site binds the callee only when every one of them is accessible. With a
/// public `m()` and a private `m(int)`, `super.m()` is proven and `super.m(1)`
/// is not; an applicable set that mixes accessible and inaccessible overloads
/// stays unproven instead of depending on index order (the per-seed scan
/// checks the exact declaration it seeds).
fn receiver_binds_callee(
    receiver: Node<'_>,
    callee_fqn: &str,
    ctx: &JavaScan<'_>,
    applicable: impl Fn(&CodeUnit) -> bool,
) -> bool {
    if receiver.kind() != "super" {
        return true;
    }
    let Some(site_class) = ctx.class_ranges.enclosing_unit(receiver.start_byte()) else {
        return false;
    };
    ctx.graph
        .index
        .definitions(callee_fqn)
        .filter(|member| applicable(member))
        .all(|member| super_member_is_accessible(ctx.graph.index, &member, site_class))
}

fn seed_declarations(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    for declaration in java_scope_declarations(node) {
        match declaration {
            JavaScopeDeclaration::MethodParameter(parameter)
                if parameter.kind() == "formal_parameter" =>
            {
                seed_typed_binding(parameter, token, ctx, bindings);
            }
            JavaScopeDeclaration::MethodParameter(_) => {}
            JavaScopeDeclaration::CatchParameter(parameter) => {
                seed_typed_binding(parameter, token, ctx, bindings);
            }
            // Seeded when the walk reaches the contained statement, the name's
            // whole scope (`seed_enhanced_for_binding`).
            JavaScopeDeclaration::EnhancedForName(_) => {}
        }
    }
    for component in java_record_body_parameters(node) {
        seed_typed_binding(component, token, ctx, bindings);
    }
}

fn seed_inline_declarations(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    match node.kind() {
        "local_variable_declaration" | "field_declaration" => {
            seed_variable_declaration(node, token, ctx, bindings)
        }
        "formal_parameter" if !is_java_record_component(node) => {
            seed_typed_binding(node, token, ctx, bindings)
        }
        _ => {}
    }
}

fn seed_variable_declaration(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let type_node = node.child_by_field_name("type");
    let inferred = node.kind() == "local_variable_declaration"
        && type_node
            .is_some_and(|ty| ty.kind() == "type_identifier" && node_text(ty, ctx.source) == "var");
    let resolved_type = type_node
        .filter(|ty| {
            !inferred
                && !(ty.kind() == "type_identifier"
                    && crate::java::graph_support::java_type_parameter_in_scope(
                        *ty,
                        ctx.source,
                        node_text(*ty, ctx.source),
                    )
                    .is_some())
        })
        .and_then(|ty| ctx.resolve_type_fqn(token, ty));
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.kind() != "variable_declarator" {
            continue;
        }
        let Some(name) = child.child_by_field_name("name") else {
            continue;
        };
        let binding_name = node_text(name, ctx.source);
        if binding_name.is_empty() {
            continue;
        }
        if let Some(fqn) = resolved_type.as_ref() {
            bindings.seed_or_shadow(binding_name.to_string(), Some(fqn.clone()));
            continue;
        }
        let target = match inferred
            .then(|| child.child_by_field_name("value"))
            .flatten()
            .map(|value| receiver_type_outcome(value, token, ctx, bindings))
        {
            Some(ReceiverAnalysisOutcome::Precise(values)) if values.len() == 1 => {
                Some(values[0].clone())
            }
            Some(
                ReceiverAnalysisOutcome::Precise(_)
                | ReceiverAnalysisOutcome::Incomplete { .. }
                | ReceiverAnalysisOutcome::Ambiguous(_)
                | ReceiverAnalysisOutcome::Unsupported { .. }
                | ReceiverAnalysisOutcome::Stopped { .. }
                | ReceiverAnalysisOutcome::ExceededBudget { .. }
                | ReceiverAnalysisOutcome::Unknown,
            )
            | None => None,
        };
        bindings.seed_or_shadow(binding_name.to_string(), target);
    }
}

fn seed_typed_binding(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let Some(name) = node.child_by_field_name("name") else {
        return;
    };
    let binding_name = node_text(name, ctx.source);
    if binding_name.is_empty() {
        return;
    }
    let resolved = java_declared_binding_type(node)
        .and_then(|type_node| ctx.resolve_type_fqn(token, type_node));
    bindings.seed_or_shadow(binding_name.to_string(), resolved);
}

/// Seed an enhanced-for variable with its declared type, or as an untyped
/// shadow when that type is not its value's type (`java_enhanced_for_value_type`).
fn seed_enhanced_for_binding(
    statement: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let Some(name) = statement.child_by_field_name("name") else {
        return;
    };
    let resolved = java_enhanced_for_value_type(statement, ctx.source)
        .and_then(|type_node| ctx.resolve_type_fqn(token, type_node));
    bindings.seed_or_shadow(node_text(name, ctx.source).to_string(), resolved);
}

fn single_precise_binding(bindings: &LocalInferenceEngine<String>, name: &str) -> Option<String> {
    brokk_bifrost_core::analyzer::usages::inverted_edges::unique_precise(bindings, name)
}

fn receiver_type_outcome(
    expression: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> ReceiverAnalysisOutcome<String> {
    receiver_type_outcome_at_depth(expression, token, ctx, bindings, 0)
}

fn receiver_type_outcome_at_depth(
    expression: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
    depth: usize,
) -> ReceiverAnalysisOutcome<String> {
    if depth > METHOD_RECEIVER_CHAIN_LIMIT {
        return ReceiverAnalysisOutcome::ExceededBudget {
            limit: METHOD_RECEIVER_CHAIN_LIMIT_NAME,
        };
    }
    match expression.kind() {
        "object_creation_expression" => ctx
            .creation_value_type_fqn(token, expression)
            .map(|fqn| ReceiverAnalysisOutcome::Precise(vec![fqn]))
            .unwrap_or(ReceiverAnalysisOutcome::Unknown),
        "method_invocation" => {
            method_invocation_return_type_outcome(expression, token, ctx, bindings, depth)
        }
        "identifier" => {
            let name = node_text(expression, ctx.source);
            (ctx.value_name(expression, bindings) == Bound(Binding::Engine))
                .then(|| single_precise_binding(bindings, name))
                .flatten()
                .map(|fqn| ReceiverAnalysisOutcome::Precise(vec![fqn]))
                .unwrap_or(ReceiverAnalysisOutcome::Unknown)
        }
        "ternary_expression" | "conditional_expression" => {
            let outcomes: Vec<_> = ["consequence", "alternative"]
                .into_iter()
                .filter_map(|field| expression.child_by_field_name(field))
                .map(|branch| receiver_type_outcome_at_depth(branch, token, ctx, bindings, depth))
                .collect();
            merge_receiver_type_outcomes(outcomes)
        }
        "parenthesized_expression" => expression
            .named_child(0)
            .map(|child| receiver_type_outcome_at_depth(child, token, ctx, bindings, depth))
            .unwrap_or(ReceiverAnalysisOutcome::Unknown),
        _ => ReceiverAnalysisOutcome::Unknown,
    }
}

fn method_invocation_return_type_outcome(
    invocation: Node<'_>,
    token: QueryToken<'_>,
    ctx: &JavaScan<'_>,
    bindings: &LocalInferenceEngine<String>,
    depth: usize,
) -> ReceiverAnalysisOutcome<String> {
    if depth > METHOD_RECEIVER_CHAIN_LIMIT {
        return ReceiverAnalysisOutcome::ExceededBudget {
            limit: METHOD_RECEIVER_CHAIN_LIMIT_NAME,
        };
    }
    let Some(name_node) = invocation.child_by_field_name("name") else {
        return ReceiverAnalysisOutcome::Unknown;
    };
    let name = node_text(name_node, ctx.source);
    if name.is_empty() {
        return ReceiverAnalysisOutcome::Unknown;
    }
    let Some(owner) = method_owner_fqn_at_depth(invocation, token, ctx, bindings, depth) else {
        return ReceiverAnalysisOutcome::Unknown;
    };
    method_return_type_for_owner_fqn(&owner, token, name, argument_list_arity(invocation), ctx)
}
