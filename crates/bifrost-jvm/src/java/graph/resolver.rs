use super::JavaGraphSource;
use super::extractor::{MethodCallReturnCacheKey, ScanCtx};
use super::hits::{enclosing_context, enclosing_context_uncached};
use super::return_type::{
    FileReturnCache, JavaReturnTypeContext, LexicalTypeResolution, METHOD_RECEIVER_CHAIN_LIMIT,
    MethodAnonymousReturnCache, MethodReturnCache, is_java_nominal_type_node,
    java_call_answering_units, java_lexical_type_from_declaration, java_lexical_type_from_node,
    java_type_name_components, merge_receiver_type_outcomes,
    method_anonymous_return_type_for_owner_fqn, method_return_type_for_owner_fqns,
};
use crate::java::graph_support::{
    JavaSource, JavaUsageTypeResolution, java_callable_facts, java_method_reference_parts,
    resolve_java_canonical_type_components_in, resolve_java_usage_type_components_in,
    resolve_java_usage_type_resolution_in,
};
use crate::java::hierarchy::{
    JavaHierarchyFactError, JavaSuperclass, java_nearest_declaring_ancestors,
    java_super_member_is_accessible, java_super_receiver_class, java_superclass_form,
};
use crate::java::imports::static_import_path;
use brokk_bifrost_core::analyzer::CodeUnitIndex;
use brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider;
use brokk_bifrost_core::analyzer::model::{
    CallableArity, CodeUnit, ProjectFile, SignatureMetadata,
};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
pub use brokk_bifrost_core::analyzer::usages::common::node_text;
use brokk_bifrost_core::analyzer::usages::local_inference::LocalInferenceEngine;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverAnalysisOutcome;
use brokk_bifrost_core::hash::HashSet;
use tree_sitter::Node;

pub(super) fn method_reference_parts(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    let (receiver, member) = java_method_reference_parts(node)?;
    (member.kind() == "identifier").then_some((receiver, member))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Type,
    Constructor,
    Method,
    Field,
}

pub struct TargetSpec {
    pub target: CodeUnit,
    pub targets: HashSet<CodeUnit>,
    pub kind: TargetKind,
    pub owner: CodeUnit,
    pub receiver_owner_fq_names: HashSet<String>,
    pub member_name: String,
    pub callable_arities: Option<HashSet<CallableArity>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ReceiverTargetMatch {
    Matched,
    Incompatible,
    Unresolved,
}

impl TargetSpec {
    pub fn kind_for_target(analyzer: &dyn JavaSource, target: &CodeUnit) -> Option<TargetKind> {
        if target.is_class() {
            return Some(TargetKind::Type);
        }
        let owner = analyzer.parent_of(target)?;
        let kind = if target.is_field() {
            Some(TargetKind::Field)
        } else {
            let facts = java_callable_facts(analyzer, target)?;
            Some(if facts.is_constructor {
                TargetKind::Constructor
            } else {
                TargetKind::Method
            })
        };
        kind.filter(|_| owner.is_class())
    }

    pub fn from_target(analyzer: &dyn JavaSource, target: &CodeUnit) -> Option<Self> {
        let kind = Self::kind_for_target(analyzer, target)?;
        if kind == TargetKind::Type {
            let fq_name = target.fq_name();
            return Some(Self {
                target: target.clone(),
                targets: HashSet::from_iter([target.clone()]),
                kind: TargetKind::Type,
                owner: target.clone(),
                receiver_owner_fq_names: [fq_name].into_iter().collect(),
                member_name: target.identifier().to_string(),
                callable_arities: None,
            });
        }
        let owner = analyzer.parent_of(target)?;
        Some(Self {
            target: target.clone(),
            targets: HashSet::from_iter([target.clone()]),
            kind,
            receiver_owner_fq_names: HashSet::from_iter([owner.fq_name()]),
            owner,
            member_name: target.identifier().to_string(),
            callable_arities: if kind == TargetKind::Method || kind == TargetKind::Constructor {
                Some(HashSet::from_iter([java_callable_arity(analyzer, target)?]))
            } else {
                None
            },
        })
    }
}

/// Return the receiver type of a constructor method reference such as
/// `Request::new`. Tree-sitter models `new` as an unnamed keyword child, so it
/// cannot be recovered through the named-child method-reference helper used for
/// ordinary `Type::method` references.
pub fn constructor_method_reference_receiver(node: Node<'_>) -> Option<Node<'_>> {
    let (receiver, terminal) = java_method_reference_parts(node)?;
    (terminal.kind() == "new").then_some(receiver)
}

fn java_owner_declares_matching_method(
    ctx: &ScanCtx<'_>,
    owner: &CodeUnit,
    target: &CodeUnit,
) -> bool {
    ctx.graph
        .structural_members(owner.fq(), target.identifier())
        .iter()
        .any(|unit| unit.is_function() && java_method_signatures_match(ctx.java, target, unit))
}

pub fn java_method_signatures_match(
    analyzer: &dyn JavaSource,
    target: &CodeUnit,
    candidate: &CodeUnit,
) -> bool {
    let Some(target_facts) = java_callable_facts(analyzer, target) else {
        return false;
    };
    let Some(candidate_facts) = java_callable_facts(analyzer, candidate) else {
        return false;
    };
    if target_facts.is_constructor != candidate_facts.is_constructor
        || target_facts.is_static != candidate_facts.is_static
    {
        return false;
    }
    match (target.signature(), candidate.signature()) {
        (Some(target), Some(candidate)) => {
            normalize_java_signature(target) == normalize_java_signature(candidate)
        }
        _ => {
            target_facts.arity == candidate_facts.arity
                && match (
                    &target_facts.parameter_types,
                    &candidate_facts.parameter_types,
                ) {
                    (Some(target), Some(candidate)) => target == candidate,
                    _ => true,
                }
        }
    }
}

pub fn java_callable_arity(analyzer: &dyn JavaSource, unit: &CodeUnit) -> Option<CallableArity> {
    java_callable_facts(analyzer, unit).map(|facts| facts.arity)
}

/// The declared type of a field, when every canonical metadata alternative
/// agrees on the source-owned value. Missing or disagreeing alternatives are
/// unavailable; callers must not recover the type from a rendered signature.
pub fn java_field_type_text_from_metadata(metadata: &[SignatureMetadata]) -> Option<String> {
    let first = metadata.first()?.return_type_text()?;
    metadata
        .iter()
        .all(|alternative| alternative.return_type_text() == Some(first))
        .then(|| first.to_owned())
}

/// Every alternative must agree on the structured nominal field type.
pub fn java_field_type_name_from_metadata<'a>(
    unit: &CodeUnit,
    metadata: &'a [SignatureMetadata],
) -> Option<&'a brokk_bifrost_core::analyzer::model::StructuredTypeName> {
    if brokk_bifrost_core::analyzer::common::language_for_file(unit.source())
        != brokk_bifrost_core::analyzer::model::Language::Java
    {
        return None;
    }
    let first = metadata.first()?.return_type_identity()?;
    metadata
        .iter()
        .all(|row| row.return_type_identity() == Some(first))
        .then_some(first)?
        .nominal_name()
}

fn normalize_java_signature(signature: &str) -> String {
    signature.chars().filter(|ch| !ch.is_whitespace()).collect()
}

pub fn seed_class_binding(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    graph: &JavaGraphSource<'_>,
    file: &ProjectFile,
    spec: &TargetSpec,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let owner_components = vec![spec.owner.identifier().to_string()];
    if spec.kind == TargetKind::Type
        || resolve_java_usage_type_components_in(
            java,
            token,
            graph.relational_definitions,
            file,
            &owner_components,
        )
        .is_some_and(|resolved| resolved.fq_name() == spec.owner.fq_name())
    {
        bindings.seed_symbol(spec.owner.identifier().to_string(), spec.owner.fq_name());
    }
}

impl JavaReturnTypeContext for ScanCtx<'_> {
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
        self.method_return_cache
    }

    fn method_anonymous_return_cache(&self) -> &MethodAnonymousReturnCache {
        self.method_anonymous_return_cache
    }

    fn file_return_cache(&self) -> &FileReturnCache {
        self.file_return_cache
    }
}

pub fn receiver_matches_target(
    receiver: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
) -> ReceiverTargetMatch {
    match receiver.kind() {
        "identifier" => {
            let name = node_text(receiver, ctx.source);
            match ctx.bindings.resolve_symbol(name).as_precise() {
                Some(targets) => receiver_fq_names_match_target(targets.iter(), token, ctx),
                // A simple name that declares no value here can still name a
                // type: `InstanceMode.MANAGER` written inside `InstanceMode`
                // reads a nested type the file scope alone cannot name, so the
                // lexical chain has to answer it.
                None if !ctx.bindings.is_shadowed(name) => {
                    implicit_field_value_type(receiver, token, ctx)
                        .or_else(|| resolve_type_from_node(receiver, token, ctx))
                        .map(|resolved| receiver_type_matches_target(&resolved, token, ctx))
                        .unwrap_or(ReceiverTargetMatch::Unresolved)
                }
                None => ReceiverTargetMatch::Unresolved,
            }
        }
        "type_identifier" | "scoped_type_identifier" | "generic_type" => {
            resolve_type_from_node(receiver, token, ctx)
                .map(|resolved| receiver_type_matches_target(&resolved, token, ctx))
                .unwrap_or(ReceiverTargetMatch::Unresolved)
        }
        "object_creation_expression" => {
            let matched = receiver
                .child_by_field_name("type")
                .and_then(|type_node| resolve_type_from_node(type_node, token, ctx))
                .map(|resolved| receiver_type_matches_target(&resolved, token, ctx))
                .unwrap_or(ReceiverTargetMatch::Unresolved);
            // An erroneous creation has no value, so it reaches no member
            // of the type it names (#10089).
            if matched == ReceiverTargetMatch::Matched
                && ctx
                    .java
                    .creation_constructor_refused(ctx.file, ctx.source, receiver)
            {
                ReceiverTargetMatch::Incompatible
            } else {
                matched
            }
        }
        "method_invocation" => {
            let match_result = method_invocation_return_type(receiver, token, ctx)
                .map(|resolved| receiver_type_matches_target(&resolved, token, ctx))
                .unwrap_or(ReceiverTargetMatch::Unresolved);
            if match_result == ReceiverTargetMatch::Matched {
                match_result
            } else {
                method_invocation_anonymous_return_match(receiver, token, ctx)
                    .unwrap_or(match_result)
            }
        }
        "this" => {
            if owner_matches_target_context(receiver, token, ctx)
                || anonymous_creation_context_matches_target(receiver, token, ctx)
            {
                ReceiverTargetMatch::Matched
            } else {
                ReceiverTargetMatch::Unresolved
            }
        }
        "super" => super_receiver_matches_target(receiver, token, ctx),
        "field_access" => field_access_receiver_type(receiver, token, ctx)
            .map(|resolved| receiver_type_matches_target(&resolved, token, ctx))
            .unwrap_or(ReceiverTargetMatch::Unresolved),
        _ => ReceiverTargetMatch::Unresolved,
    }
}

/// The class a Java `field_access` receiver names.
///
/// The same syntax spells two different things. `Settings.Basic` is a nested
/// *type* path, which [`resolve_field_access_type`] answers from declarations.
/// `config.mode` is a *value*: it reads a field, and its static type is that
/// field's declared type. The receiver matcher could only do the first, so a
/// switch selector written as a field read left every case label under it
/// unclaimed even though the forward side binds them (#2162).
fn field_access_receiver_type(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    resolve_field_access_type(
        node,
        ctx.source,
        |base| {
            let name = node_text(base, ctx.source);
            if ctx.bindings.is_shadowed(name) {
                Err(())
            } else {
                Ok(resolve_type_from_node(base, token, ctx))
            }
        },
        |qualified| ctx.resolve_realm_type_components(qualified),
        |owner, name| nested_type_for_owner(owner, name, ctx),
    )
    .or_else(|| field_access_value_type(node, token, ctx, 0))
}

/// The class a `field_access` denotes when it is read as a value: the declared
/// type of the field its receiver's type declares.
fn field_access_value_type(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
    depth: usize,
) -> Option<CodeUnit> {
    if depth > METHOD_RECEIVER_CHAIN_LIMIT {
        return None;
    }
    let field_node = node.child_by_field_name("field")?;
    let field = node_text(field_node, ctx.source);
    if field.is_empty() {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let owner = receiver_type_from_node_at_depth(object, token, ctx, depth + 1)?;
    java_field_declared_type(&owner, token, field, ctx)
}

/// The class named by the declared type of `owner`'s field `field`.
///
/// A field's declared type is written in the field's own compilation unit, so
/// its simple name must resolve through that file's nesting, imports and
/// package -- never through the imports of whatever file reads the field. The
/// forward resolver learned this in #2043 for the same selector shape; this is
/// the same rule on the inverse side.
fn java_field_declared_type(
    owner: &CodeUnit,
    token: QueryToken<'_>,
    field: &str,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    match field_type_in_member_scope(owner, token, field, ctx) {
        FieldTypeResolution::Resolved(resolved) => Some(resolved),
        FieldTypeResolution::NotDeclared
        | FieldTypeResolution::Unresolved
        | FieldTypeResolution::Unavailable => None,
    }
}

/// The outcome of member lookup for a field's declared type. `NotDeclared`
/// is distinct from `Unresolved`: lexical member lookup may continue to an
/// enclosing class only when the complete inner member scope declares no such
/// field. A declaration whose type cannot be resolved still hides outer names.
enum FieldTypeResolution {
    NotDeclared,
    Resolved(CodeUnit),
    Unresolved,
    Unavailable,
}

fn directly_declared_field_type(
    owner: &CodeUnit,
    token: QueryToken<'_>,
    field: &str,
    ctx: &ScanCtx<'_>,
) -> FieldTypeResolution {
    let candidates = ctx.graph.structural_members(owner.fq(), field);
    let Some(unit) = candidates.iter().find(|unit| unit.is_field()) else {
        return FieldTypeResolution::NotDeclared;
    };
    let metadata = ctx.java.signature_metadata(unit);
    let Some(declared) = java_field_type_name_from_metadata(unit, &metadata) else {
        return FieldTypeResolution::Unavailable;
    };
    // The declaration's own lexical chain binds a simple name first -- a
    // sibling nested type such as `MultiMap.MultiMapEntry` is written
    // unqualified inside `MultiMap` and names no file-scope type -- and only
    // then the declaring file's imports and package.
    let components = declared.path();
    match java_lexical_type_from_declaration(ctx.java, token, unit, components) {
        LexicalTypeResolution::Resolved(resolved) => FieldTypeResolution::Resolved(resolved),
        LexicalTypeResolution::Blocked | LexicalTypeResolution::Stopped => {
            FieldTypeResolution::Unresolved
        }
        LexicalTypeResolution::NotFound => resolve_java_usage_type_components_in(
            ctx.java,
            ctx.graph.token,
            ctx.graph.relational_definitions,
            unit.source(),
            components,
        )
        .map_or(
            FieldTypeResolution::Unresolved,
            FieldTypeResolution::Resolved,
        ),
    }
}

/// Resolve the field selected by one complete Java member scope: direct
/// declarations first, then the nearest hierarchy level that declares the
/// name. Multiple peer interfaces remain unresolved instead of choosing one.
fn field_type_in_member_scope(
    owner: &CodeUnit,
    token: QueryToken<'_>,
    field: &str,
    ctx: &ScanCtx<'_>,
) -> FieldTypeResolution {
    let direct = directly_declared_field_type(owner, token, field, ctx);
    if !matches!(&direct, FieldTypeResolution::NotDeclared) {
        return direct;
    }
    let Some(provider) = ctx.graph.hierarchy else {
        return FieldTypeResolution::Unavailable;
    };
    let declaring = match java_nearest_declaring_ancestors(ctx.java, provider, owner, |ancestor| {
        match directly_declared_field_type(ancestor, token, field, ctx) {
            FieldTypeResolution::NotDeclared => Ok(false),
            FieldTypeResolution::Resolved(_) | FieldTypeResolution::Unresolved => Ok(true),
            FieldTypeResolution::Unavailable => Err(JavaHierarchyFactError::MetadataUnavailable),
        }
    }) {
        Ok(Some(declaring)) => declaring,
        Ok(None) => return FieldTypeResolution::NotDeclared,
        Err(JavaHierarchyFactError::MetadataUnavailable) => {
            return FieldTypeResolution::Unavailable;
        }
    };
    let [declaring] = declaring.as_slice() else {
        return FieldTypeResolution::Unresolved;
    };
    let outcome = directly_declared_field_type(declaring, token, field, ctx);
    debug_assert!(!matches!(&outcome, FieldTypeResolution::NotDeclared));
    outcome
}

/// Resolve a bare value name through Java's implicit-`this` lexical member
/// chain. Each enclosing class contributes its complete member scope; a field
/// declared there, even one whose type is unresolved, hides outer fields.
fn implicit_field_value_type(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    let field = node_text(node, ctx.source);
    let mut scope = enclosing_owner(node, ctx);
    let mut visited = HashSet::default();
    while let Some(owner) = scope {
        if !visited.insert(owner.clone()) {
            return None;
        }
        scope = ctx.java.parent_of(&owner);
        if !owner.is_class() {
            continue;
        }
        match field_type_in_member_scope(&owner, token, field, ctx) {
            FieldTypeResolution::NotDeclared => {}
            FieldTypeResolution::Resolved(resolved) => return Some(resolved),
            FieldTypeResolution::Unresolved | FieldTypeResolution::Unavailable => return None,
        }
    }
    None
}

fn receiver_fq_names_match_target<'a>(
    fq_names: impl Iterator<Item = &'a String>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> ReceiverTargetMatch {
    let outcomes: Vec<_> = fq_names
        .filter_map(|fq_name| class_definition(ctx, fq_name))
        .map(|resolved| receiver_type_matches_target(&resolved, token, ctx))
        .collect();
    if outcomes.contains(&ReceiverTargetMatch::Matched) {
        ReceiverTargetMatch::Matched
    } else if outcomes
        .iter()
        .all(|outcome| *outcome == ReceiverTargetMatch::Incompatible)
        && !outcomes.is_empty()
    {
        ReceiverTargetMatch::Incompatible
    } else {
        ReceiverTargetMatch::Unresolved
    }
}

pub fn receiver_type_matches_target(
    receiver_type: &CodeUnit,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> ReceiverTargetMatch {
    ctx.receiver_target_match_cache
        .read(&ctx.reads.memo_attribution(), |cache| {
            let receiver_fq_name = receiver_type.fq_name();
            if let Some(cached) = cache.borrow().get(&receiver_fq_name) {
                return *cached;
            }
            let resolved = receiver_type_matches_target_uncached(receiver_type, token, ctx);
            if !ctx.java.provider_not_prepared() {
                cache.borrow_mut().insert(receiver_fq_name, resolved);
            }
            resolved
        })
}

fn receiver_type_matches_target_uncached(
    receiver_type: &CodeUnit,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> ReceiverTargetMatch {
    if ctx
        .spec
        .receiver_owner_fq_names
        .contains(&receiver_type.fq_name())
    {
        return ReceiverTargetMatch::Matched;
    }

    let Some(provider) = ctx.graph.hierarchy else {
        return ReceiverTargetMatch::Unresolved;
    };
    if ctx.spec.kind == TargetKind::Method {
        if java_owner_declares_matching_method(ctx, receiver_type, &ctx.spec.target) {
            return ReceiverTargetMatch::Incompatible;
        }
        let ancestors = provider.get_ancestors(receiver_type);
        if !ancestors.is_complete() {
            return ReceiverTargetMatch::Unresolved;
        }
        if !ancestors
            .edges
            .iter()
            .any(|ancestor| ancestor == &ctx.spec.owner)
        {
            return ReceiverTargetMatch::Incompatible;
        }
        if java_owner_declares_same_arity_overload(ctx, receiver_type, &ctx.spec.target, None) {
            return ReceiverTargetMatch::Unresolved;
        }
        if ancestors
            .edges
            .iter()
            .filter(|ancestor| *ancestor != &ctx.spec.owner)
            .any(|ancestor| {
                java_owner_declares_same_arity_overload(ctx, ancestor, &ctx.spec.target, None)
            })
        {
            return ReceiverTargetMatch::Unresolved;
        }
        match nearest_declaring_ancestor_matches_target(ctx, receiver_type, |ancestor| {
            java_owner_declares_matching_method(ctx, ancestor, &ctx.spec.target)
        }) {
            Ok(Some(true)) => return ReceiverTargetMatch::Matched,
            Ok(Some(false)) | Ok(None) => {}
            Err(JavaHierarchyFactError::MetadataUnavailable) => {
                return ReceiverTargetMatch::Unresolved;
            }
        }
    }
    if ctx.spec.kind == TargetKind::Field {
        // A field is inherited, not overridden: `derived.shared` reads the
        // `shared` its nearest declaring supertype declares. A field the
        // receiver's own type declares hides that one (JLS 8.3), so it is a
        // different field with the same spelling.
        if !owner_declares_target_field(receiver_type, token, ctx) {
            match nearest_declaring_ancestor_matches_target(ctx, receiver_type, |ancestor| {
                owner_declares_target_field(ancestor, token, ctx)
            }) {
                Ok(Some(true)) => return ReceiverTargetMatch::Matched,
                Ok(Some(false)) | Ok(None) => {}
                Err(JavaHierarchyFactError::MetadataUnavailable) => {
                    return ReceiverTargetMatch::Unresolved;
                }
            }
        }
    }
    ReceiverTargetMatch::Incompatible
}

pub(super) fn java_owner_declares_same_arity_overload(
    ctx: &ScanCtx<'_>,
    owner: &CodeUnit,
    target: &CodeUnit,
    actual: Option<usize>,
) -> bool {
    let members = ctx
        .graph
        .structural_members(owner.fq(), target.identifier());
    let target_constructor =
        java_callable_facts(ctx.java, target).map(|facts| facts.is_constructor);
    let target_arity = java_callable_arity(ctx.java, target);
    members.iter().any(|unit| {
        if !unit.is_function() {
            return false;
        }
        if let (Some(target_kind), Some(candidate)) =
            (target_constructor, java_callable_facts(ctx.java, unit))
            && target_kind != candidate.is_constructor
        {
            return false;
        }
        let Some(target_arity) = target_arity else {
            return true;
        };
        let Some(candidate_arity) = java_callable_arity(ctx.java, unit) else {
            return true;
        };
        actual.map_or(candidate_arity == target_arity, |arity| {
            candidate_arity.accepts(arity)
        }) && !java_method_signatures_match(ctx.java, target, unit)
    })
}

/// Resolve the member-lookup scope for a matched explicit or implicit receiver.
pub(super) fn java_call_receiver_scope(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    match node.child_by_field_name("object") {
        Some(object) if object.kind() == "field_access" => {
            field_access_receiver_type(object, token, ctx)
        }
        Some(object) if object.kind() == "method_invocation" => {
            let nominal = receiver_type_from_node_at_depth(object, token, ctx, 0);
            if nominal.as_ref().is_some_and(|owner| {
                receiver_type_matches_target(owner, token, ctx) == ReceiverTargetMatch::Matched
            }) {
                nominal
            } else {
                // The receiver matcher can prove a concrete anonymous return
                // even when the declared return type does not name the target.
                let owners =
                    method_invocation_anonymous_return_types(object, token, ctx)?.into_precise()?;
                if let [owner] = owners.as_slice() {
                    class_definition(ctx, owner)
                } else {
                    None
                }
            }
        }
        Some(object) => receiver_type_from_node_at_depth(object, token, ctx, 0),
        None => enclosing_context_uncached(node, ctx).owner,
    }
}

/// Inspect the lookup scope and its ancestors against the actual call arity.
pub(super) fn java_call_has_competing_overload(
    node: Node<'_>,
    scope: Option<&CodeUnit>,
    ctx: &ScanCtx<'_>,
) -> bool {
    let actual = Some(argument_list_arity(node));
    let Some(scope) = scope else {
        return true;
    };
    let Some(provider) = ctx.graph.hierarchy else {
        return true;
    };
    let ancestors = provider.get_ancestors(scope);
    // A negative check is only as complete as the hierarchy provider reports.
    if !ancestors.is_complete() {
        return true;
    }
    std::iter::once(scope)
        .chain(ancestors.edges.iter())
        .any(|owner| java_owner_declares_same_arity_overload(ctx, owner, &ctx.spec.target, actual))
}

fn method_invocation_anonymous_return_match(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<ReceiverTargetMatch> {
    anonymous_return_types_match_target(
        method_invocation_anonymous_return_types(node, token, ctx)?,
        token,
        ctx,
    )
}

fn method_invocation_anonymous_return_types(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<ReceiverAnalysisOutcome<String>> {
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(name_node, ctx.source);
    if name.is_empty() {
        return None;
    }
    let owner = match node.child_by_field_name("object") {
        Some(object) => receiver_type_from_node_at_depth(object, token, ctx, 1),
        None => enclosing_owner(node, ctx),
    };
    let owner = owner?;
    let arity = argument_list_arity(node);
    if let Some(outcome) =
        method_anonymous_return_type_for_owner_fqn(&owner.fq_name(), token, name, arity, ctx)
    {
        return Some(outcome);
    }
    let provider = ctx.graph.hierarchy?;
    let ancestors = provider.get_ancestors(&owner);
    if !ancestors.is_complete() {
        return None;
    }
    let outcomes = ancestors
        .edges
        .into_iter()
        .filter_map(|ancestor| {
            method_anonymous_return_type_for_owner_fqn(&ancestor.fq_name(), token, name, arity, ctx)
        })
        .collect::<Vec<_>>();
    (!outcomes.is_empty()).then(|| merge_receiver_type_outcomes(outcomes))
}

fn anonymous_return_types_match_target(
    outcome: ReceiverAnalysisOutcome<String>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<ReceiverTargetMatch> {
    let targets = outcome.into_precise()?;
    let outcomes = targets
        .iter()
        .filter_map(|fq_name| class_definition(ctx, fq_name))
        .map(|receiver_type| receiver_type_matches_target(&receiver_type, token, ctx))
        .collect::<Vec<_>>();
    if outcomes.contains(&ReceiverTargetMatch::Matched) {
        Some(ReceiverTargetMatch::Matched)
    } else if outcomes.len() == targets.len() && !outcomes.is_empty() {
        // An inline anonymous object cannot be an unknown concrete subtype of
        // its declared nominal type: it is exactly the class being created.
        Some(ReceiverTargetMatch::Incompatible)
    } else {
        None
    }
}

pub fn has_proven_static_import(token: QueryToken<'_>, ctx: &ScanCtx<'_>) -> bool {
    let target_fq_name = ctx.spec.owner.fq_name();
    let mut target_visible = false;

    for import in ctx.java.import_info_of(token, ctx.file) {
        let Some(path) = static_import_path(&import) else {
            continue;
        };

        if import.is_wildcard {
            let owner = path.render_segments(".");
            if owner == target_fq_name {
                target_visible = true;
            } else if java_static_import_owner_matches_target(&owner, token, ctx) {
                return false;
            }
            continue;
        }

        let Some((member, owner_parts)) = path.segments.split_last() else {
            continue;
        };
        if owner_parts.is_empty() {
            continue;
        }
        if member.as_str() != ctx.spec.member_name.as_str() {
            continue;
        }
        let owner = owner_parts.join(".");
        if owner == target_fq_name {
            target_visible = true;
        } else if java_static_import_owner_matches_target(&owner, token, ctx) {
            return false;
        }
    }

    target_visible
}

/// Prove an invocation's static import only when no other imported owner can
/// supply a method at the call's arity. Unknown owner or hierarchy is open.
/// Treating a shadowed same-signature on-demand method as a competitor is
/// conservative.
pub(super) fn has_proven_static_method_import(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> bool {
    let target_owner = ctx.spec.owner.fq_name();
    let actual = argument_list_arity(node);
    let mut target_visible = false;
    for import in ctx.java.import_info_of(token, ctx.file) {
        let Some(path) = static_import_path(&import) else {
            continue;
        };
        let owner = if import.is_wildcard {
            path.render_segments(".")
        } else {
            let Some((member, owner_parts)) = path.segments.split_last() else {
                continue;
            };
            if owner_parts.is_empty() || member.as_str() != ctx.spec.member_name.as_str() {
                continue;
            }
            owner_parts.join(".")
        };
        if owner == target_owner {
            target_visible = true;
            continue;
        }
        let mut owners = ctx.graph.index.definitions(&owner);
        let Some(owner) = owners.next() else {
            return false;
        };
        if owners.next().is_some() {
            return false;
        }
        let Some(provider) = ctx.graph.hierarchy else {
            return false;
        };
        let ancestors = provider.get_ancestors(&owner);
        if !ancestors.is_complete() {
            return false;
        }
        if std::iter::once(&owner)
            .chain(ancestors.edges.iter())
            .any(|owner| {
                ctx.graph
                    .structural_members(owner.fq(), &ctx.spec.member_name)
                    .iter()
                    .any(|candidate| {
                        candidate.is_function()
                            && java_callable_facts(ctx.java, candidate)
                                .is_none_or(|facts| facts.is_static && facts.arity.accepts(actual))
                    })
            })
        {
            return false;
        }
    }
    target_visible
}

fn java_static_import_owner_matches_target(
    owner_fq_name: &str,
    _token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> bool {
    let Some(owner) = ctx.graph.index.definitions(owner_fq_name).next() else {
        return false;
    };
    ctx.graph
        .structural_members(owner.fq(), &ctx.spec.member_name)
        .iter()
        .any(|candidate| java_static_import_candidate_matches_target(candidate, ctx))
}

fn java_static_import_candidate_matches_target(candidate: &CodeUnit, ctx: &ScanCtx<'_>) -> bool {
    match ctx.spec.kind {
        TargetKind::Field => candidate.is_field(),
        TargetKind::Method => {
            candidate.is_function() && java_static_import_callable_matches_target(candidate, ctx)
        }
        TargetKind::Type | TargetKind::Constructor => false,
    }
}

fn java_static_import_callable_matches_target(candidate: &CodeUnit, ctx: &ScanCtx<'_>) -> bool {
    if java_method_signatures_match(ctx.java, &ctx.spec.target, candidate) {
        return true;
    }
    let Some(expected_arities) = ctx.spec.callable_arities.as_ref() else {
        return false;
    };
    java_callable_arity(ctx.java, candidate)
        .is_none_or(|candidate_arity| expected_arities.contains(&candidate_arity))
}

pub fn bare_method_context_matches_target(
    node: Node<'_>,
    _token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
) -> ReceiverTargetMatch {
    let context = enclosing_context(node, ctx);
    let Some(owner) = context.owner.as_ref() else {
        return ReceiverTargetMatch::Unresolved;
    };
    if owner.fq_name() == ctx.spec.owner.fq_name() {
        return ReceiverTargetMatch::Matched;
    }
    if java_owner_declares_matching_method(ctx, owner, &ctx.spec.target) {
        return ReceiverTargetMatch::Incompatible;
    }
    match nearest_declaring_ancestor_matches_target(ctx, owner, |ancestor| {
        java_owner_declares_matching_method(ctx, ancestor, &ctx.spec.target)
    }) {
        Ok(Some(true)) => ReceiverTargetMatch::Matched,
        Ok(Some(false)) => ReceiverTargetMatch::Incompatible,
        Ok(None) | Err(JavaHierarchyFactError::MetadataUnavailable) => {
            ReceiverTargetMatch::Unresolved
        }
    }
}

/// Whether a bare (simple-name) field read at `node` binds to the target field.
///
/// JLS 6.5.6.1 searches the innermost enclosing class's member scope first --
/// what it declares, then what it inherits -- and only if nothing there
/// declares the name does the search move out to the class that lexically
/// encloses it. The first scope that declares the name answers outright, so an
/// inner class with its own `type` hides an outer `type` and never reads the
/// target.
///
/// The scan used to stop at the innermost owner and its ancestors, so a nested
/// class reading an outer class's constant produced no hit at all. That is 148
/// of the 277 keys #2042 records, and flatbuffers' `FlexBuffers.Reference`
/// reading `FBT_BOOL` is the dense witness. #2046 gave the forward resolver
/// this same chain for a bare call.
pub fn bare_field_context_matches_target(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
) -> ReceiverTargetMatch {
    let context = enclosing_context(node, ctx);
    let mut scope = context.owner.clone();
    if scope.is_none() {
        return ReceiverTargetMatch::Unresolved;
    }
    let mut visited = HashSet::default();
    while let Some(owner) = scope {
        if !visited.insert(owner.fq_name()) {
            return ReceiverTargetMatch::Unresolved;
        }
        scope = ctx.java.parent_of(&owner);
        // An anonymous or local class is indexed under the method that writes
        // it (#2045), so a callable step is part of the chain, not the end of
        // it. Only a package ends the walk.
        if !owner.is_class() {
            continue;
        }
        if owner.fq_name() == ctx.spec.owner.fq_name() {
            return ReceiverTargetMatch::Matched;
        }
        if owner_declares_target_field(&owner, token, ctx) {
            return ReceiverTargetMatch::Incompatible;
        }
        match nearest_declaring_ancestor_matches_target(ctx, &owner, |ancestor| {
            owner_declares_target_field(ancestor, token, ctx)
        }) {
            Ok(Some(true)) => return ReceiverTargetMatch::Matched,
            Ok(Some(false)) => return ReceiverTargetMatch::Incompatible,
            Ok(None) => {}
            Err(JavaHierarchyFactError::MetadataUnavailable) => {
                return ReceiverTargetMatch::Unresolved;
            }
        }
    }
    // Every known lexical member scope was exhausted. This is a negative
    // lexical result, distinct from unavailable hierarchy evidence above;
    // a caller can still establish the field through a static import.
    ReceiverTargetMatch::Incompatible
}

fn owner_declares_target_field(
    owner: &CodeUnit,
    _token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> bool {
    ctx.graph
        .structural_members(owner.fq(), &ctx.spec.member_name)
        .iter()
        .any(CodeUnit::is_field)
}

/// What `owner`'s inheritance says about the target member: `Some(true)` when
/// the nearest level that declares the name declares exactly the target,
/// `Some(false)` when that level declares something else, and `None` when no
/// ancestor declares the name at all. The caller distinguishes the last case
/// because a lexical search continues outward only when the whole member scope
/// -- inherited members included -- says nothing. A missing hierarchy provider
/// is unavailable rather than `None`: without that provider, an inner scope
/// might hide the target through an inherited declaration that cannot be read.
fn nearest_declaring_ancestor_matches_target(
    ctx: &ScanCtx<'_>,
    owner: &CodeUnit,
    mut declares_target_member: impl FnMut(&CodeUnit) -> bool,
) -> Result<Option<bool>, JavaHierarchyFactError> {
    let Some(provider) = ctx.graph.hierarchy else {
        return Err(JavaHierarchyFactError::MetadataUnavailable);
    };
    let preferred = java_nearest_declaring_ancestors(ctx.java, provider, owner, |ancestor| {
        Ok(declares_target_member(ancestor))
    })?;
    Ok(preferred.map(|preferred| {
        preferred.len() == 1 && preferred[0].fq_name() == ctx.spec.owner.fq_name()
    }))
}

pub fn same_owner_context(node: Node<'_>, ctx: &mut ScanCtx<'_>) -> bool {
    enclosing_context(node, ctx)
        .owner
        .as_ref()
        .is_some_and(|owner| owner.fq_name() == ctx.spec.owner.fq_name())
}

pub fn owner_matches_target_context(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    let context = enclosing_context(node, ctx);
    let Some(owner) = context.owner.as_ref() else {
        return false;
    };
    receiver_type_matches_target(owner, token, ctx) == ReceiverTargetMatch::Matched
}

fn anonymous_creation_context_matches_target(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> bool {
    let mut current = node.parent();
    while let Some(parent) = current {
        if parent.kind() == "object_creation_expression"
            && let Some(type_node) = parent.child_by_field_name("type")
            && resolve_type_from_node(type_node, token, ctx)
                .is_some_and(|resolved| resolved.fq_name() == ctx.spec.owner.fq_name())
        {
            return true;
        }
        current = parent.parent();
    }
    false
}

/// The class a `super` receiver reads and the class body that reads it
/// (#9703).
pub(super) struct SuperReceiver {
    /// The class whose body lexically holds the `super` node. It is never the
    /// class the member is read from, and it owns the access rights of the
    /// read (JLS 6.6.1).
    pub site_class: CodeUnit,
    /// The direct superclass that body reads.
    pub superclass: JavaSuperclass,
}

impl SuperReceiver {
    /// The workspace class `super` reads, or `None` when the superclass is
    /// `java.lang.Object`-like or declared outside the workspace.
    pub fn indexed_class(self) -> Option<CodeUnit> {
        match self.superclass {
            JavaSuperclass::Indexed(superclass) => Some(superclass),
            JavaSuperclass::Implicit | JavaSuperclass::Open => None,
        }
    }
}

/// The class an explicit `super` receiver reads (#9703).
///
/// `super.m()`, `super.f` and `super::m` read the members of the direct
/// superclass of the class body that lexically contains them (JLS 15.11.2,
/// 15.12.1, 15.13.1), never those of the enclosing class itself: an override
/// that calls `super.m()` calls the declaration it overrides, not itself. The
/// tree names the form of that class body ([`java_superclass_form`]) and the
/// hierarchy names the class the form resolves to
/// ([`java_super_receiver_class`]).
///
/// `None` means the superclass is unknown -- no hierarchy provider, no
/// enclosing class, or hierarchy metadata that cannot name one class -- so the
/// caller must stay unproven. `JavaSuperclass::Open` is the known-unknown case
/// where the written superclass names no workspace class.
pub(super) fn super_receiver(node: Node<'_>, ctx: &ScanCtx<'_>) -> Option<SuperReceiver> {
    let site_class = enclosing_context_uncached(node, ctx).owner?;
    let provider = ctx.graph.hierarchy?;
    let superclass = super_receiver_superclass(node, &site_class, ctx.graph.index, provider)?;
    Some(SuperReceiver {
        site_class,
        superclass,
    })
}

/// The superclass an explicit `super` reads from the class body `site_class`,
/// for every caller that holds the file's index and hierarchy provider.
pub(super) fn super_receiver_superclass(
    node: Node<'_>,
    site_class: &CodeUnit,
    index: &dyn CodeUnitIndex,
    hierarchy: &dyn TypeHierarchyProvider,
) -> Option<JavaSuperclass> {
    let form = java_superclass_form(node)?;
    java_super_receiver_class(index, form, || {
        let answer = hierarchy.get_direct_ancestors(site_class);
        if answer.is_complete() {
            Ok(answer.edges)
        } else {
            Err(JavaHierarchyFactError::MetadataUnavailable)
        }
    })
    .ok()
}

/// Whether the `super` receiver at `node` reads the target member (#9703).
///
/// The receiver's static type is the direct superclass of the class body that
/// holds it, so member lookup proceeds exactly as for a receiver of that type,
/// and only a member that body may access is one the site can name (JLS
/// 6.6.1). `Incompatible` means the superclass lookup does not reach the
/// target at all, which suppresses the target outright; an inaccessible
/// nearest declaration stays `Unresolved`, because the forward side keeps it
/// as an unproven edge.
pub(super) fn super_receiver_matches_target(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> ReceiverTargetMatch {
    let Some(receiver) = super_receiver(node, ctx) else {
        return ReceiverTargetMatch::Unresolved;
    };
    let outcome = match &receiver.superclass {
        JavaSuperclass::Indexed(superclass) => receiver_type_matches_target(superclass, token, ctx),
        // `java.lang.Object`, `java.lang.Enum` and `java.lang.Record` declare
        // no member this workspace indexes, so no target is the one `super`
        // reads.
        JavaSuperclass::Implicit => ReceiverTargetMatch::Incompatible,
        // The written superclass names no workspace class, so the member the
        // site reads stays unknown.
        JavaSuperclass::Open => ReceiverTargetMatch::Unresolved,
    };
    if outcome != ReceiverTargetMatch::Matched {
        return outcome;
    }
    if super_member_is_accessible(ctx.graph.index, &ctx.spec.target, &receiver.site_class) {
        ReceiverTargetMatch::Matched
    } else {
        ReceiverTargetMatch::Unresolved
    }
}

/// Whether a `super` receiver written in `site_class` may read `member`
/// (#9703).
///
/// `super` selects the nearest *accessible* declaration (JLS 6.6.1), so one
/// the site cannot access is not a target the site names. Visibility that
/// cannot be read stays unproven rather than assumed accessible.
pub(super) fn super_member_is_accessible(
    index: &dyn CodeUnitIndex,
    member: &CodeUnit,
    site_class: &CodeUnit,
) -> bool {
    matches!(
        java_super_member_is_accessible(index, member, site_class),
        Ok(true)
    )
}

pub fn argument_list_arity(node: Node<'_>) -> usize {
    let Some(arguments) = node.child_by_field_name("arguments") else {
        return 0;
    };
    let mut cursor = arguments.walk();
    arguments
        .children(&mut cursor)
        .filter(|child| child.is_named() && !child.is_extra())
        .count()
}

pub fn resolve_type_from_node(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    resolve_full_type_from_node(
        node,
        ctx.source,
        |candidate| resolve_non_nested_type_from_node(candidate, token, ctx),
        |owner, name| nested_type_for_owner(owner, name, ctx),
    )
}

pub fn resolve_non_nested_type_from_node(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    resolve_non_nested_type_resolution_from_node(node, token, ctx).into_unique()
}

pub fn resolve_non_nested_type_resolution_from_node(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> JavaUsageTypeResolution {
    resolve_non_nested_type_resolution_for_graph(
        ctx.java, token, ctx.graph, ctx.file, ctx.source, node,
    )
}

pub(super) fn resolve_non_nested_type_resolution_for_graph(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    graph: &JavaGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> JavaUsageTypeResolution {
    if is_import_name(node) {
        let Some(components) = java_type_name_components(node, source) else {
            return JavaUsageTypeResolution::Missing;
        };
        return resolve_java_canonical_type_components_in(
            graph.relational_definitions,
            &components,
        );
    }
    match java_lexical_type_from_node(java, token, graph, file, source, node) {
        LexicalTypeResolution::Resolved(unit) => return JavaUsageTypeResolution::Unique(unit),
        LexicalTypeResolution::Blocked | LexicalTypeResolution::Stopped => {
            return JavaUsageTypeResolution::Missing;
        }
        LexicalTypeResolution::NotFound => {}
    }

    let Some(components) = java_type_name_components(node, source) else {
        return JavaUsageTypeResolution::Missing;
    };
    resolve_java_usage_type_resolution_in(
        java,
        graph.token,
        graph.relational_definitions,
        file,
        &components,
    )
}

/// The segments [`resolve_type_segments_with_ambiguity`] could name.
#[derive(Default)]
pub struct TypeSegments<'tree> {
    /// Segments whose deciding tier bound exactly one class.
    pub resolved: Vec<(CodeUnit, Node<'tree>)>,
    /// Each viable reading of a token that competing bindings left open: every
    /// candidate of the ambiguous head, and each class a later prefix names
    /// when the head is read as a package (`widget.client.Holder`). Not proven.
    pub ambiguous: Vec<(CodeUnit, Node<'tree>)>,
    /// Every token after an ambiguous prefix, whatever it resolves to. No owner
    /// is known for them, so each may name any member type of that spelling.
    /// Not proven.
    pub open: Vec<Node<'tree>>,
}

/// Resolves each semantic class segment in a Java type reference, preserving the
/// exact token that named that segment. For example, `Service.Repository`
/// yields the `Service` token paired with `example.Service`, followed by the
/// `Repository` token paired with `example.Service.Repository`.
///
/// Package components deliberately do not appear: they cannot resolve to a
/// class identity on their own. Callers provide their resolution context so the
/// forward scanner and persisted edge builder use the same structured walk.
pub fn resolve_type_segments<'tree, ResolveNode, ResolveNested>(
    node: Node<'tree>,
    source: &str,
    mut resolve_node: ResolveNode,
    resolve_nested: ResolveNested,
) -> Vec<(CodeUnit, Node<'tree>)>
where
    ResolveNode: FnMut(Node<'tree>) -> Option<CodeUnit>,
    ResolveNested: FnMut(&CodeUnit, &str) -> Option<CodeUnit>,
{
    resolve_type_segments_with_ambiguity(
        node,
        source,
        |prefix| match resolve_node(prefix) {
            Some(unit) => JavaUsageTypeResolution::Unique(unit),
            None => JavaUsageTypeResolution::Missing,
        },
        resolve_nested,
    )
    .resolved
}

/// [`resolve_type_segments`], additionally keeping the readings of a prefix
/// that competing bindings left ambiguous (`import p.*; import q.*;` naming
/// `Widget`), so a usage scan can report them as unproven instead of losing
/// the reference. Once a prefix is ambiguous no single owner is known, so every
/// later token is kept as an open token. The head may instead be a package, so
/// each later prefix is also resolved as written and its classes join
/// `ambiguous`, never `resolved`.
pub fn resolve_type_segments_with_ambiguity<'tree, ResolveNode, ResolveNested>(
    node: Node<'tree>,
    source: &str,
    mut resolve_node: ResolveNode,
    mut resolve_nested: ResolveNested,
) -> TypeSegments<'tree>
where
    ResolveNode: FnMut(Node<'tree>) -> JavaUsageTypeResolution,
    ResolveNested: FnMut(&CodeUnit, &str) -> Option<CodeUnit>,
{
    let mut prefixes = Vec::new();
    let mut current = node;
    loop {
        while matches!(
            current.kind(),
            "array_type" | "annotated_type" | "generic_type"
        ) {
            let Some(nominal) = nominal_type_child(current) else {
                return TypeSegments::default();
            };
            current = nominal;
        }
        match current.kind() {
            "identifier" | "type_identifier" => {
                prefixes.push((current, current));
                break;
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                let mut cursor = current.walk();
                let typed_children: Vec<_> = current
                    .named_children(&mut cursor)
                    .filter(|child| is_java_nominal_type_node(child.kind()))
                    .collect();
                let Some((name, qualifier)) = typed_children.split_last() else {
                    return TypeSegments::default();
                };
                let Some(terminal) = terminal_type_node(*name) else {
                    return TypeSegments::default();
                };
                prefixes.push((current, terminal));
                let Some(qualifier) = qualifier.last().copied() else {
                    break;
                };
                current = qualifier;
            }
            _ => return TypeSegments::default(),
        }
    }
    prefixes.reverse();

    let mut segments = Vec::new();
    let mut ambiguous = Vec::new();
    let mut open = Vec::new();
    let mut ambiguous_prefix = false;
    for (prefix, terminal) in prefixes {
        let name = node_text(terminal, source);
        if name.is_empty() {
            continue;
        }
        if ambiguous_prefix {
            open.push(terminal);
            // An ambiguous head may also read as a package, so a later prefix
            // can be a written qualified name (`widget.client.Holder`). It
            // stays unproven: the head's other reading is still possible.
            match resolve_node(prefix) {
                JavaUsageTypeResolution::Unique(unit) => ambiguous.push((unit, terminal)),
                JavaUsageTypeResolution::Ambiguous(candidates) => {
                    ambiguous.extend(candidates.into_iter().map(|unit| (unit, terminal)));
                }
                JavaUsageTypeResolution::Missing => {}
            }
            continue;
        }
        let resolution = match segments
            .last()
            .and_then(|(owner, _)| resolve_nested(owner, name))
        {
            Some(unit) => JavaUsageTypeResolution::Unique(unit),
            None => resolve_node(prefix),
        };
        match resolution {
            JavaUsageTypeResolution::Unique(resolved) => {
                if segments.last().is_none_or(|(owner, _)| *owner != resolved) {
                    segments.push((resolved, terminal));
                }
            }
            JavaUsageTypeResolution::Ambiguous(candidates) => {
                ambiguous.extend(candidates.into_iter().map(|unit| (unit, terminal)));
                ambiguous_prefix = true;
            }
            JavaUsageTypeResolution::Missing => {
                // Initial unresolved prefixes may be package components (for
                // example, `app` in `app.Service.Repository`), but an
                // unresolved segment after a class identity invalidates the
                // remaining nested path. Continuing would let a later name
                // resolve from the stale owner and create a false edge.
                if !segments.is_empty() {
                    break;
                }
            }
        }
    }
    TypeSegments {
        resolved: segments,
        ambiguous,
        open,
    }
}

pub(super) fn resolve_full_type_from_node<'tree, ResolveNode, ResolveNested>(
    node: Node<'tree>,
    source: &str,
    mut resolve_node: ResolveNode,
    resolve_nested: ResolveNested,
) -> Option<CodeUnit>
where
    ResolveNode: FnMut(Node<'tree>) -> Option<CodeUnit>,
    ResolveNested: FnMut(&CodeUnit, &str) -> Option<CodeUnit>,
{
    if matches!(node.kind(), "scoped_identifier" | "scoped_type_identifier") {
        let terminal = terminal_type_node(node)?;
        let (resolved, resolved_terminal) =
            resolve_type_segments(node, source, resolve_node, resolve_nested).pop()?;
        return (resolved_terminal.id() == terminal.id()).then_some(resolved);
    }

    resolve_node(node)
}

/// Resolve a method-reference receiver that tree-sitter represents as a
/// `field_access`, such as `Settings.Basic` in `Settings.Basic::enabled`.
/// Components come exclusively from AST identifier fields. Resolution must
/// establish a real type prefix and then a declaration-backed nested type for
/// every remaining component, so ordinary dotted value expressions do not
/// become static type references.
pub fn resolve_field_access_type<ResolveBase, ResolveQualified, ResolveNested>(
    node: Node<'_>,
    source: &str,
    mut resolve_base: ResolveBase,
    mut resolve_qualified: ResolveQualified,
    resolve_nested: ResolveNested,
) -> Option<CodeUnit>
where
    ResolveBase: FnMut(Node<'_>) -> Result<Option<CodeUnit>, ()>,
    ResolveQualified: FnMut(&[String]) -> Option<CodeUnit>,
    ResolveNested: FnMut(&CodeUnit, &str) -> Option<CodeUnit>,
{
    let terminal = node.child_by_field_name("field")?;
    resolve_field_access_type_segments(
        node,
        source,
        |base| {
            resolve_base(base).map(|resolved| match resolved {
                Some(unit) => JavaUsageTypeResolution::Unique(unit),
                None => JavaUsageTypeResolution::Missing,
            })
        },
        |qualified| match resolve_qualified(qualified) {
            Some(unit) => JavaUsageTypeResolution::Unique(unit),
            None => JavaUsageTypeResolution::Missing,
        },
        resolve_nested,
    )
    .resolved
    .into_iter()
    .last()
    .filter(|(_, segment)| segment.id() == terminal.id())
    .map(|(resolved, _)| resolved)
}

/// Resolve every declaration-backed type prefix in an expression-shaped Java
/// selector. Unlike [`resolve_field_access_type`], this intentionally retains
/// a proven intermediate type when a later component is an ordinary field or
/// method member. The exact identifier node paired with each type lets callers
/// report `Feature` in `JSONWriter.Feature.FieldBased` without misclassifying
/// `FieldBased` itself as a type.
///
/// A base or qualified prefix that competing bindings left ambiguous keeps its
/// candidates, and every later component is an open token, like
/// [`resolve_type_segments_with_ambiguity`].
pub fn resolve_field_access_type_segments<'tree, ResolveBase, ResolveQualified, ResolveNested>(
    node: Node<'tree>,
    source: &str,
    mut resolve_base: ResolveBase,
    mut resolve_qualified: ResolveQualified,
    mut resolve_nested: ResolveNested,
) -> TypeSegments<'tree>
where
    ResolveBase: FnMut(Node<'tree>) -> Result<JavaUsageTypeResolution, ()>,
    ResolveQualified: FnMut(&[String]) -> JavaUsageTypeResolution,
    ResolveNested: FnMut(&CodeUnit, &str) -> Option<CodeUnit>,
{
    if node.kind() != "field_access" {
        return TypeSegments::default();
    }

    let mut components = Vec::new();
    let mut current = node;
    while current.kind() == "field_access" {
        let Some(field) = current.child_by_field_name("field") else {
            return TypeSegments::default();
        };
        if field.kind() != "identifier" {
            return TypeSegments::default();
        }
        components.push(field);
        let Some(object) = current.child_by_field_name("object") else {
            return TypeSegments::default();
        };
        current = object;
    }
    if !matches!(current.kind(), "identifier" | "type_identifier") {
        return TypeSegments::default();
    }
    components.push(current);
    components.reverse();

    let first = node_text(components[0], source);
    if first.is_empty() {
        return TypeSegments::default();
    }
    let mut qualified = vec![first.to_string()];
    let Ok(base) = resolve_base(components[0]) else {
        return TypeSegments::default();
    };
    let mut segments = Vec::new();
    let mut ambiguous = Vec::new();
    let mut owner = None;
    let mut ambiguous_prefix = false;
    let mut consumed = 1;
    match base {
        JavaUsageTypeResolution::Unique(resolved) => {
            segments.push((resolved.clone(), components[0]));
            owner = Some(resolved);
        }
        JavaUsageTypeResolution::Ambiguous(candidates) => {
            ambiguous.extend(candidates.into_iter().map(|unit| (unit, components[0])));
            ambiguous_prefix = true;
        }
        JavaUsageTypeResolution::Missing => {}
    }
    if owner.is_none() && !ambiguous_prefix {
        for (index, component) in components[1..].iter().enumerate() {
            let name = node_text(*component, source);
            if name.is_empty() {
                return TypeSegments::default();
            }
            qualified.push(name.to_string());
            match resolve_qualified(&qualified) {
                JavaUsageTypeResolution::Unique(resolved) => {
                    segments.push((resolved.clone(), *component));
                    owner = Some(resolved);
                    consumed = index + 2;
                    break;
                }
                JavaUsageTypeResolution::Ambiguous(candidates) => {
                    ambiguous.extend(candidates.into_iter().map(|unit| (unit, *component)));
                    ambiguous_prefix = true;
                    consumed = index + 2;
                    break;
                }
                JavaUsageTypeResolution::Missing => {}
            }
        }
    }
    if ambiguous_prefix {
        let open = components[consumed..]
            .iter()
            .copied()
            .filter(|component| !node_text(*component, source).is_empty())
            .collect();
        return TypeSegments {
            resolved: segments,
            ambiguous,
            open,
        };
    }
    let Some(mut owner) = owner else {
        return TypeSegments::default();
    };
    for component in &components[consumed..] {
        let name = node_text(*component, source);
        if name.is_empty() {
            return TypeSegments::default();
        }
        let Some(nested) = resolve_nested(&owner, name) else {
            break;
        };
        owner = nested;
        segments.push((owner.clone(), *component));
    }
    TypeSegments {
        resolved: segments,
        ambiguous,
        open: Vec::new(),
    }
}

fn nominal_type_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find(|child| is_java_nominal_type_node(child.kind()))
}

fn terminal_type_node(node: Node<'_>) -> Option<Node<'_>> {
    let mut current = node;
    loop {
        match current.kind() {
            "identifier" | "type_identifier" => return Some(current),
            "array_type" | "annotated_type" | "generic_type" => {
                current = nominal_type_child(current)?;
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                let mut cursor = current.walk();
                current = current
                    .named_children(&mut cursor)
                    .filter(|child| is_java_nominal_type_node(child.kind()))
                    .last()?;
            }
            _ => return None,
        }
    }
}

pub fn nested_type_for_owner(owner: &CodeUnit, name: &str, ctx: &ScanCtx<'_>) -> Option<CodeUnit> {
    resolve_nested_type_for_owner(ctx.graph, owner, name)
}

pub fn resolve_nested_type_for_owner(
    graph: &JavaGraphSource<'_>,
    owner: &CodeUnit,
    name: &str,
) -> Option<CodeUnit> {
    let nested = |candidate: &CodeUnit| {
        graph
            .structural_members(candidate.fq(), name)
            .into_iter()
            .find(CodeUnit::is_class)
    };
    nested(owner).or_else(|| {
        let ancestors = graph.hierarchy?.get_ancestors(owner);
        if !ancestors.is_complete() {
            return None;
        }
        ancestors
            .edges
            .into_iter()
            .find_map(|ancestor| nested(&ancestor))
    })
}

/// The class of an object creation's value. An erroneous creation, whose own
/// constructor call has no applicable target, has no value type (#10089).
fn creation_value_type(
    creation: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    let resolved = resolve_type_from_node(creation.child_by_field_name("type")?, token, ctx)?;
    (!ctx
        .java
        .creation_constructor_refused(ctx.file, ctx.source, creation))
    .then_some(resolved)
}

pub fn infer_type_from_value(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    match node.kind() {
        "object_creation_expression" => creation_value_type(node, token, ctx),
        "method_invocation" => method_invocation_return_type(node, token, ctx),
        "identifier" => {
            let name = node_text(node, ctx.source);
            let targets = ctx.bindings.resolve_symbol(name);
            let fq_name = targets.as_precise()?.iter().next()?;
            class_definition(ctx, fq_name)
        }
        _ => None,
    }
}

fn method_invocation_return_type(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    method_invocation_return_type_at_depth(node, token, ctx, 0)
}

fn method_invocation_return_type_at_depth(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
    depth: usize,
) -> Option<CodeUnit> {
    if depth > METHOD_RECEIVER_CHAIN_LIMIT {
        return None;
    }
    let name_node = node.child_by_field_name("name")?;
    let name = node_text(name_node, ctx.source);
    if name.is_empty() {
        return None;
    }
    let owner = match node.child_by_field_name("object") {
        Some(object) => receiver_type_from_node_at_depth(object, token, ctx, depth + 1)?,
        None => enclosing_owner(node, ctx)?,
    };
    method_return_type_for_call(&owner, token, name, argument_list_arity(node), ctx)
}

fn receiver_type_from_node_at_depth(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &ScanCtx<'_>,
    depth: usize,
) -> Option<CodeUnit> {
    if depth > METHOD_RECEIVER_CHAIN_LIMIT {
        return None;
    }
    match node.kind() {
        "identifier" => {
            let name = node_text(node, ctx.source);
            let targets = ctx.bindings.resolve_symbol(name);
            if let Some(fq_name) = targets
                .as_precise()
                .and_then(|targets| (targets.len() == 1).then(|| targets.iter().next().unwrap()))
            {
                return class_definition(ctx, fq_name);
            }
            (!ctx.bindings.is_shadowed(name))
                .then(|| {
                    implicit_field_value_type(node, token, ctx)
                        .or_else(|| resolve_type_from_node(node, token, ctx))
                })
                .flatten()
        }
        "type_identifier" | "scoped_type_identifier" | "generic_type" => {
            resolve_type_from_node(node, token, ctx)
        }
        "object_creation_expression" => creation_value_type(node, token, ctx),
        "method_invocation" => method_invocation_return_type_at_depth(node, token, ctx, depth),
        "this" => enclosing_owner(node, ctx),
        // A chain through `super` (`super.get().x()`) is typed by the member
        // the direct superclass declares (#9703). `java.lang.Object`,
        // `java.lang.Enum` and `java.lang.Record` declare no member this
        // workspace can type, and an external superclass stays unknown, so
        // neither types the chain.
        "super" => super_receiver(node, ctx).and_then(SuperReceiver::indexed_class),
        "field_access" => field_access_value_type(node, token, ctx, depth),
        _ => None,
    }
}

fn method_return_type_for_call(
    owner: &CodeUnit,
    token: QueryToken<'_>,
    method_name: &str,
    arity: usize,
    ctx: &ScanCtx<'_>,
) -> Option<CodeUnit> {
    ctx.method_call_return_cache
        .read(&ctx.reads.memo_attribution(), |cache| {
            let cache_key = MethodCallReturnCacheKey {
                owner_fqn: owner.fq_name(),
                method_name: method_name.to_string(),
                arity,
            };
            if let Some(cached) = cache.borrow().get(&cache_key).cloned() {
                return single_return_class(ctx, cached);
            }

            // A method call binds to one declaration: the receiver's own type answers
            // it when it declares the method, and otherwise the nearest level of the
            // hierarchy that declares it does (JLS 15.12.2). The ancestor chain is a
            // lookup order, not a set of branches. Merging a return type across every
            // ancestor made each ancestor that declares nothing contribute `Unknown`,
            // which downgraded the one real answer to `Ambiguous` and left the call
            // untyped -- so a switch selector such as `field.getRoundingMode()` typed
            // only while the receiver's class had no supertype at all (#2181).
            let declaring_owners =
                if !java_call_answering_units(&cache_key.owner_fqn, token, method_name, arity, ctx)
                    .is_empty()
                {
                    vec![cache_key.owner_fqn.clone()]
                } else {
                    match ctx.graph.hierarchy {
                        None => Vec::new(),
                        Some(provider) => {
                            let declaring = match java_nearest_declaring_ancestors(
                                ctx.java,
                                provider,
                                owner,
                                |ancestor| {
                                    Ok(!java_call_answering_units(
                                        &ancestor.fq_name(),
                                        token,
                                        method_name,
                                        arity,
                                        ctx,
                                    )
                                    .is_empty())
                                },
                            ) {
                                Ok(Some(declaring)) => declaring,
                                Ok(None) => Vec::new(),
                                Err(JavaHierarchyFactError::MetadataUnavailable) => {
                                    let outcome = ReceiverAnalysisOutcome::Unknown;
                                    if !ctx.java.provider_not_prepared() {
                                        cache.borrow_mut().insert(cache_key, outcome);
                                    }
                                    return None;
                                }
                            };
                            declaring.iter().map(CodeUnit::fq_name).collect()
                        }
                    }
                };
            let outcome = method_return_type_for_owner_fqns(
                declaring_owners.iter().map(String::as_str),
                token,
                method_name,
                arity,
                ctx,
            );
            if !ctx.java.provider_not_prepared() {
                cache.borrow_mut().insert(cache_key, outcome.clone());
            }
            single_return_class(ctx, outcome)
        })
}

fn single_return_class(
    ctx: &ScanCtx<'_>,
    outcome: ReceiverAnalysisOutcome<String>,
) -> Option<CodeUnit> {
    match outcome {
        ReceiverAnalysisOutcome::Precise(values) if values.len() == 1 => {
            class_definition(ctx, &values[0])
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

fn class_definition(ctx: &ScanCtx<'_>, fq_name: &str) -> Option<CodeUnit> {
    ctx.graph
        .index
        .definitions(fq_name)
        .find(CodeUnit::is_class)
}

fn enclosing_owner(node: Node<'_>, ctx: &ScanCtx<'_>) -> Option<CodeUnit> {
    let owner = ctx.class_ranges.enclosing(node.start_byte())?;
    class_definition(ctx, owner)
}

/// Whether `node` is, or is a component of, the name an import declaration
/// spells.
fn is_import_name(node: Node<'_>) -> bool {
    let mut name = node;
    while let Some(parent) = name.parent() {
        match parent.kind() {
            "scoped_identifier" => name = parent,
            "import_declaration" => return true,
            _ => return false,
        }
    }
    false
}

pub fn is_ignored_type_context(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        // tree-sitter-java gives `package_declaration` no `name` field; its only
        // identifier child is the package name, which never names a type.
        "package_declaration" => true,
        "import_declaration" | "class_declaration" => {
            parent.child_by_field_name("name") == Some(node)
        }
        _ => false,
    }
}

/// Whether an identifier is the type position of a Java record pattern.
///
/// tree-sitter-java uses `identifier` for the leading type of
/// `case Point(var x, var y)`, unlike ordinary type positions, which use
/// `type_identifier`. Keep the admission tied to the first structured child of
/// `record_pattern` so component binders never enter type lookup.
pub fn is_record_pattern_type_reference(node: Node<'_>) -> bool {
    if !matches!(node.kind(), "identifier" | "scoped_identifier") {
        return false;
    }
    node.parent().is_some_and(|parent| {
        parent.kind() == "record_pattern" && parent.named_child(0) == Some(node)
    })
}

/// Whether `node` is a class-name position in a Java module descriptor.
///
/// The Java grammar uses the general `_name` production for the `uses` and
/// `provides` directive fields. This means an unqualified class name is an
/// `identifier`, not a `type_identifier`, even though it names a type. Keep
/// this test tied to the directive fields so module names and package names in
/// `requires`, `exports`, and `opens` never enter the type-reference surface.
pub fn is_module_type_reference(node: Node<'_>) -> bool {
    let mut reference = node;
    while let Some(parent) = reference.parent()
        && parent.kind() == "scoped_identifier"
    {
        reference = parent;
    }
    let Some(parent) = reference.parent() else {
        return false;
    };
    match parent.kind() {
        "uses_module_directive" => parent.child_by_field_name("type") == Some(reference),
        "provides_module_directive" => {
            if parent.child_by_field_name("provided") == Some(reference) {
                return true;
            }

            // The grammar assigns the repeated `provider` field to providers
            // after the first one. The first `_name` after `with` is unnamed,
            // so use the structured child order after the `provided` field to
            // include it as well. No source text is inspected here.
            let Some(provided) = parent.child_by_field_name("provided") else {
                return false;
            };
            let mut seen_provided = false;
            let mut cursor = parent.walk();
            parent
                .children(&mut cursor)
                .enumerate()
                .any(|(index, child)| {
                    if child == provided {
                        seen_provided = true;
                        return false;
                    }
                    seen_provided
                        && child == reference
                        && matches!(child.kind(), "identifier" | "scoped_identifier")
                        && (parent.field_name_for_child(index as u32) == Some("provider")
                            || parent.field_name_for_child(index as u32).is_none())
                })
        }
        _ => false,
    }
}

/// Whether `node` names a module or package in a Java module directive.
///
/// These names use the same `_name` grammar production as class names, but
/// they are not type references. Keep them out of the inverted type graph.
pub fn is_non_type_module_reference(node: Node<'_>) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "requires_module_directive" => parent.child_by_field_name("module") == Some(node),
        "exports_module_directive" | "opens_module_directive" => {
            if parent.child_by_field_name("package") == Some(node) {
                return true;
            }
            let mut cursor = parent.walk();
            parent
                .children(&mut cursor)
                .enumerate()
                .any(|(index, child)| {
                    child == node && parent.field_name_for_child(index as u32) == Some("modules")
                })
        }
        _ => false,
    }
}

pub fn is_declaration_name(node: Node<'_>) -> bool {
    node.parent().is_some_and(|parent| {
        brokk_bifrost_core::analyzer::structural::adapter_helpers::is_field_of(parent, node, "name")
    })
}
