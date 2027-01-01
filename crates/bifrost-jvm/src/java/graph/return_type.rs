use super::JavaGraphSource;
use crate::java::graph_support::java_has_anonymous_class_body;
use crate::java::graph_support::{
    JavaSource, UniqueClassInFile, resolve_java_usage_type_components_in,
};
use crate::java::source_facts::JavaFileSourceFacts;
use crate::java::source_types::is_java_nested_return_scope;
use brokk_bifrost_core::analyzer::RelationalDefinitionFrontier;
use brokk_bifrost_core::analyzer::java_facts::{JavaSourceTypeId, JavaTypeSyntaxShape};
use brokk_bifrost_core::analyzer::memo_attribution::{ReplayingMemo, ReplayingMemoEntry};
use brokk_bifrost_core::analyzer::model::{CodeUnit, ProjectFile, Range};
use brokk_bifrost_core::analyzer::prepared_syntax::{PreparedSyntaxSource, PreparedSyntaxTree};
use brokk_bifrost_core::analyzer::project_reads::{OpaqueReadReceipt, ReadCapability};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::usages::common::node_text;
use brokk_bifrost_core::analyzer::usages::receiver_analysis::{
    ReceiverAnalysisBudget, ReceiverAnalysisOutcome,
};
use brokk_bifrost_core::hash::HashMap;
use std::sync::{Arc, Mutex};
use tree_sitter::Node;

pub const METHOD_RECEIVER_CHAIN_LIMIT: usize = 64;
pub const METHOD_RECEIVER_CHAIN_LIMIT_NAME: &str = "java_method_receiver_chain_depth";

/// Identifies one method declaration across the whole workspace. The declaring
/// file is part of the key because one fully qualified name can be declared in
/// more than one file; the signature separates overloads.
#[derive(PartialEq, Eq, Hash)]
pub struct MethodReturnCacheKey {
    pub source: ProjectFile,
    pub fq_name: String,
    pub signature: Option<String>,
}

/// Identifies one method declaration inside a single already-selected file, so
/// only the overload has to be distinguished.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FileReturnCacheKey {
    pub fq_name: String,
    pub signature: Option<String>,
}

pub type MethodReturnCache = ReplayingMemo<
    Mutex<
        HashMap<
            MethodReturnCacheKey,
            Arc<ReplayingMemoEntry<ReceiverAnalysisOutcome<String>, OpaqueReadReceipt>>,
        >,
    >,
>;
pub type MethodAnonymousReturnCache = MethodReturnCache;
pub type FileReturnCache = ReplayingMemo<
    Mutex<HashMap<ProjectFile, Arc<ReplayingMemoEntry<JavaFileReturnFacts, OpaqueReadReceipt>>>>,
>;

#[derive(Clone, Default)]
pub struct JavaFileReturnFacts {
    declared_types: HashMap<FileReturnCacheKey, ReceiverAnalysisOutcome<String>>,
    anonymous_return_types: HashMap<FileReturnCacheKey, ReceiverAnalysisOutcome<String>>,
}

pub trait JavaReturnTypeContext {
    fn read_capability(&self) -> &ReadCapability;
    fn java(&self) -> &dyn JavaSource;
    fn relational_definitions(&self) -> &dyn RelationalDefinitionFrontier;
    fn call_answering_units(&self, owner: &str, name: &str, arity: usize) -> Vec<CodeUnit>;
    fn file(&self) -> &ProjectFile;
    fn source(&self) -> &str;
    fn root(&self) -> Node<'_>;
    fn method_return_cache(&self) -> &MethodReturnCache;
    fn method_anonymous_return_cache(&self) -> &MethodAnonymousReturnCache;
    fn file_return_cache(&self) -> &FileReturnCache;
}

pub fn method_return_type_for_owner_fqns<'a, C, I>(
    owners: I,
    token: QueryToken<'_>,
    name: &str,
    arity: usize,
    ctx: &C,
) -> ReceiverAnalysisOutcome<String>
where
    C: JavaReturnTypeContext + ?Sized,
    I: IntoIterator<Item = &'a str>,
{
    merge_receiver_type_outcomes(
        owners
            .into_iter()
            .map(|owner| method_return_type_for_owner_fqn(owner, token, name, arity, ctx)),
    )
}

/// The method declarations `owner` writes that a call of `name` with `arity`
/// arguments can bind to.
///
/// One reading of "this type answers this call" serves both the return-type
/// question and the hierarchy walk that decides which type answers it, so a
/// level the walk skips can never be a level whose return type is then read.
pub fn java_call_answering_units<C>(
    owner: &str,
    _token: QueryToken<'_>,
    name: &str,
    arity: usize,
    ctx: &C,
) -> Vec<CodeUnit>
where
    C: JavaReturnTypeContext + ?Sized,
{
    ctx.call_answering_units(owner, name, arity)
}

pub fn method_return_type_for_owner_fqn<C>(
    owner: &str,
    token: QueryToken<'_>,
    name: &str,
    arity: usize,
    ctx: &C,
) -> ReceiverAnalysisOutcome<String>
where
    C: JavaReturnTypeContext + ?Sized,
{
    let units = java_call_answering_units(owner, token, name, arity, ctx);
    merge_method_return_types(units, token, ctx, |unit, token, ctx| {
        method_unit_declared_return_type(unit, token, ctx)
    })
    .unwrap_or(ReceiverAnalysisOutcome::Unknown)
}

fn method_unit_declared_return_type<C>(
    method: &CodeUnit,
    token: QueryToken<'_>,
    ctx: &C,
) -> ReceiverAnalysisOutcome<String>
where
    C: JavaReturnTypeContext + ?Sized,
{
    cached_method_return_type(
        ctx.method_return_cache(),
        ctx.read_capability(),
        method,
        "java return type cache poisoned",
        || method_unit_declared_return_type_uncached(method, token, ctx),
    )
}

fn cached_method_return_type(
    cache: &MethodReturnCache,
    reads: &ReadCapability,
    method: &CodeUnit,
    poison_message: &str,
    compute: impl FnOnce() -> ReceiverAnalysisOutcome<String>,
) -> ReceiverAnalysisOutcome<String> {
    let cache_key = MethodReturnCacheKey {
        source: method.source().clone(),
        fq_name: method.fq_name(),
        signature: method.signature().map(str::to_string),
    };
    let outcome = cache
        .read(&reads.memo_attribution(), |cache, capture| {
            if let Some(entry) = cache.lock().expect(poison_message).get(&cache_key).cloned() {
                return Ok::<_, std::convert::Infallible>(entry);
            }
            let entry = Arc::new(capture.build(compute));
            if entry
                .retainable_in(brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run)
            {
                cache
                    .lock()
                    .expect(poison_message)
                    .insert(cache_key, Arc::clone(&entry));
            } else {
                brokk_bifrost_core::profile_count!("memo.not_retained.run", 1);
            }
            Ok(entry)
        })
        .expect("return type computation is infallible");
    (*outcome).clone()
}

fn method_unit_declared_return_type_uncached<C>(
    method: &CodeUnit,
    token: QueryToken<'_>,
    ctx: &C,
) -> ReceiverAnalysisOutcome<String>
where
    C: JavaReturnTypeContext + ?Sized,
{
    method_unit_return_type_uncached(
        method,
        token,
        ctx,
        |ctx, method, range| {
            java_return_type_node_covering(ctx.root(), range)
                .and_then(|type_node| {
                    java_declared_type_fqn(
                        ctx.java(),
                        token,
                        ctx.relational_definitions(),
                        ctx.file(),
                        ctx.source(),
                        type_node,
                        method,
                    )
                })
                .map(|fqn| ReceiverAnalysisOutcome::Precise(vec![fqn]))
                .unwrap_or(ReceiverAnalysisOutcome::Unknown)
        },
        |facts, key| facts.declared_types.get(key).cloned(),
    )
}

pub fn method_anonymous_return_type_for_owner_fqn<C>(
    owner: &str,
    token: QueryToken<'_>,
    name: &str,
    arity: usize,
    ctx: &C,
) -> Option<ReceiverAnalysisOutcome<String>>
where
    C: JavaReturnTypeContext + ?Sized,
{
    let units = java_call_answering_units(owner, token, name, arity, ctx);
    merge_method_return_types(units, token, ctx, |unit, token, ctx| {
        method_unit_anonymous_return_type(unit, token, ctx)
    })
}

fn merge_method_return_types<C>(
    units: Vec<CodeUnit>,
    token: QueryToken<'_>,
    ctx: &C,
    mut return_type: impl FnMut(&CodeUnit, QueryToken<'_>, &C) -> ReceiverAnalysisOutcome<String>,
) -> Option<ReceiverAnalysisOutcome<String>>
where
    C: JavaReturnTypeContext + ?Sized,
{
    (!units.is_empty()).then(|| {
        merge_receiver_type_outcomes(units.iter().map(|unit| return_type(unit, token, ctx)))
    })
}

fn method_unit_anonymous_return_type<C>(
    method: &CodeUnit,
    token: QueryToken<'_>,
    ctx: &C,
) -> ReceiverAnalysisOutcome<String>
where
    C: JavaReturnTypeContext + ?Sized,
{
    cached_method_return_type(
        ctx.method_anonymous_return_cache(),
        ctx.read_capability(),
        method,
        "java anonymous return cache poisoned",
        || method_unit_anonymous_return_type_uncached(method, token, ctx),
    )
}

fn method_unit_anonymous_return_type_uncached<C>(
    method: &CodeUnit,
    token: QueryToken<'_>,
    ctx: &C,
) -> ReceiverAnalysisOutcome<String>
where
    C: JavaReturnTypeContext + ?Sized,
{
    method_unit_return_type_uncached(
        method,
        token,
        ctx,
        |ctx, method, range| {
            method_declaration_covering(ctx.root(), range)
                .map(|declaration| {
                    method_declaration_anonymous_return_type(
                        ctx.java(),
                        token,
                        ctx.relational_definitions(),
                        ctx.file(),
                        ctx.source(),
                        declaration,
                        method,
                    )
                })
                .unwrap_or(ReceiverAnalysisOutcome::Unknown)
        },
        |facts, key| facts.anonymous_return_types.get(key).cloned(),
    )
}

fn method_unit_return_type_uncached<C>(
    method: &CodeUnit,
    token: QueryToken<'_>,
    ctx: &C,
    current_file: impl FnOnce(&C, &CodeUnit, &Range) -> ReceiverAnalysisOutcome<String>,
    other_file: impl FnOnce(
        &JavaFileReturnFacts,
        &FileReturnCacheKey,
    ) -> Option<ReceiverAnalysisOutcome<String>>,
) -> ReceiverAnalysisOutcome<String>
where
    C: JavaReturnTypeContext + ?Sized,
{
    if method.source() == ctx.file() {
        let Some(range) = ctx.java().ranges(method).first().copied() else {
            return ReceiverAnalysisOutcome::Unknown;
        };
        return current_file(ctx, method, &range);
    }
    let facts = java_file_return_facts(ctx, token, method.source());
    let key = FileReturnCacheKey {
        fq_name: method.fq_name(),
        signature: method.signature().map(str::to_string),
    };
    other_file(&facts, &key).unwrap_or(ReceiverAnalysisOutcome::Unknown)
}

fn java_file_return_facts<C>(
    ctx: &C,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> JavaFileReturnFacts
where
    C: JavaReturnTypeContext + ?Sized,
{
    let facts = ctx
        .file_return_cache()
        .read(
            &ctx.read_capability().memo_attribution(),
            |cache, capture| {
                if let Some(entry) = cache
                    .lock()
                    .expect("java file return cache poisoned")
                    .get(file)
                    .cloned()
                {
                    return Ok::<_, std::convert::Infallible>(entry);
                }
                let entry =
                    Arc::new(capture.build(|| build_java_file_return_facts(ctx, token, file)));
                if entry.retainable_in(
                    brokk_bifrost_core::analyzer::reuse_verdict::MemoRetentionScope::Run,
                ) {
                    cache
                        .lock()
                        .expect("java file return cache poisoned")
                        .insert(file.clone(), Arc::clone(&entry));
                } else {
                    brokk_bifrost_core::profile_count!("memo.not_retained.run", 1);
                }
                Ok(entry)
            },
        )
        .expect("file return facts computation is infallible");
    (*facts).clone()
}

fn build_java_file_return_facts<C>(
    ctx: &C,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> JavaFileReturnFacts
where
    C: JavaReturnTypeContext + ?Sized,
{
    let Some(mounted) = ctx.java().declaration_source_facts(token, file) else {
        return JavaFileReturnFacts::default();
    };
    if !mounted.facts.valid_links(&mounted.source) {
        return JavaFileReturnFacts::default();
    }
    let mut declared_alternatives: HashMap<
        FileReturnCacheKey,
        Vec<ReceiverAnalysisOutcome<String>>,
    > = HashMap::default();
    let mut anonymous_alternatives: HashMap<
        FileReturnCacheKey,
        Vec<ReceiverAnalysisOutcome<String>>,
    > = HashMap::default();
    let mut callable_returns = HashMap::default();
    for fact in &mounted.facts.callable_returns {
        callable_returns
            .entry(fact.callable)
            .or_insert_with(Vec::new)
            .push(fact);
    }
    let mut anonymous_returns = HashMap::default();
    for fact in &mounted.facts.anonymous_returns {
        anonymous_returns
            .entry(fact.callable)
            .or_insert_with(Vec::new)
            .push(fact);
    }
    for (declaration, units) in &mounted.declaration_units {
        for unit in units.iter().filter(|unit| unit.is_function()) {
            let key = FileReturnCacheKey {
                fq_name: unit.fq_name(),
                signature: unit.signature().map(str::to_string),
            };
            let declared = callable_returns.get(declaration);
            if let Some(facts) = declared {
                for fact in facts {
                    let declared_type = fact
                        .ty
                        .and_then(|type_id| {
                            java_declared_source_type_fqn(
                                ctx.java(),
                                token,
                                ctx.relational_definitions(),
                                &mounted,
                                type_id,
                                unit,
                            )
                        })
                        .map(|fqn| ReceiverAnalysisOutcome::Precise(vec![fqn]))
                        .unwrap_or(ReceiverAnalysisOutcome::Unknown);
                    declared_alternatives
                        .entry(key.clone())
                        .or_default()
                        .push(declared_type);
                }
            } else {
                declared_alternatives
                    .entry(key.clone())
                    .or_default()
                    .push(ReceiverAnalysisOutcome::Unknown);
            }

            let anonymous = anonymous_returns.get(declaration);
            if let Some(facts) = anonymous {
                for fact in facts {
                    let anonymous_return_type = if fact.status
                        != brokk_bifrost_core::analyzer::java_facts::JavaAnonymousReturnStatus::AllAnonymous
                    {
                        ReceiverAnalysisOutcome::Unknown
                    } else {
                        let mut types = Vec::with_capacity(fact.returns.len());
                        for entry in &fact.returns {
                            let Some(fqn) = java_declared_source_type_fqn(
                                ctx.java(),
                                token,
                                ctx.relational_definitions(),
                                &mounted,
                                entry.declared_type,
                                unit,
                            ) else {
                                types.clear();
                                break;
                            };
                            types.push(fqn);
                        }
                        if types.is_empty() {
                            ReceiverAnalysisOutcome::Unknown
                        } else {
                            ReceiverAnalysisOutcome::Precise(types)
                        }
                    };
                    anonymous_alternatives
                        .entry(key.clone())
                        .or_default()
                        .push(anonymous_return_type);
                }
            } else {
                anonymous_alternatives
                    .entry(key)
                    .or_default()
                    .push(ReceiverAnalysisOutcome::Unknown);
            }
        }
    }

    let mut facts = JavaFileReturnFacts::default();
    for (key, alternatives) in declared_alternatives {
        facts.declared_types.insert(
            key,
            merge_same_declaration_receiver_type_outcomes(alternatives),
        );
    }
    for (key, alternatives) in anonymous_alternatives {
        facts.anonymous_return_types.insert(
            key,
            merge_same_declaration_receiver_type_outcomes(alternatives),
        );
    }
    facts
}

fn java_declared_source_type_fqn(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    definitions: &dyn RelationalDefinitionFrontier,
    mounted: &JavaFileSourceFacts,
    root: JavaSourceTypeId,
    declaration: &CodeUnit,
) -> Option<String> {
    let source_type_occurrence = mounted
        .facts
        .types
        .get(root.index())
        .map(|type_fact| type_fact.occurrence)?;
    let mut current = root;
    loop {
        current = match &mounted.facts.types.get(current.index())?.shape {
            JavaTypeSyntaxShape::Named {
                name, parameter, ..
            } => {
                if parameter.is_some() {
                    return None;
                }
                let components = name.path();
                match java_local_type_from_source_facts(
                    java,
                    mounted,
                    source_type_occurrence,
                    declaration,
                    components,
                ) {
                    LexicalTypeResolution::Resolved(unit) => return Some(unit.fq_name()),
                    LexicalTypeResolution::Blocked | LexicalTypeResolution::Stopped => return None,
                    LexicalTypeResolution::NotFound => {}
                }
                return resolve_java_declared_type_components(
                    java,
                    token,
                    definitions,
                    declaration.source(),
                    declaration,
                    components,
                );
            }
            JavaTypeSyntaxShape::Generic { base, .. } | JavaTypeSyntaxShape::Annotated(base) => {
                *base
            }
            JavaTypeSyntaxShape::Array { .. }
            | JavaTypeSyntaxShape::NonNominal
            | JavaTypeSyntaxShape::Unknown => return None,
        };
    }
}

fn java_declared_type_fqn(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    definitions: &dyn RelationalDefinitionFrontier,
    file: &ProjectFile,
    source: &str,
    type_node: Node<'_>,
    declaration: &CodeUnit,
) -> Option<String> {
    let components = java_type_name_components(type_node, source)?;
    resolve_java_declared_type_components(java, token, definitions, file, declaration, &components)
}

fn resolve_java_declared_type_components(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    definitions: &dyn RelationalDefinitionFrontier,
    file: &ProjectFile,
    declaration: &CodeUnit,
    components: &[String],
) -> Option<String> {
    match java_lexical_type_from_declaration(java, token, declaration, components) {
        LexicalTypeResolution::Resolved(unit) => Some(unit.fq_name()),
        LexicalTypeResolution::Blocked | LexicalTypeResolution::Stopped => None,
        LexicalTypeResolution::NotFound => {
            resolve_java_usage_type_components_in(java, token, definitions, file, components)
                .map(|unit| unit.fq_name())
        }
    }
}

pub fn java_type_name_from_node(type_node: Node<'_>, source: &str) -> Option<String> {
    java_type_name_components(type_node, source).map(|components| components.join("."))
}

pub fn java_type_name_components(type_node: Node<'_>, source: &str) -> Option<Vec<String>> {
    let mut components = Vec::new();
    let mut stack = vec![type_node];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "identifier" | "type_identifier" => {
                let component = node_text(node, source);
                if component.is_empty() {
                    return None;
                }
                components.push(component.to_string());
            }
            "array_type" => stack.push(node.child_by_field_name("element")?),
            // An expression-qualified name (`java.nio.file.Files` before a
            // method call) is a `field_access` chain. The field is the last
            // segment and the object holds the rest.
            "field_access" => {
                stack.push(node.child_by_field_name("field")?);
                stack.push(node.child_by_field_name("object")?);
            }
            "annotated_type" | "generic_type" => {
                let mut cursor = node.walk();
                let nominal = node
                    .named_children(&mut cursor)
                    .find(|child| is_java_nominal_type_node(child.kind()))?;
                stack.push(nominal);
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                let mut cursor = node.walk();
                let nominal_children = node
                    .named_children(&mut cursor)
                    .filter(|child| is_java_nominal_type_node(child.kind()))
                    .collect::<Vec<_>>();
                if nominal_children.is_empty() {
                    return None;
                }
                stack.extend(nominal_children.into_iter().rev());
            }
            _ => return None,
        }
    }
    (!components.is_empty()).then_some(components)
}

pub fn is_java_nominal_type_node(kind: &str) -> bool {
    matches!(
        kind,
        "identifier"
            | "type_identifier"
            | "scoped_identifier"
            | "scoped_type_identifier"
            | "generic_type"
            | "array_type"
            | "annotated_type"
    )
}

pub enum LexicalTypeResolution {
    Resolved(CodeUnit),
    NotFound,
    Blocked,
    Stopped,
}

fn java_direct_children_in_file<'a>(
    java: &'a dyn JavaSource,
    prepared: Option<&'a PreparedSyntaxTree>,
    owner: &CodeUnit,
) -> std::borrow::Cow<'a, [CodeUnit]> {
    if let Some(prepared) =
        prepared.filter(|tree| matches!(tree.backing(), PreparedSyntaxSource::Indexed(_)))
    {
        std::borrow::Cow::Borrowed(prepared.direct_children(owner))
    } else {
        std::borrow::Cow::Owned(java.direct_children_in_file(owner))
    }
}

/// A doubt about the annotation owner's written type, before trusting the
/// graph's lexical and import lookup. General graph type lookup remains #22282.
pub(super) fn annotation_owner_doubt(
    java: &dyn JavaSource,
    graph: &JavaGraphSource<'_>,
    file: &ProjectFile,
    name: Node<'_>,
    head: &str,
    local_binding: bool,
    step: &dyn Fn() -> bool,
) -> Option<String> {
    let token = graph.token;
    let index = graph.index;
    let hierarchy = graph.hierarchy;
    let mut prepared: Option<Option<Arc<PreparedSyntaxTree>>> = None;
    let mut child = name;
    let mut enclosing = name.parent();
    while let Some(node) = enclosing {
        enclosing = node.parent();
        let reference = child;
        child = node;
        if node.kind() == "object_creation_expression"
            || (node.kind() == "enum_constant"
                && node
                    .child_by_field_name("body")
                    .is_some_and(|body| body.byte_range().contains(&name.start_byte())))
        {
            return Some("anonymous class annotation member-type proof unavailable".into());
        }
        if !matches!(
            node.kind(),
            "class_declaration"
                | "interface_declaration"
                | "enum_declaration"
                | "record_declaration"
                | "annotation_type_declaration"
        ) {
            continue;
        }
        if !step() {
            return Some(
                "annotation proof stopped before inherited member types were proven".into(),
            );
        }
        if crate::java::declarations::source_reference_is_in_type_header(reference) {
            continue;
        }
        let Some(body) = node.child_by_field_name("body") else {
            continue;
        };
        let Some(hierarchy) = hierarchy else {
            return Some(
                "Java type hierarchy unavailable for inherited annotation member types".into(),
            );
        };
        let Some(owner) = index
            .enclosing_code_unit(
                file,
                &brokk_bifrost_core::analyzer::tree_walk::node_range(body),
            )
            .filter(CodeUnit::is_class)
        else {
            return Some("enclosing class declaration identity unavailable".into());
        };
        if local_binding {
            let prepared = prepared.get_or_insert_with(|| java.prepared_syntax(token, file));
            for candidate in java_direct_children_in_file(java, prepared.as_deref(), &owner).iter()
            {
                if !step() {
                    return Some(
                        "annotation proof stopped before inherited member types were proven".into(),
                    );
                }
                if candidate.is_class() && candidate.identifier() == head {
                    return Some(format!(
                        "local and member types overlap for annotation name {head}"
                    ));
                }
            }
        }
        if let Err(stop) = visit_written_ancestors(java, hierarchy, &owner, step, |current| {
            let children = if current.source() == file {
                let prepared = prepared.get_or_insert_with(|| java.prepared_syntax(token, file));
                java_direct_children_in_file(java, prepared.as_deref(), current)
            } else {
                std::borrow::Cow::Owned(index.get_direct_children(current))
            };
            for shadow in children.iter() {
                if !step() {
                    return Err(
                        "annotation proof stopped before inherited member types were proven".into(),
                    );
                }
                if shadow.is_class() && shadow.identifier() == head {
                    return Err(format!(
                        "inherited member types {:?} shadow annotation name {head}",
                        [shadow.fq_name()]
                    ));
                }
            }

            Ok(true)
        }) {
            return Some(match stop {
                AncestorWalkStop::Stopped => {
                    "annotation proof stopped before inherited member types were proven".into()
                }
                AncestorWalkStop::VisitCap => {
                    "inherited annotation member types exceed the proof's visit cap".into()
                }
                AncestorWalkStop::Uncovered {
                    owner,
                    written,
                    resolved,
                } => format!(
                    "inherited annotation member types of {} are unproven: supertypes {written:?} resolve only to workspace types {:?}",
                    owner.fq_name(),
                    resolved.iter().map(CodeUnit::fq_name).collect::<Vec<_>>()
                ),
                AncestorWalkStop::Visit(reason) => reason,
            });
        }
    }
    None
}

/// Why [`visit_written_ancestors`] stopped before it proved the whole closure.
/// Callers word their own diagnostics.
pub(super) enum AncestorWalkStop<E> {
    /// The caller's step predicate asked the walk to stop.
    Stopped,
    /// The closure is larger than the walk's visit cap.
    VisitCap,
    /// `owner` writes a supertype that did not resolve to a workspace type.
    Uncovered {
        owner: CodeUnit,
        written: Vec<String>,
        resolved: Vec<CodeUnit>,
    },
    /// The caller's visitor rejected an ancestor.
    Visit(E),
}

/// Visit every proper ancestor of `owner`, checking coverage at each hop. A
/// complete legacy answer can still omit a written supertype that did not
/// resolve to a workspace declaration, so the walk compares the resolved
/// edges with the written supertypes and stops when they differ. A visitor
/// that answers `Ok(false)` ends its path: that ancestor's own supertypes are
/// neither read nor checked.
pub(super) fn visit_written_ancestors<E>(
    java: &dyn JavaSource,
    hierarchy: &dyn brokk_bifrost_core::analyzer::capabilities::TypeHierarchyProvider,
    owner: &CodeUnit,
    step: &dyn Fn() -> bool,
    mut visit: impl FnMut(&CodeUnit) -> Result<bool, E>,
) -> Result<(), AncestorWalkStop<E>> {
    // Bound proof work even when its caller has no cancellation or budget.
    const ANCESTOR_VISIT_CAP: usize = 64;
    let mut seen = brokk_bifrost_core::hash::HashSet::default();
    let mut pending = vec![owner.clone()];
    let mut visits = 0;
    while let Some(current) = pending.pop() {
        if !seen.insert(current.clone()) {
            continue;
        }
        if !step() {
            return Err(AncestorWalkStop::Stopped);
        }
        visits += 1;
        if visits > ANCESTOR_VISIT_CAP {
            return Err(AncestorWalkStop::VisitCap);
        }
        if &current != owner && !visit(&current).map_err(AncestorWalkStop::Visit)? {
            continue;
        }
        let written = java.raw_supertypes_of(&current);
        let ancestors = hierarchy.get_direct_ancestors(&current);
        if !ancestors.is_complete() || ancestors.edges.len() != written.len() {
            return Err(AncestorWalkStop::Uncovered {
                owner: current,
                written,
                resolved: ancestors.edges,
            });
        }
        pending.extend(ancestors.edges);
    }
    Ok(())
}

pub(super) fn java_enclosing_declaration_for_node(
    index: &dyn brokk_bifrost_core::analyzer::CodeUnitIndex,
    file: &ProjectFile,
    node: Node<'_>,
) -> Option<CodeUnit> {
    index.enclosing_code_unit(
        file,
        &brokk_bifrost_core::analyzer::tree_walk::node_range(node),
    )
}

pub fn java_lexical_type_from_node(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    graph: &JavaGraphSource<'_>,
    file: &ProjectFile,
    source: &str,
    node: Node<'_>,
) -> LexicalTypeResolution {
    let Some(components) = java_type_name_components(node, source) else {
        return LexicalTypeResolution::Blocked;
    };
    let Some(declaration) = java_enclosing_declaration_for_node(graph.index, file, node) else {
        return LexicalTypeResolution::NotFound;
    };
    match java_local_type_from_node(java, token, file, node, &declaration, &components, &|| true) {
        LexicalTypeResolution::NotFound => {
            java_non_local_type_from_node(java, token, graph, file, node, declaration, &components)
        }
        LexicalTypeResolution::Stopped => LexicalTypeResolution::Blocked,
        resolution => resolution,
    }
}

pub(super) fn java_non_local_type_from_node(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    graph: &JavaGraphSource<'_>,
    file: &ProjectFile,
    node: Node<'_>,
    declaration: CodeUnit,
    components: &[String],
) -> LexicalTypeResolution {
    if crate::java::declarations::source_reference_is_in_type_header(node) {
        let owner =
            std::iter::successors(node.parent(), |ancestor| ancestor.parent()).find(|ancestor| {
                crate::java::declarations::is_class_like_declaration_kind(ancestor.kind())
            });
        let header_unit = owner
            .and_then(|owner| owner.child_by_field_name("body"))
            .and_then(|body| {
                graph.index.enclosing_code_unit(
                    file,
                    &brokk_bifrost_core::analyzer::tree_walk::node_range(body),
                )
            });
        if header_unit.as_ref() == Some(&declaration) {
            if components
                .first()
                .is_some_and(|head| head == declaration.identifier())
            {
                if components.len() == 1 {
                    return LexicalTypeResolution::Resolved(declaration);
                }
                let fqn = format!("{}.{}", declaration.fq_name(), components[1..].join("."));
                return match unique_java_class_by_fqn_in_file(
                    java,
                    token,
                    &fqn,
                    declaration.source(),
                ) {
                    Ok(Some(unit)) => LexicalTypeResolution::Resolved(unit),
                    Ok(None) | Err(()) => LexicalTypeResolution::Blocked,
                };
            }
            return java
                .parent_of(&declaration)
                .map_or(LexicalTypeResolution::NotFound, |parent| {
                    java_lexical_type_from_declaration(java, token, &parent, components)
                });
        }
    }
    java_lexical_type_from_declaration(java, token, &declaration, components)
}

pub(super) fn java_local_type_from_node(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    node: Node<'_>,
    declaration: &CodeUnit,
    components: &[String],
    step: &dyn Fn() -> bool,
) -> LexicalTypeResolution {
    let Some(first_component) = components.first() else {
        return LexicalTypeResolution::NotFound;
    };
    let mut root = node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut prepared: Option<Option<Arc<PreparedSyntaxTree>>> = None;

    let mut scope = Some(declaration.clone());
    let mut visited = brokk_bifrost_core::hash::HashSet::default();
    while let Some(owner) = scope {
        if !step() {
            return LexicalTypeResolution::Stopped;
        }
        if !visited.insert(owner.clone()) {
            return LexicalTypeResolution::Blocked;
        }
        scope = java.parent_of(&owner);
        if owner.is_module() {
            break;
        }
        if owner.is_class() {
            continue;
        }

        let prepared = prepared.get_or_insert_with(|| java.prepared_syntax(token, file));
        let children = java_direct_children_in_file(java, prepared.as_deref(), &owner);
        let mut binding = None;
        for candidate in children.iter() {
            if !step() {
                return LexicalTypeResolution::Stopped;
            }
            if !candidate.is_class()
                || candidate.identifier() != first_component
                || candidate.source() != file
                || !java_local_type_visible_at(java, candidate, root, node.start_byte())
            {
                continue;
            }
            if binding.replace(candidate.clone()).is_some() {
                return LexicalTypeResolution::Blocked;
            }
        }
        let Some(mut binding) = binding else {
            continue;
        };

        for component in &components[1..] {
            let children = java_direct_children_in_file(java, prepared.as_deref(), &binding);
            let mut next = None;
            for candidate in children.iter() {
                if !step() {
                    return LexicalTypeResolution::Stopped;
                }
                if !candidate.is_class()
                    || candidate.identifier() != component
                    || candidate.source() != file
                {
                    continue;
                }
                if next.replace(candidate.clone()).is_some() {
                    return LexicalTypeResolution::Blocked;
                }
            }
            let Some(next) = next else {
                return LexicalTypeResolution::Blocked;
            };
            binding = next;
        }
        return LexicalTypeResolution::Resolved(binding);
    }
    LexicalTypeResolution::NotFound
}

/// Resolve a foreign-file local class from canonical source facts. The source
/// rows retain both the class declaration and its nearest lexical scope, so a
/// foreign reader can apply the same declaration-before-use and scope rules as
/// the active-file AST path without reconstructing a parser tree.
fn java_local_type_from_source_facts(
    java: &dyn JavaSource,
    mounted: &JavaFileSourceFacts,
    type_occurrence: brokk_bifrost_core::analyzer::source_facts::SourceOccurrenceId,
    declaration: &CodeUnit,
    components: &[String],
) -> LexicalTypeResolution {
    let Some(first_component) = components.first() else {
        return LexicalTypeResolution::NotFound;
    };
    let use_byte = mounted.source.occurrence(type_occurrence).range.start_byte;
    let mut candidates = Vec::new();
    for local in &mounted.facts.local_types {
        let declaration_row = mounted.source.declaration(local.declaration);
        let declaration_range = mounted.source.occurrence(declaration_row.occurrence).range;
        let scope_range = mounted.source.occurrence(local.lexical_scope).range;
        if declaration_range.start_byte >= use_byte
            || scope_range.start_byte > use_byte
            || use_byte >= scope_range.end_byte
        {
            continue;
        }
        let Some(units) = mounted.declaration_units.get(&local.declaration) else {
            // Source rows intentionally do not duplicate declaration-name
            // text. A visible local declaration with no bridge therefore
            // cannot be shown unrelated to this spelling; fail closed rather
            // than falling through to a package or import answer.
            return LexicalTypeResolution::Blocked;
        };
        for unit in units.iter().filter(|unit| {
            unit.is_class()
                && unit.identifier() == first_component
                && unit.source() == declaration.source()
        }) {
            let identity = (local.declaration, local.lexical_scope, unit.clone());
            if !candidates.iter().any(|existing| existing == &identity) {
                candidates.push(identity);
            }
        }
    }
    if candidates.is_empty() {
        return LexicalTypeResolution::NotFound;
    }

    let nearest_scope_width = candidates
        .iter()
        .map(|(_, scope, _)| {
            let range = mounted.source.occurrence(*scope).range;
            range.end_byte.saturating_sub(range.start_byte)
        })
        .min()
        .expect("non-empty local type candidates have a scope");
    candidates.retain(|(_, scope, _)| {
        let range = mounted.source.occurrence(*scope).range;
        range.end_byte.saturating_sub(range.start_byte) == nearest_scope_width
    });

    // Repeated bridge rows for one source declaration are harmless, but two
    // source declarations at the same nearest scope are an unresolved lexical
    // collision even when their rendered CodeUnit happens to compare equal.
    let identities = candidates
        .iter()
        .map(|(local, scope, _)| (*local, *scope))
        .collect::<brokk_bifrost_core::hash::HashSet<_>>();
    if identities.len() != 1 {
        return LexicalTypeResolution::Blocked;
    }
    let units = candidates
        .into_iter()
        .map(|(_, _, unit)| unit)
        .collect::<Vec<_>>();
    let mut units = units.into_iter();
    let Some(mut binding) = units.next() else {
        return LexicalTypeResolution::Blocked;
    };
    if units.next().is_some() {
        return LexicalTypeResolution::Blocked;
    }
    for component in &components[1..] {
        let nested = java
            .direct_children_in_file(&binding)
            .into_iter()
            .filter(|candidate| {
                candidate.is_class()
                    && candidate.identifier() == component
                    && candidate.source() == declaration.source()
            })
            .collect::<Vec<_>>();
        let mut nested = nested.into_iter();
        let Some(next) = nested.next() else {
            return LexicalTypeResolution::Blocked;
        };
        if nested.next().is_some() {
            return LexicalTypeResolution::Blocked;
        }
        binding = next;
    }
    LexicalTypeResolution::Resolved(binding)
}

fn java_local_type_visible_at(
    java: &dyn JavaSource,
    candidate: &CodeUnit,
    root: Node<'_>,
    byte: usize,
) -> bool {
    java.ranges(candidate).into_iter().any(|range| {
        if range.start_byte >= byte {
            return false;
        }
        let Some(declaration) = root.descendant_for_byte_range(range.start_byte, range.end_byte)
        else {
            return false;
        };
        java_local_type_scope_contains(declaration, byte)
    })
}

pub fn java_local_type_scope_contains(mut declaration: Node<'_>, byte: usize) -> bool {
    loop {
        if is_java_local_class_scope_node(declaration.kind()) {
            return declaration.start_byte() <= byte && byte < declaration.end_byte();
        }
        let Some(parent) = declaration.parent() else {
            return false;
        };
        declaration = parent;
    }
}

/// JLS 6.3: a local class or interface is in scope for the rest of its
/// immediately enclosing block or switch block statement group. A class under
/// `case 1:` is therefore not in scope under a later `case 2:` of the same
/// switch block, nor after the switch.
pub fn is_java_local_class_scope_node(kind: &str) -> bool {
    kind == "switch_block_statement_group" || is_java_local_type_scope_node(kind)
}

/// Lexical scopes of Java local bindings. A switch block statement group is
/// deliberately absent: a local variable declared under one case label stays
/// in scope for later groups of the same switch block, so the group bounds
/// only local classes (`is_java_local_class_scope_node`).
pub fn is_java_local_type_scope_node(kind: &str) -> bool {
    matches!(
        kind,
        "method_declaration"
            | "constructor_declaration"
            | "compact_constructor_declaration"
            | "block"
            | "lambda_expression"
            | "catch_clause"
            | "enhanced_for_statement"
            | "for_statement"
            | "try_with_resources_statement"
    )
}

pub fn java_lexical_type_from_declaration(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    declaration: &CodeUnit,
    components: &[String],
) -> LexicalTypeResolution {
    let Some(first_component) = components.first() else {
        return LexicalTypeResolution::NotFound;
    };
    let mut scope = declaration
        .is_class()
        .then(|| declaration.clone())
        .or_else(|| java.parent_of(declaration));
    let mut visited = brokk_bifrost_core::hash::HashSet::default();
    while let Some(owner) = scope {
        if !visited.insert(owner.clone()) {
            return LexicalTypeResolution::Blocked;
        }
        scope = java.parent_of(&owner);
        if !owner.is_class() {
            continue;
        }

        let mut first_binding = (owner.identifier() == first_component).then(|| owner.clone());
        let nested_fqn = format!("{}.{}", owner.fq_name(), first_component);
        match unique_java_class_by_fqn_in_file(java, token, &nested_fqn, owner.source()) {
            Ok(Some(nested)) if first_binding.as_ref().is_some_and(|bound| bound != &nested) => {
                return LexicalTypeResolution::Blocked;
            }
            Ok(Some(nested)) => first_binding = Some(nested),
            Ok(None) => {}
            Err(()) => return LexicalTypeResolution::Blocked,
        }

        let Some(first_binding) = first_binding else {
            continue;
        };
        if components.len() == 1 {
            return LexicalTypeResolution::Resolved(first_binding);
        }
        let qualified_fqn = format!("{}.{}", first_binding.fq_name(), components[1..].join("."));
        return match unique_java_class_by_fqn_in_file(java, token, &qualified_fqn, owner.source()) {
            Ok(Some(unit)) => LexicalTypeResolution::Resolved(unit),
            Ok(None) | Err(()) => LexicalTypeResolution::Blocked,
        };
    }
    LexicalTypeResolution::NotFound
}

fn unique_java_class_by_fqn_in_file(
    java: &dyn JavaSource,
    _token: QueryToken<'_>,
    fqn: &str,
    file: &ProjectFile,
) -> Result<Option<CodeUnit>, ()> {
    match java.unique_class_by_fqn_in_file(fqn, file) {
        UniqueClassInFile::None => Ok(None),
        UniqueClassInFile::Unique(unit) => Ok(Some(unit)),
        UniqueClassInFile::Ambiguous => Err(()),
    }
}

pub fn java_method_result_declaration(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "method_declaration" | "annotation_type_element_declaration"
    )
}

// Only annotations can wrap the outer declared type. Generic argument arrays do
// not make the receiver itself an array.
pub fn java_type_node_is_array(ty: Node<'_>) -> bool {
    let mut pending = vec![ty];
    while let Some(node) = pending.pop() {
        if matches!(node.kind(), "array_type" | "dimensions") {
            return true;
        }
        if node.kind() == "annotated_type" {
            pending.extend(node.named_children(&mut node.walk()));
        }
    }
    false
}

pub fn java_scalar_method_return_type(declaration: Node<'_>) -> Option<Node<'_>> {
    if !java_method_result_declaration(declaration)
        || declaration.child_by_field_name("dimensions").is_some()
    {
        return None;
    }
    let type_node = declaration.child_by_field_name("type")?;
    (!java_type_node_is_array(type_node)).then_some(type_node)
}

fn java_return_type_node_covering<'tree>(root: Node<'tree>, range: &Range) -> Option<Node<'tree>> {
    let mut result = None;
    visit_covering_method_declarations(root, range, |method| {
        result = java_scalar_method_return_type(method);
        true
    });
    result
}

fn method_declaration_covering<'tree>(root: Node<'tree>, range: &Range) -> Option<Node<'tree>> {
    let mut result = None;
    visit_covering_method_declarations(root, range, |method| {
        result = Some(method);
        true
    });
    result
}

fn visit_covering_method_declarations<'tree>(
    root: Node<'tree>,
    range: &Range,
    mut visit: impl FnMut(Node<'tree>) -> bool,
) {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() > range.start_byte || node.end_byte() < range.end_byte {
            continue;
        }
        if java_method_result_declaration(node) && !visit(node) {
            return;
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
    }
}

fn method_declaration_anonymous_return_type(
    java: &dyn JavaSource,
    token: QueryToken<'_>,
    definitions: &dyn RelationalDefinitionFrontier,
    file: &ProjectFile,
    source: &str,
    method: Node<'_>,
    declaration: &CodeUnit,
) -> ReceiverAnalysisOutcome<String> {
    let Some(body) = method.child_by_field_name("body") else {
        return ReceiverAnalysisOutcome::Unknown;
    };
    let mut return_types = Vec::new();
    let mut stack = vec![body];
    while let Some(node) = stack.pop() {
        if node.kind() == "return_statement" {
            let Some(value) = node
                .child_by_field_name("value")
                .or_else(|| node.named_child(0))
            else {
                return ReceiverAnalysisOutcome::Unknown;
            };
            if value.kind() != "object_creation_expression" || !java_has_anonymous_class_body(value)
            {
                return ReceiverAnalysisOutcome::Unknown;
            }
            let Some(type_node) = value.child_by_field_name("type") else {
                return ReceiverAnalysisOutcome::Unknown;
            };
            let Some(fqn) = java_declared_type_fqn(
                java,
                token,
                definitions,
                file,
                source,
                type_node,
                declaration,
            ) else {
                return ReceiverAnalysisOutcome::Unknown;
            };
            return_types.push(fqn);
            continue;
        }
        if is_java_nested_return_scope(node) {
            continue;
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
    }
    if return_types.is_empty() {
        ReceiverAnalysisOutcome::Unknown
    } else {
        ReceiverAnalysisOutcome::Precise(return_types)
    }
}

pub fn merge_receiver_type_outcomes(
    outcomes: impl IntoIterator<Item = ReceiverAnalysisOutcome<String>>,
) -> ReceiverAnalysisOutcome<String> {
    ReceiverAnalysisOutcome::merge_branch_outcomes(outcomes, ReceiverAnalysisBudget::default())
}

/// Merge projections made from duplicate source declaration bridges for one
/// declaration identity. These alternatives are not overloads: a missing or
/// disagreeing bridge must poison precision rather than unioning an answer
/// that depends on map traversal order. The regular merge remains appropriate
/// for distinct overloads and hierarchy owners.
fn merge_same_declaration_receiver_type_outcomes(
    outcomes: impl IntoIterator<Item = ReceiverAnalysisOutcome<String>>,
) -> ReceiverAnalysisOutcome<String> {
    let outcomes = outcomes.into_iter().collect::<Vec<_>>();
    if outcomes
        .iter()
        .any(|outcome| matches!(outcome, ReceiverAnalysisOutcome::Incomplete { .. }))
    {
        return ReceiverAnalysisOutcome::merge_branch_outcomes(
            outcomes,
            ReceiverAnalysisBudget::default(),
        );
    }
    let mut outcomes = outcomes.into_iter();
    let Some(first) = outcomes.next() else {
        return ReceiverAnalysisOutcome::Unknown;
    };
    let ReceiverAnalysisOutcome::Precise(mut expected) = first else {
        return ReceiverAnalysisOutcome::Unknown;
    };
    expected.sort();
    expected.dedup();
    if expected.is_empty() {
        return ReceiverAnalysisOutcome::Unknown;
    }
    for outcome in outcomes {
        let ReceiverAnalysisOutcome::Precise(mut actual) = outcome else {
            return ReceiverAnalysisOutcome::Unknown;
        };
        actual.sort();
        actual.dedup();
        if actual != expected {
            return ReceiverAnalysisOutcome::Unknown;
        }
    }
    ReceiverAnalysisOutcome::Precise(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tree_sitter::Parser;

    #[test]
    fn same_declaration_return_alternatives_require_set_agreement() {
        assert_eq!(
            merge_same_declaration_receiver_type_outcomes([
                ReceiverAnalysisOutcome::Precise(vec!["a.B".to_string(), "a.A".to_string()]),
                ReceiverAnalysisOutcome::Precise(vec!["a.A".to_string(), "a.B".to_string()]),
            ]),
            ReceiverAnalysisOutcome::Precise(vec!["a.A".to_string(), "a.B".to_string()]),
        );
        assert_eq!(
            merge_same_declaration_receiver_type_outcomes([
                ReceiverAnalysisOutcome::Precise(vec!["a.A".to_string()]),
                ReceiverAnalysisOutcome::Precise(vec!["a.B".to_string()]),
            ]),
            ReceiverAnalysisOutcome::Unknown,
        );
        assert_eq!(
            merge_same_declaration_receiver_type_outcomes([
                ReceiverAnalysisOutcome::Precise(vec!["a.A".to_string()]),
                ReceiverAnalysisOutcome::Unknown,
            ]),
            ReceiverAnalysisOutcome::Unknown,
        );
    }

    #[test]
    fn nominal_type_name_uses_structured_java_wrappers() {
        let source = r#"
class Sample {
    Target[] array() { return null; }
    Box<Target> generic() { return null; }
    pkg.Outer<String>.Inner scoped() { return null; }
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .expect("Java parser language");
        let tree = parser.parse(source, None).expect("parsed Java fixture");
        let mut actual = BTreeMap::new();
        let mut stack = vec![tree.root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "method_declaration" {
                let name_node = node.child_by_field_name("name").expect("method name");
                let type_node = node.child_by_field_name("type").expect("method type");
                actual.insert(
                    node_text(name_node, source).to_string(),
                    java_type_name_from_node(type_node, source).expect("nominal type name"),
                );
            }
            brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
        }

        assert_eq!(
            BTreeMap::from([
                ("array".to_string(), "Target".to_string()),
                ("generic".to_string(), "Box".to_string()),
                ("scoped".to_string(), "pkg.Outer.Inner".to_string()),
            ]),
            actual
        );
    }
}
