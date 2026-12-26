//! Source-backed alias expansion shared by conversion and outer-route consumers.
//! These nodes retain lexical provenance; canonical identities remain RustConversionType.
use brokk_bifrost_analysis::analyzer::structural::provider::StructuralSyntaxLimitedOutcome;
use brokk_bifrost_analysis::analyzer::usages::get_definition::{
    DefinitionLookupOutcome, DefinitionLookupStatus, UnindexedClaimKind,
};
use brokk_bifrost_analysis::analyzer::{IAnalyzer, Language, ProjectFile};
use brokk_bifrost_rust::lexical_scope::RootBindingImport;
use brokk_bifrost_rust::selected_context::RustSelectedActivation;
use std::{collections::HashMap, sync::Arc};
use tree_sitter::Node;

#[derive(Clone)]
pub(crate) struct TypeSite {
    pub(crate) file: ProjectFile,
    pub(crate) source: Arc<str>,
    pub(crate) kind: String,
    pub(crate) start: usize,
    pub(crate) end: usize,
}

impl TypeSite {
    fn new(node: Node<'_>, file: &ProjectFile, source: &Arc<str>) -> Self {
        Self {
            file: file.clone(),
            source: Arc::clone(source),
            kind: node.kind().to_owned(),
            start: node.start_byte(),
            end: node.end_byte(),
        }
    }

    fn simple_name(&self) -> Option<&str> {
        (matches!(self.kind.as_str(), "type_identifier" | "identifier"))
            .then(|| self.source.get(self.start..self.end))
            .flatten()
            .map(|name| name.strip_prefix("r#").unwrap_or(name))
    }
}

#[derive(Clone)]
pub(crate) enum AliasTypeExpr {
    Constructor {
        site: TypeSite,
        arguments: Vec<Self>,
    },
    Shape {
        site: TypeSite,
        arguments: Vec<Self>,
    },
    Indirect,
    Lifetime,
    Other,
    Reference {
        mutable: bool,
        referent: Box<Self>,
    },
}

// A bounded, source-backed type syntax tree. Only the outer constructor is
// admitted; arguments are retained so aliases such as Identity<T> = T can
// substitute their exact supplied instance before constructor selection.
//
// The budget bounds the node count, not the stack: a formal nested to the
// budget is as deep as the budget, so every walk over these trees uses an
// explicit stack. Each node is charged in pre-order, before its children.
pub(crate) fn alias_type_expr(
    node: Node<'_>,
    file: &ProjectFile,
    source: &Arc<str>,
    remaining: &mut usize,
) -> Option<AliasTypeExpr> {
    let mut pending = vec![AliasStep::Visit(node)];
    let mut built = Vec::new();
    while let Some(step) = pending.pop() {
        let node = match step {
            AliasStep::Visit(node) => node,
            AliasStep::Assemble(assemble) => {
                assemble.finish(&mut built);
                continue;
            }
        };
        *remaining = remaining.checked_sub(1)?;
        match node.kind() {
            "reference_type" => {
                let referent = brokk_bifrost_rust::ownership::rust_reference_type_referent(node)?;
                pending.push(AliasStep::Assemble(AliasAssemble::Reference {
                    mutable: brokk_bifrost_rust::ownership::rust_reference_is_mutable(node),
                }));
                pending.push(AliasStep::Visit(referent));
            }
            "unit_type" | "tuple_type" | "array_type" => {
                let children = if node.kind() == "array_type" {
                    vec![node.child_by_field_name("element")?]
                } else {
                    node.named_children(&mut node.walk())
                        .filter(|child| !child.is_extra())
                        .collect()
                };
                pending.push(AliasStep::Assemble(AliasAssemble::Shape {
                    site: TypeSite::new(node, file, source),
                    arity: children.len(),
                }));
                pending.extend(children.into_iter().rev().map(AliasStep::Visit));
            }
            "pointer_type" => built.push(AliasTypeExpr::Indirect),
            "lifetime" => built.push(AliasTypeExpr::Lifetime),
            "primitive_type"
            | "type_identifier"
            | "identifier"
            | "scoped_type_identifier"
            | "scoped_identifier" => built.push(AliasTypeExpr::Constructor {
                site: TypeSite::new(node, file, source),
                arguments: Vec::new(),
            }),
            "generic_type" | "generic_type_with_turbofish" => {
                let head = node.child_by_field_name("type").or_else(|| {
                    let mut cursor = node.walk();
                    node.named_children(&mut cursor).next()
                })?;
                if !matches!(
                    head.kind(),
                    "type_identifier"
                        | "identifier"
                        | "scoped_type_identifier"
                        | "scoped_identifier"
                ) {
                    built.push(AliasTypeExpr::Other);
                    continue;
                }
                let arguments_node = node.child_by_field_name("type_arguments")?;
                let mut cursor = arguments_node.walk();
                let arguments = arguments_node
                    .named_children(&mut cursor)
                    .filter(|argument| !argument.is_extra())
                    .collect::<Vec<_>>();
                pending.push(AliasStep::Assemble(AliasAssemble::Constructor {
                    site: TypeSite::new(head, file, source),
                    arity: arguments.len(),
                }));
                pending.extend(arguments.into_iter().rev().map(AliasStep::Visit));
            }
            _ => built.push(AliasTypeExpr::Other),
        }
    }
    let expression = built.pop();
    assert!(built.is_empty(), "alias type walk leaves one root");
    expression
}

// One step of an explicit-stack walk: visit an input node, or assemble a
// visited node from the results its children left on the output stack.
enum AliasStep<T> {
    Visit(T),
    Assemble(AliasAssemble),
}

enum AliasAssemble {
    Constructor { site: TypeSite, arity: usize },
    Shape { site: TypeSite, arity: usize },
    Reference { mutable: bool },
}

impl AliasAssemble {
    fn finish(self, built: &mut Vec<AliasTypeExpr>) {
        let expression = match self {
            Self::Constructor { site, arity } => AliasTypeExpr::Constructor {
                site,
                arguments: built.split_off(built.len() - arity),
            },
            Self::Shape { site, arity } => AliasTypeExpr::Shape {
                site,
                arguments: built.split_off(built.len() - arity),
            },
            Self::Reference { mutable } => AliasTypeExpr::Reference {
                mutable,
                referent: Box::new(built.pop().expect("a reference has a built referent")),
            },
        };
        built.push(expression);
    }
}

fn substitute_alias_type(
    expression: &AliasTypeExpr,
    bindings: &HashMap<String, AliasTypeExpr>,
    remaining: &mut usize,
) -> Option<AliasTypeExpr> {
    // A replacement is copied as written: its own parameter names belong to
    // the caller's scope and are not substituted again.
    let unbound = HashMap::new();
    let mut pending = vec![AliasStep::Visit((expression, bindings))];
    let mut built = Vec::new();
    while let Some(step) = pending.pop() {
        let (expression, bindings) = match step {
            AliasStep::Visit(visit) => visit,
            AliasStep::Assemble(assemble) => {
                assemble.finish(&mut built);
                continue;
            }
        };
        *remaining = remaining.checked_sub(1)?;
        match expression {
            AliasTypeExpr::Constructor { site, arguments } => {
                if arguments.is_empty()
                    && let Some(replacement) =
                        site.simple_name().and_then(|name| bindings.get(name))
                {
                    pending.push(AliasStep::Visit((replacement, &unbound)));
                    continue;
                }
                pending.push(AliasStep::Assemble(AliasAssemble::Constructor {
                    site: site.clone(),
                    arity: arguments.len(),
                }));
                pending.extend(
                    arguments
                        .iter()
                        .rev()
                        .map(|argument| AliasStep::Visit((argument, bindings))),
                );
            }
            AliasTypeExpr::Shape { site, arguments } => {
                pending.push(AliasStep::Assemble(AliasAssemble::Shape {
                    site: site.clone(),
                    arity: arguments.len(),
                }));
                pending.extend(
                    arguments
                        .iter()
                        .rev()
                        .map(|argument| AliasStep::Visit((argument, bindings))),
                );
            }
            AliasTypeExpr::Reference { mutable, referent } => {
                pending.push(AliasStep::Assemble(AliasAssemble::Reference {
                    mutable: *mutable,
                }));
                pending.push(AliasStep::Visit((referent, bindings)));
            }
            AliasTypeExpr::Indirect => built.push(AliasTypeExpr::Indirect),
            AliasTypeExpr::Lifetime => built.push(AliasTypeExpr::Lifetime),
            AliasTypeExpr::Other => built.push(AliasTypeExpr::Other),
        }
    }
    let expression = built.pop();
    assert!(built.is_empty(), "alias type rebuild leaves one root");
    expression
}

fn clone_alias_type(expression: &AliasTypeExpr, remaining: &mut usize) -> Option<AliasTypeExpr> {
    substitute_alias_type(expression, &HashMap::new(), remaining)
}

pub(crate) fn expand_alias_head(
    analyzer: &dyn IAnalyzer,
    expression: AliasTypeExpr,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    depth: usize,
    strict: bool,
) -> Result<AliasTypeExpr, ExternalRoute> {
    expand_alias_head_with_work(analyzer, expression, cancellation, depth, strict, None)
}

/// Alias hops one expansion follows, and the bound for the selected path's
/// demand walk, which must not outrun what the expansion can consume.
pub(crate) const MAX_ALIAS_DEPTH: usize = 8;

/// Syntax of one file, as either reader acquires it.
pub(crate) enum AliasSyntax {
    Prepared(Arc<brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree>),
    Conversion(Arc<brokk_bifrost_analysis::analyzer::usages::call_conversion::ConversionSource>),
}

impl AliasSyntax {
    fn source(&self) -> &str {
        match self {
            Self::Prepared(prepared) => prepared.source(),
            Self::Conversion(source) => &source.source,
        }
    }

    fn tree(&self) -> &tree_sitter::Tree {
        match self {
            Self::Prepared(prepared) => prepared.tree(),
            Self::Conversion(source) => &source.tree,
        }
    }
}

/// What differs between expanding aliases for analysis and for a selected
/// operation. The expansion itself (parameter binding, defaults, the nominal
/// versus alias split and the budgets) is shared.
pub(crate) trait AliasHeadRoute {
    fn syntax(&self, file: &ProjectFile) -> Result<AliasSyntax, ExternalRoute>;
    /// Where the head written at `node` leads.
    fn route(
        &self,
        file: &ProjectFile,
        source: &Arc<str>,
        tree: &tree_sitter::Tree,
        node: Node<'_>,
    ) -> ExternalRoute;
    /// An alias declaration was selected. Analysis lookups can consult
    /// unrecorded inventories (#10952); selected answers are recorded reads.
    fn alias_selected(&self) {}
}

/// Analysis expansion: structural syntax and the definition resolver.
pub(crate) struct AnalysisAliasRoute<'a> {
    pub(crate) analyzer: &'a dyn IAnalyzer,
    pub(crate) cancellation: &'a brokk_bifrost_core::cancellation::CancellationToken,
}

impl AliasHeadRoute for AnalysisAliasRoute<'_> {
    fn syntax(&self, file: &ProjectFile) -> Result<AliasSyntax, ExternalRoute> {
        let prepared = self
            .analyzer
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Rust)
            .map(|provider| {
                provider.structural_syntax_limited(file, 1_048_576, Some(self.cancellation))
            });
        match prepared {
            Some(StructuralSyntaxLimitedOutcome::Available(syntax)) => {
                Ok(AliasSyntax::Prepared(syntax.into_inner()))
            }
            Some(
                StructuralSyntaxLimitedOutcome::Cancelled
                | StructuralSyntaxLimitedOutcome::Exceeded { .. }
                | StructuralSyntaxLimitedOutcome::Stopped(_),
            ) => Err(ExternalRoute::Unavailable),
            Some(StructuralSyntaxLimitedOutcome::Unavailable) | None => {
                Err(ExternalRoute::Rejected)
            }
        }
    }

    fn route(
        &self,
        file: &ProjectFile,
        source: &Arc<str>,
        tree: &tree_sitter::Tree,
        node: Node<'_>,
    ) -> ExternalRoute {
        selected_external_route(self.analyzer, file, source, tree, node, self.cancellation)
    }

    fn alias_selected(&self) {
        self.analyzer.refuse_read_reuse();
    }
}

/// Selected expansion: only answers the enclosing scheduler already
/// completed. It never starts a resolution, so an absent, incomplete or
/// ambiguous answer is `Unavailable` and the caller stays Unknown.
pub(crate) struct SelectedAliasRoute<'a> {
    pub(crate) source:
        &'a dyn brokk_bifrost_analysis::analyzer::store::language_support::SelectedTypeHeadSource,
    pub(crate) sources:
        &'a brokk_bifrost_analysis::analyzer::usages::call_conversion::CallConversionContext<'a>,
    pub(crate) analyzer: &'a dyn IAnalyzer,
    pub(crate) cancellation: &'a brokk_bifrost_core::cancellation::CancellationToken,
}

impl AliasHeadRoute for SelectedAliasRoute<'_> {
    fn syntax(&self, file: &ProjectFile) -> Result<AliasSyntax, ExternalRoute> {
        self.sources
            .source(self.analyzer, file)
            .map(AliasSyntax::Conversion)
            .ok_or(ExternalRoute::Unavailable)
    }

    fn route(
        &self,
        file: &ProjectFile,
        _source: &Arc<str>,
        _tree: &tree_sitter::Tree,
        node: Node<'_>,
    ) -> ExternalRoute {
        use brokk_bifrost_analysis::analyzer::store::language_support::{
            SelectedNominalHead, SelectedTypeEvaluationRead, SelectedTypeOwner,
        };
        if self.cancellation.is_cancelled() {
            return ExternalRoute::Unavailable;
        }
        // A primitive or a path keyword names no declaration to select.
        let Some(leaf) = lookup_leaf(node) else {
            return ExternalRoute::Rejected;
        };
        let range = leaf.byte_range();
        if let Ok(SelectedTypeEvaluationRead::Available(head)) =
            self.source
                .nominal_head_identity(SelectedNominalHead::Reference {
                    file,
                    range: range.clone(),
                })
        {
            return ExternalRoute::LocalDefinition(head.declaration);
        }
        // Not a source declaration. A completed model or external owner is a
        // final head, exactly as an unindexed boundary is for analysis. Anything
        // else is a missing answer, never a negative one.
        let Ok(Some(reference)) = self.source.type_reference(file, range, self.cancellation) else {
            return ExternalRoute::Unavailable;
        };
        match self
            .source
            .resolved_type_owner(reference, self.cancellation)
        {
            Ok(Some(SelectedTypeOwner::Source(_))) | Ok(None) | Err(_) => {
                ExternalRoute::Unavailable
            }
            Ok(Some(_)) => ExternalRoute::Rejected,
        }
    }
}

/// The range a type name is looked up by: its leaf, as `resolve_declaration`
/// reads it. The resolver locates a reference at the leaf; a whole scoped path
/// (`m::Alias`) locates nothing.
pub(crate) fn reference_range(node: Node<'_>) -> std::ops::Range<usize> {
    lookup_leaf(node).map_or_else(|| node.byte_range(), |leaf| leaf.byte_range())
}

// Both consumers use this walk. The outer-route contract retains its per-hop
// syntax bound; canonical projection supplies one operation-wide work budget.
pub(super) fn expand_alias_head_with_work(
    analyzer: &dyn IAnalyzer,
    expression: AliasTypeExpr,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    depth: usize,
    strict: bool,
    work: Option<&mut usize>,
) -> Result<AliasTypeExpr, ExternalRoute> {
    expand_alias_head_via(
        &AnalysisAliasRoute {
            analyzer,
            cancellation,
        },
        analyzer,
        expression,
        cancellation,
        depth,
        strict,
        work,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_alias_head_via(
    route: &dyn AliasHeadRoute,
    analyzer: &dyn IAnalyzer,
    mut expression: AliasTypeExpr,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    mut depth: usize,
    strict: bool,
    mut work: Option<&mut usize>,
) -> Result<AliasTypeExpr, ExternalRoute> {
    // Each hop replaces the head with the alias's target, so the walk is a loop.
    loop {
        if cancellation.is_cancelled() {
            return Err(ExternalRoute::Unavailable);
        }
        let AliasTypeExpr::Constructor { site, arguments } = expression else {
            return Ok(expression);
        };
        let prepared = route.syntax(&site.file)?;
        if prepared.source() != site.source.as_ref() {
            return Err(ExternalRoute::Rejected);
        }
        let node = match exact_node(
            prepared.tree().root_node(),
            &site.kind,
            site.start,
            site.end,
        ) {
            Ok(Some(node)) => node,
            Ok(None) => return Err(ExternalRoute::Rejected),
            Err(()) => return Err(ExternalRoute::Unavailable),
        };
        match route.route(&site.file, &site.source, prepared.tree(), node) {
            ExternalRoute::LocalDefinition(definition) => {
                let alias_file = definition.source().clone();
                let prepared = route.syntax(&alias_file)?;
                if alias_file == site.file && prepared.source() != site.source.as_ref() {
                    return Err(ExternalRoute::Rejected);
                }
                let (ranges, _, incomplete) =
                    analyzer.ranges_with_limit(&definition, 8, cancellation);
                if cancellation.is_cancelled() {
                    return Err(ExternalRoute::Unavailable);
                }
                if incomplete {
                    return Err(ExternalRoute::Unavailable);
                }
                if ranges.len() != 1 {
                    return Err(ExternalRoute::Rejected);
                }
                let range = ranges[0];
                let Some(mut alias) = prepared
                    .tree()
                    .root_node()
                    .named_descendant_for_byte_range(range.start_byte, range.end_byte)
                else {
                    return Err(ExternalRoute::Rejected);
                };
                let nominal = matches!(alias.kind(), "struct_item" | "enum_item" | "union_item");
                while !nominal && alias.kind() != "type_item" {
                    let Some(parent) = alias.parent() else {
                        return Err(ExternalRoute::Rejected);
                    };
                    alias = parent;
                }
                if !nominal {
                    route.alias_selected();
                    // Count actual alias steps, independently of conversion depth.
                    if depth >= MAX_ALIAS_DEPTH {
                        return Err(ExternalRoute::Unavailable);
                    }
                }
                let Some(name) = alias.child_by_field_name("name") else {
                    return Err(ExternalRoute::Rejected);
                };
                if prepared.source().get(name.start_byte()..name.end_byte())
                    != Some(definition.terminal_name())
                {
                    return Err(ExternalRoute::Rejected);
                }
                let alias_source = Arc::<str>::from(prepared.source());
                let mut local_remaining = 256;
                let remaining = work.as_deref_mut().unwrap_or(&mut local_remaining);
                let mut bindings = HashMap::new();
                let mut supplied = arguments.into_iter().peekable();
                let mut instantiated = Vec::new();
                if let Some(parameter_list) = alias.child_by_field_name("type_parameters") {
                    let mut cursor = parameter_list.walk();
                    for parameter in
                        parameter_list
                            .named_children(&mut cursor)
                            .filter(|parameter| {
                                !parameter.is_extra() && parameter.kind() != "attributes"
                            })
                    {
                        match parameter.kind() {
                            "type_parameter" => {
                                let Some(name) = parameter.child_by_field_name("name") else {
                                    return Err(ExternalRoute::Rejected);
                                };
                                let Some(spelling) =
                                    alias_source.get(name.start_byte()..name.end_byte())
                                else {
                                    return Err(ExternalRoute::Rejected);
                                };
                                let spelling = spelling.strip_prefix("r#").unwrap_or(spelling);
                                let argument = match supplied.next() {
                                    Some(AliasTypeExpr::Lifetime) => {
                                        return Err(ExternalRoute::Rejected);
                                    }
                                    Some(argument) => argument,
                                    None => {
                                        let Some(default) =
                                            parameter.child_by_field_name("default_type")
                                        else {
                                            return Err(ExternalRoute::Rejected);
                                        };
                                        let Some(default) = alias_type_expr(
                                            default,
                                            &alias_file,
                                            &alias_source,
                                            remaining,
                                        ) else {
                                            return Err(ExternalRoute::Unavailable);
                                        };
                                        let Some(expanded) =
                                            substitute_alias_type(&default, &bindings, remaining)
                                        else {
                                            return Err(ExternalRoute::Unavailable);
                                        };
                                        expanded
                                    }
                                };
                                if nominal {
                                    let instance = if strict {
                                        clone_alias_type(&argument, remaining)
                                            .ok_or(ExternalRoute::Unavailable)?
                                    } else {
                                        argument.clone()
                                    };
                                    instantiated.push(instance);
                                }
                                if bindings.insert(spelling.to_owned(), argument).is_some() {
                                    return Err(ExternalRoute::Rejected);
                                }
                            }
                            "lifetime" | "lifetime_parameter" => {
                                // Rust elides lifetime arguments at a type use.
                                // Consume one only when the next supplied syntax
                                // is actually a lifetime.
                                if matches!(supplied.peek(), Some(AliasTypeExpr::Lifetime)) {
                                    supplied.next();
                                }
                            }
                            "const_parameter" => {
                                if strict {
                                    return Err(ExternalRoute::Rejected);
                                }
                                let has_default = parameter.child_by_field_name("value").is_some();
                                match supplied.next() {
                                    Some(AliasTypeExpr::Lifetime) => {
                                        return Err(ExternalRoute::Rejected);
                                    }
                                    Some(_) => {}
                                    None if !has_default => return Err(ExternalRoute::Rejected),
                                    None => {}
                                }
                            }
                            _ => return Err(ExternalRoute::Rejected),
                        }
                    }
                }
                if supplied.next().is_some() {
                    return Err(ExternalRoute::Rejected);
                }
                if nominal {
                    return Ok(AliasTypeExpr::Constructor {
                        site,
                        arguments: instantiated,
                    });
                }
                let Some(target) = alias.child_by_field_name("type") else {
                    return Err(ExternalRoute::Rejected);
                };
                let Some(target) = alias_type_expr(target, &alias_file, &alias_source, remaining)
                else {
                    return Err(ExternalRoute::Unavailable);
                };
                let Some(expanded) = substitute_alias_type(&target, &bindings, remaining) else {
                    return Err(ExternalRoute::Unavailable);
                };
                expression = expanded;
                depth += 1;
            }
            ExternalRoute::Unproven => return Err(ExternalRoute::Unproven),
            ExternalRoute::Unavailable => return Err(ExternalRoute::Unavailable),
            _ => return Ok(AliasTypeExpr::Constructor { site, arguments }),
        }
    }
}

pub(crate) fn selected_formal_route(
    analyzer: &dyn IAnalyzer,
    expression: AliasTypeExpr,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    depth: usize,
) -> ExternalRoute {
    let expression = match expand_alias_head(analyzer, expression, cancellation, depth, false) {
        Ok(expression) => expression,
        Err(route) => return route,
    };
    let AliasTypeExpr::Constructor { site, .. } = expression else {
        return ExternalRoute::Rejected;
    };
    let prepared = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == Language::Rust)
        .map(|provider| {
            provider.structural_syntax_limited(&site.file, 1_048_576, Some(cancellation))
        });
    let prepared = match prepared {
        Some(StructuralSyntaxLimitedOutcome::Available(prepared)) => prepared,
        Some(
            StructuralSyntaxLimitedOutcome::Exceeded { .. }
            | StructuralSyntaxLimitedOutcome::Stopped(_)
            | StructuralSyntaxLimitedOutcome::Cancelled,
        ) => return ExternalRoute::Unavailable,
        Some(StructuralSyntaxLimitedOutcome::Unavailable) | None => {
            return ExternalRoute::Unavailable;
        }
    };
    let prepared = prepared.into_inner();
    if prepared.source() != site.source.as_ref() {
        return ExternalRoute::Rejected;
    }
    match exact_node(
        prepared.tree().root_node(),
        &site.kind,
        site.start,
        site.end,
    ) {
        Ok(Some(node)) => selected_external_route(
            analyzer,
            &site.file,
            &site.source,
            prepared.tree(),
            node,
            cancellation,
        ),
        Ok(None) => ExternalRoute::Rejected,
        Err(()) => ExternalRoute::Unavailable,
    }
}
pub(crate) fn exact_node<'tree>(
    root: Node<'tree>,
    kind: &str,
    start: usize,
    end: usize,
) -> Result<Option<Node<'tree>>, ()> {
    let mut pending = vec![root];
    let mut inspected = 0;
    while let Some(node) = pending.pop() {
        inspected += 1;
        if inspected > 100_000 {
            return Err(());
        }
        if node.start_byte() == start && node.end_byte() == end && node.kind() == kind {
            return Ok(Some(node));
        }
        if node.start_byte() > start || node.end_byte() < end {
            continue;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    Ok(None)
}

pub(crate) enum ExternalRoute {
    Selected(String),
    LocalDefinition(brokk_bifrost_analysis::analyzer::CodeUnit),
    Rejected,
    /// The route may be external, but its root binding is not proven.
    Unproven,
    Unavailable,
}

pub(crate) fn selected_external_route(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    source: &Arc<str>,
    tree: &tree_sitter::Tree,
    node: Node<'_>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> ExternalRoute {
    let Some(leaf) = lookup_leaf(node) else {
        return ExternalRoute::Rejected;
    };
    use brokk_bifrost_analysis::analyzer::usages::get_definition::{
        DefinitionLookupRequest, resolve_definition_only_batch_with_source_tree,
    };
    let resolve = |name: Node<'_>| {
        resolve_definition_only_batch_with_source_tree(
            analyzer,
            vec![DefinitionLookupRequest {
                file: file.clone(),
                line: None,
                column: None,
                start_byte: Some(name.start_byte()),
                end_byte: Some(name.end_byte()),
            }],
            file.clone(),
            source.clone(),
            Some(tree.clone()),
            Some(cancellation),
        )
        .pop()
        .expect("one definition request has one outcome")
    };
    let answer = resolve(leaf);
    if matches!(
        answer.status,
        DefinitionLookupStatus::Cancelled
            | DefinitionLookupStatus::ExceededBudget(_)
            | DefinitionLookupStatus::Unavailable
            | DefinitionLookupStatus::Incomplete
    ) {
        return ExternalRoute::Unavailable;
    }
    if answer.status == DefinitionLookupStatus::Resolved
        && answer.definitions.len() == 1
        && answer.modeled_definitions.is_empty()
        && answer.lexical_definition.is_none()
    {
        return ExternalRoute::LocalDefinition(answer.definitions[0].clone());
    }
    let leaf_claim = match boundary_claim(&answer) {
        Ok(claim) => claim,
        Err(route) => return route,
    };
    // Explicit scoped paths can reach an unindexed declared dependency without
    // an import claim. The resolver still proves that no local or modeled
    // declaration won. Use only the exact parsed route text. A claim names its
    // import, so the written path may be a single segment.
    if leaf_claim.is_none()
        && !answer.reference.as_ref().is_some_and(|reference| {
            source.get(node.start_byte()..node.end_byte()) == Some(reference.text.as_str())
                || reference_selects_owner(node, source, reference)
        })
    {
        return ExternalRoute::Rejected;
    }
    let Some(parts) = structured_route(node, source) else {
        return ExternalRoute::Rejected;
    };
    if parts.len() < 2 && leaf_claim.is_none() {
        return ExternalRoute::Rejected;
    }
    // An unindexed boundary is not proof that a block-local item or import did
    // not shadow the external root. Reuse the shared lexical inventory; only
    // native resolution may establish a local identity.
    let rust = brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer::<
        super::super::RustAnalyzer,
    >(analyzer)
    .expect("Rust selected types require a Rust analyzer");
    let caches = rust.inner.adapter().lexical_caches();
    let root = brokk_bifrost_core::analyzer::tree_walk::root_node(node);
    let scope = brokk_bifrost_rust::lexical_scope::rust_lexical_scope_index_with(caches, source);
    // The bindings of the written root, one entry per lexical scope, innermost
    // first, up to the module boundary: nothing a parent module binds is
    // inherited. An import whose cfg is proven inactive in every selected context
    // is dropped; an unknown activation keeps it as a conditional binding.
    let chain = scope.root_binding_chain_at(caches, root, source, &parts[0], node.start_byte());
    // An attribute that can expand rewrites the whole body it is on, binding and
    // path included, so a named binding does not win over it as it does over a
    // glob or macro. Nothing found at or below such a scope is trusted.
    if chain.iter().any(|scope| scope.rewritten) {
        return ExternalRoute::Unproven;
    }
    // One cfg evaluation for every candidate: per scope its imports, its items,
    // then its hazards.
    let conditions = chain
        .iter()
        .flat_map(|scope| {
            scope
                .imports
                .iter()
                .map(|binding| &binding.cfg_condition)
                .chain(scope.items.iter().map(|item| &item.cfg_condition))
                .chain(scope.hazards.iter())
        })
        .cloned()
        .collect::<Vec<_>>();
    let cfg = super::super::std_types::selected_cfg_activations(
        analyzer,
        file,
        &conditions,
        cancellation,
    );
    let mut offset = 0;
    // Inactive candidates are dropped. An Active hazard or an Unknown one stays
    // a hazard.
    struct ScopeLive<'a> {
        imports: Vec<(&'a RootBindingImport, RustSelectedActivation)>,
        active_items: usize,
        unknown_items: usize,
        hazard: bool,
    }
    impl ScopeLive<'_> {
        fn bindings(&self) -> usize {
            self.imports.len() + self.active_items + self.unknown_items
        }
        /// Whether any live binding may or may not apply.
        fn conditional(&self) -> bool {
            self.unknown_items > 0
                || self
                    .imports
                    .iter()
                    .any(|(_, activation)| *activation == RustSelectedActivation::Unknown)
        }
    }
    let live = chain
        .iter()
        .map(|scope| {
            // Partition this scope before examining any hazard. Short-circuiting
            // the hazard scan must never shift the activations of a later scope.
            let end = offset + scope.imports.len() + scope.items.len() + scope.hazards.len();
            let scope_activations = &cfg.activations[offset..end];
            offset = end;
            let (import_activations, rest) = scope_activations.split_at(scope.imports.len());
            let (items, hazards) = rest.split_at(scope.items.len());
            let imports = scope
                .imports
                .iter()
                .zip(import_activations.iter().copied())
                .filter(|(_, activation)| *activation != RustSelectedActivation::Inactive)
                .collect::<Vec<_>>();
            ScopeLive {
                imports,
                active_items: items
                    .iter()
                    .filter(|activation| **activation == RustSelectedActivation::Active)
                    .count(),
                unknown_items: items
                    .iter()
                    .filter(|activation| **activation == RustSelectedActivation::Unknown)
                    .count(),
                hazard: hazards
                    .iter()
                    .any(|activation| *activation != RustSelectedActivation::Inactive),
            }
        })
        .collect::<Vec<_>>();
    debug_assert_eq!(offset, cfg.activations.len());
    // The import that the resolver stopped at, and the index of the segment it
    // binds: the written root (`use cbc::sub;` then `sub::Encryptor`), or a
    // member of a workspace module that re-exports it (`a::sub::Encryptor` with
    // `pub use cbc::sub;` in `a`). Every segment before it is a workspace
    // definition, and the route is the import followed by the segments after it.
    // The leaf's own answer cannot say which segment that is, and it names no
    // import when the path goes on far enough past it.
    let claimed_import = || -> Result<Option<(String, usize)>, ExternalRoute> {
        let segments = brokk_bifrost_rust::graph_support::rust_path_segments(node)
            .expect("a structured route has path segments");
        let (_, owners) = segments.split_last().expect("a path has a segment");
        for (index, owner) in owners.iter().enumerate() {
            let owner = resolve(*owner);
            match owner.status {
                DefinitionLookupStatus::Cancelled
                | DefinitionLookupStatus::ExceededBudget(_)
                | DefinitionLookupStatus::Unavailable
                | DefinitionLookupStatus::Incomplete => return Err(ExternalRoute::Unavailable),
                DefinitionLookupStatus::Resolved if !owner.definitions.is_empty() => {}
                DefinitionLookupStatus::UnresolvableImportBoundary => {
                    let claim = boundary_claim(&owner)?;
                    // Two answers for one path must name one import.
                    if leaf_claim.is_some() && claim != leaf_claim {
                        return Err(ExternalRoute::Unproven);
                    }
                    return Ok(claim.map(|subject| (subject, index)));
                }
                _ if leaf_claim.is_some() => return Err(ExternalRoute::Unproven),
                _ => return Ok(None),
            }
        }
        Ok(leaf_claim.clone().map(|subject| (subject, owners.len())))
    };
    let route_after = |subject: &str, index: usize| {
        let route =
            super::super::crate_identity::expand_import_reference(subject, &parts[index + 1..])
                .expect("a crate name or a checked claim subject is a path");
        ExternalRoute::Selected(super::super::crate_identity::RustOverlayCrates::pack_name(
            &route,
        ))
    };
    for (position, scope_live) in live.iter().enumerate() {
        // The nearest scope with a live binding decides; outer ones are shadowed.
        if scope_live.bindings() == 0 {
            // No binding here. A glob or a macro (item or statement) could still
            // supply the name, whatever binds it further out.
            if scope_live.hazard {
                return ExternalRoute::Unproven;
            }
            continue;
        }
        // Several bindings of one name in one scope do not compile (E0255) when
        // all apply, so the resolver could not have followed any. When some
        // depend on a cfg (`#[cfg(f)] use a as X; #[cfg(not(f))] use b as X;`)
        // exactly one applies per configuration, so the answer is unproven, not
        // a negative. A single item whose cfg is unknown may or may not bind.
        // Several imports of one name may also compile, because a type and a
        // value may share a name (`use cbc::Encryptor as E; use helpers::E;`
        // with `fn E` in helpers). The namespace a written import binds is not
        // lexically known, so several same-name imports cannot be decided here:
        // the route is Unproven, which reports incompleteness, never a
        // definitive Rejected.
        let imports_only = scope_live.active_items + scope_live.unknown_items == 0;
        if scope_live.bindings() > 1 || scope_live.unknown_items > 0 {
            return if scope_live.conditional() || imports_only {
                ExternalRoute::Unproven
            } else {
                ExternalRoute::Rejected
            };
        }
        // A named binding shadows a glob in its own scope, and a macro-expanded
        // item beside it is E0428/E0255 in compiling code, so a hazard in this
        // scope does not block a live binding.
        let import = scope_live.imports.first();
        // An expanding attribute on the declaration itself makes what it binds
        // untrusted too.
        if import.is_some_and(|(binding, _)| binding.rewritten) {
            return ExternalRoute::Unproven;
        }
        let conditional =
            import.is_some_and(|(_, activation)| *activation != RustSelectedActivation::Active);
        let extern_crate = import
            .and_then(|(binding, _)| binding.import.path.as_ref())
            .filter(|path| {
                path.kind
                    == Some(
                        brokk_bifrost_core::analyzer::model::StructuredImportPathKind::ExternCrate,
                    )
            });
        if let Some(path) = extern_crate {
            // An unknown-cfg extern crate cannot prove the root.
            if conditional {
                return ExternalRoute::Unproven;
            }
            // `extern crate X as R;` binds the dependency X under R.
            // `self` is the crate itself, not a dependency.
            let [name] = path.segments.as_slice() else {
                return ExternalRoute::Rejected;
            };
            let name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(name);
            // A sysroot crate (`extern crate alloc;`) is in every
            // extern prelude without a Cargo dependency, so the
            // dependency inventory neither selects nor rejects it.
            if brokk_bifrost_rust::owner_proof::rust_sysroot_extern_prelude_name(name) {
                return route_after(name, 0);
            }
            let Ok(routes) = rust.file_routes(file, Some(&|| !cancellation.is_cancelled())) else {
                return ExternalRoute::Unavailable;
            };
            // The route inventory is three-valued: a declared dependency
            // selects the root, a complete inventory without one proves
            // it is not a dependency, and an incomplete inventory proves
            // neither. Incompleteness is reported as Unproven, never as
            // a definitive negative.
            return match routes.has_available_declared_dependency(file, name) {
                Some(true) => route_after(name, 0),
                Some(false) => ExternalRoute::Rejected,
                None => ExternalRoute::Unproven,
            };
        }
        let claimed = match claimed_import() {
            Ok(claimed) => claimed,
            Err(route) => return route,
        };
        let Some((subject, index)) = claimed else {
            // The path reaches no external import, so it is not external. A
            // conditional import may still shadow the extern prelude, so it is
            // unproven: rejection is a definitive negative.
            return if conditional {
                ExternalRoute::Unproven
            } else {
                ExternalRoute::Rejected
            };
        };
        // A type item of the root is a local identity. Only a module can lead on
        // to an import.
        if index == 0 && import.is_none() {
            return ExternalRoute::Rejected;
        }
        let shadows = live[position + 1..]
            .iter()
            .any(|outer| outer.hazard || outer.bindings() > 0);
        // For a member of a module, the resolver can follow the module that this
        // binding shadows (`use crate::q as a;` in a block, beside `mod a`).
        if index > 0 && shadows {
            return ExternalRoute::Unproven;
        }
        if !conditional {
            return route_after(&subject, index);
        }
        // If no other binding or hazard exists at or outside this scope, and the
        // extern prelude and language prelude cannot bind the name either, then in
        // every configuration where this path compiles the import must be active,
        // so its claim stands. If it were inactive, any of those could bind the
        // written root instead (`#[cfg(f)] use cbc as ecb;` leaves `ecb` the
        // dependency `ecb`).
        if scope_live.hazard || shadows {
            return ExternalRoute::Unproven;
        }
        let may_bind = match extern_or_prelude_may_bind(
            rust,
            file,
            cancellation,
            &parts[0],
            (index == 0).then_some(subject.as_str()),
            cfg.extern_prelude_open,
        ) {
            Ok(may_bind) => may_bind,
            Err(route) => return route,
        };
        return if may_bind {
            ExternalRoute::Unproven
        } else {
            route_after(&subject, index)
        };
    }
    match leaf_claim {
        // No binding of the root in any scope: the extern prelude supplies it,
        // and the walk above found no glob, macro or expanding attribute that
        // could shadow it (derive and attribute proc macros are tracked in #15577).
        None => ExternalRoute::Selected(
            super::super::crate_identity::RustOverlayCrates::pack_name(&parts),
        ),
        // A claim without a visible import of the root is not one this code can
        // place, such as an import in another workspace crate (`inner::Enc`).
        Some(_) => ExternalRoute::Unproven,
    }
}

/// The import that an answer stopped at, when it stopped at an unindexed import
/// boundary. `None` is a boundary that names no import: an explicit scoped path
/// into a dependency. `Err` is the route of any other answer.
fn boundary_claim(answer: &DefinitionLookupOutcome) -> Result<Option<String>, ExternalRoute> {
    if answer.status != DefinitionLookupStatus::UnresolvableImportBoundary
        || !answer.definitions.is_empty()
        || !answer.modeled_definitions.is_empty()
    {
        return Err(ExternalRoute::Rejected);
    }
    let [diagnostic] = answer.diagnostics.as_slice() else {
        return Err(ExternalRoute::Rejected);
    };
    if diagnostic.kind != "unindexed_import_boundary" {
        return Err(ExternalRoute::Rejected);
    }
    let Some(claim) = diagnostic.claim.as_ref() else {
        return Ok(None);
    };
    // Several subjects mean the name has more than one candidate binding (for
    // example two same-name imports). That is ambiguous, not a proven negative.
    let [subject] = claim.subjects.as_slice() else {
        return Err(ExternalRoute::Unproven);
    };
    if claim.kind != UnindexedClaimKind::ExternalBoundary {
        return Err(ExternalRoute::Rejected);
    }
    // Broken source (`use cbc:: as x;`) can name an empty segment.
    if super::super::crate_identity::expand_import_reference(subject, &[]).is_none() {
        return Err(ExternalRoute::Unproven);
    }
    Ok(Some(subject.clone()))
}

/// Whether something other than a cfg-unknown import of `root_name` could bind
/// it: a crate-root `extern crate X as <root_name>;`, `--extern` flags, an extern-prelude
/// crate (`RustOwnerProof::is_in_extern_prelude`: sysroot, dependency, own library), a name the language prelude injects, or a declared
/// dependency (unless `bare_crate` names that same crate, where both alternatives
/// agree). `Err` is the route to return when the answer cannot be read.
fn extern_or_prelude_may_bind(
    rust: &super::super::RustAnalyzer,
    file: &ProjectFile,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    root_name: &str,
    bare_crate: Option<&str>,
    extern_prelude_open: bool,
) -> Result<bool, ExternalRoute> {
    use brokk_bifrost_analysis::analyzer::{QueryScope, i_analyzer::AnalyzerQueryScope};
    use brokk_bifrost_rust::prelude::{RustPreludeNamespace, rust_prelude_candidate};
    let query_scope = AnalyzerQueryScope::new(rust);
    let keep_going = || !cancellation.is_cancelled();
    let proof = brokk_bifrost_rust::owner_proof::RustOwnerProof::new_while(
        rust,
        query_scope.token(),
        &keep_going,
        true,
    )
    .map_err(|_| ExternalRoute::Unavailable)?;
    // A crate-root `extern crate X as <root>;` puts the alias in the extern
    // prelude of every module. Unreadable roots fail closed. `--extern` flags
    // may bind any name the manifests do not declare.
    if proof
        .crate_root_has_extern_crate_alias_for(file, root_name)
        .unwrap_or(true)
        || extern_prelude_open
    {
        return Ok(true);
    }
    // The import binds the crate the extern prelude would bind under the same
    // name, so both alternatives agree.
    if bare_crate.is_some_and(|subject| {
        brokk_bifrost_rust::imports::rust_binding_name_matches(subject, root_name)
    }) {
        return Ok(false);
    }
    let routes = rust
        .file_routes(file, Some(&|| !cancellation.is_cancelled()))
        .map_err(|_| ExternalRoute::Unavailable)?;
    // The extern prelude: the sysroot crates, a declared dependency, and the
    // package's own library under its crate name (visible to bin, test, bench
    // and example targets). An unreadable dependency answer is open too.
    Ok(proof.is_in_extern_prelude(file, root_name)
        || rust_prelude_candidate(root_name, RustPreludeNamespace::Type)
        || rust_prelude_candidate(root_name, RustPreludeNamespace::Value)
        || routes.has_available_declared_dependency(file, root_name) != Some(false))
}

pub(crate) fn structured_route(node: Node<'_>, source: &str) -> Option<Vec<String>> {
    use brokk_bifrost_rust::graph_support::{rust_path_is_leading_absolute, rust_path_segments};
    if rust_path_is_leading_absolute(node) {
        return None;
    }
    rust_path_segments(node)?
        .into_iter()
        .map(|segment| {
            if !matches!(segment.kind(), "identifier" | "type_identifier") {
                return None;
            }
            let written = source.get(segment.start_byte()..segment.end_byte())?;
            let name = written.strip_prefix("r#").unwrap_or(written);
            (!name.is_empty()).then(|| name.to_owned())
        })
        .collect()
}

pub(crate) fn lookup_leaf(mut node: Node<'_>) -> Option<Node<'_>> {
    while matches!(node.kind(), "scoped_identifier" | "scoped_type_identifier") {
        node = node.child_by_field_name("name")?;
    }
    matches!(node.kind(), "identifier" | "type_identifier").then_some(node)
}

// A qualifier can be the owner of the resolver's whole scoped expression
// (`rabbit::Rabbit` inside `rabbit::Rabbit::new`). Accept that evidence only
// through AST path edges and the exact selected leaf; text prefixes cannot
// establish which owner the resolver selected.
fn reference_selects_owner(
    qualifier: Node<'_>,
    source: &str,
    reference: &brokk_bifrost_core::analyzer::usages::reference_site::ResolvedReferenceSite,
) -> bool {
    let Some(leaf) = lookup_leaf(qualifier) else {
        return false;
    };
    if reference.focus_start_byte != leaf.start_byte()
        || reference.focus_end_byte != leaf.end_byte()
    {
        return false;
    }
    let mut owner = qualifier;
    while let Some(parent) = owner.parent() {
        let owner_edge = match parent.kind() {
            "generic_type" | "generic_type_with_turbofish" => {
                parent.child_by_field_name("type") == Some(owner)
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                parent.child_by_field_name("path") == Some(owner)
            }
            _ => false,
        };
        if !owner_edge {
            return false;
        }
        if parent.byte_range() == (reference.range.start_byte..reference.range.end_byte)
            && source.get(parent.start_byte()..parent.end_byte()) == Some(reference.text.as_str())
        {
            return true;
        }
        owner = parent;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::analyzer::{Range, usages::reference_site::ResolvedReferenceSite};

    #[test]
    fn extern_prelude_refuses_open_route() {
        let (_fixture, analyzer) = super::super::super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='route_open'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../../../unavailable.rs'\n",
            ),
            ("src/lib.rs", "pub fn f() {}"),
        ]);
        let file = super::super::super::test_support::analyzed_file(&analyzer, "src/lib.rs");
        let scope = brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope::capturing_read_incompleteness(&analyzer);
        let result = brokk_bifrost_rust::graph_support::with_usage_read_frame(&analyzer, || {
            extern_or_prelude_may_bind(
                &analyzer,
                &file,
                &Default::default(),
                "outside",
                None,
                false,
            )
        });
        assert!(matches!(result, Ok(true) | Err(ExternalRoute::Unavailable)));
        assert!(
            !scope.captured_read_incompleteness().is_empty(),
            "route path must record its open evidence"
        );
    }

    #[test]
    fn extern_prelude_owner_proof_keeps_open_routes_open() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{AnalyzerQueryScope, QueryScope};
        let (_fixture, analyzer) = super::super::super::test_support::certified_project(&[
            (
                "Cargo.toml",
                "[package]\nname='route_open'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='../../../unavailable.rs'\n",
            ),
            ("src/lib.rs", "pub fn f() {}"),
        ]);
        let file = super::super::super::test_support::analyzed_file(&analyzer, "src/lib.rs");
        let scope = AnalyzerQueryScope::new(&analyzer);
        brokk_bifrost_rust::graph_support::with_usage_read_frame(&analyzer, || {
            let proof = brokk_bifrost_rust::owner_proof::RustOwnerProof::new_while(
                &analyzer,
                scope.token(),
                &|| true,
                true,
            )
            .unwrap();
            assert!(!proof.is_in_extern_prelude(&file, "outside"));
            assert!(
                !proof.routes_are_complete(),
                "the extern prelude route read must stay open"
            );
        });
    }

    #[test]
    fn enclosing_external_reference_requires_exact_owner_and_focus() {
        let source = "fn run() { rabbit::Rabbit::new(); rc5::RC5_32_12_16::new(); rabbit::RabbitX::new(); cbc::Encryptor::<des::Des>::new(); }";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let expression = |text: &str| {
            let start = source.find(text).unwrap();
            tree.root_node()
                .named_descendant_for_byte_range(start, start + text.len())
                .unwrap()
        };
        let make_reference = |node: Node<'_>| {
            let owner = node.child_by_field_name("path").unwrap();
            let owner = owner.child_by_field_name("type").unwrap_or(owner);
            let leaf = lookup_leaf(owner).unwrap();
            ResolvedReferenceSite {
                path: "src/lib.rs".into(),
                text: source[node.byte_range()].into(),
                range: Range {
                    start_byte: node.start_byte(),
                    end_byte: node.end_byte(),
                    start_line: 1,
                    end_line: 1,
                },
                focus_start_byte: leaf.start_byte(),
                focus_end_byte: leaf.end_byte(),
            }
        };
        for spelling in [
            "rabbit::Rabbit::new",
            "rc5::RC5_32_12_16::new",
            "cbc::Encryptor::<des::Des>::new",
        ] {
            let scoped = expression(spelling);
            let owner = scoped.child_by_field_name("path").unwrap();
            let owner = owner.child_by_field_name("type").unwrap_or(owner);
            assert!(reference_selects_owner(
                owner,
                source,
                &make_reference(scoped)
            ));
        }
        let generic = expression("cbc::Encryptor::<des::Des>::new");
        let generic_owner = generic.child_by_field_name("path").unwrap();
        let head = generic_owner.child_by_field_name("type").unwrap();
        let mut argument_focus = make_reference(generic);
        let argument = expression("des::Des");
        let argument_leaf = lookup_leaf(argument).unwrap();
        argument_focus.focus_start_byte = argument_leaf.start_byte();
        argument_focus.focus_end_byte = argument_leaf.end_byte();
        assert!(!reference_selects_owner(head, source, &argument_focus));
        let scoped = expression("rabbit::Rabbit::new");
        let owner = scoped.child_by_field_name("path").unwrap();
        let reference = make_reference(scoped);
        let mut different_focus = reference.clone();
        let root = owner.child_by_field_name("path").unwrap();
        different_focus.focus_start_byte = root.start_byte();
        different_focus.focus_end_byte = root.end_byte();
        assert!(!reference_selects_owner(owner, source, &different_focus));
        let mut not_an_ancestor = make_reference(expression("rabbit::RabbitX::new"));
        not_an_ancestor.focus_start_byte = reference.focus_start_byte;
        not_an_ancestor.focus_end_byte = reference.focus_end_byte;
        assert!(!reference_selects_owner(owner, source, &not_an_ancestor));
        let mut textual_near_miss = reference;
        textual_near_miss.text = "rabbit::RabbitX::new".into();
        assert!(!reference_selects_owner(owner, source, &textual_near_miss));
    }

    /// The route of the last `written` path in `lib_rs`, under a manifest that
    /// depends on `cbc`, `des`, `cipher` and `rabbit` (none of them on disk).
    fn route_of(lib_rs: &str, written: &str) -> ExternalRoute {
        use crate::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
        use brokk_bifrost_core::analyzer::model::Language;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"same_name\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\
                 [dependencies]\ncbc = \"=0.1.2\"\ndes = \"=0.8.1\"\ncipher = \"=0.4.4\"\nrabbit = \"=0.4.1\"\n",
            )
            .file("src/lib.rs", lib_rs)
            .build();
        let (_workspace, analyzer) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        let file = project.file("src/lib.rs");
        let source: Arc<str> = Arc::from(lib_rs);
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(lib_rs, None).unwrap();
        let start = lib_rs.rfind(written).unwrap();
        let path = tree
            .root_node()
            .named_descendant_for_byte_range(start, start + written.len())
            .unwrap();
        let _scope = AnalyzerQueryScope::new(&analyzer);
        selected_external_route(
            &analyzer,
            &file,
            &source,
            &tree,
            path,
            &brokk_bifrost_core::cancellation::CancellationToken::default(),
        )
    }

    /// The route of the constructor's owner in `E::<D>::new`.
    fn route_of_e(lib_rs: &str) -> ExternalRoute {
        route_of(lib_rs, "E")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15847: a dotted import claim was the whole route, so the written path after the import was dropped"
    )]
    fn a_claimed_import_of_the_root_keeps_the_rest_of_the_written_path() {
        for (items, written, expected) in [
            ("use cbc::sub;", "sub::Encryptor", "cbc.sub.Encryptor"),
            ("use des::sub2 as ds;", "ds::Des", "des.sub2.Des"),
            ("use cbc::a;", "a::b::Encryptor", "cbc.a.b.Encryptor"),
            (
                "use cbc::r#async;",
                "r#async::Encryptor",
                "cbc.async.Encryptor",
            ),
            ("use cbc;", "cbc::sub::Encryptor", "cbc.sub.Encryptor"),
            (
                "use cbc::sub::{self};",
                "sub::Encryptor",
                "cbc.sub.Encryptor",
            ),
            (
                "use cbc::sub::{self, Other};",
                "sub::Encryptor",
                "cbc.sub.Encryptor",
            ),
            (
                "mod a { pub use cbc::sub; }\nuse crate::a::sub;",
                "sub::Encryptor",
                "cbc.sub.Encryptor",
            ),
            // The claimed import binds the leaf here, so it is the whole route.
            (
                "mod o { pub mod a { pub use cbc::Encryptor as Enc; } }\nuse crate::o::a;",
                "a::Enc",
                "cbc.Encryptor",
            ),
            (
                "mod a { pub use cbc::Encryptor; }",
                "a::Encryptor",
                "cbc.Encryptor",
            ),
            // It binds a member of a workspace module here (#22914).
            (
                "mod a { pub use cbc::sub; }",
                "a::sub::Encryptor",
                "cbc.sub.Encryptor",
            ),
            (
                "mod o { pub mod a { pub use cbc::sub as s; } }\nuse crate::o::a;",
                "a::s::deep::Encryptor",
                "cbc.sub.deep.Encryptor",
            ),
            (
                "mod o { pub mod a { pub use cbc as c; } }",
                "o::a::c::sub::Encryptor",
                "cbc.sub.Encryptor",
            ),
            // The binder's name repeats in the path.
            (
                "mod sub { pub use cbc::sub; }",
                "sub::sub::sub::Encryptor",
                "cbc.sub.sub.Encryptor",
            ),
        ] {
            let route = route_of(
                &format!("{items}\nfn run(key: &[u8]) {{ let _ = {written}::new(key); }}\n"),
                written,
            );
            assert!(
                matches!(&route, ExternalRoute::Selected(route) if route == expected),
                "{items} {written}: {}",
                route_name(&route)
            );
        }
    }

    #[test]
    fn a_single_import_of_the_root_selects_its_member_route() {
        let route = route_of_e(
            "use cipher::KeyIvInit;\nuse cbc::Encryptor as E;\nuse des::Des as D;\n\
             fn run(key: &[u8], iv: &[u8]) { let _ = E::<D>::new(key.into(), iv.into()); }\n",
        );
        assert!(
            matches!(&route, ExternalRoute::Selected(route) if route == "cbc.Encryptor"),
            "{}",
            route_name(&route)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15667: two same-name imports (a type and a value may share a name) were a definitive negative"
    )]
    fn several_imports_of_the_root_are_unproven_never_rejected() {
        // `helpers::E` is a function (value namespace) and `cbc::Encryptor` a type,
        // so both imports compile; which one the path means is not lexically known.
        let route = route_of_e(
            "use cipher::KeyIvInit;\nmod helpers { #[allow(non_snake_case)] pub fn E() {} }\n\
             use cbc::Encryptor as E;\nuse helpers::E;\nuse des::Des as D;\n\
             fn run(key: &[u8], iv: &[u8]) { let _ = E::<D>::new(key.into(), iv.into()); }\n",
        );
        assert!(
            matches!(route, ExternalRoute::Unproven),
            "{}",
            route_name(&route)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22914: a member path through a block-local import was answered from the outer module that the import shadows"
    )]
    fn a_block_import_that_shadows_a_module_is_unproven() {
        // rustc reads both paths through `q`. The resolver reads them through
        // the module `a` that the block-local import shadows.
        for (items, written) in [
            (
                "mod a { pub use cbc::Encryptor; }\nmod q { pub struct Encryptor; }",
                "a::Encryptor",
            ),
            (
                "mod p { pub mod a { pub use cbc::sub; } }\nuse crate::p::*;\n\
                 mod q { pub use des::sub2 as sub; }",
                "a::sub::Encryptor",
            ),
        ] {
            let route = route_of(
                &format!(
                    "{items}\nfn run(key: &[u8]) {{ use crate::q as a; let _ = {written}::new(key); }}\n"
                ),
                written,
            );
            assert!(
                matches!(route, ExternalRoute::Unproven),
                "{items} {written}: {}",
                route_name(&route)
            );
        }
    }

    fn route_name(route: &ExternalRoute) -> String {
        match route {
            ExternalRoute::Selected(route) => format!("Selected({route})"),
            ExternalRoute::LocalDefinition(unit) => format!("LocalDefinition({unit:?})"),
            ExternalRoute::Rejected => "Rejected".into(),
            ExternalRoute::Unproven => "Unproven".into(),
            ExternalRoute::Unavailable => "Unavailable".into(),
        }
    }
}
