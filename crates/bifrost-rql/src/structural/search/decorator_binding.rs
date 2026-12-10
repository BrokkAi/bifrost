//! Typed projection of decorators applied to formal parameters.
//!
//! The relation is deliberately anchored by the structural parameter fact and
//! its `Decorator` role edges. Names and import identity come from the
//! analyzer's lexical environment; parameter ordinals come from semantic
//! source mappings or the shared formal-parameter layout. No source-text
//! parsing is performed here.

use super::super::lexical_environment::{
    BindingOfOutcome, EnvironmentFileResult, environment_for_file,
};
use super::super::occurrence_rows::ast_id;
use super::super::occurrences::Namespace;
use super::call_binding::CallBindingValue;
use super::results::{CodeQueryDecoratedParameter, DetailedCodeQueryDecoratedParameterEvidence};
use super::*;
use crate::analyzer::lexical_definitions::formal_parameter_slots;
use crate::analyzer::semantic::{
    DurablePortIdentity, ProcedurePortHandle, SemanticValueKind, StructuralNodeIdentity,
};
use crate::analyzer::usages::get_definition::parse_tree_for_language;
use crate::analyzer::{
    JavaAnnotationArtifact, JavaAnnotationTypeResolution, JavaAnnotationTypeRoute,
    JavaAnnotationTypeStatus,
};
use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
use brokk_bifrost_analysis::analyzer::i_analyzer::AttributeTypeStatus as CSharpAttributeTypeStatus;
use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;

#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::BINDING_STATUS;
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::COMPLETION;
#[allow(unused_imports)] // Preserve the producer path for the shared schema labels.
pub(super) use brokk_bifrost_rql_api::structural::labels::COVERAGE;

#[derive(Debug, Clone)]
pub(super) struct DecoratedParameterValue {
    pub(super) file: ProjectFile,
    pub(super) range: Range,
    pub(super) row: CodeQueryDecoratedParameter,
    pub(super) semantic: Option<Box<DetailedCodeQueryDecoratedParameterEvidence>>,
}

impl DecoratedParameterValue {
    pub(super) fn id(&self) -> &str {
        &self.row.id
    }
}

/// Expand one structural parameter match into one row per decorator role edge.
pub(super) fn expansions_for_seed(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    declarations: &mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
    semantic: Option<&mut SemanticQueryContext<'_>>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut guarded_paths::DiagnosticSink,
    cancellation: Option<&CancellationToken>,
) -> Vec<PipelineExpansion> {
    let parameter = seed.facts.node(seed.fact_match.node);
    let parameter_range = seed_range(seed);
    let parameter_id = ast_id(seed.facts.source_identity(), seed.fact_match.node);
    let (_, omitted) = enclosing_declaration_value(analyzer, seed, declarations);
    // Promoted constructor parameters can also be indexed as fields, so the
    // owner must be an exact enclosing callable declaration; a field owner
    // would erase the formal ordinal. Local callables such as a class declared
    // inside a method body are not in the declaration index, so fall back to
    // the nearest enclosing callable declaration that is.
    let owner = parameter_callable_owner(analyzer, seed, declarations);
    // Rows come only from decorator targets, so an undecorated parameter
    // withholds nothing when its owner is not proven unique.
    if owner.is_none()
        && let Some(incompleteness) = omitted
        && seed
            .facts
            .role_targets(seed.fact_match.node, Role::Decorator)
            .next()
            .is_some()
    {
        report_unproven_enclosing_owner(
            diagnostics,
            sink,
            seed.language,
            "decorator-bindings",
            incompleteness,
        );
    }
    let owner_id = owner.as_ref().map(DeclarationValue::site_id);
    let environment = environment_for_file(analyzer, &seed.file);
    let (semantic_identity, semantic_reason) = semantic.map_or((None, None), |context| {
        let procedures = context.procedure_of_match(seed);
        semantic_parameter_identity(
            &procedures,
            &StructuralNodeIdentity::new(seed.facts.source_identity(), seed.fact_match.node),
        )
    });
    let syntax_ordinal = owner.as_ref().and_then(|owner| {
        let tree = parse_tree_for_language(&seed.file, seed.language, seed.facts.source())?;
        let layout = formal_parameter_slots(
            seed.language,
            tree.root_node(),
            seed.facts.source(),
            &owner.range,
        )?;
        let parameter_slot = layout
            .slots
            .iter()
            .enumerate()
            .find(|(_, slot)| slot.declaration_range == parameter_range)?;
        Some(
            layout.slots[..=parameter_slot.0]
                .iter()
                .filter(|slot| !slot.receiver)
                .count()
                .saturating_sub(1),
        )
    });
    let identity = semantic_identity
        .or_else(|| syntax_ordinal.map(ParameterIdentity::incomplete_with_ordinal));
    let attribute_tree = matches!(seed.language, Language::CSharp | Language::Php)
        .then(|| parse_tree_for_language(&seed.file, seed.language, seed.facts.source()))
        .flatten();
    let decorator_targets = seed
        .facts
        .role_targets(seed.fact_match.node, Role::Decorator)
        .collect::<Vec<_>>();
    decorator_targets
        .into_iter()
        .enumerate()
        .map(|(decorator_ordinal, target)| {
            let decorator_range = Range {
                start_byte: target.span.start_byte,
                end_byte: target.span.end_byte,
                start_line: seed.facts.line_column_of_byte(target.span.start_byte).0,
                end_line: seed.facts.line_column_of_byte(target.span.end_byte).0,
            };
            let decorator_id = target
                .node
                .map(|node| ast_id(seed.facts.source_identity(), node));
            let structured_name = target
                .name
                .and_then(|span| seed.facts.source().get(span.start_byte..span.end_byte))
                .filter(|name| !name.is_empty());
            let (decorator_name, binding) = match structured_name {
                Some(name) => (
                    name.to_owned(),
                    if seed.language == Language::Java {
                        java_annotation_binding(analyzer, seed, &decorator_range, cancellation)
                    } else if seed.language == Language::Php {
                        php_attribute_binding(
                            analyzer,
                            seed,
                            attribute_tree.as_ref(),
                            target.span,
                            &environment,
                        )
                    } else if seed.language == Language::CSharp {
                        attribute_type_binding(analyzer, seed, attribute_tree.as_ref(), target.span)
                    } else {
                        decorator_binding(&environment, name, decorator_range.start_byte)
                    },
                ),
                None => (
                    "<unknown>".to_string(),
                    DecoratorBinding {
                        status: "unsupported",
                        boundary: BoundaryStatus::ExternalUnknown.label(),
                        reason: Some(
                            "the structural decorator target has no supported name span"
                                .to_string(),
                        ),
                        ..DecoratorBinding::default()
                    },
                ),
            };
            let mut reason = binding.reason;
            if reason.is_none() {
                reason = semantic_reason.clone();
            }
            if reason.is_none() && owner.is_none() {
                reason =
                    Some("the parameter has no exact enclosing callable declaration".to_string());
            }
            let identity = identity
                .clone()
                .unwrap_or_else(ParameterIdentity::incomplete);
            if identity.ordinal.is_none() && reason.is_none() {
                reason = Some(
                    "the parameter has no exact semantic source mapping or formal slot".to_string(),
                );
            }
            let binding_status = binding.status;
            let effective_completion =
                if identity.completion == "complete" && binding.complete && owner.is_some() {
                    "complete"
                } else {
                    "incomplete"
                };
            let effective_coverage = if binding.complete && owner.is_some() {
                identity.coverage
            } else {
                "partial"
            };
            let semantic = (effective_completion == "complete")
                .then(|| identity.semantic.clone())
                .flatten()
                .map(Box::new);
            let id =
                decorated_parameter_id(&parameter_id, decorator_id.as_deref(), decorator_ordinal);
            let row = CodeQueryDecoratedParameter {
                id,
                parameter_id: parameter_id.clone(),
                decorator_id,
                path: rel_path_string(&seed.file),
                language: seed.language.config_label(),
                range: range_for_span(&seed.facts, parameter.span()),
                decorator_range: range_for_span(&seed.facts, target.span),
                owner_id: owner_id.clone(),
                procedure_id: identity.procedure_id,
                value_id: identity.value_id,
                parameter_ordinal: identity.ordinal,
                port_id: identity.port_id,
                decorator_name,
                annotation_type: binding.annotation_type,
                annotation_status: binding.annotation_status,
                annotation_fq_name: binding.annotation_fq_name,
                annotation_route: binding.annotation_route,
                annotation_artifact: binding.annotation_artifact,
                local_name: binding.local_name,
                imported_name: binding.imported_name,
                module: binding.module,
                binding_status,
                boundary: binding.boundary,
                completion: effective_completion,
                coverage: effective_coverage,
                reason,
                terminal: true,
            };
            pipeline_expansion(PipelineValue::DecoratedParameter(Box::new(
                DecoratedParameterValue {
                    file: seed.file.clone(),
                    range: parameter_range,
                    row,
                    semantic,
                },
            )))
        })
        .collect()
}

fn parameter_callable_owner(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    declarations: &mut HashMap<ProjectFile, EnclosingDeclarationIndex>,
) -> Option<DeclarationValue> {
    let mut parent = seed.facts.node(seed.fact_match.node).parent;
    while let Some(node) = parent {
        let fact = seed.facts.node(node);
        if fact.kind.satisfies(NormalizedKind::Callable) {
            let index = declaration_index_for_seed(analyzer, seed, declarations);
            if let Some(declaration) = index.exact.iter().find(|declaration| {
                declaration.unit.is_callable() && declaration.range == fact.range
            }) {
                return Some(declaration.clone());
            }
        }
        parent = fact.parent;
    }
    None
}

/// Whether the formal one call-binding row binds carries an annotation type.
#[derive(Debug, Clone)]
pub(super) enum FormalAnnotationMatch {
    Carries,
    Lacks,
    /// The callee's declaration, its formal, or one of the formal's
    /// decorators could not be read or resolved, so the formal may carry it.
    Undecided(String),
}

/// Decide `:formal-annotation-type` for one exactly bound actual.
///
/// The formal is read from the callee's own declaration, so a call through an
/// interface or abstract member binds to that member's annotated formal even
/// when no implementation body is in the workspace (a source-generated Refit
/// client, for example). The decorators are the formal's structural
/// `Decorator` role edges, bound by the same resolution as `decorator_bindings`.
pub(super) fn formal_annotation_match(
    analyzer: &dyn IAnalyzer,
    value: &CallBindingValue,
    annotation_type: &str,
    cancellation: Option<&CancellationToken>,
) -> FormalAnnotationMatch {
    use FormalAnnotationMatch::Undecided;
    let formal_index = value
        .row()
        .formal_index
        .expect("an exactly bound actual has a formal index");
    let Some(target) = value.site.target.as_ref() else {
        return Undecided("the callee has no workspace declaration to read formals from".into());
    };
    if value.site.formal_layout_id.is_none() {
        return Undecided("the callee's formal layout has no identity".into());
    }
    let file = target.unit.source();
    let language = crate::analyzer::common::language_for_file(file);
    let Some(facts) = analyzer
        .structural_fact_providers()
        .into_iter()
        .find(|provider| provider.structural_language() == language)
        .and_then(|provider| provider.structural_facts(file))
    else {
        return Undecided("the callee's file has no structural facts".into());
    };
    let Some(tree) = parse_tree_for_language(file, language, facts.source()) else {
        return Undecided("the callee's file does not parse".into());
    };
    let Some(layout) =
        formal_parameter_slots(language, tree.root_node(), facts.source(), &target.range)
    else {
        return Undecided("the callee declaration has no formal parameter layout".into());
    };
    let Some(slot) = layout
        .slots
        .iter()
        .filter(|slot| !slot.receiver)
        .nth(formal_index)
    else {
        return Undecided(format!(
            "the callee declaration has no formal at index {formal_index}"
        ));
    };
    let Some(node) = facts.nodes().iter().position(|node| {
        node.kind == NormalizedKind::Parameter
            && node.span().start_byte == slot.declaration_range.start_byte
            && node.span().end_byte == slot.declaration_range.end_byte
    }) else {
        return Undecided("the bound formal has no structural parameter fact".into());
    };
    let seed = SeedMatch {
        language,
        native_producer: None,
        file: file.clone(),
        facts,
        fact_match: FactMatch {
            selected_pattern_source: Default::default(),
            node: u32::try_from(node).expect("structural node ids fit u32"),
            captures: Arc::from([]),
            reported_range: None,
            heuristic: None,
        },
        python_import: None,
        memory: Default::default(),
    };
    let mut undecided = Vec::new();
    let mut sink = guarded_paths::DiagnosticSink::default();
    for expansion in expansions_for_seed(
        analyzer,
        &seed,
        &mut HashMap::default(),
        None,
        &mut Vec::new(),
        &mut sink,
        cancellation,
    ) {
        let PipelineValue::DecoratedParameter(decorated) = expansion.value else {
            continue;
        };
        let row = decorated.row;
        match row.annotation_status {
            Some(JavaAnnotationTypeStatus::Resolved) => {
                if row.annotation_fq_name.as_deref() == Some(annotation_type) {
                    return FormalAnnotationMatch::Carries;
                }
            }
            _ => undecided.push(format!(
                "decorator {} is {}{}",
                row.decorator_name,
                row.binding_status,
                row.reason
                    .map(|reason| format!(" ({reason})"))
                    .unwrap_or_default()
            )),
        }
    }
    if undecided.is_empty() {
        FormalAnnotationMatch::Lacks
    } else {
        Undecided(
            brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!("its decorator types are unproven: {undecided:?}"),
                format_args!("its decorator types are unproven"),
                undecided.iter(),
            )
            .into_string(),
        )
    }
}

#[derive(Debug, Default)]
struct DecoratorBinding {
    status: &'static str,
    boundary: &'static str,
    complete: bool,
    local_name: Option<String>,
    imported_name: Option<String>,
    module: Option<String>,
    reason: Option<String>,
    annotation_type: Option<Box<CodeQueryDeclaration>>,
    annotation_status: Option<JavaAnnotationTypeStatus>,
    annotation_fq_name: Option<String>,
    annotation_route: Option<JavaAnnotationTypeRoute>,
    annotation_artifact: Option<JavaAnnotationArtifact>,
}

fn java_annotation_binding(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    range: &Range,
    cancellation: Option<&CancellationToken>,
) -> DecoratorBinding {
    let local_cancellation = CancellationToken::new();
    let resolved = analyzer
        .resolve_annotation_type(
            analyzer,
            &seed.file,
            seed.facts.source(),
            range,
            cancellation.unwrap_or(&local_cancellation),
        )
        .unwrap_or_else(|| {
            JavaAnnotationTypeResolution::gap(
                JavaAnnotationTypeStatus::Unsupported,
                "Java analyzer unavailable",
            )
        });
    let annotation_type = resolved.source_declaration.map(|unit| {
        let range = resolved
            .declaration_range
            .expect("a source annotation declaration has an exact range");
        let declaration = DeclarationValue::new(unit, range);
        Box::new(render_declaration(
            analyzer,
            &declaration,
            CodeQueryResultDetail::Full,
            &mut PipelineRenderCache::default(),
        ))
    });
    let resolved_route = (resolved.status == JavaAnnotationTypeStatus::Resolved).then(|| {
        resolved
            .route
            .expect("a resolved annotation records the tier that decided it")
    });
    DecoratorBinding {
        status: match (resolved.status, resolved_route) {
            (_, Some(JavaAnnotationTypeRoute::SourceDeclaration)) => "local",
            (_, Some(_)) => "imported",
            (JavaAnnotationTypeStatus::Ambiguous, None) => "ambiguous",
            (JavaAnnotationTypeStatus::Unsupported, None) => "unsupported",
            _ => "incomplete",
        },
        boundary: match resolved_route {
            Some(JavaAnnotationTypeRoute::SourceDeclaration) => {
                BoundaryStatus::WorkspaceLocal.label()
            }
            Some(_) if resolved.artifact.is_some() => BoundaryStatus::ExternalIndexed.label(),
            _ => BoundaryStatus::ExternalUnknown.label(),
        },
        complete: resolved_route.is_some(),
        reason: resolved.reason,
        annotation_type,
        annotation_status: Some(resolved.status),
        annotation_fq_name: resolved.fq_name,
        annotation_route: resolved_route,
        annotation_artifact: resolved.artifact,
        ..DecoratorBinding::default()
    }
}

fn php_attribute_binding(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    tree: Option<&tree_sitter::Tree>,
    span: Span,
    environment: &EnvironmentFileResult,
) -> DecoratorBinding {
    let mut binding = attribute_type_binding(analyzer, seed, tree, span);
    let name = tree
        .and_then(|tree| {
            tree.root_node()
                .named_descendant_for_byte_range(span.start_byte, span.end_byte)
        })
        .and_then(|node| {
            std::iter::successors(Some(node), |node| node.parent())
                .take_while(|node| node.byte_range() == (span.start_byte..span.end_byte))
                .find(|node| node.kind() == "attribute")
        })
        .and_then(|attribute| attribute.named_child(0))
        .filter(|name| name.kind() == "name");
    let Some(name) = name else {
        return binding;
    };
    let Some(spelling) = seed.facts.source().get(name.byte_range()) else {
        return binding;
    };
    let outcome = super::super::lexical_environment::binding_of(
        environment,
        spelling,
        name.start_byte(),
        Some(Namespace::Type),
    );
    let index = match outcome {
        BindingOfOutcome::Reached(index) => index,
        BindingOfOutcome::Shadowed { winner, .. } => winner,
        _ => return binding,
    };
    if let Some(import) = environment.bindings[index].import.as_ref()
        && binding.annotation_fq_name.as_deref() == Some(import.target_segments.join(".").as_str())
    {
        binding.local_name = Some(import.local_name.clone());
        binding.imported_name = import.imported_name.clone();
        if import.target_segments.len() > 1 {
            binding.module =
                Some(import.target_segments[..import.target_segments.len() - 1].join("."));
        }
    }
    binding
}

/// Bind a C# attribute to the class it applies. The status vocabulary is the
/// one Java annotation rows publish; C# has no import tier, so a resolved row
/// carries a route only when a workspace declaration decided it.
fn attribute_type_binding(
    analyzer: &dyn IAnalyzer,
    seed: &SeedMatch,
    tree: Option<&tree_sitter::Tree>,
    span: Span,
) -> DecoratorBinding {
    let attribute = tree
        .and_then(|tree| {
            tree.root_node()
                .named_descendant_for_byte_range(span.start_byte, span.end_byte)
        })
        // `[Name]` spans its attribute and the attribute's name identically,
        // and the lookup returns the deepest node, so climb to the attribute.
        .and_then(|node| {
            std::iter::successors(Some(node), |node| node.parent())
                .take_while(|node| node.byte_range() == (span.start_byte..span.end_byte))
                .find(|node| node.kind() == "attribute")
        });
    let unsupported = |reason: &str| DecoratorBinding {
        status: "unsupported",
        boundary: BoundaryStatus::ExternalUnknown.label(),
        reason: Some(reason.to_string()),
        annotation_status: Some(JavaAnnotationTypeStatus::Unsupported),
        ..DecoratorBinding::default()
    };
    let Some(attribute) = attribute else {
        return unsupported(if seed.language == Language::CSharp {
            "the decorator span does not select one C# attribute AST"
        } else {
            "the decorator span does not select one PHP attribute AST"
        });
    };
    let scope = AnalyzerQueryScope::new(analyzer);
    let Some(resolved) = analyzer.resolve_attribute_type(
        analyzer,
        scope.token(),
        &seed.file,
        seed.facts.source(),
        attribute,
    ) else {
        return unsupported("the attribute type capability is unavailable");
    };
    let annotation_type = resolved.source_declaration.as_ref().map(|unit| {
        let range = analyzer
            .ranges_of(unit)
            .into_iter()
            .min_by_key(primary_range_key)
            .expect("a workspace attribute class has a declaration range");
        Box::new(render_declaration(
            analyzer,
            &DeclarationValue::new(unit.clone(), range),
            CodeQueryResultDetail::Full,
            &mut PipelineRenderCache::default(),
        ))
    });
    let local = resolved.source_declaration.is_some();
    let complete = resolved.status == CSharpAttributeTypeStatus::Resolved;
    DecoratorBinding {
        status: match resolved.status {
            CSharpAttributeTypeStatus::Resolved if local => "local",
            CSharpAttributeTypeStatus::Resolved => "imported",
            CSharpAttributeTypeStatus::Ambiguous => "ambiguous",
            CSharpAttributeTypeStatus::Unsupported => "unsupported",
            CSharpAttributeTypeStatus::Incomplete => "incomplete",
        },
        boundary: match (complete, local) {
            (true, true) => BoundaryStatus::WorkspaceLocal.label(),
            (true, false) => BoundaryStatus::ExternalIndexed.label(),
            (false, _) => BoundaryStatus::ExternalUnknown.label(),
        },
        complete,
        reason: resolved.reason,
        annotation_type,
        annotation_status: Some(match resolved.status {
            CSharpAttributeTypeStatus::Resolved => JavaAnnotationTypeStatus::Resolved,
            CSharpAttributeTypeStatus::Ambiguous => JavaAnnotationTypeStatus::Ambiguous,
            CSharpAttributeTypeStatus::Incomplete => JavaAnnotationTypeStatus::Incomplete,
            CSharpAttributeTypeStatus::Unsupported => JavaAnnotationTypeStatus::Unsupported,
        }),
        annotation_fq_name: resolved.fq_name,
        annotation_route: local.then_some(JavaAnnotationTypeRoute::SourceDeclaration),
        ..DecoratorBinding::default()
    }
}

#[derive(Debug, Clone)]
struct ParameterIdentity {
    procedure_id: Option<String>,
    value_id: Option<String>,
    ordinal: Option<usize>,
    port_id: Option<String>,
    semantic: Option<DetailedCodeQueryDecoratedParameterEvidence>,
    coverage: &'static str,
    completion: &'static str,
}

impl ParameterIdentity {
    fn incomplete() -> Self {
        Self {
            procedure_id: None,
            value_id: None,
            ordinal: None,
            port_id: None,
            semantic: None,
            coverage: "partial",
            completion: "incomplete",
        }
    }

    fn incomplete_with_ordinal(ordinal: usize) -> Self {
        Self {
            ordinal: Some(ordinal),
            ..Self::incomplete()
        }
    }
}

fn decorator_binding(
    environment: &EnvironmentFileResult,
    name: &str,
    position: usize,
) -> DecoratorBinding {
    let outcome = super::super::lexical_environment::binding_of(
        environment,
        name,
        position,
        Some(Namespace::Value),
    );
    let index = match outcome {
        BindingOfOutcome::Reached(index) => index,
        BindingOfOutcome::Shadowed { winner, .. } => winner,
        BindingOfOutcome::NoBinding => {
            return DecoratorBinding {
                status: "unresolved",
                boundary: BoundaryStatus::ExternalUnknown.label(),
                reason: Some("no lexical binding is in effect at the decorator".to_string()),
                ..DecoratorBinding::default()
            };
        }
        BindingOfOutcome::Incomplete(axis) => {
            return DecoratorBinding {
                status: "incomplete",
                boundary: BoundaryStatus::ExternalUnknown.label(),
                reason: Some(format!("lexical environment does not cover {axis:?}")),
                ..DecoratorBinding::default()
            };
        }
    };
    let row = &environment.bindings[index];
    let Some(import) = row.import.as_ref() else {
        return DecoratorBinding {
            status: "local",
            boundary: BoundaryStatus::WorkspaceLocal.label(),
            complete: true,
            local_name: Some(row.name.clone()),
            reason: Some("the decorator resolves to a local binding, not an import".to_string()),
            ..DecoratorBinding::default()
        };
    };
    // TypeScript module specifiers are retained as one structured segment by
    // the adapter. Do not reconstruct a module target by joining arbitrary
    // path segments: their separator/form is language-specific.
    let module = match import.target_segments.as_slice() {
        [module] => Some(module.clone()),
        _ => None,
    };
    let complete = environment
        .completeness
        .covers(super::super::resolution::EnvironmentAxis::ImportBinders)
        && module.is_some()
        && import.imported_name.is_some();
    DecoratorBinding {
        status: if complete { "imported" } else { "incomplete" },
        boundary: import.boundary.label(),
        complete,
        local_name: Some(import.local_name.clone()),
        imported_name: import.imported_name.clone(),
        module,
        reason: (!complete).then(|| {
            "import binder coverage or structured module/symbol identity is incomplete".to_string()
        }),
        ..DecoratorBinding::default()
    }
}

fn semantic_parameter_identity(
    procedures: &[SemanticProcedureValue],
    query_identity: &StructuralNodeIdentity,
) -> (Option<ParameterIdentity>, Option<String>) {
    if let Some(reason) = procedures
        .iter()
        .find_map(SemanticProcedureValue::exact_selection_incomplete_reason)
    {
        return (
            None,
            Some(format!(
                "semantic enclosing-procedure selection is incomplete: {reason}"
            )),
        );
    }
    let mut candidates = Vec::new();
    for procedure in procedures {
        for value in procedure.handle.semantics().values() {
            let SemanticValueKind::Parameter { ordinal, .. } = value.kind else {
                continue;
            };
            let Some(mapping) = procedure.handle.semantics().source_mapping(value.source) else {
                continue;
            };
            if mapping.ast_identity.as_ref() != Some(query_identity) {
                continue;
            }
            let procedure_id = procedure.wire_id();
            let value_handle = procedure
                .handle
                .value_handle(value.id)
                .expect("semantic parameter value must resolve in its procedure");
            let value_id = super::semantic::semantic_value_wire_id(&value_handle);
            let port_handle = ProcedurePortHandle::parameter(procedure.handle.clone(), ordinal)
                .expect("semantic parameter value establishes its parameter port");
            let port = DurablePortIdentity::of(&port_handle)
                .expect("semantic parameter port has a durable identity");
            let port_id = semantic_port_id(&procedure_id, &port);
            candidates.push(ParameterIdentity {
                procedure_id: Some(procedure_id),
                value_id: Some(value_id.clone()),
                ordinal: Some(ordinal as usize),
                port_id: Some(port_id.clone()),
                semantic: Some(DetailedCodeQueryDecoratedParameterEvidence {
                    procedure_id: procedure.wire_id(),
                    value_id,
                    port_id,
                    value_locator: value_handle.durable_locator(),
                    port,
                }),
                coverage: "complete",
                completion: "complete",
            });
        }
    }
    match candidates.as_slice() {
        [candidate] => (Some(candidate.clone()), None),
        [] => (
            None,
            Some(
                "no semantic Parameter value has the exact structural source identity".to_string(),
            ),
        ),
        _ => (
            None,
            Some(format!(
                "multiple semantic Parameter values have the exact structural source identity: {candidates:?}"
            )),
        ),
    }
}

fn semantic_port_id(procedure_id: &str, port: &DurablePortIdentity) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.parameter_port.v2");
    digest.push(procedure_id.as_bytes());
    match port {
        DurablePortIdentity::Parameter { ordinal } => {
            digest.push(b"parameter");
            digest.push(&ordinal.to_le_bytes());
        }
        other => panic!("semantic parameter resolved to non-parameter port: {other:?}"),
    }
    digest.finish().to_string()
}

fn decorated_parameter_id(
    parameter_id: &str,
    decorator_id: Option<&str>,
    decorator_ordinal: usize,
) -> String {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.decorated_parameter.v2");
    digest.push(parameter_id.as_bytes());
    if let Some(decorator_id) = decorator_id {
        digest.push(decorator_id.as_bytes());
    }
    digest.push(&decorator_ordinal.to_le_bytes());
    digest.finish().to_string()
}
