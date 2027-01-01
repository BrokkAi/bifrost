//! Evaluation coordinates retained independently of canonical slot anchors.
use super::*;

pub(super) fn timing(
    p: &mut Producer<'_, '_>,
    event: u32,
    operation: Node<'_>,
    scope: ResolutionScopeId,
    cleanup: bool,
) {
    let commit = if cleanup {
        operation.end_byte()
    } else {
        match operation.kind() {
            "for_statement" | "with_statement" | "except_clause" => operation
                .child_by_field_name("body")
                .or_else(|| named_children_iter(operation).find(|child| child.kind() == "block"))
                .map_or(operation.end_byte(), |body| body.start_byte()),
            "for_in_clause" => {
                let mut cursor = operation.walk();
                operation
                    .children_by_field_name("right", &mut cursor)
                    .last()
                    .map_or(operation.end_byte(), |iterable| iterable.end_byte())
            }
            "with_item" => operation.end_byte(),
            "function_definition" | "class_definition" => operation
                .parent()
                .filter(|parent| parent.kind() == "decorated_definition")
                .map_or(operation.end_byte(), |decorated| decorated.end_byte()),
            "case_clause" => operation
                .child_by_field_name("guard")
                .or_else(|| operation.child_by_field_name("consequence"))
                .map_or(operation.end_byte(), |body| body.start_byte()),
            "parameters" | "lambda_parameters" => operation.start_byte(),
            _ => operation.end_byte(),
        }
    };
    p.facts
        .binding_event_timings
        .push(ResolutionBindingEventTimingFact {
            event,
            execution_scope: scope,
            entry_byte: operation.start_byte(),
            commit_byte: commit,
            // Tree-sitter byte coordinates fit u32. At one commit boundary,
            // ordered target tokens distinguish chained/destructuring writes.
            commit_phase: dense_ordinal(
                p.facts.sites[p.facts.binding_events[event as usize].target.index()].start_byte,
                "Python write phase",
            ),
        });
}

pub(super) fn finish(
    p: &mut Producer<'_, '_>,
    scopes: &[Scope<'_>],
    nodes: &[Node<'_>],
    future_annotations: bool,
    generic_annotation_scopes: &HashMap<ResolutionScopeId, ResolutionScopeId>,
    generic_runtime_scopes: &HashSet<ResolutionScopeId>,
) {
    let (moves, stores) = evaluation_order(nodes, future_annotations);
    // An operation inside a moved range keeps its relative position there.
    let evaluated = |start: usize, end: usize| {
        moves
            .partition_point(|range| range.0 <= start)
            .checked_sub(1)
            .filter(|&index| end <= moves[index].1)
            .map(|index| moves[index].2 + (start - moves[index].0))
    };
    for timing in &mut p.facts.binding_event_timings {
        if let Some(&commit) = stores.get(&(timing.entry_byte, timing.commit_byte))
            && p.facts.binding_events[timing.event as usize].kind
                == ResolutionBindingEventKind::Assign
        {
            timing.commit_byte = commit;
        } else if let Some(entry) = evaluated(timing.entry_byte, timing.commit_byte) {
            timing.commit_byte = entry + (timing.commit_byte - timing.entry_byte);
            timing.entry_byte = entry;
        }
    }
    let write_points = p
        .facts
        .binding_event_timings
        .iter()
        .filter_map(|timing| {
            let event = p.facts.binding_events[timing.event as usize];
            // Import targets retain their entry observation: retiming them
            // creates extra inbound uses and incomplete self-import demands.
            matches!(
                event.kind,
                ResolutionBindingEventKind::Assign
                    | ResolutionBindingEventKind::Class
                    | ResolutionBindingEventKind::Function
            )
            .then_some((event.target, timing.commit_byte))
        })
        .collect::<HashMap<_, _>>();
    let module_end = scopes[0].node.end_byte();
    let module_scope = p
        .facts
        .scopes
        .iter()
        .find(|scope| scope.kind == ResolutionScopeKind::CompilationUnit && scope.parent.is_none())
        .expect("Python source module scope")
        .id;
    // PEP 563 function annotations use globals plus visible PEP 695 type
    // parameters. A nested generic's runtime formal Block can also reach
    // enclosing function locals. Until a separate annotation scope tree can
    // represent just the type parameters, withhold that route.
    let mut function_annotations = if future_annotations {
        p.facts
            .python_annotations
            .iter()
            .filter(|annotation| annotation.mode != PythonNativeAnnotationMode::Eager)
            .filter_map(|annotation| {
                let slot = p.facts.type_slots[annotation.type_slot.index()];
                let site = p.facts.sites[slot.site.index()];
                let node = scopes[0]
                    .node
                    .descendant_for_byte_range(site.start_byte, site.end_byte)?;
                let function = find_ancestor(node, |parent| {
                    parent.kind() == "function_definition"
                        && parent
                            .child_by_field_name("body")
                            .is_some_and(|body| site.end_byte <= body.start_byte())
                })?;
                // A type slot for a dotted annotation names its terminal token.
                // Route the entire annotation expression, including qualifiers.
                let mut annotation_node = node;
                while let Some(parent) = annotation_node.parent() {
                    if parent == function {
                        break;
                    }
                    if parent.child_by_field_name("type") == Some(annotation_node)
                        || parent.child_by_field_name("return_type") == Some(annotation_node)
                    {
                        break;
                    }
                    annotation_node = parent;
                }
                let mut current = Some(site.scope);
                let mut route = module_scope;
                let mut crosses_executable = false;
                while let Some(scope) = current {
                    if route == module_scope {
                        if let Some(&runtime) = generic_annotation_scopes.get(&scope) {
                            route = runtime;
                        } else if generic_runtime_scopes.contains(&scope) {
                            route = scope;
                        }
                    }
                    let row = p.facts.scopes[scope.index()];
                    if row.kind == ResolutionScopeKind::Executable {
                        crosses_executable = true;
                    }
                    current = row.parent;
                }
                let unsupported = route != module_scope && crosses_executable;
                Some((
                    annotation_node.start_byte(),
                    annotation_node.end_byte(),
                    if unsupported { module_scope } else { route },
                    unsupported,
                ))
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    function_annotations.sort_unstable();
    let mut function_ranges: Vec<(usize, usize, Option<ResolutionScopeId>, bool)> = Vec::new();
    for (start, end, route, unsupported) in function_annotations {
        if let Some(previous) = function_ranges.last_mut().filter(|previous| {
            start <= previous.1 && Some(route) == previous.2 && unsupported == previous.3
        }) {
            previous.1 = previous.1.max(end);
        } else {
            function_ranges.push((start, end, Some(route), unsupported));
        }
    }
    let function_range = |ranges: &[(usize, usize, _, _)], site: ResolutionSiteFact| {
        ranges
            .partition_point(|range| range.0 <= site.start_byte)
            .checked_sub(1)
            .filter(|&index| site.end_byte <= ranges[index].1)
    };
    // The route cannot see a name that the annotation itself binds, such as a
    // lambda parameter or a comprehension target. Those annotations keep their
    // own scopes, and all of their references stay unsupported.
    for event in &p.facts.binding_events {
        if let Some(index) = function_range(&function_ranges, p.facts.sites[event.target.index()])
            && function_ranges[index].2 != Some(p.facts.sites[event.slot.index()].scope)
        {
            (function_ranges[index].2, function_ranges[index].3) = (None, true);
        }
    }
    let mut postponed = p
        .facts
        .python_annotations
        .iter()
        .filter(|annotation| annotation.mode != PythonNativeAnnotationMode::Eager)
        .map(|annotation| {
            // The syntax site can name only a generic head for member lookup.
            // Timing covers every reference in the complete annotation value.
            let slot = p.facts.type_slots[annotation.type_slot.index()];
            let site = p.facts.sites[slot.site.index()];
            (site.start_byte, site.end_byte)
        })
        .collect::<Vec<_>>();
    postponed.sort_unstable();
    // Merge containing/overlapping annotation ranges so membership is a binary
    // search rather than a scan of all annotations for every source reference.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (start, end) in postponed {
        if let Some(previous) = ranges.last_mut().filter(|previous| start <= previous.1) {
            previous.1 = previous.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }
    let function_route = |site: ResolutionSiteFact| {
        function_range(&function_ranges, site)
            .map(|index| (function_ranges[index].2, function_ranges[index].3))
    };
    // A lexical root and its qualified terminal form one route. The prefix
    // selects that route; intermediate qualified prefixes follow the same one.
    let mut chain_routes = HashMap::default();
    for root in &p.facts.root_references {
        if let Some(prefix) = root.prefix_reference
            && let Some(route) = function_route(p.facts.sites[prefix.index()])
        {
            chain_routes.insert(root.reference, route);
        }
    }
    let mut unsupported_annotations = Vec::new();
    for identifier in &p.facts.identifiers {
        if identifier.role != ResolutionIdentifierRole::Reference {
            continue;
        }
        let site = &mut p.facts.sites[identifier.site.index()];
        let function_annotation = chain_routes
            .get(&identifier.site)
            .copied()
            .or_else(|| function_route(*site));
        if let Some((Some(route), _)) = function_annotation {
            site.scope = route;
        }
        let site = *site;
        if function_annotation.is_some_and(|(_, unsupported)| unsupported) {
            unsupported_annotations.push(identifier.site);
        }
        let annotation = ranges
            .partition_point(|range| range.0 <= site.start_byte)
            .checked_sub(1)
            .is_some_and(|index| site.end_byte <= ranges[index].1);
        let deferred = annotation
            || find_scope_in_chain(
                Some(site.scope),
                |id| p.facts.scopes[id.index()].parent,
                |id| {
                    matches!(
                        scopes[id.index()].node.kind(),
                        "function_definition" | "lambda" | "generator_expression"
                    )
                },
            )
            .is_some();
        p.facts
            .binding_observations
            .push(ResolutionBindingObservationFact {
                reference: identifier.site,
                execution_scope: site.scope,
                // A write token denotes the binding it establishes, rather
                // than a read of the binding visible before its RHS executes.
                point_byte: if annotation {
                    // Postponed type syntax observes the completed module,
                    // independently of the source occurrence's coordinates.
                    module_end
                } else if let Some(&point) = write_points.get(&identifier.site) {
                    point
                } else {
                    evaluated(site.start_byte, site.end_byte).unwrap_or(site.start_byte)
                },
                kind: if deferred {
                    ResolutionBindingObservationKind::Deferred
                } else {
                    ResolutionBindingObservationKind::Immediate
                },
            });
    }
    for site in unsupported_annotations {
        p.facts
            .add_gap(site, ResolutionGapKind::UnsupportedScopeOrBinder);
    }
    // Observed lexical reads are source-owned demands. Existing root-reference
    // lowering suppresses their canonical checkpoint path, so a slot cannot
    // bypass temporal selection. Import target routes keep their own anchors.
    let root_scope = p
        .facts
        .scopes
        .iter()
        .find(|scope| scope.kind == ResolutionScopeKind::CompilationUnit && scope.parent.is_none())
        .expect("Python source module scope")
        .id;
    let mut routed = p
        .facts
        .root_references
        .iter()
        .map(|root| root.reference)
        .collect::<HashSet<_>>();
    let lexical = p
        .facts
        .identifiers
        .iter()
        .filter(|identifier| {
            identifier.role == ResolutionIdentifierRole::Reference && identifier.qualifier.is_none()
        })
        .map(|identifier| identifier.site)
        .collect::<HashSet<_>>();
    for observation in &p.facts.binding_observations {
        if lexical.contains(&observation.reference) && routed.insert(observation.reference) {
            p.facts.root_references.push(ResolutionRootReferenceFact {
                reference: observation.reference,
                root_scope,
                anchor: ResolutionRootImportAnchor::Lexical,
                prefix_reference: None,
                owner_continued: false,
            });
        }
    }
    // Predicate operands are exact structured references at the same AST range;
    // no name matching is used to find an expression in source text.
    let mut references = HashMap::default();
    for identifier in &p.facts.identifiers {
        if identifier.role == ResolutionIdentifierRole::Reference {
            let site = p.facts.sites[identifier.site.index()];
            references
                .entry((site.start_byte, site.end_byte))
                .or_insert(identifier.site);
        }
    }
    for predicate in &mut p.facts.python_predicates {
        let site = p.facts.sites[predicate.predicate.index()];
        let node = scopes[0]
            .node
            .descendant_for_byte_range(site.start_byte, site.end_byte)
            .expect("predicate AST node");
        let operand = if predicate.kind == PythonNativePredicateKind::Attribute {
            let attribute = node.child_by_field_name("attribute");
            if !attribute.is_some_and(|field| &p.source[field.byte_range()] == "TYPE_CHECKING") {
                predicate.kind = PythonNativePredicateKind::Unknown;
            }
            node.child_by_field_name("object").unwrap_or(node)
        } else {
            node
        };
        predicate.operand = references
            .get(&(operand.start_byte(), operand.end_byte()))
            .copied();
    }
}

/// `(source start, source end, evaluation start)` of one moved range.
type Move = (usize, usize, usize);

/// CPython evaluation order inside an annotated assignment or a def header,
/// where it differs from source order, as `(source start, source end,
/// evaluation start)` ranges sorted by source start. Without `from __future__
/// import annotations`, an assignment in a module or class body evaluates its
/// value, stores the target, and then evaluates the annotation. A def header
/// evaluates every default before any annotation, and annotates regular
/// positional parameters before positional-only ones (CPython 3.12
/// `compiler_visit_annotations`). The return annotation already follows them.
///
/// Packed ranges keep their widths and stay strictly inside their owner, so a
/// commit at the owner's end (such as an enclosing class that ends with this
/// statement) stays later. The separators between
/// source ranges (`:`, `=`, `,` and parameter names) give that room; an owner
/// whose recovered syntax lacks it keeps source order.
///
/// The second result maps an annotated assignment's `(entry, commit)` to its
/// store's evaluation commit, after the value and before the annotation.
fn evaluation_order(
    nodes: &[Node<'_>],
    future_annotations: bool,
) -> (Vec<Move>, HashMap<(usize, usize), usize>) {
    // Ranges in evaluation order from `start`, one byte apart, if the last
    // ends before `limit`; also returns that end.
    fn pack(ranges: &[Node<'_>], start: usize, limit: usize) -> Option<(Vec<Move>, usize)> {
        let mut packed = Vec::with_capacity(ranges.len());
        let mut end = start;
        for range in ranges {
            let at = if packed.is_empty() { start } else { end + 1 };
            end = at + range.byte_range().len();
            packed.push((range.start_byte(), range.end_byte(), at));
        }
        (end < limit).then_some((packed, end))
    }
    let mut moves = Vec::new();
    let mut stores = HashMap::default();
    if future_annotations {
        return (moves, stores);
    }
    for node in nodes {
        match node.kind() {
            "assignment" if crate::syntax::python_assignment_annotation_is_evaluated(*node) => {
                let (Some(left), Some(annotation), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("type"),
                    node.child_by_field_name("right"),
                ) else {
                    continue;
                };
                // The annotation starts at the store, without a gap, so its
                // first read observes the completed store.
                let Some((mut packed, store)) =
                    pack(&[right, left], node.start_byte(), node.end_byte())
                else {
                    continue;
                };
                if store + annotation.byte_range().len() >= node.end_byte() {
                    continue;
                }
                packed.push((annotation.start_byte(), annotation.end_byte(), store));
                stores.insert((node.start_byte(), node.end_byte()), store);
                moves.extend(packed);
            }
            "function_definition" => {
                let Some(parameters) = node.child_by_field_name("parameters") else {
                    continue;
                };
                let mut defaults = Vec::new();
                let mut positional = Vec::new();
                let mut positional_only = Vec::new();
                // `*args` and keyword-only annotations, then `**kwargs`.
                let mut variadic = Vec::new();
                let mut keyword = Vec::new();
                let mut keyword_only = false;
                for parameter in named_children_iter(parameters) {
                    match parameter.kind() {
                        "positional_separator" => {
                            positional_only = std::mem::take(&mut positional);
                            continue;
                        }
                        "keyword_separator" => {
                            keyword_only = true;
                            continue;
                        }
                        _ => {}
                    }
                    defaults.extend(parameter.child_by_field_name("value"));
                    let annotation = parameter.child_by_field_name("type");
                    match crate::declarations::python_parameter_splat(parameter) {
                        Some(crate::declarations::PythonParameterSplat::Positional) => {
                            keyword_only = true;
                            variadic.extend(annotation);
                        }
                        Some(crate::declarations::PythonParameterSplat::Keyword) => {
                            keyword.extend(annotation);
                        }
                        None if keyword_only => variadic.extend(annotation),
                        None => positional.extend(annotation),
                    }
                }
                let order = defaults
                    .into_iter()
                    .chain(positional)
                    .chain(positional_only)
                    .chain(variadic)
                    .chain(keyword)
                    .collect::<Vec<_>>();
                if order.is_sorted_by_key(|range| range.start_byte()) {
                    continue;
                }
                // Within the parentheses, before any commit at their end.
                if let Some((packed, _)) =
                    pack(&order, parameters.start_byte() + 1, parameters.end_byte())
                {
                    moves.extend(packed);
                }
            }
            _ => {}
        }
    }
    moves.sort_unstable();
    (moves, stores)
}

pub(super) fn predicate(p: &mut Producer<'_, '_>, node: Node<'_>, site: ResolutionSiteId) {
    let kind = match node.kind() {
        "identifier" => PythonNativePredicateKind::Name,
        "attribute" => PythonNativePredicateKind::Attribute,
        "true" => PythonNativePredicateKind::True,
        "false" => PythonNativePredicateKind::False,
        _ => PythonNativePredicateKind::Unknown,
    };
    p.facts.python_predicates.push(PythonNativePredicateFact {
        predicate: site,
        kind,
        operand: None,
    });
}
