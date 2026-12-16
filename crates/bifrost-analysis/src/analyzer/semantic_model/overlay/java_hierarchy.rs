//! Bounded Java subtype evidence over activated declaration facts.

use super::*;
// Preserve the overlay path even when names arrive through the parent glob.
#[allow(unused_imports)]
pub use brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::java_hierarchy::*;
impl SemanticModelOverlay {
    /// Direct nominal parents and whether their inventory is exhaustive.
    /// Missing inventories retain authored edges without closing a family.
    pub fn java_direct_hierarchy(
        &self,
        source: &SemanticModelSymbol,
    ) -> Result<(Vec<HierarchyFact>, bool), JavaHierarchyIncomplete> {
        if source.provenance.ambiguous {
            return Err(JavaHierarchyIncomplete::Ambiguous);
        }
        let active = self
            .active_models
            .as_ref()
            .ok_or(JavaHierarchyIncomplete::MissingHierarchy)?;
        let owner =
            owner_declaration(active, source).ok_or(JavaHierarchyIncomplete::MissingHierarchy)?;
        let (parents, complete) = match &owner.jvm_inventory {
            Some(inventory) => (inventory.supertypes.clone(), inventory.supertypes_complete),
            None => (owner.hierarchy.clone(), false),
        };
        Ok((parents, complete && symbol_exhaustion_allowed(source)))
    }

    #[doc(hidden)]
    pub fn java_reference_widening(
        &self,
        source: &Arc<SemanticModelSymbol>,
        target: &SemanticModelSymbol,
        max_visits: usize,
        cancellation: Option<&crate::CancellationToken>,
    ) -> JavaHierarchyAnswer {
        self.java_widening_with_hierarchy(
            source,
            target,
            max_visits,
            cancellation,
            |current| {
                let active = self
                    .active_models
                    .as_ref()
                    .ok_or(JavaHierarchyIncomplete::MissingHierarchy)?;
                let owner = owner_declaration(active, current)
                    .ok_or(JavaHierarchyIncomplete::MissingHierarchy)?;
                if !owner.type_parameters.is_empty() {
                    return Err(JavaHierarchyIncomplete::GenericSubstitution);
                }
                Ok((
                    owner.hierarchy.clone(),
                    symbol_exhaustion_allowed(current),
                    None,
                ))
            },
            |ty| match ty {
                TypeRef::Named {
                    name, arguments, ..
                } if arguments.is_empty() => Some(name),
                TypeRef::Declared { id, arguments, .. } if arguments.is_empty() => Some(id),
                _ => None,
            },
        )
    }

    /// Nominal erasure evidence for invocation conversion. The indexed owner's
    /// supertype inventory is independent of callable-family completeness.
    /// Generic argument compatibility remains the invocation consumer's job.
    pub fn java_erased_reference_widening(
        &self,
        active: &ResolvedActiveSemanticModels,
        source: &Arc<SemanticModelSymbol>,
        target: &SemanticModelSymbol,
        max_visits: usize,
        cancellation: Option<&crate::CancellationToken>,
    ) -> JavaHierarchyAnswer {
        self.java_widening_with_hierarchy(
            source,
            target,
            max_visits,
            cancellation,
            |current| {
                let owner = owner_declaration(active, current);
                if let Some(owner) = owner.as_ref()
                    && let Some(inventory) = owner.jvm_inventory.as_ref()
                {
                    return Ok((
                        inventory.supertypes.clone(),
                        inventory.supertypes_complete && symbol_exhaustion_allowed(current),
                        Some(owner.type_parameters.clone()),
                    ));
                }
                // Authored edges establish positive paths without certifying
                // an exhaustive supertype inventory, unless the declaration
                // certifies its whole surface: `callable_surface_complete`
                // covers every direct hierarchy edge, as the callable
                // inventory walk also reads it. Only the implicit `extends
                // java.lang.Object` may be unwritten, and Object has no
                // supertypes, so a walk that misses it can only miss Object
                // itself, which the Java conversion classifier proves first
                // (#12136). Otherwise a missing witness stays open.
                let owner = owner.ok_or(JavaHierarchyIncomplete::MissingHierarchy)?;
                Ok((
                    owner.hierarchy.clone(),
                    current.callable_surface_complete
                        && symbol_exhaustion_allowed(current)
                        && !current.provenance.ambiguous,
                    None,
                ))
            },
            |ty| match ty {
                TypeRef::Named { name, .. } => Some(name),
                TypeRef::Declared { id, .. } => Some(id),
                _ => None,
            },
        )
    }

    fn java_widening_with_hierarchy(
        &self,
        source: &Arc<SemanticModelSymbol>,
        target: &SemanticModelSymbol,
        max_visits: usize,
        cancellation: Option<&crate::CancellationToken>,
        hierarchy: impl Fn(
            &SemanticModelSymbol,
        ) -> Result<
            (Vec<HierarchyFact>, bool, Option<Vec<String>>),
            JavaHierarchyIncomplete,
        >,
        edge_name: impl Fn(&TypeRef) -> Option<&str>,
    ) -> JavaHierarchyAnswer {
        let mut answer = JavaHierarchyAnswer {
            witness: None,
            incomplete: Vec::new(),
        };
        let mut pending = VecDeque::from([(
            Arc::clone(source),
            vec![source.provenance.clone()],
            Vec::new(),
            Vec::new(),
        )]);
        let mut seen = HashSet::default();
        let mut visited = 0;
        let mut edge_visits = 0;
        while let Some((current, path, path_edges, path_parameters)) = pending.pop_front() {
            if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
                answer.incomplete.push(JavaHierarchyIncomplete::Cancelled);
                break;
            }
            if !seen.insert(current.id.clone()) {
                continue;
            }
            if visited == max_visits {
                answer
                    .incomplete
                    .push(JavaHierarchyIncomplete::BudgetExhausted);
                break;
            }
            visited += 1;
            if current.provenance.ambiguous || target.provenance.ambiguous {
                answer.incomplete.push(JavaHierarchyIncomplete::Ambiguous);
                continue;
            }
            if current.language != "java"
                || target.language != "java"
                || !matches!(
                    current.kind,
                    SemanticModelSymbolKind::Class | SemanticModelSymbolKind::Interface
                )
                || !matches!(
                    target.kind,
                    SemanticModelSymbolKind::Class | SemanticModelSymbolKind::Interface
                )
            {
                answer
                    .incomplete
                    .push(JavaHierarchyIncomplete::MissingHierarchy);
                continue;
            }
            let (edges, complete, parameters) = match hierarchy(&current) {
                Ok(evidence) => evidence,
                Err(reason) => {
                    answer.incomplete.push(reason);
                    continue;
                }
            };
            let mut path_parameters = path_parameters;
            path_parameters.push(parameters);
            if !complete {
                answer
                    .incomplete
                    .push(JavaHierarchyIncomplete::MissingHierarchy);
            }
            if current.id == target.id {
                answer.witness.get_or_insert(JavaHierarchyWitness {
                    declarations: path,
                    type_parameters: path_parameters,
                    edges: path_edges,
                });
                continue;
            }
            for edge in &edges {
                if cancellation.is_some_and(crate::CancellationToken::is_cancelled) {
                    answer.incomplete.push(JavaHierarchyIncomplete::Cancelled);
                    pending.clear();
                    break;
                }
                if edge_visits == max_visits {
                    answer
                        .incomplete
                        .push(JavaHierarchyIncomplete::BudgetExhausted);
                    break;
                }
                edge_visits += 1;
                if !matches!(
                    edge.hierarchy_kind,
                    HierarchyKind::Extends | HierarchyKind::Implements
                ) {
                    continue;
                }
                let Some(name) = edge_name(&edge.target) else {
                    answer
                        .incomplete
                        .push(JavaHierarchyIncomplete::GenericSubstitution);
                    continue;
                };
                let resolved = self.resolve_edge_target(name, "java", HierarchyTargetShape::Type);
                if let Some(defect) = resolved.defect {
                    answer
                        .incomplete
                        .push(if defect == SemanticModelEdgeDefect::Ambiguous {
                            JavaHierarchyIncomplete::Ambiguous
                        } else {
                            JavaHierarchyIncomplete::MissingHierarchy
                        });
                    continue;
                }
                let [next] = resolved.records.as_slice() else {
                    answer.incomplete.push(JavaHierarchyIncomplete::Ambiguous);
                    continue;
                };
                let mut next_path = path.clone();
                next_path.push(next.provenance.clone());
                let mut next_edges = path_edges.clone();
                next_edges.push(edge.clone());
                pending.push_back((
                    Arc::clone(next),
                    next_path,
                    next_edges,
                    path_parameters.clone(),
                ));
            }
        }
        let mut unique = Vec::new();
        for reason in answer.incomplete {
            if !unique.contains(&reason) {
                unique.push(reason);
            }
        }
        answer.incomplete = unique;
        answer
    }
}
