//! Iterative closures of settled re-export and glob edges.
//!
//! The named closure stops at an existing container or `self` and retains a
//! terminal with no successor. A cycle without a terminal contributes no row.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::arena::{ArenaBudget, KeyId, SolverArena, StrId};
use super::impls::{GlobStep, GroupKey, NamedStep};
use crate::analyzer::semantic::CancellationToken;
use crate::analyzer::store::{Result, StoreError};

fn reserve<T>(budget: &mut ArenaBudget, rows: usize) {
    budget.ensure(rows.saturating_mul(std::mem::size_of::<T>() + 64));
}

fn reserve_index<K, V>(budget: &mut ArenaBudget, rows: usize) {
    let bytes = std::mem::size_of::<K>()
        + std::mem::size_of::<Vec<V>>()
        + 64
        + 4 * std::mem::size_of::<V>();
    budget.ensure(rows.saturating_mul(bytes));
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct NamedClosure {
    pub from: GroupKey,
    pub target_unit: KeyId,
    pub target_module: StrId,
}

/// Close the complete named-edge relation (both type and non-type edges).
/// Every row uses interned handles in the same arena as the settled solver.
pub(in crate::analyzer::store) fn close_named(
    arena: &mut SolverArena,
    edges: &[NamedStep],
    containers: &HashSet<(KeyId, StrId)>,
    budget: &mut ArenaBudget,
    cancellation: &CancellationToken,
) -> Result<BTreeSet<NamedClosure>> {
    super::check_cancellation(cancellation, "Rust re-export closure cancelled")?;
    reserve_index::<GroupKey, GroupKey>(budget, edges.len());
    let mut index: HashMap<GroupKey, Vec<GroupKey>> = HashMap::new();
    // Stable rounds avoid re-sorting before repeated closure projections.
    let mut frontier = BTreeSet::new();
    for edge in edges {
        index.entry(edge.from).or_default().push(edge.to);
        if !frontier.contains(&(edge.from, edge.to)) {
            reserve::<(GroupKey, GroupKey)>(budget, 2);
            frontier.insert((edge.from, edge.to));
        }
    }
    let mut seen: HashSet<_> = frontier.iter().copied().collect();
    // The resulting closure is consumed repeatedly in stable order.
    let mut result = BTreeSet::new();
    while !frontier.is_empty() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust re-export closure cancelled"));
        }
        let mut next = BTreeSet::new();
        for (from, at) in frontier {
            if arena.string(at.name) == "self" {
                reserve::<NamedClosure>(budget, 1);
                result.insert(NamedClosure {
                    from,
                    target_unit: at.unit,
                    target_module: at.module,
                });
                continue;
            }
            budget.ensure(
                arena
                    .string(at.module)
                    .len()
                    .saturating_add(arena.string(at.name).len())
                    .saturating_add(2),
            );
            let target = format!("{}::{}", arena.string(at.module), arena.string(at.name));
            let target = arena.intern_str(&target);
            if containers.contains(&(at.unit, target)) || !index.contains_key(&at) {
                reserve::<NamedClosure>(budget, 1);
                result.insert(NamedClosure {
                    from,
                    target_unit: at.unit,
                    target_module: target,
                });
            } else if let Some(successors) = index.get(&at) {
                for &successor in successors {
                    if !seen.contains(&(from, successor)) {
                        reserve::<(GroupKey, GroupKey)>(budget, 2);
                        seen.insert((from, successor));
                        next.insert((from, successor));
                    }
                }
            }
        }
        frontier = next;
    }
    Ok(result)
}

/// A captured re-export keeps its type-route bit for impl lookup; the
/// named module closure itself consumes both type and non-type routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct CapturedNamedStep {
    pub step: NamedStep,
    pub type_route: bool,
}

#[derive(Default)]
pub(in crate::analyzer::store) struct ForeignSteps {
    // Both sets are revisited by closure and witness projections in order.
    pub named: BTreeSet<CapturedNamedStep>,
    pub globs: BTreeSet<GlobStep>,
}

impl super::stage1::Solver<'_> {
    /// Capture all active foreign units. Unpromoted speculative units stay out
    /// of the later route readers; the bridge records completed empty captures
    /// as actual negative reads.
    fn capture_foreign_steps(&mut self, budget: &mut ArenaBudget) -> Result<ForeignSteps> {
        self.foreign.check_cancelled()?;
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        reserve::<[u8; 32]>(budget, self.arena.speculative_foreign.len());
        reserve::<LookupKey>(budget, self.arena.foreign.len().saturating_mul(2));
        let speculative: HashSet<_> = self.foreign.speculative_units().into_iter().collect();
        let keys: Vec<_> = self
            .arena
            .foreign
            .iter()
            .map(|row| *self.arena.key(row.crate_key))
            .filter(|key| !speculative.contains(key))
            .map(|unit_key| LookupKey::Unit { unit_key })
            .collect();
        let named = self.capture(Reader::ReexportSteps, keys.clone())?;
        let globs = self.capture(Reader::GlobSteps, keys)?;
        // Row decoding below temporarily owns copies of text fields.
        let text_bytes = named
            .iter()
            .chain(&globs)
            .flat_map(|w| &w.captures)
            .flat_map(|capture| &capture.rows)
            .flat_map(|row| &row.execution)
            .filter_map(|value| value.as_str())
            .map(str::len)
            .fold(0usize, usize::saturating_add);
        budget.ensure(text_bytes.saturating_mul(2));
        let mut result = ForeignSteps::default();
        for (key, row) in Self::rows(&named) {
            let LookupKey::Unit { unit_key } = key else {
                return Err(StoreError::corrupt(
                    "re-export step capture has non-unit key",
                ));
            };
            let source_unit = self.arena.intern_key(unit_key);
            let source_module = self
                .row_text(Reader::ReexportSteps, key, row, "module_path")
                .ok_or_else(|| StoreError::corrupt("re-export step has no module"))?;
            let source_name = self
                .row_text(Reader::ReexportSteps, key, row, "bound_name")
                .ok_or_else(|| StoreError::corrupt("re-export step has no name"))?;
            let target_unit = self
                .row_key(Reader::ReexportSteps, key, row, "target_crate_key")
                .ok_or_else(|| StoreError::corrupt("re-export step has no target unit"))?;
            let target_module = self
                .row_text(Reader::ReexportSteps, key, row, "target_module_path")
                .ok_or_else(|| StoreError::corrupt("re-export step has no target module"))?;
            let target_name = self
                .row_text(Reader::ReexportSteps, key, row, "target_name")
                .ok_or_else(|| StoreError::corrupt("re-export step has no target name"))?;
            let type_route = self
                .row_int(Reader::ReexportSteps, key, row, "type_route")
                .ok_or_else(|| StoreError::corrupt("re-export step has no type-route bit"))?;
            if !matches!(type_route, 0 | 1) {
                return Err(StoreError::corrupt(
                    "re-export step has invalid type-route bit",
                ));
            }
            let step = CapturedNamedStep {
                step: NamedStep {
                    from: GroupKey {
                        unit: source_unit,
                        module: self.intern(&source_module),
                        name: self.intern(&source_name),
                    },
                    to: GroupKey {
                        unit: target_unit,
                        module: self.intern(&target_module),
                        name: self.intern(&target_name),
                    },
                },
                type_route: type_route == 1,
            };
            reserve::<CapturedNamedStep>(budget, 1);
            result.named.insert(step);
        }
        for (key, row) in Self::rows(&globs) {
            let LookupKey::Unit { unit_key } = key else {
                return Err(StoreError::corrupt("glob step capture has non-unit key"));
            };
            let from_unit = self.arena.intern_key(unit_key);
            let from_module = self
                .row_text(Reader::GlobSteps, key, row, "module_path")
                .ok_or_else(|| StoreError::corrupt("glob step has no module"))?;
            let to_unit = self
                .row_key(Reader::GlobSteps, key, row, "target_crate_key")
                .ok_or_else(|| StoreError::corrupt("glob step has no target unit"))?;
            let to_module = self
                .row_text(Reader::GlobSteps, key, row, "target_module_path")
                .ok_or_else(|| StoreError::corrupt("glob step has no target module"))?;
            let step = GlobStep {
                from_unit,
                from_module: self.intern(&from_module),
                to_unit,
                to_module: self.intern(&to_module),
            };
            reserve::<GlobStep>(budget, 1);
            result.globs.insert(step);
        }
        Ok(result)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::analyzer::store) struct ImportEndpoint {
    pub module: StrId,
    pub namespace: StrId,
    pub name: StrId,
    pub blob: i64,
    pub binder_scope: Option<i64>,
    pub unit: KeyId,
    pub target_module: StrId,
    pub target_name: StrId,
}

pub(in crate::analyzer::store) struct ImportRows {
    rows: HashMap<ImportEndpoint, i64>,
    _budget: ArenaBudget,
}

impl ImportRows {
    pub(in crate::analyzer::store) fn rows(&self) -> &HashMap<ImportEndpoint, i64> {
        &self.rows
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ImportConflictKey {
    module: StrId,
    blob: i64,
    binder_scope: Option<i64>,
    namespace: StrId,
    name: StrId,
}

pub(in crate::analyzer::store) struct ImportConflictGap {
    pub module: StrId,
    pub namespace: StrId,
    pub name: StrId,
    pub ordinals: Vec<i64>,
}

pub(in crate::analyzer::store) struct ImportConflictGaps {
    rows: Vec<ImportConflictGap>,
    _budget: ArenaBudget,
}

impl ImportConflictGaps {
    pub(in crate::analyzer::store) fn rows(&self) -> &[ImportConflictGap] {
        &self.rows
    }
}

pub(in crate::analyzer::store) fn collect_import_conflict_gaps(
    imports: &ImportRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &CancellationToken,
) -> Result<ImportConflictGaps> {
    super::check_cancellation(cancellation, "Rust import conflict collection cancelled")?;
    let mut budget = ArenaBudget::new(owner);
    reserve_index::<ImportConflictKey, i64>(&mut budget, imports.rows.len());
    let mut groups = HashMap::<ImportConflictKey, Vec<i64>>::new();
    for (index, (endpoint, &ordinal)) in imports.rows.iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(cancellation, "Rust import conflict collection cancelled")?;
        }
        groups
            .entry(ImportConflictKey {
                module: endpoint.module,
                blob: endpoint.blob,
                binder_scope: endpoint.binder_scope,
                namespace: endpoint.namespace,
                name: endpoint.name,
            })
            .or_default()
            .push(ordinal);
    }
    reserve::<ImportConflictGap>(&mut budget, groups.len());
    let mut rows = Vec::with_capacity(groups.len());
    for (index, (key, mut ordinals)) in groups.into_iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(cancellation, "Rust import conflict collection cancelled")?;
        }
        if ordinals.len() < 2 {
            continue;
        }
        ordinals.sort_unstable();
        rows.push(ImportConflictGap {
            module: key.module,
            namespace: key.namespace,
            name: key.name,
            ordinals,
        });
    }
    Ok(ImportConflictGaps {
        rows,
        _budget: budget,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::analyzer::store) enum ImportGapKind {
    ExternalDependency,
    UnresolvedImport,
    UnresolvedReexport,
}

#[derive(Clone, Copy, Debug)]
pub(in crate::analyzer::store) struct ImportGap {
    pub kind: ImportGapKind,
    pub module: StrId,
    pub bound_name: Option<StrId>,
    pub imported_name: Option<StrId>,
    pub requested_crate: Option<StrId>,
    pub blob: i64,
    pub ordinal: i64,
    pub target: Option<(StrId, StrId)>,
}

pub(in crate::analyzer::store) struct ImportGaps {
    rows: Vec<ImportGap>,
    _budget: ArenaBudget,
}

impl ImportGaps {
    pub(in crate::analyzer::store) fn rows(&self) -> &[ImportGap] {
        &self.rows
    }
}

/// Classify unresolved source imports from settled binding and route facts.
/// A reached but unproven binding stays incomplete instead of becoming a
/// successful import. All indexes are per attempt and charged to the owner.
pub(in crate::analyzer::store) fn collect_import_gaps(
    solver: &super::stage1::Solver<'_>,
    routes: &RouteProducts,
    imports: &ImportRows,
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
) -> Result<ImportGaps> {
    use super::state::{ImportKey, NodeId, OwnerId};
    let cancellation = solver.foreign.cancellation();
    super::check_cancellation(&cancellation, "Rust import gap collection cancelled")?;
    let identity = solver
        .identity()
        .ok_or_else(|| StoreError::corrupt("Rust imports have no crate identity"))?;
    let mut budget = ArenaBudget::new(owner);
    let mut scratch = ArenaBudget::new(owner);
    let count = solver
        .arena
        .source_imports
        .len()
        .saturating_add(solver.state.nodes.len())
        .saturating_add(solver.state.unproven_endpoints.len())
        .saturating_add(solver.state.destinations.len())
        .saturating_add(solver.state.import_present.len())
        .saturating_add(solver.state.open_sources.len())
        .saturating_add(solver.state.exports.len())
        .saturating_add(routes.routes().len())
        .saturating_add(imports.rows().len())
        .saturating_add(solver.arena.dependencies.len())
        .saturating_add(solver.arena.extern_inventory.len())
        .saturating_add(solver.arena.foreign.len())
        .saturating_add(solver.arena.extra_inputs.len());
    scratch.ensure(count.saturating_mul(160));
    reserve::<ImportGap>(&mut budget, solver.arena.source_imports.len());
    let key = |row: &ImportKey| (row.blob_id, row.import_ordinal, row.module_path);
    type SourceKey = (i64, i64, StrId);
    let module_imports: HashSet<SourceKey> = solver.module_import_keys().iter().map(key).collect();
    let present: HashSet<SourceKey> = solver
        .state
        .import_present
        .iter()
        .map(|(row, _)| key(row))
        .collect();
    let open: HashSet<SourceKey> = solver
        .state
        .open_sources
        .iter()
        .map(|(row, _)| key(row))
        .collect();
    let mut blocked_nodes: HashSet<NodeId> = solver.state.unproven.iter().copied().collect();
    blocked_nodes.extend(
        solver
            .state
            .unproven_endpoints
            .iter()
            .map(|(node, _, _, _)| *node),
    );
    let blocked_names: HashSet<(OwnerId, StrId)> = blocked_nodes
        .iter()
        .map(|&node| {
            let node = solver.state.node(node);
            (node.owner, node.name)
        })
        .collect();
    let unproven: HashSet<SourceKey> = solver
        .state
        .destinations
        .iter()
        .filter_map(|(source, destination)| {
            let import = solver.state.imports.get(source)?;
            (!import.is_glob
                && import
                    .bound_name
                    .is_some_and(|name| blocked_names.contains(&(*destination, name))))
            .then(|| key(source))
        })
        .collect();
    let published_imports: HashSet<SourceKey> = imports
        .rows()
        .iter()
        .map(|(row, ordinal)| (row.blob, *ordinal, row.module))
        .collect();
    let exported_names: HashSet<(StrId, StrId)> = solver
        .state
        .exports
        .iter()
        .filter(|row| row.crate_key == identity)
        .map(|row| (row.module_path, row.name))
        .collect();
    let local_types: HashSet<(StrId, StrId)> = solver
        .state
        .exports
        .iter()
        .filter(|row| row.crate_key == identity && row.namespace == solver.known.type_)
        .map(|row| (row.module_path, row.name))
        .collect();
    let foreign: HashSet<_> = solver
        .arena
        .foreign
        .iter()
        .map(|row| (row.crate_key, row.pass_unit_id))
        .collect();
    let foreign_names: HashMap<_, _> = solver
        .arena
        .foreign
        .iter()
        .map(|row| (row.crate_key, row.crate_name))
        .collect();
    let is_live = |dependency: &super::arena::DependencyRow| {
        dependency.dependency_key.is_some_and(|unit| {
            unit == identity
                || dependency
                    .pass_unit_id
                    .is_some_and(|id| foreign.contains(&(unit, id)))
        })
    };
    let live_extern: HashSet<_> = solver
        .arena
        .extern_inventory
        .iter()
        .filter(|row| {
            row.dependency_key.is_some_and(|unit| {
                (solver.arena.string(row.extern_name) == "self" && unit == identity)
                    || row
                        .pass_unit_id
                        .is_some_and(|id| foreign.contains(&(unit, id)))
            })
        })
        .map(|row| row.extern_name)
        .collect();
    let known_extern: HashSet<_> = solver
        .arena
        .extern_inventory
        .iter()
        .map(|row| row.extern_name)
        .collect();
    let live_dependencies: HashSet<_> = solver
        .arena
        .dependencies
        .iter()
        .filter(|row| is_live(row))
        .map(|row| row.extern_name)
        .collect();
    let indexed_dependencies: HashSet<_> = solver
        .arena
        .dependencies
        .iter()
        .filter(|row| row.dependency_key.is_some())
        .map(|row| row.extern_name)
        .collect();
    let missing_dependencies: HashSet<_> = solver
        .arena
        .dependencies
        .iter()
        .filter(|row| row.dependency_key.is_none())
        .map(|row| row.extern_name)
        .collect();
    let mut route_by_source = HashMap::<SourceKey, (KeyId, StrId)>::new();
    for (index, route) in routes.routes().iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(&cancellation, "Rust import gap collection cancelled")?;
        }
        if route.kind != RouteKind::Import {
            continue;
        }
        let candidate = (route.target_unit, route.target_module);
        route_by_source
            .entry((route.blob, route.source, route.module))
            .and_modify(|current| {
                let order =
                    |row: &(KeyId, StrId)| (solver.arena.key(row.0), solver.arena.string(row.1));
                if order(&candidate) < order(current) {
                    *current = candidate;
                }
            })
            .or_insert(candidate);
    }
    let mut rows = Vec::new();
    for (index, source) in solver.arena.source_imports.iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(&cancellation, "Rust import gap collection cancelled")?;
        }
        let source_key = (
            solver.arena.blob_store_id(source.blob_id),
            source.import_ordinal,
            source.module_path,
        );
        let root_live = source.head_segment.is_none()
            && !source.is_glob
            && source.imported_name.is_some_and(|name| {
                if source.is_extern_crate {
                    live_extern.contains(&name)
                } else {
                    indexed_dependencies.contains(&name)
                }
            });
        let proven = !source.is_glob
            && !source.is_extern_crate
            && present.contains(&source_key)
            && !unproven.contains(&source_key);
        if root_live || proven {
            continue;
        }
        let route = route_by_source.get(&source_key).copied();
        let module_import = module_imports.contains(&source_key);
        let visible_reexport = source.visibility != solver.known.private && module_import;
        let missing = (!source.is_glob && source.bound_name.is_none())
            || (!source.is_glob && unproven.contains(&source_key))
            || route.is_none()
            || (!source.is_glob && !visible_reexport && !published_imports.contains(&source_key))
            || (!source.is_glob
                && visible_reexport
                && !source
                    .bound_name
                    .is_some_and(|name| exported_names.contains(&(source.module_path, name))));
        if !missing {
            continue;
        }
        let head = source.head_segment.or(source.imported_name);
        let no_local_head = source.is_extern_crate
            || head.is_none_or(|name| !local_types.contains(&(source.module_path, name)));
        let standard_name = if source.is_extern_crate {
            source.imported_name
        } else {
            head
        };
        let is_standard = standard_name
            .is_some_and(|name| matches!(solver.arena.string(name), "std" | "core" | "alloc"));
        let external = (source.head_segment.is_none() || route.is_none())
            && no_local_head
            && if source.is_extern_crate {
                source.imported_name.is_some_and(|name| {
                    (is_standard || known_extern.contains(&name)) && !live_extern.contains(&name)
                })
            } else {
                open.contains(&source_key)
                    || (is_standard && head.is_some_and(|name| !live_dependencies.contains(&name)))
                    || head.is_some_and(|name| missing_dependencies.contains(&name))
            };
        let target = route.and_then(|(unit, module)| {
            foreign_names.get(&unit).copied().map(|name| (name, module))
        });
        rows.push(ImportGap {
            kind: if external {
                ImportGapKind::ExternalDependency
            } else if visible_reexport {
                ImportGapKind::UnresolvedReexport
            } else {
                ImportGapKind::UnresolvedImport
            },
            module: source.module_path,
            bound_name: source.bound_name,
            imported_name: source.imported_name,
            requested_crate: if external && route.is_none() {
                standard_name
            } else {
                None
            },
            blob: source_key.0,
            ordinal: source.import_ordinal,
            target,
        });
    }
    Ok(ImportGaps {
        rows,
        _budget: budget,
    })
}

/// Products of the route projection and the named/glob closures.
pub(in crate::analyzer::store) struct RouteProducts {
    // These sets are consumed repeatedly by surface, impl and spool stages.
    routes: BTreeSet<ProjectedRoute>,
    named_steps: BTreeSet<CapturedNamedStep>,
    named_closure: BTreeSet<NamedClosure>,
    glob_steps: BTreeSet<GlobStep>,
    _budget: Option<ArenaBudget>,
}

impl RouteProducts {
    pub(in crate::analyzer::store) fn routes(&self) -> &BTreeSet<ProjectedRoute> {
        &self.routes
    }
    pub(in crate::analyzer::store) fn named_steps(&self) -> &BTreeSet<CapturedNamedStep> {
        &self.named_steps
    }
    pub(in crate::analyzer::store) fn named_closure(&self) -> &BTreeSet<NamedClosure> {
        &self.named_closure
    }
    pub(in crate::analyzer::store) fn glob_steps(&self) -> &BTreeSet<GlobStep> {
        &self.glob_steps
    }

    #[cfg(test)]
    pub(in crate::analyzer::store) fn from_test_routes(routes: BTreeSet<ProjectedRoute>) -> Self {
        Self {
            routes,
            named_steps: BTreeSet::new(),
            named_closure: BTreeSet::new(),
            glob_steps: BTreeSet::new(),
            _budget: None,
        }
    }
}

impl super::stage1::Solver<'_> {
    /// Derive the settled route products directly from binding relations and
    /// active-unit captures. The full worker calls Stage 4 only after all
    /// downstream stages have finished.
    pub(in crate::analyzer::store) fn derive_routes(
        &mut self,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<RouteProducts> {
        self.foreign.check_cancelled()?;
        use super::state::TargetKey;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust route solver has no crate identity"))?;
        let cancellation = self.foreign.cancellation();
        let mut budget = ArenaBudget::new(owner);
        let mut foreign = self.capture_foreign_steps(&mut budget)?;
        reserve::<(super::state::NodeId, super::state::EndpointKey)>(
            &mut budget,
            self.state.certain.len(),
        );
        for (node_id, endpoint) in self.exact_targets() {
            let node = *self.state.node(node_id);
            let owner = *self.state.owner(node.owner);
            if owner.crate_key != identity
                || owner.blob_id != 0
                || owner.binder_scope != 0
                || node.namespace != self.known.type_
            {
                continue;
            }
            let key = TargetKey {
                owner: node.owner,
                namespace: node.namespace,
                name: node.name,
                target_crate_key: endpoint.target_crate_key,
                target_module_path: endpoint.target_module_path,
                target_name: endpoint.target_name,
            };
            if self
                .state
                .targets
                .get(&key)
                .is_none_or(|value| value.origin != self.known.reexport)
            {
                continue;
            }
            reserve::<CapturedNamedStep>(&mut budget, 1);
            foreign.named.insert(CapturedNamedStep {
                step: NamedStep {
                    from: GroupKey {
                        unit: owner.crate_key,
                        module: owner.module_path,
                        name: node.name,
                    },
                    to: GroupKey {
                        unit: endpoint.target_crate_key,
                        module: endpoint.target_module_path,
                        name: endpoint.target_name,
                    },
                },
                type_route: true,
            });
        }
        reserve::<[u8; 32]>(&mut budget, self.arena.speculative_foreign.len());
        reserve::<(KeyId, StrId)>(&mut budget, self.arena.containers.len());
        let remaining: HashSet<_> = self.foreign.speculative_units().into_iter().collect();
        let containers: HashSet<_> = self
            .arena
            .containers
            .iter()
            .filter(|row| !remaining.contains(self.arena.key(row.crate_key)))
            .map(|row| (row.crate_key, row.container_path))
            .collect();
        reserve::<NamedStep>(&mut budget, foreign.named.len());
        let named: Vec<_> = foreign.named.iter().map(|row| row.step).collect();
        let routes = project_routes(self.arena, &self.state, &mut budget, &cancellation)?;
        let named_closure =
            close_named(self.arena, &named, &containers, &mut budget, &cancellation)?;
        Ok(RouteProducts {
            routes,
            named_steps: foreign.named,
            named_closure,
            glob_steps: foreign.globs,
            _budget: Some(budget),
        })
    }
}

/// A source family using the binding solver's admitted route relation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) enum RouteKind {
    Import,
    ImplSubject,
    ImplTrait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ProjectedRoute {
    pub kind: RouteKind,
    pub blob: i64,
    pub source: i64,
    pub module: StrId,
    pub target_unit: KeyId,
    pub target_module: StrId,
}

/// Project import and impl-prefix routes from the same admitted binding paths.
/// `route_sources` was built from the source rows, so it carries both the
/// input import identity and the source relation's own key.
pub(in crate::analyzer::store) fn project_routes(
    arena: &SolverArena,
    state: &super::state::SolverState,
    budget: &mut ArenaBudget,
    cancellation: &CancellationToken,
) -> Result<BTreeSet<ProjectedRoute>> {
    super::check_cancellation(cancellation, "Rust route projection cancelled")?;
    reserve_index::<(i64, i64, StrId, i64), super::state::OwnerId>(budget, state.paths.len());
    let mut paths: HashMap<_, Vec<_>> = HashMap::new();
    for &(import, position, owner) in &state.paths {
        paths
            .entry((
                import.blob_id,
                import.import_ordinal,
                import.module_path,
                position,
            ))
            .or_default()
            .push(owner);
    }
    // Route output is revisited by the surface and summary projections.
    let mut result = BTreeSet::new();
    // Macro-use extern routes are staged before the shared route walk. SQL's
    // INSERT OR IGNORE retains them even though they have no binding path.
    for row in &state.input_routes {
        reserve::<ProjectedRoute>(budget, 1);
        result.insert(ProjectedRoute {
            kind: RouteKind::Import,
            blob: row.blob_id,
            source: row.import_ordinal,
            module: row.module_path,
            target_unit: row.target_crate_key,
            target_module: row.target_module_path,
        });
    }
    for (index, &(table, import_key, source)) in state.route_sources.iter().enumerate() {
        if index % 1024 == 0 && cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust route projection cancelled"));
        }
        let kind = match arena.string(table) {
            "source_rust_import_module_segments" => RouteKind::Import,
            "cr_impl_subject_segments" => RouteKind::ImplSubject,
            "cr_impl_trait_segments" => RouteKind::ImplTrait,
            _ => return Err(StoreError::corrupt("unknown Rust route source family")),
        };
        let Some(import) = state.imports.get(&import_key) else {
            continue;
        };
        if import.is_extern_crate || (import.is_glob && state.unproven_paths.contains(&import_key))
        {
            continue;
        }
        if let Some(owners) = paths.get(&(
            import_key.blob_id,
            import_key.import_ordinal,
            import_key.module_path,
            import.segments,
        )) {
            for &owner in owners {
                let owner = state.owner(owner);
                if arena.string(owner.module_path).is_empty() {
                    continue;
                }
                reserve::<ProjectedRoute>(budget, 1);
                result.insert(ProjectedRoute {
                    kind,
                    blob: import_key.blob_id,
                    source,
                    module: import_key.module_path,
                    target_unit: owner.crate_key,
                    target_module: owner.module_path,
                });
            }
        }
    }
    Ok(result)
}

/// First provider hops retained by the binding provenance query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::analyzer::store) struct ProvenanceHop {
    pub import: super::state::ImportKey,
    pub provider: super::state::OwnerId,
    pub masked_owner: Option<super::state::OwnerId>,
    pub namespace: Option<StrId>,
}

impl std::hash::Hash for ProvenanceHop {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(
            &(
                self.import.blob_id,
                self.import.import_ordinal,
                self.import.module_path,
                self.provider,
                self.masked_owner,
                self.namespace,
            ),
            state,
        );
    }
}

/// First hops and their retained owner-budget charge.
pub(in crate::analyzer::store) struct ProvenanceHops {
    hops: HashSet<ProvenanceHop>,
    _budget: ArenaBudget,
}
impl ProvenanceHops {
    pub(in crate::analyzer::store) fn hops(&self) -> &HashSet<ProvenanceHop> {
        &self.hops
    }
}

impl super::stage1::Solver<'_> {
    fn provenance_accessible(
        &self,
        consumer: super::state::OwnerId,
        provider: super::state::OwnerId,
        target: &super::state::TargetValue,
    ) -> bool {
        if target.visibility == self.known.public {
            return true;
        }
        let consumer = self.state.owner(consumer);
        let provider = self.state.owner(provider);
        consumer.crate_key == provider.crate_key
            && self
                .binding_domain(target, provider.module_path)
                .is_some_and(|domain| {
                    super::state::module_path_prefix(
                        self.arena.string(domain),
                        self.arena.string(consumer.module_path),
                    )
                })
    }

    /// Project named imports and macro-use exports, retaining the lowest
    /// source ordinal for each published endpoint.
    pub(in crate::analyzer::store) fn derive_import_rows(
        &self,
        core: &super::witness::CoreWitnesses,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<ImportRows> {
        use super::state::{OwnerId, TargetKey, TargetValue};
        self.foreign.check_cancelled()?;
        let mut budget = ArenaBudget::new(owner);
        let mut scratch = ArenaBudget::new(owner);
        type SourceKey = (i64, i64, StrId);
        reserve::<(SourceKey, Option<i64>)>(&mut scratch, self.arena.source_imports.len());
        let mut sources = HashMap::new();
        for (index, source) in self.arena.source_imports.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let key = (
                self.arena.blob_store_id(source.blob_id),
                source.import_ordinal,
                source.module_path,
            );
            if sources.insert(key, source.binder_scope).is_some() {
                return Err(StoreError::corrupt("duplicate Rust import source"));
            }
        }
        reserve_index::<(OwnerId, StrId), (TargetKey, TargetValue)>(
            &mut scratch,
            self.state.targets.len(),
        );
        let mut targets = HashMap::<(OwnerId, StrId), Vec<(TargetKey, TargetValue)>>::new();
        for (index, (&key, &value)) in self.state.targets.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if self.provenance_exact(&key) {
                targets
                    .entry((key.owner, key.name))
                    .or_default()
                    .push((key, value));
            }
        }
        reserve::<super::stage1::PreludeRead>(&mut scratch, self.state.lookups.len());
        let prelude = self.prelude_reads();
        let mut prelude_index = HashMap::<SourceKey, Vec<_>>::new();
        reserve_index::<SourceKey, super::stage1::PreludeRead>(&mut scratch, prelude.len());
        for (index, read) in prelude.into_iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            prelude_index
                .entry((
                    read.key.blob_id,
                    read.key.import_ordinal,
                    read.key.module_path,
                ))
                .or_default()
                .push(read);
        }
        let mut rows = HashMap::new();
        let mut insert = |row: ImportEndpoint, ordinal: i64| {
            if let Some(existing) = rows.get_mut(&row) {
                *existing = std::cmp::min(*existing, ordinal);
            } else {
                reserve::<(ImportEndpoint, i64)>(&mut budget, 1);
                rows.insert(row, ordinal);
            }
        };
        for (index, (key, source)) in self.state.imports.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(bound) = source.bound_name.filter(|_| !source.is_glob) else {
                continue;
            };
            let Some(imported) = source.imported_name else {
                continue;
            };
            let source_key = (key.blob_id, key.import_ordinal, key.module_path);
            let Some(&binder_scope) = sources.get(&source_key) else {
                continue;
            };
            for &(target, _) in targets.get(&(source.owner, bound)).into_iter().flatten() {
                if (source.is_extern_crate || imported == self.known.self_)
                    && target.namespace != self.known.type_
                {
                    continue;
                }
                let endpoint = (
                    target.target_crate_key,
                    target.target_module_path,
                    target.target_name,
                );
                let ordinary = !source.is_extern_crate
                    && self.lookup_index.get(key).into_iter().flatten().any(
                        |&(position, provider, namespace, name)| {
                            position == source.segments
                                && namespace == target.namespace
                                && name == imported
                                && self
                                    .target_index
                                    .get(&(provider, namespace, name))
                                    .into_iter()
                                    .flatten()
                                    .any(|(provided, value)| {
                                        (
                                            provided.target_crate_key,
                                            provided.target_module_path,
                                            provided.target_name,
                                        ) == endpoint
                                            && self.provenance_exact(provided)
                                            && self.provenance_accessible(
                                                source.owner,
                                                provider,
                                                value,
                                            )
                                    })
                        },
                    );
                let synthetic = prelude_index
                    .get(&source_key)
                    .into_iter()
                    .flatten()
                    .any(|read| {
                        read.position == source.segments
                            && read.name == imported
                            && target.namespace == self.known.type_
                            && (read.dependency, self.known.crate_, self.known.self_) == endpoint
                    });
                if ordinary || synthetic {
                    insert(
                        ImportEndpoint {
                            module: key.module_path,
                            namespace: target.namespace,
                            name: bound,
                            blob: key.blob_id,
                            binder_scope,
                            unit: endpoint.0,
                            target_module: endpoint.1,
                            target_name: endpoint.2,
                        },
                        key.import_ordinal,
                    );
                }
            }
        }
        reserve::<(KeyId, i64)>(&mut scratch, self.arena.foreign.len());
        let active: HashSet<_> = self
            .arena
            .foreign
            .iter()
            .filter(|row| core.is_admitted(row.crate_key))
            .map(|row| (row.crate_key, row.pass_unit_id))
            .collect();
        reserve_index::<StrId, KeyId>(&mut scratch, self.arena.extern_inventory.len());
        let mut dependencies = HashMap::<StrId, Vec<KeyId>>::new();
        for (index, dependency) in self.arena.extern_inventory.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if let (Some(unit), Some(topology)) =
                (dependency.dependency_key, dependency.pass_unit_id)
                && active.contains(&(unit, topology))
            {
                dependencies
                    .entry(dependency.extern_name)
                    .or_default()
                    .push(unit);
            }
        }
        reserve_index::<KeyId, super::witness::MacroUseExport>(
            &mut scratch,
            core.macro_exports().len(),
        );
        let mut macros = HashMap::<KeyId, Vec<_>>::new();
        for (index, &row) in core.macro_exports().iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            macros.entry(row.unit).or_default().push(row);
        }
        for (index, source) in self.arena.source_imports.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if !source.is_macro_use {
                continue;
            }
            let Some(name) = source.imported_name else {
                continue;
            };
            for unit in dependencies.get(&name).into_iter().flatten() {
                for export in macros.get(unit).into_iter().flatten() {
                    insert(
                        ImportEndpoint {
                            module: source.module_path,
                            namespace: self.known.macro_,
                            name: export.name,
                            blob: self.arena.blob_store_id(source.blob_id),
                            binder_scope: source.binder_scope,
                            unit: export.target_unit,
                            target_module: export.target_module,
                            target_name: export.target_name,
                        },
                        source.import_ordinal,
                    );
                }
            }
        }
        Ok(ImportRows {
            rows,
            _budget: budget,
        })
    }

    /// Compute named, glob, and self-masked first hops from settled relations.
    pub(in crate::analyzer::store) fn derive_provenance_hops(
        &self,
        routes: &RouteProducts,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<ProvenanceHops> {
        use super::state::{OwnerId, TargetKey};
        self.foreign.check_cancelled()?;
        let mut budget = ArenaBudget::new(owner);
        let mut scratch_budget = ArenaBudget::new(owner);
        reserve::<(i64, i64, StrId, KeyId, StrId)>(&mut scratch_budget, routes.routes.len());
        let mut route_index = HashSet::new();
        for (index, route) in routes.routes.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if route.kind == RouteKind::Import {
                route_index.insert((
                    route.blob,
                    route.source,
                    route.module,
                    route.target_unit,
                    route.target_module,
                ));
            }
        }
        reserve_index::<OwnerId, OwnerId>(&mut scratch_budget, self.state.globs.len());
        let mut glob_index = HashMap::<OwnerId, Vec<OwnerId>>::new();
        for (index, &(consumer, provider)) in self.state.globs.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            glob_index.entry(consumer).or_default().push(provider);
        }
        let mut hops = HashSet::new();
        let mut add = |hop| {
            if !hops.contains(&hop) {
                reserve::<ProvenanceHop>(&mut budget, 1);
                hops.insert(hop);
            }
        };
        let mut carry_visits = 0usize;
        for (index, &(key, position, lookup_owner, namespace, name)) in
            self.state.lookups.iter().enumerate()
        {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(import) = self.state.imports.get(&key) else {
                continue;
            };
            if key.import_ordinal < 0
                || import.is_glob
                || position != import.segments
                || import.imported_name != Some(name)
            {
                continue;
            }
            let provider = self.state.owner(lookup_owner);
            if !route_index.contains(&(
                key.blob_id,
                key.import_ordinal,
                key.module_path,
                provider.crate_key,
                provider.module_path,
            )) {
                continue;
            }
            add(ProvenanceHop {
                import: key,
                provider: lookup_owner,
                masked_owner: None,
                namespace: Some(namespace),
            });
            let Some(mask) = self.state.masks.get(&lookup_owner) else {
                continue;
            };
            if (mask.blob_id, mask.import_ordinal, mask.module_path)
                != (key.blob_id, key.import_ordinal, key.module_path)
            {
                continue;
            }
            for &carried_owner in glob_index.get(&lookup_owner).into_iter().flatten() {
                for &(provided_key, provided_value) in self
                    .target_index
                    .get(&(carried_owner, namespace, name))
                    .into_iter()
                    .flatten()
                {
                    carry_visits = carry_visits.wrapping_add(1);
                    if carry_visits.is_multiple_of(1024) {
                        self.foreign.check_cancelled()?;
                    }
                    let admitted = TargetKey {
                        owner: lookup_owner,
                        ..provided_key
                    };
                    if self.state.targets.contains_key(&admitted)
                        && self.provenance_accessible(lookup_owner, carried_owner, &provided_value)
                    {
                        add(ProvenanceHop {
                            import: key,
                            provider: carried_owner,
                            masked_owner: Some(lookup_owner),
                            namespace: Some(namespace),
                        });
                    }
                }
            }
        }
        for (index, &(key, position, path_owner)) in self.state.paths.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(import) = self.state.imports.get(&key) else {
                continue;
            };
            if key.import_ordinal < 0 || !import.is_glob || position != import.segments {
                continue;
            }
            let provider = self.state.owner(path_owner);
            if route_index.contains(&(
                key.blob_id,
                key.import_ordinal,
                key.module_path,
                provider.crate_key,
                provider.module_path,
            )) {
                add(ProvenanceHop {
                    import: key,
                    provider: path_owner,
                    masked_owner: None,
                    namespace: None,
                });
            }
        }
        Ok(ProvenanceHops {
            hops,
            _budget: budget,
        })
    }
}

/// One admitted source/provider/endpoint edge; identities are arena handles.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::analyzer::store) struct ProvenanceRow {
    pub import: super::state::ImportKey,
    pub binder_scope: Option<i64>,
    pub namespace: StrId,
    pub name: StrId,
    pub provider: super::state::OwnerId,
    pub provider_name: StrId,
    pub target_unit: KeyId,
    pub target_module: StrId,
    pub target_name: StrId,
}
impl std::hash::Hash for ProvenanceRow {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(
            &(
                self.import.blob_id,
                self.import.import_ordinal,
                self.import.module_path,
                self.binder_scope,
                self.namespace,
                self.name,
                self.provider,
                self.provider_name,
                self.target_unit,
                self.target_module,
                self.target_name,
            ),
            state,
        );
    }
}
pub(in crate::analyzer::store) struct ProvenanceRows {
    rows: HashSet<ProvenanceRow>,
    _budget: ArenaBudget,
}
impl ProvenanceRows {
    pub(in crate::analyzer::store) fn rows(&self) -> &HashSet<ProvenanceRow> {
        &self.rows
    }
    #[cfg(test)]
    pub(in crate::analyzer::store) fn empty_for_test(
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        Self {
            rows: HashSet::new(),
            _budget: ArenaBudget::new(owner),
        }
    }
}

impl super::stage1::Solver<'_> {
    fn provenance_exact(&self, target: &super::state::TargetKey) -> bool {
        let Some(node) = self
            .state
            .node_id(target.owner, target.namespace, target.name)
        else {
            return false;
        };
        let endpoint = (
            node,
            target.target_crate_key,
            target.target_module_path,
            target.target_name,
        );
        self.state.certain.contains(&endpoint)
            && !self.state.unproven.contains(&node)
            && !self.state.unproven_endpoints.contains(&endpoint)
    }

    /// Filter first hops through the SQL's exact targets and visibility reads.
    pub(in crate::analyzer::store) fn derive_provenance_rows(
        &self,
        hops: &ProvenanceHops,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<ProvenanceRows> {
        use super::state::{OwnerId, TargetKey, TargetValue};
        type Name = (OwnerId, OwnerId, StrId, StrId);
        self.foreign.check_cancelled()?;
        let mut scratch = ArenaBudget::new(owner);
        let mut output = ArenaBudget::new(owner);
        reserve_index::<OwnerId, (TargetKey, TargetValue)>(&mut scratch, self.state.targets.len());
        let mut exact_by_owner = HashMap::<OwnerId, Vec<(TargetKey, TargetValue)>>::new();
        for (index, (&key, &value)) in self.state.targets.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if self.provenance_exact(&key) {
                exact_by_owner
                    .entry(key.owner)
                    .or_default()
                    .push((key, value));
            }
        }
        reserve::<(i64, i64, StrId)>(&mut scratch, self.arena.source_imports.len());
        let mut originals = HashMap::new();
        for (index, row) in self.arena.source_imports.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            originals.insert(
                (
                    self.arena.blob_store_id(row.blob_id),
                    row.import_ordinal,
                    row.module_path,
                ),
                row,
            );
        }
        reserve::<Name>(&mut scratch, self.state.lookups.len());
        let mut lookup_reads = HashSet::new();
        for (index, &(key, _, provider, namespace, name)) in self.state.lookups.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if let Some(source) = self.state.imports.get(&key) {
                lookup_reads.insert((source.owner, provider, namespace, name));
            }
        }
        let mut read_cache = HashMap::<Name, bool>::new();
        let mut rows = HashSet::new();
        let mut visits = 0usize;
        for hop in hops.hops() {
            self.foreign.check_cancelled()?;
            let Some(source) = self.state.imports.get(&hop.import) else {
                continue;
            };
            let Some(original) = originals.get(&(
                hop.import.blob_id,
                hop.import.import_ordinal,
                hop.import.module_path,
            )) else {
                continue;
            };
            for &(target, target_value) in exact_by_owner.get(&source.owner).into_iter().flatten() {
                visits = visits.wrapping_add(1);
                if visits.is_multiple_of(1024) {
                    self.foreign.check_cancelled()?;
                }
                if hop
                    .namespace
                    .is_some_and(|namespace| namespace != target.namespace)
                {
                    continue;
                }
                if !((!source.is_glob
                    && target_value.origin == self.known.reexport
                    && source.bound_name == Some(target.name))
                    || (source.is_glob && target_value.origin == self.known.glob_reexport)
                    || (original.is_macro_use && target.namespace == self.known.macro_))
                {
                    continue;
                }
                let provided_name = if source.is_glob || original.is_macro_use {
                    Some(target.name)
                } else {
                    source.imported_name
                };
                let Some(provided_name) = provided_name else {
                    continue;
                };
                let consumer = hop.masked_owner.unwrap_or(source.owner);
                let read_key = (consumer, hop.provider, target.namespace, provided_name);
                let permitted = if let Some(&permitted) = read_cache.get(&read_key) {
                    permitted
                } else {
                    let strong = self
                        .target_index
                        .get(&(consumer, target.namespace, provided_name))
                        .into_iter()
                        .flatten()
                        .any(|(_, value)| {
                            value.origin == self.known.declaration
                                || value.origin == self.known.reexport
                        });
                    let was_read = lookup_reads.contains(&read_key)
                        || (self.state.globs.contains(&(consumer, hop.provider)) && !strong);
                    let mut visible = false;
                    let mut invisible = false;
                    let mut all_glob = true;
                    for (_, value) in self
                        .target_index
                        .get(&(hop.provider, target.namespace, provided_name))
                        .into_iter()
                        .flatten()
                    {
                        if self.provenance_accessible(consumer, hop.provider, value) {
                            visible = true;
                        } else {
                            invisible = true;
                        }
                        all_glob &= value.origin == self.known.glob_reexport;
                    }
                    let permitted = was_read && !(visible && invisible && all_glob);
                    reserve::<(Name, bool)>(&mut scratch, 1);
                    read_cache.insert(read_key, permitted);
                    permitted
                };
                if !permitted {
                    continue;
                }
                for &(provided, provided_value) in self
                    .target_index
                    .get(&(hop.provider, target.namespace, provided_name))
                    .into_iter()
                    .flatten()
                {
                    visits = visits.wrapping_add(1);
                    if visits.is_multiple_of(1024) {
                        self.foreign.check_cancelled()?;
                    }
                    if (
                        provided.target_crate_key,
                        provided.target_module_path,
                        provided.target_name,
                    ) != (
                        target.target_crate_key,
                        target.target_module_path,
                        target.target_name,
                    ) || !self.provenance_exact(&provided)
                        || !self.provenance_accessible(consumer, hop.provider, &provided_value)
                    {
                        continue;
                    }
                    if let Some(masked_owner) = hop.masked_owner {
                        let masked = TargetKey {
                            owner: masked_owner,
                            ..provided
                        };
                        if !self.state.targets.get(&masked).is_some_and(|value| {
                            value.origin == self.known.glob_reexport
                                && self.provenance_exact(&masked)
                        }) {
                            continue;
                        }
                    }
                    let row = ProvenanceRow {
                        import: hop.import,
                        binder_scope: original.binder_scope,
                        namespace: target.namespace,
                        name: target.name,
                        provider: hop.provider,
                        provider_name: provided.name,
                        target_unit: target.target_crate_key,
                        target_module: target.target_module_path,
                        target_name: target.target_name,
                    };
                    if !rows.contains(&row) {
                        reserve::<ProvenanceRow>(&mut output, 1);
                        rows.insert(row);
                    }
                }
            }
        }
        Ok(ProvenanceRows {
            rows,
            _budget: output,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15764: import conflict evidence followed target order rather than source order"
    )]
    fn import_conflicts_keep_scope_and_duplicate_ordinals() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let base = ImportEndpoint {
            module: 1,
            namespace: 2,
            name: 3,
            blob: 4,
            binder_scope: None,
            unit: 5,
            target_module: 6,
            target_name: 7,
        };
        let imports = ImportRows {
            rows: HashMap::from([
                (base, 8),
                (
                    ImportEndpoint {
                        target_name: 9,
                        ..base
                    },
                    8,
                ),
                (
                    ImportEndpoint {
                        target_name: 11,
                        ..base
                    },
                    2,
                ),
                (
                    ImportEndpoint {
                        binder_scope: Some(0),
                        target_name: 10,
                        ..base
                    },
                    1,
                ),
            ]),
            _budget: ArenaBudget::new(&owner),
        };
        let before = owner.accounted_bytes();
        let gaps =
            collect_import_conflict_gaps(&imports, &owner, &CancellationToken::default()).unwrap();
        assert_eq!(gaps.rows().len(), 1);
        assert_eq!(gaps.rows()[0].ordinals, [2, 8, 8]);
        let charge = gaps._budget.accounted_bytes();
        assert!(charge > 0);
        drop(gaps);
        assert_eq!(owner.accounted_bytes(), before);
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        assert!(
            collect_import_conflict_gaps(&imports, &owner, &cancelled)
                .err()
                .unwrap()
                .is_cancelled()
        );
    }

    #[test]
    fn closures_preserve_terminals_cycles_and_containers() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let unit = arena.intern_key(&[3; 32]);
        let module = arena.intern_str("crate");
        let a = arena.intern_str("a");
        let b = arena.intern_str("b");
        let c = arena.intern_str("c");
        let d = arena.intern_str("d");
        let e = arena.intern_str("e");
        let self_ = arena.intern_str("self");
        let child = arena.intern_str("crate::c");
        let n = |name| GroupKey { unit, module, name };
        let named = [
            NamedStep {
                from: n(a),
                to: n(b),
            },
            NamedStep {
                from: n(b),
                to: n(a),
            },
            NamedStep {
                from: n(d),
                to: n(c),
            },
            NamedStep {
                from: n(c),
                to: n(a),
            },
            NamedStep {
                from: n(e),
                to: n(self_),
            },
        ];
        let containers = HashSet::from([(unit, child)]);
        let mut route_budget = ArenaBudget::new(&owner);
        let named_result = close_named(
            &mut arena,
            &named,
            &containers,
            &mut route_budget,
            &CancellationToken::default(),
        )
        .unwrap();
        let named_rows: BTreeSet<_> = named_result
            .iter()
            .map(|row| {
                (
                    arena.key(row.from.unit).to_vec(),
                    arena.string(row.from.module).to_owned(),
                    arena.string(row.from.name).to_owned(),
                    arena.key(row.target_unit).to_vec(),
                    arena.string(row.target_module).to_owned(),
                )
            })
            .collect();
        let key = arena.key(unit).to_vec();
        assert_eq!(
            named_rows,
            BTreeSet::from([
                (
                    key.clone(),
                    "crate".into(),
                    "d".into(),
                    key.clone(),
                    "crate::c".into()
                ),
                (
                    key.clone(),
                    "crate".into(),
                    "e".into(),
                    key.clone(),
                    "crate".into()
                ),
            ])
        );
        assert!(
            !named_result.iter().any(|row| row.from == n(a)),
            "cycle without terminal must remain open"
        );
        assert!(
            named_result
                .iter()
                .any(|row| row.from == n(d) && row.target_module == child),
            "container ends chase even with a successor"
        );
    }
    #[test]
    fn route_projection_handles_import_and_impl_prefixes() {
        use super::super::state::{BindingImport, ImportKey, SolverState};
        let owner_budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner_budget);
        let unit = arena.intern_key(&[7; 32]);
        let module = arena.intern_str("crate");
        let target = arena.intern_str("crate::target");
        let empty = arena.intern_str("");
        let private = arena.intern_str("private");
        let import_table = arena.intern_str("source_rust_import_module_segments");
        let subject_table = arena.intern_str("cr_impl_subject_segments");
        let trait_table = arena.intern_str("cr_impl_trait_segments");
        let mut state = SolverState::default();
        let owner = state.insert_owner(unit, target, 0, 0, None);
        let empty_owner = state.insert_owner(unit, empty, 0, 0, None);
        let cases = [
            (import_table, "imports", 21, 21, false, false, owner),
            (subject_table, "subjects", -2, 0, false, false, owner),
            (trait_table, "traits", -3, 0, false, false, owner),
            (import_table, "imports", 22, 22, true, false, owner),
            (import_table, "imports", 23, 23, false, false, empty_owner),
            (import_table, "imports", 24, 24, false, true, owner),
        ];
        for (table, _source_table, ordinal, source, glob, extern_, target_owner) in cases {
            let key = ImportKey {
                blob_id: 1,
                import_ordinal: ordinal,
                module_path: module,
            };
            state.route_sources.insert((table, key, source));
            state.imports.insert(
                key,
                BindingImport {
                    blob_id: 1,
                    import_ordinal: ordinal,
                    module_path: module,
                    owner,
                    is_glob: glob,
                    bound_name: None,
                    imported_name: None,
                    visibility: private,
                    restricted_module_path: None,
                    segments: 1,
                    is_extern_crate: extern_,
                },
            );
            state.paths.insert((key, 1, target_owner));
        }
        state.input_routes.push(super::super::state::RouteRow {
            blob_id: 1,
            import_ordinal: 25,
            module_path: module,
            target_crate_key: unit,
            target_module_path: target,
        });
        let unproven = ImportKey {
            blob_id: 1,
            import_ordinal: 22,
            module_path: module,
        };
        state.unproven_paths.insert(unproven);
        let mut route_budget = ArenaBudget::new(&owner_budget);
        let actual = project_routes(
            &arena,
            &state,
            &mut route_budget,
            &CancellationToken::default(),
        )
        .unwrap();
        let actual: BTreeSet<_> = actual
            .iter()
            .map(|row| {
                (
                    row.kind,
                    row.blob,
                    row.source,
                    arena.string(row.module).to_owned(),
                    arena.key(row.target_unit).to_vec(),
                    arena.string(row.target_module).to_owned(),
                )
            })
            .collect();
        let key = arena.key(unit).to_vec();
        let expected = [
            (RouteKind::Import, 21),
            (RouteKind::Import, 25),
            (RouteKind::ImplSubject, 0),
            (RouteKind::ImplTrait, 0),
        ]
        .into_iter()
        .map(|(kind, source)| {
            (
                kind,
                1,
                source,
                "crate".to_owned(),
                key.clone(),
                "crate::target".to_owned(),
            )
        })
        .collect();
        assert_eq!(actual, expected);
    }
    #[test]
    fn provenance_preserves_named_glob_and_masked_carry() {
        use super::super::arena::{
            ExtraInputCell, ExtraInputRow, MemberRow, SolverArena, SourceImportRow,
        };
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{
            BindingImport, ImportKey, KnownStrings, MaskRow, TargetKey, TargetValue,
        };
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        struct Bridge(CancellationToken);
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(
                &mut self,
                _: Reader,
                _: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || Ok(Vec::new()),
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> CancellationToken {
                self.0.clone()
            }
        }
        let owner_budget = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner_budget);
        let unit = arena.intern_key(&[1; 32]);
        let module = arena.intern_str("crate");
        let name = arena.intern_str("Item");
        let glob_name = arena.intern_str("GlobItem");
        let blob = arena.intern_blob(7);
        let rel_path = arena.intern_str("src/lib.rs");
        arena.members.push(MemberRow {
            module_path: module,
            blob_id: blob,
            scope_ordinal: 0,
            rel_path,
            placement: module,
            parent_module_path: None,
            start_byte: 0,
            end_byte: 0,
        });
        let module_imports = arena.intern_str("cr_module_imports");
        let import_columns = ["blob_id", "import_ordinal", "module_path"]
            .into_iter()
            .map(|column| arena.intern_str(column))
            .collect();
        arena
            .extra_input_columns
            .insert(module_imports, import_columns);
        for ordinal in [1, 2] {
            arena.extra_inputs.push(ExtraInputRow {
                relation: module_imports,
                cells: vec![
                    ExtraInputCell::Int(7),
                    ExtraInputCell::Int(ordinal),
                    ExtraInputCell::Text(module),
                ],
            });
        }
        let known = KnownStrings::intern(&mut arena);
        let cancellation = CancellationToken::default();
        let mut bridge = Bridge(cancellation.clone());
        let mut solver = Solver::new(
            &mut arena,
            known,
            ArenaBudget::new(&owner_budget),
            &mut bridge,
        );
        let module_owner = solver.state.insert_owner(unit, module, 0, 0, None);
        let mask = solver.state.insert_owner(unit, module, 7, -2, None);
        let key = ImportKey {
            blob_id: 7,
            import_ordinal: 1,
            module_path: module,
        };
        let glob_key = ImportKey {
            import_ordinal: 2,
            ..key
        };
        for (key, is_glob) in [(key, false), (glob_key, true)] {
            solver.state.imports.insert(
                key,
                BindingImport {
                    blob_id: key.blob_id,
                    import_ordinal: key.import_ordinal,
                    module_path: module,
                    owner: module_owner,
                    is_glob,
                    bound_name: Some(name),
                    imported_name: Some(name),
                    visibility: solver.known.public,
                    restricted_module_path: None,
                    segments: 1,
                    is_extern_crate: false,
                },
            );
        }
        solver.state.masks.insert(
            mask,
            MaskRow {
                base_owner: module_owner,
                blob_id: 7,
                import_ordinal: 1,
                module_path: module,
                name,
            },
        );
        solver.state.globs.insert((mask, module_owner));
        solver.state.globs.insert((module_owner, module_owner));
        for ordinal in [1, 2] {
            solver.arena.source_imports.push(SourceImportRow {
                blob_id: blob,
                import_ordinal: ordinal,
                module_path: module,
                binder_scope: Some(0),
                bound_name: Some(name),
                imported_name: Some(name),
                is_glob: ordinal == 2,
                visibility: solver.known.public,
                head_segment: None,
                is_macro_use: false,
                is_extern_crate: false,
            });
        }
        solver
            .state
            .lookups
            .insert((key, 1, mask, solver.known.type_, name));
        solver.state.paths.insert((glob_key, 1, module_owner));
        for target_owner in [mask, module_owner] {
            solver.target_insert(
                TargetKey {
                    owner: target_owner,
                    namespace: solver.known.type_,
                    name,
                    target_crate_key: unit,
                    target_module_path: module,
                    target_name: name,
                },
                TargetValue {
                    declaration_blob_id: None,
                    declaration_site: None,
                    origin: if target_owner == module_owner {
                        solver.known.reexport
                    } else {
                        solver.known.glob_reexport
                    },
                    visibility: solver.known.public,
                    restricted_module_path: None,
                },
            );
        }
        solver.target_insert(
            TargetKey {
                owner: module_owner,
                namespace: solver.known.type_,
                name: glob_name,
                target_crate_key: unit,
                target_module_path: module,
                target_name: glob_name,
            },
            TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin: solver.known.glob_reexport,
                visibility: solver.known.public,
                restricted_module_path: None,
            },
        );
        for (target_owner, target_name) in [
            (module_owner, name),
            (mask, name),
            (module_owner, glob_name),
        ] {
            let node = solver.state.insert_node(
                solver.arena,
                target_owner,
                solver.known.type_,
                target_name,
            );
            solver
                .state
                .certain
                .insert((node, unit, module, target_name));
        }
        let route = |source| ProjectedRoute {
            kind: RouteKind::Import,
            blob: 7,
            source,
            module,
            target_unit: unit,
            target_module: module,
        };
        let routes = RouteProducts::from_test_routes([route(1), route(2)].into_iter().collect());
        let actual = solver
            .derive_provenance_hops(&routes, &owner_budget)
            .unwrap();
        let actual: HashSet<_> = actual
            .hops()
            .iter()
            .map(|hop| {
                (
                    hop.import.blob_id,
                    hop.import.import_ordinal,
                    solver.arena.string(hop.import.module_path).to_owned(),
                    hop.provider,
                    hop.masked_owner,
                    hop.namespace.map(|id| solver.arena.string(id).to_owned()),
                )
            })
            .collect();
        assert_eq!(
            actual,
            HashSet::from([
                (
                    7,
                    1,
                    "crate".to_owned(),
                    mask,
                    None,
                    Some("type".to_owned())
                ),
                (
                    7,
                    1,
                    "crate".to_owned(),
                    module_owner,
                    Some(mask),
                    Some("type".to_owned())
                ),
                (7, 2, "crate".to_owned(), module_owner, None, None),
            ])
        );
        let hops = solver
            .derive_provenance_hops(&routes, &owner_budget)
            .unwrap();
        let provenance = solver.derive_provenance_rows(&hops, &owner_budget).unwrap();
        let store_budget =
            crate::analyzer::store::cache_budget::StoreCacheBudget::new(&owner_budget)
                .for_rust_request(&owner_budget);
        let directory = tempfile::tempdir().unwrap();
        let spool =
            crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::create_in(
                directory.path(),
                &store_budget,
                &CancellationToken::default(),
            )
            .unwrap();
        super::super::digest_and_spool::spool_binding_provenance(&solver, &provenance, &spool)
            .unwrap();
        spool.seal().unwrap();
        let mut actual = HashSet::new();
        spool
            .visit("binding_provenance", 0, |rows, _| {
                actual.extend(rows.iter().map(|row| format!("{row:?}")));
                Ok(())
            })
            .unwrap();
        assert_eq!(actual.len(), 3, "named, masked and glob provenance survive");

        solver
            .lookup_index
            .entry(key)
            .or_default()
            .push((1, mask, solver.known.type_, name));
        let core = super::super::witness::CoreWitnesses::empty_for_test(&owner_budget);
        let before = owner_budget.accounted_bytes();
        let imports = solver.derive_import_rows(&core, &owner_budget).unwrap();
        assert_eq!(imports.rows().len(), 1);
        let retained = imports._budget.accounted_bytes();
        assert!(
            retained
                >= (imports.rows().capacity() * (std::mem::size_of::<(ImportEndpoint, i64)>() + 1))
                    as u64
        );
        assert_eq!(owner_budget.accounted_bytes(), before + retained);
        drop(imports);
        assert_eq!(owner_budget.accounted_bytes(), before);
        cancellation.cancel();
        assert!(solver.derive_import_rows(&core, &owner_budget).is_err());
    }

    #[test]
    fn import_gaps_distinguish_missing_dependencies_unresolved_and_unproven_bindings() {
        use super::super::arena::{DependencyRow, ExtraInputCell, ExtraInputRow, SourceImportRow};
        use super::super::stage1::{CapturedRead, ForeignBridge, Solver};
        use super::super::state::{BindingImport, ImportKey, KnownStrings};
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        struct NoReads;
        impl ForeignBridge for NoReads {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(&mut self, _: Reader, _: &[LookupKey]) -> Result<CapturedRead> {
                unreachable!()
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                unreachable!()
            }
            fn cancellation(&self) -> CancellationToken {
                CancellationToken::default()
            }
        }
        let owner = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let module = arena.intern_str("crate");
        let dep = arena.intern_str("missing_dep");
        let unknown = arena.intern_str("unknown");
        let names: Vec<_> = ["Dep", "Private", "Public", "Resolved", "Ambiguous"]
            .into_iter()
            .map(|name| arena.intern_str(name))
            .collect();
        let blob = arena.intern_blob(7);
        let known = KnownStrings::intern(&mut arena);
        arena.dependencies.push(DependencyRow {
            extern_name: dep,
            dependency_key: None,
            pass_unit_id: None,
        });
        for (index, name) in names.iter().copied().enumerate() {
            arena.source_imports.push(SourceImportRow {
                blob_id: blob,
                import_ordinal: i64::try_from(index + 1).unwrap(),
                module_path: module,
                binder_scope: Some(0),
                bound_name: Some(name),
                imported_name: Some(if index == 0 { dep } else { unknown }),
                is_glob: false,
                visibility: if index == 2 {
                    known.public
                } else {
                    known.private
                },
                head_segment: Some(if index == 0 { dep } else { unknown }),
                is_macro_use: false,
                is_extern_crate: false,
            });
        }
        let relation = arena.intern_str("cr_module_imports");
        let columns = ["blob_id", "import_ordinal", "module_path"]
            .into_iter()
            .map(|column| arena.intern_str(column))
            .collect();
        arena.extra_input_columns.insert(relation, columns);
        arena.extra_inputs.push(ExtraInputRow {
            relation,
            cells: vec![
                ExtraInputCell::Int(7),
                ExtraInputCell::Int(3),
                ExtraInputCell::Text(module),
            ],
        });
        let mut bridge = NoReads;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let local = solver.state.insert_owner(identity, module, 0, 0, None);
        let key = |ordinal| ImportKey {
            blob_id: 7,
            import_ordinal: ordinal,
            module_path: module,
        };
        solver
            .state
            .import_present
            .insert((key(4), solver.known.type_));
        solver
            .state
            .import_present
            .insert((key(5), solver.known.type_));
        solver.state.imports.insert(
            key(5),
            BindingImport {
                blob_id: 7,
                import_ordinal: 5,
                module_path: module,
                owner: local,
                is_glob: false,
                bound_name: Some(names[4]),
                imported_name: Some(unknown),
                visibility: solver.known.private,
                restricted_module_path: None,
                segments: 1,
                is_extern_crate: false,
            },
        );
        solver.state.destinations.insert((key(5), local));
        let node = solver
            .state
            .insert_node(solver.arena, local, solver.known.type_, names[4]);
        solver.state.unproven.insert(node);
        let routes = RouteProducts::from_test_routes(BTreeSet::from([ProjectedRoute {
            kind: RouteKind::Import,
            blob: 7,
            source: 5,
            module,
            target_unit: identity,
            target_module: module,
        }]));
        let imports = ImportRows {
            rows: HashMap::from([(
                ImportEndpoint {
                    module,
                    namespace: solver.known.type_,
                    name: names[4],
                    blob: 7,
                    binder_scope: Some(0),
                    unit: identity,
                    target_module: module,
                    target_name: names[4],
                },
                5,
            )]),
            _budget: ArenaBudget::new(&owner),
        };
        let before = owner.accounted_bytes();
        let gaps = collect_import_gaps(&solver, &routes, &imports, &owner).unwrap();
        let retained = gaps._budget.accounted_bytes();
        assert!(retained > 0);
        let unavailable = gaps.rows().iter().find(|gap| gap.ordinal == 1).unwrap();
        let rendered = super::super::digest_and_spool::render_gap(
            solver.arena,
            None,
            super::super::digest_and_spool::TypedGap::Import(unavailable),
        )
        .unwrap();
        let detail: serde_json::Value = serde_json::from_str(&rendered.detail).unwrap();
        assert_eq!(detail["target_crate"], "missing_dep");
        assert!(detail.get("target_module_path").is_none(), "{detail}");
        let actual: HashMap<_, _> = gaps
            .rows()
            .iter()
            .map(|gap| (gap.ordinal, gap.kind))
            .collect();
        assert_eq!(
            actual,
            HashMap::from([
                (1, ImportGapKind::ExternalDependency),
                (2, ImportGapKind::UnresolvedImport),
                (3, ImportGapKind::UnresolvedReexport),
                (5, ImportGapKind::UnresolvedImport),
            ])
        );
        drop(gaps);
        assert_eq!(owner.accounted_bytes(), before);
    }

    #[test]
    fn foreign_step_capture_excludes_speculative_units_and_keeps_empty_proofs() {
        use super::super::arena::{ArenaBudget, ForeignUnit};
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::KnownStrings;
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            CapturedRow, KeyCapture, LookupKey, Reader, Witness,
        };
        use serde_json::json;
        struct Bridge {
            calls: Vec<(Reader, Vec<LookupKey>)>,
        }
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                vec![[3; 32]]
            }
            fn capture(
                &mut self,
                reader: Reader,
                keys: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || {
                        self.calls.push((reader, keys.to_vec()));
                        Ok(keys
                            .iter()
                            .map(|key| {
                                let LookupKey::Unit { unit_key } = key else {
                                    panic!("unit key")
                                };
                                let rows = if *unit_key != [1; 32] {
                                    Vec::new()
                                } else {
                                    let hex = "02".repeat(32);
                                    let execution = match reader {
                                        Reader::ReexportSteps => vec![
                                            json!(5),
                                            json!("crate"),
                                            json!("A"),
                                            json!(hex),
                                            json!("crate::m"),
                                            json!("B"),
                                            json!(1),
                                        ],
                                        Reader::GlobSteps => vec![
                                            json!(5),
                                            json!("crate"),
                                            json!(hex),
                                            json!("crate::m"),
                                            json!("public"),
                                        ],
                                        _ => panic!("reader"),
                                    };
                                    vec![CapturedRow {
                                        canonical: vec![],
                                        execution,
                                    }]
                                };
                                Witness {
                                    reader,
                                    unit_key: *unit_key,
                                    captures: vec![KeyCapture {
                                        key: key.clone(),
                                        rows,
                                    }],
                                    digest: [0; 32],
                                }
                            })
                            .collect())
                    },
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                unreachable!()
            }
            fn cancellation(&self) -> CancellationToken {
                CancellationToken::default()
            }
        }
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let name = arena.intern_str("");
        for byte in 1..=3 {
            let crate_key = arena.intern_key(&[byte; 32]);
            arena.foreign.push(ForeignUnit {
                crate_key,
                pass_unit_id: i64::from(byte),
                crate_name: name,
            });
        }
        let own = arena.intern_key(&[4; 32]);
        arena.identity = Some(own);
        let known = KnownStrings::intern(&mut arena);
        let budget = ArenaBudget::new(&owner);
        let mut bridge = Bridge { calls: vec![] };
        let mut solver = Solver::new(&mut arena, known, budget, &mut bridge);
        let mut route_budget = ArenaBudget::new(&owner);
        let result = solver.capture_foreign_steps(&mut route_budget).unwrap();
        assert_eq!(result.named.len(), 1);
        assert_eq!(result.globs.len(), 1);
        let named = result.named.first().unwrap();
        assert!(named.type_route);
        assert_eq!(solver.arena.string(named.step.from.name), "A");
        assert_eq!(solver.arena.string(named.step.to.name), "B");
        // A local exact type re-export flows into the captured foreign step.
        use super::super::state::{TargetKey, TargetValue};
        let own_module = solver.intern("crate");
        let own_name = solver.intern("Alias");
        let foreign_name = solver.intern("A");
        let foreign_unit = solver.arena.find_key(&[1; 32]).unwrap();
        let module_owner = solver.state.insert_owner(own, own_module, 0, 0, None);
        let node =
            solver
                .state
                .insert_node(solver.arena, module_owner, solver.known.type_, own_name);
        solver
            .state
            .certain
            .insert((node, foreign_unit, own_module, foreign_name));
        solver.state.targets.insert(
            TargetKey {
                owner: module_owner,
                namespace: solver.known.type_,
                name: own_name,
                target_crate_key: foreign_unit,
                target_module_path: own_module,
                target_name: foreign_name,
            },
            TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin: solver.known.reexport,
                visibility: solver.known.private,
                restricted_module_path: None,
            },
        );
        let products = solver.derive_routes(&owner).unwrap();
        let charge = products._budget.as_ref().unwrap().accounted_bytes();
        assert!(charge > 0);
        assert!(products.routes.is_empty());
        assert_eq!(products.glob_steps.len(), 1);
        assert!(
            products
                .named_steps
                .iter()
                .any(|row| row.step.from.unit == own && row.step.from.name == own_name)
        );
        assert!(products.named_closure.iter().any(|row| row.from.unit == own
            && row.from.name == own_name
            && solver.arena.string(row.target_module) == "crate::m::B"));
        let before_drop = owner.accounted_bytes();
        drop(products);
        assert_eq!(owner.accounted_bytes(), before_drop - charge);
        drop(solver);
        assert_eq!(bridge.calls.len(), 4);
        assert!(bridge.calls.iter().all(|(_, keys)| keys.len() == 2));
        for (reader, keys) in &bridge.calls {
            assert!(matches!(reader, Reader::ReexportSteps | Reader::GlobSteps));
            assert!(keys.contains(&LookupKey::Unit { unit_key: [2; 32] }));
            assert!(!keys.contains(&LookupKey::Unit { unit_key: [3; 32] }));
        }
    }
}
