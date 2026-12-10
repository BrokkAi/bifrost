//! Iterative impl-declaration chase over interned solver relations.
//!
//! The frontier retains every reached state, including foreign keys that are
//! not admitted yet. Those keys are demands for the outer frontier, not empty
//! declaration groups. Named edges suppress globs even when their targets do
//! not lead to a declaration.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::arena::{ArenaBudget, KeyId, StrId};
use crate::analyzer::semantic::CancellationToken;
use crate::analyzer::store::{Result, StoreError};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct GroupKey {
    pub unit: KeyId,
    pub module: StrId,
    pub name: StrId,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct BindingKey {
    pub blob: i64,
    pub relation: i64,
    pub module: StrId,
    pub side: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ImplBinding {
    pub binding: BindingKey,
    pub target: GroupKey,
}

/// Unique impl targets retain the charge for their candidate and output rows.
pub(in crate::analyzer::store) struct ImplBindings {
    rows: Vec<ImplBinding>,
    _budget: ArenaBudget,
}

impl ImplBindings {
    pub(in crate::analyzer::store) fn rows(&self) -> &[ImplBinding] {
        &self.rows
    }
}

/// A type-namespace export. Local declarations carry their site; other
/// exports only establish a seed for the route chase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct TypeExport {
    pub key: GroupKey,
    pub declaration: bool,
    pub blob: Option<i64>,
    pub site: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct NamedStep {
    pub from: GroupKey,
    pub to: GroupKey,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct GlobStep {
    pub from_unit: KeyId,
    pub from_module: StrId,
    pub to_unit: KeyId,
    pub to_module: StrId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct Member {
    pub module: StrId,
    pub blob: i64,
    pub rel_path: StrId,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
struct ChaseState {
    binding: BindingKey,
    seed_blob: i64,
    seed_site: i64,
    at: GroupKey,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ImplPlacement {
    pub binding: BindingKey,
    pub declaration_blob: i64,
    pub declaration_site: i64,
    pub rel_path: StrId,
    pub declaring: GroupKey,
}

#[derive(Default)]
pub(in crate::analyzer::store) struct ImplChaseResult {
    // These results are read repeatedly in witness and placement order.
    /// All reached foreign keys, including unadmitted units.
    demands: BTreeSet<GroupKey>,
    /// A demanded admitted key maps to real captured rows, including empty.
    groups: BTreeMap<GroupKey, Vec<i64>>,
    placements: BTreeSet<ImplPlacement>,
    _budget: Option<ArenaBudget>,
}

impl ImplChaseResult {
    pub(in crate::analyzer::store) fn placements(&self) -> &BTreeSet<ImplPlacement> {
        &self.placements
    }
    pub(in crate::analyzer::store) fn unavailable(&self) -> impl Iterator<Item = GroupKey> + '_ {
        self.demands
            .iter()
            .copied()
            .filter(|key| !self.groups.contains_key(key))
    }
}

pub(in crate::analyzer::store) struct ImplProducts {
    bindings: ImplBindings,
    chase: ImplChaseResult,
}

impl ImplProducts {
    pub(in crate::analyzer::store) fn bindings(&self) -> &ImplBindings {
        &self.bindings
    }
    pub(in crate::analyzer::store) fn chase(&self) -> &ImplChaseResult {
        &self.chase
    }
}

fn reserve<T>(budget: &mut ArenaBudget, rows: usize) {
    budget.ensure(rows.saturating_mul(std::mem::size_of::<T>() + 64));
}

fn reserve_index<K, V>(budget: &mut ArenaBudget, rows: usize) {
    // Each input can create one hash entry and a four-element vector.
    let bytes = std::mem::size_of::<K>()
        + std::mem::size_of::<Vec<V>>()
        + 64
        + 4 * std::mem::size_of::<V>();
    budget.ensure(rows.saturating_mul(bytes));
}

/// All inputs are settled relations, not copies of worker TEMP tables.
/// The caller supplies type-namespace exports and type-route named steps.
pub(in crate::analyzer::store) struct ImplChaseInput<'a> {
    pub own: KeyId,
    pub admitted: &'a HashSet<KeyId>,
    pub bindings: &'a [ImplBinding],
    pub exports: &'a [TypeExport],
    pub named: &'a [NamedStep],
    pub globs: &'a [GlobStep],
    pub members: &'a [Member],
    /// Handle for the empty path used by foreign placements.
    pub empty: StrId,
}

/// The callback fetches a real declaration group for an admitted foreign key.
/// It is called once per reached key, even for empty groups; the returned
/// occurrence counts are retained for both placement and Stage 4 witnesses.
pub(in crate::analyzer::store) fn chase(
    input: &ImplChaseInput<'_>,
    cancellation: &CancellationToken,
    mut budget: ArenaBudget,
    mut capture: impl FnMut(GroupKey, &mut ArenaBudget) -> Result<Vec<i64>>,
) -> Result<ImplChaseResult> {
    super::check_cancellation(cancellation, "Rust impl chase cancelled")?;
    reserve_index::<GroupKey, TypeExport>(&mut budget, input.exports.len());
    let mut exports: HashMap<GroupKey, Vec<TypeExport>> = HashMap::new();
    for export in input.exports {
        exports.entry(export.key).or_default().push(*export);
    }
    reserve_index::<GroupKey, GroupKey>(&mut budget, input.named.len());
    let mut named: HashMap<GroupKey, Vec<GroupKey>> = HashMap::new();
    for step in input.named {
        named.entry(step.from).or_default().push(step.to);
    }
    reserve_index::<(KeyId, StrId), (KeyId, StrId)>(&mut budget, input.globs.len());
    let mut globs: HashMap<(KeyId, StrId), Vec<(KeyId, StrId)>> = HashMap::new();
    for step in input.globs {
        globs
            .entry((step.from_unit, step.from_module))
            .or_default()
            .push((step.to_unit, step.to_module));
    }
    reserve_index::<(StrId, i64), StrId>(&mut budget, input.members.len());
    let mut members: HashMap<(StrId, i64), Vec<StrId>> = HashMap::new();
    for member in input.members {
        members
            .entry((member.module, member.blob))
            .or_default()
            .push(member.rel_path);
    }

    // Repeated chase rounds keep a stable capture order without re-sorting.
    let mut frontier = BTreeSet::new();
    for binding in input.bindings {
        // Foreign declarations are established by their captured summary, not
        // by this unit's local export rows. Request them even when no local row
        // names the target so the chase can resolve or report an open frontier.
        if binding.target.unit != input.own {
            let seed = ChaseState {
                binding: binding.binding,
                seed_blob: 0,
                seed_site: 0,
                at: binding.target,
            };
            if !frontier.contains(&seed) {
                reserve::<ChaseState>(&mut budget, 2);
                frontier.insert(seed);
            }
            continue;
        }
        if let Some(rows) = exports.get(&binding.target) {
            for row in rows {
                let (seed_blob, seed_site) = if binding.target.unit == input.own {
                    (
                        row.blob.ok_or_else(|| {
                            StoreError::corrupt("local impl seed has no declaration blob")
                        })?,
                        row.site.ok_or_else(|| {
                            StoreError::corrupt("local impl seed has no declaration site")
                        })?,
                    )
                } else {
                    (0, 0)
                };
                let seed = ChaseState {
                    binding: binding.binding,
                    seed_blob,
                    seed_site,
                    at: binding.target,
                };
                if !frontier.contains(&seed) {
                    reserve::<ChaseState>(&mut budget, 2);
                    frontier.insert(seed);
                }
            }
        }
    }
    let mut seen: HashSet<_> = frontier.iter().copied().collect();
    let mut result = ImplChaseResult::default();
    while !frontier.is_empty() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust impl chase cancelled"));
        }
        let mut next = BTreeSet::new();
        for state in frontier {
            if state.at.unit != input.own {
                if !result.demands.contains(&state.at) {
                    reserve::<GroupKey>(&mut budget, 1);
                }
                result.demands.insert(state.at);
                if input.admitted.contains(&state.at.unit) && !result.groups.contains_key(&state.at)
                {
                    reserve::<(GroupKey, Vec<i64>)>(&mut budget, 1);
                    result
                        .groups
                        .insert(state.at, capture(state.at, &mut budget)?);
                }
            }
            let local_declaration = exports
                .get(&state.at)
                .is_some_and(|rows| rows.iter().any(|row| row.declaration));
            let foreign_declaration = result
                .groups
                .get(&state.at)
                .is_some_and(|rows| !rows.is_empty());
            if local_declaration || foreign_declaration {
                continue;
            }
            if let Some(steps) = named.get(&state.at) {
                for &at in steps {
                    let successor = ChaseState { at, ..state };
                    if !seen.contains(&successor) {
                        reserve::<ChaseState>(&mut budget, 2);
                        seen.insert(successor);
                        next.insert(successor);
                    }
                }
            } else if let Some(steps) = globs.get(&(state.at.unit, state.at.module)) {
                for &(unit, module) in steps {
                    let successor = ChaseState {
                        at: GroupKey {
                            unit,
                            module,
                            name: state.at.name,
                        },
                        ..state
                    };
                    if !seen.contains(&successor) {
                        reserve::<ChaseState>(&mut budget, 2);
                        seen.insert(successor);
                        next.insert(successor);
                    }
                }
            }
        }
        frontier = next;
    }
    let mut placements: HashMap<BindingKey, HashSet<ImplPlacement>> = HashMap::new();
    for state in seen {
        if state.at.unit == input.own
            && exports.get(&state.at).is_some_and(|rows| {
                rows.iter().any(|row| {
                    row.declaration
                        && row.blob == Some(state.seed_blob)
                        && row.site == Some(state.seed_site)
                })
            })
            && let Some(paths) = members.get(&(state.at.module, state.seed_blob))
        {
            for &rel_path in paths {
                reserve::<ImplPlacement>(&mut budget, 3);
                placements
                    .entry(state.binding)
                    .or_default()
                    .insert(ImplPlacement {
                        binding: state.binding,
                        declaration_blob: state.seed_blob,
                        declaration_site: state.seed_site,
                        rel_path,
                        declaring: state.at,
                    });
            }
        }
        if result
            .groups
            .get(&state.at)
            .is_some_and(|rows| rows.contains(&1))
        {
            reserve::<ImplPlacement>(&mut budget, 3);
            placements
                .entry(state.binding)
                .or_default()
                .insert(ImplPlacement {
                    binding: state.binding,
                    declaration_blob: 0,
                    declaration_site: 0,
                    rel_path: input.empty,
                    declaring: state.at,
                });
        }
    }
    for (_, choices) in placements {
        if choices.len() == 1 {
            result.placements.extend(choices);
        }
    }
    result._budget = Some(budget);
    Ok(result)
}

impl super::stage1::Solver<'_> {
    /// Adapt the settled solver, route closure, and staged member inventory to
    /// the declaration chase without materializing worker TEMP relations.
    pub(in crate::analyzer::store) fn derive_impl_products(
        &mut self,
        routes: &super::routes_and_imports::RouteProducts,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<ImplProducts> {
        self.foreign.check_cancelled()?;
        let own = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust impl chase has no crate identity"))?;
        let bindings = self.derive_impl_bindings(owner)?;
        let mut budget = ArenaBudget::new(owner);
        reserve::<[u8; 32]>(&mut budget, self.arena.speculative_foreign.len());
        reserve::<KeyId>(&mut budget, self.arena.foreign.len());
        let speculative: HashSet<_> = self.foreign.speculative_units().into_iter().collect();
        let admitted: HashSet<_> = self
            .arena
            .foreign
            .iter()
            .filter(|row| !speculative.contains(self.arena.key(row.crate_key)))
            .map(|row| row.crate_key)
            .collect();
        reserve::<TypeExport>(&mut budget, self.state.exports.len());
        let exports: Vec<_> = self
            .state
            .exports
            .iter()
            .filter(|row| row.namespace == self.known.type_)
            .map(|row| TypeExport {
                key: GroupKey {
                    unit: row.crate_key,
                    module: row.module_path,
                    name: row.name,
                },
                declaration: row.origin == Some(self.known.declaration),
                blob: row.declaration_blob_id,
                site: row.declaration_site,
            })
            .collect();
        reserve::<NamedStep>(&mut budget, routes.named_steps().len());
        let named: Vec<_> = routes
            .named_steps()
            .iter()
            .filter(|row| row.type_route)
            .map(|row| row.step)
            .collect();
        reserve::<GlobStep>(&mut budget, routes.glob_steps().len());
        let globs: Vec<_> = routes.glob_steps().iter().copied().collect();
        reserve::<Member>(&mut budget, self.arena.members.len());
        let members: Vec<_> = self
            .arena
            .members
            .iter()
            .map(|row| Member {
                module: row.module_path,
                blob: self.arena.blob_store_id(row.blob_id),
                rel_path: row.rel_path,
            })
            .collect();
        let input = ImplChaseInput {
            own,
            admitted: &admitted,
            bindings: bindings.rows(),
            exports: &exports,
            named: &named,
            globs: &globs,
            members: &members,
            empty: self.known.empty,
        };
        let chase = self.derive_impl_chase(&input, owner)?;
        Ok(ImplProducts { bindings, chase })
    }

    /// Bind each impl side only when its settled type lookup has one endpoint.
    pub(in crate::analyzer::store) fn derive_impl_bindings(
        &mut self,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<ImplBindings> {
        use super::state::OwnerId;
        self.foreign.check_cancelled()?;
        let subject = self.arena.intern_str("subject");
        let trait_ = self.arena.intern_str("trait");
        let mut budget = ArenaBudget::new(owner);
        reserve_index::<StrId, (i64, i64)>(&mut budget, self.state.gaps.len());
        let mut blocked = HashMap::<StrId, Vec<(i64, i64)>>::new();
        for (index, gap) in self.state.gaps.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if gap.gap_kind != Some(self.known.open_export_inventory) {
                continue;
            }
            let Some(subject) = gap.subject else {
                continue;
            };
            let Some(detail) = gap.detail.as_deref() else {
                continue;
            };
            let detail: serde_json::Value = serde_json::from_str(detail).map_err(|error| {
                StoreError::corrupt(format!("invalid Rust impl-binding gap JSON: {error}"))
            })?;
            if detail.get("namespace").and_then(|value| value.as_str()) != Some("type") {
                continue;
            }
            if let Some((blob, scope)) = detail
                .get("member_blob")
                .and_then(|value| value.as_i64())
                .zip(detail.get("binder_scope").and_then(|value| value.as_i64()))
            {
                blocked.entry(subject).or_default().push((blob, scope));
            }
        }
        let mut candidates = HashMap::<BindingKey, HashSet<GroupKey>>::new();
        reserve_index::<BindingKey, GroupKey>(&mut budget, self.state.route_sources.len());
        for (index, &(table, import_key, relation)) in self.state.route_sources.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let side = match self.arena.string(table) {
                "cr_impl_subject_segments" => subject,
                "cr_impl_trait_segments" => trait_,
                _ => continue,
            };
            let Some(import) = self.state.imports.get(&import_key) else {
                continue;
            };
            let binding = BindingKey {
                blob: import_key.blob_id,
                relation,
                module: import_key.module_path,
                side,
            };
            let low = (
                import_key,
                import.segments,
                OwnerId::MIN,
                StrId::MIN,
                StrId::MIN,
            );
            let high = (
                import_key,
                import.segments,
                OwnerId::MAX,
                StrId::MAX,
                StrId::MAX,
            );
            for &(_, _, lookup_owner, namespace, name) in self.state.lookups.range(low..=high) {
                if namespace != self.known.type_ {
                    continue;
                }
                let owner = self.state.owner(lookup_owner);
                let subject = format!(
                    "{}::{}",
                    self.arena.string(owner.module_path),
                    self.arena.string(name)
                );
                if self
                    .arena
                    .find_str(&subject)
                    .and_then(|id| blocked.get(&id))
                    .is_some_and(|gaps| gaps.contains(&(owner.blob_id, owner.binder_scope)))
                {
                    continue;
                }
                if let Some(targets) = self.target_index.get(&(lookup_owner, namespace, name)) {
                    for (key, _) in targets {
                        reserve::<GroupKey>(&mut budget, 1);
                        candidates.entry(binding).or_default().insert(GroupKey {
                            unit: key.target_crate_key,
                            module: key.target_module_path,
                            name: key.target_name,
                        });
                    }
                }
            }
        }
        reserve::<ImplBinding>(&mut budget, candidates.len());
        let mut rows: Vec<_> = candidates
            .into_iter()
            .filter_map(|(binding, targets)| {
                if targets.len() == 1 {
                    targets
                        .into_iter()
                        .next()
                        .map(|target| ImplBinding { binding, target })
                } else {
                    None
                }
            })
            .collect();
        // Chase consumes these in a stable worklist order across hash seeds.
        rows.sort_unstable();
        Ok(ImplBindings {
            rows,
            _budget: budget,
        })
    }

    /// Run the chase with declaration groups captured from admitted units.
    /// An actual empty capture is distinct from an unavailable publication.
    pub(in crate::analyzer::store) fn derive_impl_chase(
        &mut self,
        input: &ImplChaseInput<'_>,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<ImplChaseResult> {
        let _timing = crate::profiling::scope_with(|| {
            format!(
                "rust_solver.impl_chase unit={:02x?}",
                self.identity().map(|key| self.arena.key(key))
            )
        });
        let cancellation = self.foreign.cancellation();
        chase(
            input,
            &cancellation,
            ArenaBudget::new(owner),
            |group, budget| self.capture_impl_group(group, budget),
        )
    }

    fn capture_impl_group(
        &mut self,
        group: GroupKey,
        budget: &mut ArenaBudget,
    ) -> Result<Vec<i64>> {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::Reader;
        let reader = Reader::ImplDeclarationGroups;
        let key = self.name_key(group.unit, group.module, self.known.type_, group.name);
        let witnesses = self.capture(reader, vec![key.clone()])?;
        let completed = witnesses
            .iter()
            .flat_map(|witness| &witness.captures)
            .any(|capture| capture.key == key);
        if !completed {
            return Err(StoreError::corrupt(
                "DemandsChanged: Rust impl declaration group was not captured",
            ));
        }
        let count = Self::rows(&witnesses).count();
        if count != 0 {
            budget.ensure(
                count
                    .max(4)
                    .saturating_mul(std::mem::size_of::<i64>())
                    .saturating_mul(2),
            );
        }
        Self::rows(&witnesses)
            .map(|(key, row)| {
                self.row_int(reader, key, row, "occurrences")
                    .filter(|count| *count > 0)
                    .ok_or_else(|| StoreError::corrupt("invalid Rust impl declaration count"))
            })
            .collect()
    }
}

/// Settled impl requests and binding edges, indexed for iterative witness
/// reachability. Request identities remain interned handles and physical ids.
pub(in crate::analyzer::store) struct ImplRequestIndex {
    requests: HashMap<BindingKey, Vec<super::state::ImportKey>>,
    edges: Vec<Vec<super::state::NodeId>>,
    _budget: ArenaBudget,
}

pub(in crate::analyzer::store) struct ImplReach {
    nodes: HashSet<super::state::NodeId>,
    _budget: ArenaBudget,
}

impl ImplReach {
    pub(in crate::analyzer::store) fn nodes(&self) -> &HashSet<super::state::NodeId> {
        &self.nodes
    }
}

impl ImplRequestIndex {
    pub(in crate::analyzer::store) fn from_solver(
        solver: &super::stage1::Solver<'_>,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self> {
        use super::state::{ImportKey, NodeId};
        solver.foreign.check_cancelled()?;
        let mut budget = ArenaBudget::new(owner);
        let mut request_count = 0usize;
        for (index, &(table, _, _)) in solver.state.route_sources.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            if matches!(
                solver.arena.string(table),
                "cr_impl_subject_segments" | "cr_impl_trait_segments"
            ) {
                request_count = request_count.saturating_add(1);
            }
        }
        // Reserve buckets once and charge their rounding and each value vector
        // before allocation, including the small-vector minimum capacity.
        let request_entry = std::mem::size_of::<(BindingKey, Vec<ImportKey>)>() + 1;
        budget.ensure(
            request_count
                .saturating_mul(4 * request_entry + 8 * std::mem::size_of::<ImportKey>())
                .saturating_add(solver.state.nodes.len().saturating_mul(
                    std::mem::size_of::<Vec<NodeId>>() + std::mem::size_of::<usize>(),
                ))
                .saturating_add(
                    solver
                        .state
                        .edges
                        .len()
                        .saturating_mul(std::mem::size_of::<NodeId>() + 32),
                ),
        );
        let mut requests = HashMap::<BindingKey, Vec<ImportKey>>::with_capacity(request_count);
        for (index, &(table, import, relation)) in solver.state.route_sources.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            let side = match solver.arena.string(table) {
                "cr_impl_subject_segments" => "subject",
                "cr_impl_trait_segments" => "trait",
                _ => continue,
            };
            let side = solver
                .arena
                .find_str(side)
                .ok_or_else(|| StoreError::corrupt("Rust impl request lacks interned side"))?;
            requests
                .entry(BindingKey {
                    blob: import.blob_id,
                    relation,
                    module: import.module_path,
                    side,
                })
                .or_default()
                .push(import);
        }
        // Node handles are dense, so a degree-counted adjacency vector avoids
        // retaining a hash table and prevents growth copies for large graphs.
        let mut degrees = vec![0usize; solver.state.nodes.len()];
        for (index, &(source, target, _, _)) in solver.state.edges.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            if target as usize >= degrees.len() {
                return Err(StoreError::corrupt("Rust impl edge has invalid target"));
            }
            let degree = degrees
                .get_mut(source as usize)
                .ok_or_else(|| StoreError::corrupt("Rust impl edge has invalid source"))?;
            *degree = degree.saturating_add(1);
        }
        let mut edges = Vec::with_capacity(degrees.len());
        for (index, degree) in degrees.into_iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            edges.push(Vec::with_capacity(degree));
        }
        for (index, &(source, target, _, _)) in solver.state.edges.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            edges[source as usize].push(target);
        }
        Ok(Self {
            requests,
            edges,
            _budget: budget,
        })
    }

    pub(in crate::analyzer::store) fn requests(
        &self,
        binding: BindingKey,
    ) -> &[super::state::ImportKey] {
        self.requests.get(&binding).map_or(&[], Vec::as_slice)
    }

    pub(in crate::analyzer::store) fn reach(
        &self,
        solver: &super::stage1::Solver<'_>,
        requests: &[super::state::ImportKey],
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<ImplReach> {
        solver.foreign.check_cancelled()?;
        let mut budget = ArenaBudget::new(owner);
        let mut nodes = HashSet::new();
        let mut work = Vec::new();
        let mut scanned = 0usize;
        for (index, request) in requests.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            for &(_, owner, namespace, name) in
                solver.lookup_index.get(request).into_iter().flatten()
            {
                if scanned.is_multiple_of(1024) {
                    solver.foreign.check_cancelled()?;
                }
                scanned = scanned.wrapping_add(1);
                if let Some(node) = solver.state.node_id(owner, namespace, name)
                    && !nodes.contains(&node)
                {
                    reserve::<super::state::NodeId>(&mut budget, 2);
                    nodes.insert(node);
                    work.push(node);
                }
            }
        }
        while let Some(node) = work.pop() {
            if scanned.is_multiple_of(1024) {
                solver.foreign.check_cancelled()?;
            }
            scanned = scanned.wrapping_add(1);
            for &target in self.edges.get(node as usize).into_iter().flatten() {
                if scanned.is_multiple_of(1024) {
                    solver.foreign.check_cancelled()?;
                }
                scanned = scanned.wrapping_add(1);
                if !nodes.contains(&target) {
                    reserve::<super::state::NodeId>(&mut budget, 2);
                    nodes.insert(target);
                    work.push(target);
                }
            }
        }
        Ok(ImplReach {
            nodes,
            _budget: budget,
        })
    }
}

/// Source contexts and generic names used to decide whether an impl lookup
/// can use the module-level name-blocker exemptions.
pub(in crate::analyzer::store) struct ImplScopeIndex {
    items: HashMap<(i64, i64), i64>,
    contexts: HashMap<(i64, i64), (Option<i64>, i64)>,
    type_parameters: HashSet<(i64, i64, StrId)>,
    _budget: ArenaBudget,
}

impl ImplScopeIndex {
    pub(in crate::analyzer::store) fn from_solver(
        solver: &super::stage1::Solver<'_>,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self> {
        solver.foreign.check_cancelled()?;
        let mut budget = ArenaBudget::new(owner);
        let (item_columns, items) = solver
            .extra_rows("main.source_rust_impl_items")
            .ok_or_else(|| StoreError::corrupt("Rust impl scope lacks impl items"))?;
        let (context_columns, contexts) = solver
            .extra_rows("main.source_rust_item_contexts")
            .ok_or_else(|| StoreError::corrupt("Rust impl scope lacks item contexts"))?;
        let (parameter_columns, parameters) = solver
            .extra_rows("main.source_rust_item_generic_parameters")
            .ok_or_else(|| StoreError::corrupt("Rust impl scope lacks generic parameters"))?;
        let mut indexed_items = HashMap::new();
        for (index, row) in items.enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            let read = |name| {
                solver
                    .cell_int(item_columns, row, name)
                    .ok_or_else(|| StoreError::corrupt(format!("Rust impl item lacks {name}")))
            };
            budget.ensure(4 * (std::mem::size_of::<((i64, i64), i64)>() + 1));
            indexed_items.insert(
                (read("blob_id")?, read("declaration_id")?),
                read("context_occurrence_id")?,
            );
        }
        let mut indexed_contexts = HashMap::new();
        for (index, row) in contexts.enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            let read = |name| {
                solver
                    .cell_int(context_columns, row, name)
                    .ok_or_else(|| StoreError::corrupt(format!("Rust item context lacks {name}")))
            };
            let parent = match solver.cell(context_columns, row, "parent_occurrence_id") {
                Some(super::arena::ExtraInputCell::Null) => None,
                Some(super::arena::ExtraInputCell::Int(value)) => Some(*value),
                _ => return Err(StoreError::corrupt("invalid Rust item context parent")),
            };
            budget.ensure(4 * (std::mem::size_of::<((i64, i64), (Option<i64>, i64))>() + 1));
            indexed_contexts.insert(
                (read("blob_id")?, read("occurrence_id")?),
                (parent, read("context_kind")?),
            );
        }
        let mut type_parameters = HashSet::new();
        for (index, row) in parameters.enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            let kind = solver
                .cell_str_id(parameter_columns, row, "syntax_kind")
                .ok_or_else(|| StoreError::corrupt("Rust generic parameter lacks syntax kind"))?;
            if solver.arena.string(kind) != "type_parameter" {
                continue;
            }
            let Some(name) = solver.cell_str_id(parameter_columns, row, "name") else {
                continue;
            };
            let blob = solver
                .cell_int(parameter_columns, row, "blob_id")
                .ok_or_else(|| StoreError::corrupt("Rust generic parameter lacks blob"))?;
            let declaration = solver
                .cell_int(parameter_columns, row, "declaration_id")
                .ok_or_else(|| StoreError::corrupt("Rust generic parameter lacks declaration"))?;
            budget.ensure(4 * (std::mem::size_of::<(i64, i64, StrId)>() + 1));
            type_parameters.insert((blob, declaration, name));
        }
        Ok(Self {
            items: indexed_items,
            contexts: indexed_contexts,
            type_parameters,
            _budget: budget,
        })
    }

    pub(in crate::analyzer::store) fn is_module_scope(
        &self,
        solver: &super::stage1::Solver<'_>,
        blob: i64,
        declaration: Option<i64>,
        requests: &[super::state::ImportKey],
    ) -> Result<bool> {
        solver.foreign.check_cancelled()?;
        let Some(declaration) = declaration else {
            return Ok(false);
        };
        let Some(context) = self.items.get(&(blob, declaration)) else {
            return Ok(false);
        };
        let Some(&(parent, kind)) = self.contexts.get(&(blob, *context)) else {
            return Ok(false);
        };
        let effective_kind = if kind == 6 {
            parent
                .and_then(|parent| self.contexts.get(&(blob, parent)).map(|value| value.1))
                .unwrap_or(kind)
        } else {
            kind
        };
        if !matches!(effective_kind, 0 | 1) {
            return Ok(false);
        }
        let mut scanned_lookups = 0usize;
        for (index, request) in requests.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            if solver.state.absolute_sources.contains(request) {
                continue;
            }
            for &(position, _, namespace, name) in
                solver.lookup_index.get(request).into_iter().flatten()
            {
                if scanned_lookups.is_multiple_of(1024) {
                    solver.foreign.check_cancelled()?;
                }
                scanned_lookups = scanned_lookups.wrapping_add(1);
                if position == 0
                    && namespace == solver.known.type_
                    && self.type_parameters.contains(&(blob, declaration, name))
                {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::analyzer::store) enum ImplUnboundReason {
    Ambiguous,
    External,
    Incomplete,
}

impl ImplUnboundReason {
    pub(in crate::analyzer::store) fn as_str(self) -> &'static str {
        match self {
            Self::Ambiguous => "ambiguous",
            Self::External => "unbound_external",
            Self::Incomplete => "unbound_incomplete",
        }
    }
}

#[derive(Clone, Copy)]
enum RejectedScope {
    Any,
    Local { blob: i64, scope: i64 },
    Never,
}

#[derive(Clone, Copy)]
struct RejectedPlacement {
    duplicate: bool,
    scope: RejectedScope,
}

// SQLite applies integer-column affinity to JSON scalars during equality,
// including integral real values and numeric text.
fn json_integer_for_sql_equality(value: &serde_json::Value) -> Option<i64> {
    let real_integer = |number: f64| {
        (number.is_finite()
            && number.fract() == 0.0
            && number >= i64::MIN as f64
            && number < 9_223_372_036_854_775_808.0)
            .then_some(number as i64)
    };
    value
        .as_i64()
        .or_else(|| value.as_bool().map(i64::from))
        .or_else(|| value.as_f64().and_then(real_integer))
        .or_else(|| {
            value.as_str().and_then(|text| {
                let text = text.trim_matches([' ', '\t', '\n', '\r', '\u{000b}', '\u{000c}']);
                text.parse::<i64>()
                    .ok()
                    .or_else(|| text.parse::<f64>().ok().and_then(real_integer))
            })
        })
}

/// Indexed evidence needed by the impl reason predicate. Rejected gap JSON is
/// decoded once into a compact scoped record and never kept as another string.
pub(in crate::analyzer::store) struct ImplReasonIndex {
    destinations: HashMap<super::state::OwnerId, Vec<super::state::ImportKey>>,
    open_names: HashMap<(super::state::OwnerId, StrId, StrId), Vec<StrId>>,
    rejected: HashMap<StrId, Vec<RejectedPlacement>>,
    source_paths: HashMap<StrId, i64>,
    _budget: ArenaBudget,
}

impl ImplReasonIndex {
    pub(in crate::analyzer::store) fn from_solver(
        solver: &super::stage1::Solver<'_>,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self> {
        use super::state::{ImportKey, OwnerId};
        solver.foreign.check_cancelled()?;
        let mut budget = ArenaBudget::new(owner);
        let destination_entry = std::mem::size_of::<(OwnerId, Vec<ImportKey>)>() + 1;
        let open_entry = std::mem::size_of::<((OwnerId, StrId, StrId), Vec<StrId>)>() + 1;
        budget.ensure(
            solver
                .state
                .destinations
                .len()
                .saturating_mul(4 * destination_entry + 8 * std::mem::size_of::<ImportKey>())
                .saturating_add(
                    solver
                        .state
                        .open_names
                        .len()
                        .saturating_mul(4 * open_entry + 8 * std::mem::size_of::<StrId>()),
                )
                .saturating_add(solver.arena.members.len().saturating_mul(256)),
        );
        let mut destinations =
            HashMap::<OwnerId, Vec<ImportKey>>::with_capacity(solver.state.destinations.len());
        for (index, &(key, owner)) in solver.state.destinations.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            destinations.entry(owner).or_default().push(key);
        }
        let mut open_names = HashMap::<(OwnerId, StrId, StrId), Vec<StrId>>::with_capacity(
            solver.state.open_names.len(),
        );
        for (index, row) in solver.state.open_names.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            open_names
                .entry((row.owner, row.namespace, row.name))
                .or_default()
                .push(row.boundary);
        }
        let mut rejected = HashMap::<StrId, Vec<RejectedPlacement>>::new();
        for (index, row) in solver.state.gaps.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            let (Some(kind), Some(subject)) = (row.gap_kind, row.subject) else {
                continue;
            };
            let kind = solver.arena.string(kind);
            if !matches!(
                kind,
                "duplicate_placement"
                    | "unplaced_module"
                    | "unknown_activation"
                    | "unresolved_visibility"
            ) {
                continue;
            }
            let scope = if kind != "unknown_activation" {
                RejectedScope::Any
            } else if let Some(detail) = row.detail.as_deref() {
                let mut parse_budget = ArenaBudget::new(owner);
                parse_budget.ensure(detail.len().saturating_mul(8).saturating_add(512));
                let value: serde_json::Value = serde_json::from_str(detail).map_err(|error| {
                    StoreError::corrupt(format!("invalid Rust impl gap JSON: {error}"))
                })?;
                match value.get("binder_scope") {
                    None | Some(serde_json::Value::Null) => RejectedScope::Any,
                    Some(scope) => match (
                        json_integer_for_sql_equality(scope),
                        value
                            .get("member_blob")
                            .and_then(json_integer_for_sql_equality),
                    ) {
                        (Some(scope), Some(blob)) => RejectedScope::Local { blob, scope },
                        _ => RejectedScope::Never,
                    },
                }
            } else {
                RejectedScope::Any
            };
            reserve_index::<StrId, RejectedPlacement>(&mut budget, 1);
            rejected
                .entry(subject)
                .or_default()
                .push(RejectedPlacement {
                    duplicate: kind == "duplicate_placement",
                    scope,
                });
        }
        let mut paths_by_blob = HashMap::<i64, StrId>::new();
        for (index, member) in solver.arena.members.iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            let blob = solver.arena.blob_store_id(member.blob_id);
            paths_by_blob
                .entry(blob)
                .and_modify(|path| {
                    if solver.arena.string(member.rel_path) < solver.arena.string(*path) {
                        *path = member.rel_path;
                    }
                })
                .or_insert(member.rel_path);
        }
        let mut source_paths = HashMap::new();
        for (index, (blob, path)) in paths_by_blob.into_iter().enumerate() {
            if index % 1024 == 0 {
                solver.foreign.check_cancelled()?;
            }
            if source_paths
                .insert(path, blob)
                .is_some_and(|old| old != blob)
            {
                return Err(StoreError::corrupt(
                    "Rust source path has multiple content blobs",
                ));
            }
        }
        Ok(Self {
            destinations,
            open_names,
            rejected,
            source_paths,
            _budget: budget,
        })
    }
}

impl ImplReasonIndex {
    /// Evaluate the SQL unbound-reason predicate for one impl side.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::analyzer::store) fn classify(
        &self,
        solver: &super::stage1::Solver<'_>,
        requests_index: &ImplRequestIndex,
        scopes: &ImplScopeIndex,
        blockers: &super::authority::NameBlockerIndex<'_>,
        explicit: &super::authority::AuthorityNames,
        binding: BindingKey,
        declaration: Option<i64>,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<ImplUnboundReason> {
        use super::state::{ImportKey, OwnerId};
        type Root = (i64, i64, StrId, StrId);
        let root_key = |key: ImportKey, namespace| {
            (key.blob_id, key.import_ordinal, key.module_path, namespace)
        };
        solver.foreign.check_cancelled()?;
        let identity = solver
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust impl reason lacks identity"))?;
        let requests = requests_index.requests(binding);
        let own_scope = scopes.is_module_scope(solver, binding.blob, declaration, requests)?;
        let reach = requests_index.reach(solver, requests, owner)?;
        let mut scratch = ArenaBudget::new(owner);
        let mut roots = HashSet::<Root>::new();
        let mut root_first = HashSet::<(OwnerId, StrId, StrId)>::new();
        let mut candidate = None::<GroupKey>;
        let mut several_candidates = false;
        let mut rejected_any = false;
        let mut rejected_only_duplicates = true;
        let mut has_complete_request = false;
        let mut scanned = 0usize;
        let mut check = || -> Result<()> {
            if scanned.is_multiple_of(1024) {
                solver.foreign.check_cancelled()?;
            }
            scanned = scanned.wrapping_add(1);
            Ok(())
        };
        for &request in requests {
            check()?;
            has_complete_request |= solver
                .state
                .import_complete
                .contains(&(request, solver.known.type_));
            let imported = solver.state.imports.get(&request);
            for &(position, lookup_owner, namespace, name) in
                solver.lookup_index.get(&request).into_iter().flatten()
            {
                check()?;
                let targets = solver.target_index.get(&(lookup_owner, namespace, name));
                if imported.is_some_and(|import| position == import.segments)
                    && namespace == solver.known.type_
                {
                    for (key, _) in targets.into_iter().flatten() {
                        check()?;
                        let next = GroupKey {
                            unit: key.target_crate_key,
                            module: key.target_module_path,
                            name: key.target_name,
                        };
                        if candidate.is_some_and(|old| old != next) {
                            several_candidates = true;
                        } else {
                            candidate = Some(next);
                        }
                    }
                }
                let mut strong_target = false;
                if position == 0
                    && namespace == solver.known.type_
                    && matches!(solver.arena.string(name), "std" | "core" | "alloc")
                {
                    for (_, value) in targets.into_iter().flatten() {
                        check()?;
                        if matches!(
                            solver.arena.string(value.origin),
                            "declaration" | "reexport"
                        ) {
                            strong_target = true;
                            break;
                        }
                    }
                }
                if position == 0
                    && namespace == solver.known.type_
                    && matches!(solver.arena.string(name), "std" | "core" | "alloc")
                    && solver
                        .state
                        .complete
                        .contains(&(lookup_owner, namespace, name))
                    && !strong_target
                {
                    for &(_, opened_namespace) in solver
                        .state
                        .open_sources
                        .range((request, StrId::MIN)..=(request, StrId::MAX))
                    {
                        check()?;
                        scratch.ensure(4 * (std::mem::size_of::<Root>() + 1));
                        roots.insert(root_key(request, opened_namespace));
                        if opened_namespace == namespace {
                            reserve::<(OwnerId, StrId, StrId)>(&mut scratch, 1);
                            root_first.insert((lookup_owner, namespace, name));
                        }
                    }
                }
                let owner_row = solver.state.owner(lookup_owner);
                let mut subject_budget = ArenaBudget::new(owner);
                let module = solver.arena.string(owner_row.module_path);
                let lookup_name = solver.arena.string(name);
                subject_budget.ensure(
                    module
                        .len()
                        .saturating_add(lookup_name.len())
                        .saturating_add(2),
                );
                let subject = format!("{module}::{lookup_name}");
                if let Some(subject) = solver.arena.find_str(&subject) {
                    for rejected in self.rejected.get(&subject).into_iter().flatten() {
                        check()?;
                        let matches = match rejected.scope {
                            RejectedScope::Any => true,
                            RejectedScope::Local { blob, scope } => {
                                owner_row.blob_id == blob && owner_row.binder_scope == scope
                            }
                            RejectedScope::Never => false,
                        };
                        if matches {
                            rejected_any = true;
                            rejected_only_duplicates &= rejected.duplicate;
                        }
                    }
                }
            }
        }
        let mut has_blockers = false;
        let mut only_duplicate_blockers = true;
        let mut all_blockers_rooted = true;
        for &id in reach.nodes() {
            check()?;
            let node = *solver.state.node(id);
            let is_explicit = explicit.names().contains(&id);
            for blocker in blockers.candidates(node) {
                check()?;
                if own_scope && !blockers.applies(solver.arena, blocker, is_explicit) {
                    continue;
                }
                has_blockers = true;
                only_duplicate_blockers &=
                    solver.arena.string(blocker.reason) == "duplicate_placement";
                let rooted = solver.arena.string(blocker.evidence_kind) == "import"
                    && blocker.evidence_unit == identity
                    && self
                        .source_paths
                        .get(&blocker.evidence_path)
                        .is_some_and(|&blob| {
                            roots.contains(&(
                                blob,
                                blocker.evidence_key,
                                blocker.evidence_module,
                                blocker.namespace,
                            ))
                        });
                all_blockers_rooted &= rooted;
            }
        }
        if rejected_any {
            return Ok(
                if rejected_only_duplicates && only_duplicate_blockers && has_complete_request {
                    ImplUnboundReason::Ambiguous
                } else {
                    ImplUnboundReason::Incomplete
                },
            );
        }
        if !has_blockers && has_complete_request {
            if several_candidates {
                return Ok(ImplUnboundReason::Ambiguous);
            }
            if candidate.is_none() {
                return Ok(ImplUnboundReason::External);
            }
        }
        if requests.is_empty() || candidate.is_some() {
            return Ok(ImplUnboundReason::Incomplete);
        }
        let mut has_type_root = false;
        for root in &roots {
            check()?;
            has_type_root |= root.3 == solver.known.type_;
        }
        let mut has_open_name = false;
        for &id in reach.nodes() {
            check()?;
            let node = solver.state.node(id);
            has_open_name |= self
                .open_names
                .contains_key(&(node.owner, node.namespace, node.name));
        }
        if !(has_type_root || has_open_name) || !all_blockers_rooted {
            return Ok(ImplUnboundReason::Incomplete);
        }
        for &id in reach.nodes() {
            check()?;
            let node = *solver.state.node(id);
            let node_key = (node.owner, node.namespace, node.name);
            let is_explicit = own_scope && explicit.names().contains(&id);
            if solver.state.owner(node.owner).open && !is_explicit {
                return Ok(ImplUnboundReason::Incomplete);
            }
            let opened = self.open_names.get(&node_key);
            let mut external_open = false;
            for &boundary in opened.into_iter().flatten() {
                check()?;
                external_open |= solver.arena.string(boundary) == "external_declared_unindexed";
            }
            if !solver.state.complete.contains(&node_key)
                && !external_open
                && !root_first.contains(&node_key)
            {
                return Ok(ImplUnboundReason::Incomplete);
            }
            for &key in self.destinations.get(&node.owner).into_iter().flatten() {
                check()?;
                let Some(imported) = solver.state.imports.get(&key) else {
                    continue;
                };
                if solver.state.open_sources.contains(&(key, node.namespace))
                    && (imported.is_glob || imported.bound_name == Some(node.name))
                    && !(imported.is_glob && is_explicit)
                    && !roots.contains(&root_key(key, node.namespace))
                {
                    return Ok(ImplUnboundReason::Incomplete);
                }
            }
            for &boundary in opened.into_iter().flatten() {
                check()?;
                if solver.arena.string(boundary) != "external_declared_unindexed" {
                    return Ok(ImplUnboundReason::Incomplete);
                }
                let mut rooted = false;
                for &key in self.destinations.get(&node.owner).into_iter().flatten() {
                    check()?;
                    if solver.state.imports.get(&key).is_some_and(|imported| {
                        imported.is_glob || imported.bound_name == Some(node.name)
                    }) && roots.contains(&root_key(key, node.namespace))
                    {
                        rooted = true;
                        break;
                    }
                }
                if !rooted {
                    return Ok(ImplUnboundReason::Incomplete);
                }
            }
        }
        Ok(ImplUnboundReason::External)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params};

    #[test]
    fn impl_reason_evidence_matches_scoped_sql_and_is_charged() {
        use super::super::arena::{ArenaBudget, MemberRow, SolverArena};
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{GapRow, KnownStrings};
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        use brokk_bifrost_core::retention_budget::RetentionBudget;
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
        let owner = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let unit = arena.intern_key(&[1; 32]);
        arena.identity = Some(unit);
        let root = arena.intern_str("crate");
        let subject = arena.intern_str("crate::Thing");
        let duplicate = arena.intern_str("duplicate_placement");
        let activation = arena.intern_str("unknown_activation");
        let other = arena.intern_str("other_gap");
        let path_a = arena.intern_str("a.rs");
        let path_z = arena.intern_str("z.rs");
        let placement = arena.intern_str("file");
        let blob = arena.intern_blob(7);
        for path in [path_z, path_a] {
            arena.members.push(MemberRow {
                module_path: root,
                blob_id: blob,
                scope_ordinal: 0,
                rel_path: path,
                placement,
                parent_module_path: None,
                start_byte: 0,
                end_byte: 1,
            });
        }
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let rows = [
            (duplicate, None),
            (activation, Some(r#"{"binder_scope":5,"member_blob":7}"#)),
            (activation, Some("{}")),
            (
                activation,
                Some(r#"{"binder_scope":"5.0","member_blob":"7e0"}"#),
            ),
            (activation, Some(r#"{"binder_scope":5.0,"member_blob":7}"#)),
            (other, None),
        ];
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE cr_gaps(gap_kind TEXT,subject TEXT,detail TEXT); CREATE TABLE cr_members(blob_id INTEGER,rel_path TEXT); CREATE TABLE owners(blob_id INTEGER,binder_scope INTEGER);").unwrap();
        db.execute_batch("INSERT INTO cr_members VALUES(7,'z.rs'),(7,'a.rs');")
            .unwrap();
        for (kind, detail) in rows {
            solver.state.gaps.push(GapRow {
                gap_kind: Some(kind),
                subject: Some(subject),
                detail: detail.map(str::to_owned),
                inventory_owner_module: None,
                inventory_source_module: None,
                inventory_source_path: None,
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                sources: Vec::new(),
            });
            db.execute(
                "INSERT INTO cr_gaps VALUES(?1,'crate::Thing',?2)",
                params![solver.arena.string(kind), detail],
            )
            .unwrap();
        }
        let baseline = owner.accounted_bytes();
        let index = ImplReasonIndex::from_solver(&solver, &owner).unwrap();
        let scoped = |owner_blob, owner_scope| {
            index.rejected[&subject]
                .iter()
                .filter(|row| match row.scope {
                    RejectedScope::Any => true,
                    RejectedScope::Local { blob, scope } => {
                        blob == owner_blob && scope == owner_scope
                    }
                    RejectedScope::Never => false,
                })
                .count()
        };
        for (blob, scope) in [(7, 5), (7, 6), (8, 5)] {
            db.execute("DELETE FROM owners", []).unwrap();
            db.execute("INSERT INTO owners VALUES(?1,?2)", params![blob, scope])
                .unwrap();
            let expected: usize = db.query_row("SELECT count(*) FROM cr_gaps CROSS JOIN owners WHERE gap_kind IN ('duplicate_placement','unplaced_module','unknown_activation','unresolved_visibility') AND (gap_kind<>'unknown_activation' OR json_extract(detail,'$.binder_scope') IS NULL OR (json_extract(detail,'$.member_blob')=owners.blob_id AND json_extract(detail,'$.binder_scope')=owners.binder_scope))", [], |row| row.get(0)).unwrap();
            assert_eq!(scoped(blob, scope), expected);
        }
        let sql_path: String = db
            .query_row(
                "SELECT min(rel_path) FROM cr_members WHERE blob_id=7",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(solver.arena.string(path_a), sql_path);
        assert_eq!(index.source_paths.get(&path_a), Some(&7));
        assert!(!index.source_paths.contains_key(&path_z));
        let retained = index._budget.accounted_bytes();
        let allocated = 2
            * (index.destinations.capacity()
                * (std::mem::size_of::<(
                    super::super::state::OwnerId,
                    Vec<super::super::state::ImportKey>,
                )>() + 1)
                + index.open_names.capacity()
                    * (std::mem::size_of::<(
                        (super::super::state::OwnerId, StrId, StrId),
                        Vec<StrId>,
                    )>() + 1)
                + index.rejected.capacity()
                    * (std::mem::size_of::<(StrId, Vec<RejectedPlacement>)>() + 1)
                + index.source_paths.capacity() * (std::mem::size_of::<(StrId, i64)>() + 1))
            + index
                .rejected
                .values()
                .map(|values| values.capacity() * std::mem::size_of::<RejectedPlacement>())
                .sum::<usize>();
        assert!(retained >= allocated as u64);
        solver.foreign.cancellation().cancel();
        assert!(
            ImplReasonIndex::from_solver(&solver, &owner)
                .err()
                .unwrap()
                .is_cancelled()
        );
        drop(index);
        assert_eq!(owner.accounted_bytes(), baseline);
    }

    #[test]
    fn impl_request_reach_matches_recursive_sql_with_cycles() {
        use super::super::arena::{ArenaBudget, SolverArena};
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{ImportKey, KnownStrings};
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        use brokk_bifrost_core::retention_budget::RetentionBudget;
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
        let owner = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let unit = arena.intern_key(&[1; 32]);
        let root = arena.intern_str("crate");
        let side = arena.intern_str("subject");
        let source_table = arena.intern_str("cr_impl_subject_segments");
        let ignored_table = arena.intern_str("cr_module_imports");
        let names = (0..6)
            .map(|i| arena.intern_str(&format!("n{i}")))
            .collect::<Vec<_>>();
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let node_owner = solver.state.insert_owner(unit, root, 0, 0, None);
        let nodes = names
            .iter()
            .map(|&name| {
                solver
                    .state
                    .insert_node(solver.arena, node_owner, solver.known.type_, name)
            })
            .collect::<Vec<_>>();
        let requests = [
            ImportKey {
                blob_id: 7,
                import_ordinal: -1,
                module_path: root,
            },
            ImportKey {
                blob_id: 7,
                import_ordinal: -2,
                module_path: root,
            },
        ];
        for request in requests {
            solver
                .state
                .route_sources
                .insert((source_table, request, 9));
        }
        solver
            .state
            .route_sources
            .insert((ignored_table, requests[0], 9));
        solver.lookup_index.insert(
            requests[0],
            vec![
                (0, node_owner, solver.known.type_, names[0]),
                (1, node_owner, solver.known.type_, names[4]),
            ],
        );
        solver.lookup_index.insert(
            requests[1],
            vec![(0, node_owner, solver.known.type_, names[0])],
        );
        let edges = [(0, 1), (1, 2), (2, 0), (1, 3), (4, 5)];
        for (from, to) in edges {
            solver
                .state
                .edges
                .insert((nodes[from], nodes[to], false, false));
        }
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE cr_binding_route_sources(segments_table TEXT,blob_id INTEGER,source_key INTEGER,module_path TEXT,import_ordinal INTEGER);
            CREATE TABLE cr_binding_lookups(blob_id INTEGER,import_ordinal INTEGER,module_path TEXT,position INTEGER,owner INTEGER,namespace TEXT,name TEXT);
            CREATE TABLE cr_binding_nodes(node INTEGER,owner INTEGER,namespace TEXT,name TEXT);
            CREATE TABLE cr_binding_edges(source INTEGER,target INTEGER);").unwrap();
        for (i, &node) in nodes.iter().enumerate() {
            db.execute(
                "INSERT INTO cr_binding_nodes VALUES(?1,?2,'type',?3)",
                params![node, node_owner, format!("n{i}")],
            )
            .unwrap();
        }
        for request in requests {
            db.execute("INSERT INTO cr_binding_route_sources VALUES('cr_impl_subject_segments',7,9,'crate',?1)", [request.import_ordinal]).unwrap();
        }
        for (ordinal, position, name) in [(-1, 0, "n0"), (-1, 1, "n4"), (-2, 0, "n0")] {
            db.execute(
                "INSERT INTO cr_binding_lookups VALUES(7,?1,'crate',?2,?3,'type',?4)",
                params![ordinal, position, node_owner, name],
            )
            .unwrap();
        }
        for (from, to) in edges {
            db.execute(
                "INSERT INTO cr_binding_edges VALUES(?1,?2)",
                params![nodes[from], nodes[to]],
            )
            .unwrap();
        }
        let expected: HashSet<super::super::state::NodeId> = db.prepare("WITH RECURSIVE request AS (SELECT * FROM cr_binding_route_sources WHERE segments_table='cr_impl_subject_segments' AND blob_id=7 AND source_key=9 AND module_path='crate'), reach(node) AS (SELECT node.node FROM request JOIN cr_binding_lookups lookup USING(blob_id,import_ordinal,module_path) JOIN cr_binding_nodes node ON node.owner=lookup.owner AND node.namespace=lookup.namespace AND node.name=lookup.name UNION SELECT edge.target FROM reach JOIN cr_binding_edges edge ON edge.source=reach.node) SELECT node FROM reach").unwrap().query_map([], |row| row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        let baseline = owner.accounted_bytes();
        let index = ImplRequestIndex::from_solver(&solver, &owner).unwrap();
        let binding = BindingKey {
            blob: 7,
            relation: 9,
            module: root,
            side,
        };
        assert_eq!(index.requests(binding).len(), 2);
        let reached = index
            .reach(&solver, index.requests(binding), &owner)
            .unwrap();
        assert_eq!(reached.nodes(), &expected);
        let index_charge = index._budget.accounted_bytes();
        let reach_charge = reached._budget.accounted_bytes();
        let index_allocation = 2
            * index.requests.capacity()
            * (std::mem::size_of::<(BindingKey, Vec<ImportKey>)>() + 1)
            + index
                .requests
                .values()
                .map(|values| values.capacity() * std::mem::size_of::<ImportKey>())
                .sum::<usize>()
            + index.edges.capacity() * std::mem::size_of::<Vec<super::super::state::NodeId>>()
            + index
                .edges
                .iter()
                .map(|values| {
                    values.capacity() * std::mem::size_of::<super::super::state::NodeId>()
                })
                .sum::<usize>();
        let reached_allocation =
            2 * reached.nodes.capacity() * (std::mem::size_of::<super::super::state::NodeId>() + 1);
        assert!(
            index_charge >= index_allocation as u64 && reach_charge >= reached_allocation as u64
        );
        solver.foreign.cancellation().cancel();
        assert!(
            index
                .reach(&solver, &[], &owner)
                .err()
                .unwrap()
                .is_cancelled()
        );
        drop(reached);
        drop(index);
        assert_eq!(owner.accounted_bytes(), baseline);
    }

    #[test]
    fn impl_module_scope_matches_sql_context_and_generic_shadowing() {
        use super::super::arena::{
            ArenaBudget, ExtraInputCell as Cell, ExtraInputRow, SolverArena,
        };
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{ImportKey, KnownStrings};
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        use brokk_bifrost_core::retention_budget::RetentionBudget;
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
        let owner = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let root = arena.intern_str("crate");
        let generic = arena.intern_str("T");
        let ordinary = arena.intern_str("Concrete");
        let parameter_kind = arena.intern_str("type_parameter");
        let known = KnownStrings::intern(&mut arena);
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE source_rust_impl_items(blob_id INTEGER,declaration_id INTEGER,context_occurrence_id INTEGER);
            CREATE TABLE source_rust_item_contexts(blob_id INTEGER,occurrence_id INTEGER,parent_occurrence_id INTEGER,context_kind INTEGER);
            CREATE TABLE source_rust_item_generic_parameters(blob_id INTEGER,declaration_id INTEGER,name TEXT,syntax_kind TEXT);
            CREATE TABLE cr_binding_lookups(blob_id INTEGER,import_ordinal INTEGER,module_path TEXT,position INTEGER,namespace TEXT,name TEXT);
            CREATE TABLE cr_binding_absolute_sources(blob_id INTEGER,import_ordinal INTEGER,module_path TEXT);").unwrap();
        for (relation_name, columns) in [
            (
                "main.source_rust_impl_items",
                vec!["blob_id", "declaration_id", "context_occurrence_id"],
            ),
            (
                "main.source_rust_item_contexts",
                vec![
                    "blob_id",
                    "occurrence_id",
                    "parent_occurrence_id",
                    "context_kind",
                ],
            ),
            (
                "main.source_rust_item_generic_parameters",
                vec!["blob_id", "declaration_id", "name", "syntax_kind"],
            ),
        ] {
            let relation = arena.intern_str(relation_name);
            let cols = columns
                .into_iter()
                .map(|name| arena.intern_str(name))
                .collect();
            arena.extra_input_columns.insert(relation, cols);
        }
        let items = arena.find_str("main.source_rust_impl_items").unwrap();
        let contexts = arena.find_str("main.source_rust_item_contexts").unwrap();
        let parameters = arena
            .find_str("main.source_rust_item_generic_parameters")
            .unwrap();
        for (id, parent, kind) in [
            (1, None, 0),
            (2, None, 2),
            (3, Some(1), 6),
            (4, Some(2), 6),
            (5, Some(99), 6),
        ] {
            arena.extra_inputs.push(ExtraInputRow {
                relation: contexts,
                cells: vec![
                    Cell::Int(7),
                    Cell::Int(id),
                    parent.map_or(Cell::Null, Cell::Int),
                    Cell::Int(kind),
                ],
            });
            arena.extra_inputs.push(ExtraInputRow {
                relation: items,
                cells: vec![Cell::Int(7), Cell::Int(id), Cell::Int(id)],
            });
            db.execute(
                "INSERT INTO source_rust_item_contexts VALUES(7,?1,?2,?3)",
                params![id, parent, kind],
            )
            .unwrap();
            db.execute("INSERT INTO source_rust_impl_items VALUES(7,?1,?1)", [id])
                .unwrap();
        }
        arena.extra_inputs.push(ExtraInputRow {
            relation: parameters,
            cells: vec![
                Cell::Int(7),
                Cell::Int(1),
                Cell::Text(generic),
                Cell::Text(parameter_kind),
            ],
        });
        db.execute(
            "INSERT INTO source_rust_item_generic_parameters VALUES(7,1,'T','type_parameter')",
            [],
        )
        .unwrap();
        let mut bridge = Bridge(CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let request = ImportKey {
            blob_id: 7,
            import_ordinal: -1,
            module_path: root,
        };
        solver
            .lookup_index
            .insert(request, vec![(0, 0, solver.known.type_, generic)]);
        db.execute(
            "INSERT INTO cr_binding_lookups VALUES(7,-1,'crate',0,'type','T')",
            [],
        )
        .unwrap();
        let scope = ImplScopeIndex::from_solver(&solver, &owner).unwrap();
        let sql = "SELECT EXISTS(SELECT 1 FROM source_rust_impl_items item JOIN source_rust_item_contexts context ON context.blob_id=item.blob_id AND context.occurrence_id=item.context_occurrence_id LEFT JOIN source_rust_item_contexts parent ON context.context_kind=6 AND parent.blob_id=context.blob_id AND parent.occurrence_id=context.parent_occurrence_id WHERE item.blob_id=7 AND item.declaration_id=?1 AND COALESCE(parent.context_kind,context.context_kind) IN (0,1) AND NOT EXISTS(SELECT 1 FROM cr_binding_lookups first JOIN source_rust_item_generic_parameters parameter ON parameter.blob_id=item.blob_id AND parameter.declaration_id=item.declaration_id AND parameter.name=first.name WHERE first.blob_id=7 AND first.import_ordinal=-1 AND first.module_path='crate' AND first.position=0 AND first.namespace='type' AND parameter.syntax_kind='type_parameter' AND NOT EXISTS(SELECT 1 FROM cr_binding_absolute_sources absolute WHERE absolute.blob_id=first.blob_id AND absolute.import_ordinal=first.import_ordinal AND absolute.module_path=first.module_path)))";
        for declaration in [1, 2, 3, 4, 5, 99] {
            let expected: bool = db.query_row(sql, [declaration], |row| row.get(0)).unwrap();
            assert_eq!(
                scope
                    .is_module_scope(&solver, 7, Some(declaration), &[request])
                    .unwrap(),
                expected,
                "declaration {declaration}"
            );
        }
        solver.state.absolute_sources.insert(request);
        db.execute(
            "INSERT INTO cr_binding_absolute_sources VALUES(7,-1,'crate')",
            [],
        )
        .unwrap();
        assert!(db.query_row(sql, [1], |row| row.get::<_, bool>(0)).unwrap());
        assert!(
            scope
                .is_module_scope(&solver, 7, Some(1), &[request])
                .unwrap()
        );
        solver.state.absolute_sources.clear();
        solver
            .lookup_index
            .insert(request, vec![(0, 0, solver.known.type_, ordinary)]);
        db.execute("UPDATE cr_binding_lookups SET name='Concrete'", [])
            .unwrap();
        db.execute("DELETE FROM cr_binding_absolute_sources", [])
            .unwrap();
        assert!(db.query_row(sql, [1], |row| row.get::<_, bool>(0)).unwrap());
        assert!(
            scope
                .is_module_scope(&solver, 7, Some(1), &[request])
                .unwrap()
        );
        let retained = scope._budget.accounted_bytes();
        let allocations = 2
            * (scope.items.capacity() * (std::mem::size_of::<((i64, i64), i64)>() + 1)
                + scope.contexts.capacity()
                    * (std::mem::size_of::<((i64, i64), (Option<i64>, i64))>() + 1)
                + scope.type_parameters.capacity()
                    * (std::mem::size_of::<(i64, i64, StrId)>() + 1));
        assert!(retained >= allocations as u64);
        let before_drop = owner.accounted_bytes();
        solver.foreign.cancellation().cancel();
        assert!(
            scope
                .is_module_scope(&solver, 7, None, &[])
                .unwrap_err()
                .is_cancelled()
        );
        assert!(
            scope
                .is_module_scope(&solver, 7, Some(1), &[request])
                .unwrap_err()
                .is_cancelled()
        );
        drop(scope);
        assert_eq!(owner.accounted_bytes(), before_drop - retained);
    }

    #[test]
    fn solver_impl_chase_captures_present_empty_and_unavailable_groups() {
        use super::super::arena::{ArenaBudget, SolverArena};
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::KnownStrings;
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            CapturedRow, KeyCapture, LookupKey, Reader, Witness,
        };
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        struct Bridge;
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                vec![]
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                unreachable!()
            }
            fn cancellation(&self) -> CancellationToken {
                CancellationToken::default()
            }
            fn capture(
                &mut self,
                reader: Reader,
                keys: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || {
                        assert_eq!(reader, Reader::ImplDeclarationGroups);
                        Ok(keys
                            .iter()
                            .filter_map(|key| {
                                let LookupKey::Name {
                                    name, namespace, ..
                                } = key
                                else {
                                    unreachable!()
                                };
                                assert_eq!(namespace, "type");
                                if name == "Unavailable" {
                                    return None;
                                }
                                let rows = if name == "Present" {
                                    vec![CapturedRow {
                                        canonical: vec![],
                                        execution: vec![serde_json::json!(1)],
                                    }]
                                } else {
                                    vec![]
                                };
                                Some(Witness {
                                    reader,
                                    unit_key: key.unit_key(),
                                    captures: vec![KeyCapture {
                                        key: key.clone(),
                                        rows,
                                    }],
                                    digest: [0; 32],
                                })
                            })
                            .collect())
                    },
                )
            }
        }
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let own = arena.intern_key(&[0; 32]);
        let foreign = arena.intern_key(&[1; 32]);
        let module = arena.intern_str("crate");
        let present = arena.intern_str("Present");
        let empty = arena.intern_str("Empty");
        let unavailable = arena.intern_str("Unavailable");
        let side = arena.intern_str("subject");
        arena.identity = Some(own);
        let known = KnownStrings::intern(&mut arena);
        let empty_path = known.empty;
        let targets = [present, empty].map(|name| GroupKey {
            unit: foreign,
            module,
            name,
        });
        let bindings = targets.map(|target| ImplBinding {
            binding: BindingKey {
                blob: 1,
                relation: target.name as i64,
                module,
                side,
            },
            target,
        });
        let exports = targets.map(|key| TypeExport {
            key,
            declaration: false,
            blob: None,
            site: None,
        });
        let admitted = HashSet::from([foreign]);
        let input = ImplChaseInput {
            own,
            admitted: &admitted,
            bindings: &bindings,
            exports: &exports,
            named: &[],
            globs: &[],
            members: &[],
            empty: empty_path,
        };
        let mut bridge = Bridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let result = solver.derive_impl_chase(&input, &owner).unwrap();
        assert_eq!(result.groups[&targets[0]], vec![1]);
        assert!(result.groups[&targets[1]].is_empty());
        assert_eq!(result.placements.len(), 1);
        let charge = result._budget.as_ref().unwrap().accounted_bytes();
        assert!(charge > 0);
        let before_drop = owner.accounted_bytes();
        drop(result);
        assert_eq!(owner.accounted_bytes(), before_drop - charge);
        let missing = GroupKey {
            unit: foreign,
            module,
            name: unavailable,
        };
        assert!(
            solver
                .capture_impl_group(missing, &mut ArenaBudget::new(&owner))
                .unwrap_err()
                .to_string()
                .contains("DemandsChanged")
        );
    }
}
