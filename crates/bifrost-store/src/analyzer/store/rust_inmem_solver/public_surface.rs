//! Monotone public-surface lookup closure over interned binding identities.
//!
//! Each request retains its originating public name while following named and
//! selected-glob edges. The retained reached-key sets are the inputs to the
//! final logical witness builder; an empty read is still a reached request.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::arena::{ArenaBudget, KeyId, StrId};
use super::impls::{GroupKey, NamedStep};
use super::state::ExportRow;
use crate::analyzer::semantic::CancellationToken;
use crate::analyzer::store::{Result, StoreError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct SurfaceRequest {
    pub owner: GroupKey,
    pub namespace: StrId,
    pub at: GroupKey,
}

/// The provider reads one settled key at a time. Its captures must distinguish
/// a completed empty result from an unavailable unit, and retain their real
/// row projections through the solver's foreign capture interface.
pub(in crate::analyzer::store) trait SurfaceRead {
    /// Reserve budget before the fixed point grows its retained structures.
    fn charge_bytes(&mut self, _bytes: usize) {}
    fn temporary_budget(&self) -> Option<ArenaBudget> {
        None
    }
    fn selected(&mut self, at: GroupKey, namespace: StrId) -> Result<Option<Vec<StrId>>>;
    fn alias(&mut self, at: GroupKey) -> Result<Option<bool>>;
    fn globs(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<(KeyId, StrId)>>>;
}

fn reserve<T>(reader: &mut impl SurfaceRead, rows: usize) {
    // Cover the value, tree/hash links and collection capacity growth.
    reader.charge_bytes(rows.saturating_mul(std::mem::size_of::<T>() + 64));
}

fn reserve_vector<T>(reader: &mut impl SurfaceRead, rows: usize) {
    // Allow spare vector capacity without charging a tree node per element.
    if rows != 0 {
        reader.charge_bytes(
            rows.max(4)
                .saturating_mul(std::mem::size_of::<T>())
                .saturating_mul(2),
        );
    }
}

#[derive(Default)]
pub(in crate::analyzer::store) struct SurfaceClosure {
    // These sets are traversed repeatedly to build graph facts and witnesses.
    /// Keys that must be admitted before any result can be published.
    pub unavailable: BTreeSet<GroupKey>,
    pub requests: BTreeSet<SurfaceRequest>,
    pub lookups: BTreeSet<(SurfaceRequest, StrId)>,
    pub lookup_keys: BTreeSet<(GroupKey, StrId)>,
    pub alias_keys: BTreeSet<GroupKey>,
    pub glob_modules: BTreeSet<(KeyId, StrId)>,
}

#[derive(Clone, Copy)]
pub(in crate::analyzer::store) struct SurfaceKinds {
    pub type_namespace: StrId,
    pub self_name: StrId,
    pub declaration: StrId,
    pub reexport: StrId,
    pub glob_reexport: StrId,
}

fn origin_rank(origin: StrId, kinds: SurfaceKinds) -> Result<u8> {
    if origin == kinds.declaration {
        Ok(0)
    } else if origin == kinds.reexport {
        Ok(1)
    } else if origin == kinds.glob_reexport {
        Ok(2)
    } else {
        Err(StoreError::corrupt("unknown Rust public surface origin"))
    }
}

// ExportRow's ordering begins with (crate, module, namespace, name). This
// minimum suffix lets the existing BTreeSet serve as a prefix index.
fn export_start(unit: KeyId, module: StrId, namespace: StrId, name: StrId) -> ExportRow {
    ExportRow {
        crate_key: unit,
        module_path: module,
        namespace,
        name,
        origin: None,
        visibility: None,
        restricted_module_path: None,
        declaration_blob_id: None,
        declaration_site: None,
        target_form: 0,
        target_unit_key: None,
        target_module_path: None,
        target_kind: None,
        target_name: None,
        target_origin: None,
        occurrences: i64::MIN,
    }
}

/// Close named and selected-glob requests without losing earlier reached
/// demands. Named edges are consulted only for a selected re-export; globs are
/// consulted only for a selected glob binding. Thus a named winner continues to
/// shadow a glob at every hop.
type NamedIndex = HashMap<GroupKey, Vec<GroupKey>>;

fn named_step_index(
    named: &[NamedStep],
    kinds: SurfaceKinds,
    reader: &mut impl SurfaceRead,
    budget: &mut Option<ArenaBudget>,
) -> NamedIndex {
    let bytes = named
        .len()
        .saturating_mul(std::mem::size_of::<(GroupKey, GroupKey)>() + 64);
    if let Some(budget) = budget {
        budget.ensure(bytes);
    } else {
        reader.charge_bytes(bytes);
    }
    let mut index = HashMap::<GroupKey, Vec<GroupKey>>::new();
    for step in named {
        if step.to.name != kinds.self_name {
            index.entry(step.from).or_default().push(step.to);
        }
    }
    index
}

#[cfg(test)]
pub(in crate::analyzer::store) fn close_requests(
    seeds: impl IntoIterator<Item = SurfaceRequest>,
    named: &[NamedStep],
    kinds: SurfaceKinds,
    reader: &mut impl SurfaceRead,
    cancellation: &CancellationToken,
) -> Result<SurfaceClosure> {
    super::check_cancellation(cancellation, "Rust public surface lookup cancelled")?;
    let mut budget = reader.temporary_budget();
    let named_index = named_step_index(named, kinds, reader, &mut budget);
    close_requests_indexed(seeds, &named_index, kinds, reader, cancellation)
}

#[expect(clippy::map_entry, reason = "charge before inserting into the map")]
fn close_requests_indexed(
    seeds: impl IntoIterator<Item = SurfaceRequest>,
    named_index: &NamedIndex,
    kinds: SurfaceKinds,
    reader: &mut impl SurfaceRead,
    cancellation: &CancellationToken,
) -> Result<SurfaceClosure> {
    super::check_cancellation(cancellation, "Rust public surface lookup cancelled")?;
    let mut result = SurfaceClosure::default();
    // Repeated rounds visit requests in a stable order without re-sorting.
    let mut frontier = BTreeSet::new();
    for seed in seeds {
        if !frontier.contains(&seed) {
            reserve::<SurfaceRequest>(reader, 2);
            frontier.insert(seed);
        }
    }
    result.requests.extend(frontier.iter().copied());
    let mut selected_cache: HashMap<(GroupKey, StrId), Option<Vec<StrId>>> = HashMap::new();
    let mut alias_cache = HashMap::new();
    let mut glob_cache = HashMap::new();
    while !frontier.is_empty() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled(
                "Rust public surface lookup cancelled",
            ));
        }
        let mut next = BTreeSet::new();
        for request in frontier {
            let key = (request.at, request.namespace);
            if !result.lookup_keys.contains(&key) {
                reserve::<(GroupKey, StrId)>(reader, 1);
            }
            result.lookup_keys.insert(key);
            if !selected_cache.contains_key(&key) {
                let selected = reader.selected(request.at, request.namespace)?;
                reserve::<((GroupKey, StrId), Option<Vec<StrId>>)>(reader, 1);
                if let Some(values) = &selected {
                    reserve_vector::<StrId>(reader, values.len());
                }
                selected_cache.insert(key, selected);
            }
            if let Some(values) = &selected_cache[&key] {
                reserve_vector::<StrId>(reader, values.len());
            }
            let Some(mut origins) = selected_cache[&key].clone() else {
                if !result.unavailable.contains(&request.at) {
                    reserve::<GroupKey>(reader, 1);
                }
                result.unavailable.insert(request.at);
                continue;
            };
            if request.namespace == kinds.type_namespace {
                if !result.alias_keys.contains(&request.at) {
                    reserve::<GroupKey>(reader, 1);
                }
                result.alias_keys.insert(request.at);
                if !alias_cache.contains_key(&request.at) {
                    let alias = reader.alias(request.at)?;
                    reserve::<(GroupKey, Option<bool>)>(reader, 1);
                    alias_cache.insert(request.at, alias);
                }
                match alias_cache[&request.at] {
                    Some(true) if origins.is_empty() => {
                        reserve_vector::<StrId>(reader, 4);
                        origins.push(kinds.reexport)
                    }
                    Some(true) => {}
                    Some(false) => {}
                    None => {
                        if !result.unavailable.contains(&request.at) {
                            reserve::<GroupKey>(reader, 1);
                        }
                        result.unavailable.insert(request.at);
                    }
                }
            }
            let mut ranked = None;
            for origin in origins {
                let rank = origin_rank(origin, kinds)?;
                if ranked.is_none_or(|(prior, _)| rank < prior) {
                    ranked = Some((rank, origin));
                }
            }
            if let Some((_, origin)) = ranked {
                if !result.lookups.contains(&(request, origin)) {
                    reserve::<(SurfaceRequest, StrId)>(reader, 1);
                }
                result.lookups.insert((request, origin));
                if origin == kinds.reexport {
                    if let Some(steps) = named_index.get(&request.at) {
                        for &at in steps {
                            let successor = SurfaceRequest { at, ..request };
                            if !result.requests.contains(&successor) {
                                reserve::<SurfaceRequest>(reader, 2);
                                result.requests.insert(successor);
                                next.insert(successor);
                            }
                        }
                    }
                } else if origin == kinds.glob_reexport {
                    let module = (request.at.unit, request.at.module);
                    if !result.glob_modules.contains(&module) {
                        reserve::<(KeyId, StrId)>(reader, 1);
                    }
                    result.glob_modules.insert(module);
                    if !glob_cache.contains_key(&module) {
                        let routes = reader.globs(module.0, module.1)?;
                        reserve::<((KeyId, StrId), Option<Vec<(KeyId, StrId)>>)>(reader, 1);
                        if let Some(values) = &routes {
                            reserve_vector::<(KeyId, StrId)>(reader, values.len());
                        }
                        glob_cache.insert(module, routes);
                    }
                    let Some(routes) = &glob_cache[&module] else {
                        if !result.unavailable.contains(&request.at) {
                            reserve::<GroupKey>(reader, 1);
                        }
                        result.unavailable.insert(request.at);
                        continue;
                    };
                    for &(unit, module) in routes {
                        let successor = SurfaceRequest {
                            at: GroupKey {
                                unit,
                                module,
                                name: request.at.name,
                            },
                            ..request
                        };
                        if !result.requests.contains(&successor) {
                            reserve::<SurfaceRequest>(reader, 2);
                            result.requests.insert(successor);
                            next.insert(successor);
                        }
                    }
                }
            }
        }
        frontier = next;
    }
    Ok(result)
}

/// Local public routes supplied by the route/publication stage. The alias set
/// has already applied the local export-shadow and container tests.
#[derive(Default)]
pub(in crate::analyzer::store) struct LocalSurfaceRoutes {
    /// Explicitly supplied module/enum declaration sites; None means the
    /// source metadata has not been loaded and local bindings cannot close.
    pub module_sites: Option<HashSet<(i64, i64)>>,
    pub aliases: HashSet<GroupKey>,
    pub globs: HashMap<(KeyId, StrId), Vec<(KeyId, StrId)>>,
}

/// Reads surface inputs through the settled solver and its certified foreign
/// capture bridge.
pub(in crate::analyzer::store) struct SolverSurfaceRead<'a, 'b> {
    pub solver: &'a mut super::stage1::Solver<'b>,
    pub budget: &'a mut ArenaBudget,
    pub local: &'a LocalSurfaceRoutes,
    indexes: &'a SurfaceReadIndexes,
    pub containers: &'a HashSet<(KeyId, StrId)>,
}

#[derive(Default)]
struct SurfaceReadIndexes {
    aliases: HashMap<(KeyId, StrId), Vec<StrId>>,
    container_aliases: HashSet<GroupKey>,
    open_modules: HashSet<StrId>,
}

impl SurfaceReadIndexes {
    fn new(
        solver: &super::stage1::Solver<'_>,
        local: &LocalSurfaceRoutes,
        named: &BTreeSet<super::routes_and_imports::NamedClosure>,
        containers: &HashSet<(KeyId, StrId)>,
        budget: &mut ArenaBudget,
    ) -> Self {
        budget.ensure(
            local
                .aliases
                .len()
                .saturating_add(named.len())
                .saturating_add(solver.state.gaps.len())
                .saturating_mul(128),
        );
        let mut indexes = Self::default();
        for alias in &local.aliases {
            indexes
                .aliases
                .entry((alias.unit, alias.module))
                .or_default()
                .push(alias.name);
        }
        for route in named {
            if containers.contains(&(route.target_unit, route.target_module)) {
                indexes.container_aliases.insert(route.from);
            }
        }
        for gap in &solver.state.gaps {
            if gap.gap_kind == Some(solver.known.open_export_inventory)
                && let Some(module) = gap.subject
            {
                indexes.open_modules.insert(module);
            }
        }
        indexes
    }
}

impl SolverSurfaceRead<'_, '_> {
    fn completed(
        witnesses: &[crate::analyzer::store::rust_crates::derivation::foreign_capture::Witness],
        key: &crate::analyzer::store::rust_crates::derivation::foreign_capture::LookupKey,
    ) -> bool {
        witnesses
            .iter()
            .flat_map(|w| &w.captures)
            .any(|capture| &capture.key == key)
    }

    fn key(
        &self,
        at: GroupKey,
        namespace: StrId,
    ) -> crate::analyzer::store::rust_crates::derivation::foreign_capture::LookupKey {
        self.solver.name_key(at.unit, at.module, namespace, at.name)
    }

    fn reserve_alias_keys(
        &mut self,
        primary: &[crate::analyzer::store::rust_crates::derivation::foreign_capture::Witness],
    ) {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::LookupKey;
        // The secondary closure, its retained keys and transient lookup sets
        // each own keys and copies of the two projected strings.
        let bytes = super::stage1::Solver::rows(primary).fold(0usize, |bytes, (_, row)| {
            let strings = row
                .execution
                .iter()
                .filter_map(|value| value.as_str())
                .map(str::len)
                .fold(0usize, usize::saturating_add);
            bytes
                .saturating_add((std::mem::size_of::<LookupKey>() + 64 + strings).saturating_mul(5))
        });
        self.budget.ensure(bytes);
    }
}

impl SurfaceRead for SolverSurfaceRead<'_, '_> {
    fn charge_bytes(&mut self, bytes: usize) {
        self.budget.ensure(bytes);
    }

    fn temporary_budget(&self) -> Option<ArenaBudget> {
        Some(self.budget.temporary())
    }

    fn selected(&mut self, at: GroupKey, namespace: StrId) -> Result<Option<Vec<StrId>>> {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::Reader;
        if Some(at.unit) == self.solver.identity() {
            let lower = export_start(at.unit, at.module, namespace, at.name);
            let matching = |row: &&ExportRow| {
                (row.crate_key, row.module_path, row.namespace, row.name)
                    == (at.unit, at.module, namespace, at.name)
            };
            let count = self
                .solver
                .state
                .exports
                .range(lower..)
                .take_while(matching)
                .filter(|row| row.visibility == Some(self.solver.known.public))
                .count();
            reserve_vector::<StrId>(self, count);
            return Ok(Some(
                self.solver
                    .state
                    .exports
                    .range(lower..)
                    .take_while(matching)
                    .filter(|row| row.visibility == Some(self.solver.known.public))
                    .map(|row| {
                        row.origin
                            .ok_or_else(|| StoreError::corrupt("surface lookup has no origin"))
                    })
                    .collect::<Result<Vec<_>>>()?,
            ));
        }
        let key = self.key(at, namespace);
        let captured = self
            .solver
            .capture(Reader::SurfaceLookup, vec![key.clone()])?;
        if !Self::completed(&captured, &key) {
            return Ok(None);
        }
        reserve_vector::<StrId>(self, super::stage1::Solver::rows(&captured).count());
        let mut origins = Vec::new();
        for (key, row) in super::stage1::Solver::rows(&captured) {
            let origin = self
                .solver
                .row_text(Reader::SurfaceLookup, key, row, "origin")
                .ok_or_else(|| StoreError::corrupt("surface lookup has no origin"))?;
            origins.push(self.solver.intern(&origin));
        }
        Ok(Some(origins))
    }

    fn alias(&mut self, at: GroupKey) -> Result<Option<bool>> {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            self, LookupKey, Reader,
        };
        if Some(at.unit) == self.solver.identity() {
            return Ok(Some(self.local.aliases.contains(&at)));
        }
        let reader = Reader::SurfaceLookupAliases;
        let key = self.key(at, self.solver.known.type_);
        let primary = self.solver.capture(reader, vec![key.clone()])?;
        if !Self::completed(&primary, &key) {
            return Ok(None);
        }
        self.reserve_alias_keys(&primary);
        let secondary_keys = foreign_capture::secondary_keys(reader, &primary);
        let secondary = self.solver.capture(reader, secondary_keys.clone())?;
        if secondary_keys
            .iter()
            .any(|key| !Self::completed(&secondary, key))
        {
            return Ok(None);
        }
        let present: HashSet<_> = secondary
            .iter()
            .flat_map(|w| &w.captures)
            .filter(|capture| !capture.rows.is_empty())
            .map(|capture| capture.key.clone())
            .collect();
        for (lookup, row) in super::stage1::Solver::rows(&primary) {
            let module = self
                .solver
                .row_text(reader, lookup, row, "module_path")
                .ok_or_else(|| StoreError::corrupt("surface alias has no module"))?;
            let name = self
                .solver
                .row_text(reader, lookup, row, "bound_name")
                .ok_or_else(|| StoreError::corrupt("surface alias has no name"))?;
            let target = self
                .solver
                .row_text(reader, lookup, row, "target_name")
                .ok_or_else(|| StoreError::corrupt("surface alias has no target"))?;
            let presence = LookupKey::ExportPresence {
                unit_key: *self.solver.arena.key(at.unit),
                module_path: module,
                name,
            };
            if present.contains(&presence) {
                continue;
            }
            if target == "self" || self.indexes.container_aliases.contains(&at) {
                return Ok(Some(true));
            }
        }
        Ok(Some(false))
    }

    fn globs(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<(KeyId, StrId)>>> {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::Reader;
        if Some(unit) == self.solver.identity() {
            let count = self.local.globs.get(&(unit, module)).map_or(0, Vec::len);
            reserve_vector::<(KeyId, StrId)>(self, count);
            return Ok(Some(
                self.local
                    .globs
                    .get(&(unit, module))
                    .cloned()
                    .unwrap_or_default(),
            ));
        }
        let key = self.solver.module_key(unit, module);
        let captured = self
            .solver
            .capture(Reader::SurfaceGlobs, vec![key.clone()])?;
        if !Self::completed(&captured, &key) {
            return Ok(None);
        }
        reserve_vector::<(KeyId, StrId)>(self, super::stage1::Solver::rows(&captured).count());
        let mut targets = Vec::new();
        for (key, row) in super::stage1::Solver::rows(&captured) {
            let unit = self
                .solver
                .row_key(Reader::SurfaceGlobs, key, row, "target_crate_key")
                .ok_or_else(|| StoreError::corrupt("surface glob has no target unit"))?;
            let module = self
                .solver
                .row_text(Reader::SurfaceGlobs, key, row, "target_module_path")
                .ok_or_else(|| StoreError::corrupt("surface glob has no target module"))?;
            targets.push((unit, self.solver.intern(&module)));
        }
        Ok(Some(targets))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct ModuleBinding {
    pub namespace: StrId,
    pub name: StrId,
    pub origin: StrId,
    pub module_expected: bool,
}

/// Read the three module-level surface inputs. `None` is an unadmitted or
/// otherwise unavailable read; an empty vector or false is a completed proof.
pub(in crate::analyzer::store) trait SurfaceModuleRead:
    SurfaceRead
{
    fn bindings(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<ModuleBinding>>>;
    fn aliases(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<StrId>>>;
    fn inventory_open(&mut self, unit: KeyId, module: StrId) -> Result<Option<bool>>;
}

impl SurfaceModuleRead for SolverSurfaceRead<'_, '_> {
    fn bindings(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<ModuleBinding>>> {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::Reader;
        if Some(unit) == self.solver.identity() {
            let Some(sites) = &self.local.module_sites else {
                return Ok(None);
            };
            let lower = export_start(unit, module, 0, 0);
            let matching = |row: &&ExportRow| (row.crate_key, row.module_path) == (unit, module);
            let count = self
                .solver
                .state
                .exports
                .range(lower..)
                .take_while(matching)
                .filter(|row| row.visibility == Some(self.solver.known.public))
                .count();
            self.budget.ensure(
                count
                    .saturating_mul(std::mem::size_of::<ModuleBinding>())
                    .saturating_mul(2),
            );
            let mut output = Vec::new();
            for row in self
                .solver
                .state
                .exports
                .range(lower..)
                .take_while(matching)
                .filter(|row| row.visibility == Some(self.solver.known.public))
            {
                let origin = row
                    .origin
                    .ok_or_else(|| StoreError::corrupt("surface binding has no origin"))?;
                let module_expected = row.namespace == self.solver.known.type_
                    && row
                        .declaration_blob_id
                        .zip(row.declaration_site)
                        .is_some_and(|site| sites.contains(&site));
                output.push(ModuleBinding {
                    namespace: row.namespace,
                    name: row.name,
                    origin,
                    module_expected,
                });
            }
            return Ok(Some(output));
        }
        let key = self.solver.module_key(unit, module);
        let captured = self
            .solver
            .capture(Reader::SurfaceBindings, vec![key.clone()])?;
        if !Self::completed(&captured, &key) {
            return Ok(None);
        }
        reserve_vector::<ModuleBinding>(self, super::stage1::Solver::rows(&captured).count());
        let mut output = Vec::new();
        for (key, row) in super::stage1::Solver::rows(&captured) {
            let namespace = self
                .solver
                .row_text(Reader::SurfaceBindings, key, row, "namespace")
                .ok_or_else(|| StoreError::corrupt("surface binding has no namespace"))?;
            let name = self
                .solver
                .row_text(Reader::SurfaceBindings, key, row, "name")
                .ok_or_else(|| StoreError::corrupt("surface binding has no name"))?;
            let origin = self
                .solver
                .row_text(Reader::SurfaceBindings, key, row, "origin")
                .ok_or_else(|| StoreError::corrupt("surface binding has no origin"))?;
            let container = self
                .solver
                .row_int(Reader::SurfaceBindings, key, row, "is_container")
                .ok_or_else(|| StoreError::corrupt("surface binding has no container flag"))?;
            if !matches!(container, 0 | 1) {
                return Err(StoreError::corrupt(
                    "surface binding has invalid container flag",
                ));
            }
            output.push(ModuleBinding {
                namespace: self.solver.intern(&namespace),
                name: self.solver.intern(&name),
                origin: self.solver.intern(&origin),
                module_expected: container == 1,
            });
        }
        Ok(Some(output))
    }

    fn aliases(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<StrId>>> {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            self, LookupKey, Reader,
        };
        if Some(unit) == self.solver.identity() {
            let count = self
                .indexes
                .aliases
                .get(&(unit, module))
                .map_or(0, Vec::len);
            reserve_vector::<StrId>(self, count);
            return Ok(Some(
                self.indexes
                    .aliases
                    .get(&(unit, module))
                    .cloned()
                    .unwrap_or_default(),
            ));
        }
        let reader = Reader::SurfaceAliases;
        let key = self.solver.module_key(unit, module);
        let primary = self.solver.capture(reader, vec![key.clone()])?;
        if !Self::completed(&primary, &key) {
            return Ok(None);
        }
        self.reserve_alias_keys(&primary);
        let secondary_keys = foreign_capture::secondary_keys(reader, &primary);
        let secondary = self.solver.capture(reader, secondary_keys.clone())?;
        if secondary_keys
            .iter()
            .any(|key| !Self::completed(&secondary, key))
        {
            return Ok(None);
        }
        let present: HashSet<_> = secondary
            .iter()
            .flat_map(|w| &w.captures)
            .filter(|capture| !capture.rows.is_empty())
            .map(|capture| capture.key.clone())
            .collect();
        let mut output = HashSet::new();
        for (lookup, row) in super::stage1::Solver::rows(&primary) {
            let path = self
                .solver
                .row_text(reader, lookup, row, "module_path")
                .ok_or_else(|| StoreError::corrupt("surface alias has no module"))?;
            let name = self
                .solver
                .row_text(reader, lookup, row, "bound_name")
                .ok_or_else(|| StoreError::corrupt("surface alias has no name"))?;
            let target = self
                .solver
                .row_text(reader, lookup, row, "target_name")
                .ok_or_else(|| StoreError::corrupt("surface alias has no target"))?;
            let presence = LookupKey::ExportPresence {
                unit_key: *self.solver.arena.key(unit),
                module_path: path.clone(),
                name: name.clone(),
            };
            if present.contains(&presence) {
                continue;
            }
            let source = GroupKey {
                unit,
                module: self.solver.intern(&path),
                name: self.solver.intern(&name),
            };
            if target == "self" || self.indexes.container_aliases.contains(&source) {
                output.insert(source.name);
            }
        }
        reserve_vector::<StrId>(self, output.len());
        Ok(Some(output.into_iter().collect()))
    }

    fn inventory_open(&mut self, unit: KeyId, module: StrId) -> Result<Option<bool>> {
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::Reader;
        if Some(unit) == self.solver.identity() {
            return Ok(Some(self.indexes.open_modules.contains(&module)));
        }
        let key = self.solver.module_key(unit, module);
        let captured = self
            .solver
            .capture(Reader::SurfaceInventories, vec![key.clone()])?;
        if !Self::completed(&captured, &key) {
            return Ok(None);
        }
        Ok(Some(
            super::stage1::Solver::rows(&captured).next().is_some(),
        ))
    }
}

impl super::stage1::Solver<'_> {
    /// Derive the own-crate alias and public-glob inputs used by the surface
    /// reader from the settled exact targets and import routes.
    pub(in crate::analyzer::store) fn local_surface_routes(
        &self,
        products: &super::routes_and_imports::RouteProducts,
        budget: &mut ArenaBudget,
    ) -> Result<LocalSurfaceRoutes> {
        use super::routes_and_imports::RouteKind;
        use super::state::{EndpointKey, ImportKey, NodeId, TargetKey};
        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust surface has no crate identity"))?;
        // Bound every lookup collection before constructing it. The exact
        // target projection and module-import helper are temporary too.
        let extra_count = [
            "main.source_native_declaration_bridges",
            "main.source_rust_declaration_properties",
            "cr_module_imports",
        ]
        .into_iter()
        .map(|name| self.extra_rows(name).map_or(0, |(_, rows)| rows.count()))
        .fold(0usize, usize::saturating_add);
        let entry = |size: usize| size.saturating_add(64);
        let charge =
            self.arena
                .containers
                .len()
                .saturating_mul(entry(std::mem::size_of::<(KeyId, StrId)>()))
                .saturating_add(
                    self.arena
                        .speculative_foreign
                        .len()
                        .saturating_mul(entry(64)),
                )
                .saturating_add(
                    products
                        .named_closure()
                        .len()
                        .saturating_mul(entry(std::mem::size_of::<GroupKey>())),
                )
                .saturating_add(
                    self.state
                        .exports
                        .len()
                        .saturating_mul(entry(std::mem::size_of::<GroupKey>())),
                )
                .saturating_add(self.state.certain.len().saturating_mul(
                    entry(std::mem::size_of::<(NodeId, EndpointKey)>())
                        + entry(std::mem::size_of::<GroupKey>()),
                ))
                .saturating_add(
                    self.arena
                        .source_imports
                        .len()
                        .saturating_mul(entry(std::mem::size_of::<ImportKey>())),
                )
                .saturating_add(products.routes().len().saturating_mul(
                    entry(std::mem::size_of::<((KeyId, StrId), (KeyId, StrId))>()) * 2,
                ))
                .saturating_add(
                    extra_count.saturating_mul(entry(std::mem::size_of::<(i64, i64)>()) * 2),
                );
        budget.ensure(charge);
        let remaining: HashSet<_> = self.foreign.speculative_units().into_iter().collect();
        let containers: HashSet<_> = self
            .arena
            .containers
            .iter()
            .filter(|row| !remaining.contains(self.arena.key(row.crate_key)))
            .map(|row| (row.crate_key, row.container_path))
            .collect();
        let names_with_containers: HashSet<_> = products
            .named_closure()
            .iter()
            .filter(|route| containers.contains(&(route.target_unit, route.target_module)))
            .map(|route| route.from)
            .collect();
        // Alias shadowing asks whether any type export exists, not only a
        // public one, so private exact exports also suppress this fallback.
        let existing_types: HashSet<_> = self
            .state
            .exports
            .iter()
            .filter(|row| row.crate_key == identity && row.namespace == self.known.type_)
            .map(|row| GroupKey {
                unit: row.crate_key,
                module: row.module_path,
                name: row.name,
            })
            .collect();
        let mut aliases = HashSet::new();
        for (node_id, endpoint) in self.exact_targets() {
            let node = *self.state.node(node_id);
            let owner = *self.state.owner(node.owner);
            if owner.crate_key != identity || owner.blob_id != 0 || owner.binder_scope != 0 {
                continue;
            }
            let target = TargetKey {
                owner: node.owner,
                namespace: node.namespace,
                name: node.name,
                target_crate_key: endpoint.target_crate_key,
                target_module_path: endpoint.target_module_path,
                target_name: endpoint.target_name,
            };
            let Some(value) = self.state.targets.get(&target) else {
                continue;
            };
            if value.visibility != self.known.public
                || !(value.origin == self.known.reexport
                    || (value.origin == self.known.glob_reexport
                        && endpoint.target_name == self.known.self_))
            {
                continue;
            }
            let alias = GroupKey {
                unit: identity,
                module: owner.module_path,
                name: node.name,
            };
            if !existing_types.contains(&alias)
                && (endpoint.target_name == self.known.self_
                    || names_with_containers.contains(&alias))
            {
                aliases.insert(alias);
            }
        }
        let module_imports = self.module_import_keys();
        let mut imports = HashSet::new();
        for source in &self.arena.source_imports {
            if !source.is_glob || self.normalize_visibility(source.visibility) != self.known.public
            {
                continue;
            }
            let key = ImportKey {
                blob_id: self.arena.blob_store_id(source.blob_id),
                import_ordinal: source.import_ordinal,
                module_path: source.module_path,
            };
            if module_imports.contains(&key) {
                imports.insert((key.blob_id, key.import_ordinal, key.module_path));
            }
        }
        let mut globs: HashMap<(KeyId, StrId), HashSet<(KeyId, StrId)>> = HashMap::new();
        for route in products.routes() {
            if route.kind != RouteKind::Import {
                continue;
            }
            let key = ImportKey {
                blob_id: route.blob,
                import_ordinal: route.source,
                module_path: route.module,
            };
            if imports.contains(&(key.blob_id, key.import_ordinal, key.module_path)) {
                globs
                    .entry((identity, route.module))
                    .or_default()
                    .insert((route.target_unit, route.target_module));
            }
        }
        // The snapshot keeps these two relations separate so that a missing
        // source relation never certifies an empty module-declaration set.
        let module_sites = match (
            self.extra_rows("main.source_native_declaration_bridges"),
            self.extra_rows("main.source_rust_declaration_properties"),
        ) {
            (Some((bridge_columns, bridges)), Some((property_columns, properties))) => {
                let mut containers = HashSet::new();
                for row in properties {
                    let blob =
                        self.cell_int(property_columns, row, "blob_id")
                            .ok_or_else(|| {
                                StoreError::corrupt("surface declaration property has no blob")
                            })?;
                    let declaration = self
                        .cell_int(property_columns, row, "declaration_id")
                        .ok_or_else(|| {
                            StoreError::corrupt("surface declaration property has no declaration")
                        })?;
                    if self
                        .cell_int(property_columns, row, "declaration_kind")
                        .is_some_and(|kind| matches!(kind, 1 | 4 | 5))
                    {
                        containers.insert((blob, declaration));
                    }
                }
                let mut sites = HashSet::new();
                for row in bridges {
                    let blob = self
                        .cell_int(bridge_columns, row, "blob_id")
                        .ok_or_else(|| {
                            StoreError::corrupt("surface declaration bridge has no blob")
                        })?;
                    let declaration = self
                        .cell_int(bridge_columns, row, "declaration_id")
                        .ok_or_else(|| {
                            StoreError::corrupt("surface declaration bridge has no declaration")
                        })?;
                    let site = self
                        .cell_int(bridge_columns, row, "source_site")
                        .ok_or_else(|| {
                            StoreError::corrupt("surface declaration bridge has no site")
                        })?;
                    if containers.contains(&(blob, declaration)) {
                        sites.insert((blob, site));
                    }
                }
                Some(sites)
            }
            _ => None,
        };
        Ok(LocalSurfaceRoutes {
            module_sites,
            aliases,
            globs: globs
                .into_iter()
                .map(|(key, values)| (key, values.into_iter().collect()))
                .collect(),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) enum SurfaceFactKind {
    Node,
    Binding,
    Edge,
    Terminal,
    Ambiguous,
    Unavailable,
    InventoryUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::analyzer::store) struct SurfaceFact {
    pub kind: SurfaceFactKind,
    pub unit: KeyId,
    pub module: StrId,
    pub namespace: Option<StrId>,
    pub name: Option<StrId>,
    pub target: Option<(KeyId, StrId)>,
}

/// Structure the surface walk needs beyond the module and name captures.
pub(in crate::analyzer::store) trait SurfaceGraphRead:
    SurfaceModuleRead
{
    fn child_module(&mut self, module: StrId, name: StrId) -> StrId;
    fn has_container(&self, unit: KeyId, module: StrId) -> bool;
}

impl SurfaceGraphRead for SolverSurfaceRead<'_, '_> {
    fn child_module(&mut self, module: StrId, name: StrId) -> StrId {
        let path = format!(
            "{}::{}",
            self.solver.arena.string(module),
            self.solver.arena.string(name)
        );
        self.solver.intern(&path)
    }
    fn has_container(&self, unit: KeyId, module: StrId) -> bool {
        self.containers.contains(&(unit, module))
    }
}

#[derive(Default)]
pub(in crate::analyzer::store) struct SurfaceGraph {
    // Publication, gap rendering and witness construction revisit these sets.
    pub facts: BTreeSet<SurfaceFact>,
    pub lookup_keys: BTreeSet<(GroupKey, StrId)>,
    pub alias_keys: BTreeSet<GroupKey>,
    pub glob_modules: BTreeSet<(KeyId, StrId)>,
    /// An outer frontier must admit these units and retry before publication.
    pub unavailable_units: BTreeSet<KeyId>,
    /// The graph retains its charge even when moved out of the products.
    _budget: Option<ArenaBudget>,
}

/// Settled public surface.
pub(in crate::analyzer::store) struct SurfaceProducts {
    graph: SurfaceGraph,
}

impl SurfaceProducts {
    pub(in crate::analyzer::store) fn graph(&self) -> &SurfaceGraph {
        &self.graph
    }
}

impl super::stage1::Solver<'_> {
    /// Run the surface fixed point against the settled solver and its captures.
    pub(in crate::analyzer::store) fn derive_public_surface(
        &mut self,
        products: &super::routes_and_imports::RouteProducts,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SurfaceProducts> {
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust surface solver has no crate identity"))?;
        let root = self.known.crate_;
        let kinds = SurfaceKinds {
            type_namespace: self.known.type_,
            self_name: self.known.self_,
            declaration: self.known.declaration,
            reexport: self.known.reexport,
            glob_reexport: self.known.glob_reexport,
        };
        let cancellation = self.foreign.cancellation();
        let mut budget = ArenaBudget::new(owner);
        let local = self.local_surface_routes(products, &mut budget)?;
        budget.ensure(
            self.arena
                .speculative_foreign
                .len()
                .saturating_mul(128)
                .saturating_add(
                    self.arena
                        .containers
                        .len()
                        .saturating_mul(std::mem::size_of::<(KeyId, StrId)>() + 64),
                )
                .saturating_add(
                    products
                        .named_steps()
                        .len()
                        .saturating_mul(std::mem::size_of::<NamedStep>() * 2),
                ),
        );
        let speculative: HashSet<_> = self.foreign.speculative_units().into_iter().collect();
        let containers = self
            .arena
            .containers
            .iter()
            .filter(|row| !speculative.contains(self.arena.key(row.crate_key)))
            .map(|row| (row.crate_key, row.container_path))
            .collect();
        let named = products
            .named_steps()
            .iter()
            .map(|row| row.step)
            .collect::<Vec<_>>();
        let mut index_budget = budget.temporary();
        let indexes = SurfaceReadIndexes::new(
            self,
            &local,
            products.named_closure(),
            &containers,
            &mut index_budget,
        );
        let mut reader = SolverSurfaceRead {
            solver: self,
            budget: &mut budget,
            local: &local,
            indexes: &indexes,
            containers: &containers,
        };
        let mut graph = derive_surface(
            (identity, root),
            &named,
            products.named_closure(),
            kinds,
            &mut reader,
            &cancellation,
        )?;
        graph._budget = Some(budget);
        let products = SurfaceProducts { graph };
        Ok(products)
    }
}

/// Expand the public module surface. Candidate edges are retained even when
/// ambiguous; [`proven_reachability`] filters them only for membership proofs.
pub(in crate::analyzer::store) fn derive_surface(
    root: (KeyId, StrId),
    named_steps: &[NamedStep],
    named_closure: &BTreeSet<super::routes_and_imports::NamedClosure>,
    kinds: SurfaceKinds,
    reader: &mut impl SurfaceGraphRead,
    cancellation: &CancellationToken,
) -> Result<SurfaceGraph> {
    super::check_cancellation(cancellation, "Rust public surface cancelled")?;
    let mut result = SurfaceGraph::default();
    let mut named_budget = reader.temporary_budget();
    let named_steps_index = named_step_index(named_steps, kinds, reader, &mut named_budget);
    reserve::<(KeyId, StrId)>(reader, 2);
    // Ordered pending keys give every outer round a stable capture order.
    let mut pending = BTreeSet::from([root]);
    let mut seen = HashSet::from([root]);
    let closure_bytes = named_closure
        .len()
        .saturating_mul(std::mem::size_of::<(GroupKey, (KeyId, StrId))>() + 64);
    if let Some(budget) = &mut named_budget {
        budget.ensure(closure_bytes);
    } else {
        reader.charge_bytes(closure_bytes);
    }
    let mut named_index: HashMap<GroupKey, Vec<(KeyId, StrId)>> = HashMap::new();
    for row in named_closure {
        named_index
            .entry(row.from)
            .or_default()
            .push((row.target_unit, row.target_module));
    }
    while let Some((unit, module)) = pending.pop_first() {
        super::check_cancellation(cancellation, "Rust public surface cancelled")?;
        let Some(bindings) = reader.bindings(unit, module)? else {
            reserve::<KeyId>(reader, 1);
            result.unavailable_units.insert(unit);
            continue;
        };
        let Some(aliases) = reader.aliases(unit, module)? else {
            reserve::<KeyId>(reader, 1);
            result.unavailable_units.insert(unit);
            continue;
        };
        let Some(inventory_open) = reader.inventory_open(unit, module)? else {
            reserve::<KeyId>(reader, 1);
            result.unavailable_units.insert(unit);
            continue;
        };
        reserve::<SurfaceFact>(reader, 1 + usize::from(inventory_open));
        result.facts.insert(SurfaceFact {
            kind: SurfaceFactKind::Node,
            unit,
            module,
            namespace: None,
            name: None,
            target: None,
        });
        if inventory_open {
            result.facts.insert(SurfaceFact {
                kind: SurfaceFactKind::InventoryUnavailable,
                unit,
                module,
                namespace: None,
                name: None,
                target: None,
            });
        }
        reserve::<((StrId, StrId), ModuleBinding)>(
            reader,
            bindings.len().saturating_add(aliases.len()),
        );
        // The selected names are traversed repeatedly in the same stable order.
        let mut selected: BTreeMap<(StrId, StrId), ModuleBinding> = BTreeMap::new();
        for binding in bindings {
            let rank = origin_rank(binding.origin, kinds)?;
            if let Some(existing) = selected.get_mut(&(binding.namespace, binding.name)) {
                existing.module_expected |= binding.module_expected;
                if rank < origin_rank(existing.origin, kinds)? {
                    existing.origin = binding.origin;
                }
            } else {
                selected.insert((binding.namespace, binding.name), binding);
            }
        }
        for name in aliases {
            selected
                .entry((kinds.type_namespace, name))
                .or_insert(ModuleBinding {
                    namespace: kinds.type_namespace,
                    name,
                    origin: kinds.reexport,
                    module_expected: true,
                });
        }
        reserve_vector::<SurfaceRequest>(reader, selected.len());
        let seeds = selected
            .values()
            .map(|binding| SurfaceRequest {
                owner: GroupKey {
                    unit,
                    module,
                    name: binding.name,
                },
                namespace: binding.namespace,
                at: GroupKey {
                    unit,
                    module,
                    name: binding.name,
                },
            })
            .collect::<Vec<_>>();
        let closure =
            close_requests_indexed(seeds, &named_steps_index, kinds, reader, cancellation)?;
        reserve::<(GroupKey, StrId)>(reader, closure.lookup_keys.len());
        reserve::<GroupKey>(reader, closure.alias_keys.len());
        reserve::<(KeyId, StrId)>(reader, closure.glob_modules.len());
        reserve::<KeyId>(reader, closure.unavailable.len());
        result.lookup_keys.extend(closure.lookup_keys);
        result.alias_keys.extend(closure.alias_keys);
        result.glob_modules.extend(closure.glob_modules);
        result
            .unavailable_units
            .extend(closure.unavailable.iter().map(|key| key.unit));
        // Edges and terminals are each reused for facts, counts and filtering.
        let mut edges = BTreeSet::<(StrId, KeyId, StrId)>::new();
        let mut terminals = BTreeSet::<(StrId, StrId, KeyId, StrId, bool)>::new();
        for (request, origin) in closure.lookups {
            if origin == kinds.declaration {
                let path = reader.child_module(request.at.module, request.at.name);
                reserve::<(StrId, StrId, KeyId, StrId, bool)>(reader, 1);
                terminals.insert((
                    request.namespace,
                    request.owner.name,
                    request.at.unit,
                    path,
                    false,
                ));
                if request.namespace == kinds.type_namespace
                    && reader.has_container(request.at.unit, path)
                {
                    reserve::<(StrId, KeyId, StrId)>(reader, 1);
                    edges.insert((request.owner.name, request.at.unit, path));
                }
            } else if origin == kinds.reexport
                && let Some(targets) = named_index.get(&request.at)
            {
                for &(target_unit, target_module) in targets {
                    reserve::<(StrId, StrId, KeyId, StrId, bool)>(reader, 1);
                    terminals.insert((
                        request.namespace,
                        request.owner.name,
                        target_unit,
                        target_module,
                        true,
                    ));
                    if request.namespace == kinds.type_namespace
                        && reader.has_container(target_unit, target_module)
                    {
                        reserve::<(StrId, KeyId, StrId)>(reader, 1);
                        edges.insert((request.owner.name, target_unit, target_module));
                    }
                }
            }
        }
        reserve::<(StrId, StrId)>(reader, terminals.len());
        let direct: HashSet<_> = terminals
            .iter()
            .filter(|row| !row.4)
            .map(|row| (row.0, row.1))
            .collect();
        terminals.retain(|&(namespace, name, target_unit, target_module, named)| {
            !(named && direct.contains(&(namespace, name)))
                && !(namespace == kinds.type_namespace
                    && edges.contains(&(name, target_unit, target_module)))
        });
        reserve::<SurfaceFact>(
            reader,
            terminals
                .len()
                .saturating_add(edges.len())
                .saturating_add(selected.len().saturating_mul(3)),
        );
        for &(namespace, name, target_unit, target_module, _) in &terminals {
            result.facts.insert(SurfaceFact {
                kind: SurfaceFactKind::Terminal,
                unit,
                module,
                namespace: Some(namespace),
                name: Some(name),
                target: Some((target_unit, target_module)),
            });
        }
        for &(name, target_unit, target_module) in &edges {
            result.facts.insert(SurfaceFact {
                kind: SurfaceFactKind::Edge,
                unit,
                module,
                namespace: Some(kinds.type_namespace),
                name: Some(name),
                target: Some((target_unit, target_module)),
            });
            if !seen.contains(&(target_unit, target_module)) {
                reserve::<(KeyId, StrId)>(reader, 2);
                seen.insert((target_unit, target_module));
                pending.insert((target_unit, target_module));
            }
        }
        reserve::<(StrId, usize)>(reader, edges.len());
        let mut edge_counts = HashMap::<StrId, usize>::new();
        for &(name, _, _) in &edges {
            *edge_counts.entry(name).or_default() += 1;
        }
        reserve::<(StrId, StrId)>(reader, terminals.len());
        let terminal_names: HashSet<_> = terminals.iter().map(|row| (row.0, row.1)).collect();
        for binding in selected.values() {
            let namespace = Some(binding.namespace);
            let name = Some(binding.name);
            result.facts.insert(SurfaceFact {
                kind: SurfaceFactKind::Binding,
                unit,
                module,
                namespace,
                name,
                target: None,
            });
            let candidates = edge_counts.get(&binding.name).copied().unwrap_or(0);
            if binding.namespace == kinds.type_namespace
                && candidates > 0
                && (candidates > 1 || terminal_names.contains(&(binding.namespace, binding.name)))
            {
                result.facts.insert(SurfaceFact {
                    kind: SurfaceFactKind::Ambiguous,
                    unit,
                    module,
                    namespace,
                    name,
                    target: None,
                });
            }
            if binding.module_expected && candidates == 0 {
                result.facts.insert(SurfaceFact {
                    kind: SurfaceFactKind::Unavailable,
                    unit,
                    module,
                    namespace,
                    name,
                    target: None,
                });
            }
        }
    }
    Ok(result)
}

/// The ordered reachable modules own their charge until publication.
pub(in crate::analyzer::store) struct SurfaceReachability {
    modules: BTreeSet<(KeyId, StrId)>,
    _budget: ArenaBudget,
}

impl SurfaceReachability {
    pub(in crate::analyzer::store) fn modules(&self) -> &BTreeSet<(KeyId, StrId)> {
        &self.modules
    }
}

/// Traverse only non-ambiguous module edges for public reachability.
pub(in crate::analyzer::store) fn proven_reachability(
    graph: &SurfaceGraph,
    root: (KeyId, StrId),
    owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    cancellation: &CancellationToken,
) -> Result<SurfaceReachability> {
    super::check_cancellation(cancellation, "Rust public reachability cancelled")?;
    if !graph.unavailable_units.is_empty() {
        return Err(StoreError::corrupt(
            "DemandsChanged: Rust surface has unavailable units",
        ));
    }
    let mut budget = ArenaBudget::new(owner);
    let facts = graph.facts.len();
    let key = std::mem::size_of::<(KeyId, StrId)>();
    let uncertain_entry = std::mem::size_of::<(KeyId, StrId, Option<StrId>, Option<StrId>)>() + 64;
    let edge_entry = key + std::mem::size_of::<Vec<(KeyId, StrId)>>() + 64 + 4 * key;
    let reach_entry = 2 * (key + 64);
    budget.ensure(
        facts
            .saturating_mul(uncertain_entry + edge_entry + reach_entry)
            .saturating_add(reach_entry),
    );
    let uncertain: HashSet<_> = graph
        .facts
        .iter()
        .filter(|fact| {
            matches!(
                fact.kind,
                SurfaceFactKind::Ambiguous | SurfaceFactKind::Unavailable
            )
        })
        .map(|fact| (fact.unit, fact.module, fact.namespace, fact.name))
        .collect();
    let mut edges: HashMap<(KeyId, StrId), Vec<(KeyId, StrId)>> = HashMap::new();
    for fact in &graph.facts {
        if fact.kind == SurfaceFactKind::Edge
            && !uncertain.contains(&(fact.unit, fact.module, fact.namespace, fact.name))
            && let Some(target) = fact.target
        {
            edges
                .entry((fact.unit, fact.module))
                .or_default()
                .push(target);
        }
    }
    // Reachable modules are revisited in order by summary projections.
    let mut reached = BTreeSet::from([root]);
    let mut work = vec![root];
    while let Some(node) = work.pop() {
        super::check_cancellation(cancellation, "Rust public reachability cancelled")?;
        if let Some(next) = edges.get(&node) {
            for &target in next {
                if reached.insert(target) {
                    work.push(target);
                }
            }
        }
    }
    Ok(SurfaceReachability {
        modules: reached,
        _budget: budget,
    })
}

#[cfg(test)]
mod tests {
    use super::super::arena::SolverArena;
    use super::*;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    struct FixtureRead {
        selected: BTreeMap<(GroupKey, StrId), Vec<StrId>>,
        aliases: BTreeSet<GroupKey>,
        globs: BTreeMap<(KeyId, StrId), Vec<(KeyId, StrId)>>,
    }
    impl SurfaceRead for FixtureRead {
        fn selected(&mut self, at: GroupKey, namespace: StrId) -> Result<Option<Vec<StrId>>> {
            Ok(Some(
                self.selected
                    .get(&(at, namespace))
                    .cloned()
                    .unwrap_or_default(),
            ))
        }
        fn alias(&mut self, at: GroupKey) -> Result<Option<bool>> {
            Ok(Some(self.aliases.contains(&at)))
        }
        fn globs(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<(KeyId, StrId)>>> {
            Ok(Some(
                self.globs.get(&(unit, module)).cloned().unwrap_or_default(),
            ))
        }
    }

    #[test]
    fn surface_requests_follow_named_and_glob_winners() {
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let unit = arena.intern_key(&[9; 32]);
        let root = arena.intern_str("crate");
        let mid = arena.intern_str("crate::mid");
        let end = arena.intern_str("crate::end");
        let a = arena.intern_str("A");
        let b = arena.intern_str("B");
        let c = arena.intern_str("C");
        let missing = arena.intern_str("Missing");
        let d = arena.intern_str("D");
        let type_ = arena.intern_str("type");
        let declaration = arena.intern_str("declaration");
        let reexport = arena.intern_str("reexport");
        let glob = arena.intern_str("glob_reexport");
        let self_ = arena.intern_str("self");
        let group = |module, name| GroupKey { unit, module, name };
        let request = |name| SurfaceRequest {
            owner: group(root, name),
            namespace: type_,
            at: group(root, name),
        };
        let seeds = [request(a), request(c), request(d), request(missing)];
        let named = [
            NamedStep {
                from: group(root, a),
                to: group(mid, b),
            },
            NamedStep {
                from: group(root, c),
                to: group(end, c),
            },
        ];
        let exports = [
            (group(root, a), reexport),
            (group(mid, b), glob),
            (group(end, b), declaration),
            (group(end, c), declaration),
            (group(root, d), declaration),
            (group(root, d), glob),
        ];
        let mut selected = BTreeMap::<_, Vec<_>>::new();
        for &(key, origin) in &exports {
            selected.entry((key, type_)).or_default().push(origin);
        }
        let mut fixture = FixtureRead {
            selected,
            aliases: BTreeSet::from([group(root, c)]),
            globs: BTreeMap::from([
                ((unit, mid), vec![(unit, end), (unit, root)]),
                ((unit, root), vec![(unit, end)]),
            ]),
        };
        let result = close_requests(
            seeds,
            &named,
            SurfaceKinds {
                type_namespace: type_,
                self_name: self_,
                declaration,
                reexport,
                glob_reexport: glob,
            },
            &mut fixture,
            &CancellationToken::default(),
        )
        .unwrap();

        // A declaration wins over a glob regardless of input order.
        fixture
            .selected
            .get_mut(&(group(root, d), type_))
            .unwrap()
            .reverse();
        let reversed = close_requests(
            seeds,
            &named,
            SurfaceKinds {
                type_namespace: type_,
                self_name: self_,
                declaration,
                reexport,
                glob_reexport: glob,
            },
            &mut fixture,
            &CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(result.lookups, reversed.lookups);
        assert_eq!(result.requests, reversed.requests);
        assert_eq!(result.glob_modules, reversed.glob_modules);

        assert!(result.unavailable.is_empty());
        let lookup = |owner, at, origin| {
            (
                SurfaceRequest {
                    owner: group(root, owner),
                    namespace: type_,
                    at,
                },
                origin,
            )
        };
        assert!(
            result
                .lookups
                .contains(&lookup(a, group(root, a), reexport))
        );
        assert!(result.lookups.contains(&lookup(a, group(mid, b), glob)));
        assert!(
            result
                .lookups
                .contains(&lookup(a, group(end, b), declaration))
        );
        assert!(
            result
                .lookups
                .contains(&lookup(c, group(end, c), declaration))
        );
        assert!(
            result
                .lookups
                .contains(&lookup(d, group(root, d), declaration))
        );
        assert!(!result.lookups.contains(&lookup(d, group(root, d), glob)));
        assert!(
            result.lookup_keys.contains(&(group(root, missing), type_)),
            "an absent key remains a witness demand"
        );
        assert!(
            result.alias_keys.contains(&group(root, c)),
            "type alias lookup remains a demand"
        );
        assert!(
            !result.glob_modules.contains(&(unit, root)),
            "a declaration shadows the glob"
        );
        assert!(
            result.glob_modules.contains(&(unit, mid)),
            "selected glob module remains a demand"
        );
    }
    #[test]
    fn unavailable_surface_key_is_not_a_proven_empty_lookup() {
        struct Unavailable;
        impl SurfaceRead for Unavailable {
            fn selected(&mut self, _: GroupKey, _: StrId) -> Result<Option<Vec<StrId>>> {
                Ok(None)
            }
            fn alias(&mut self, _: GroupKey) -> Result<Option<bool>> {
                unreachable!()
            }
            fn globs(&mut self, _: KeyId, _: StrId) -> Result<Option<Vec<(KeyId, StrId)>>> {
                unreachable!()
            }
        }
        let key = GroupKey {
            unit: 1,
            module: 2,
            name: 3,
        };
        let request = SurfaceRequest {
            owner: key,
            namespace: 4,
            at: key,
        };
        let result = close_requests(
            [request],
            &[],
            SurfaceKinds {
                type_namespace: 4,
                self_name: 5,
                declaration: 8,
                reexport: 6,
                glob_reexport: 7,
            },
            &mut Unavailable,
            &CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(result.unavailable, BTreeSet::from([key]));
        assert!(result.lookup_keys.contains(&(key, 4)));
        assert!(result.lookups.is_empty());
    }
    #[test]
    fn surface_capture_tracks_empty_and_secondary_alias_reads() {
        use super::super::arena::ArenaBudget;
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::KnownStrings;
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            CapturedRow, KeyCapture, LookupKey, Reader, Witness,
        };
        use serde_json::json;
        struct Bridge;
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                vec![]
            }
            fn capture(
                &mut self,
                reader: Reader,
                keys: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || {
                        Ok(keys
                            .iter()
                            .filter_map(|key| {
                                let name = match key {
                                    LookupKey::Name { name, .. }
                                    | LookupKey::ExportPresence { name, .. } => name.as_str(),
                                    _ => "",
                                };
                                if name == "Unavailable" {
                                    return None;
                                }
                                let execution = match (reader, key) {
                                    (Reader::SurfaceLookup, LookupKey::Name { .. })
                                        if name == "A" =>
                                    {
                                        Some(vec![
                                            json!(1),
                                            json!("crate"),
                                            json!("type"),
                                            json!("A"),
                                            json!("glob_reexport"),
                                        ])
                                    }
                                    (Reader::SurfaceLookupAliases, LookupKey::Name { .. })
                                        if matches!(name, "A" | "B") =>
                                    {
                                        Some(vec![
                                            json!(1),
                                            json!("crate"),
                                            json!(name),
                                            json!("02".repeat(32)),
                                            json!("crate"),
                                            json!("self"),
                                            json!("public"),
                                            json!(null),
                                        ])
                                    }
                                    (
                                        Reader::SurfaceLookupAliases,
                                        LookupKey::ExportPresence { .. },
                                    ) if name == "A" => Some(vec![json!(1)]),
                                    (Reader::SurfaceBindings, LookupKey::Module { .. }) => {
                                        Some(vec![
                                            json!(1),
                                            json!("crate"),
                                            json!("type"),
                                            json!("A"),
                                            json!("declaration"),
                                            json!(1),
                                        ])
                                    }
                                    (Reader::SurfaceAliases, LookupKey::Module { .. }) => {
                                        Some(vec![
                                            json!(1),
                                            json!("crate"),
                                            json!("B"),
                                            json!("02".repeat(32)),
                                            json!("crate"),
                                            json!("self"),
                                            json!("public"),
                                            json!(null),
                                        ])
                                    }
                                    (Reader::SurfaceInventories, LookupKey::Module { .. }) => {
                                        Some(vec![json!(1)])
                                    }
                                    (Reader::SurfaceGlobs, LookupKey::Module { .. }) => Some(vec![
                                        json!(1),
                                        json!("crate"),
                                        json!("02".repeat(32)),
                                        json!("crate::m"),
                                        json!("public"),
                                    ]),
                                    _ => None,
                                };
                                let rows = execution
                                    .into_iter()
                                    .map(|execution| CapturedRow {
                                        canonical: vec![],
                                        execution,
                                    })
                                    .collect();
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
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                unreachable!()
            }
            fn cancellation(&self) -> CancellationToken {
                CancellationToken::default()
            }
        }
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let own = arena.intern_key(&[0; 32]);
        let foreign = arena.intern_key(&[1; 32]);
        let root = arena.intern_str("crate");
        let a = arena.intern_str("A");
        let b = arena.intern_str("B");
        let absent = arena.intern_str("Absent");
        let unavailable = arena.intern_str("Unavailable");
        arena.identity = Some(own);
        let known = KnownStrings::intern(&mut arena);
        let type_ = known.type_;
        let budget = ArenaBudget::new(&owner);
        let mut bridge = Bridge;
        let mut solver = Solver::new(&mut arena, known, budget, &mut bridge);
        let local = LocalSurfaceRoutes::default();
        let closure = BTreeSet::new();
        let containers = HashSet::new();
        let mut surface_budget = ArenaBudget::new(&owner);
        let mut index_budget = surface_budget.temporary();
        let indexes =
            SurfaceReadIndexes::new(&solver, &local, &closure, &containers, &mut index_budget);
        let mut reader = SolverSurfaceRead {
            solver: &mut solver,
            budget: &mut surface_budget,
            local: &local,
            indexes: &indexes,
            containers: &containers,
        };
        let key = |name| GroupKey {
            unit: foreign,
            module: root,
            name,
        };
        let selected = reader.selected(key(a), type_).unwrap().unwrap();
        assert_eq!(selected, vec![reader.solver.known.glob_reexport]);
        assert_eq!(reader.selected(key(absent), type_).unwrap(), Some(vec![]));
        assert!(reader.selected(key(unavailable), type_).unwrap().is_none());
        assert_eq!(
            reader.alias(key(a)).unwrap(),
            Some(false),
            "a present type export shadows the alias"
        );
        assert_eq!(
            reader.alias(key(b)).unwrap(),
            Some(true),
            "an absent type export allows a self alias"
        );
        let bindings = reader.bindings(foreign, root).unwrap().unwrap();
        assert_eq!(bindings.len(), 1);
        assert!(bindings[0].module_expected);
        assert_eq!(reader.aliases(foreign, root).unwrap(), Some(vec![b]));
        assert_eq!(reader.inventory_open(foreign, root).unwrap(), Some(true));
        assert_eq!(reader.inventory_open(own, root).unwrap(), Some(false));
        assert!(
            reader.bindings(own, root).unwrap().is_none(),
            "missing local module metadata stays incomplete"
        );
        let targets = reader.globs(foreign, root).unwrap().unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(reader.solver.arena.key(targets[0].0), &[2; 32]);
        assert_eq!(reader.solver.arena.string(targets[0].1), "crate::m");
    }
    #[test]
    fn local_surface_routes_respect_shadowing_and_module_scope() {
        use super::super::arena::{ArenaBudget, ExtraInputCell, ExtraInputRow, SourceImportRow};
        use super::super::routes_and_imports::{ProjectedRoute, RouteKind, RouteProducts};
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{ExportRow, KnownStrings, TargetKey, TargetValue};
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
        struct EmptyBridge;
        impl ForeignBridge for EmptyBridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                vec![]
            }
            fn capture(
                &mut self,
                _: Reader,
                _: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || unreachable!(),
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
        let own = arena.intern_key(&[0; 32]);
        let foreign = arena.intern_key(&[1; 32]);
        let root = arena.intern_str("crate");
        let dest = arena.intern_str("crate::destination");
        let a = arena.intern_str("A");
        let b = arena.intern_str("B");
        let c = arena.intern_str("C");
        let public = arena.intern_str("public");
        let private = arena.intern_str("private");
        let blob = arena.intern_blob(10);
        let relation = arena.intern_str("cr_module_imports");
        let blob_column = arena.intern_str("blob_id");
        let ordinal_column = arena.intern_str("import_ordinal");
        let module_column = arena.intern_str("module_path");
        arena
            .extra_input_columns
            .insert(relation, vec![blob_column, ordinal_column, module_column]);
        arena.extra_inputs.push(ExtraInputRow {
            relation,
            cells: vec![
                ExtraInputCell::Int(10),
                ExtraInputCell::Int(3),
                ExtraInputCell::Text(root),
            ],
        });
        let bridges = arena.intern_str("main.source_native_declaration_bridges");
        let properties = arena.intern_str("main.source_rust_declaration_properties");
        let declaration_column = arena.intern_str("declaration_id");
        let site_column = arena.intern_str("source_site");
        let kind_column = arena.intern_str("declaration_kind");
        arena
            .extra_input_columns
            .insert(bridges, vec![blob_column, declaration_column, site_column]);
        arena.extra_input_columns.insert(
            properties,
            vec![blob_column, declaration_column, kind_column],
        );
        arena.extra_inputs.push(ExtraInputRow {
            relation: bridges,
            cells: vec![
                ExtraInputCell::Int(10),
                ExtraInputCell::Int(7),
                ExtraInputCell::Int(1),
            ],
        });
        arena.extra_inputs.push(ExtraInputRow {
            relation: properties,
            cells: vec![
                ExtraInputCell::Int(10),
                ExtraInputCell::Int(7),
                ExtraInputCell::Int(4),
            ],
        });
        for (ordinal, visibility) in [(3, public), (4, private), (5, public)] {
            arena.source_imports.push(SourceImportRow {
                blob_id: blob,
                import_ordinal: ordinal,
                module_path: root,
                binder_scope: Some(0),
                bound_name: None,
                imported_name: None,
                is_glob: true,
                visibility,
                head_segment: None,
                is_macro_use: false,
                is_extern_crate: false,
            });
        }
        arena.identity = Some(own);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge;
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let module_owner = solver.state.insert_owner(own, root, 0, 0, None);
        for name in [a, b] {
            let node =
                solver
                    .state
                    .insert_node(solver.arena, module_owner, solver.known.type_, name);
            solver
                .state
                .certain
                .insert((node, foreign, dest, solver.known.self_));
            solver.state.targets.insert(
                TargetKey {
                    owner: module_owner,
                    namespace: solver.known.type_,
                    name,
                    target_crate_key: foreign,
                    target_module_path: dest,
                    target_name: solver.known.self_,
                },
                TargetValue {
                    declaration_blob_id: None,
                    declaration_site: None,
                    origin: solver.known.reexport,
                    visibility: public,
                    restricted_module_path: None,
                },
            );
        }
        solver.state.exports.insert(ExportRow {
            crate_key: own,
            module_path: root,
            namespace: solver.known.type_,
            name: b,
            origin: Some(solver.known.declaration),
            visibility: Some(private),
            restricted_module_path: None,
            declaration_blob_id: Some(10),
            declaration_site: Some(1),
            target_form: solver.known.local_site,
            target_unit_key: None,
            target_module_path: None,
            target_kind: None,
            target_name: None,
            target_origin: None,
            occurrences: 1,
        });
        let mut public_module = *solver.state.exports.iter().next().unwrap();
        public_module.name = c;
        public_module.visibility = Some(public);
        solver.state.exports.insert(public_module);
        let mut other_module = public_module;
        other_module.module_path = dest;
        solver.state.exports.insert(other_module);
        let routes = (3..=5)
            .map(|source| ProjectedRoute {
                kind: RouteKind::Import,
                blob: 10,
                source,
                module: root,
                target_unit: foreign,
                target_module: dest,
            })
            .collect();
        let products = RouteProducts::from_test_routes(routes);
        let mut surface_budget = ArenaBudget::new(&owner);
        let local = solver
            .local_surface_routes(&products, &mut surface_budget)
            .unwrap();
        assert_eq!(
            local.aliases,
            HashSet::from([GroupKey {
                unit: own,
                module: root,
                name: a
            }])
        );
        assert_eq!(local.globs.get(&(own, root)), Some(&vec![(foreign, dest)]));
        assert_eq!(local.module_sites, Some(HashSet::from([(10, 1)])));
        let containers = HashSet::new();
        let mut index_budget = surface_budget.temporary();
        let indexes = SurfaceReadIndexes::new(
            &solver,
            &local,
            products.named_closure(),
            &containers,
            &mut index_budget,
        );
        let mut reader = SolverSurfaceRead {
            solver: &mut solver,
            budget: &mut surface_budget,
            local: &local,
            indexes: &indexes,
            containers: &containers,
        };
        let bindings = reader.bindings(own, root).unwrap().unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].name, c);
        assert!(bindings[0].module_expected);
        assert_eq!(
            reader
                .selected(
                    GroupKey {
                        unit: own,
                        module: root,
                        name: c
                    },
                    reader.solver.known.type_
                )
                .unwrap(),
            Some(vec![reader.solver.known.declaration])
        );
        assert_eq!(
            reader
                .selected(
                    GroupKey {
                        unit: own,
                        module: root,
                        name: a
                    },
                    reader.solver.known.type_
                )
                .unwrap(),
            Some(vec![])
        );
        let surface = solver.derive_public_surface(&products, &owner).unwrap();
        let surface_charge = surface.graph._budget.as_ref().unwrap().accounted_bytes();
        assert!(surface_charge > 0);
        assert!(surface.graph.facts.contains(&SurfaceFact {
            kind: SurfaceFactKind::Binding,
            unit: own,
            module: root,
            namespace: Some(solver.known.type_),
            name: Some(c),
            target: None,
        }));
        let before_drop = owner.accounted_bytes();
        let SurfaceProducts { graph } = surface;
        assert_eq!(owner.accounted_bytes(), before_drop);
        drop(graph);
        assert_eq!(owner.accounted_bytes(), before_drop - surface_charge);
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5133: a module edge hid a competing glob-exported type and falsely proved membership (f2cab65b5bc6)"
    )]
    fn public_module_surface_preserves_mixed_type_ambiguity() {
        use super::super::routes_and_imports::NamedClosure;
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
        use sha2::{Digest, Sha256};
        struct Fixture<'a> {
            arena: &'a mut SolverArena,
            unit: KeyId,
            root: StrId,
            a: StrId,
            b: StrId,
            child: StrId,
            name: StrId,
            ty: StrId,
            value: StrId,
            decl: StrId,
            glob: StrId,
            reexport: StrId,
            competitor: bool,
            duplicate: bool,
            value_binding: bool,
        }
        impl SurfaceRead for Fixture<'_> {
            fn selected(&mut self, at: GroupKey, ns: StrId) -> Result<Option<Vec<StrId>>> {
                let origin = if at.unit != self.unit || at.name != self.name {
                    None
                } else if at.module == self.root {
                    Some(self.glob)
                } else if (at.module == self.a && ns == self.ty)
                    || (at.module == self.b && ns == self.ty && self.competitor)
                {
                    Some(self.decl)
                } else if at.module == self.b && ns == self.ty && self.duplicate {
                    Some(self.reexport)
                } else if at.module == self.b && ns == self.value && self.value_binding {
                    Some(self.decl)
                } else {
                    None
                };
                Ok(Some(origin.into_iter().collect()))
            }
            fn alias(&mut self, _: GroupKey) -> Result<Option<bool>> {
                Ok(Some(false))
            }
            fn globs(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<(KeyId, StrId)>>> {
                Ok(Some(if unit == self.unit && module == self.root {
                    vec![(unit, self.a), (unit, self.b)]
                } else {
                    Vec::new()
                }))
            }
        }
        impl SurfaceModuleRead for Fixture<'_> {
            fn bindings(
                &mut self,
                unit: KeyId,
                module: StrId,
            ) -> Result<Option<Vec<ModuleBinding>>> {
                let mut result = Vec::new();
                if unit == self.unit && module == self.root {
                    result.push(ModuleBinding {
                        namespace: self.ty,
                        name: self.name,
                        origin: self.glob,
                        module_expected: true,
                    });
                    if self.value_binding {
                        result.push(ModuleBinding {
                            namespace: self.value,
                            name: self.name,
                            origin: self.glob,
                            module_expected: false,
                        });
                    }
                }
                Ok(Some(result))
            }
            fn aliases(&mut self, _: KeyId, _: StrId) -> Result<Option<Vec<StrId>>> {
                Ok(Some(Vec::new()))
            }
            fn inventory_open(&mut self, _: KeyId, _: StrId) -> Result<Option<bool>> {
                Ok(Some(false))
            }
        }
        impl SurfaceGraphRead for Fixture<'_> {
            fn child_module(&mut self, module: StrId, name: StrId) -> StrId {
                let path = format!("{}::{}", self.arena.string(module), self.arena.string(name));
                self.arena.intern_str(&path)
            }
            fn has_container(&self, unit: KeyId, module: StrId) -> bool {
                unit == self.unit && module == self.child
            }
        }
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let unit = arena.intern_key(&[1; 32]);
        let root = arena.intern_str("crate");
        let a = arena.intern_str("crate::a");
        let b = arena.intern_str("crate::b");
        let child = arena.intern_str("crate::a::collision");
        let name = arena.intern_str("collision");
        let ty = arena.intern_str("type");
        let value = arena.intern_str("value");
        let decl = arena.intern_str("declaration");
        let glob = arena.intern_str("glob_reexport");
        let reexport = arena.intern_str("reexport");
        let self_ = arena.intern_str("self");
        let kinds = SurfaceKinds {
            type_namespace: ty,
            self_name: self_,
            declaration: decl,
            reexport,
            glob_reexport: glob,
        };
        let from = GroupKey {
            unit,
            module: b,
            name,
        };
        let to = GroupKey {
            unit,
            module: a,
            name,
        };
        let named = [NamedStep { from, to }];
        let closure = BTreeSet::from([NamedClosure {
            from,
            target_unit: unit,
            target_module: child,
        }]);
        let store_budget = StoreCacheBudget::new(&owner).for_rust_request(&owner);
        let directory = tempfile::tempdir().unwrap();
        let spool = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &CancellationToken::default(),
        )
        .unwrap();
        let mut digests = Vec::new();
        for (competitor, duplicate, value_binding) in [
            (true, false, false),
            (false, false, false),
            (false, true, false),
            (false, true, true),
        ] {
            let mut reader = Fixture {
                arena: &mut arena,
                unit,
                root,
                a,
                b,
                child,
                name,
                ty,
                value,
                decl,
                glob,
                reexport,
                competitor,
                duplicate,
                value_binding,
            };
            let graph = derive_surface(
                (unit, root),
                &named,
                &closure,
                kinds,
                &mut reader,
                &CancellationToken::default(),
            )
            .unwrap();
            let reached =
                proven_reachability(&graph, (unit, root), &owner, &CancellationToken::default())
                    .unwrap();
            assert_eq!(
                reached.modules(),
                &if competitor {
                    BTreeSet::from([(unit, root)])
                } else {
                    BTreeSet::from([(unit, root), (unit, child)])
                }
            );
            let ambiguous = graph.facts.iter().any(|fact| {
                fact.kind == SurfaceFactKind::Ambiguous
                    && fact.module == root
                    && fact.name == Some(name)
            });
            assert_eq!(ambiguous, competitor);
            let mut hash = Sha256::new();
            super::super::digest_and_spool::hash_surface_graph(&arena, &graph, &spool, &mut hash)
                .unwrap();
            digests.push(hash.finalize());
        }
        assert_ne!(digests[0], digests[1]);
        assert_eq!(
            digests[1], digests[2],
            "duplicate route to the same module is one candidate"
        );
    }

    #[test]
    fn surface_graph_reports_nodes_terminals_and_missing_modules() {
        use super::super::routes_and_imports::NamedClosure;
        struct GraphFixture<'a> {
            arena: &'a mut SolverArena,
            own: KeyId,
            root: StrId,
            child: StrId,
            a: StrId,
            missing: StrId,
            z: StrId,
            type_: StrId,
            value: StrId,
            declaration: StrId,
            reexport: StrId,
        }
        impl SurfaceRead for GraphFixture<'_> {
            fn selected(&mut self, at: GroupKey, ns: StrId) -> Result<Option<Vec<StrId>>> {
                let origin = if at.unit == self.own
                    && at.module == self.root
                    && at.name == self.a
                    && ns == self.type_
                {
                    Some(self.declaration)
                } else if at.unit == self.own
                    && at.module == self.root
                    && at.name == self.missing
                    && ns == self.type_
                {
                    Some(self.reexport)
                } else if at.unit == self.own
                    && at.module == self.root
                    && at.name == self.z
                    && ns == self.value
                {
                    Some(self.declaration)
                } else {
                    None
                };
                Ok(Some(origin.into_iter().collect()))
            }
            fn alias(&mut self, _: GroupKey) -> Result<Option<bool>> {
                Ok(Some(false))
            }
            fn globs(&mut self, _: KeyId, _: StrId) -> Result<Option<Vec<(KeyId, StrId)>>> {
                Ok(Some(vec![]))
            }
        }
        impl SurfaceModuleRead for GraphFixture<'_> {
            fn bindings(
                &mut self,
                unit: KeyId,
                module: StrId,
            ) -> Result<Option<Vec<ModuleBinding>>> {
                if unit == self.own && module == self.root {
                    Ok(Some(vec![
                        ModuleBinding {
                            namespace: self.type_,
                            name: self.a,
                            origin: self.declaration,
                            module_expected: true,
                        },
                        ModuleBinding {
                            namespace: self.value,
                            name: self.z,
                            origin: self.declaration,
                            module_expected: false,
                        },
                    ]))
                } else {
                    Ok(Some(vec![]))
                }
            }
            fn aliases(&mut self, unit: KeyId, module: StrId) -> Result<Option<Vec<StrId>>> {
                Ok(Some(if unit == self.own && module == self.root {
                    vec![self.missing]
                } else {
                    vec![]
                }))
            }
            fn inventory_open(&mut self, unit: KeyId, module: StrId) -> Result<Option<bool>> {
                Ok(Some(unit == self.own && module == self.root))
            }
        }
        impl SurfaceGraphRead for GraphFixture<'_> {
            fn child_module(&mut self, module: StrId, name: StrId) -> StrId {
                let path = format!("{}::{}", self.arena.string(module), self.arena.string(name));
                self.arena.intern_str(&path)
            }
            fn has_container(&self, unit: KeyId, module: StrId) -> bool {
                unit == self.own && module == self.child
            }
        }
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[9; 32]);
        let root = arena.intern_str("crate");
        let child = arena.intern_str("crate::A");
        let a = arena.intern_str("A");
        let missing = arena.intern_str("M");
        let z = arena.intern_str("Z");
        let lost = arena.intern_str("Lost");
        let lost_path = arena.intern_str("crate::Lost");
        let type_ = arena.intern_str("type");
        let value = arena.intern_str("value");
        let declaration = arena.intern_str("declaration");
        let reexport = arena.intern_str("reexport");
        let glob = arena.intern_str("glob_reexport");
        let self_ = arena.intern_str("self");
        let source = GroupKey {
            unit: own,
            module: root,
            name: missing,
        };
        let named = [NamedStep {
            from: source,
            to: GroupKey {
                unit: own,
                module: root,
                name: lost,
            },
        }];
        let closure = BTreeSet::from([NamedClosure {
            from: source,
            target_unit: own,
            target_module: lost_path,
        }]);
        let kinds = SurfaceKinds {
            type_namespace: type_,
            self_name: self_,
            declaration,
            reexport,
            glob_reexport: glob,
        };
        let mut reader = GraphFixture {
            arena: &mut arena,
            own,
            root,
            child,
            a,
            missing,
            z,
            type_,
            value,
            declaration,
            reexport,
        };
        let graph = derive_surface(
            (own, root),
            &named,
            &closure,
            kinds,
            &mut reader,
            &CancellationToken::default(),
        )
        .unwrap();
        assert!(graph.unavailable_units.is_empty());
        let reachable =
            proven_reachability(&graph, (own, root), &budget, &CancellationToken::default())
                .unwrap();
        let has = |kind, module, name: Option<StrId>, target| {
            graph.facts.contains(&SurfaceFact {
                kind,
                unit: own,
                module,
                namespace: name.map(|_| type_),
                name,
                target,
            })
        };
        assert!(has(SurfaceFactKind::Node, root, None, None));
        assert!(has(SurfaceFactKind::Node, child, None, None));
        assert!(has(SurfaceFactKind::InventoryUnavailable, root, None, None));
        assert!(has(SurfaceFactKind::Binding, root, Some(a), None));
        assert!(has(
            SurfaceFactKind::Edge,
            root,
            Some(a),
            Some((own, child))
        ));
        assert!(has(SurfaceFactKind::Binding, root, Some(missing), None));
        assert!(has(SurfaceFactKind::Unavailable, root, Some(missing), None));
        assert!(has(
            SurfaceFactKind::Terminal,
            root,
            Some(missing),
            Some((own, lost_path))
        ));
        assert_eq!(
            reachable.modules(),
            &BTreeSet::from([(own, root), (own, child)])
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5133: public module membership must follow proven paths through cycles and diamonds"
    )]
    fn reachability_follows_cycles_and_diamonds_once() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let unit = arena.intern_key(&[7; 32]);
        let root = arena.intern_str("crate");
        let left = arena.intern_str("crate::left");
        let right = arena.intern_str("crate::right");
        let end = arena.intern_str("crate::end");
        let type_ = arena.intern_str("type");
        let mut graph = SurfaceGraph::default();
        for (from, to, label) in [
            (root, left, "left"),
            (root, right, "right"),
            (left, end, "end"),
            (right, end, "end"),
            (end, root, "back"),
        ] {
            let name = arena.intern_str(label);
            graph.facts.insert(SurfaceFact {
                kind: SurfaceFactKind::Edge,
                unit,
                module: from,
                namespace: Some(type_),
                name: Some(name),
                target: Some((unit, to)),
            });
        }
        let actual =
            proven_reachability(&graph, (unit, root), &budget, &CancellationToken::default())
                .unwrap();
        assert_eq!(
            actual.modules(),
            &BTreeSet::from([(unit, root), (unit, left), (unit, right), (unit, end)])
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5133: a competing glob-exported type must not prove ambiguous module membership"
    )]
    fn reachability_skips_ambiguous_edges_but_keeps_an_alternate_path() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let unit = arena.intern_key(&[7; 32]);
        let root = arena.intern_str("crate");
        let first = arena.intern_str("crate::first");
        let second = arena.intern_str("crate::second");
        let type_ = arena.intern_str("type");
        let a = arena.intern_str("A");
        let b = arena.intern_str("B");
        let mut graph = SurfaceGraph::default();
        for (name, target) in [(a, first), (a, second), (b, first)] {
            graph.facts.insert(SurfaceFact {
                kind: SurfaceFactKind::Edge,
                unit,
                module: root,
                namespace: Some(type_),
                name: Some(name),
                target: Some((unit, target)),
            });
        }
        graph.facts.insert(SurfaceFact {
            kind: SurfaceFactKind::Ambiguous,
            unit,
            module: root,
            namespace: Some(type_),
            name: Some(a),
            target: None,
        });
        let actual =
            proven_reachability(&graph, (unit, root), &budget, &CancellationToken::default())
                .unwrap();
        assert_eq!(
            actual.modules(),
            &BTreeSet::from([(unit, root), (unit, first)])
        );
        assert_eq!(
            graph
                .facts
                .iter()
                .filter(|fact| fact.kind == SurfaceFactKind::Edge && fact.name == Some(a))
                .count(),
            2
        );
        let charge = actual._budget.accounted_bytes();
        assert!(charge > 0);
        let before_drop = budget.accounted_bytes();
        drop(actual);
        assert_eq!(budget.accounted_bytes(), before_drop - charge);
    }
}
