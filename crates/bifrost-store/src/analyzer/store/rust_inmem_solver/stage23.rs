//! Stages 2 and 3: the unproven closure and the final relation projections.
//!
//! Stage 2 iterates the three unproven producers over the settled Stage 1
//! relations until no row is added. Stage 3 runs once and produces the positive
//! proof closure, the exact relations, exports and routes, and the evidence
//! gaps whose foreign rows come from the physical capture readers.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use super::arena::StrId;
use super::stage1::Solver;
use super::state::{EndpointKey, ExportRow, NodeId, OwnerId, RouteRow, TargetKey, TargetValue};
use crate::analyzer::store::Result;
use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};

/// TargetKey is ordered by owner, namespace and name before its endpoint.
pub(super) fn target_range(
    owner: OwnerId,
    namespace: Option<StrId>,
    name: Option<StrId>,
) -> std::ops::RangeInclusive<TargetKey> {
    TargetKey {
        owner,
        namespace: namespace.unwrap_or(0),
        name: name.unwrap_or(0),
        target_crate_key: 0,
        target_module_path: 0,
        target_name: 0,
    }..=TargetKey {
        owner,
        namespace: namespace.unwrap_or(u32::MAX),
        name: name.unwrap_or(u32::MAX),
        target_crate_key: u32::MAX,
        target_module_path: u32::MAX,
        target_name: u32::MAX,
    }
}

fn choice_range(
    owner: OwnerId,
    namespace: StrId,
    name: StrId,
) -> std::ops::RangeInclusive<(OwnerId, StrId, StrId, EndpointKey)> {
    let low = EndpointKey {
        target_crate_key: 0,
        target_module_path: 0,
        namespace: 0,
        target_name: 0,
    };
    let high = EndpointKey {
        target_crate_key: u32::MAX,
        target_module_path: u32::MAX,
        namespace: u32::MAX,
        target_name: u32::MAX,
    };
    (owner, namespace, name, low)..=(owner, namespace, name, high)
}

impl Solver<'_> {
    pub(in crate::analyzer::store) fn stage2(&mut self) -> Result<()> {
        let mut timing_round = 0usize;
        loop {
            timing_round += 1;
            crate::profiling::note_with(|| {
                format!(
                    "rust_solver.stage2 begin unit={:02x?} round={} worklist={}",
                    self.identity().map(|key| self.arena.key(key)),
                    timing_round,
                    self.state.lookups.len() + self.state.nodes.len() + self.state.edges.len()
                )
            });
            self.foreign.check_cancelled()?;
            let mut added = 0;
            {
                let _timing = crate::profiling::scope_with(|| {
                    format!(
                        "rust_solver.stage2.paths unit={:02x?}",
                        self.identity().map(|key| self.arena.key(key))
                    )
                });
                added += self.unproven_paths()?;
            }
            {
                let _timing = crate::profiling::scope_with(|| {
                    format!(
                        "rust_solver.stage2.nodes unit={:02x?}",
                        self.identity().map(|key| self.arena.key(key))
                    )
                });
                added += self.unproven_nodes()?;
            }
            {
                let _timing = crate::profiling::scope_with(|| {
                    format!(
                        "rust_solver.stage2.globs unit={:02x?}",
                        self.identity().map(|key| self.arena.key(key))
                    )
                });
                added += self.unproven_glob_endpoints()?;
            }
            crate::profiling::note_with(|| {
                format!(
                    "rust_solver.stage2 end unit={:02x?} round={} worklist={} newly_derived={} restarts=0",
                    self.identity().map(|key| self.arena.key(key)),
                    timing_round,
                    self.state.lookups.len() + self.state.nodes.len() + self.state.edges.len(),
                    added
                )
            });
            if added == 0 {
                return Ok(());
            }
        }
    }

    fn reverse_ambiguity_edges(&self) -> Vec<Vec<NodeId>> {
        let mut reverse = vec![Vec::new(); self.state.nodes.len()];
        for &(source, target, negative, ambiguity) in &self.state.edges {
            if !negative && ambiguity {
                reverse[target as usize].push(source);
            }
        }
        reverse
    }

    fn unproven_paths(&mut self) -> Result<usize> {
        // Keep candidates in gap order and parse only when the original lookup
        // would have reached them, including its early return on a match.
        let mut index_budget = self.budget.temporary();
        index_budget.ensure(self.state.gaps.len().saturating_mul(128));
        let mut gaps_by_subject: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, gap) in self.state.gaps.iter().enumerate() {
            if gap.gap_kind.map(|kind| self.arena.string(kind)) == Some("unknown_activation")
                && (gap.inventory_namespace.is_none()
                    || gap.inventory_namespace == Some(self.known.type_)
                    || gap.inventory_secondary_namespace == Some(self.known.type_))
                && let Some(subject) = gap.subject
            {
                index_budget.ensure(self.arena.string(subject).len());
                gaps_by_subject
                    .entry(self.arena.string(subject).to_owned())
                    .or_default()
                    .push(index);
            }
        }
        let lookups = self.state.lookups.iter().copied().collect::<Vec<_>>();
        let mut added = 0;
        for (i, (key, position, owner, namespace, name)) in lookups.into_iter().enumerate() {
            if i % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            if namespace != self.known.type_ {
                continue;
            }
            let import = match self.state.imports.get(&key) {
                Some(import) => *import,
                None => continue,
            };
            if position >= import.segments {
                continue;
            }
            if !(import.is_glob || import.bound_name.is_some()) {
                continue;
            }
            let multiple = self
                .state
                .targets
                .range(target_range(owner, Some(self.known.type_), Some(name)))
                .take(2)
                .count()
                > 1;
            let cfg_shadow = self.cfg_unknown_shadow(owner, name, &gaps_by_subject)?;
            let unproven_module = self
                .state
                .node_id(owner, self.known.type_, name)
                .is_some_and(|node| {
                    self.state.unproven.contains(&node)
                        || self
                            .state
                            .unproven_endpoints
                            .range((node, 0, 0, 0)..=(node, u32::MAX, u32::MAX, u32::MAX))
                            .next()
                            .is_some()
                });
            if (multiple || cfg_shadow || unproven_module) && self.state.unproven_paths.insert(key)
            {
                added += 1;
            }
        }
        Ok(added)
    }

    fn cfg_unknown_shadow(
        &self,
        owner: OwnerId,
        name: StrId,
        gaps_by_subject: &HashMap<String, Vec<usize>>,
    ) -> Result<bool> {
        let Some(owner_row) = self.state.owners.get(owner as usize) else {
            return Ok(false);
        };
        let subject = format!(
            "{}::{}",
            self.arena.string(owner_row.module_path),
            self.arena.string(name)
        );
        let first = super::state::OpenName {
            owner,
            namespace: self.known.type_,
            name,
            reason: 0,
            boundary: 0,
            inventory: 0,
        };
        let last = super::state::OpenName {
            reason: u32::MAX,
            boundary: u32::MAX,
            inventory: u32::MAX,
            ..first.clone()
        };
        let open = self
            .state
            .open_names
            .range(first..=last)
            .any(|open| open.boundary == self.known.workspace_local);
        if !open {
            return Ok(false);
        }
        for &index in gaps_by_subject.get(&subject).into_iter().flatten() {
            let gap = &self.state.gaps[index];
            let Some(detail) = gap.detail.as_deref() else {
                continue;
            };
            let detail: serde_json::Value = serde_json::from_str(detail).map_err(|error| {
                crate::analyzer::store::StoreError::corrupt(format!(
                    "invalid Rust unknown-activation gap JSON: {error}"
                ))
            })?;
            if detail.get("subject_level").and_then(|value| value.as_str()) == Some("binding") {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn unproven_nodes(&mut self) -> Result<usize> {
        let rankless = self.rankless_conflicts()?;
        let mut unproven = BTreeSet::new();
        for node in &rankless {
            unproven.insert(*node);
        }
        for (key, import) in &self.state.imports {
            if import.is_glob || !self.state.unproven_paths.contains(key) {
                continue;
            }
            let Some(bound) = import.bound_name else {
                continue;
            };
            for &(_, destination) in self.state.destinations.range((*key, 0)..=(*key, u32::MAX)) {
                if let Some(node) = self.state.node_id(destination, self.known.type_, bound) {
                    unproven.insert(node);
                }
                if let Some(node) = self.state.node_id(destination, self.known.value, bound) {
                    unproven.insert(node);
                }
                if let Some(node) = self.state.node_id(destination, self.known.macro_, bound) {
                    unproven.insert(node);
                }
            }
        }
        let mut index_budget = self.budget.temporary();
        index_budget.ensure(
            self.state
                .nodes
                .len()
                .saturating_mul(32)
                .saturating_add(self.state.edges.len().saturating_mul(16)),
        );
        let reverse = self.reverse_ambiguity_edges();
        index_budget.ensure(unproven.len().saturating_mul(16));
        let mut queue: VecDeque<_> = unproven.iter().copied().collect();
        let mut visited = 0usize;
        while let Some(target) = queue.pop_front() {
            visited += 1;
            if visited.is_multiple_of(256) {
                self.foreign.check_cancelled()?;
            }
            for &source in &reverse[target as usize] {
                if !unproven.contains(&source) {
                    index_budget.ensure(32);
                    unproven.insert(source);
                    queue.push_back(source);
                }
            }
        }
        // A node with its own strong declaration keeps its proof.
        unproven.retain(|node| {
            let key = self.state.node(*node);
            !self
                .state
                .targets
                .range(target_range(key.owner, Some(key.namespace), Some(key.name)))
                .any(|(_, value)| value.origin == self.known.declaration)
        });
        let mut added = 0;
        for node in unproven {
            if self.state.unproven.insert(node) {
                added += 1;
            }
        }
        Ok(added)
    }

    fn rankless_conflicts(&mut self) -> Result<BTreeSet<NodeId>> {
        let mut endpoints = BTreeSet::new();
        for key in self.state.targets.keys() {
            if key.target_name == self.known.self_ {
                continue;
            }
            if Some(key.target_crate_key) == self.identity() {
                continue;
            }
            endpoints.insert(EndpointKey {
                target_crate_key: key.target_crate_key,
                target_module_path: key.target_module_path,
                namespace: key.namespace,
                target_name: key.target_name,
            });
        }
        let keys = endpoints
            .iter()
            .map(|endpoint| LookupKey::Rankless {
                unit_key: *self.arena.key(endpoint.target_crate_key),
                module_path: self.arena.string(endpoint.target_module_path).to_owned(),
                namespace: self.arena.string(endpoint.namespace).to_owned(),
                name: self.arena.string(endpoint.target_name).to_owned(),
            })
            .collect::<Vec<_>>();
        let witnesses = self.capture(Reader::Unproven, keys)?;
        let mut counts = BTreeMap::<EndpointKey, i64>::new();
        for witness in &witnesses {
            for capture in &witness.captures {
                let LookupKey::Rankless {
                    unit_key,
                    module_path,
                    namespace,
                    name,
                } = &capture.key
                else {
                    continue;
                };
                let Some(crate_key) = self.arena.find_key(unit_key) else {
                    continue;
                };
                let (Some(module), Some(namespace), Some(name)) = (
                    self.arena.find_str(module_path),
                    self.arena.find_str(namespace),
                    self.arena.find_str(name),
                ) else {
                    continue;
                };
                let Some(row) = capture.rows.first() else {
                    continue;
                };
                let Some(count) =
                    self.row_int(Reader::Unproven, &capture.key, row, "declaration_count")
                else {
                    continue;
                };
                counts.insert(
                    EndpointKey {
                        target_crate_key: crate_key,
                        target_module_path: module,
                        namespace,
                        target_name: name,
                    },
                    count,
                );
            }
        }
        let mut conflicts = BTreeSet::new();
        for key in self.state.targets.keys() {
            if key.target_name == self.known.self_ {
                continue;
            }
            let endpoint = EndpointKey {
                target_crate_key: key.target_crate_key,
                target_module_path: key.target_module_path,
                namespace: key.namespace,
                target_name: key.target_name,
            };
            if counts.get(&endpoint).copied().unwrap_or(1) != 1
                && let Some(node) = self.state.node_id(key.owner, key.namespace, key.name)
            {
                conflicts.insert(node);
            }
        }
        // Own duplicate declaration exports.
        let mut declarations = BTreeMap::<(StrId, StrId, StrId, StrId), i64>::new();
        for row in self.arena.exports.iter() {
            if row.origin.map(|origin| self.arena.string(origin)) != Some("declaration") {
                continue;
            }
            *declarations
                .entry((row.crate_key, row.module_path, row.namespace, row.name))
                .or_insert(0) += 1;
        }
        for (&(crate_key, module_path, namespace, name), &count) in &declarations {
            if count < 2 {
                continue;
            }
            if let Some(owner) = self.module_owner(crate_key, module_path)
                && let Some(node) = self.state.node_id(owner, namespace, name)
            {
                conflicts.insert(node);
            }
        }
        Ok(conflicts)
    }

    fn unproven_glob_endpoints(&mut self) -> Result<usize> {
        // (destination owner, provider owner) -> sound
        let mut edges = BTreeMap::<(OwnerId, OwnerId), bool>::new();
        for (key, import) in &self.state.imports {
            if !import.is_glob {
                continue;
            }
            let destinations = self
                .state
                .destinations
                .range((*key, 0)..=(*key, u32::MAX))
                .map(|(_, owner)| *owner)
                .collect::<Vec<_>>();
            for destination in destinations {
                for &(_, _, provider) in self
                    .state
                    .paths
                    .range((*key, import.segments, 0)..=(*key, import.segments, u32::MAX))
                {
                    let sound = !self.state.unproven_paths.contains(key);
                    let entry = edges.entry((destination, provider)).or_insert(false);
                    *entry |= sound;
                }
            }
        }
        let mut moved = BTreeSet::new();
        for (&(destination, provider), &sound) in &edges {
            if sound {
                continue;
            }
            let glob_targets = self
                .state
                .targets
                .range(target_range(destination, None, None))
                .filter(|(key, value)| {
                    key.owner == destination
                        && value.origin == self.known.glob_reexport
                        && key.target_name != self.known.self_
                })
                .map(|(key, _)| *key)
                .collect::<Vec<_>>();
            for target in glob_targets {
                let Some(node) = self
                    .state
                    .node_id(destination, target.namespace, target.name)
                else {
                    continue;
                };
                let supplied = self.state.targets.contains_key(&TargetKey {
                    owner: provider,
                    ..target
                });
                if !supplied {
                    continue;
                }
                let exemption = edges.range((destination, 0)..=(destination, u32::MAX)).any(
                    |(&(good_owner, good_provider), &good_sound)| {
                        if good_owner != destination || !good_sound {
                            return false;
                        }
                        self.state.targets.contains_key(&TargetKey {
                            owner: good_provider,
                            ..target
                        })
                    },
                );
                if !exemption {
                    moved.insert((
                        node,
                        target.target_crate_key,
                        target.target_module_path,
                        target.target_name,
                    ));
                }
            }
        }
        // Propagate through positive ambiguity edges.
        let mut index_budget = self.budget.temporary();
        index_budget.ensure(
            self.state
                .nodes
                .len()
                .saturating_mul(32)
                .saturating_add(self.state.edges.len().saturating_mul(16)),
        );
        let reverse = self.reverse_ambiguity_edges();
        index_budget.ensure(moved.len().saturating_mul(32));
        let mut pending: VecDeque<_> = moved.iter().copied().collect();
        let mut visited = 0usize;
        while let Some((node, crate_key, module, name)) = pending.pop_front() {
            visited += 1;
            if visited.is_multiple_of(256) {
                self.foreign.check_cancelled()?;
            }
            for &source in &reverse[node as usize] {
                let consumer = *self.state.node(source);
                let target_key = TargetKey {
                    owner: consumer.owner,
                    namespace: consumer.namespace,
                    name: consumer.name,
                    target_crate_key: crate_key,
                    target_module_path: module,
                    target_name: name,
                };
                let bound = self
                    .state
                    .targets
                    .get(&target_key)
                    .is_some_and(|value| value.origin != self.known.declaration);
                if !bound {
                    continue;
                }
                let exemption = edges
                    .range((consumer.owner, 0)..=(consumer.owner, u32::MAX))
                    .any(|(&(good_owner, good_provider), &good_sound)| {
                        if good_owner != consumer.owner || !good_sound {
                            return false;
                        }
                        let node =
                            self.state
                                .node_id(good_provider, consumer.namespace, consumer.name);
                        self.state.targets.contains_key(&TargetKey {
                            owner: good_provider,
                            ..target_key
                        }) && node.is_none_or(|node| {
                            !self
                                .state
                                .unproven_endpoints
                                .contains(&(node, crate_key, module, name))
                                && !self.state.unproven.contains(&node)
                        })
                    });
                let next = (source, crate_key, module, name);
                if !exemption && !moved.contains(&next) {
                    index_budget.ensure(64);
                    moved.insert(next);
                    pending.push_back(next);
                }
            }
        }
        let mut added = 0;
        for row in moved {
            if self.state.unproven_endpoints.insert(row) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(in crate::analyzer::store) fn stage3(&mut self, _cfg: &str) -> Result<()> {
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage3.unproven_glob_gaps unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.unproven_glob_gaps()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage3.uncertain unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.uncertain()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage3.certain unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.certain()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage3.exports unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.exports()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage3.routes unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.routes()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage3.mixed_visibility unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.mixed_visibility()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage3.ambiguity unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.ambiguity()?;
        }
        {
            let _timing = crate::profiling::scope_with(|| {
                format!(
                    "rust_solver.stage3.pending unit={:02x?}",
                    self.identity().map(|key| self.arena.key(key))
                )
            });
            self.pending()?;
        }
        Ok(())
    }

    fn unproven_glob_gaps(&mut self) -> Result<()> {
        let paths = self
            .state
            .unproven_paths
            .iter()
            .copied()
            .collect::<Vec<_>>();
        for key in paths {
            let import = match self.state.imports.get(&key) {
                Some(import) => *import,
                None => continue,
            };
            if !import.is_glob {
                continue;
            }
            let count = self.member_import_paths(key).count();
            self.charge::<Option<StrId>>(count.max(1));
            let mut placements = Vec::with_capacity(count.max(1));
            placements.extend(self.member_import_paths(key));
            if placements.is_empty() {
                // The SQL LEFT JOIN emits a single NULL placement.
                placements.push(None);
            }
            // SQL orders NULL first, then the natural relative path; repeated
            // placements are separate gap occurrences.
            placements.sort_by(|left, right| match (left, right) {
                (Some(left), Some(right)) => {
                    self.arena.string(*left).cmp(self.arena.string(*right))
                }
                _ => left.is_some().cmp(&right.is_some()),
            });
            let detail = serde_json::json!({
                "subject_level": "module",
                "member_blob": import.blob_id,
                "import_ordinal": import.import_ordinal,
                "reason": "AmbiguousGlobSource",
            });
            let detail = detail.to_string();
            let mut detail_budget = self.budget.temporary();
            detail_budget.ensure(detail.capacity());
            self.budget
                .reserve_vec(&mut self.state.gaps, placements.len());
            for (index, source_path) in placements.into_iter().enumerate() {
                self.push_gap(super::state::GapRow {
                    gap_kind: Some(self.known.open_export_inventory),
                    subject: Some(import.module_path),
                    detail: Some(detail.clone()),
                    inventory_owner_module: Some(import.module_path),
                    inventory_source_module: Some(import.module_path),
                    inventory_source_path: source_path,
                    inventory_namespace: None,
                    inventory_secondary_namespace: None,
                    inventory_binding_name: None,
                    inventory_visibility: None,
                    inventory_extra: i64::from(index > 0),
                    sources: Vec::new(),
                });
            }
        }
        Ok(())
    }

    fn member_import_paths(
        &self,
        key: super::state::ImportKey,
    ) -> impl Iterator<Item = Option<StrId>> + '_ {
        self.extra_rows("cr_member_imports")
            .into_iter()
            .flat_map(move |(columns, rows)| {
                rows.filter(move |row| {
                    self.cell_int(columns, row, "blob_id") == Some(key.blob_id)
                        && self.cell_int(columns, row, "import_ordinal") == Some(key.import_ordinal)
                        && self.cell_str_id(columns, row, "module_path") == Some(key.module_path)
                })
                .map(move |row| self.cell_str_id(columns, row, "rel_path"))
            })
    }

    fn target_accessible(
        &self,
        consumer: OwnerId,
        target: &TargetKey,
        value: &TargetValue,
    ) -> bool {
        if value.visibility == self.known.public {
            return true;
        }
        let consumer_row = self.state.owner(consumer);
        let provider_row = self.state.owner(target.owner);
        if consumer_row.crate_key != provider_row.crate_key {
            return false;
        }
        let domain = match self.arena.string(value.visibility) {
            "private" => Some(provider_row.module_path),
            "crate" => Some(self.known.crate_),
            "restricted" => value.restricted_module_path,
            _ => None,
        };
        domain.is_some_and(|domain| {
            let domain = self.arena.string(domain);
            let module = self.arena.string(consumer_row.module_path);
            domain == "crate"
                || module == domain
                || super::state::module_path_prefix(domain, module)
        })
    }

    fn visibility_read_groups(&self) -> BTreeMap<(OwnerId, OwnerId, StrId, StrId), (bool, bool)> {
        let mut reads = BTreeSet::<(OwnerId, OwnerId, StrId, StrId)>::new();
        for &(glob_owner, target_owner) in &self.state.globs {
            for (key, _) in self
                .state
                .targets
                .range(target_range(target_owner, None, None))
            {
                let strong = self
                    .state
                    .targets
                    .range(target_range(
                        glob_owner,
                        Some(key.namespace),
                        Some(key.name),
                    ))
                    .any(|(_, strong_value)| {
                        matches!(
                            self.arena.string(strong_value.origin),
                            "declaration" | "reexport"
                        )
                    });
                if strong {
                    continue;
                }
                reads.insert((glob_owner, target_owner, key.namespace, key.name));
            }
        }
        for &(key, _, owner, namespace, name) in &self.state.lookups {
            if let Some(import) = self.state.imports.get(&key) {
                reads.insert((import.owner, owner, namespace, name));
            }
        }
        let mut groups = BTreeMap::new();
        for (consumer, provider, namespace, name) in reads {
            let mut min_accessible = true;
            let mut max_accessible = false;
            let mut min_origin = None::<String>;
            let mut max_origin = None::<String>;
            let mut any = false;
            for (key, value) in
                self.state
                    .targets
                    .range(target_range(provider, Some(namespace), Some(name)))
            {
                any = true;
                let accessible = self.target_accessible(consumer, key, value);
                min_accessible &= accessible;
                max_accessible |= accessible;
                let origin = self.arena.string(value.origin).to_owned();
                min_origin =
                    Some(min_origin.map_or(origin.clone(), |current| current.min(origin.clone())));
                max_origin = Some(max_origin.map_or(origin.clone(), |current| current.max(origin)));
            }
            if !any {
                continue;
            }
            let partial = !min_accessible
                && max_accessible
                && min_origin.as_deref() == Some("glob_reexport")
                && max_origin.as_deref() == Some("glob_reexport");
            groups.insert((consumer, provider, namespace, name), (partial, true));
        }
        groups
    }

    fn uncertain(&mut self) -> Result<()> {
        let partials = self
            .visibility_read_groups()
            .into_iter()
            .filter(|(_, value)| value.0)
            .map(|((consumer, provider, namespace, name), _)| (consumer, provider, namespace, name))
            .collect::<Vec<_>>();
        let mut affected = BTreeSet::<(NodeId, EndpointKey)>::new();
        if !partials.is_empty() {
            let mut index_budget = self.budget.temporary();
            index_budget.ensure(
                self.state
                    .nodes
                    .len()
                    .saturating_mul(32)
                    .saturating_add(self.state.edges.len().saturating_mul(16)),
            );
            let reverse = self.reverse_ambiguity_edges();
            for (i, (consumer, provider, namespace, name)) in partials.iter().enumerate() {
                if i % 256 == 0 {
                    self.foreign.check_cancelled()?;
                }
                let provider_node = match self.state.node_id(*provider, *namespace, *name) {
                    Some(node) => node,
                    None => continue,
                };
                for &consumer_node in &reverse[provider_node as usize] {
                    let consumer_key = self.state.node(consumer_node);
                    if consumer_key.owner != *consumer {
                        continue;
                    }
                    for (key, _) in self.state.targets.range(target_range(
                        *provider,
                        Some(*namespace),
                        Some(*name),
                    )) {
                        affected.insert((
                            consumer_node,
                            EndpointKey {
                                target_crate_key: key.target_crate_key,
                                target_module_path: key.target_module_path,
                                namespace: key.namespace,
                                target_name: key.target_name,
                            },
                        ));
                    }
                }
            }
        }
        // Captured subjects.
        let names = self.subject_names().into_iter().collect::<Vec<_>>();
        let keys = self.subject_keys(names.into_iter());
        let mut mapping = BTreeMap::new();
        let mut primary_keys = Vec::new();
        for (key, owner, namespace, name) in keys {
            mapping.insert(key.clone(), (owner, namespace, name));
            primary_keys.push(key);
        }
        let witnesses = self.capture(Reader::Uncertain, primary_keys)?;
        for witness in &witnesses {
            for capture in &witness.captures {
                let Some(&(owner, namespace, name)) = mapping.get(&capture.key) else {
                    continue;
                };
                let Some(node) = self.state.node_id(owner, namespace, name) else {
                    continue;
                };
                for row in &capture.rows {
                    let Some(crate_key) =
                        self.row_key(Reader::Uncertain, &capture.key, row, "target_crate_key")
                    else {
                        continue;
                    };
                    let Some(module) =
                        self.row_text(Reader::Uncertain, &capture.key, row, "target_module_path")
                    else {
                        continue;
                    };
                    let Some(target_name) =
                        self.row_text(Reader::Uncertain, &capture.key, row, "target_name")
                    else {
                        continue;
                    };
                    let module = self.intern(&module);
                    let target_name = self.intern(&target_name);
                    affected.insert((
                        node,
                        EndpointKey {
                            target_crate_key: crate_key,
                            target_module_path: module,
                            namespace,
                            target_name,
                        },
                    ));
                }
            }
        }
        let mut pending = affected.clone();
        loop {
            let mut grew = false;
            for &(source, target, negative, ambiguity) in &self.state.edges {
                if target == source || (!negative && !ambiguity) {
                    continue;
                }
                let rows = pending
                    .iter()
                    .filter(|(node, _)| *node == target)
                    .cloned()
                    .collect::<Vec<_>>();
                if rows.is_empty() {
                    continue;
                }
                for (_, endpoint) in rows {
                    if affected.insert((source, endpoint)) {
                        pending.insert((source, endpoint));
                        grew = true;
                    }
                }
            }
            if !grew {
                break;
            }
        }
        let mut added = 0;
        for (node, endpoint) in affected {
            if self.state.uncertain.insert((
                node,
                endpoint.target_crate_key,
                endpoint.target_module_path,
                endpoint.target_name,
            )) {
                added += 1;
            }
        }
        let _ = added;
        Ok(())
    }

    fn certain(&mut self) -> Result<()> {
        let partials = self
            .visibility_read_groups()
            .into_iter()
            .filter(|(_, value)| value.0)
            .map(|((consumer, provider, namespace, name), _)| (consumer, provider, namespace, name))
            .collect::<BTreeSet<_>>();
        let mut proof = BTreeMap::<NodeId, BTreeSet<EndpointKey>>::new();
        for (key, value) in &self.state.targets {
            let Some(node) = self.state.node_id(key.owner, key.namespace, key.name) else {
                continue;
            };
            let endpoint = EndpointKey {
                target_crate_key: key.target_crate_key,
                target_module_path: key.target_module_path,
                namespace: key.namespace,
                target_name: key.target_name,
            };
            let uncertain = self.state.uncertain.contains(&(
                node,
                key.target_crate_key,
                key.target_module_path,
                key.target_name,
            ));
            if value.origin == self.known.declaration || !uncertain {
                proof.entry(node).or_default().insert(endpoint);
            }
        }
        let mut consumers_by_target = BTreeMap::<NodeId, Vec<NodeId>>::new();
        for &(source, target, negative, ambiguity) in &self.state.edges {
            if negative || !ambiguity {
                continue;
            }
            consumers_by_target.entry(target).or_default().push(source);
        }
        let mut queue = proof
            .iter()
            .flat_map(|(&node, endpoints)| {
                endpoints
                    .iter()
                    .cloned()
                    .map(move |endpoint| (node, endpoint))
            })
            .collect::<Vec<_>>();
        while let Some((provider_node, endpoint)) = queue.pop() {
            let Some(consumers) = consumers_by_target.get(&provider_node) else {
                continue;
            };
            for &source in consumers {
                let consumer = *self.state.node(source);
                let provider = *self.state.node(provider_node);
                let target_bound = self.state.targets.contains_key(&TargetKey {
                    owner: consumer.owner,
                    namespace: consumer.namespace,
                    name: consumer.name,
                    target_crate_key: endpoint.target_crate_key,
                    target_module_path: endpoint.target_module_path,
                    target_name: endpoint.target_name,
                });
                if !target_bound {
                    continue;
                }
                let partial = partials.contains(&(
                    consumer.owner,
                    provider.owner,
                    provider.namespace,
                    provider.name,
                ));
                if !partial && proof.entry(source).or_default().insert(endpoint) {
                    queue.push((source, endpoint));
                }
            }
        }
        let mut added = 0;
        for (node, endpoints) in proof {
            for endpoint in endpoints {
                if self.state.certain.insert((
                    node,
                    endpoint.target_crate_key,
                    endpoint.target_module_path,
                    endpoint.target_name,
                )) {
                    added += 1;
                }
            }
        }
        let _ = added;
        Ok(())
    }

    fn exports(&mut self) -> Result<()> {
        let mut rows = Vec::new();
        let exact = self.exact_targets();
        for (node, endpoint) in exact {
            let node_row = *self.state.node(node);
            let owner = self.state.owner(node_row.owner);
            if owner.blob_id != 0
                || owner.binder_scope != 0
                || Some(owner.crate_key) != self.identity()
            {
                continue;
            }
            let key = TargetKey {
                owner: node_row.owner,
                namespace: node_row.namespace,
                name: node_row.name,
                target_crate_key: endpoint.target_crate_key,
                target_module_path: endpoint.target_module_path,
                target_name: endpoint.target_name,
            };
            let Some(value) = self.state.targets.get(&key) else {
                continue;
            };
            if value.origin != self.known.declaration && value.visibility == self.known.private {
                continue;
            }
            let identity = self.identity();
            let local = Some(endpoint.target_crate_key) == identity;
            let has_declaration = matches!(value.declaration_blob_id, Some(blob) if blob != 0)
                || (!local && self.state.foreign_endpoints.contains_key(&endpoint));
            if !has_declaration {
                continue;
            }
            let occurrences = if local {
                1
            } else {
                self.state
                    .foreign_endpoints
                    .get(&endpoint)
                    .map(|(occurrences, _)| *occurrences)
                    .unwrap_or(1)
            };
            rows.push(ExportRow {
                crate_key: owner.crate_key,
                module_path: owner.module_path,
                namespace: node_row.namespace,
                name: node_row.name,
                origin: Some(value.origin),
                visibility: Some(value.visibility),
                restricted_module_path: value.restricted_module_path,
                declaration_blob_id: if local {
                    value.declaration_blob_id
                } else {
                    None
                },
                declaration_site: if local { value.declaration_site } else { None },
                target_form: if local {
                    self.known.local_site
                } else {
                    self.known.foreign
                },
                target_unit_key: if local {
                    None
                } else {
                    Some(endpoint.target_crate_key)
                },
                target_module_path: if local {
                    None
                } else {
                    Some(endpoint.target_module_path)
                },
                target_kind: if local {
                    None
                } else {
                    Some(self.known.declaration)
                },
                target_name: if local {
                    None
                } else {
                    Some(endpoint.target_name)
                },
                target_origin: if local {
                    None
                } else {
                    Some(self.known.declaration)
                },
                occurrences,
            });
        }
        // SQL inserts exact declarations in target-key order and keeps the
        // first row per export key. Choose the least logical endpoint so the
        // winner never depends on surrogate handle assignment or worklist
        // order.
        rows.sort_by_cached_key(|row| {
            (
                *self.arena.key(row.crate_key),
                self.arena.string(row.module_path).to_owned(),
                self.arena.string(row.namespace).to_owned(),
                self.arena.string(row.name).to_owned(),
                row.target_unit_key.map(|key| *self.arena.key(key)),
                row.target_module_path
                    .map(|path| self.arena.string(path).to_owned()),
                row.target_name
                    .map(|name| self.arena.string(name).to_owned()),
                row.origin
                    .map(|origin| self.arena.string(origin).to_owned()),
            )
        });
        for row in rows {
            self.state.insert_export(row);
        }
        Ok(())
    }

    pub(in crate::analyzer::store) fn exact_targets(&self) -> BTreeSet<(NodeId, EndpointKey)> {
        let mut exact = BTreeSet::new();
        for &(node, crate_key, module, name) in &self.state.certain {
            if self.state.unproven.contains(&node) {
                continue;
            }
            let endpoint = EndpointKey {
                target_crate_key: crate_key,
                target_module_path: module,
                namespace: self.state.node(node).namespace,
                target_name: name,
            };
            if self
                .state
                .unproven_endpoints
                .iter()
                .any(|(bad, k, m, n)| *bad == node && *k == crate_key && *m == module && *n == name)
            {
                continue;
            }
            let node_row = self.state.node(node);
            let target = TargetKey {
                owner: node_row.owner,
                namespace: node_row.namespace,
                name: node_row.name,
                target_crate_key: crate_key,
                target_module_path: module,
                target_name: name,
            };
            if self.state.targets.contains_key(&target) {
                exact.insert((node, endpoint));
            }
        }
        exact
    }

    fn routes(&mut self) -> Result<()> {
        let mut rows = Vec::new();
        for (key, import) in &self.state.imports {
            if import.import_ordinal < 0 || import.is_extern_crate {
                continue;
            }
            if import.is_glob && self.state.unproven_paths.contains(key) {
                continue;
            }
            for &(_, _, owner) in self
                .state
                .paths
                .range((*key, import.segments, 0)..=(*key, import.segments, u32::MAX))
            {
                let owner_row = self.state.owner(owner);
                if owner_row.module_path == self.known.empty {
                    continue;
                }
                rows.push(RouteRow {
                    blob_id: key.blob_id,
                    import_ordinal: key.import_ordinal,
                    module_path: key.module_path,
                    target_crate_key: owner_row.crate_key,
                    target_module_path: owner_row.module_path,
                });
            }
        }
        for row in rows {
            self.state.routes.insert(row);
        }
        Ok(())
    }

    fn mixed_visibility(&mut self) -> Result<()> {
        let mut by_node = BTreeMap::<NodeId, Vec<EndpointKey>>::new();
        for &(node, crate_key, module, name) in &self.state.uncertain {
            by_node.entry(node).or_default().push(EndpointKey {
                target_crate_key: crate_key,
                target_module_path: module,
                namespace: self.state.node(node).namespace,
                target_name: name,
            });
        }
        for (node, targets) in by_node {
            let node_row = *self.state.node(node);
            let owner = self.state.owner(node_row.owner);
            if Some(owner.crate_key) != self.identity()
                || node_row.name == self.known.self_
                || self.state.masks.contains_key(&node_row.owner)
                || (owner.blob_id == 0 && owner.binder_scope == -1)
            {
                continue;
            }
            let mut exact = self
                .state
                .certain
                .iter()
                .filter(|(certain, ..)| *certain == node)
                .map(|(_, crate_key, module, name)| {
                    (
                        hex_upper(self.arena.key(*crate_key)),
                        self.arena.string(*module).to_owned(),
                        self.arena.string(*name).to_owned(),
                    )
                })
                .collect::<Vec<_>>();
            exact.sort();
            let exact = exact
                .into_iter()
                .map(|(crate_key, module, name)| {
                    serde_json::json!({"crate": crate_key, "module": module, "name": name})
                })
                .collect::<Vec<_>>();
            let mut target_rows = targets
                .iter()
                .map(|target| {
                    (
                        hex_upper(self.arena.key(target.target_crate_key)),
                        self.arena.string(target.target_module_path).to_owned(),
                        self.arena.string(target.target_name).to_owned(),
                    )
                })
                .collect::<Vec<_>>();
            target_rows.sort();
            let targets_json = target_rows
                .into_iter()
                .map(|(crate_key, module, name)| {
                    serde_json::json!({"crate": crate_key, "module": module, "name": name})
                })
                .collect::<Vec<_>>();
            let subject = format!(
                "{}::{}",
                self.arena.string(owner.module_path),
                self.arena.string(node_row.name)
            );
            let detail = serde_json::json!({
                "subject_level": "binding",
                "reason": "UnsupportedGlobConflictVisibility",
                "namespace": self.arena.string(node_row.namespace),
                "member_blob": owner.blob_id,
                "binder_scope": owner.binder_scope,
                "detail": "a glob conflict group with mixed member visibility, whose export depends on rustc's import resolution order",
                "exact_targets": exact,
                "targets": targets_json,
            });
            let subject = self.arena.intern_str(&subject);
            self.push_gap(super::state::GapRow {
                gap_kind: Some(self.known.open_export_inventory),
                subject: Some(subject),
                detail: Some(detail.to_string()),
                inventory_owner_module: Some(owner.module_path),
                inventory_source_module: None,
                inventory_source_path: None,
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                sources: Vec::new(),
            });
        }
        Ok(())
    }

    fn rankless_keys(&self) -> Vec<(LookupKey, EndpointKey)> {
        let mut keys = Vec::new();
        for key in self.state.targets.keys() {
            if Some(key.target_crate_key) == self.identity() || key.target_name == self.known.self_
            {
                continue;
            }
            let endpoint = EndpointKey {
                target_crate_key: key.target_crate_key,
                target_module_path: key.target_module_path,
                namespace: key.namespace,
                target_name: key.target_name,
            };
            keys.push((
                LookupKey::Rankless {
                    unit_key: *self.arena.key(key.target_crate_key),
                    module_path: self.arena.string(key.target_module_path).to_owned(),
                    namespace: self.arena.string(key.namespace).to_owned(),
                    name: self.arena.string(key.target_name).to_owned(),
                },
                endpoint,
            ));
        }
        keys
    }

    fn own_duplicate_conflicts(&self) -> BTreeSet<NodeId> {
        let mut declarations = BTreeMap::<(StrId, StrId, StrId, StrId), i64>::new();
        for row in self.arena.exports.iter() {
            if row.origin.map(|origin| self.arena.string(origin)) != Some("declaration") {
                continue;
            }
            *declarations
                .entry((row.crate_key, row.module_path, row.namespace, row.name))
                .or_insert(0) += 1;
        }
        let mut conflicts = BTreeSet::new();
        for (&(crate_key, module_path, namespace, name), &count) in &declarations {
            if count < 2 {
                continue;
            }
            if let Some(owner) = self.module_owner(crate_key, module_path)
                && let Some(node) = self.state.node_id(owner, namespace, name)
            {
                conflicts.insert(node);
            }
        }
        conflicts
    }

    fn ambiguity(&mut self) -> Result<()> {
        // 1. Capture the primary subject and rankless rows first. Every
        // secondary DiagnosticMacro read is replayed from these rows.
        let subjects = self.subject_names().into_iter().collect::<Vec<_>>();
        let subject_entries = self.subject_keys(subjects.into_iter());
        let mut subject_map = BTreeMap::new();
        let mut primary_keys = Vec::new();
        for (key, owner, namespace, name) in subject_entries {
            subject_map.insert(key.clone(), (owner, namespace, name));
            primary_keys.push(key);
        }
        let rankless_entries = self.rankless_keys();
        let mut rankless_map = BTreeMap::new();
        for (key, endpoint) in &rankless_entries {
            rankless_map.insert(key.clone(), *endpoint);
            primary_keys.push(key.clone());
        }
        let primary = self.capture(Reader::Ambiguity, primary_keys)?;
        let mut subject_hits = BTreeSet::new();
        let mut rankless_counts = BTreeMap::new();
        for witness in &primary {
            for capture in &witness.captures {
                if let Some(&(owner, namespace, name)) = subject_map.get(&capture.key) {
                    if !capture.rows.is_empty()
                        && let Some(node) = self.state.node_id(owner, namespace, name)
                    {
                        subject_hits.insert(node);
                    }
                    continue;
                }
                if let Some(endpoint) = rankless_map.get(&capture.key)
                    && let Some(count) = capture.rows.first().and_then(|row| {
                        self.row_int(Reader::Ambiguity, &capture.key, row, "declaration_count")
                    })
                {
                    rankless_counts.insert(*endpoint, count);
                }
            }
        }
        let mut conflicts = self.own_duplicate_conflicts();
        let mut lookup_budget = self.budget.temporary();
        lookup_budget.ensure(
            self.state
                .targets
                .len()
                .saturating_add(self.state.nodes.len())
                .saturating_mul(128),
        );
        let mut targets_by_endpoint = BTreeMap::<EndpointKey, Vec<NodeId>>::new();
        for key in self.state.targets.keys() {
            if key.target_name != self.known.self_
                && let Some(node) = self.state.node_id(key.owner, key.namespace, key.name)
            {
                targets_by_endpoint
                    .entry(EndpointKey {
                        target_crate_key: key.target_crate_key,
                        target_module_path: key.target_module_path,
                        namespace: key.namespace,
                        target_name: key.target_name,
                    })
                    .or_default()
                    .push(node);
            }
        }
        for (endpoint, count) in &rankless_counts {
            if *count == 1 {
                continue;
            }
            conflicts.extend(
                targets_by_endpoint
                    .get(endpoint)
                    .into_iter()
                    .flatten()
                    .copied(),
            );
        }
        let mut nodes_by_owner_name = HashMap::<(OwnerId, StrId), Vec<NodeId>>::new();
        for (index, node) in self.state.nodes.iter().enumerate() {
            nodes_by_owner_name
                .entry((node.owner, node.name))
                .or_default()
                .push(NodeId::try_from(index).unwrap());
        }
        // 2. Choices are exact targets, prelude reads and every endpoint of a
        // rankless-conflict node.
        let mut choices = BTreeSet::<(OwnerId, StrId, StrId, EndpointKey)>::new();
        for (node, endpoint) in self.exact_targets() {
            let row = *self.state.node(node);
            choices.insert((row.owner, row.namespace, row.name, endpoint));
        }
        for read in self.prelude_reads() {
            choices.insert((
                read.owner,
                self.known.type_,
                read.name,
                EndpointKey {
                    target_crate_key: read.dependency,
                    target_module_path: self.known.crate_,
                    namespace: self.known.type_,
                    target_name: self.known.self_,
                },
            ));
        }
        for key in self.state.targets.keys() {
            let Some(node) = self.state.node_id(key.owner, key.namespace, key.name) else {
                continue;
            };
            if !conflicts.contains(&node) {
                continue;
            }
            choices.insert((
                key.owner,
                key.namespace,
                key.name,
                EndpointKey {
                    target_crate_key: key.target_crate_key,
                    target_module_path: key.target_module_path,
                    namespace: key.namespace,
                    target_name: key.target_name,
                },
            ));
        }
        // 3. Affected nodes, including the captured subject rows.
        let mut affected = conflicts.clone();
        let mut choice_counts = BTreeMap::<(OwnerId, StrId, StrId), usize>::new();
        for (owner, namespace, name, _) in &choices {
            *choice_counts
                .entry((*owner, *namespace, *name))
                .or_insert(0) += 1;
        }
        for ((owner, namespace, name), count) in &choice_counts {
            if *count > 1
                && let Some(node) = self.state.node_id(*owner, *namespace, *name)
            {
                affected.insert(node);
            }
        }
        for key in &self.state.unproven_paths {
            let Some(import) = self.state.imports.get(key).copied() else {
                continue;
            };
            if import.is_glob {
                continue;
            }
            let Some(bound) = import.bound_name else {
                continue;
            };
            for &(_, destination) in self.state.destinations.range((*key, 0)..=(*key, u32::MAX)) {
                affected.extend(
                    nodes_by_owner_name
                        .get(&(destination, bound))
                        .into_iter()
                        .flatten()
                        .copied(),
                );
            }
        }
        affected.extend(subject_hits.iter().copied());
        loop {
            let mut grew = false;
            let snapshot = affected.iter().copied().collect::<Vec<_>>();
            for &(source, target, negative, ambiguity) in &self.state.edges {
                if negative || !ambiguity || !snapshot.contains(&target) {
                    continue;
                }
                if affected.insert(source) {
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        let rendered = affected
            .into_iter()
            .filter(|&node| {
                let row = *self.state.node(node);
                let owner = self.state.owner(row.owner);
                if Some(owner.crate_key) != self.identity()
                    || row.name == self.known.self_
                    || self.state.masks.contains_key(&row.owner)
                {
                    return false;
                }
                let uncertain = self
                    .state
                    .uncertain
                    .range((node, 0, 0, 0)..=(node, u32::MAX, u32::MAX, u32::MAX))
                    .next()
                    .is_some();
                let count = choice_counts
                    .get(&(row.owner, row.namespace, row.name))
                    .copied()
                    .unwrap_or(0);
                !uncertain || count > 1
            })
            .collect::<Vec<_>>();
        // 4. Replay capture_witnesses: DiagnosticMacro demands are the foreign
        // choices of rendered nodes that have a real target-row witness. This
        // includes prelude/self endpoints outside the rankless frontier.
        let mut diagnostic_keys = BTreeSet::new();
        for &node in &rendered {
            let row = *self.state.node(node);
            for (_, _, _, endpoint) in
                choices.range(choice_range(row.owner, row.namespace, row.name))
            {
                if Some(endpoint.target_crate_key) == self.identity() {
                    continue;
                }
                let witness = self.state.targets.contains_key(&TargetKey {
                    owner: row.owner,
                    namespace: row.namespace,
                    name: row.name,
                    target_crate_key: endpoint.target_crate_key,
                    target_module_path: endpoint.target_module_path,
                    target_name: endpoint.target_name,
                });
                if !witness {
                    continue;
                }
                diagnostic_keys.insert(LookupKey::DiagnosticMacro {
                    unit_key: *self.arena.key(endpoint.target_crate_key),
                    module_path: self.arena.string(endpoint.target_module_path).to_owned(),
                    namespace: self.arena.string(endpoint.namespace).to_owned(),
                    name: self.arena.string(endpoint.target_name).to_owned(),
                });
            }
        }
        let mut diagnostic_present = BTreeSet::new();
        if !diagnostic_keys.is_empty() {
            let witnesses =
                self.capture(Reader::Ambiguity, diagnostic_keys.iter().cloned().collect())?;
            for witness in &witnesses {
                for capture in &witness.captures {
                    if !matches!(&capture.key, LookupKey::DiagnosticMacro { .. }) {
                        continue;
                    }
                    let present = capture.rows.iter().any(|row| {
                        row.execution.iter().any(|value| {
                            matches!(value, serde_json::Value::Bool(true))
                                || value.as_i64() == Some(1)
                        })
                    });
                    if !present {
                        continue;
                    }
                    if let LookupKey::DiagnosticMacro {
                        unit_key,
                        module_path,
                        namespace,
                        name,
                    } = &capture.key
                        && let (Some(crate_key), Some(module), Some(namespace), Some(name)) = (
                            self.arena.find_key(unit_key),
                            self.arena.find_str(module_path),
                            self.arena.find_str(namespace),
                            self.arena.find_str(name),
                        )
                    {
                        diagnostic_present.insert(EndpointKey {
                            target_crate_key: crate_key,
                            target_module_path: module,
                            namespace,
                            target_name: name,
                        });
                    }
                }
            }
        }
        self.ambiguity_primary = super::state::AmbiguityPrimary {
            subject_hits,
            rankless_counts,
        };
        self.ambiguity_diagnostics = diagnostic_keys;
        // 5. Render the gap evidence from the same choices and witnesses.
        let mut gaps = Vec::new();
        let mut gap_detail_budgets = Vec::new();
        for node in rendered {
            let row = *self.state.node(node);
            let owner = self.state.owner(row.owner);
            let node_choices = choices
                .range(choice_range(row.owner, row.namespace, row.name))
                .map(|(_, _, _, endpoint)| *endpoint)
                .collect::<Vec<_>>();
            let mut targets = node_choices
                .iter()
                .map(|endpoint| {
                    let witness = self.state.targets.get_key_value(&TargetKey { owner: row.owner, namespace: row.namespace, name: row.name, target_crate_key: endpoint.target_crate_key, target_module_path: endpoint.target_module_path, target_name: endpoint.target_name });
                    let binding = match witness {
                        Some((key, value)) => {
                            if Some(key.target_crate_key) == self.identity() {
                                serde_json::json!({
                                    "origin": self.arena.string(value.origin),
                                    "visibility": self.arena.string(value.visibility),
                                    "restriction": value.restricted_module_path.map(|path| self.arena.string(path)),
                                    "blob": value.declaration_blob_id,
                                    "site": value.declaration_site,
                                })
                            } else {
                                let kind = if self.state.foreign_endpoints.contains_key(endpoint) {
                                    "declaration"
                                } else if diagnostic_present.contains(endpoint) {
                                    "generated"
                                } else {
                                    "module"
                                };
                                serde_json::json!({
                                    "unit_key": hex_upper(self.arena.key(key.target_crate_key)),
                                    "module_path": self.arena.string(key.target_module_path),
                                    "kind": kind,
                                    "namespace": self.arena.string(key.namespace),
                                    "name": self.arena.string(key.target_name),
                                    "origin": "declaration",
                                    "binding_origin": self.arena.string(value.origin),
                                    "visibility": self.arena.string(value.visibility),
                                    "restriction": value.restricted_module_path.map(|path| self.arena.string(path)),
                                })
                            }
                        }
                        None => serde_json::Value::Null,
                    };
                    serde_json::json!({
                        "crate": hex_upper(self.arena.key(endpoint.target_crate_key)),
                        "module": self.arena.string(endpoint.target_module_path),
                        "name": self.arena.string(endpoint.target_name),
                        "binding": binding,
                    })
                })
                .collect::<Vec<_>>();
            let sort_key = |value: &serde_json::Value| {
                (
                    value["crate"].as_str().unwrap_or("").to_owned(),
                    value["module"].as_str().unwrap_or("").to_owned(),
                    value["name"].as_str().unwrap_or("").to_owned(),
                )
            };
            targets.sort_by_cached_key(sort_key);
            let dependency_ambiguity = node_choices.len() < 2;
            let subject = format!(
                "{}::{}",
                self.arena.string(owner.module_path),
                self.arena.string(row.name)
            );
            let detail = serde_json::json!({
                "subject_level": "binding",
                "reason": "InconsistentPrecedence",
                "namespace": self.arena.string(row.namespace),
                "member_blob": owner.blob_id,
                "binder_scope": owner.binder_scope,
                "dependency_ambiguity": dependency_ambiguity,
                "targets": targets,
            });
            let detail = detail.to_string();
            let block = gaps.len() / super::stage1::GAP_DETAIL_CHUNK;
            if gap_detail_budgets.len() <= block {
                gap_detail_budgets.push(Some(self.budget.temporary()));
            }
            gap_detail_budgets[block]
                .as_mut()
                .expect("live ambiguity gap block")
                .ensure(detail.capacity());
            gaps.push((subject, detail, owner.module_path));
        }
        let gap_count = gaps.len();
        for (index, (subject, detail, module)) in gaps.into_iter().enumerate() {
            let subject = self.arena.intern_str(&subject);
            self.push_gap(super::state::GapRow {
                gap_kind: Some(self.known.open_export_inventory),
                subject: Some(subject),
                detail: Some(detail),
                inventory_owner_module: Some(module),
                inventory_source_module: None,
                inventory_source_path: None,
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                sources: Vec::new(),
            });
            if (index + 1).is_multiple_of(super::stage1::GAP_DETAIL_CHUNK) || index + 1 == gap_count
            {
                drop(gap_detail_budgets[index / super::stage1::GAP_DETAIL_CHUNK].take());
            }
        }
        Ok(())
    }

    fn pending(&mut self) -> Result<()> {
        let module_keys = self
            .foreign_module_owners()
            .into_iter()
            .map(|(_, crate_key, module)| LookupKey::Module {
                unit_key: *self.arena.key(crate_key),
                module_path: self.arena.string(module).to_owned(),
            })
            .collect::<Vec<_>>();
        let mut capture_keys = module_keys;
        capture_keys.sort();
        capture_keys.dedup();
        let witnesses = if capture_keys.is_empty() {
            super::stage1::CapturedRead::empty()
        } else {
            self.capture(Reader::Pending, capture_keys)?
        };
        let phase_timing =
            crate::profiling::scope_with(|| "rust_solver.pending.inventories".to_owned());
        let mut inventories = BTreeMap::<OwnerId, Vec<String>>::new();
        let Some(identity) = self.identity() else {
            return Ok(());
        };
        for (index, owner) in self.state.owners.iter().enumerate() {
            if owner.crate_key != identity {
                continue;
            }
            let owner_id = OwnerId::try_from(index).unwrap();
            for gap in &self.state.gaps {
                if !matches!(
                    gap.gap_kind.map(|kind| self.arena.string(kind)),
                    Some("open_export_inventory" | "unknown_activation" | "unresolved_visibility")
                ) {
                    continue;
                }
                if gap.subject != Some(owner.module_path) {
                    continue;
                }
                if gap.gap_kind.map(|kind| self.arena.string(kind)) == Some("unknown_activation") {
                    let detail = gap
                        .detail
                        .as_deref()
                        .and_then(|detail| serde_json::from_str::<serde_json::Value>(detail).ok());
                    if let Some(scope) = detail
                        .as_ref()
                        .and_then(|detail| detail.get("binder_scope"))
                        .and_then(|value| value.as_i64())
                    {
                        let blob = detail
                            .as_ref()
                            .and_then(|detail| detail.get("member_blob"))
                            .and_then(|value| value.as_i64());
                        if blob != Some(owner.blob_id) || scope != owner.binder_scope {
                            continue;
                        }
                    }
                }
                let detail = gap
                    .detail
                    .as_deref()
                    .and_then(|detail| serde_json::from_str::<serde_json::Value>(detail).ok());
                let unsupported = detail
                    .as_ref()
                    .and_then(|detail| detail.get("reason"))
                    .and_then(|value| value.as_str())
                    == Some("UnsupportedMacroGeneratedModule");
                let inventory = if unsupported {
                    gap.detail.clone().unwrap_or_else(|| "null".to_owned())
                } else {
                    "null".to_owned()
                };
                inventories.entry(owner_id).or_default().push(inventory);
            }
        }
        for witness in &witnesses {
            for capture in &witness.captures {
                let LookupKey::Module {
                    unit_key,
                    module_path,
                } = &capture.key
                else {
                    continue;
                };
                let (Some(crate_key), Some(module)) = (
                    self.arena.find_key(unit_key),
                    self.arena.find_str(module_path),
                ) else {
                    continue;
                };
                let Some(owner) = self.state.owner_by_key(crate_key, module, 0, 0) else {
                    continue;
                };
                for row in &capture.rows {
                    if let Some(inventory) =
                        self.row_text(Reader::Pending, &capture.key, row, "inventory")
                    {
                        inventories.entry(owner).or_default().push(inventory);
                    }
                }
            }
        }
        // Captured inventory JSON need not have appeared in any prior arena
        // input. Intern every value before propagating the open owner.
        let inventory_count = inventories.values().map(Vec::len).sum::<usize>();
        self.charge_bytes(
            inventories
                .len()
                .saturating_mul(128)
                .saturating_add(inventory_count.saturating_mul(std::mem::size_of::<StrId>())),
        );
        let inventories: BTreeMap<OwnerId, Vec<StrId>> = inventories
            .into_iter()
            .map(|(owner, rows)| {
                (
                    owner,
                    rows.into_iter()
                        .map(|inventory| self.arena.intern_str(&inventory))
                        .collect(),
                )
            })
            .collect();
        drop(phase_timing);
        let phase_timing = crate::profiling::scope_with(|| "rust_solver.pending.opened".to_owned());
        // Preserve edge order within each target bucket: the original propagation
        // scanned the ordered edge relation for every node in each snapshot.
        let mut incoming_budget = self.budget.temporary();
        incoming_budget.ensure(self.state.edges.len().saturating_mul(128));
        let mut incoming = BTreeMap::<NodeId, Vec<NodeId>>::new();
        for &(source, target, _, _) in &self.state.edges {
            incoming.entry(target).or_default().push(source);
        }
        // opened(node, boundary, inventory)
        let mut opened = BTreeMap::<NodeId, BTreeSet<(StrId, StrId)>>::new();
        for (index, node) in self.state.nodes.iter().enumerate() {
            let node_id = NodeId::try_from(index).unwrap();
            let owner = self.state.owner(node.owner);
            if owner.open
                && !self
                    .state
                    .complete
                    .contains(&(node.owner, node.namespace, node.name))
            {
                let entries = opened.entry(node_id).or_default();
                if let Some(inventories) = inventories.get(&node.owner) {
                    for &inventory in inventories {
                        entries.insert((self.known.workspace_local, inventory));
                    }
                } else {
                    entries.insert((self.known.workspace_local, self.known.null_json));
                }
            }
            let first = super::state::OpenName {
                owner: node.owner,
                namespace: node.namespace,
                name: node.name,
                reason: 0,
                boundary: 0,
                inventory: 0,
            };
            let last = super::state::OpenName {
                reason: u32::MAX,
                boundary: u32::MAX,
                inventory: u32::MAX,
                ..first.clone()
            };
            for open in self.state.open_names.range(first..=last) {
                if open.reason != self.known.cyclic_expansion
                    && !self
                        .state
                        .complete
                        .contains(&(node.owner, node.namespace, node.name))
                {
                    opened
                        .entry(node_id)
                        .or_default()
                        .insert((open.boundary, open.inventory));
                }
            }
        }
        self.propagate_pending(&mut opened, &incoming, &mut incoming_budget)?;
        drop(phase_timing);
        let phase_timing =
            crate::profiling::scope_with(|| "rust_solver.pending.origins".to_owned());
        // inventory_origins(node) -> gap indices
        let mut origins = BTreeMap::<NodeId, BTreeSet<usize>>::new();
        for (gap_index, gap) in self.state.gaps.iter().enumerate() {
            if gap.gap_kind.map(|kind| self.arena.string(kind)) != Some("open_export_inventory")
                || gap.inventory_owner_module != gap.subject
            {
                continue;
            }
            let Some(subject) = gap.subject else {
                continue;
            };
            let detail = gap
                .detail
                .as_deref()
                .and_then(|detail| serde_json::from_str::<serde_json::Value>(detail).ok());
            if detail
                .as_ref()
                .and_then(|detail| detail.get("reason"))
                .and_then(|value| value.as_str())
                != Some("UnsupportedMacroGeneratedModule")
            {
                continue;
            }
            for (node_index, node) in self.state.nodes.iter().enumerate() {
                let owner = self.state.owner(node.owner);
                if owner.module_path != subject || !owner.open {
                    continue;
                }
                if self
                    .state
                    .complete
                    .contains(&(node.owner, node.namespace, node.name))
                {
                    continue;
                }
                origins
                    .entry(NodeId::try_from(node_index).unwrap())
                    .or_default()
                    .insert(gap_index);
            }
        }
        self.propagate_pending(&mut origins, &incoming, &mut incoming_budget)?;
        let mut inventory_groups = HashMap::<NodeId, HashMap<String, Vec<usize>>>::new();
        for (node, gaps) in &origins {
            for &gap_index in gaps {
                let detail = self.state.gaps[gap_index]
                    .detail
                    .clone()
                    .unwrap_or_else(|| "null".to_owned());
                inventory_groups
                    .entry(*node)
                    .or_default()
                    .entry(detail)
                    .or_default()
                    .push(gap_index);
            }
        }
        for groups in inventory_groups.values_mut() {
            for gaps in groups.values_mut() {
                gaps.sort_unstable();
            }
        }
        drop(phase_timing);
        let phase_timing =
            crate::profiling::scope_with(|| "rust_solver.pending.external".to_owned());
        // external_paths(node) -> import keys
        let mut external_paths = BTreeMap::<NodeId, BTreeSet<super::state::ImportKey>>::new();
        for &(key, namespace) in &self.state.open_sources {
            let Some(import) = self.state.imports.get(&key).copied() else {
                continue;
            };
            if import.is_glob || import.bound_name.is_none() {
                continue;
            }
            let bound = import.bound_name.expect("named import");
            for &(_, destination) in self.state.destinations.range((key, 0)..=(key, u32::MAX)) {
                if let Some(node) = self.state.node_id(destination, namespace, bound) {
                    external_paths.entry(node).or_default().insert(key);
                }
            }
        }
        self.propagate_pending(&mut external_paths, &incoming, &mut incoming_budget)?;
        drop(phase_timing);
        let phase_timing = crate::profiling::scope_with(|| "rust_solver.pending.rows".to_owned());
        let empty = self.known.empty;
        let mut rows = Vec::new();
        let mut row_detail_budgets = Vec::new();
        for (node_index, node) in self.state.nodes.iter().enumerate() {
            let node_id = NodeId::try_from(node_index).unwrap();
            if node.name == self.known.self_ {
                continue;
            }
            let owner = *self.state.owner(node.owner);
            if owner.crate_key != identity
                || (owner.blob_id == 0 && owner.binder_scope == -1)
                || self.state.masks.contains_key(&node.owner)
            {
                continue;
            }
            if self
                .state
                .complete
                .contains(&(node.owner, node.namespace, node.name))
            {
                continue;
            }
            let opened_entries = opened
                .get(&node_id)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(Some)
                .collect::<Vec<_>>();
            let opened_entries = if opened_entries.is_empty() {
                vec![None]
            } else {
                opened_entries
            };
            let mut paths = external_paths
                .get(&node_id)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(|key| self.pending_path_text(key))
                .collect::<Vec<_>>();
            paths.sort();
            let import_paths = paths
                .iter()
                .map(|segments| {
                    serde_json::Value::Array(
                        segments
                            .iter()
                            .map(|segment| serde_json::Value::String(segment.clone()))
                            .collect(),
                    )
                })
                .collect::<Vec<_>>();
            for entry in opened_entries {
                let boundary = entry.map(|(boundary, _)| boundary);
                let inventory = entry
                    .map(|(_, inventory)| inventory)
                    .unwrap_or(self.known.null_json);
                let reason = if entry.is_some() {
                    "OpenBoundary"
                } else {
                    "CyclicExpansion"
                };
                let inventory_value =
                    serde_json::from_str::<serde_json::Value>(self.arena.string(inventory))
                        .unwrap_or(serde_json::Value::Null);
                let group = (boundary == Some(self.known.workspace_local))
                    .then(|| inventory_groups.get(&node_id))
                    .flatten()
                    .and_then(|groups| groups.get(self.arena.string(inventory)))
                    .cloned();
                let subject = format!(
                    "{}::{}",
                    self.arena.string(owner.module_path),
                    self.arena.string(node.name)
                );
                let detail = serde_json::json!({
                    "subject_level": "binding",
                    "reason": reason,
                    "boundary": boundary.map(|boundary| self.arena.string(boundary)),
                    "namespace": self.arena.string(node.namespace),
                    "member_blob": owner.blob_id,
                    "binder_scope": owner.binder_scope,
                    "inventory": inventory_value,
                    "import_paths": import_paths,
                });
                let sources = if owner.blob_id == 0 && owner.binder_scope == 0 {
                    group.unwrap_or_default()
                } else {
                    Vec::new()
                };
                let detail = detail.to_string();
                let block = rows.len() / super::stage1::GAP_DETAIL_CHUNK;
                if row_detail_budgets.len() <= block {
                    row_detail_budgets.push(Some(self.budget.temporary()));
                }
                row_detail_budgets[block]
                    .as_mut()
                    .expect("live pending gap block")
                    .ensure(detail.capacity());
                rows.push((subject, detail, owner, sources));
            }
        }
        let row_count = rows.len();
        for (index, (subject, detail, owner, sources)) in rows.into_iter().enumerate() {
            let inventory_owner_module = if owner.blob_id == 0 && owner.binder_scope == 0 {
                owner.module_path
            } else {
                empty
            };
            let subject = self.arena.intern_str(&subject);
            self.push_gap(super::state::GapRow {
                gap_kind: Some(self.known.open_export_inventory),
                subject: Some(subject),
                detail: Some(detail),
                inventory_owner_module: Some(inventory_owner_module),
                inventory_source_module: None,
                inventory_source_path: None,
                inventory_namespace: None,
                inventory_secondary_namespace: None,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                sources,
            });
            if (index + 1).is_multiple_of(super::stage1::GAP_DETAIL_CHUNK) || index + 1 == row_count
            {
                drop(row_detail_budgets[index / super::stage1::GAP_DETAIL_CHUNK].take());
            }
        }
        drop(phase_timing);
        Ok(())
    }

    // Each relation is an insert-only positive edge closure. The result is
    // retained in BTree order; only newly inserted facts enter the worklist.
    fn propagate_pending<T: Copy + Ord>(
        &self,
        facts: &mut BTreeMap<NodeId, BTreeSet<T>>,
        incoming: &BTreeMap<NodeId, Vec<NodeId>>,
        budget: &mut super::arena::ArenaBudget,
    ) -> Result<()> {
        let count = facts.values().map(BTreeSet::len).sum::<usize>();
        budget.ensure(count.saturating_mul(std::mem::size_of::<(NodeId, T)>() * 2));
        let mut queue = facts
            .iter()
            .flat_map(|(&node, entries)| entries.iter().copied().map(move |value| (node, value)))
            .collect::<Vec<_>>();
        let mut cursor = 0;
        while cursor < queue.len() {
            if cursor % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            let (node, value) = queue[cursor];
            cursor += 1;
            for &source in incoming.get(&node).into_iter().flatten() {
                if facts.entry(source).or_default().insert(value) {
                    budget.ensure(std::mem::size_of::<(NodeId, T)>() * 2);
                    queue.push((source, value));
                }
            }
        }
        Ok(())
    }

    fn pending_path_text(&self, key: super::state::ImportKey) -> Vec<String> {
        let mut segments = self
            .state
            .segments
            .iter()
            .filter(|((segment_key, _), _)| *segment_key == key)
            .map(|((_, ordinal), segment)| (*ordinal, self.arena.string(*segment).to_owned()))
            .collect::<Vec<_>>();
        segments.sort();
        let mut texts = segments
            .into_iter()
            .map(|(_, text)| text)
            .collect::<Vec<_>>();
        if let Some(import) = self.state.imports.get(&key)
            && let Some(imported) = import.imported_name
            && imported != self.known.self_
        {
            texts.push(self.arena.string(imported).to_owned());
        }
        texts
    }

    pub(in crate::analyzer::store) fn subject_names(&self) -> BTreeSet<(OwnerId, StrId, StrId)> {
        let mut names = BTreeSet::new();
        for (owner_index, owner) in self.state.owners.iter().enumerate() {
            if Some(owner.crate_key) == self.identity()
                || owner.blob_id != 0
                || owner.binder_scope != 0
            {
                continue;
            }
            let owner = OwnerId::try_from(owner_index).unwrap();
            names.extend(
                self.state
                    .names
                    .range((owner, 0, 0)..=(owner, u32::MAX, u32::MAX))
                    .copied(),
            );
        }
        names
    }
}

fn hex_upper(key: &[u8; 32]) -> String {
    key.iter().map(|byte| format!("{byte:02X}")).collect()
}

#[cfg(test)]
mod cfg_shadow_tests {
    use super::super::arena::{ArenaBudget, SolverArena};
    use super::super::stage1::{ForeignBridge, Solver};
    use super::super::state::{GapRow, KnownStrings, OpenName};
    use crate::analyzer::store::Result;
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    struct EmptyBridge(crate::CancellationToken);
    impl ForeignBridge for EmptyBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(
            &mut self,
            _: Reader,
            _: &[LookupKey],
        ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead> {
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
                Ok(Vec::new())
            })
        }
        fn promote(&mut self, _: [u8; 32]) -> Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> crate::CancellationToken {
            self.0.clone()
        }
    }

    #[test]
    fn cfg_shadow_respects_scope_and_namespaces() {
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let identity = arena.intern_key(&[1; 32]);
        arena.identity = Some(identity);
        let module = arena.intern_str("crate");
        let name = arena.intern_str("shadow");
        let subject = arena.intern_str("crate::shadow");
        let kind = arena.intern_str("unknown_activation");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let owner = solver.state.insert_owner(identity, module, 0, 0, None);
        solver.state.open_names.insert(OpenName {
            owner,
            namespace: solver.known.type_,
            name,
            reason: solver.known.open_boundary,
            boundary: solver.known.workspace_local,
            inventory: solver.known.null_json,
        });
        let mut gaps_by_subject = std::collections::HashMap::new();
        for (detail, namespace, secondary, expected) in [
            (r#"{"subject_level":"binding"}"#, None, None, true),
            (r#"{"subject_level":"binding"}"#, Some("type"), None, true),
            (r#"{"subject_level":"binding"}"#, Some("value"), None, false),
            (
                r#"{"subject_level":"binding"}"#,
                Some("value"),
                Some("type"),
                true,
            ),
            (r#"{"subject_level":"module"}"#, None, None, false),
            (r#"{}"#, None, None, false),
        ] {
            solver.state.gaps.clear();
            let ns = namespace.map(|value| solver.arena.intern_str(value));
            let secondary = secondary.map(|value| solver.arena.intern_str(value));
            solver.state.gaps.push(GapRow {
                gap_kind: Some(kind),
                subject: Some(subject),
                detail: Some(detail.to_owned()),
                inventory_owner_module: None,
                inventory_source_module: None,
                inventory_source_path: None,
                inventory_namespace: ns,
                inventory_secondary_namespace: secondary,
                inventory_binding_name: None,
                inventory_visibility: None,
                inventory_extra: 0,
                sources: Vec::new(),
            });
            gaps_by_subject.clear();
            if ns.is_none()
                || ns == Some(solver.known.type_)
                || secondary == Some(solver.known.type_)
            {
                gaps_by_subject.insert("crate::shadow".to_owned(), vec![0]);
            }
            assert_eq!(
                solver
                    .cfg_unknown_shadow(owner, name, &gaps_by_subject)
                    .unwrap(),
                expected,
                "case {detail} {namespace:?}"
            );
        }
        solver.state.gaps[0].detail = Some("{".to_owned());
        assert!(
            solver
                .cfg_unknown_shadow(owner, name, &gaps_by_subject)
                .is_err()
        );
    }

    #[test]
    fn ambiguous_glob_gaps_keep_all_placements_and_extra_flags() {
        use super::super::arena::{ExtraInputCell, ExtraInputRow};
        use super::super::state::{BindingImport, ImportKey};

        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let unit = arena.intern_key(&[1; 32]);
        arena.identity = Some(unit);
        let module = arena.intern_str("crate");
        let relation = arena.intern_str("cr_member_imports");
        let columns: Vec<_> = ["blob_id", "import_ordinal", "module_path", "rel_path"]
            .into_iter()
            .map(|name| arena.intern_str(name))
            .collect();
        arena.extra_input_columns.insert(relation, columns);
        for path in [Some("src/z.rs"), Some("src/a.rs"), Some("src/a.rs"), None] {
            let path = path.map(|value| arena.intern_str(value));
            arena.extra_inputs.push(ExtraInputRow {
                relation,
                cells: vec![
                    ExtraInputCell::Int(7),
                    ExtraInputCell::Int(1),
                    ExtraInputCell::Text(module),
                    path.map_or(ExtraInputCell::Null, ExtraInputCell::Text),
                ],
            });
        }
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = EmptyBridge(crate::CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let owner = solver.state.insert_owner(unit, module, 0, 0, None);
        for (ordinal, is_glob) in [(1, true), (2, true), (3, false)] {
            let key = ImportKey {
                blob_id: 7,
                import_ordinal: ordinal,
                module_path: module,
            };
            solver.state.unproven_paths.insert(key);
            solver.state.imports.insert(
                key,
                BindingImport {
                    blob_id: 7,
                    import_ordinal: ordinal,
                    module_path: module,
                    owner,
                    is_glob,
                    bound_name: None,
                    imported_name: None,
                    visibility: solver.known.public,
                    restricted_module_path: None,
                    segments: 1,
                    is_extern_crate: false,
                },
            );
        }
        solver.unproven_glob_gaps().unwrap();
        let mut actual = solver
            .state
            .gaps
            .iter()
            .map(|gap| {
                let detail: serde_json::Value =
                    serde_json::from_str(gap.detail.as_deref().unwrap()).unwrap();
                assert_eq!(detail["subject_level"], "module");
                assert_eq!(detail["reason"], "AmbiguousGlobSource");
                (
                    detail["import_ordinal"].as_i64().unwrap(),
                    gap.inventory_source_path
                        .map(|id| solver.arena.string(id).to_owned()),
                    gap.inventory_extra,
                )
            })
            .collect::<Vec<_>>();

        actual.sort();
        assert_eq!(
            actual,
            vec![
                (1, None, 0),
                (1, Some("src/a.rs".into()), 1),
                (1, Some("src/a.rs".into()), 1),
                (1, Some("src/z.rs".into()), 1),
                (2, None, 0),
            ]
        );
        assert_eq!(actual.len(), 5);
    }
}

#[cfg(test)]
mod uncertain_index_tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::super::arena::{ArenaBudget, SolverArena};
    use super::super::stage1::{CapturedRead, ForeignBridge, Solver};
    use super::super::state::{BindingImport, ImportKey, KnownStrings, TargetKey, TargetValue};
    use crate::analyzer::store::Result;
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    const BULK_NODES: usize = 2000;
    /// What `uncertain` charges for the reverse index over the bulk nodes alone.
    const INDEX_BYTES: u64 = BULK_NODES as u64 * 32;

    /// Records the owner's accounted bytes when `uncertain` asks for its
    /// foreign capture.
    struct RecordingBridge {
        owner: RetentionBudget,
        at_capture: Arc<AtomicU64>,
    }
    impl ForeignBridge for RecordingBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(&mut self, reader: Reader, keys: &[LookupKey]) -> Result<CapturedRead> {
            assert_eq!(reader, Reader::Uncertain);
            assert!(!keys.is_empty());
            self.at_capture
                .store(self.owner.accounted_bytes(), Ordering::SeqCst);
            Ok(CapturedRead::empty())
        }
        fn promote(&mut self, _: [u8; 32]) -> Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> crate::CancellationToken {
            crate::CancellationToken::default()
        }
    }

    struct Run {
        before: u64,
        at_capture: u64,
        peak: u64,
        uncertain: usize,
        expected: usize,
    }

    /// Run `uncertain` over a solver with `BULK_NODES` nodes. With `partial`, one
    /// lookup reads a glob-reexported name whose targets differ in visibility.
    fn run(partial: bool) -> Run {
        let owner = RetentionBudget::for_test_capacity(64 * 1024 * 1024);
        let mut arena = SolverArena::new(&owner);
        let local = arena.intern_key(&[1; 32]);
        arena.identity = Some(local);
        let foreign = arena.intern_key(&[2; 32]);
        let local_module = arena.intern_str("crate");
        let foreign_module = arena.intern_str("dep");
        let name = arena.intern_str("Foo");
        let glob_reexport = arena.intern_str("glob_reexport");
        let private = arena.intern_str("private");
        let known = KnownStrings::intern(&mut arena);
        let namespace = known.type_;
        let public = known.public;
        let at_capture = Arc::new(AtomicU64::new(u64::MAX));
        let mut bridge = RecordingBridge {
            owner: owner.clone(),
            at_capture: at_capture.clone(),
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&owner), &mut bridge);
        let consumer = solver.state.insert_owner(local, local_module, 0, 0, None);
        let provider = solver
            .state
            .insert_owner(foreign, foreign_module, 0, 0, None);
        solver.state.insert_name(provider, namespace, name);
        for index in 0..BULK_NODES {
            let bulk = solver.arena.intern_str(&format!("bulk{index}"));
            solver
                .state
                .insert_node(solver.arena, consumer, namespace, bulk);
        }
        let consumer_node = solver
            .state
            .insert_node(solver.arena, consumer, namespace, name);
        let provider_node = solver
            .state
            .insert_node(solver.arena, provider, namespace, name);
        solver
            .state
            .edges
            .insert((consumer_node, provider_node, false, true));
        let mut expected = BTreeSet::new();
        for (target_name, visibility) in [("A", public), ("B", private)] {
            let target_name = solver.arena.intern_str(target_name);
            solver.state.targets.insert(
                TargetKey {
                    owner: provider,
                    namespace,
                    name,
                    target_crate_key: foreign,
                    target_module_path: foreign_module,
                    target_name,
                },
                TargetValue {
                    declaration_blob_id: None,
                    declaration_site: None,
                    origin: glob_reexport,
                    visibility,
                    restricted_module_path: None,
                },
            );
            expected.insert((consumer_node, foreign, foreign_module, target_name));
        }
        if partial {
            let key = ImportKey {
                blob_id: 1,
                import_ordinal: 0,
                module_path: local_module,
            };
            solver.state.imports.insert(
                key,
                BindingImport {
                    blob_id: 1,
                    import_ordinal: 0,
                    module_path: local_module,
                    owner: consumer,
                    is_glob: true,
                    bound_name: None,
                    imported_name: None,
                    visibility: public,
                    restricted_module_path: None,
                    segments: 1,
                    is_extern_crate: false,
                },
            );
            solver
                .state
                .lookups
                .insert((key, 0, provider, namespace, name));
        }
        assert_eq!(solver.visibility_read_groups().len(), usize::from(partial));
        let before = owner.accounted_bytes();
        owner.reset_accounted_peak();
        solver.uncertain().unwrap();
        let peak = owner.accounted_peak_bytes();
        let actual: BTreeSet<_> = solver.state.uncertain.iter().copied().collect();
        if partial {
            assert_eq!(actual, expected, "the partial endpoints become uncertain");
        } else {
            assert!(actual.is_empty(), "{actual:?}");
        }
        Run {
            before,
            at_capture: at_capture.load(Ordering::SeqCst),
            peak,
            uncertain: actual.len(),
            expected: if partial { expected.len() } else { 0 },
        }
    }

    #[test]
    fn empty_partials_build_and_charge_no_reverse_index() {
        let run = run(false);
        assert_eq!(run.uncertain, run.expected);
        assert_eq!(run.at_capture, run.before);
        assert!(
            run.peak < run.before + INDEX_BYTES,
            "peak {} must stay below the {INDEX_BYTES} byte index charge over {}",
            run.peak,
            run.before
        );
    }

    /// Mixed-visibility glob reexport partials still mark their endpoints
    /// uncertain, charge the reverse index, and release it before the capture.
    #[test]
    fn partials_charge_the_reverse_index_and_release_it_before_capture() {
        let run = run(true);
        assert_eq!(run.uncertain, run.expected);
        assert!(
            run.peak >= run.before + INDEX_BYTES,
            "peak {} must include the {INDEX_BYTES} byte index charge over {}",
            run.peak,
            run.before
        );
        assert_eq!(
            run.at_capture, run.before,
            "the index charge is released before the foreign capture"
        );
    }
}
