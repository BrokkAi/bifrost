//! Binding-authority certificate propagation over settled solver relations.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::arena::ArenaBudget;
use super::state::{NodeId, SolverState};
use crate::analyzer::semantic::CancellationToken;
use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};
use crate::analyzer::store::{Result, StoreError};
use brokk_bifrost_core::retention_budget::RetentionBudget;

/// Canonical foreign authority lookups retain their charge through publication.
pub(in crate::analyzer::store) struct AuthorityWitnesses {
    // Stable order makes foreign authority requests deterministic.
    sets: BTreeMap<Reader, BTreeSet<LookupKey>>,
    _budget: ArenaBudget,
}

fn add_key(
    budget: &mut ArenaBudget,
    sets: &mut BTreeMap<Reader, BTreeSet<LookupKey>>,
    reader: Reader,
    key: LookupKey,
) {
    budget.ensure(key.retained_bytes().saturating_add(128));
    sets.entry(reader).or_default().insert(key);
}

impl super::stage1::Solver<'_> {
    /// Capture the two foreign authority families determined by settled owners
    /// and nodes. Alternatives are added after provenance has settled.
    pub(in crate::analyzer::store) fn derive_authority_witnesses(
        &mut self,
        owner: &RetentionBudget,
    ) -> Result<AuthorityWitnesses> {
        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let mut budget = ArenaBudget::new(owner);
        let mut built = BTreeMap::new();
        for (index, row) in self.state.owners.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if row.crate_key == identity || row.blob_id != 0 || row.binder_scope != 0 {
                continue;
            }
            budget.ensure(self.arena.string(row.module_path).len());
            add_key(
                &mut budget,
                &mut built,
                Reader::AuthorityBlockers,
                LookupKey::Module {
                    unit_key: *self.arena.key(row.crate_key),
                    module_path: self.arena.string(row.module_path).to_owned(),
                },
            );
        }
        for (index, node) in self.state.nodes.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let row = self.state.owner(node.owner);
            if row.crate_key == identity
                || row.blob_id != 0
                || row.binder_scope != 0
                || (node.namespace != self.known.type_ && node.namespace != self.known.value)
            {
                continue;
            }
            budget.ensure(
                self.arena.string(row.module_path).len()
                    + self.arena.string(node.namespace).len()
                    + self.arena.string(node.name).len(),
            );
            add_key(
                &mut budget,
                &mut built,
                Reader::ExplicitNames,
                self.name_key(row.crate_key, row.module_path, node.namespace, node.name),
            );
        }
        Ok(AuthorityWitnesses {
            sets: built,
            _budget: budget,
        })
    }
}

/// Final authority-alternative demands and their retained charge.
pub(in crate::analyzer::store) type ForeignAlternativeKey = (
    super::arena::KeyId,
    super::arena::StrId,
    super::arena::StrId,
    super::arena::StrId,
);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::analyzer::store) struct ForeignGeneratedAlternative {
    pub declaration_blob: Option<i64>,
    pub declaration_id: Option<i64>,
    pub exact_fqn: Option<super::arena::StrId>,
    pub occurrences: i64,
}

pub(in crate::analyzer::store) struct AuthorityAlternativeWitnesses {
    keys: BTreeSet<LookupKey>,
    generated: HashMap<ForeignAlternativeKey, Vec<ForeignGeneratedAlternative>>,
    _budget: ArenaBudget,
}
impl AuthorityAlternativeWitnesses {
    pub(in crate::analyzer::store) fn keys(&self) -> &BTreeSet<LookupKey> {
        &self.keys
    }
    pub(in crate::analyzer::store) fn generated(
        &self,
        key: ForeignAlternativeKey,
    ) -> &[ForeignGeneratedAlternative] {
        self.generated.get(&key).map_or(&[], Vec::as_slice)
    }
}

impl super::stage1::Solver<'_> {
    /// Capture foreign alternatives after exact binding provenance has settled.
    pub(in crate::analyzer::store) fn derive_authority_alternatives(
        &mut self,
        provenance: &super::routes_and_imports::ProvenanceRows,
        owner: &RetentionBudget,
    ) -> Result<AuthorityAlternativeWitnesses> {
        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let mut budget = ArenaBudget::new(owner);
        let mut built = BTreeMap::new();
        for row in provenance.rows() {
            self.foreign.check_cancelled()?;
            if row.target_unit == identity || row.name == self.known.self_ {
                continue;
            }
            let key = self.name_key(
                row.target_unit,
                row.target_module,
                row.namespace,
                row.target_name,
            );
            add_key(&mut budget, &mut built, Reader::AuthorityAlternatives, key);
        }
        for (index, (&target, value)) in self.state.targets.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if self.state.owner(target.owner).crate_key != identity
                || target.target_crate_key == identity
                || target.name == self.known.self_
                || value.origin != self.known.reexport
            {
                continue;
            }
            let Some(node) = self
                .state
                .node_id(target.owner, target.namespace, target.name)
            else {
                continue;
            };
            let endpoint = (
                node,
                target.target_crate_key,
                target.target_module_path,
                target.target_name,
            );
            if !self.state.certain.contains(&endpoint)
                || self.state.unproven.contains(&node)
                || self.state.unproven_endpoints.contains(&endpoint)
            {
                continue;
            }
            let key = self.name_key(
                target.target_crate_key,
                target.target_module_path,
                target.namespace,
                target.target_name,
            );
            add_key(&mut budget, &mut built, Reader::AuthorityAlternatives, key);
        }
        // The declaration witness arm is local by construction: both module
        // declarations and lexical seeds target their owning crate. Fail closed
        // if an inconsistent settled state violates that invariant.
        for (index, (target, value)) in self.state.targets.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if self.state.owner(target.owner).crate_key == identity
                && value.origin == self.known.declaration
                && target.target_crate_key != identity
            {
                return Err(StoreError::corrupt(
                    "foreign endpoint on local declaration authority",
                ));
            }
        }
        let keys = built
            .remove(&Reader::AuthorityAlternatives)
            .unwrap_or_default();
        for key in &keys {
            budget.ensure(key.retained_bytes().saturating_add(64));
        }
        let captures = self.capture(
            Reader::AuthorityAlternatives,
            keys.iter().cloned().collect(),
        )?;
        let mut generated =
            HashMap::<ForeignAlternativeKey, Vec<ForeignGeneratedAlternative>>::new();
        for witness in &captures {
            for capture in &witness.captures {
                if capture.rows.is_empty() {
                    continue;
                }
                let LookupKey::Name {
                    unit_key,
                    module_path,
                    namespace,
                    name,
                } = &capture.key
                else {
                    return Err(StoreError::corrupt(
                        "foreign authority alternative has a non-name key",
                    ));
                };
                let unit = self
                    .arena
                    .find_key(unit_key)
                    .ok_or_else(|| StoreError::corrupt("foreign authority unit is not interned"))?;
                let module = self.arena.find_str(module_path).ok_or_else(|| {
                    StoreError::corrupt("foreign authority module is not interned")
                })?;
                let namespace_id = self.arena.find_str(namespace).ok_or_else(|| {
                    StoreError::corrupt("foreign authority namespace is not interned")
                })?;
                let name_id = self
                    .arena
                    .find_str(name)
                    .ok_or_else(|| StoreError::corrupt("foreign authority name is not interned"))?;
                for row in &capture.rows {
                    self.foreign.check_cancelled()?;
                    let reader = Reader::AuthorityAlternatives;
                    if self
                        .row_value(reader, &capture.key, row, "module_path")
                        .and_then(serde_json::Value::as_str)
                        != Some(module_path.as_str())
                        || self
                            .row_value(reader, &capture.key, row, "namespace")
                            .and_then(serde_json::Value::as_str)
                            != Some(namespace.as_str())
                        || self
                            .row_value(reader, &capture.key, row, "name")
                            .and_then(serde_json::Value::as_str)
                            != Some(name.as_str())
                    {
                        return Err(StoreError::corrupt(
                            "foreign authority generated name does not match its key",
                        ));
                    }
                    let declaration_blob = self.row_int(reader, &capture.key, row, "blob_id");
                    let declaration_id = self.row_int(reader, &capture.key, row, "declaration_id");
                    let occurrences = self
                        .row_int(reader, &capture.key, row, "occurrences")
                        .ok_or_else(|| {
                            StoreError::corrupt("foreign generated name lacks occurrences")
                        })?;
                    let exact_fqn = self.row_text(reader, &capture.key, row, "exact_fqn");
                    let exact_fqn = exact_fqn
                        .as_deref()
                        .map(|value| self.arena.intern_str(value));
                    budget.ensure(2 * (std::mem::size_of::<ForeignGeneratedAlternative>() + 64));
                    generated
                        .entry((unit, module, namespace_id, name_id))
                        .or_default()
                        .push(ForeignGeneratedAlternative {
                            declaration_blob,
                            declaration_id,
                            exact_fqn,
                            occurrences,
                        });
                }
            }
        }
        budget.ensure(keys.len().saturating_mul(64));
        let completed: BTreeSet<_> = captures
            .iter()
            .flat_map(|witness| witness.captures.iter().map(|capture| &capture.key))
            .collect();
        if keys.iter().any(|key| !completed.contains(key)) {
            return Err(StoreError::corrupt(
                "DemandsChanged: authority alternative read did not complete",
            ));
        }
        Ok(AuthorityAlternativeWitnesses {
            keys,
            generated,
            _budget: budget,
        })
    }
}

/// Positive explicit-name seeds, prior to blocker propagation.
pub(in crate::analyzer::store) struct ExplicitNameSeeds {
    names: HashSet<NodeId>,
    _budget: ArenaBudget,
}

/// The logical authority alternative before provider placement and summary
/// coordinates are resolved. Every field is an interned or scalar value.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::analyzer::store) enum AlternativeOrigin {
    Declaration,
    NamedImport,
    Glob,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::analyzer::store) struct AlternativeWitness {
    pub owner: super::state::OwnerId,
    pub namespace: super::arena::StrId,
    pub name: super::arena::StrId,
    pub target_unit: super::arena::KeyId,
    pub target_module: super::arena::StrId,
    pub target_name: super::arena::StrId,
    pub declaration_blob: Option<i64>,
    pub declaration_site: Option<i64>,
    pub origin: AlternativeOrigin,
    pub visibility: super::arena::StrId,
    pub restriction: Option<super::arena::StrId>,
    pub provider: Option<super::state::OwnerId>,
    pub glob_visibility: Option<super::arena::StrId>,
    pub glob_restriction: Option<super::arena::StrId>,
}

pub(in crate::analyzer::store) struct AlternativeWitnesses {
    rows: HashSet<AlternativeWitness>,
    _budget: ArenaBudget,
}
impl AlternativeWitnesses {
    pub(in crate::analyzer::store) fn rows(&self) -> &HashSet<AlternativeWitness> {
        &self.rows
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::analyzer::store) struct PlacedAlternativeWitness {
    pub witness: AlternativeWitness,
    /// Absent glob placements publish the empty source path and digest;
    /// non-glob witnesses publish SQL NULL for both provider columns.
    pub provider_path: Option<super::arena::StrId>,
    pub provider_scope: Option<[u8; 32]>,
}

pub(in crate::analyzer::store) struct PlacedAlternativeWitnesses {
    rows: HashSet<PlacedAlternativeWitness>,
    _budget: ArenaBudget,
}
impl PlacedAlternativeWitnesses {
    pub(in crate::analyzer::store) fn rows(&self) -> &HashSet<PlacedAlternativeWitness> {
        &self.rows
    }
}

impl super::stage1::Solver<'_> {
    /// Apply the production LEFT JOINs for glob provider member and scope
    /// coordinates without dropping duplicate source placements.
    pub(in crate::analyzer::store) fn place_alternative_witnesses(
        &self,
        witnesses: &AlternativeWitnesses,
        owner: &RetentionBudget,
    ) -> Result<PlacedAlternativeWitnesses> {
        use super::arena::{ExtraInputCell, StrId};
        self.foreign.check_cancelled()?;
        let mut scratch = ArenaBudget::new(owner);
        scratch.ensure(self.arena.members.len().saturating_mul(128));
        let mut members = HashMap::<(i64, StrId), Vec<StrId>>::new();
        for (index, member) in self.arena.members.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            members
                .entry((self.arena.blob_store_id(member.blob_id), member.module_path))
                .or_default()
                .push(member.rel_path);
        }
        let (columns, rows) = self
            .extra_rows("main.resolution_node_catalog")
            .ok_or_else(|| StoreError::corrupt("Rust authority lacks staged resolution nodes"))?;
        let mut scopes = HashMap::<(i64, i64), [u8; 32]>::new();
        for (index, row) in rows.enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let (Some(blob), Some(scope)) = (
                self.cell_int(columns, row, "blob_id"),
                self.cell_int(columns, row, "source_scope"),
            ) else {
                continue;
            };
            let Some(ExtraInputCell::Blob(digest)) = self.cell(columns, row, "identity_digest")
            else {
                return Err(StoreError::corrupt("invalid Rust provider scope identity"));
            };
            let digest: [u8; 32] = digest
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::corrupt("invalid Rust provider scope identity length"))?;
            scratch.ensure(128);
            if scopes.insert((blob, scope), digest).is_some() {
                return Err(StoreError::corrupt(
                    "duplicate Rust provider scope identity",
                ));
            }
        }
        let mut budget = ArenaBudget::new(owner);
        let mut output = HashSet::new();
        for (index, &witness) in witnesses.rows().iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let mut add = |provider_path, provider_scope| {
                let row = PlacedAlternativeWitness {
                    witness,
                    provider_path,
                    provider_scope,
                };
                if !output.contains(&row) {
                    budget.ensure(2 * std::mem::size_of::<PlacedAlternativeWitness>() + 64);
                    output.insert(row);
                }
            };
            let Some(provider_id) = witness.provider else {
                add(None, None);
                continue;
            };
            let provider = self.state.owner(provider_id);
            let scope = scopes
                .get(&(provider.blob_id, provider.binder_scope))
                .copied();
            let paths = (provider.blob_id != 0)
                .then(|| members.get(&(provider.blob_id, provider.module_path)))
                .flatten();
            if let Some(paths) = paths {
                for (path_index, &path) in paths.iter().enumerate() {
                    if path_index % 1024 == 0 {
                        self.foreign.check_cancelled()?;
                    }
                    add(Some(path), scope);
                }
            } else {
                add(None, scope);
            }
        }
        Ok(PlacedAlternativeWitnesses {
            rows: output,
            _budget: budget,
        })
    }
}

impl super::stage1::Solver<'_> {
    /// Reconstruct declaration and admitted first-hop authority alternatives.
    pub(in crate::analyzer::store) fn derive_alternative_witnesses(
        &mut self,
        cfg: &str,
        provenance: &super::routes_and_imports::ProvenanceRows,
        owner: &RetentionBudget,
    ) -> Result<AlternativeWitnesses> {
        use super::state::{TargetKey, TargetValue};

        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let local_seeds = self.local_declaration_seeds(cfg, owner)?;
        let mut budget = ArenaBudget::new(owner);
        let mut rows = HashSet::new();
        let make = |key: TargetKey,
                    value: TargetValue,
                    origin,
                    provider,
                    glob_visibility,
                    glob_restriction| AlternativeWitness {
            owner: key.owner,
            namespace: key.namespace,
            name: key.name,
            target_unit: key.target_crate_key,
            target_module: key.target_module_path,
            target_name: key.target_name,
            declaration_blob: value.declaration_blob_id,
            declaration_site: value.declaration_site,
            origin,
            visibility: value.visibility,
            restriction: value.restricted_module_path,
            provider,
            glob_visibility,
            glob_restriction,
        };
        let mut add = |row: AlternativeWitness| {
            if !rows.contains(&row) {
                budget.ensure(std::mem::size_of::<AlternativeWitness>() + 64);
                rows.insert(row);
            }
        };
        let exact = |key: &TargetKey| {
            let Some(node) = self.state.node_id(key.owner, key.namespace, key.name) else {
                return false;
            };
            let endpoint = (
                node,
                key.target_crate_key,
                key.target_module_path,
                key.target_name,
            );
            self.state.certain.contains(&endpoint)
                && !self.state.unproven.contains(&node)
                && !self.state.unproven_endpoints.contains(&endpoint)
        };
        for (index, (&key, &value)) in self.state.targets.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let own = self.state.owner(key.owner);
            if own.crate_key != identity || !exact(&key) {
                continue;
            }
            if value.origin == self.known.declaration {
                let seeded = value
                    .declaration_blob_id
                    .zip(value.declaration_site)
                    .is_some_and(|(blob, site)| {
                        local_seeds.rows().contains(&(
                            key.owner,
                            key.namespace,
                            key.name,
                            blob,
                            site,
                        ))
                    });
                if own.blob_id == 0 || seeded {
                    add(make(
                        key,
                        value,
                        AlternativeOrigin::Declaration,
                        None,
                        None,
                        None,
                    ));
                }
            }
            if value.origin == self.known.reexport {
                add(make(
                    key,
                    value,
                    AlternativeOrigin::NamedImport,
                    None,
                    None,
                    None,
                ));
            }
        }
        for (index, row) in provenance.rows().iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(source) = self.state.imports.get(&row.import) else {
                continue;
            };
            let key = TargetKey {
                owner: source.owner,
                namespace: row.namespace,
                name: row.name,
                target_crate_key: row.target_unit,
                target_module_path: row.target_module,
                target_name: row.target_name,
            };
            let Some(&value) = self.state.targets.get(&key) else {
                continue;
            };
            if !exact(&key) {
                continue;
            }
            let (origin, provider, glob_visibility, glob_restriction) = if source.is_glob {
                (
                    AlternativeOrigin::Glob,
                    Some(row.provider),
                    Some(source.visibility),
                    source.restricted_module_path,
                )
            } else {
                (AlternativeOrigin::NamedImport, None, None, None)
            };
            add(make(
                key,
                value,
                origin,
                provider,
                glob_visibility,
                glob_restriction,
            ));
        }
        Ok(AlternativeWitnesses {
            rows,
            _budget: budget,
        })
    }
}

fn add_explicit_seed(budget: &mut ArenaBudget, names: &mut HashSet<NodeId>, node: NodeId) {
    if !names.contains(&node) {
        budget.ensure(std::mem::size_of::<NodeId>() + 64);
        names.insert(node);
    }
}

impl super::stage1::Solver<'_> {
    /// Construct explicit-name candidates before the negative blocker stratum.
    pub(in crate::analyzer::store) fn derive_explicit_name_seeds(
        &mut self,
        witnesses: &AuthorityWitnesses,
        owner: &RetentionBudget,
    ) -> Result<ExplicitNameSeeds> {
        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let mut budget = ArenaBudget::new(owner);
        let mut scratch_budget = ArenaBudget::new(owner);
        let mut names = HashSet::new();
        for (index, (target, value)) in self.state.targets.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let owner = self.state.owner(target.owner);
            if owner.crate_key != identity
                || value.origin != self.known.declaration
                || (target.namespace != self.known.type_ && target.namespace != self.known.value)
                || (value.visibility == self.known.restricted
                    && value.restricted_module_path.is_none())
            {
                continue;
            }
            if owner.blob_id != 0
                && !value
                    .declaration_blob_id
                    .zip(value.declaration_site)
                    .is_some_and(|witness| self.state.local_seed_witnesses.contains(&witness))
            {
                continue;
            }
            if let Some(node) = self
                .state
                .node_id(target.owner, target.namespace, target.name)
            {
                add_explicit_seed(&mut budget, &mut names, node);
            }
        }
        for (index, (&key, source)) in self.state.imports.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if source.is_glob
                || key.import_ordinal < 0
                || (source.visibility == self.known.restricted
                    && source.restricted_module_path.is_none())
            {
                continue;
            }
            let Some(name) = source.bound_name else {
                continue;
            };
            for namespace in [self.known.type_, self.known.value] {
                if self.state.import_complete.contains(&(key, namespace))
                    && self.state.import_present.contains(&(key, namespace))
                    && let Some(node) = self.state.node_id(source.owner, namespace, name)
                {
                    add_explicit_seed(&mut budget, &mut names, node);
                }
            }
        }
        for key in witnesses
            .sets
            .get(&Reader::ExplicitNames)
            .into_iter()
            .flatten()
        {
            scratch_budget.ensure(key.retained_bytes().saturating_add(64).saturating_mul(2));
        }
        let keys: Vec<_> = witnesses
            .sets
            .get(&Reader::ExplicitNames)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        let expected: HashSet<_> = keys.iter().cloned().collect();
        let captured = self.capture(Reader::ExplicitNames, keys)?;
        let mut completed = HashSet::new();
        for witness in &captured {
            for capture in &witness.captures {
                scratch_budget.ensure(capture.key.retained_bytes().saturating_add(64));
                completed.insert(capture.key.clone());
                let LookupKey::Name {
                    unit_key,
                    module_path,
                    namespace,
                    name,
                } = &capture.key
                else {
                    return Err(StoreError::corrupt(
                        "explicit authority capture is not a name",
                    ));
                };
                for row in &capture.rows {
                    let present = self
                        .row_int(Reader::ExplicitNames, &capture.key, row, "present")
                        .ok_or_else(|| {
                            StoreError::corrupt("explicit authority capture lacks present")
                        })?;
                    if present == 0 {
                        continue;
                    }
                    let (Some(unit), Some(module), Some(namespace), Some(name)) = (
                        self.arena.find_key(unit_key),
                        self.arena.find_str(module_path),
                        self.arena.find_str(namespace),
                        self.arena.find_str(name),
                    ) else {
                        return Err(StoreError::corrupt(
                            "explicit authority capture has an unknown key",
                        ));
                    };
                    let Some(owner) = self.state.owner_by_key(unit, module, 0, 0) else {
                        return Err(StoreError::corrupt(
                            "explicit authority capture has no module owner",
                        ));
                    };
                    if let Some(node) = self.state.node_id(owner, namespace, name) {
                        add_explicit_seed(&mut budget, &mut names, node);
                    }
                }
            }
        }
        if completed != expected {
            return Err(StoreError::corrupt(
                "DemandsChanged: explicit authority seed capture is incomplete",
            ));
        }
        Ok(ExplicitNameSeeds {
            names,
            _budget: budget,
        })
    }
}

/// Compact authority blocker evidence. `inventory_gap` is an attempt-local
/// index into the arena's combined input and derived gap records.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::analyzer::store) struct AuthorityBlocker {
    pub owner: super::state::OwnerId,
    pub namespace: super::arena::StrId,
    pub name: super::arena::StrId,
    pub reason: super::arena::StrId,
    pub boundary: super::arena::StrId,
    pub evidence_unit: super::arena::KeyId,
    pub evidence_module: super::arena::StrId,
    pub evidence_path: super::arena::StrId,
    pub evidence_kind: super::arena::StrId,
    pub evidence_key: i64,
    pub owner_gap: bool,
    pub evidence_reason: super::arena::StrId,
    pub evidence_name: super::arena::StrId,
    pub evidence_namespace: super::arena::StrId,
    pub evidence_occurrences: i64,
    pub inventory_gap: Option<usize>,
    pub inventory_only: bool,
}

pub(in crate::analyzer::store) struct AuthorityBlockers {
    rows: HashSet<AuthorityBlocker>,
    _budget: ArenaBudget,
}
impl AuthorityBlockers {
    pub(in crate::analyzer::store) fn rows(&self) -> &HashSet<AuthorityBlocker> {
        &self.rows
    }
}

/// Carry owner-wide blocker evidence backwards through the settled glob graph.
/// Only owner_gap changes on an inherited row; all evidence and origin links
/// survive, including when an SCC reaches its own original owner again.
pub(in crate::analyzer::store) fn propagate_owner_blockers(
    input: impl IntoIterator<Item = AuthorityBlocker>,
    globs: &BTreeSet<(super::state::OwnerId, super::state::OwnerId)>,
    empty: super::arena::StrId,
    owner: &RetentionBudget,
    cancellation: &CancellationToken,
) -> Result<AuthorityBlockers> {
    super::check_cancellation(cancellation, "Rust authority blocker propagation cancelled")?;
    let mut scratch = ArenaBudget::new(owner);
    let mut retained = ArenaBudget::new(owner);
    scratch.ensure(globs.len().saturating_mul(
        std::mem::size_of::<(super::state::OwnerId, Vec<super::state::OwnerId>)>() + 96,
    ));
    let mut reverse = HashMap::<super::state::OwnerId, Vec<super::state::OwnerId>>::new();
    for (index, &(consumer, provider)) in globs.iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(
                cancellation,
                "Rust authority blocker propagation cancelled",
            )?;
        }
        reverse.entry(provider).or_default().push(consumer);
    }
    let mut rows = HashSet::new();
    let mut work = Vec::new();
    for (index, row) in input.into_iter().enumerate() {
        if index % 1024 == 0 {
            super::check_cancellation(
                cancellation,
                "Rust authority blocker propagation cancelled",
            )?;
        }
        if !rows.contains(&row) {
            retained.ensure(std::mem::size_of::<AuthorityBlocker>() + 64);
            rows.insert(row);
            if row.name == empty {
                scratch.ensure(2 * std::mem::size_of::<AuthorityBlocker>());
                work.push(row);
            }
        }
    }
    let mut visits = 0usize;
    while let Some(row) = work.pop() {
        for &consumer in reverse.get(&row.owner).into_iter().flatten() {
            visits = visits.wrapping_add(1);
            if visits.is_multiple_of(1024) {
                super::check_cancellation(
                    cancellation,
                    "Rust authority blocker propagation cancelled",
                )?;
            }
            let inherited = AuthorityBlocker {
                owner: consumer,
                owner_gap: false,
                ..row
            };
            if !rows.contains(&inherited) {
                retained.ensure(std::mem::size_of::<AuthorityBlocker>() + 64);
                scratch.ensure(2 * std::mem::size_of::<AuthorityBlocker>());
                rows.insert(inherited);
                work.push(inherited);
            }
        }
    }
    Ok(AuthorityBlockers {
        rows,
        _budget: retained,
    })
}

impl super::stage1::Solver<'_> {
    fn blocker_text(
        &mut self,
        key: &LookupKey,
        row: &crate::analyzer::store::rust_crates::derivation::foreign_capture::CapturedRow,
        column: &str,
    ) -> Result<super::arena::StrId> {
        let text = self
            .row_value(Reader::AuthorityBlockers, key, row, column)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                StoreError::corrupt(format!("foreign authority blocker lacks {column}"))
            })?;
        Ok(self.arena.intern_str(text))
    }

    /// Decode captured foreign owner-wide blockers and carry them through globs.
    /// Local gap and incomplete-import seed families are derived separately.
    pub(in crate::analyzer::store) fn derive_foreign_owner_blockers(
        &mut self,
        witnesses: &AuthorityWitnesses,
        owner: &RetentionBudget,
    ) -> Result<AuthorityBlockers> {
        self.foreign.check_cancelled()?;
        let mut scratch = ArenaBudget::new(owner);
        let key_set = witnesses.sets.get(&Reader::AuthorityBlockers);
        for key in key_set.into_iter().flatten() {
            scratch.ensure(key.retained_bytes().saturating_add(64).saturating_mul(2));
        }
        let keys: Vec<_> = key_set.into_iter().flatten().cloned().collect();
        let expected: HashSet<_> = keys.iter().cloned().collect();
        let captured = self.capture(Reader::AuthorityBlockers, keys)?;
        let mut completed = HashSet::new();
        let mut seeds = Vec::new();
        for witness in &captured {
            for capture in &witness.captures {
                scratch.ensure(capture.key.retained_bytes().saturating_add(64));
                completed.insert(capture.key.clone());
                let unit_key = capture.key.unit_key();
                let unit = self.arena.find_key(&unit_key).ok_or_else(|| {
                    StoreError::corrupt("foreign authority blocker unit is unknown")
                })?;
                for row in &capture.rows {
                    self.foreign.check_cancelled()?;
                    let module = self.blocker_text(&capture.key, row, "module_path")?;
                    let Some(owner_id) = self.state.owner_by_key(unit, module, 0, 0) else {
                        continue;
                    };
                    let namespace = self.blocker_text(&capture.key, row, "namespace")?;
                    let name = self.blocker_text(&capture.key, row, "name")?;
                    let reason = self.blocker_text(&capture.key, row, "reason")?;
                    let boundary = self.blocker_text(&capture.key, row, "boundary")?;
                    let evidence_unit = self
                        .row_key(
                            Reader::AuthorityBlockers,
                            &capture.key,
                            row,
                            "evidence_crate_key",
                        )
                        .ok_or_else(|| {
                            StoreError::corrupt("foreign authority blocker lacks evidence crate")
                        })?;
                    let evidence_module =
                        self.blocker_text(&capture.key, row, "evidence_module_path")?;
                    let evidence_path =
                        self.blocker_text(&capture.key, row, "evidence_rel_path")?;
                    let evidence_kind = self.blocker_text(&capture.key, row, "evidence_kind")?;
                    let evidence_key = self
                        .row_int(Reader::AuthorityBlockers, &capture.key, row, "evidence_key")
                        .ok_or_else(|| {
                            StoreError::corrupt("foreign authority blocker lacks evidence key")
                        })?;
                    let evidence_reason =
                        self.blocker_text(&capture.key, row, "evidence_reason")?;
                    let evidence_name = self.blocker_text(&capture.key, row, "evidence_name")?;
                    let evidence_namespace =
                        self.blocker_text(&capture.key, row, "evidence_namespace")?;
                    let evidence_occurrences = self
                        .row_int(
                            Reader::AuthorityBlockers,
                            &capture.key,
                            row,
                            "evidence_occurrences",
                        )
                        .ok_or_else(|| {
                            StoreError::corrupt("foreign authority blocker lacks evidence count")
                        })?;
                    scratch.ensure(2 * std::mem::size_of::<AuthorityBlocker>());
                    seeds.push(AuthorityBlocker {
                        owner: owner_id,
                        namespace,
                        name,
                        reason,
                        boundary,
                        evidence_unit,
                        evidence_module,
                        evidence_path,
                        evidence_kind,
                        evidence_key,
                        owner_gap: false,
                        evidence_reason,
                        evidence_name,
                        evidence_namespace,
                        evidence_occurrences,
                        inventory_gap: None,
                        inventory_only: false,
                    });
                }
            }
        }
        if completed != expected {
            return Err(StoreError::corrupt(
                "DemandsChanged: foreign authority blocker capture is incomplete",
            ));
        }
        propagate_owner_blockers(
            seeds,
            &self.state.globs,
            self.known.empty,
            owner,
            &self.foreign.cancellation(),
        )
    }
}

impl super::stage1::Solver<'_> {
    /// Seed owner-wide blockers for incomplete glob imports, then close them
    /// along the same glob graph as foreign and local owner-wide evidence.
    pub(in crate::analyzer::store) fn derive_incomplete_glob_blockers(
        &mut self,
        cfg: &str,
        owner: &RetentionBudget,
    ) -> Result<AuthorityBlockers> {
        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let import_kind = self.arena.intern_str("import");
        let mut scratch = ArenaBudget::new(owner);
        scratch.ensure(
            self.state
                .targets
                .len()
                .saturating_mul(96)
                .saturating_add(self.state.lookups.len().saturating_mul(96))
                .saturating_add(self.arena.members.len().saturating_mul(160)),
        );
        let local_type_sites = self.local_type_seed_sites(cfg, owner)?;
        let mut unmodeled = HashSet::new();
        for (index, &(key, position, lookup_owner, namespace, name)) in
            self.state.lookups.iter().enumerate()
        {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(source) = self.state.imports.get(&key) else {
                continue;
            };
            if namespace != self.known.type_ || position >= source.segments {
                continue;
            }
            if self
                .target_index
                .get(&(lookup_owner, namespace, name))
                .into_iter()
                .flatten()
                .any(|(_, value)| {
                    value
                        .declaration_blob_id
                        .zip(value.declaration_site)
                        .is_some_and(|site| local_type_sites.sites().contains(&site))
                })
            {
                unmodeled.insert((key.blob_id, key.import_ordinal, key.module_path));
            }
        }
        let mut members = HashMap::<(super::arena::StrId, i64), Vec<super::arena::StrId>>::new();
        for (index, row) in self.arena.members.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            members
                .entry((row.module_path, self.arena.blob_store_id(row.blob_id)))
                .or_default()
                .push(row.rel_path);
        }
        let mut seeds = Vec::new();
        for (index, (&key, source)) in self.state.imports.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if !source.is_glob {
                continue;
            }
            let local = unmodeled.contains(&(key.blob_id, key.import_ordinal, key.module_path));
            for namespace in [self.known.type_, self.known.value, self.known.macro_] {
                if self.state.import_complete.contains(&(key, namespace)) {
                    continue;
                }
                let reason = if local {
                    self.known.unsupported_import_target
                } else {
                    self.known.open_boundary
                };
                let boundary = if local || !self.state.open_sources.contains(&(key, namespace)) {
                    self.known.workspace_local
                } else {
                    self.known.external_declared_unindexed
                };
                for &path in members
                    .get(&(source.module_path, source.blob_id))
                    .into_iter()
                    .flatten()
                {
                    scratch.ensure(2 * std::mem::size_of::<AuthorityBlocker>());
                    seeds.push(AuthorityBlocker {
                        owner: source.owner,
                        namespace,
                        name: self.known.empty,
                        reason,
                        boundary,
                        evidence_unit: identity,
                        evidence_module: source.module_path,
                        evidence_path: path,
                        evidence_kind: import_kind,
                        evidence_key: source.import_ordinal,
                        owner_gap: false,
                        evidence_reason: reason,
                        evidence_name: self.known.empty,
                        evidence_namespace: namespace,
                        evidence_occurrences: 1,
                        inventory_gap: None,
                        inventory_only: false,
                    });
                }
            }
        }
        propagate_owner_blockers(
            seeds,
            &self.state.globs,
            self.known.empty,
            owner,
            &self.foreign.cancellation(),
        )
    }
}

fn gap_text<'a>(detail: &'a serde_json::Value, name: &str) -> Result<Option<&'a str>> {
    match detail.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(value)) => Ok(Some(value)),
        _ => Err(StoreError::corrupt(format!(
            "Rust authority gap has non-text {name}"
        ))),
    }
}
fn gap_integer(detail: &serde_json::Value, name: &str) -> Result<Option<i64>> {
    match detail.get(name) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(value) => value.as_i64().map(Some).ok_or_else(|| {
            StoreError::corrupt(format!("Rust authority gap has non-integer {name}"))
        }),
    }
}

fn add_gap_match(
    budget: &mut ArenaBudget,
    matches: &mut HashSet<(super::state::OwnerId, bool)>,
    value: (super::state::OwnerId, bool),
) {
    if !matches.contains(&value) {
        budget.ensure(96);
        matches.insert(value);
    }
}

impl super::stage1::Solver<'_> {
    /// Decode the local gap inputs of the blocker writer into typed evidence.
    /// The returned owner-wide rows include the glob closure; conditional named
    /// propagation is a separate stratum.
    pub(in crate::analyzer::store) fn derive_local_gap_blockers(
        &mut self,
        owner: &RetentionBudget,
    ) -> Result<AuthorityBlockers> {
        use super::arena::StrId;
        use super::state::OwnerId;
        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let declaration_kind = self.arena.intern_str("declaration");
        let macro_kind = self.arena.intern_str("macro");
        let import_kind = self.arena.intern_str("import");
        let owner_kind = self.arena.intern_str("owner");
        let mut scratch = ArenaBudget::new(owner);
        scratch.ensure(
            self.state
                .owners
                .len()
                .saturating_mul(160)
                .saturating_add(self.state.names.len().saturating_mul(96))
                .saturating_add(self.arena.members.len().saturating_mul(192)),
        );
        let mut owners = HashMap::<StrId, Vec<OwnerId>>::new();
        for (index, row) in self.state.owners.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if row.crate_key == identity {
                owners
                    .entry(row.module_path)
                    .or_default()
                    .push(OwnerId::try_from(index).expect("solver owner handles fit u32"));
            }
        }
        let mut names = HashSet::<(OwnerId, StrId)>::new();
        for &(owner_id, _, name) in &self.state.names {
            names.insert((owner_id, name));
        }
        let mut members = HashMap::<(StrId, i64), Vec<StrId>>::new();
        let mut placed_children = HashSet::<(StrId, StrId)>::new();
        for (index, row) in self.arena.members.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            members
                .entry((row.module_path, self.arena.blob_store_id(row.blob_id)))
                .or_default()
                .push(row.rel_path);
            if self.arena.string(row.placement) != "include"
                && let Some(parent) = row.parent_module_path
            {
                placed_children.insert((row.module_path, parent));
            }
        }
        let mut seeds = Vec::new();
        for gap_index in 0..self.state.gaps.len() {
            if gap_index % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            let original = &self.state.gaps[gap_index];
            let (Some(kind), Some(subject)) = (original.gap_kind, original.subject) else {
                continue;
            };
            let kind_name = self.arena.string(kind);
            if !matches!(
                kind_name,
                "open_export_inventory"
                    | "unknown_activation"
                    | "unresolved_visibility"
                    | "unplaced_module"
                    | "duplicate_placement"
            ) {
                continue;
            }
            let mut per_gap = ArenaBudget::new(owner);
            per_gap.ensure(
                original
                    .detail
                    .as_ref()
                    .map_or(0, |value| value.len().saturating_mul(32))
                    .saturating_add(original.sources.len().saturating_mul(16))
                    .saturating_add(self.arena.string(subject).len().saturating_mul(4))
                    .saturating_add(512),
            );
            let gap = original.clone();
            let detail = match gap.detail.as_deref() {
                Some(text) => serde_json::from_str::<serde_json::Value>(text).map_err(|error| {
                    StoreError::corrupt(format!("invalid Rust authority gap JSON: {error}"))
                })?,
                None => serde_json::Value::Null,
            };
            let level = gap_text(&detail, "subject_level")?;
            let detail_namespace = gap_text(&detail, "namespace")?;
            let reason_text = gap_text(&detail, "reason")?;
            let boundary_text = gap_text(&detail, "boundary")?;
            let member_blob = gap_integer(&detail, "member_blob")?;
            let binder_scope = gap_integer(&detail, "binder_scope")?;
            let declaration = gap_integer(&detail, "declaration_id")?;
            let invocation = gap_integer(&detail, "invocation_occurrence")?;
            let import = gap_integer(&detail, "import_ordinal")?;
            let activation = gap_integer(&detail, "activation")?;
            let path_is_text = matches!(detail.get("path"), Some(serde_json::Value::String(_)));
            let subject_text = self.arena.string(subject).to_owned();
            let kind_text = self.arena.string(kind).to_owned();
            // Subjects here are normalized stored fact values. The SQL writer
            // joins owner paths to one binding name using the same separator.
            let parent = subject_text.rsplit_once("::").and_then(|(path, name)| {
                self.arena
                    .find_str(path)
                    .map(|path| (path, self.arena.find_str(name)))
            });
            let mut matches = HashSet::<(OwnerId, bool)>::new();
            if let Some(ids) = owners.get(&subject) {
                for &id in ids {
                    add_gap_match(&mut per_gap, &mut matches, (id, false));
                }
            }
            if let Some((parent_path, name)) = parent
                && let Some(ids) = owners.get(&parent_path)
            {
                for &id in ids {
                    let owner_row = self.state.owner(id);
                    let excluded_enum = kind_text == "unknown_activation"
                        && level == Some("module")
                        && declaration.is_some();
                    if name.is_some_and(|name| names.contains(&(id, name))) && !excluded_enum {
                        add_gap_match(&mut per_gap, &mut matches, (id, false));
                    }
                    if kind_text == "duplicate_placement"
                        && owner_row.blob_id == 0
                        && owner_row.binder_scope == 0
                    {
                        add_gap_match(&mut per_gap, &mut matches, (id, false));
                    }
                }
            }
            let root_macro = kind_text == "unknown_activation"
                && level == Some("binding")
                && detail_namespace == Some("macro")
                && import.is_some()
                && subject_text
                    .strip_prefix("crate::")
                    .is_some_and(|name| !name.contains("::"));
            if root_macro && let Some(ids) = owners.get(&self.known.crate_) {
                for &id in ids {
                    let row = self.state.owner(id);
                    if row.blob_id == 0 && row.binder_scope == 0 {
                        add_gap_match(&mut per_gap, &mut matches, (id, false));
                    }
                }
            }
            if kind_text == "unknown_activation"
                && level == Some("binding")
                && (declaration.is_some()
                    || import.is_some()
                    || (gap.inventory_namespace == Some(self.known.type_)
                        && path_is_text
                        && activation == Some(-1)))
                && let Some(module) = gap.inventory_owner_module
                && subject != module
                && let Some(ids) = owners.get(&module)
            {
                let suffix: String = subject_text
                    .chars()
                    .skip(self.arena.string(module).chars().count() + 2)
                    .collect();
                let suffix_id = self.arena.find_str(&suffix);
                for &id in ids {
                    let row = self.state.owner(id);
                    if row.blob_id == 0
                        && row.binder_scope == 0
                        && !(module == self.known.crate_
                            && gap.inventory_namespace == Some(self.known.macro_)
                            && import.is_some())
                        && (gap.inventory_binding_name.is_some()
                            || !suffix_id.is_some_and(|name| names.contains(&(id, name))))
                    {
                        add_gap_match(&mut per_gap, &mut matches, (id, true));
                    }
                }
            }
            let reason = self.arena.intern_str(reason_text.unwrap_or(&kind_text));
            let boundary = boundary_text.map_or(self.known.workspace_local, |text| {
                self.arena.intern_str(text)
            });
            let explicit_namespace = detail_namespace.map(|text| self.arena.intern_str(text));
            let (evidence_kind, evidence_key) = if let Some(value) = declaration {
                (declaration_kind, value)
            } else if let Some(value) = invocation {
                (macro_kind, value)
            } else if let Some(value) = import {
                (import_kind, value)
            } else {
                (owner_kind, 0)
            };
            for (match_index, (owner_id, inventory_only)) in matches.into_iter().enumerate() {
                if match_index % 256 == 0 {
                    self.foreign.check_cancelled()?;
                }
                let owner_row = *self.state.owner(owner_id);
                if binder_scope.is_some_and(|scope| {
                    scope != owner_row.binder_scope || member_blob != Some(owner_row.blob_id)
                }) || (owner_row.blob_id != 0 && member_blob != Some(owner_row.blob_id))
                {
                    continue;
                }
                let owner_path = self.arena.string(owner_row.module_path);
                let suffix: String = subject_text
                    .chars()
                    .skip(owner_path.chars().count() + 2)
                    .collect();
                let name = if let (true, Some(name)) = (inventory_only, gap.inventory_binding_name)
                {
                    name
                } else if subject == owner_row.module_path {
                    self.known.empty
                } else {
                    self.arena.intern_str(&suffix)
                };
                let evidence_module = if inventory_only && gap.inventory_binding_name.is_some() {
                    gap.inventory_source_module.ok_or_else(|| {
                        StoreError::corrupt("inventory-only gap has no source module")
                    })?
                } else if level == Some("module") {
                    subject
                } else {
                    owner_row.module_path
                };
                let placement_module = if inventory_only && gap.inventory_binding_name.is_some() {
                    gap.inventory_source_module
                } else if level == Some("module") {
                    if kind_text == "unknown_activation" && declaration.is_some() {
                        gap.inventory_source_module
                    } else {
                        Some(subject)
                    }
                } else {
                    Some(owner_row.module_path)
                };
                let paths = placement_module
                    .zip(member_blob)
                    .and_then(|key| members.get(&key));
                per_gap.ensure(paths.map_or(1, Vec::len).saturating_mul(16));
                let paths = paths.map_or_else(
                    || vec![None],
                    |paths| paths.iter().copied().map(Some).collect(),
                );
                for namespace_value in [self.known.type_, self.known.value, self.known.macro_] {
                    if kind_text == "duplicate_placement" && namespace_value != self.known.type_ {
                        continue;
                    }
                    if inventory_only
                        && gap.inventory_namespace.is_some()
                        && gap.inventory_namespace != Some(namespace_value)
                        && gap.inventory_secondary_namespace != Some(namespace_value)
                    {
                        continue;
                    }
                    let namespace = if level == Some("module") {
                        namespace_value
                    } else {
                        explicit_namespace.unwrap_or(namespace_value)
                    };
                    for (path_index, path) in paths.iter().enumerate() {
                        if path_index % 256 == 0 {
                            self.foreign.check_cancelled()?;
                        }
                        let path = *path;
                        let root_rehomed = subject == self.known.crate_
                            && gap
                                .inventory_source_module
                                .zip(gap.inventory_owner_module)
                                .is_some_and(|(source, own)| source != own)
                            && detail_namespace == Some("macro")
                            && reason_text == Some("UnloweredDeclaration");
                        let source_matches = gap.inventory_source_path.is_none()
                            || gap.inventory_source_path == path
                            || root_rehomed;
                        let child_binding = namespace_value == self.known.type_
                            && gap.inventory_owner_module == Some(subject)
                            && level == Some("module")
                            && placed_children.contains(&(subject, owner_row.module_path))
                            && self.arena.find_str(&suffix).is_some_and(|suffix| {
                                self.state
                                    .names
                                    .contains(&(owner_id, self.known.type_, suffix))
                            });
                        let origin_matches = owner_row.blob_id == 0
                            && owner_row.binder_scope == 0
                            && (gap.inventory_owner_module.is_none()
                                || gap.inventory_owner_module == Some(owner_row.module_path)
                                || child_binding)
                            && (gap.inventory_namespace.is_none()
                                || gap.inventory_namespace == Some(namespace_value)
                                || gap.inventory_secondary_namespace == Some(namespace_value))
                            && source_matches;
                        per_gap.ensure(
                            if origin_matches {
                                gap.sources.len().max(1)
                            } else {
                                1
                            }
                            .saturating_mul(16),
                        );
                        let origins: Vec<_> = if origin_matches {
                            if gap.sources.is_empty() {
                                vec![Some(gap_index)]
                            } else {
                                gap.sources.iter().copied().map(Some).collect()
                            }
                        } else {
                            vec![None]
                        };
                        for (origin_index, origin) in origins.into_iter().enumerate() {
                            if origin_index % 256 == 0 {
                                self.foreign.check_cancelled()?;
                            }
                            scratch.ensure(2 * std::mem::size_of::<AuthorityBlocker>());
                            seeds.push(AuthorityBlocker {
                                owner: owner_id,
                                namespace,
                                name,
                                reason,
                                boundary,
                                evidence_unit: identity,
                                evidence_module,
                                evidence_path: path.unwrap_or(self.known.empty),
                                evidence_kind,
                                evidence_key,
                                owner_gap: subject == owner_row.module_path
                                    && (owner_row.blob_id != 0 || binder_scope.is_none()),
                                evidence_reason: reason,
                                evidence_name: name,
                                evidence_namespace: namespace,
                                evidence_occurrences: 1,
                                inventory_gap: origin,
                                inventory_only,
                            });
                        }
                    }
                }
            }
        }
        propagate_owner_blockers(
            seeds,
            &self.state.globs,
            self.known.empty,
            owner,
            &self.foreign.cancellation(),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct ConditionalBlockerRoute {
    owner: super::state::OwnerId,
    origin_owner: super::state::OwnerId,
    namespace: super::arena::StrId,
    name: super::arena::StrId,
    gap: usize,
    domain: Option<super::arena::StrId>,
}

impl super::stage1::Solver<'_> {
    /// Carry named conditional inventory evidence through actual module glob
    /// routes, narrowing its visibility domain at each hop.
    pub(in crate::analyzer::store) fn derive_conditional_blockers(
        &self,
        inputs: &[&AuthorityBlockers],
        owner: &RetentionBudget,
    ) -> Result<AuthorityBlockers> {
        use super::arena::StrId;
        use super::state::{BindingImport, ImportKey, OwnerId, module_path_prefix};
        type OriginKey = (OwnerId, StrId, StrId, usize);
        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let mut retained = ArenaBudget::new(owner);
        let mut scratch = ArenaBudget::new(owner);
        let input_count = inputs.iter().fold(0usize, |count, input| {
            count.saturating_add(input.rows.len())
        });
        scratch.ensure(
            input_count
                .saturating_mul(256)
                .saturating_add(self.state.globs.len().saturating_mul(128))
                .saturating_add(self.state.destinations.len().saturating_mul(160))
                .saturating_add(self.state.paths.len().saturating_mul(96))
                .saturating_add(self.state.imports.len().saturating_mul(160))
                .saturating_add(self.state.import_present.len().saturating_mul(96))
                .saturating_add(self.arena.restrictions.len().saturating_mul(96)),
        );
        let mut restrictions = HashMap::new();
        for (index, row) in self.arena.restrictions.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            restrictions.insert(
                (row.module_path, row.visibility),
                row.restricted_module_path,
            );
        }
        let mut glob_providers = HashMap::<OwnerId, Vec<OwnerId>>::new();
        for (index, &(consumer, provider)) in self.state.globs.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            glob_providers.entry(consumer).or_default().push(provider);
        }
        let mut path_set = HashSet::new();
        for (index, &(key, position, provider)) in self.state.paths.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            path_set.insert((
                key.blob_id,
                key.import_ordinal,
                key.module_path,
                position,
                provider,
            ));
        }
        let mut routes = HashMap::<OwnerId, Vec<(OwnerId, ImportKey, BindingImport)>>::new();
        for (index, &(key, consumer)) in self.state.destinations.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(source) = self.state.imports.get(&key).copied() else {
                continue;
            };
            let consumer_row = self.state.owner(consumer);
            if !source.is_glob
                || consumer_row.crate_key != identity
                || consumer_row.blob_id != 0
                || consumer_row.binder_scope != 0
            {
                continue;
            }
            for (provider_index, &provider) in glob_providers
                .get(&consumer)
                .into_iter()
                .flatten()
                .enumerate()
            {
                if provider_index % 1024 == 0 {
                    self.foreign.check_cancelled()?;
                }
                if path_set.contains(&(
                    key.blob_id,
                    key.import_ordinal,
                    key.module_path,
                    source.segments,
                    provider,
                )) {
                    scratch.ensure(std::mem::size_of::<(OwnerId, ImportKey, BindingImport)>() + 64);
                    routes
                        .entry(provider)
                        .or_default()
                        .push((consumer, key, source));
                }
            }
        }
        let mut named = HashMap::<(OwnerId, StrId), Vec<ImportKey>>::new();
        for (index, (&key, source)) in self.state.imports.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if !source.is_glob
                && let Some(name) = source.bound_name
            {
                named.entry((source.owner, name)).or_default().push(key);
            }
        }
        let mut any_present = HashSet::new();
        for (index, &(key, _)) in self.state.import_present.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            any_present.insert((key.blob_id, key.import_ordinal, key.module_path));
        }
        let mut output = HashSet::new();
        let mut origins = HashMap::<OriginKey, Vec<AuthorityBlocker>>::new();
        let mut seen = HashSet::new();
        let mut work = Vec::new();
        for (index, row) in inputs
            .iter()
            .flat_map(|input| input.rows.iter())
            .enumerate()
        {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if !output.contains(row) {
                retained.ensure(std::mem::size_of::<AuthorityBlocker>() + 64);
                output.insert(*row);
            }
            if row.name == self.known.empty || self.arena.string(row.reason) != "unknown_activation"
            {
                continue;
            }
            let Some(gap_index) = row.inventory_gap else {
                continue;
            };
            let gap = self.state.gaps.get(gap_index).ok_or_else(|| {
                StoreError::corrupt("authority blocker references an unknown gap")
            })?;
            let Some(raw_visibility) = gap.inventory_visibility else {
                continue;
            };
            let visibility = self.normalize_visibility(raw_visibility);
            let domain = if visibility == self.known.public {
                Some(self.known.empty)
            } else if visibility == self.known.private {
                gap.inventory_owner_module
            } else if visibility == self.known.crate_ {
                Some(self.known.crate_)
            } else {
                Some(
                    gap.inventory_source_module
                        .and_then(|module| {
                            restrictions
                                .get(&(module, raw_visibility))
                                .copied()
                                .flatten()
                        })
                        .unwrap_or(self.known.empty),
                )
            };
            let origin = (row.owner, row.namespace, row.name, gap_index);
            origins.entry(origin).or_default().push(*row);
            let route = ConditionalBlockerRoute {
                owner: row.owner,
                origin_owner: row.owner,
                namespace: row.namespace,
                name: row.name,
                gap: gap_index,
                domain,
            };
            if !seen.contains(&route) {
                scratch.ensure(2 * (std::mem::size_of::<ConditionalBlockerRoute>() + 64));
                seen.insert(route);
                work.push(route);
            }
        }
        let mut visits = 0usize;
        while let Some(current) = work.pop() {
            self.foreign.check_cancelled()?;
            for &(consumer, _key, source) in routes.get(&current.owner).into_iter().flatten() {
                visits = visits.wrapping_add(1);
                if visits.is_multiple_of(1024) {
                    self.foreign.check_cancelled()?;
                }
                let consumer_row = self.state.owner(consumer);
                let Some(domain) = current.domain else {
                    continue;
                };
                if domain != self.known.empty
                    && !module_path_prefix(
                        self.arena.string(domain),
                        self.arena.string(consumer_row.module_path),
                    )
                {
                    continue;
                }
                if self
                    .target_index
                    .get(&(consumer, current.namespace, current.name))
                    .into_iter()
                    .flatten()
                    .any(|(_, value)| value.origin == self.known.declaration)
                {
                    continue;
                }
                let blocked_by_named = named
                    .get(&(source.owner, current.name))
                    .into_iter()
                    .flatten()
                    .any(|key| {
                        let complete = self
                            .state
                            .import_complete
                            .contains(&(*key, current.namespace));
                        let present = self
                            .state
                            .import_present
                            .contains(&(*key, current.namespace));
                        let some_present = any_present.contains(&(
                            key.blob_id,
                            key.import_ordinal,
                            key.module_path,
                        ));
                        !(complete && !present && some_present)
                    });
                if blocked_by_named {
                    continue;
                }
                let next_domain = if source.visibility == self.known.public {
                    Some(domain)
                } else if source.visibility == self.known.private {
                    Some(consumer_row.module_path)
                } else if source.visibility == self.known.crate_ {
                    Some(if domain == self.known.empty {
                        self.known.crate_
                    } else {
                        domain
                    })
                } else if let Some(restricted) = source.restricted_module_path
                    && self.arena.string(restricted).chars().count()
                        > self.arena.string(domain).chars().count()
                {
                    Some(restricted)
                } else {
                    Some(domain)
                };
                let next = ConditionalBlockerRoute {
                    owner: consumer,
                    domain: next_domain,
                    ..current
                };
                if !seen.contains(&next) {
                    scratch.ensure(2 * (std::mem::size_of::<ConditionalBlockerRoute>() + 64));
                    seen.insert(next);
                    work.push(next);
                }
            }
        }
        for (index, route) in seen.into_iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if route.owner == route.origin_owner {
                continue;
            }
            for (origin_index, original) in origins
                .get(&(route.origin_owner, route.namespace, route.name, route.gap))
                .into_iter()
                .flatten()
                .enumerate()
            {
                if origin_index % 1024 == 0 {
                    self.foreign.check_cancelled()?;
                }
                let row = AuthorityBlocker {
                    owner: route.owner,
                    owner_gap: false,
                    inventory_only: true,
                    ..*original
                };
                if !output.contains(&row) {
                    retained.ensure(std::mem::size_of::<AuthorityBlocker>() + 64);
                    output.insert(row);
                }
            }
        }
        Ok(AuthorityBlockers {
            rows: output,
            _budget: retained,
        })
    }
}

/// The ordered certificates and their owner charge have the same lifetime.
pub(in crate::analyzer::store) struct AuthorityNames {
    names: BTreeSet<NodeId>,
    _budget: ArenaBudget,
}

impl AuthorityNames {
    pub(in crate::analyzer::store) fn names(&self) -> &BTreeSet<NodeId> {
        &self.names
    }
}

/// A logical publication key for one local or module owner placement.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(in crate::analyzer::store) struct AuthorityOwnerKey {
    pub owner: super::state::OwnerId,
    pub module: super::arena::StrId,
    /// Module owners have no scope digest and publish the empty path.
    /// A local owner can have no matching member placement.
    pub rel_path: Option<super::arena::StrId>,
    pub scope_digest: Option<[u8; 32]>,
    pub blob_id: Option<i64>,
    pub native_scope: Option<i64>,
    pub parent: Option<super::state::OwnerId>,
}

pub(in crate::analyzer::store) struct AuthorityOwnerKeys {
    rows: Vec<AuthorityOwnerKey>,
    _budget: ArenaBudget,
}

impl AuthorityOwnerKeys {
    pub(in crate::analyzer::store) fn rows(&self) -> &[AuthorityOwnerKey] {
        &self.rows
    }
}

impl super::stage1::Solver<'_> {
    /// Reconstruct the production authority-owner view from pinned members,
    /// catalogued native scopes and settled owners, without a SQLite view.
    pub(in crate::analyzer::store) fn derive_authority_owner_keys(
        &self,
        owner: &RetentionBudget,
    ) -> Result<AuthorityOwnerKeys> {
        use super::arena::{ExtraInputCell, StrId};

        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let mut scratch = ArenaBudget::new(owner);
        scratch.ensure(
            self.arena
                .members
                .len()
                .saturating_mul(128)
                .saturating_add(self.state.owners.len().saturating_mul(96)),
        );
        let mut members = HashMap::<(i64, StrId), Vec<StrId>>::new();
        for (index, row) in self.arena.members.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            members
                .entry((self.arena.blob_store_id(row.blob_id), row.module_path))
                .or_default()
                .push(row.rel_path);
        }
        let (columns, rows) = self
            .extra_rows("main.resolution_node_catalog")
            .ok_or_else(|| StoreError::corrupt("Rust authority lacks staged resolution nodes"))?;
        let mut scopes = HashMap::<(i64, i64), [u8; 32]>::new();
        for (index, row) in rows.enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if self.cell_int(columns, row, "kind") != Some(1) {
                continue;
            }
            let (Some(blob), Some(scope)) = (
                self.cell_int(columns, row, "blob_id"),
                self.cell_int(columns, row, "source_scope"),
            ) else {
                continue;
            };
            let Some(ExtraInputCell::Blob(digest)) = self.cell(columns, row, "identity_digest")
            else {
                return Err(StoreError::corrupt("invalid Rust scope identity"));
            };
            let digest: [u8; 32] = digest
                .as_slice()
                .try_into()
                .map_err(|_| StoreError::corrupt("invalid Rust scope identity length"))?;
            scratch.ensure(128);
            if scopes.insert((blob, scope), digest).is_some() {
                return Err(StoreError::corrupt("duplicate Rust scope identity"));
            }
        }
        let mut retained = ArenaBudget::new(owner);
        let mut output = Vec::new();
        for (index, row) in self.state.owners.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let id = super::state::OwnerId::try_from(index).expect("owner handles fit u32");
            if row.crate_key != identity
                || row.binder_scope < 0
                || self.state.masks.contains_key(&id)
            {
                continue;
            }
            let mut add = |rel_path, scope_digest, blob_id, native_scope| {
                retained.ensure(2 * std::mem::size_of::<AuthorityOwnerKey>() + 64);
                output.push(AuthorityOwnerKey {
                    owner: id,
                    module: row.module_path,
                    rel_path,
                    scope_digest,
                    blob_id,
                    native_scope,
                    parent: row.parent_owner,
                });
            };
            if row.blob_id == 0 {
                add(None, None, None, None);
            } else if let Some(&digest) = scopes.get(&(row.blob_id, row.binder_scope)) {
                match members.get(&(row.blob_id, row.module_path)) {
                    Some(paths) => {
                        for (path_index, &path) in paths.iter().enumerate() {
                            if path_index % 1024 == 0 {
                                self.foreign.check_cancelled()?;
                            }
                            add(
                                Some(path),
                                Some(digest),
                                Some(row.blob_id),
                                Some(row.binder_scope),
                            );
                        }
                    }
                    None => add(
                        None,
                        Some(digest),
                        Some(row.blob_id),
                        Some(row.binder_scope),
                    ),
                }
            }
        }
        Ok(AuthorityOwnerKeys {
            rows: output,
            _budget: retained,
        })
    }
}

/// Nodes matched by the production name-blocker view, with retained charge.
pub(in crate::analyzer::store) struct AuthorityBlockedNames {
    nodes: HashSet<NodeId>,
    _budget: ArenaBudget,
}

impl AuthorityBlockedNames {
    pub(in crate::analyzer::store) fn contains(&self, node: NodeId) -> bool {
        self.nodes.contains(&node)
    }
}

/// Indexed owner/name blockers shared by certificate and impl-reason readers.
pub(in crate::analyzer::store) struct NameBlockerIndex<'a> {
    rows: HashMap<
        (
            super::state::OwnerId,
            super::arena::StrId,
            super::arena::StrId,
        ),
        Vec<&'a AuthorityBlocker>,
    >,
    glob_sites: HashSet<(super::arena::StrId, super::arena::StrId, i64)>,
    identity: super::arena::KeyId,
    empty: Option<super::arena::StrId>,
    _budget: ArenaBudget,
}

impl NameBlockerIndex<'_> {
    pub(in crate::analyzer::store) fn candidates(
        &self,
        node: super::state::NodeRow,
    ) -> impl Iterator<Item = &AuthorityBlocker> {
        [Some(node.name), self.empty]
            .into_iter()
            .flatten()
            .flat_map(move |name| {
                self.rows
                    .get(&(node.owner, node.namespace, name))
                    .into_iter()
                    .flatten()
                    .copied()
            })
    }

    pub(in crate::analyzer::store) fn applies(
        &self,
        arena: &super::arena::SolverArena,
        blocker: &AuthorityBlocker,
        explicit: bool,
    ) -> bool {
        !(arena.string(blocker.name).is_empty()
            && explicit
            && (matches!(
                arena.string(blocker.reason),
                "OpenBoundary"
                    | "UnsupportedMacroGeneratedModule"
                    | "UnresolvedVisibility"
                    | "unresolved_visibility"
            ) || (arena.string(blocker.reason) == "unknown_activation"
                && arena.string(blocker.evidence_kind) == "import"
                && blocker.evidence_unit == self.identity
                && self.glob_sites.contains(&(
                    blocker.evidence_path,
                    blocker.evidence_module,
                    blocker.evidence_key,
                )))))
    }
}

impl super::stage1::Solver<'_> {
    pub(in crate::analyzer::store) fn name_blocker_index<'a>(
        &self,
        blockers: &'a AuthorityBlockers,
        owner_gap_only: bool,
        owner: &RetentionBudget,
    ) -> Result<NameBlockerIndex<'a>> {
        use super::arena::StrId;
        use super::state::OwnerId;

        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust authority has no crate identity"))?;
        let mut scratch = ArenaBudget::new(owner);
        // Charge bucket rounding and per-key vector capacity before allocating
        // the member and blocker indexes; both can have one row per key.
        let member_entry = std::mem::size_of::<((i64, StrId), Vec<StrId>)>() + 1;
        let blocker_entry =
            std::mem::size_of::<((OwnerId, StrId, StrId), Vec<&AuthorityBlocker>)>() + 1;
        scratch.ensure(
            self.arena
                .members
                .len()
                .saturating_mul(4 * member_entry + 8 * std::mem::size_of::<StrId>())
                .saturating_add(blockers.rows.len().saturating_mul(
                    4 * blocker_entry + 8 * std::mem::size_of::<&AuthorityBlocker>(),
                )),
        );
        let mut members =
            HashMap::<(i64, StrId), Vec<StrId>>::with_capacity(self.arena.members.len());
        for (index, member) in self.arena.members.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            members
                .entry((self.arena.blob_store_id(member.blob_id), member.module_path))
                .or_default()
                .push(member.rel_path);
        }
        let (columns, imports) = self
            .extra_rows("cr_member_imports")
            .ok_or_else(|| StoreError::corrupt("Rust authority has no staged member imports"))?;
        let mut glob_sites = HashSet::<(StrId, StrId, i64)>::new();
        let mut scanned_paths = 0usize;
        for (index, import) in imports.enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if self.cell_int(columns, import, "is_glob") != Some(1) {
                continue;
            }
            let (Some(blob), Some(module), Some(ordinal)) = (
                self.cell_int(columns, import, "blob_id"),
                self.cell_str_id(columns, import, "module_path"),
                self.cell_int(columns, import, "import_ordinal"),
            ) else {
                return Err(StoreError::corrupt("invalid staged Rust member import"));
            };
            // SQL joins members again by blob and module; it does not join on
            // the import view's own rel_path, so duplicate placements all count.
            for &path in members.get(&(blob, module)).into_iter().flatten() {
                if scanned_paths.is_multiple_of(1024) {
                    self.foreign.check_cancelled()?;
                }
                scanned_paths = scanned_paths.wrapping_add(1);
                scratch.ensure(64);
                glob_sites.insert((path, module, ordinal));
            }
        }
        let mut indexed = HashMap::<(OwnerId, StrId, StrId), Vec<&AuthorityBlocker>>::with_capacity(
            blockers.rows.len(),
        );
        for (index, blocker) in blockers.rows.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if !blocker.inventory_only && (!owner_gap_only || blocker.owner_gap) {
                indexed
                    .entry((blocker.owner, blocker.namespace, blocker.name))
                    .or_default()
                    .push(blocker);
            }
        }
        Ok(NameBlockerIndex {
            rows: indexed,
            glob_sites,
            identity,
            empty: self.arena.find_str(""),
            _budget: scratch,
        })
    }

    fn derive_name_blockers(
        &self,
        blockers: &AuthorityBlockers,
        is_explicit: impl Fn(NodeId) -> bool,
        owner_gap_only: bool,
        owner: &RetentionBudget,
    ) -> Result<AuthorityBlockedNames> {
        let index = self.name_blocker_index(blockers, owner_gap_only, owner)?;
        let mut blocked = HashSet::new();
        let mut retained = ArenaBudget::new(owner);
        let mut checked_blockers = 0usize;
        for (number, &node) in self.state.nodes.iter().enumerate() {
            if number % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let node_id = NodeId::try_from(number).expect("solver node handles fit u32");
            let mut applies = false;
            for blocker in index.candidates(node) {
                if checked_blockers.is_multiple_of(1024) {
                    self.foreign.check_cancelled()?;
                }
                checked_blockers = checked_blockers.wrapping_add(1);
                if index.applies(self.arena, blocker, is_explicit(node_id)) {
                    applies = true;
                    break;
                }
            }
            if applies {
                retained.ensure(std::mem::size_of::<NodeId>() + 64);
                blocked.insert(node_id);
            }
        }
        Ok(AuthorityBlockedNames {
            nodes: blocked,
            _budget: retained,
        })
    }

    /// Apply the SQL name-blocker exemptions before rejecting every seed whose
    /// forward route reaches an applicable blocker. An exempt seed that is
    /// later rejected is already reachable from a non-exempt blocker, so the
    /// same reverse traversal also rejects all of its predecessors.
    pub(in crate::analyzer::store) fn derive_final_explicit_names(
        &self,
        seeds: &ExplicitNameSeeds,
        blockers: &AuthorityBlockers,
        owner: &RetentionBudget,
    ) -> Result<AuthorityNames> {
        let blocked =
            self.derive_name_blockers(blockers, |node| seeds.names.contains(&node), false, owner)?;
        let mut candidates_budget = ArenaBudget::new(owner);
        candidates_budget.ensure(seeds.names.len().saturating_mul(64));
        // Ordered certificates are consumed by the stable publication stream.
        let candidates = seeds.names.iter().copied().collect::<BTreeSet<_>>();
        retain_unblocked_explicit_names(
            &self.state,
            &candidates,
            &blocked.nodes,
            owner,
            &self.foreign.cancellation(),
        )
    }

    /// The name coverage row considers only applicable own-owner gaps, after
    /// the explicit-name fixed point has settled.
    pub(in crate::analyzer::store) fn derive_name_coverage_blockers(
        &self,
        names: &AuthorityNames,
        blockers: &AuthorityBlockers,
        owner: &RetentionBudget,
    ) -> Result<AuthorityBlockedNames> {
        self.derive_name_blockers(blockers, |node| names.names.contains(&node), true, owner)
    }
}

/// Reject an explicit certificate when its forward binding route reaches an
/// applicable name blocker. The caller supplies blockers after applying the
/// explicit-binding exemptions and the settled positive certificate seeds.
/// Traversing the inverse graph from blockers is equivalent to the SQL's
/// recursive reach from every candidate, including across SCCs, but does not
/// visit the same node once for every certificate.
pub(in crate::analyzer::store) fn retain_unblocked_explicit_names(
    state: &SolverState,
    candidates: &BTreeSet<NodeId>,
    blocked: &HashSet<NodeId>,
    owner: &RetentionBudget,
    cancellation: &CancellationToken,
) -> Result<AuthorityNames> {
    super::check_cancellation(cancellation, "Rust binding authority cancelled")?;
    let mut budget = ArenaBudget::new(owner);
    // Each edge can create one hash entry and one four-element vector.
    let entry = std::mem::size_of::<NodeId>()
        + std::mem::size_of::<Vec<NodeId>>()
        + 64
        + 4 * std::mem::size_of::<NodeId>();
    budget.ensure(state.edges.len().saturating_mul(entry));
    let mut reverse: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    for &(source, target, _, _) in &state.edges {
        reverse.entry(target).or_default().push(source);
    }
    budget.ensure(
        blocked
            .len()
            .saturating_mul(2 * (std::mem::size_of::<NodeId>() + 64)),
    );
    let mut reached: HashSet<_> = blocked.iter().copied().collect();
    let mut work = blocked.iter().copied().collect::<Vec<_>>();
    while let Some(node) = work.pop() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust binding authority cancelled"));
        }
        if let Some(predecessors) = reverse.get(&node) {
            for &predecessor in predecessors {
                if !reached.contains(&predecessor) {
                    budget.ensure(2 * (std::mem::size_of::<NodeId>() + 64));
                    reached.insert(predecessor);
                    work.push(predecessor);
                }
            }
        }
    }
    // Repeated downstream certificate projections consume a stable order.
    budget.ensure(
        candidates
            .len()
            .saturating_mul(std::mem::size_of::<NodeId>() + 64),
    );
    let names = candidates
        .iter()
        .filter(|node| !reached.contains(node))
        .copied()
        .collect();
    Ok(AuthorityNames {
        names,
        _budget: budget,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_witnesses_capture_foreign_keys_and_fail_closed() {
        use super::super::arena::SolverArena;
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::KnownStrings;
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            KeyCapture, Witness,
        };
        struct Bridge {
            missing: Option<Reader>,
            token: CancellationToken,
        }
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(
                &mut self,
                reader: Reader,
                keys: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || {
                        if self.missing == Some(reader) {
                            return Ok(Vec::new());
                        }
                        Ok(keys
                            .iter()
                            .map(|key| Witness {
                                reader,
                                unit_key: key.unit_key(),
                                captures: vec![KeyCapture {
                                    key: key.clone(),
                                    rows: Vec::new(),
                                }],
                                digest: [0; 32],
                            })
                            .collect())
                    },
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> CancellationToken {
                self.token.clone()
            }
        }
        let budget = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        arena.identity = Some(own);
        let root = arena.intern_str("crate");
        let module = arena.intern_str("crate::m");
        let type_name = arena.intern_str("TypeName");
        let value_name = arena.intern_str("value_name");
        let macro_name = arena.intern_str("macro_name");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge {
            missing: None,
            token: CancellationToken::default(),
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let local = solver.state.insert_owner(own, root, 0, 0, None);
        let remote = solver.state.insert_owner(foreign, module, 0, 0, None);
        let remote_local = solver.state.insert_owner(foreign, module, 7, 1, None);
        let type_ = solver.known.type_;
        let value = solver.known.value;
        let macro_ = solver.known.macro_;
        for (owner, namespace, name) in [
            (local, type_, type_name),
            (remote, type_, type_name),
            (remote, value, value_name),
            (remote, macro_, macro_name),
            (remote_local, type_, type_name),
        ] {
            solver
                .state
                .insert_node(solver.arena, owner, namespace, name);
        }
        let witnesses = solver.derive_authority_witnesses(&budget).unwrap();
        let module_key = LookupKey::Module {
            unit_key: [2; 32],
            module_path: "crate::m".into(),
        };
        assert_eq!(
            witnesses.sets.get(&Reader::AuthorityBlockers),
            Some(&BTreeSet::from([module_key.clone()]))
        );
        assert_eq!(
            witnesses.sets.get(&Reader::ExplicitNames),
            Some(&BTreeSet::from([
                LookupKey::Name {
                    unit_key: [2; 32],
                    module_path: "crate::m".into(),
                    namespace: "type".into(),
                    name: "TypeName".into()
                },
                LookupKey::Name {
                    unit_key: [2; 32],
                    module_path: "crate::m".into(),
                    namespace: "value".into(),
                    name: "value_name".into()
                },
            ]))
        );
        drop(witnesses);
        use super::super::state::{TargetKey, TargetValue};
        let target = TargetKey {
            owner: local,
            namespace: type_,
            name: type_name,
            target_crate_key: foreign,
            target_module_path: module,
            target_name: type_name,
        };
        solver.target_insert(
            target,
            TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin: solver.known.reexport,
                visibility: solver.known.public,
                restricted_module_path: None,
            },
        );
        let node = solver.state.node_id(local, type_, type_name).unwrap();
        solver
            .state
            .certain
            .insert((node, foreign, module, type_name));
        let provenance = super::super::routes_and_imports::ProvenanceRows::empty_for_test(&budget);
        let alternatives = solver
            .derive_authority_alternatives(&provenance, &budget)
            .unwrap();
        assert_eq!(
            alternatives.keys(),
            &BTreeSet::from([LookupKey::Name {
                unit_key: [2; 32],
                module_path: "crate::m".into(),
                namespace: "type".into(),
                name: "TypeName".into(),
            }])
        );
        let before_witnesses = budget.accounted_bytes();
        let logical = solver
            .derive_alternative_witnesses("[]", &provenance, &budget)
            .unwrap();
        assert_eq!(logical.rows().len(), 1);
        assert!(logical.rows().iter().any(|row| row.owner == local
            && row.target_unit == foreign
            && row.origin == AlternativeOrigin::NamedImport));
        let logical_charge = logical._budget.accounted_bytes();
        assert!(
            logical_charge
                >= (logical.rows.capacity() * std::mem::size_of::<AlternativeWitness>()) as u64
        );
        drop(logical);
        assert_eq!(budget.accounted_bytes(), before_witnesses);
        drop(alternatives);
        drop(provenance);
        drop(solver);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge {
            missing: Some(Reader::AuthorityBlockers),
            token: CancellationToken::default(),
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        solver.state.insert_owner(foreign, module, 0, 0, None);
        let witnesses = solver.derive_authority_witnesses(&budget).unwrap();
        assert!(
            solver
                .derive_foreign_owner_blockers(&witnesses, &budget)
                .err()
                .unwrap()
                .to_string()
                .contains("DemandsChanged")
        );
        drop(solver);
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge {
            missing: Some(Reader::AuthorityAlternatives),
            token: CancellationToken::default(),
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let local = solver.state.insert_owner(own, root, 0, 0, None);
        let node = solver
            .state
            .insert_node(solver.arena, local, type_, type_name);
        solver.target_insert(
            TargetKey {
                owner: local,
                namespace: type_,
                name: type_name,
                target_crate_key: foreign,
                target_module_path: module,
                target_name: type_name,
            },
            TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin: solver.known.reexport,
                visibility: solver.known.public,
                restricted_module_path: None,
            },
        );
        solver
            .state
            .certain
            .insert((node, foreign, module, type_name));
        let provenance = super::super::routes_and_imports::ProvenanceRows::empty_for_test(&budget);
        assert!(
            solver
                .derive_authority_alternatives(&provenance, &budget)
                .err()
                .unwrap()
                .to_string()
                .contains("DemandsChanged")
        );
        solver.foreign.cancellation().cancel();
        assert!(
            solver
                .derive_alternative_witnesses("[]", &provenance, &budget)
                .err()
                .unwrap()
                .is_cancelled()
        );
    }

    #[test]
    fn explicit_name_seeds_require_present_local_or_foreign_bindings() {
        use super::super::arena::SolverArena;
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{BindingImport, ImportKey, KnownStrings, TargetKey, TargetValue};
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            CanonicalValue, CapturedRow, KeyCapture, Witness,
        };
        struct Bridge(CancellationToken);
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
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
                    .map(|key| {
                        let hit = reader == Reader::ExplicitNames
                            && matches!(key, LookupKey::Name { name, .. } if name == "Foreign");
                        Witness {
                            reader,
                            unit_key: key.unit_key(),
                            captures: vec![KeyCapture {
                                key: key.clone(),
                                rows: if hit {
                                    vec![CapturedRow {
                                        canonical: vec![CanonicalValue::Boolean(true)],
                                        execution: vec![serde_json::json!(1)],
                                    }]
                                } else {
                                    Vec::new()
                                },
                            }],
                            digest: [0; 32],
                        }
                    })
                    .collect())
                    },
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> CancellationToken {
                self.0.clone()
            }
        }
        let budget = RetentionBudget::for_test_capacity(16 * 1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        let remote = arena.intern_key(&[2; 32]);
        arena.identity = Some(own);
        let root = arena.intern_str("crate");
        let remote_path = arena.intern_str("crate::provider");
        let declaration = arena.intern_str("Declared");
        let local_name = arena.intern_str("Local");
        let imported = arena.intern_str("Imported");
        let incomplete = arena.intern_str("Incomplete");
        let foreign_name = arena.intern_str("Foreign");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let module = solver.state.insert_owner(own, root, 0, 0, None);
        let local = solver.state.insert_owner(own, root, 7, 5, Some(module));
        let provider = solver.state.insert_owner(remote, remote_path, 0, 0, None);
        for (owner, name) in [
            (module, declaration),
            (local, local_name),
            (module, imported),
            (module, incomplete),
            (provider, foreign_name),
        ] {
            solver
                .state
                .insert_node(solver.arena, owner, solver.known.type_, name);
        }
        for (owner, name, blob, site) in [(module, declaration, 7, 10), (local, local_name, 7, 11)]
        {
            solver.target_insert(
                TargetKey {
                    owner,
                    namespace: solver.known.type_,
                    name,
                    target_crate_key: own,
                    target_module_path: root,
                    target_name: name,
                },
                TargetValue {
                    declaration_blob_id: Some(blob),
                    declaration_site: Some(site),
                    origin: solver.known.declaration,
                    visibility: solver.known.public,
                    restricted_module_path: None,
                },
            );
        }
        solver.state.local_seed_witnesses.insert((7, 11));
        for (ordinal, name) in [(1, imported), (2, incomplete)] {
            let key = ImportKey {
                blob_id: 7,
                import_ordinal: ordinal,
                module_path: root,
            };
            solver.state.imports.insert(
                key,
                BindingImport {
                    blob_id: 7,
                    import_ordinal: ordinal,
                    module_path: root,
                    owner: module,
                    is_glob: false,
                    bound_name: Some(name),
                    imported_name: Some(name),
                    visibility: solver.known.public,
                    restricted_module_path: None,
                    segments: 1,
                    is_extern_crate: false,
                },
            );
            solver
                .state
                .import_complete
                .insert((key, solver.known.type_));
            if ordinal == 1 {
                solver
                    .state
                    .import_present
                    .insert((key, solver.known.type_));
            }
        }
        let witnesses = solver.derive_authority_witnesses(&budget).unwrap();
        let seeds = solver
            .derive_explicit_name_seeds(&witnesses, &budget)
            .unwrap();
        let node = |owner, name| {
            solver
                .state
                .node_id(owner, solver.known.type_, name)
                .unwrap()
        };
        assert_eq!(
            seeds.names,
            HashSet::from([
                node(module, declaration),
                node(local, local_name),
                node(module, imported),
                node(provider, foreign_name),
            ])
        );
        assert!(!seeds.names.contains(&node(module, incomplete)));
    }

    #[test]
    fn generated_alternative_capture_is_typed_and_owned() {
        use super::super::arena::SolverArena;
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::{KnownStrings, TargetKey, TargetValue};
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            CanonicalValue, CapturedRow, KeyCapture, Witness,
        };
        use serde_json::json;

        struct Bridge(CancellationToken);
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
            }
            fn capture(
                &mut self,
                reader: Reader,
                keys: &[LookupKey],
            ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead>
            {
                crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(
                    || {
                        assert_eq!(reader, Reader::AuthorityAlternatives);
                        Ok(keys
                            .iter()
                            .map(|key| {
                                let LookupKey::Name {
                                    unit_key,
                                    module_path,
                                    namespace,
                                    name,
                                } = key
                                else {
                                    panic!("expected name key")
                                };
                                Witness {
                                    reader,
                                    unit_key: *unit_key,
                                    captures: vec![KeyCapture {
                                        key: key.clone(),
                                        rows: vec![CapturedRow {
                                            canonical: vec![
                                                CanonicalValue::Text(module_path.clone()),
                                                CanonicalValue::Text(namespace.clone()),
                                                CanonicalValue::Text(name.clone()),
                                                CanonicalValue::SemanticInteger(3),
                                            ],
                                            execution: vec![
                                                json!(41),
                                                json!(module_path),
                                                json!(namespace),
                                                json!(name),
                                                json!(77),
                                                json!(9),
                                                json!("dep::Generated"),
                                                json!(3),
                                            ],
                                        }],
                                    }],
                                    digest: [0; 32],
                                }
                            })
                            .collect())
                    },
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> CancellationToken {
                self.0.clone()
            }
        }
        let budget = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        arena.identity = Some(own);
        let root = arena.intern_str("crate");
        let module = arena.intern_str("dep");
        let bound = arena.intern_str("Alias");
        let generated = arena.intern_str("Generated");
        let relations: &[(&str, &[&str])] = &[
            (
                "main.resolution_node_catalog",
                &["blob_id", "source_scope", "identity_digest"],
            ),
            ("main.resolution_identities", &["id", "identity_digest"]),
            (
                "main.resolution_semantic_catalog",
                &["blob_id", "local_key", "identity_digest", "shared_identity"],
            ),
            (
                "main.resolution_semantic_sites",
                &["blob_id", "source_site", "semantic_role", "semantic_key"],
            ),
            ("main.code_units", &["blob_id", "unit_key", "exact_fqn"]),
            (
                "main.source_declaration_units",
                &["blob_id", "declaration_id", "unit_key"],
            ),
            (
                "cr_macro_items",
                &[
                    "module_path",
                    "namespace",
                    "name",
                    "blob_id",
                    "declaration_id",
                ],
            ),
        ];
        for &(relation, columns) in relations {
            let relation = arena.intern_str(relation);
            let columns = columns
                .iter()
                .map(|column| arena.intern_str(column))
                .collect();
            arena.extra_input_columns.insert(relation, columns);
        }
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let owner = solver.state.insert_owner(own, root, 0, 0, None);
        let node = solver
            .state
            .insert_node(solver.arena, owner, solver.known.type_, bound);
        solver.target_insert(
            TargetKey {
                owner,
                namespace: solver.known.type_,
                name: bound,
                target_crate_key: foreign,
                target_module_path: module,
                target_name: generated,
            },
            TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin: solver.known.reexport,
                visibility: solver.known.public,
                restricted_module_path: None,
            },
        );
        solver
            .state
            .certain
            .insert((node, foreign, module, generated));
        let provenance = super::super::routes_and_imports::ProvenanceRows::empty_for_test(&budget);
        let captured = solver
            .derive_authority_alternatives(&provenance, &budget)
            .unwrap();
        let rows = captured.generated((foreign, module, solver.known.type_, generated));
        assert_eq!(rows.len(), 1);
        assert_eq!(
            (
                rows[0].declaration_blob,
                rows[0].declaration_id,
                rows[0].occurrences
            ),
            (Some(77), Some(9), 3)
        );
        assert_eq!(
            solver.arena.string(rows[0].exact_fqn.unwrap()),
            "dep::Generated"
        );
        let keys = AuthorityOwnerKeys {
            rows: vec![AuthorityOwnerKey {
                owner,
                module: root,
                rel_path: None,
                scope_digest: None,
                blob_id: None,
                native_scope: None,
                parent: None,
            }],
            _budget: ArenaBudget::new(&budget),
        };
        let logical = solver
            .derive_alternative_witnesses("[]", &provenance, &budget)
            .unwrap();
        let placed = solver
            .place_alternative_witnesses(&logical, &budget)
            .unwrap();
        let store_budget = crate::analyzer::store::cache_budget::StoreCacheBudget::new(&budget)
            .for_rust_request(&budget);
        let directory = tempfile::tempdir().unwrap();
        let spool =
            crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows::create_in(
                directory.path(),
                &store_budget,
                &CancellationToken::default(),
            )
            .unwrap();
        super::super::digest_and_spool::spool_authority_alternatives(
            &rusqlite::Connection::open_in_memory().unwrap(),
            &solver,
            &keys,
            &placed,
            &captured,
            &spool,
            &budget,
        )
        .unwrap();
        spool.seal().unwrap();
        let mut product = Vec::new();
        spool
            .visit("binding_alternatives", 0, |rows, _| {
                product.extend_from_slice(rows);
                Ok(())
            })
            .unwrap();
        use rusqlite::types::Value;
        assert_eq!(
            product,
            vec![vec![
                Value::Text("crate".into()),
                Value::Text(String::new()),
                Value::Blob(Vec::new()),
                Value::Text("type".into()),
                Value::Text("Alias".into()),
                Value::Blob(vec![2; 32]),
                Value::Text("dep".into()),
                Value::Text("Generated".into()),
                Value::Null,
                Value::Text("named_import".into()),
                Value::Integer(77),
                Value::Null,
                Value::Integer(9),
                Value::Text("public".into()),
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Null,
                Value::Text(String::new()),
                Value::Null,
                Value::Text("dep::Generated".into()),
                Value::Text("generated".into()),
                Value::Integer(3)
            ]]
        );
        solver.foreign.cancellation().cancel();
        assert!(
            super::super::digest_and_spool::spool_authority_alternatives(
                &rusqlite::Connection::open_in_memory().unwrap(),
                &solver,
                &keys,
                &placed,
                &captured,
                &spool,
                &budget,
            )
            .unwrap_err()
            .is_cancelled()
        );
        drop(spool);
        drop(placed);
        drop(logical);
        drop(keys);
        let charge = captured._budget.accounted_bytes();
        let map_bytes = captured.generated.capacity()
            * std::mem::size_of::<(ForeignAlternativeKey, Vec<ForeignGeneratedAlternative>)>()
            + captured
                .generated
                .values()
                .map(|rows| rows.capacity() * std::mem::size_of::<ForeignGeneratedAlternative>())
                .sum::<usize>();
        assert!(charge >= map_bytes as u64);
        let before_drop = budget.accounted_bytes();
        drop(captured);
        assert_eq!(budget.accounted_bytes(), before_drop - charge);
        solver.foreign.cancellation().cancel();
        assert!(
            solver
                .derive_authority_alternatives(&provenance, &budget)
                .err()
                .unwrap()
                .is_cancelled()
        );
    }

    #[test]
    fn foreign_blocker_adapter_propagates_evidence_through_globs() {
        use super::super::arena::SolverArena;
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::KnownStrings;
        use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
            CanonicalValue, CapturedRow, KeyCapture, Witness,
        };
        struct Bridge(CancellationToken);
        impl ForeignBridge for Bridge {
            fn speculative_units(&self) -> Vec<[u8; 32]> {
                Vec::new()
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
                            .map(|key| Witness {
                                reader,
                                unit_key: key.unit_key(),
                                captures: vec![KeyCapture {
                                    key: key.clone(),
                                    rows: if reader == Reader::AuthorityBlockers {
                                        vec![CapturedRow {
                                            canonical: vec![CanonicalValue::Text("blocker".into())],
                                            execution: vec![
                                                serde_json::json!(1),
                                                serde_json::json!("crate::dep"),
                                                serde_json::json!("type"),
                                                serde_json::json!(""),
                                                serde_json::json!("OpenBoundary"),
                                                serde_json::json!("workspace_local"),
                                                serde_json::json!("02".repeat(32)),
                                                serde_json::json!("crate::dep"),
                                                serde_json::json!(""),
                                                serde_json::json!("import"),
                                                serde_json::json!(0),
                                                serde_json::json!("OpenBoundary"),
                                                serde_json::json!(""),
                                                serde_json::json!("type"),
                                                serde_json::json!(2),
                                            ],
                                        }]
                                    } else {
                                        Vec::new()
                                    },
                                }],
                                digest: [0; 32],
                            })
                            .collect())
                    },
                )
            }
            fn promote(&mut self, _: [u8; 32]) -> Result<()> {
                Ok(())
            }
            fn cancellation(&self) -> CancellationToken {
                self.0.clone()
            }
        }
        let budget = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        arena.identity = Some(own);
        let root = arena.intern_str("crate");
        let dep = arena.intern_str("crate::dep");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(CancellationToken::default());
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let local = solver.state.insert_owner(own, root, 0, 0, None);
        let remote = solver.state.insert_owner(foreign, dep, 0, 0, None);
        solver.state.globs.insert((local, remote));
        let witnesses = solver.derive_authority_witnesses(&budget).unwrap();
        let actual = solver
            .derive_foreign_owner_blockers(&witnesses, &budget)
            .unwrap();
        assert_eq!(actual.rows().len(), 2);
        for owner in [local, remote] {
            let row = actual.rows().iter().find(|row| row.owner == owner).unwrap();
            assert_eq!(solver.arena.string(row.namespace), "type");
            assert_eq!(solver.arena.string(row.reason), "OpenBoundary");
            assert_eq!(solver.arena.string(row.boundary), "workspace_local");
            assert_eq!(solver.arena.key(row.evidence_unit), &[2; 32]);
            assert_eq!(solver.arena.string(row.evidence_module), "crate::dep");
            assert_eq!(row.evidence_occurrences, 2);
        }
    }

    #[test]
    fn owner_wide_blockers_propagate_through_glob_cycles() {
        let budget = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        let empty = 0;
        let blocker = AuthorityBlocker {
            owner: 0,
            namespace: 1,
            name: empty,
            reason: 2,
            boundary: 3,
            evidence_unit: 4,
            evidence_module: 5,
            evidence_path: 6,
            evidence_kind: 7,
            evidence_key: 8,
            owner_gap: true,
            evidence_reason: 9,
            evidence_name: 10,
            evidence_namespace: 11,
            evidence_occurrences: 2,
            inventory_gap: Some(42),
            inventory_only: true,
        };
        let named = AuthorityBlocker {
            owner: 1,
            name: 12,
            owner_gap: false,
            ..blocker
        };
        let other = AuthorityBlocker {
            owner: 0,
            namespace: 13,
            inventory_gap: None,
            inventory_only: false,
            ..blocker
        };
        let seeds = [blocker, named, other, blocker];
        let globs = BTreeSet::from([(1, 0), (0, 1), (2, 1), (3, 2)]);
        let baseline = budget.accounted_bytes();
        let actual =
            propagate_owner_blockers(seeds, &globs, empty, &budget, &CancellationToken::default())
                .unwrap();
        let charge = actual._budget.accounted_bytes();
        assert!(
            charge >= (actual.rows().capacity() * std::mem::size_of::<AuthorityBlocker>()) as u64,
            "the retained charge covers allocated blocker capacity"
        );
        assert_eq!(
            budget.accounted_bytes(),
            baseline + charge,
            "temporary charges are released"
        );
        let mut expected = HashSet::from([blocker, other, named]);
        for owner in 0..=3 {
            expected.insert(AuthorityBlocker {
                owner,
                owner_gap: false,
                ..blocker
            });
            expected.insert(AuthorityBlocker {
                owner,
                owner_gap: false,
                ..other
            });
        }
        assert_eq!(actual.rows(), &expected);
        assert!(
            actual.rows().contains(&AuthorityBlocker {
                owner_gap: false,
                ..blocker
            }),
            "the cycle revisits the origin as inherited evidence"
        );
        assert!(actual.rows().iter().all(|row| (
            row.evidence_unit,
            row.evidence_module,
            row.evidence_path,
            row.evidence_kind,
            row.evidence_key,
            row.evidence_reason,
            row.evidence_name,
            row.evidence_namespace,
            row.evidence_occurrences
        ) == (4, 5, 6, 7, 8, 9, 10, 11, 2)));
        let cancelled = CancellationToken::default();
        cancelled.cancel();
        assert!(
            propagate_owner_blockers(seeds, &globs, empty, &budget, &cancelled)
                .err()
                .unwrap()
                .is_cancelled()
        );
        drop(actual);
        assert_eq!(
            budget.accounted_bytes(),
            baseline,
            "dropping blockers releases their charge"
        );
    }

    #[test]
    fn rejection_follows_cycles_and_blocked_successors() {
        let mut state = SolverState::default();
        for (source, target) in [(0, 4), (1, 2), (2, 1), (2, 4), (3, 5)] {
            state.edges.insert((source, target, false, false));
        }
        let candidates = BTreeSet::from([0, 1, 2, 3, 5, 6]);
        let blocked = HashSet::from([4, 5]);
        let owner = RetentionBudget::for_test_capacity(1024 * 1024);
        let actual = retain_unblocked_explicit_names(
            &state,
            &candidates,
            &blocked,
            &owner,
            &CancellationToken::default(),
        )
        .unwrap();
        assert_eq!(actual.names(), &BTreeSet::from([6]));
        let charge = actual._budget.accounted_bytes();
        assert!(charge > 0);
        let before_drop = owner.accounted_bytes();
        drop(actual);
        assert_eq!(owner.accounted_bytes(), before_drop - charge);
    }

    #[test]
    fn blocker_spool_groups_rows_and_preserves_gap_ordinals() {
        use super::super::arena::SolverArena;
        use super::super::digest_and_spool::spool_authority_blockers;
        use super::super::stage1::{ForeignBridge, Solver};
        use super::super::state::KnownStrings;
        use crate::analyzer::store::cache_budget::StoreCacheBudget;
        use crate::analyzer::store::rust_unit_summaries::staged::owned::OwnedRows;
        use rusqlite::types::Value;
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
        let budget = RetentionBudget::for_test_capacity(8 * 1024 * 1024);
        let store_budget = StoreCacheBudget::new(&budget).for_rust_request(&budget);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        arena.identity = Some(own);
        let root = arena.intern_str("crate");
        let empty = arena.intern_str("");
        let a = arena.intern_str("A");
        let b = arena.intern_str("B");
        let reason = arena.intern_str("unknown_activation");
        let known = KnownStrings::intern(&mut arena);
        let mut bridge = Bridge(CancellationToken::default());
        let solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let keys = AuthorityOwnerKeys {
            rows: vec![AuthorityOwnerKey {
                owner: 0,
                module: root,
                rel_path: None,
                scope_digest: None,
                blob_id: None,
                native_scope: None,
                parent: None,
            }],
            _budget: ArenaBudget::new(&budget),
        };
        let first = AuthorityBlocker {
            owner: 0,
            namespace: solver.known.type_,
            name: a,
            reason,
            boundary: empty,
            evidence_unit: own,
            evidence_module: root,
            evidence_path: empty,
            evidence_kind: empty,
            evidence_key: 0,
            owner_gap: true,
            evidence_reason: empty,
            evidence_name: empty,
            evidence_namespace: empty,
            evidence_occurrences: 1,
            inventory_gap: Some(0),
            inventory_only: false,
        };
        let blockers = AuthorityBlockers {
            rows: HashSet::from([
                first,
                AuthorityBlocker {
                    inventory_gap: Some(1),
                    inventory_only: true,
                    ..first
                },
                AuthorityBlocker {
                    name: b,
                    inventory_gap: Some(2),
                    inventory_only: true,
                    ..first
                },
            ]),
            _budget: ArenaBudget::new(&budget),
        };
        let directory = tempfile::tempdir().unwrap();
        let spool = OwnedRows::create_in(
            directory.path(),
            &store_budget,
            &CancellationToken::default(),
        )
        .unwrap();
        spool_authority_blockers(&solver, &keys, &blockers, &spool, &budget).unwrap();
        spool.seal().unwrap();
        let mut rows = Vec::new();
        spool
            .visit("binding_blockers", 0, |chunk, _| {
                rows.extend_from_slice(chunk);
                Ok(())
            })
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows.iter()
                .map(|row| (&row[4], &row[16]))
                .collect::<Vec<_>>(),
            vec![
                (&Value::Text("A".into()), &Value::Integer(0)),
                (&Value::Text("B".into()), &Value::Integer(1))
            ]
        );
        let mut origins = Vec::new();
        spool
            .visit("binding_blocker_origins", 0, |chunk, _| {
                origins.extend_from_slice(chunk);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            origins,
            vec![
                vec![Value::Integer(0), Value::Integer(1)],
                vec![Value::Integer(0), Value::Integer(2)],
                vec![Value::Integer(1), Value::Integer(3)]
            ]
        );
        solver.foreign.cancellation().cancel();
        assert!(
            spool_authority_blockers(&solver, &keys, &blockers, &spool, &budget)
                .unwrap_err()
                .is_cancelled()
        );
    }
}
