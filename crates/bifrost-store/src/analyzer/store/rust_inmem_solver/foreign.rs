//! The ten `P2a` foreign capture readers over the in-memory solver state.
//!
//! Demand keys are computed from the settled relations in Rust and handed to
//! the existing `ForeignCaptureMemo` through [`super::stage1::ForeignBridge`].
//! The captured execution payload is the same typed row the SQL writer would
//! stage in `cr_captured_foreign`, so the writer semantics port one-to-one.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::arena::{KeyId, StrId};
use super::binding_invariants::{BindingInvariant, InvariantViolation, fail_closed};
use super::stage1::{PassWork, Solver};
use super::state::{
    EndpointKey, ForeignSymbolKey, ForeignSymbolValue, OpenName, TargetKey, TargetValue,
};
use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
    CapturedRow, LookupKey, Reader, Witness,
};
use crate::analyzer::store::{Result, StoreError};
use serde_json::Value;

type ForeignSymbolSupport = (
    [u8; 32],
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    KeyId,
    String,
    String,
    String,
    i64,
);

fn reduce_foreign_symbol_supports(
    supports: Vec<ForeignSymbolSupport>,
) -> Vec<ForeignSymbolSupport> {
    let mut reduced = BTreeMap::<
        (
            [u8; 32],
            String,
            String,
            String,
            KeyId,
            String,
            String,
            String,
        ),
        (String, String, Option<String>, i64),
    >::new();
    for (
        unit,
        module,
        namespace,
        name,
        origin,
        visibility,
        restriction,
        target_crate_key,
        target_module_path,
        target_name,
        declaration_kind,
        occurrences,
    ) in supports
    {
        let key = (
            unit,
            module.clone(),
            namespace.clone(),
            name.clone(),
            target_crate_key,
            target_module_path.clone(),
            target_name.clone(),
            declaration_kind.clone(),
        );
        reduced
            .entry(key)
            .and_modify(|support| {
                support.0 = support.0.clone().min(origin.clone());
                support.1 = support.1.clone().min(visibility.clone());
                support.2 = support.2.clone().min(restriction.clone());
                support.3 = support.3.max(occurrences);
            })
            .or_insert((origin, visibility, restriction, occurrences));
    }
    reduced
        .into_iter()
        .map(
            |(
                (
                    unit,
                    module,
                    namespace,
                    name,
                    target_crate_key,
                    target_module_path,
                    target_name,
                    declaration_kind,
                ),
                (origin, visibility, restriction, occurrences),
            )| {
                (
                    unit,
                    module,
                    namespace,
                    name,
                    origin,
                    visibility,
                    restriction,
                    target_crate_key,
                    target_module_path,
                    target_name,
                    declaration_kind,
                    occurrences,
                )
            },
        )
        .collect()
}

impl Solver<'_> {
    pub(in crate::analyzer::store) fn foreign_module_owners(
        &self,
    ) -> Vec<(super::state::OwnerId, KeyId, StrId)> {
        let Some(identity) = self.identity() else {
            return Vec::new();
        };
        self.state
            .owners
            .iter()
            .enumerate()
            .filter(|(_, owner)| {
                owner.crate_key != identity && owner.blob_id == 0 && owner.binder_scope == 0
            })
            .map(|(index, owner)| {
                (
                    super::state::OwnerId::try_from(index).unwrap(),
                    owner.crate_key,
                    owner.module_path,
                )
            })
            .collect()
    }

    pub(in crate::analyzer::store) fn module_key(
        &self,
        crate_key: KeyId,
        module_path: StrId,
    ) -> LookupKey {
        LookupKey::Module {
            unit_key: *self.arena.key(crate_key),
            module_path: self.arena.string(module_path).to_owned(),
        }
    }

    pub(in crate::analyzer::store) fn name_key(
        &self,
        crate_key: KeyId,
        module_path: StrId,
        namespace: StrId,
        name: StrId,
    ) -> LookupKey {
        LookupKey::Name {
            unit_key: *self.arena.key(crate_key),
            module_path: self.arena.string(module_path).to_owned(),
            namespace: self.arena.string(namespace).to_owned(),
            name: self.arena.string(name).to_owned(),
        }
    }

    pub(in crate::analyzer::store) fn binding_keys(&self) -> Vec<LookupKey> {
        let mut keys = Vec::new();
        let glob_providers: BTreeSet<_> =
            self.state.globs.iter().map(|&(_, owner)| owner).collect();
        for (owner, crate_key, module_path) in self.foreign_module_owners() {
            if glob_providers.contains(&owner) {
                keys.push(self.module_key(crate_key, module_path));
            } else {
                for &(_, namespace, name) in self
                    .state
                    .names
                    .range((owner, StrId::MIN, StrId::MIN)..=(owner, StrId::MAX, StrId::MAX))
                {
                    keys.push(self.name_key(crate_key, module_path, namespace, name));
                }
            }
        }
        keys
    }

    pub(in crate::analyzer::store) fn module_keys(&self) -> Vec<LookupKey> {
        self.foreign_module_owners()
            .into_iter()
            .map(|(_, crate_key, module_path)| self.module_key(crate_key, module_path))
            .collect()
    }

    pub(in crate::analyzer::store) fn binding_open_keys(&self) -> Vec<LookupKey> {
        let mut keys = self.module_keys();
        for (owner, crate_key, module_path) in self.foreign_module_owners() {
            for &(_, namespace, name) in self
                .state
                .names
                .range((owner, StrId::MIN, StrId::MIN)..=(owner, StrId::MAX, StrId::MAX))
            {
                if namespace == self.known.type_ || namespace == self.known.value {
                    keys.push(self.name_key(crate_key, module_path, namespace, name));
                }
            }
        }
        keys
    }

    pub(in crate::analyzer::store) fn subject_keys(
        &self,
        names: impl Iterator<Item = (super::state::OwnerId, StrId, StrId)>,
    ) -> Vec<(LookupKey, super::state::OwnerId, StrId, StrId)> {
        let mut keys = Vec::new();
        for (owner, namespace, name) in names {
            let row = self.state.owner(owner);
            if row.blob_id != 0 || row.binder_scope != 0 || Some(row.crate_key) == self.identity() {
                continue;
            }
            let subject = format!(
                "{}::{}",
                self.arena.string(row.module_path),
                self.arena.string(name)
            );
            keys.push((
                LookupKey::BindingSubject {
                    unit_key: *self.arena.key(row.crate_key),
                    subject,
                    namespace: self.arena.string(namespace).to_owned(),
                },
                owner,
                namespace,
                name,
            ));
        }
        keys
    }

    pub(in crate::analyzer::store) fn capture(
        &mut self,
        reader: Reader,
        mut keys: Vec<LookupKey>,
    ) -> Result<super::stage1::CapturedRead> {
        keys.sort();
        keys.dedup();
        if keys.is_empty() {
            return Ok(super::stage1::CapturedRead::empty());
        }
        let _timing = crate::profiling::scope_with(|| {
            format!(
                "rust_solver.foreign_capture reader={reader:?} keys={} unit={:02x?}",
                keys.len(),
                self.identity().map(|key| self.arena.key(key))
            )
        });
        let witnesses = self.foreign.capture(reader, &keys)?;
        reader.check_execution_types(&witnesses)?;
        Ok(witnesses)
    }

    // Foreign selections are pinned for this solver attempt. Capture a key once,
    // while local lookup and glob deltas continue to join with stored targets.
    // Unadmitted units have no returned key and remain eligible for retry.
    fn capture_binding_delta(
        &mut self,
        reader: Reader,
        keys: Vec<LookupKey>,
    ) -> Result<super::stage1::CapturedRead> {
        let mut pending = Vec::new();
        for (index, key) in keys.into_iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if !self.foreign_applied.contains(&(reader, key.clone())) {
                pending.push(key);
            }
        }
        let captured = self.capture(reader, pending)?;
        for witness in &captured {
            for row in &witness.captures {
                let entry = (reader, row.key.clone());
                if !self.foreign_applied.contains(&entry) {
                    self.charge_bytes(row.key.retained_bytes().saturating_add(96));
                    self.foreign_applied.insert(entry);
                }
            }
        }
        Ok(captured)
    }

    pub(in crate::analyzer::store) fn row_value<'v>(
        &self,
        reader: Reader,
        key: &LookupKey,
        row: &'v CapturedRow,
        name: &str,
    ) -> Option<&'v Value> {
        let columns = reader.solver_execution_columns(key);
        let index = columns
            .iter()
            .position(|(column, _)| *column == name)
            .unwrap_or_else(|| panic!("foreign reader {reader:?} has no execution column {name}"));
        Some(
            row.execution.get(index).unwrap_or_else(|| {
                panic!("foreign reader {reader:?} returned a short execution row")
            }),
        )
    }

    pub(in crate::analyzer::store) fn row_text(
        &self,
        reader: Reader,
        key: &LookupKey,
        row: &CapturedRow,
        name: &str,
    ) -> Option<String> {
        match self.row_value(reader, key, row, name)? {
            Value::String(text) => Some(text.clone()),
            Value::Null => None,
            other => panic!("captured {name} is not text: {other:?}"),
        }
    }

    pub(in crate::analyzer::store) fn row_int(
        &self,
        reader: Reader,
        key: &LookupKey,
        row: &CapturedRow,
        name: &str,
    ) -> Option<i64> {
        match self.row_value(reader, key, row, name)? {
            Value::Number(value) => value.as_i64(),
            Value::Bool(value) => Some(i64::from(*value)),
            Value::Null => None,
            other => panic!("captured {name} is not an integer: {other:?}"),
        }
    }

    pub(in crate::analyzer::store) fn row_key(
        &mut self,
        reader: Reader,
        key: &LookupKey,
        row: &CapturedRow,
        name: &str,
    ) -> Option<KeyId> {
        let hex = match self.row_value(reader, key, row, name)? {
            Value::String(hex) => hex.clone(),
            Value::Null => return None,
            other => panic!("captured {name} is not a crate key: {other:?}"),
        };
        let blob = decode_hex_32(&hex);
        Some(self.arena.intern_key(&blob))
    }

    pub(in crate::analyzer::store) fn intern(&mut self, text: &str) -> StrId {
        self.arena.intern_str(text)
    }

    pub(in crate::analyzer::store) fn intern_opt(&mut self, text: Option<String>) -> Option<StrId> {
        text.map(|text| self.arena.intern_str(&text))
    }

    pub(in crate::analyzer::store) fn rows<'w>(
        witnesses: &'w [Witness],
    ) -> impl Iterator<Item = (&'w LookupKey, &'w CapturedRow)> + 'w {
        witnesses.iter().flat_map(|witness| {
            witness
                .captures
                .iter()
                .flat_map(move |capture| capture.rows.iter().map(move |row| (&capture.key, row)))
        })
    }
}

// The pass methods are declared here so the stage driver and the writer rules
// stay in one file.
impl Solver<'_> {
    pub(super) fn gap_names(&mut self, work: &PassWork) -> Result<usize> {
        let mut added = 0;
        let delta = work.name_delta.clone();
        let mut wanted = Vec::new();
        let mut index_budget = self.budget.temporary();
        index_budget.ensure(self.state.gaps.len().saturating_mul(128));
        let mut gaps_by_subject: HashMap<&str, Vec<usize>> = HashMap::new();
        for (index, gap) in self.state.gaps.iter().enumerate() {
            if matches!(
                gap.gap_kind.map(|kind| self.arena.string(kind)),
                Some("open_export_inventory" | "unknown_activation")
            ) && let Some(subject) = gap.subject
            {
                gaps_by_subject
                    .entry(self.arena.string(subject))
                    .or_default()
                    .push(index);
            }
        }
        for (i, &(owner, namespace, name)) in delta.iter().enumerate() {
            if i % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            let row = self.state.owner(owner);
            if Some(row.crate_key) != self.identity() {
                continue;
            }
            let subject = format!(
                "{}::{}",
                self.arena.string(row.module_path),
                self.arena.string(name)
            );
            for &gap_index in gaps_by_subject.get(subject.as_str()).into_iter().flatten() {
                let gap = &self.state.gaps[gap_index];
                let detail = gap
                    .detail
                    .as_deref()
                    .and_then(|detail| serde_json::from_str::<serde_json::Value>(detail).ok());
                let Some(detail) = detail else {
                    continue;
                };
                if detail.get("subject_level").and_then(|value| value.as_str()) != Some("binding") {
                    continue;
                }
                if let Some(scope) = detail.get("binder_scope").and_then(|value| value.as_i64()) {
                    let blob = detail.get("member_blob").and_then(|value| value.as_i64());
                    if blob != Some(row.blob_id) || scope != row.binder_scope {
                        continue;
                    }
                }
                if let Some(gap_namespace) =
                    detail.get("namespace").and_then(|value| value.as_str())
                    && gap_namespace != self.arena.string(namespace)
                {
                    continue;
                }
                let boundary = detail
                    .get("boundary")
                    .and_then(|value| value.as_str())
                    .unwrap_or("workspace_local")
                    .to_owned();
                let inventory = detail
                    .get("inventory")
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "null".to_owned());
                wanted.push((owner, namespace, name, boundary, inventory));
            }
        }
        // Captured subjects for foreign owners.
        let subjects = delta.iter().copied().collect::<Vec<_>>();
        let keys = self.subject_keys(subjects.into_iter());
        let capture_keys = keys.iter().map(|(key, ..)| key.clone()).collect::<Vec<_>>();
        index_budget.ensure(keys.len().saturating_mul(256));
        let mut mapping: HashMap<LookupKey, Vec<_>> = HashMap::new();
        for (key, owner, namespace, name) in keys {
            mapping
                .entry(key)
                .or_default()
                .push((owner, namespace, name));
        }
        let witnesses = self.capture(Reader::GapNames, capture_keys)?;
        for (i, (key, row)) in Self::rows(&witnesses).enumerate() {
            if i % 256 == 0 {
                self.foreign.check_cancelled()?;
            }
            let Some(&(owner, subject_namespace, subject_name)) =
                mapping.get(key).and_then(|rows| rows.first())
            else {
                continue;
            };
            let Some(reason) = self.row_text(Reader::GapNames, key, row, "reason") else {
                continue;
            };
            let Some(boundary) = self.row_text(Reader::GapNames, key, row, "boundary") else {
                continue;
            };
            let inventory = self
                .row_text(Reader::GapNames, key, row, "inventory")
                .unwrap_or_else(|| "null".to_owned());
            let reason_id = if reason == "OpenBoundary" {
                self.known.open_boundary
            } else {
                self.intern(&reason)
            };
            let boundary_id = self.intern(&boundary);
            let inventory_id = self.intern(&inventory);
            if self.state.open_names.insert(OpenName {
                owner,
                namespace: subject_namespace,
                name: subject_name,
                reason: reason_id,
                boundary: boundary_id,
                inventory: inventory_id,
            }) {
                added += 1;
            }
        }
        for (owner, namespace, name, boundary, inventory) in wanted {
            let boundary_id = self.intern(&boundary);
            let inventory_id = self.intern(&inventory);
            if self.state.open_names.insert(OpenName {
                owner,
                namespace,
                name,
                reason: self.known.open_boundary,
                boundary: boundary_id,
                inventory: inventory_id,
            }) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(super) fn foreign_symbols(&mut self, _work: &PassWork) -> Result<usize> {
        let keys = self.binding_keys();
        let witnesses = self.capture_binding_delta(Reader::BindingForeign, keys)?;
        let mut symbols = Vec::new();
        for witness in &witnesses {
            let unit = witness.unit_key;
            for capture in &witness.captures {
                for row in &capture.rows {
                    let key = &capture.key;
                    let Some(module) =
                        self.row_text(Reader::BindingForeign, key, row, "module_path")
                    else {
                        continue;
                    };
                    let Some(namespace) =
                        self.row_text(Reader::BindingForeign, key, row, "namespace")
                    else {
                        continue;
                    };
                    let Some(name) = self.row_text(Reader::BindingForeign, key, row, "name") else {
                        continue;
                    };
                    let Some(origin) = self.row_text(Reader::BindingForeign, key, row, "origin")
                    else {
                        continue;
                    };
                    let Some(visibility) =
                        self.row_text(Reader::BindingForeign, key, row, "visibility")
                    else {
                        continue;
                    };
                    let restriction =
                        self.row_text(Reader::BindingForeign, key, row, "restricted_module_path");
                    let Some(target_crate_key) =
                        self.row_key(Reader::BindingForeign, key, row, "target_crate_key")
                    else {
                        continue;
                    };
                    let Some(target_module_path) =
                        self.row_text(Reader::BindingForeign, key, row, "target_module_path")
                    else {
                        continue;
                    };
                    let Some(target_name) =
                        self.row_text(Reader::BindingForeign, key, row, "target_name")
                    else {
                        continue;
                    };
                    let Some(declaration_kind) =
                        self.row_text(Reader::BindingForeign, key, row, "declaration_kind")
                    else {
                        continue;
                    };
                    let occurrences = self
                        .row_int(Reader::BindingForeign, key, row, "occurrences")
                        .unwrap_or(1);
                    symbols.push((
                        unit,
                        module,
                        namespace,
                        name,
                        origin,
                        visibility,
                        restriction,
                        target_crate_key,
                        target_module_path,
                        target_name,
                        declaration_kind,
                        occurrences,
                    ));
                }
            }
        }
        let symbols = reduce_foreign_symbol_supports(symbols);
        let mut added = 0;
        for (
            unit,
            module,
            namespace,
            name,
            origin,
            visibility,
            restriction,
            target_crate_key,
            target_module_path,
            target_name,
            declaration_kind,
            occurrences,
        ) in symbols
        {
            let crate_key = self.arena.intern_key(&unit);
            let module = self.intern(&module);
            let namespace = self.intern(&namespace);
            let name = self.intern(&name);
            let origin = self.intern(&origin);
            let visibility = self.intern(&visibility);
            let restriction = self.intern_opt(restriction);
            let target_module_path = self.intern(&target_module_path);
            let target_name = self.intern(&target_name);
            let declaration_kind = self.intern(&declaration_kind);
            let key = ForeignSymbolKey {
                crate_key,
                module_path: module,
                namespace,
                name,
                target_crate_key,
                target_module_path,
                target_name,
                declaration_kind,
            };
            if self.state.foreign_symbols.contains_key(&key) {
                continue;
            }
            if (self.arena.string(visibility) == "public" && restriction.is_some())
                || (self.arena.string(visibility) == "restricted" && restriction.is_none())
            {
                fail_closed(
                    self,
                    InvariantViolation::new(
                        BindingInvariant::ClassIForeignSymbolPreconditions,
                        vec![format!(
                            "foreign symbol {:?}/{:?} has visibility {:?} with restriction {:?}",
                            self.arena.string(module),
                            self.arena.string(name),
                            self.arena.string(visibility),
                            restriction.map(|path| self.arena.string(path)),
                        )],
                    ),
                );
            }
            let value = ForeignSymbolValue {
                origin,
                visibility,
                restricted_module_path: restriction,
                occurrences,
            };
            self.charge::<(ForeignSymbolKey, ForeignSymbolValue)>(1);
            self.state.foreign_symbols.insert(key, value);
            added += 1;
            added += self.foreign_symbol_trigger(
                crate_key,
                module,
                namespace,
                name,
                target_crate_key,
                target_module_path,
                target_name,
                declaration_kind,
                value,
            );
        }
        Ok(added)
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::analyzer::store) fn foreign_symbol_trigger(
        &mut self,
        crate_key: KeyId,
        module: StrId,
        namespace: StrId,
        name: StrId,
        target_crate_key: KeyId,
        target_module_path: StrId,
        target_name: StrId,
        declaration_kind: StrId,
        value: ForeignSymbolValue,
    ) -> usize {
        let endpoint = EndpointKey {
            target_crate_key,
            target_module_path,
            namespace,
            target_name,
        };
        let mut added = 0;
        let current_class = self
            .state
            .foreign_classes
            .get(&(endpoint, declaration_kind))
            .copied()
            .unwrap_or(0);
        let delta = (value.occurrences - current_class).max(0);
        let entry = self
            .state
            .foreign_endpoints
            .entry(endpoint)
            .or_insert((0, self.known.unknown));
        entry.0 += delta;
        let multiple_kinds = self
            .state
            .foreign_classes
            .keys()
            .any(|(key, kind)| *key == endpoint && *kind != declaration_kind);
        entry.1 = if multiple_kinds {
            self.known.unknown
        } else {
            declaration_kind
        };
        let class = self
            .state
            .foreign_classes
            .entry((endpoint, declaration_kind))
            .or_insert(0);
        *class = (*class).max(value.occurrences);
        if let Some(owner) = self.state.owner_by_key(crate_key, module, 0, 0) {
            let key = TargetKey {
                owner,
                namespace,
                name,
                target_crate_key,
                target_module_path,
                target_name,
            };
            let target = TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin: value.origin,
                visibility: value.visibility,
                restricted_module_path: value.restricted_module_path,
            };
            if self.system_target_insert(key, target) {
                added += 1;
            }
        }
        added
    }

    pub(in crate::analyzer::store) fn system_target_insert(
        &mut self,
        key: TargetKey,
        value: TargetValue,
    ) -> bool {
        if self.state.targets.contains_key(&key) {
            return false;
        }
        self.charge::<(TargetKey, TargetValue)>(1);
        self.state.targets.insert(key, value);
        self.target_index
            .entry((key.owner, key.namespace, key.name))
            .or_default()
            .push((key, value));
        if value.origin == self.known.declaration {
            self.declaration_dirty
                .insert((key.owner, key.namespace, key.name));
            self.declaration_endpoints
                .entry((key.owner, key.namespace, key.name))
                .or_default()
                .insert((
                    key.target_crate_key,
                    key.target_module_path,
                    key.target_name,
                ));
        }
        if let Some(keys) = self
            .lookups_by_name
            .get(&(key.owner, key.namespace, key.name))
        {
            self.present_dirty.extend(keys.iter().copied());
        }
        self.pending_targets.insert(key);
        true
    }

    pub(super) fn foreign_conflicts(&mut self, work: &PassWork) -> Result<usize> {
        let names = work.name_delta.iter().copied().collect::<Vec<_>>();
        let keys = self.subject_keys(names.into_iter());
        let mut mapping = BTreeMap::new();
        let mut primary_keys = Vec::new();
        for (key, owner, namespace, name) in keys {
            mapping.insert(key.clone(), (owner, namespace, name));
            primary_keys.push(key);
        }
        let witnesses = self.capture(Reader::ForeignConflict, primary_keys)?;
        let mut rows = Vec::new();
        let mut secondary = Vec::new();
        for (key, row) in Self::rows(&witnesses) {
            let Some(&(owner, namespace, name)) = mapping.get(key) else {
                continue;
            };
            self.conflict_subjects.insert((owner, namespace, name));
            let Some(origin) = self.row_text(Reader::ForeignConflict, key, row, "origin") else {
                continue;
            };
            let Some(visibility) = self.row_text(Reader::ForeignConflict, key, row, "visibility")
            else {
                continue;
            };
            let restriction =
                self.row_text(Reader::ForeignConflict, key, row, "restricted_module_path");
            let Some(target_crate_key) =
                self.row_key(Reader::ForeignConflict, key, row, "target_crate_key")
            else {
                continue;
            };
            let Some(target_module_path) =
                self.row_text(Reader::ForeignConflict, key, row, "target_module_path")
            else {
                continue;
            };
            let Some(target_name) = self.row_text(Reader::ForeignConflict, key, row, "target_name")
            else {
                continue;
            };
            secondary.push(LookupKey::ConflictDeclaration {
                unit_key: *self.arena.key(target_crate_key),
                module_path: target_module_path.clone(),
                namespace: self.arena.string(namespace).to_owned(),
                name: target_name.clone(),
            });
            rows.push((
                owner,
                namespace,
                name,
                origin,
                visibility,
                restriction,
                target_crate_key,
                target_module_path,
                target_name,
            ));
        }
        self.secondary_conflicts.extend(secondary.iter().cloned());
        let secondary_witnesses = self.capture(Reader::ForeignConflict, secondary)?;
        let mut declarations =
            BTreeMap::<(KeyId, String, String, String), (Option<i64>, Option<i64>)>::new();
        for (key, row) in Self::rows(&secondary_witnesses) {
            let LookupKey::ConflictDeclaration {
                unit_key,
                module_path,
                namespace,
                name,
            } = key
            else {
                continue;
            };
            let Some(crate_key) = self.arena.find_key(unit_key) else {
                continue;
            };
            let declaration_blob_id =
                self.row_int(Reader::ForeignConflict, key, row, "declaration_blob_id");
            let declaration_site =
                self.row_int(Reader::ForeignConflict, key, row, "declaration_site");
            declarations.insert(
                (
                    crate_key,
                    module_path.clone(),
                    namespace.clone(),
                    name.clone(),
                ),
                (declaration_blob_id, declaration_site),
            );
        }
        let mut added = 0;
        for (
            owner,
            namespace,
            name,
            origin,
            visibility,
            restriction,
            target_crate_key,
            target_module_path,
            target_name,
        ) in rows
        {
            let origin = self.intern(&origin);
            let visibility = self.intern(&visibility);
            let restriction = self.intern_opt(restriction);
            let target_module_path = self.intern(&target_module_path);
            let target_name = self.intern(&target_name);
            let (declaration_blob_id, declaration_site) = declarations
                .get(&(
                    target_crate_key,
                    self.arena.string(target_module_path).to_owned(),
                    self.arena.string(namespace).to_owned(),
                    self.arena.string(target_name).to_owned(),
                ))
                .copied()
                .unwrap_or((None, None));
            let key = TargetKey {
                owner,
                namespace,
                name,
                target_crate_key,
                target_module_path,
                target_name,
            };
            let value = TargetValue {
                declaration_blob_id,
                declaration_site,
                origin,
                visibility,
                restricted_module_path: restriction,
            };
            if self.system_target_insert(key, value) {
                added += 1;
            }
        }
        Ok(added)
    }

    #[cfg(test)]
    pub(in crate::analyzer::store) fn test_foreign_macros(
        &mut self,
        work: &PassWork,
    ) -> Result<usize> {
        self.foreign_macros(work)
    }

    pub(super) fn foreign_macros(&mut self, _work: &PassWork) -> Result<usize> {
        let keys = self.binding_keys();
        let witnesses = self.capture_binding_delta(Reader::BindingMacro, keys)?;
        let mut added = 0;
        let mut index_budget = self.budget.temporary();
        index_budget.ensure(self.state.globs.len().saturating_mul(64));
        let glob_providers: HashSet<_> = self.state.globs.iter().map(|&(_, owner)| owner).collect();
        for (key, row) in Self::rows(&witnesses) {
            let Some(module) = self.row_text(Reader::BindingMacro, key, row, "module_path") else {
                continue;
            };
            let Some(namespace) = self.row_text(Reader::BindingMacro, key, row, "namespace") else {
                continue;
            };
            let Some(name) = self.row_text(Reader::BindingMacro, key, row, "name") else {
                continue;
            };
            let Some(visibility) = self.row_text(Reader::BindingMacro, key, row, "visibility")
            else {
                continue;
            };
            if visibility != "public" {
                continue;
            }
            let restriction =
                self.row_text(Reader::BindingMacro, key, row, "restricted_module_path");
            let unit = key.unit_key();
            let Some(crate_key) = self.arena.find_key(&unit) else {
                continue;
            };
            let module = self.intern(&module);
            let namespace = self.intern(&namespace);
            let name = self.intern(&name);
            let Some(owner) = self.state.owner_by_key(crate_key, module, 0, 0) else {
                continue;
            };
            let demanded = self.state.names.contains(&(owner, namespace, name))
                || glob_providers.contains(&owner);
            if !demanded {
                continue;
            }
            let visibility = self.intern(&visibility);
            let restriction = self.intern_opt(restriction);
            let target = TargetKey {
                owner,
                namespace,
                name,
                target_crate_key: crate_key,
                target_module_path: module,
                target_name: name,
            };
            let value = TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin: self.known.declaration,
                visibility,
                restricted_module_path: restriction,
            };
            if self.system_target_insert(target, value) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(super) fn foreign_roots(&mut self, _work: &PassWork) -> Result<usize> {
        let keys = self.module_keys();
        let witnesses = self.capture_binding_delta(Reader::BindingRoot, keys)?;
        let mut added = 0;
        for (key, row) in Self::rows(&witnesses) {
            let Some(module) = self.row_text(Reader::BindingRoot, key, row, "module_path") else {
                continue;
            };
            let Some(bound_name) = self.row_text(Reader::BindingRoot, key, row, "bound_name")
            else {
                continue;
            };
            let Some(visibility) = self.row_text(Reader::BindingRoot, key, row, "visibility")
            else {
                continue;
            };
            if visibility != "public" {
                continue;
            }
            let target_name = self
                .row_text(Reader::BindingRoot, key, row, "target_name")
                .unwrap_or_default();
            if target_name != "self" {
                continue;
            }
            let Some(target_crate_key) =
                self.row_key(Reader::BindingRoot, key, row, "target_crate_key")
            else {
                continue;
            };
            let Some(target_module_path) =
                self.row_text(Reader::BindingRoot, key, row, "target_module_path")
            else {
                continue;
            };
            let restriction =
                self.row_text(Reader::BindingRoot, key, row, "restricted_module_path");
            let unit = key.unit_key();
            let Some(crate_key) = self.arena.find_key(&unit) else {
                continue;
            };
            let module = self.intern(&module);
            let Some(owner) = self.state.owner_by_key(crate_key, module, 0, 0) else {
                continue;
            };
            let bound_name = self.intern(&bound_name);
            let target_module_path = self.intern(&target_module_path);
            let visibility = self.intern(&visibility);
            let restriction = self.intern_opt(restriction);
            let target = TargetKey {
                owner,
                namespace: self.known.type_,
                name: bound_name,
                target_crate_key,
                target_module_path,
                target_name: self.known.self_,
            };
            let value = TargetValue {
                declaration_blob_id: None,
                declaration_site: None,
                origin: self.known.reexport,
                visibility,
                restricted_module_path: restriction,
            };
            if self.system_target_insert(target, value) {
                added += 1;
            }
        }
        Ok(added)
    }

    pub(super) fn foreign_open(&mut self) -> Result<usize> {
        let keys = self.binding_open_keys();
        self.capture_foreign_openness(keys)
    }

    /// Capture only newly demanded foreign names and their owner modules.
    pub(super) fn foreign_open_names(
        &mut self,
        names: &[(super::state::OwnerId, StrId, StrId)],
    ) -> Result<usize> {
        #[cfg(any(test, feature = "test-support"))]
        super::note_native_binding_work_for_test(names.len());
        self.charge_bytes(names.len().saturating_mul(256));
        let mut keys = Vec::with_capacity(names.len().saturating_mul(2));
        for &(owner, namespace, name) in names {
            let row = self.state.owner(owner);
            keys.push(self.module_key(row.crate_key, row.module_path));
            keys.push(self.name_key(row.crate_key, row.module_path, namespace, name));
        }
        keys.sort_unstable();
        keys.dedup();
        self.capture_foreign_openness(keys)
    }

    fn capture_foreign_openness(&mut self, keys: Vec<LookupKey>) -> Result<usize> {
        let witnesses = self.capture(Reader::BindingOpen, keys)?;
        let mut added = 0;
        for (key, row) in Self::rows(&witnesses) {
            let module = match key {
                LookupKey::Module { module_path, .. } | LookupKey::Name { module_path, .. } => {
                    module_path
                }
                _ => return Err(StoreError::corrupt("invalid foreign openness lookup key")),
            };
            let subject_level = self.row_text(Reader::BindingOpen, key, row, "subject_level");
            let namespace = self.row_text(Reader::BindingOpen, key, row, "namespace");
            let unit = key.unit_key();
            let Some(crate_key) = self.arena.find_key(&unit) else {
                continue;
            };
            let module = self.intern(module);
            let Some(owner) = self.state.owner_by_key(crate_key, module, 0, 0) else {
                continue;
            };
            let subject_level = self.intern_opt(subject_level);
            let namespace = self.intern_opt(namespace);
            if self
                .state
                .captured_openness
                .insert((owner, subject_level, namespace))
            {
                added += 1;
            }
        }
        Ok(added)
    }
}

/// Decode the 64-character lowercase hex encoding of one 32-byte crate key.
pub(in crate::analyzer::store) fn decode_hex_32(text: &str) -> [u8; 32] {
    assert_eq!(text.len(), 64, "crate key hex width");
    let mut bytes = [0u8; 32];
    let mut nibbles = text.bytes();
    for byte in &mut bytes {
        let high = nibbles.next().expect("hex pair");
        let low = nibbles.next().expect("hex pair");
        *byte = (hex_nibble(high) << 4) | hex_nibble(low);
    }
    bytes
}

fn hex_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        other => panic!("invalid crate key hex digit {:?}", other as char),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::CanonicalValue;
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::KeyCapture;

    use super::super::arena::{ArenaBudget, SolverArena};
    use super::super::stage1::ForeignBridge;
    use super::super::state::KnownStrings;
    use crate::CancellationToken;
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    struct FakeBridge {
        witness: Witness,
        calls: usize,
    }

    impl ForeignBridge for FakeBridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            Vec::new()
        }
        fn capture(
            &mut self,
            _reader: Reader,
            _keys: &[LookupKey],
        ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead> {
            self.calls += 1;
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
                Ok(vec![self.witness.clone()])
            })
        }
        fn promote(&mut self, _unit_key: [u8; 32]) -> Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> CancellationToken {
            CancellationToken::new()
        }
    }

    #[test]
    fn foreign_generated_macro_target_has_no_source_location() {
        use super::super::stage1::PassWork;
        use serde_json::json;
        use std::collections::BTreeSet;

        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        let foreign = arena.intern_key(&[2; 32]);
        arena.identity = Some(own);
        let module = arena.intern_str("crate::provider");
        let name = arena.intern_str("Generated");
        let known = KnownStrings::intern(&mut arena);
        let key = LookupKey::Name {
            unit_key: [2; 32],
            module_path: "crate::provider".to_owned(),
            namespace: "type".to_owned(),
            name: "Generated".to_owned(),
        };
        let mut bridge = FakeBridge {
            calls: 0,
            witness: Witness {
                reader: Reader::BindingMacro,
                unit_key: [2; 32],
                captures: vec![KeyCapture {
                    key,
                    rows: vec![CapturedRow {
                        canonical: vec![
                            CanonicalValue::Text("crate::provider".to_owned()),
                            CanonicalValue::Text("type".to_owned()),
                            CanonicalValue::Text("Generated".to_owned()),
                            CanonicalValue::Text("public".to_owned()),
                            CanonicalValue::SemanticInteger(1),
                        ],
                        execution: vec![
                            json!(9),
                            json!("crate::provider"),
                            json!("type"),
                            json!("Generated"),
                            json!("public"),
                            json!(null),
                            json!(1),
                        ],
                    }],
                }],
                digest: [0; 32],
            },
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let foreign_owner = solver.state.insert_owner(foreign, module, 0, 0, None);
        solver
            .state
            .names
            .insert((foreign_owner, solver.known.type_, name));
        let work = PassWork {
            delta: BTreeSet::new(),
            path_delta: Vec::new(),
            name_delta: BTreeSet::new(),
            lookup_new: BTreeSet::new(),
        };
        assert_eq!(solver.foreign_macros(&work).unwrap(), 1);
        let target = solver.state.targets.values().next().unwrap();

        assert_eq!(
            (target.declaration_blob_id, target.declaration_site),
            (None, None)
        );

        // This bridge retains no rows. A later consumer must join the already
        // admitted foreign target without recapturing its key.
        use super::super::state::{BindingImport, ImportKey};
        for ordinal in 0..2 {
            let local_path = solver
                .arena
                .intern_str(&format!("crate::consumer{ordinal}"));
            let owner = solver.state.insert_owner(own, local_path, 0, 0, None);
            let import = ImportKey {
                blob_id: 17,
                import_ordinal: ordinal,
                module_path: local_path,
            };
            solver.state.imports.insert(
                import,
                BindingImport {
                    blob_id: 17,
                    import_ordinal: ordinal,
                    module_path: local_path,
                    owner,
                    is_glob: false,
                    bound_name: Some(name),
                    imported_name: Some(name),
                    visibility: solver.known.public,
                    restricted_module_path: None,
                    segments: 1,
                    is_extern_crate: false,
                },
            );
            solver.destinations_by_import.insert(import, vec![owner]);
            solver
                .lookup_positions_by_name
                .entry((foreign_owner, solver.known.type_, name))
                .or_default()
                .push((import, 1));
            solver.pending_targets.clear();
            solver.queue_targets_at(foreign_owner, solver.known.type_, name);
            let mut later = PassWork {
                delta: std::mem::take(&mut solver.pending_targets),
                path_delta: Vec::new(),
                name_delta: BTreeSet::new(),
                lookup_new: BTreeSet::new(),
            };
            assert_eq!(solver.foreign_macros(&later).unwrap(), 0);
            solver.admit(&later).unwrap();
            assert!(
                solver
                    .state
                    .targets
                    .keys()
                    .any(|key| key.owner == owner && key.name == name)
            );
            later.delta.clear();
        }
        drop(solver);
        assert_eq!(bridge.calls, 1, "both consumers share one foreign capture");
    }

    #[test]
    fn equal_foreign_symbol_supports_reduce_order_independently() {
        let support =
            |origin: &str, visibility: &str, restriction: Option<&str>, occurrences: i64| {
                (
                    [1u8; 32],
                    "crate".to_owned(),
                    "type".to_owned(),
                    "Thing".to_owned(),
                    origin.to_owned(),
                    visibility.to_owned(),
                    restriction.map(|value| value.to_owned()),
                    7u32,
                    "other".to_owned(),
                    "Thing".to_owned(),
                    "struct".to_owned(),
                    occurrences,
                )
            };
        let first = support("z_origin", "public", Some("crate::z"), 1);
        let second = support("a_origin", "pub(crate)", None, 9);
        let forward = super::reduce_foreign_symbol_supports(vec![first.clone(), second.clone()]);
        let reverse = super::reduce_foreign_symbol_supports(vec![second, first]);
        assert_eq!(
            forward, reverse,
            "support reduction must not depend on arrival order"
        );
        let reduced = &forward[0];
        assert_eq!(reduced.4, "a_origin");
        assert_eq!(reduced.5, "pub(crate)");
        assert_eq!(reduced.6, None);
        assert_eq!(reduced.11, 9);
    }
}
