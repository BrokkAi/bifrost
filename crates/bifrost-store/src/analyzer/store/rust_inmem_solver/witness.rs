//! Foreign data consumed by downstream products.
//!
//! The capture bridge retains evidence for actual reads, including misses.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::arena::{KeyId, StrId};
use super::stage1::Solver;
use crate::analyzer::store::StoreError;
use crate::analyzer::store::rust_crates::derivation::foreign_capture::{LookupKey, Reader};

const CORE_READERS: [Reader; 2] = [Reader::CrateName, Reader::MacroUse];

/// A macro-use export, retaining interned logical endpoint coordinates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::analyzer::store) struct MacroUseExport {
    pub unit: KeyId,
    pub name: StrId,
    pub target_unit: KeyId,
    pub target_module: StrId,
    pub target_name: StrId,
}

/// Logical bootstrap and route-reader keys, charged until the worker consumes them.
pub(in crate::analyzer::store) struct CoreWitnesses {
    crate_names: HashMap<super::arena::KeyId, super::arena::StrId>,
    admitted: HashSet<super::arena::KeyId>,
    macro_exports: Vec<MacroUseExport>,
    _budget: super::arena::ArenaBudget,
}

impl CoreWitnesses {
    #[cfg(test)]
    pub(in crate::analyzer::store) fn empty_for_test(
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Self {
        Self {
            crate_names: HashMap::new(),
            admitted: HashSet::new(),
            macro_exports: Vec::new(),
            _budget: super::arena::ArenaBudget::new(owner),
        }
    }
    pub(in crate::analyzer::store) fn macro_exports(&self) -> &[MacroUseExport] {
        &self.macro_exports
    }
    pub(in crate::analyzer::store) fn crate_name(
        &self,
        unit: super::arena::KeyId,
    ) -> Option<super::arena::StrId> {
        self.crate_names.get(&unit).copied()
    }
    pub(in crate::analyzer::store) fn is_admitted(&self, unit: super::arena::KeyId) -> bool {
        self.admitted.contains(&unit)
    }
}

fn insert_core_key(
    budget: &mut super::arena::ArenaBudget,
    sets: &mut BTreeMap<Reader, BTreeSet<LookupKey>>,
    reader: Reader,
    key: LookupKey,
) {
    budget.ensure(key.retained_bytes().saturating_add(128));
    sets.entry(reader).or_default().insert(key);
}

impl Solver<'_> {
    /// Read crate names and macro-use exports needed by downstream products.
    /// Missing selected publications demand a frontier retry, never absence.
    pub(in crate::analyzer::store) fn derive_core_witnesses(
        &mut self,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> crate::analyzer::store::Result<CoreWitnesses> {
        self.foreign.check_cancelled()?;
        let identity = self
            .identity()
            .ok_or_else(|| StoreError::corrupt("Rust witness set has no crate identity"))?;
        let mut budget = super::arena::ArenaBudget::new(owner);
        // These key sets and lookup indexes only support the captures below.
        // Release their charge with the temporary data after capture completes.
        let mut scratch = super::arena::ArenaBudget::new(owner);
        scratch.ensure(self.arena.speculative_foreign.len().saturating_mul(128));
        let speculative: HashSet<_> = self.foreign.speculative_units().into_iter().collect();
        let mut built = BTreeMap::new();
        let mut admitted = HashSet::new();
        budget.ensure(self.arena.foreign.len().saturating_mul(128));
        for (index, row) in self.arena.foreign.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            let unit_key = *self.arena.key(row.crate_key);
            if speculative.contains(&unit_key) {
                continue;
            }
            admitted.insert(row.crate_key);
            insert_core_key(
                &mut scratch,
                &mut built,
                Reader::CrateName,
                LookupKey::Unit { unit_key },
            );
        }
        scratch.ensure(self.arena.extern_inventory.len().saturating_mul(128));
        let mut dependencies = HashMap::<StrId, Vec<KeyId>>::new();
        for dependency in &self.arena.extern_inventory {
            if let Some(unit) = dependency.dependency_key.filter(|unit| *unit != identity) {
                dependencies
                    .entry(dependency.extern_name)
                    .or_default()
                    .push(unit);
            }
        }
        for (index, import) in self.arena.source_imports.iter().enumerate() {
            if index % 1024 == 0 {
                self.foreign.check_cancelled()?;
            }
            if !import.is_macro_use {
                continue;
            }
            if let Some(units) = import
                .imported_name
                .and_then(|name| dependencies.get(&name))
            {
                for &unit in units {
                    insert_core_key(
                        &mut scratch,
                        &mut built,
                        Reader::MacroUse,
                        LookupKey::Unit {
                            unit_key: *self.arena.key(unit),
                        },
                    );
                }
            }
        }
        let mut crate_names = HashMap::new();
        let mut macro_exports = Vec::new();
        for reader in CORE_READERS {
            for key in built.get(&reader).into_iter().flatten() {
                scratch.ensure(key.retained_bytes().saturating_add(64));
            }
            let keys: Vec<_> = built.get(&reader).into_iter().flatten().cloned().collect();
            let captured = self.capture(reader, keys.clone())?;
            scratch.ensure(keys.len().saturating_mul(64));
            let completed: BTreeSet<_> = captured
                .iter()
                .flat_map(|witness| witness.captures.iter().map(|capture| &capture.key))
                .collect();
            if keys.iter().any(|key| !completed.contains(key)) {
                return Err(StoreError::corrupt(
                    "DemandsChanged: core read did not complete",
                ));
            }
            if reader == Reader::CrateName {
                for (index, (key, row)) in Self::rows(&captured).enumerate() {
                    if index % 1024 == 0 {
                        self.foreign.check_cancelled()?;
                    }
                    let LookupKey::Unit { unit_key } = key else {
                        return Err(crate::analyzer::store::StoreError::corrupt(
                            "Rust crate name has a non-unit key",
                        ));
                    };
                    let unit = self.arena.find_key(unit_key).ok_or_else(|| {
                        crate::analyzer::store::StoreError::corrupt(
                            "Rust crate name has an unknown unit",
                        )
                    })?;
                    let name = self
                        .row_value(reader, key, row, "crate_name")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            crate::analyzer::store::StoreError::corrupt(
                                "Rust crate name capture lacks name",
                            )
                        })?;
                    let name = self.intern(name);
                    budget.ensure(
                        4 * (std::mem::size_of::<(super::arena::KeyId, super::arena::StrId)>() + 1),
                    );
                    if crate_names.insert(unit, name).is_some() {
                        return Err(crate::analyzer::store::StoreError::corrupt(
                            "Rust crate name capture has multiple rows",
                        ));
                    }
                }
            } else if reader == Reader::MacroUse {
                let count = Self::rows(&captured).count();
                if count != 0 {
                    budget.reserve_vec(&mut macro_exports, count);
                }
                for (index, (key, row)) in Self::rows(&captured).enumerate() {
                    if index % 1024 == 0 {
                        self.foreign.check_cancelled()?;
                    }
                    let LookupKey::Unit { unit_key } = key else {
                        return Err(StoreError::corrupt(
                            "Rust macro-use capture has a non-unit key",
                        ));
                    };
                    let unit = self.arena.find_key(unit_key).ok_or_else(|| {
                        StoreError::corrupt("Rust macro-use capture has an unknown unit")
                    })?;
                    let text = |column| {
                        self.row_value(reader, key, row, column)
                            .and_then(serde_json::Value::as_str)
                            .ok_or_else(|| {
                                StoreError::corrupt(format!(
                                    "Rust macro-use capture lacks {column}"
                                ))
                            })
                    };
                    let name = text("name")?;
                    let target_module = text("target_module_path")?;
                    let target_name = text("target_name")?;
                    let target_hex = text("target_crate_key")?;
                    if target_hex.len() != 64 || !target_hex.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(StoreError::corrupt("invalid Rust macro-use target key"));
                    }
                    let target_key = super::foreign::decode_hex_32(target_hex);
                    let name = self.intern(name);
                    let target_module = self.intern(target_module);
                    let target_name = self.intern(target_name);
                    let target_unit = self.arena.intern_key(&target_key);
                    macro_exports.push(MacroUseExport {
                        unit,
                        name,
                        target_unit,
                        target_module,
                        target_name,
                    });
                }
            }
        }
        Ok(CoreWitnesses {
            crate_names,
            admitted,
            macro_exports,
            _budget: budget,
        })
    }
}

#[cfg(test)]
mod core_witness_tests {
    use super::super::arena::{
        ArenaBudget, DependencyRow, ForeignUnit, SolverArena, SourceImportRow,
    };
    use super::super::stage1::{ForeignBridge, Solver};
    use super::super::state::{KnownStrings, TargetKey, TargetValue};
    use super::*;
    use crate::analyzer::store::Result;
    use crate::analyzer::store::rust_crates::derivation::foreign_capture::{
        CanonicalValue, CapturedRow, KeyCapture, Witness,
    };
    use brokk_bifrost_core::retention_budget::RetentionBudget;

    struct Bridge {
        speculative: Vec<[u8; 32]>,
        missing: Option<Reader>,
        bad_macro_key: bool,
        token: crate::CancellationToken,
    }
    impl ForeignBridge for Bridge {
        fn speculative_units(&self) -> Vec<[u8; 32]> {
            self.speculative.clone()
        }
        fn capture(
            &mut self,
            reader: Reader,
            keys: &[LookupKey],
        ) -> Result<crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead> {
            crate::analyzer::store::rust_inmem_solver::stage1::CapturedRead::for_test_result(|| {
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
                            rows: if reader == Reader::CrateName {
                                vec![CapturedRow {
                                    canonical: vec![CanonicalValue::Text("captured_dep".into())],
                                    execution: vec![
                                        serde_json::json!(1),
                                        serde_json::json!("captured_dep"),
                                    ],
                                }]
                            } else if reader == Reader::MacroUse {
                                let mut hex =
                                    brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string(
                                        &key.unit_key(),
                                    );
                                if self.bad_macro_key {
                                    hex = "invalid".into();
                                }
                                vec![CapturedRow {
                                    canonical: vec![
                                        CanonicalValue::Text("macro_a".into()),
                                        CanonicalValue::Bytes(hex.clone()),
                                        CanonicalValue::Text("crate".into()),
                                        CanonicalValue::Text("macro_a".into()),
                                    ],
                                    execution: vec![
                                        serde_json::json!(1),
                                        serde_json::json!("macro_a"),
                                        serde_json::json!(hex),
                                        serde_json::json!("crate"),
                                        serde_json::json!("macro_a"),
                                    ],
                                }]
                            } else {
                                Vec::new()
                            },
                        }],
                        digest: [0; 32],
                    })
                    .collect())
            })
        }
        fn promote(&mut self, _: [u8; 32]) -> Result<()> {
            Ok(())
        }
        fn cancellation(&self) -> crate::CancellationToken {
            self.token.clone()
        }
    }

    #[test]
    fn core_witnesses_capture_only_admitted_dependencies_and_fail_closed() {
        let budget = RetentionBudget::for_test_capacity(4 * 1024 * 1024);
        let mut arena = SolverArena::new(&budget);
        let own = arena.intern_key(&[1; 32]);
        let active = arena.intern_key(&[2; 32]);
        let speculative = arena.intern_key(&[3; 32]);
        arena.identity = Some(own);
        let root = arena.intern_str("crate");
        let name = arena.intern_str("Thing");
        let dep = arena.intern_str("dep");
        let self_name = arena.intern_str("self");
        let blob = arena.intern_blob(7);
        let known = KnownStrings::intern(&mut arena);
        arena.foreign.push(ForeignUnit {
            crate_key: active,
            pass_unit_id: 1,
            crate_name: dep,
        });
        arena.foreign.push(ForeignUnit {
            crate_key: speculative,
            pass_unit_id: 2,
            crate_name: dep,
        });
        arena.speculative_foreign.push(speculative);
        arena.extern_inventory.push(DependencyRow {
            extern_name: dep,
            dependency_key: Some(active),
            pass_unit_id: Some(1),
        });
        arena.source_imports.push(SourceImportRow {
            blob_id: blob,
            import_ordinal: 1,
            module_path: root,
            binder_scope: Some(0),
            bound_name: None,
            imported_name: Some(dep),
            is_glob: false,
            visibility: known.public,
            head_segment: None,
            is_macro_use: true,
            is_extern_crate: true,
        });
        let mut bridge = Bridge {
            speculative: vec![[3; 32]],
            missing: None,
            bad_macro_key: false,
            token: crate::CancellationToken::default(),
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut bridge);
        let owner = solver.state.insert_owner(own, root, 0, 0, None);
        for (unit, target_name) in [(active, name), (active, self_name), (own, name)] {
            let key = TargetKey {
                owner,
                namespace: solver.known.type_,
                name,
                target_crate_key: unit,
                target_module_path: root,
                target_name,
            };
            solver.target_insert(
                key,
                TargetValue {
                    declaration_blob_id: None,
                    declaration_site: None,
                    origin: solver.known.reexport,
                    visibility: solver.known.public,
                    restricted_module_path: None,
                },
            );
        }
        let witnesses = solver.derive_core_witnesses(&budget).unwrap();
        assert!(witnesses.is_admitted(active));
        assert!(!witnesses.is_admitted(speculative));
        assert_eq!(
            solver.arena.string(witnesses.crate_name(active).unwrap()),
            "captured_dep"
        );
        assert_eq!(witnesses.crate_name(speculative), None);
        assert_eq!(witnesses.macro_exports().len(), 1);
        let macro_row = witnesses.macro_exports()[0];
        assert_eq!((macro_row.unit, macro_row.target_unit), (active, active));
        assert_eq!(solver.arena.string(macro_row.name), "macro_a");
        assert_eq!(solver.arena.string(macro_row.target_module), "crate");
        assert_eq!(solver.arena.string(macro_row.target_name), "macro_a");
        let retained = witnesses._budget.accounted_bytes();
        let name_bytes = 2
            * (witnesses.crate_names.capacity() * (std::mem::size_of::<(KeyId, StrId)>() + 1)
                + witnesses.admitted.capacity() * (std::mem::size_of::<KeyId>() + 1));
        let macro_bytes =
            witnesses.macro_exports.capacity() * std::mem::size_of::<MacroUseExport>();
        assert!(retained >= name_bytes.saturating_add(macro_bytes) as u64);
        let before_drop = budget.accounted_bytes();
        drop(witnesses);
        assert_eq!(budget.accounted_bytes(), before_drop - retained);
        drop(solver);
        let known = KnownStrings::intern(&mut arena);
        let mut missing = Bridge {
            speculative: vec![[3; 32]],
            missing: Some(Reader::CrateName),
            bad_macro_key: false,
            token: crate::CancellationToken::default(),
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut missing);
        assert!(
            solver
                .derive_core_witnesses(&budget)
                .err()
                .unwrap()
                .to_string()
                .contains("DemandsChanged")
        );
        drop(solver);
        let known = KnownStrings::intern(&mut arena);
        let mut malformed = Bridge {
            speculative: vec![[3; 32]],
            missing: None,
            bad_macro_key: true,
            token: crate::CancellationToken::default(),
        };
        let mut solver = Solver::new(&mut arena, known, ArenaBudget::new(&budget), &mut malformed);
        assert!(
            solver
                .derive_core_witnesses(&budget)
                .err()
                .unwrap()
                .to_string()
                .contains("invalid Rust macro-use target key")
        );
    }
}
