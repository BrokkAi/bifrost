//! Iterative declaration placement chase with once-per-key foreign captures.
//!
//! SQL UNION used all nine chase columns as its visited key. Keep that same
//! key here, separately from the narrower foreign lookup memo keys.
use std::collections::{BTreeMap, BTreeSet};

use super::foreign_capture::{self, KeyCapture, LookupKey, Reader};
use brokk_bifrost_core::analyzer::canonical_hash::lower_hex_string;
use brokk_bifrost_core::retention_budget::{
    AllocationCharge, BudgetRegion, BudgetedValue, ENTRY_OVERHEAD_BYTES, RetainedBytes,
    RetentionBudget,
};
use rusqlite::{Connection, Row, params};
use serde::Serialize;

use super::super::{Result, StoreError};
use super::topology_statement;
use crate::analyzer::semantic::CancellationToken;

pub(super) const GROUP_ROWS_SQL: &str = include_str!("rust_crate_impl_chase_groups.sql");
const SEED_SQL: &str = include_str!("rust_crate_impl_chase_seed.sql");
const STEPS_SQL: &str = include_str!("rust_crate_impl_chase_steps.sql");
const PLACEMENTS_SQL: &str = include_str!("rust_crate_impl_chase_placements.sql");

/// (hex crate key, module path, name); namespace and origin are fixed by SQL.
pub(super) type GroupKey = (String, String, String);

#[derive(Clone, Debug)]
pub(super) struct Declaration {
    pub(super) occurrences: i64,
}

#[derive(Clone, Debug)]
pub(super) struct GroupCapture {
    pub(super) key: GroupKey,
    /// Empty rows certify a demanded missing declaration group.
    pub(super) rows: Vec<Declaration>,
}

#[derive(Clone, Debug)]
pub(super) struct ChaseCapture {
    /// All reached foreign declaration keys, including units not admitted yet.
    /// These are demands, not cached misses; the outer frontier admits them.
    pub(super) group_demands: Vec<GroupKey>,
    pub(super) groups: Vec<GroupCapture>,
    pub(super) round_count: usize,
    /// Logical keys re-read only because owner pressure evicted/refused rows.
    pub(super) pressure_rereads: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ChaseSelection {
    Present(i64),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MemoKey {
    reader: Reader,
    key: LookupKey,
    selection: ChaseSelection,
}
impl RetainedBytes for MemoKey {
    fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.key.retained_bytes() - std::mem::size_of_val(&self.key)
    }
}
struct Proof {
    digest: [u8; 32],
    _charge: AllocationCharge,
}

/// Private rows are evictable under the existing owner budget. Compact key
/// proofs remain required until this attempt ends, so a pressure-only reread
/// can never silently change the answer. Drop invalidates on every exit.
pub(super) struct ChaseMemo {
    rows: BudgetRegion<MemoKey, KeyCapture>,
    proofs: BTreeMap<MemoKey, Proof>,
    budget: RetentionBudget,
    pressure_rereads: usize,
}
impl ChaseMemo {
    pub(super) fn new(budget: &RetentionBudget) -> Self {
        Self {
            rows: budget.region("store.rust-impl-chase-rows", None),
            proofs: BTreeMap::new(),
            budget: budget.clone(),
            pressure_rereads: 0,
        }
    }
    pub(super) fn pressure_rereads(&self) -> usize {
        self.pressure_rereads
    }

    fn rows_for(
        &mut self,
        conn: &Connection,
        reader: Reader,
        keys: &BTreeSet<LookupKey>,
        selections: &BTreeMap<String, ChaseSelection>,
        cancellation: &CancellationToken,
    ) -> Result<BTreeMap<LookupKey, BudgetedValue<KeyCapture>>> {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust impl chase cancelled"));
        }
        let mut rows = BTreeMap::new();
        let mut missing = Vec::new();
        for key in keys {
            let unit = lower_hex_string(&key.unit_key()).to_ascii_uppercase();
            let selection = *selections
                .get(&unit)
                .expect("only present admitted chase keys are captured");
            let memo = MemoKey {
                reader,
                key: key.clone(),
                selection,
            };
            if let Some(value) = self.rows.get(&memo) {
                assert_eq!(
                    memo.selection, selections[&unit],
                    "reused chase selection is current and Present"
                );
                rows.insert(key.clone(), BudgetedValue::Retained(value));
            } else {
                missing.push(key.clone());
            }
        }
        if !missing.is_empty() {
            // One batch per reader/round; resident keys never reach SQLite.
            for witness in
                foreign_capture::capture(conn, reader, &missing, &self.budget, cancellation)?
            {
                for capture in witness.captures {
                    let unit = lower_hex_string(&capture.key.unit_key()).to_ascii_uppercase();
                    let memo = MemoKey {
                        reader,
                        key: capture.key.clone(),
                        selection: selections[&unit],
                    };
                    let digest = foreign_capture::key_digest(reader, &capture);
                    if let Some(proof) = self.proofs.get(&memo) {
                        self.pressure_rereads += 1;
                        foreign_capture::verify_reread(reader, &capture, proof.digest)?;
                    } else {
                        // ENTRY_OVERHEAD_BYTES is the owner's established
                        // allowance for index links and one control block.
                        let bytes = memo.retained_bytes()
                            + std::mem::size_of::<Proof>()
                            + ENTRY_OVERHEAD_BYTES;
                        self.proofs.insert(
                            memo.clone(),
                            Proof {
                                digest,
                                _charge: AllocationCharge::acquire_required(&self.budget, bytes),
                            },
                        );
                    }
                    let key = capture.key.clone();
                    rows.insert(key, self.rows.insert(memo, capture));
                }
            }
        }
        assert_eq!(
            rows.len(),
            keys.len(),
            "every demanded present key has captured rows or explicit absence"
        );
        Ok(rows)
    }
}
impl Drop for ChaseMemo {
    fn drop(&mut self) {
        self.rows.invalidate_all();
    }
}

fn group_lookup(key: GroupKey) -> LookupKey {
    LookupKey::Name {
        unit_key: foreign_capture::decode_unit(&key.0),
        module_path: key.1,
        namespace: "type".into(),
        name: key.2,
    }
}

// Consumer blob, relation, module, side, seed declaration blob/site, reached
// hex crate key/module/name. This tuple is also the statement parameter codec.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct State(i64, i64, String, String, i64, i64, String, String, String);

impl State {
    fn group_key(&self) -> GroupKey {
        (self.6.clone(), self.7.clone(), self.8.clone())
    }

    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self(
            row.get(0)?,
            row.get(1)?,
            row.get(2)?,
            row.get(3)?,
            row.get(4)?,
            row.get(5)?,
            row.get(6)?,
            row.get(7)?,
            row.get(8)?,
        ))
    }
}

fn json(value: &impl Serialize) -> String {
    // All callers serialize tuples of scalar database values or collections
    // of those tuples, without fallible custom serializers or map keys.
    serde_json::to_string(value).expect("chase scalar tuples serialize")
}

/// Capture codec shared with probes: arrays of symbolic GroupKey tuples.
/// Raw IDs remain ephemeral placement inputs and never form witness identity.
pub(super) fn derive(
    conn: &Connection,
    memo: &mut ChaseMemo,
    cancellation: &CancellationToken,
) -> Result<ChaseCapture> {
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("Rust impl chase cancelled"));
    }
    let before_rereads = memo.pressure_rereads;
    let own: String = topology_statement(conn, "SELECT hex(crate_key) FROM cr_identity")?
        .query_row([], |row| row.get(0))?;
    let selections: BTreeMap<String, ChaseSelection> =
        topology_statement(conn, "SELECT hex(crate_key),topology_id FROM cr_foreign")?
            .query_map([], |row| {
                Ok((row.get(0)?, ChaseSelection::Present(row.get(1)?)))
            })?
            .collect::<rusqlite::Result<_>>()?;
    let mut frontier: BTreeSet<State> = topology_statement(conn, SEED_SQL)?
        .query_map([], State::from_row)?
        .collect::<rusqlite::Result<_>>()?;
    let mut seen = frontier.clone();
    let mut all_group_demands = BTreeSet::new();
    let mut demanded_groups = BTreeSet::new();
    let mut round_count = 0;
    while !frontier.is_empty() {
        if cancellation.is_cancelled() {
            return Err(StoreError::cancelled("Rust impl chase cancelled"));
        }
        round_count += 1;
        all_group_demands.extend(
            frontier
                .iter()
                .filter(|state| state.6 != own)
                .map(State::group_key),
        );
        let keys: BTreeSet<_> = frontier
            .iter()
            .filter(|state| selections.contains_key(&state.6))
            .map(|state| group_lookup(state.group_key()))
            .collect();
        demanded_groups.extend(keys.iter().cloned());
        let groups = memo.rows_for(
            conn,
            Reader::ImplDeclarationGroups,
            &keys,
            &selections,
            cancellation,
        )?;
        let current_groups: Vec<_> = groups
            .iter()
            .flat_map(|(key, capture)| {
                let LookupKey::Name {
                    unit_key,
                    module_path,
                    name,
                    ..
                } = key
                else {
                    unreachable!("group keys");
                };
                capture.rows.iter().map(move |row| {
                    (
                        lower_hex_string(unit_key),
                        module_path,
                        name,
                        row.execution[0].as_i64().expect("declaration count"),
                    )
                })
            })
            .collect();
        let successors: BTreeSet<State> = topology_statement(conn, STEPS_SQL)?
            .query_map(
                params![json(&frontier), json(&current_groups)],
                State::from_row,
            )?
            .collect::<rusqlite::Result<_>>()?;
        frontier = successors
            .into_iter()
            .filter(|state| seen.insert(state.clone()))
            .collect();
    }
    // Final relational assembly consumes only keys actually demanded above.
    // Owner pressure can require a same-definition reread here; compact proof
    // comparison must succeed before any reread row feeds output/publication.
    let groups = memo.rows_for(
        conn,
        Reader::ImplDeclarationGroups,
        &demanded_groups,
        &selections,
        cancellation,
    )?;
    let declaration_inputs: Vec<_> = groups
        .iter()
        .flat_map(|(key, capture)| {
            let LookupKey::Name {
                unit_key,
                module_path,
                name,
                ..
            } = key
            else {
                unreachable!("group keys");
            };
            capture.rows.iter().map(move |row| {
                (
                    lower_hex_string(unit_key),
                    module_path,
                    name,
                    row.execution[0].as_i64().expect("declaration count"),
                )
            })
        })
        .collect();
    if cancellation.is_cancelled() {
        return Err(StoreError::cancelled("Rust impl chase cancelled"));
    }
    topology_statement(conn, PLACEMENTS_SQL)?
        .execute(params![json(&seen), json(&declaration_inputs)])?;
    let groups = groups
        .into_iter()
        .map(|(key, capture)| {
            let LookupKey::Name {
                unit_key,
                module_path,
                name,
                ..
            } = key
            else {
                unreachable!("group keys");
            };
            GroupCapture {
                key: (
                    lower_hex_string(&unit_key).to_ascii_uppercase(),
                    module_path,
                    name,
                ),
                rows: capture
                    .rows
                    .iter()
                    .map(|row| Declaration {
                        occurrences: row.execution[0].as_i64().expect("declaration count"),
                    })
                    .collect(),
            }
        })
        .collect();
    Ok(ChaseCapture {
        group_demands: all_group_demands.into_iter().collect(),
        groups,
        round_count,
        pressure_rereads: memo.pressure_rereads - before_rereads,
    })
}

/// The staged tables the impl chase reads and writes, for tests that seed
/// them by hand.
#[cfg(test)]
const CHASE_TEST_TABLES: &str = "CREATE TABLE blobs(id INTEGER PRIMARY KEY,blob_oid TEXT,lang TEXT,parse_variant BLOB);
CREATE TABLE cr_identity(crate_key BLOB);
CREATE TABLE cr_foreign(crate_key BLOB,topology_id INTEGER);
CREATE TABLE cr_impl_bindings(blob_id INTEGER,relation_key INTEGER,module_path TEXT,side TEXT,target_crate_key BLOB,target_module_path TEXT,target_name TEXT);
CREATE TABLE cr_exports(crate_key BLOB,module_path TEXT,namespace TEXT,name TEXT,origin TEXT,visibility TEXT,restricted_module_path TEXT,declaration_blob_id INTEGER,declaration_site INTEGER);
CREATE INDEX cr_exports_lookup ON cr_exports(crate_key,module_path,namespace,name);
CREATE TABLE cr_reexport_steps(crate_key BLOB,module_path TEXT,bound_name TEXT,target_crate_key BLOB,target_module_path TEXT,target_name TEXT,type_route INTEGER);
CREATE TABLE cr_glob_steps(crate_key BLOB,module_path TEXT,target_crate_key BLOB,target_module_path TEXT);
CREATE TABLE cr_members(module_path TEXT,blob_id INTEGER,rel_path TEXT);
CREATE TABLE cr_foreign_summary(crate_key BLOB,summary_id INTEGER);
CREATE TABLE rust_resolution_unit_summary_exports(summary_id INTEGER,module_path TEXT,namespace TEXT,name TEXT,origin TEXT,visibility TEXT,surface TEXT,declaration_member_ordinal INTEGER,declaration_site INTEGER,occurrences INTEGER);
CREATE TABLE resolution_unit_summary_members(summary_id INTEGER,member_ordinal INTEGER,blob_id INTEGER,rel_path TEXT);
CREATE TABLE resolution_unit_summary_placements(summary_id INTEGER,container_path TEXT,member_ordinal INTEGER);
CREATE TABLE cr_impl_declarations(blob_id INTEGER,relation_key INTEGER,module_path TEXT,side TEXT,declaration_blob_id INTEGER,declaration_site INTEGER,rel_path TEXT,declaring_unit_key BLOB,declaring_module_path TEXT,declaring_name TEXT,PRIMARY KEY(blob_id,relation_key,module_path,side));";

#[cfg(test)]
mod pressure_tests {
    use super::*;

    #[test]
    fn private_chase_rows_reread_only_under_owner_pressure() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(CHASE_TEST_TABLES).unwrap();
        let own = [1_u8; 32];
        let foreign = [2_u8; 32];
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [own.as_slice()])
            .unwrap();
        conn.execute("INSERT INTO cr_foreign VALUES(?1,10)", [foreign.as_slice()])
            .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign_summary VALUES(?1,10)",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_impl_bindings VALUES(2,0,'crate','trait',?1,'crate','T')",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_exports VALUES(?1,'crate','type','T','declaration','public',NULL,1,7)",
            [foreign.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO blobs VALUES(1,?1,'rust',x'')",
            ["a".repeat(40)],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_exports VALUES(10,'crate','type','T','declaration','public','test',0,7,1);
INSERT INTO resolution_unit_summary_members VALUES(10,0,1,'a.rs');
INSERT INTO resolution_unit_summary_placements VALUES(10,'',0);",
        )
        .unwrap();
        let token = CancellationToken::default();
        let read = || {
            super::super::query_values(&conn, "SELECT * FROM cr_impl_declarations ORDER BY 1,2,3,4")
                .unwrap()
        };
        let roomy = RetentionBudget::for_test_capacity(1_000_000);
        let mut memo = ChaseMemo::new(&roomy);
        assert_eq!(
            derive(&conn, &mut memo, &token).unwrap().pressure_rereads,
            0
        );
        let expected = read();
        assert_eq!(expected.len(), 1);
        assert_eq!(
            derive(&conn, &mut memo, &token).unwrap().pressure_rereads,
            0
        );
        assert_eq!(memo.pressure_rereads(), 0);
        drop(memo);
        roomy.run_pending_tasks();
        assert_eq!(roomy.accounted_bytes(), 0);

        let tiny = RetentionBudget::for_test_capacity(1);
        let mut memo = ChaseMemo::new(&tiny);
        let first = derive(&conn, &mut memo, &token).unwrap();
        assert!(first.pressure_rereads > 0);
        assert!(memo.rows.stats().refused_admissions > 0);
        assert_eq!(
            read(),
            expected,
            "owner pressure cannot change declaration placement"
        );
        let before = memo.pressure_rereads();
        assert!(derive(&conn, &mut memo, &token).unwrap().pressure_rereads > 0);
        assert!(memo.pressure_rereads() > before);
        assert_eq!(read(), expected);
        // A selected topology is immutable. Detect corruption if a pressure
        // reread nevertheless observes another projection under the same id.
        conn.execute(
            "UPDATE rust_resolution_unit_summary_exports SET declaration_site=8",
            [],
        )
        .unwrap();
        derive(&conn, &mut memo, &token).unwrap();
        assert_eq!(
            read(),
            expected,
            "foreign site renumbering is not an impl input"
        );
        conn.execute(
            "UPDATE rust_resolution_unit_summary_exports SET occurrences=2",
            [],
        )
        .unwrap();
        let error = derive(&conn, &mut memo, &token).unwrap_err();
        assert_eq!(error.kind, crate::analyzer::store::StoreErrorKind::Corrupt);
        drop(memo);
        tiny.run_pending_tasks();
        assert_eq!(tiny.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: foreign impl chase followed a value re-export route, attaching an impl to an unrelated type and hiding the glob-imported trait"
    )]
    fn foreign_impl_chase_follows_type_routes_only() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(CHASE_TEST_TABLES).unwrap();
        let own = [1_u8; 32];
        let crate_a = [2_u8; 32];
        let crate_b = [3_u8; 32];
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [own.as_slice()])
            .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,10),(?2,20)",
            params![crate_a.as_slice(), crate_b.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign_summary VALUES(?1,10),(?2,20)",
            params![crate_a.as_slice(), crate_b.as_slice()],
        )
        .unwrap();
        // `impl a::GlobT for S {}` where A has `mod left { pub trait GlobT {} }`,
        // `pub use left::*;` and the value re-export
        // `pub use b::helper as GlobT;`. The value route is captured for the
        // public surface, but the chase must take the glob to A::left::GlobT,
        // never the value route to B's public type `helper`.
        conn.execute(
            "INSERT INTO cr_impl_bindings VALUES(2,0,'crate','trait',?1,'crate','GlobT')",
            [crate_a.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_exports VALUES(?1,'crate','type','GlobT','glob_reexport','public',NULL,NULL,NULL),
              (?1,'crate::left','type','GlobT','declaration','public',NULL,1,7)",
            [crate_a.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_glob_steps VALUES(?1,'crate',?1,'crate::left')",
            [crate_a.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_reexport_steps VALUES(?1,'crate','GlobT',?2,'crate','helper',0)",
            params![crate_a.as_slice(), crate_b.as_slice()],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_exports VALUES
              (10,'crate::left','type','GlobT','declaration','public','test',0,7,1),
              (20,'crate','type','helper','declaration','public','test',0,9,1);",
        )
        .unwrap();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let mut memo = ChaseMemo::new(&budget);
        derive(&conn, &mut memo, &CancellationToken::default()).unwrap();
        let rows: Vec<(Vec<u8>, String, String)> = conn
            .prepare("SELECT declaring_unit_key, declaring_module_path, declaring_name FROM cr_impl_declarations")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![(
                crate_a.to_vec(),
                "crate::left".to_owned(),
                "GlobT".to_owned()
            )]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14219: foreign impl chase counted private declarations and followed named reexports past existing type declarations"
    )]
    fn foreign_impl_chase_ignores_private_declarations_and_stops_at_type_declarations() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(CHASE_TEST_TABLES).unwrap();
        let own = [1_u8; 32];
        let crate_a = [2_u8; 32];
        let crate_b = [3_u8; 32];
        conn.execute("INSERT INTO cr_identity VALUES(?1)", [own.as_slice()])
            .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign VALUES(?1,10),(?2,20)",
            params![crate_a.as_slice(), crate_b.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_foreign_summary VALUES(?1,10),(?2,20)",
            params![crate_a.as_slice(), crate_b.as_slice()],
        )
        .unwrap();
        // Even if a stale named step existed from A::AmbiguousT -> B::helper,
        // A::AmbiguousT has occurrences=2 and B::helper is private, so neither
        // may attach; and A::ValidT stops at its own declaration even with a
        // competing step to public B::Other.
        conn.execute(
            "INSERT INTO cr_impl_bindings VALUES(2,0,'crate','trait',?1,'crate','AmbiguousT'),(2,1,'crate','trait',?1,'crate','ValidT')",
            [crate_a.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_exports VALUES(?1,'crate','type','AmbiguousT','declaration','public',NULL,1,7),(?1,'crate','type','ValidT','declaration','public',NULL,1,8)",
            [crate_a.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cr_reexport_steps VALUES(?1,'crate','AmbiguousT',?2,'crate','helper',1),(?1,'crate','ValidT',?2,'crate','Other',1)",
            params![crate_a.as_slice(), crate_b.as_slice()],
        )
        .unwrap();
        conn.execute_batch(
            "INSERT INTO rust_resolution_unit_summary_exports VALUES
              (10,'crate','type','AmbiguousT','declaration','public','test',0,7,2),
              (10,'crate','type','ValidT','declaration','public','test',0,8,1),
              (20,'crate','type','helper','declaration','private','test',0,9,1),
              (20,'crate','type','Other','declaration','public','test',0,10,1);",
        )
        .unwrap();
        let budget = RetentionBudget::for_test_capacity(1_000_000);
        let mut memo = ChaseMemo::new(&budget);
        derive(&conn, &mut memo, &CancellationToken::default()).unwrap();
        let rows: Vec<(i64, Vec<u8>, String)> = conn
            .prepare("SELECT relation_key, declaring_unit_key, declaring_name FROM cr_impl_declarations ORDER BY relation_key")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rows, vec![(1, crate_a.to_vec(), "ValidT".to_owned())]);
    }
}
