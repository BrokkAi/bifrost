//! Regression coverage for native downstream source inputs.

use super::{
    arena::{ExtraInputCell, SolverArena},
    input::MainReadTracker,
    loader,
};
use crate::analyzer::store::AnalyzerStore;
use brokk_bifrost_core::retention_budget::RetentionBudget;

#[test]
fn direct_source_input_decodes_nested_metadata_from_jsonb() {
    let store = AnalyzerStore::open_ephemeral().unwrap();
    let conn = store.conn.lock().unwrap();
    let _fixture = crate::analyzer::store::sealed_families::Fixture::new(&conn);
    conn.execute_batch(
        "PRAGMA foreign_keys=OFF;
         INSERT INTO source_rust_declaration_properties
           (blob_id,declaration_id,visibility,cfg_condition,declaration_kind,
            derive_helper_attributes,builtin_derives)
         VALUES(42,7,'public','[]',4,jsonb('[\"serde\"]'),jsonb('[\"Clone\"]'));",
    )
    .unwrap();
    let budget = RetentionBudget::for_test_capacity(1024 * 1024);
    let mut arena = SolverArena::new(&budget);
    let mut witness = MainReadTracker::new(&budget);
    let relation = "main.source_rust_declaration_properties";
    loader::load_main_blob_relation(
        &conn,
        relation,
        &[42],
        &mut arena,
        &mut witness,
        &crate::CancellationToken::default(),
    )
    .unwrap();
    let id = arena.find_str(relation).unwrap();
    let columns = &arena.extra_input_columns[&id];
    let row = arena
        .extra_inputs
        .iter()
        .find(|row| row.relation == id)
        .unwrap();
    for (column, expected) in [
        ("derive_helper_attributes", "[\"serde\"]"),
        ("builtin_derives", "[\"Clone\"]"),
    ] {
        let index = columns
            .iter()
            .position(|id| arena.string(*id) == column)
            .unwrap();
        let ExtraInputCell::Text(value) = row.cells[index] else {
            panic!("{column} is not JSON text")
        };
        assert_eq!(arena.string(value), expected);
    }
}
