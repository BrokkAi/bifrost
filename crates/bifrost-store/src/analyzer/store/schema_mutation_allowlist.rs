//! Reviewed schema and transaction statements: see
//! `schema_mutation_boundary_tests`. A file path here is relative to `crates/`.
//!
//! Selection-stable memo contract (`schema_lease::NON_DDL_FENCED_TEMP_TABLES`):
//! any `TEMP` view, trigger, or foreign key that reads or writes a
//! `NON_DDL_FENCED_TEMP_TABLES` table (`schema_lease.rs`) must make
//! `FullTempSchemaCapture::selection_memo_safe()` return `false` (so
//! selection-stable answer and derivation-receipt memos are disabled). When
//! reviewing any new DDL added to this allowlist, verify it does not introduce
//! a `TEMP` view reading a scratch/context table, a `FOREIGN KEY ... ON DELETE
//! CASCADE` referencing one, or an unfenced `CREATE TEMP TRIGGER` during an
//! active stage without updating `selection_memo_safe()`.
use super::schema_mutation_boundary_tests::{Class, Kind};
use Class::*;
use Kind::*;

/// (file, statement kind, number of literals, why it cannot leave a stale
/// schema loan on an inventory's connection).
pub(super) const ALLOWED: &[(&str, Kind, usize, Class)] = &[
    // #11173 M6c-1 staged Rust summary writers. The pass staging database is
    // attached to the persistent summary writer (never an inventory's
    // connection); each worker spool is its own scratch connection.
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged.rs",
        Ddl,
        4,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged.rs [test-support]",
        Transaction,
        3,
        TestSupport,
    ),
    // The planner pins create the staging schema in a private temporary file
    // and attach it to their diagnostic connection.
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged.rs [test-support]",
        Attach,
        2,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged/storage.rs",
        Transaction,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged/storage.rs",
        Attach,
        2,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged/owned.rs",
        Ddl,
        2,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged/owned.rs",
        Transaction,
        4,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged/owned.rs",
        Pragma,
        5,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged/owned.rs [test-support]",
        Ddl,
        3,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged/owned.rs [test-support]",
        Transaction,
        4,
        TestSupport,
    ),
    // #11173 unit + M6-0: test-only prior-frontier migration reconstruction,
    // test_rewind_schema_to_migration, and dedicated capture dump setup/cleanup
    // never run on a shipped inventory.
    (
        "bifrost-core/src/cache_db.rs [test-support]",
        Ddl,
        4,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_crate_capture_dump.rs [test-support]",
        Ddl,
        3,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_crate_capture_equality.rs [test-support]",
        Savepoint,
        2,
        TestSupport,
    ),
    (
        // Explicit publication and scheduler selections in exporter fixtures
        // use separate TEMP tables on their test readers.
        "bifrost-store/src/analyzer/store/rust_crate_derivation.rs [test-support]",
        Ddl,
        2,
        TestSupport,
    ),
    (
        "bifrost-analysis/src/analyzer/assignment_facts.rs",
        Transaction,
        2,
        NotSql,
    ),
    (
        "bifrost-analysis/src/analyzer/correspondence/mod.rs",
        Transaction,
        2,
        NotSql,
    ),
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/default_upgrade.rs",
        Attach,
        1,
        OwnConnection,
    ),
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/default_upgrade.rs",
        Pragma,
        3,
        OwnConnection,
    ),
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/mod.rs",
        Savepoint,
        1,
        NotSql,
    ),
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/pinned_reader.rs",
        Transaction,
        3,
        OwnConnection,
    ),
    (
        "bifrost-analysis/src/analyzer/structural/failure_handlers.rs",
        Transaction,
        1,
        NotSql,
    ),
    ("bifrost-core/src/cache_db.rs", Pragma, 6, OwnConnection),
    // Retiring a cache database probes each Rust staging file with a
    // zero-timeout BEGIN EXCLUSIVE and ROLLBACK on its own short-lived
    // connection, never an inventory's.
    (
        "bifrost-core/src/cache_db.rs",
        Transaction,
        2,
        OwnConnection,
    ),
    (
        "bifrost-core/src/cache_db/staged_import.rs",
        Ddl,
        2,
        OwnConnection,
    ),
    ("bifrost-core/src/cache_gc.rs", Ddl, 1, OwnConnection),
    ("bifrost-core/src/cache_gc.rs", Pragma, 2, OwnConnection),
    (
        "bifrost-core/src/cache_gc_reclaim.rs",
        Ddl,
        1,
        OwnConnection,
    ),
    ("bifrost-core/src/cache_gc_roots.rs", Ddl, 1, OwnConnection),
    (
        "bifrost-ruby-analysis/src/analyzer/ruby/semantic.rs",
        Transaction,
        4,
        NotSql,
    ),
    (
        "bifrost-ruby-analysis/src/analyzer/ruby/source_artifact.rs",
        Transaction,
        1,
        NotSql,
    ),
    (
        "bifrost-ruby-analysis/src/analyzer/usages/get_definition/ruby.rs",
        Transaction,
        1,
        NotSql,
    ),
    ("bifrost-ruby/src/declarations.rs", Transaction, 1, NotSql),
    ("bifrost-ruby/src/structural.rs", Transaction, 1, NotSql),
    (
        "bifrost-semantic-packs/src/bin/bifrost-semantic-pack.rs",
        Maintenance,
        1,
        NotSql,
    ),
    (
        "bifrost-semantic-packs/src/download.rs",
        Transaction,
        1,
        NotSql,
    ),
    // #14705 added catalog migration 0032 (catalog_id and content-epoch triggers)
    // on the catalog's own connection.
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/db.rs",
        Ddl,
        33,
        OwnConnection,
    ),
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/db.rs",
        Pragma,
        2,
        OwnConnection,
    ),
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/mod.rs",
        Ddl,
        1,
        OwnConnection,
    ),
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/mod.rs",
        Pragma,
        1,
        OwnConnection,
    ),
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/rows.rs",
        Ddl,
        4,
        OwnConnection,
    ),
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/rows.rs",
        Attach,
        1,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/csharp_compilation/extent.rs",
        Ddl,
        1,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/derived_publication_test_support.rs [test-support]",
        Ddl,
        2,
        TestSupport,
    ),
    // #14727: the Go context writer checks the projection incarnation in
    // its own immediate transaction.
    (
        "bifrost-store/src/analyzer/store/go_package_context.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/go_unit_summaries.rs",
        Ddl,
        3,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/import_graph.rs",
        Transaction,
        1,
        NotSql,
    ),
    (
        "bifrost-store/src/analyzer/store/mod.rs",
        Ddl,
        7,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/model_catalog.rs",
        Ddl,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/python_unit_summaries.rs",
        Ddl,
        2,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_operation/go_context.rs",
        Ddl,
        1,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_operation/graph_stage.rs",
        Transaction,
        1,
        EpochFenced,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_operation/python_reverse.rs",
        Ddl,
        2,
        Fenced,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_operation/rust_crate_rows.rs",
        Transaction,
        1,
        EpochFenced,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_operation/rust_reverse_rows.rs",
        Ddl,
        1,
        Fenced,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_selection.rs",
        Ddl,
        4,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_selection.rs",
        Transaction,
        5,
        Fenced,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_selection.rs",
        Savepoint,
        3,
        Fenced,
    ),
    // #14201 removed the count view; the stage schema still runs at acquisition.
    (
        "bifrost-store/src/analyzer/store/resolution_stage.rs",
        Ddl,
        1,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_stage/context.rs",
        Ddl,
        1,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_stage/rows.rs",
        Ddl,
        7,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/reverse_candidates.rs",
        Ddl,
        1,
        Fenced,
    ),
    (
        // #11173 M6c-1: the second literal indexes a family inside the
        // worker's own spool database (main.rust_owned_*), never an inventory.
        "bifrost-store/src/analyzer/store/rust_crate_binding_authority.rs",
        Ddl,
        2,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_crate_binding_relation.rs",
        Ddl,
        3,
        Derivation,
    ),
    (
        // Verification selection/identity and selected-summary TEMP setup run
        // on dedicated derivation/verifier connections, never an inventory.
        "bifrost-store/src/analyzer/store/rust_crate_derivation.rs",
        Ddl,
        6,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_crates.rs",
        Ddl,
        5,
        Derivation,
    ),
    // The package witness spool owns a private SQLite database.
    (
        "bifrost-store/src/analyzer/store/rust_package_route_inputs.rs",
        Ddl,
        1,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_package_routes.rs",
        Ddl,
        1,
        Derivation,
    ),
    // #13926 phase 2 staging: dirty-unit and claim-difference temp tables.
    // Only the test-support SQL pin context creates them until phase 2b.
    (
        "bifrost-store/src/analyzer/store/rust_target_claims.rs [test-support]",
        Ddl,
        1,
        TestSupport,
    ),
    (
        // TEMP input staging belongs to Rust summary derivation, on its
        // derivation connection rather than the selected-mount inventory.
        "bifrost-store/src/analyzer/store/rust_unit_summaries/declared_inputs.rs",
        Ddl,
        1,
        Derivation,
    ),
    (
        // #11173 M6-0: the walk evidence TEMP staging, created by
        // declared_inputs::prepare on the same derivation connection.
        "bifrost-store/src/analyzer/store/rust_unit_summaries/walk_receipt.rs",
        Ddl,
        1,
        Derivation,
    ),
    (
        // #11173 M6-0: an attested hit restores its summary's walk receipt in
        // one transaction on the summary publication connection.
        "bifrost-store/src/analyzer/store/rust_unit_summaries/walk_receipt.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_feature_projections.rs",
        Ddl,
        1,
        Derivation,
    ),
    (
        // Symbolic publication removed the obsolete reachable-exports view.
        // The staged unit roster table has its own literal, shared with the
        // planner pin context; both run on the summary pass's writer connection.
        "bifrost-store/src/analyzer/store/rust_unit_summaries.rs",
        Ddl,
        3,
        Derivation,
    ),
    (
        // The pass-owned TEMP tables for recorded walk inputs, created on the
        // summary writer connection beside the other Rust stage tables.
        "bifrost-store/src/analyzer/store/rust_unit_summaries/declared_inputs.rs",
        Ddl,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/surface_relations.rs",
        Ddl,
        5,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/surface_relations.rs",
        Savepoint,
        3,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/unit_schedule.rs",
        Ddl,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/unit_summaries.rs",
        Ddl,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/unit_summaries.rs",
        Savepoint,
        4,
        Derivation,
    ),
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/default_upgrade.rs",
        Typed,
        3,
        OwnConnection,
    ),
    // #14415 added generated_production's read snapshot (Deferred) on the
    // catalog's own connection; #14705 added renew_leases' Immediate transaction.
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/mod.rs",
        Typed,
        17,
        OwnConnection,
    ),
    // #14415 repair-quarantine: the full-publication verification read
    // (Deferred) and the repair write (Immediate), both on the semantic-pack
    // catalog's own connection, never an inventory's.
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/quarantine_repair.rs",
        Typed,
        2,
        OwnConnection,
    ),
    ("bifrost-core/src/cache_db.rs", Typed, 41, OwnConnection),
    (
        "bifrost-core/src/cache_db/staged_import.rs",
        Typed,
        1,
        OwnConnection,
    ),
    ("bifrost-core/src/cache_gc.rs", Typed, 9, OwnConnection),
    (
        "bifrost-store/src/analyzer/store/cache_gc.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-core/src/cache_gc_reclaim.rs",
        Typed,
        1,
        OwnConnection,
    ),
    (
        "bifrost-jvm-analysis/src/analyzer/jvm/external.rs",
        Typed,
        2,
        Derivation,
    ),
    (
        "bifrost-ruby-analysis/src/analyzer/ruby/signature_storage.rs",
        Typed,
        4,
        OwnConnection,
    ),
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/db.rs",
        Typed,
        49,
        OwnConnection,
    ),
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/mod.rs",
        Typed,
        5,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/class_set_field_slots.rs",
        Typed,
        2,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/class_set_procedure_surfaces.rs",
        Typed,
        3,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/class_set_root_results.rs",
        Typed,
        2,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/class_set_summaries.rs",
        Typed,
        3,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/csharp_compilation.rs",
        Typed,
        3,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/dependency_file_evidence.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/import_graph.rs",
        Typed,
        5,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/import_graph.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/jvm_external_publication.rs",
        Typed,
        4,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/jvm_package_context.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        // Includes path_symbol_rows_for_files_at_snapshots and
        // mounted_declaration_rows_for_files, each on its own read_conn_for_workspace.
        "bifrost-store/src/analyzer/store/mod.rs",
        Typed,
        76,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/model_catalog.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        // Statistics reload runs on the store writer, outside a selected read.
        // The loaded-statistics witness reads its digest under its own
        // deferred snapshot when the connection is in autocommit.
        "bifrost-store/src/analyzer/store/planner_statistics.rs",
        Typed,
        2,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/policy_units.rs",
        Typed,
        4,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/python_runtime.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/relational_query.rs",
        Typed,
        3,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_publication.rs",
        Typed,
        3,
        Derivation,
    ),
    (
        // #15621's current_selection_fingerprint opens an unchecked transaction
        // to fingerprint exactly the selected reads; it runs on the acquisition
        // connection, never a derivation inventory.
        "bifrost-store/src/analyzer/store/resolution_selection.rs",
        Typed,
        4,
        Acquisition,
    ),
    (
        // Frontier verification pins a deferred read snapshot on its dedicated
        // derivation/verifier connection, never an inventory.
        "bifrost-store/src/analyzer/store/rust_crate_derivation.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_acquired_cargo_config.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        // Claim the durable attempt and pin selected inputs, unavailable
        // walks and final witness reads in their own snapshots.
        "bifrost-store/src/analyzer/store/rust_crates.rs",
        Typed,
        11,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_inventory.rs",
        Typed,
        1,
        Derivation,
    ),
    // The witness transactions run on the private spool connection.
    (
        "bifrost-store/src/analyzer/store/rust_package_routes.rs",
        Typed,
        2,
        OwnConnection,
    ),
    (
        // The eighth site publishes repaired version metadata in an immediate
        // transaction on the summary pass's writer connection.
        "bifrost-store/src/analyzer/store/rust_unit_summaries.rs",
        Typed,
        8,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_acquired_cargo_config.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/semantic_ir/mod.rs",
        Typed,
        17,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/revision_pins.rs",
        Typed,
        1,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/source_facts.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/source_publication.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/surface_relations.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        // The unchanged frontier attestation commits atomically on the
        // summary writer, which cannot be a resolution inventory connection.
        "bifrost-store/src/analyzer/store/unit_summaries.rs",
        Typed,
        5,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/versioned_relation.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        // #14727: capture all input delta bases on a checked-out reader.
        "bifrost-store/src/analyzer/store/workspace_inputs.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-analysis/src/analyzer/store_support/selection_test_support.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-analysis/src/analyzer/store_support/test_support.rs [test-support]",
        Ddl,
        5,
        TestSupport,
    ),
    (
        "bifrost-analysis/src/analyzer/store_support/test_support.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    // Includes migrations 0514 through 0534, 0542 (#14451), the seven M5 migrations
    // (0543..0549), 0550 (#15006), 0551 (#14196), Rust walk migrations 0552 and 0553,
    // manifest-set migration 0554, policy-unit peak migration 0556, route-input
    // migration 0558, extern-crate macro_use scope migration 0560 (#14875), the
    // #15125 Rust frontier footprint-digest migration 0562, closed-version
    // reclaim migration 0563 (#13570), inventory decisions migration 0564
    // (#14160), gap reference endpoint index drop 0567 (#15545), placement
    // root routes 0568 (#11173) and frontier footprint PK 0569 (#15546); one
    // DDL literal per migration. These run while cache_db owns bootstrap,
    // before any inventory borrows the connection.
    ("bifrost-core/src/cache_db.rs", Ddl, 218, OwnConnection),
    ("bifrost-mcp/src/revision_record.rs", Transaction, 1, NotSql),
    (
        "bifrost-store/src/analyzer/store/candidate_isolation.rs",
        Typed,
        5,
        Derivation,
    ),
    (
        // Includes the M6-0 rewind helper's pragma_update calls (foreign
        // keys, legacy_alter_table, user_version) on a test store.
        "bifrost-core/src/cache_db.rs [test-support]",
        Typed,
        9,
        TestSupport,
    ),
    (
        "bifrost-core/src/cache_gc.rs [test-support]",
        Typed,
        2,
        TestSupport,
    ),
    // #14705 added epoch-trigger coverage tests (CREATE TRIGGER) in catalog/db.rs.
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/db.rs [test-support]",
        Ddl,
        7,
        TestSupport,
    ),
    (
        "bifrost-semantic/src/analyzer/semantic_model/catalog/db.rs [test-support]",
        Typed,
        3,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/class_set_root_results.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/csharp_compilation.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/mod.rs [test-support]",
        Ddl,
        5,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/mod.rs [test-support]",
        Typed,
        4,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/planner_statistics.rs [test-support]",
        Ddl,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_operation/go_reverse_rows.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_operation/rust_crate_context.rs",
        Ddl,
        2,
        Fenced,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_stage/typed_tests.rs [test-support]",
        Transaction,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/resolution_stage/typed_tests_go_support.rs [test-support]",
        Transaction,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/update_projection_read.rs",
        Transaction,
        2,
        Acquisition,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_crates.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_crates.rs [test-support]",
        Ddl,
        1,
        TestSupport,
    ),
    (
        // The oracle brackets its probe in a savepoint on the capture
        // session's own connection, only where test-support sessions exist.
        "bifrost-store/src/analyzer/store/rust_crate_capture_equality.rs [test-support]",
        Savepoint,
        2,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_summary_equality_probes.rs [test-support]",
        Ddl,
        3,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_summary_equality_probes.rs [test-support]",
        Savepoint,
        4,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_summary_equality_probes.rs [test-support]",
        Pragma,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/source_publication.rs",
        Pragma,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/semantic_ir/mod.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/source_facts.rs [test-support]",
        Typed,
        3,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/source_facts/scala_tests.rs [test-support]",
        Ddl,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/source_facts/scala_tests.rs [test-support]",
        Savepoint,
        2,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/surface_relations.rs [test-support]",
        Ddl,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/surface_relations.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/test_adapters.rs [test-support]",
        Ddl,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/test_adapters.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
];
