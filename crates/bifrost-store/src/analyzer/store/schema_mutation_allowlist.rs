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
    // The id renaming helper of the Rust derivation checks drops the TEMP
    // triggers of the relation it rewrites and restores them from their stored
    // text, on the derivation connection a test passes in. No inventory shares
    // it.
    (
        "bifrost-store/src/analyzer/store/rust_derivation_verify/rename.rs [test-support]",
        Ddl,
        1,
        TestSupport,
    ),
    // #11173 M6c-1 staged Rust summary writers. The pass staging database is
    // attached to the persistent summary writer (never an inventory's
    // connection); each worker spool is its own scratch connection.
    // Batch worker reader connections open their own short transactions;
    // they never share the persistent summary writer connection. A drop guard
    // rolls back a worker transaction before detaching its private snapshot.
    (
        "bifrost-store/src/analyzer/store/unit_summaries.rs",
        Transaction,
        4,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged.rs",
        Ddl,
        5,
        Derivation,
    ),
    // The writer copies each unit into an attached private staging database
    // in one transaction. Workers also build an owned snapshot on a private
    // connection before handoff. No resolution inventory shares either connection.
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged.rs",
        Transaction,
        5,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged.rs",
        Attach,
        6,
        Derivation,
    ),
    // Snapshot construction and copy bound the private SQLite pager cache.
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/staged.rs",
        Pragma,
        2,
        OwnConnection,
    ),
    // Test-only writer-local TEMP triggers count actual summary row mutations;
    // they are removed with the counter and never share an inventory connection.
    (
        "bifrost-store/src/analyzer/store/test_support.rs [test-support]",
        Ddl,
        4,
        TestSupport,
    ),
    // The P5a batch fixture opens one transaction on its own in-memory
    // fixture connection to stage test-only rows; no inventory shares it.
    (
        "bifrost-store/src/analyzer/store/batch_fixture_language.rs [test-support]",
        Typed,
        1,
        TestSupport,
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
    (
        // The selected-scheduler exporter fixture stages its explicit schedule.
        "bifrost-store/src/analyzer/store/rust_crate_derivation.rs [test-support]",
        Ddl,
        1,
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
    (
        // The Ruby grammar's `begin` node kind in the shared failure-handler
        // rule table; it is a language keyword, not a transaction.
        "bifrost-rql/src/structural/search/failure_handler_state.rs",
        Transaction,
        1,
        NotSql,
    ),
    ("bifrost-core/src/cache_db.rs", Pragma, 2, OwnConnection),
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
    // The persistent writer actor checkpoints its WAL on the connection its
    // thread owns once its queue goes quiet. No inventory reads through it.
    (
        "bifrost-store/src/analyzer/store/writer.rs",
        Pragma,
        1,
        OwnConnection,
    ),
    // GC's worklist and its TEMP deletion triggers live only on the
    // collection-owned connection and are dropped before it is released.
    (
        "bifrost-core/src/cache_gc_reclaim.rs",
        Ddl,
        8,
        OwnConnection,
    ),
    ("bifrost-core/src/cache_gc_roots.rs", Ddl, 1, OwnConnection),
    (
        // Lowering a compound branch result opens one more read transaction
        // for the branch value (#18276).
        "bifrost-ruby-analysis/src/analyzer/ruby/semantic.rs",
        Transaction,
        5,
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
    // Catalog migrations 0032 through 0035 run on the catalog's own connection.
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/db.rs",
        Ddl,
        36,
        OwnConnection,
    ),
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/db.rs",
        Pragma,
        2,
        OwnConnection,
    ),
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/mod.rs",
        Ddl,
        1,
        OwnConnection,
    ),
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/mod.rs",
        Pragma,
        1,
        OwnConnection,
    ),
    (
        // The active-shard TEMP table and four view-creation literals,
        // including the private JVM hierarchy view, are installed together
        // on a separately opened catalog reader, never an inventory connection.
        // The hierarchy view reads active_shards, not selection scratch tables.
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/rows.rs",
        Ddl,
        5,
        OwnConnection,
    ),
    // The lock projection is isolated on the catalog's own connection so
    // a failed optional index write cannot leak partial rows.
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/rows.rs",
        Savepoint,
        4,
        OwnConnection,
    ),
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/rows.rs",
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
        3,
        TestSupport,
    ),
    // Fixture transactions withdraw derived rows or temporarily invalidate a
    // source format while restoring the original immutable-manifest trigger.
    (
        "bifrost-store/src/analyzer/store/derived_publication_test_support.rs [test-support]",
        Typed,
        3,
        TestSupport,
    ),
    // Mutation facts are published on the dedicated writer transaction after
    // source witnesses are validated; inventory readers do not share it.
    (
        "bifrost-store/src/analyzer/store/module_member_mutation.rs",
        Typed,
        1,
        Derivation,
    ),
    // Resolution batches validate their source and producer epoch in the same
    // immediate transaction that replaces the derived rows.
    (
        "bifrost-store/src/analyzer/store/derived_publication.rs",
        Typed,
        1,
        Derivation,
    ),
    // The Go context publication and fenced reuse paths each validate
    // the selected projection in their own transaction.
    (
        "bifrost-store/src/analyzer/store/go_package_context.rs",
        Typed,
        2,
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
        "bifrost-analysis/src/analyzer/semantic_model/catalog/store_reader.rs",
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
        1,
        Derivation,
    ),
    (
        // The source-scope view supports the module walk and selected overlays.
        "bifrost-store/src/analyzer/store/rust_crate_derivation.rs",
        Ddl,
        1,
        Derivation,
    ),
    (
        // The scheduler's private TEMP proof carrier checks each admitted
        // summary slot against its content witness in test/debug builds.
        "bifrost-store/src/analyzer/store/rust_crates.rs",
        Ddl,
        7,
        Derivation,
    ),
    (
        // Each derivation walk uses a savepoint to stage its admitted decisions
        // atomically on the connection that owns the TEMP rows.
        "bifrost-store/src/analyzer/store/rust_crates.rs",
        Savepoint,
        3,
        Derivation,
    ),
    // The probe and combined turn roll back their pinned snapshots on exit.
    (
        "bifrost-store/src/analyzer/store/rust_crates.rs",
        Transaction,
        2,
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
        // Test-support differential rolls back both poisoned and ordinary writes.
        "bifrost-store/src/analyzer/store/rust_unit_summaries.rs",
        Savepoint,
        3,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_unit_summaries/placement_impl.rs",
        Ddl,
        1,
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
    // catalog's own connection; #14705 added renew_leases' Immediate
    // transaction; #14377 adds a no-write Immediate reservation through the
    // Python Store publication on that same catalog connection. #17803 adds
    // the selection retry's Immediate transaction and the read snapshot's
    // Deferred transaction. #15021 adds two report snapshots, one prepared
    // publication writer (replacing an older writer), its mirror writer, the
    // refused-attempt release writer, and the fresh-generation read; all use
    // the catalog's own connection. #18549 centralizes receipt credit at the
    // content-write commit boundary; the prior-certified schema-48
    // publication upgrade also uses that connection; 18 transaction forms remain.
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/mod.rs",
        Typed,
        18,
        OwnConnection,
    ),
    // #14415 repair-quarantine verification and repair transactions both use
    // the catalog's own connection, never an inventory's. #18549 centralizes
    // repair receipt credit at the content-write commit boundary; only the
    // verification transaction remains here.
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/quarantine_repair.rs",
        Typed,
        1,
        OwnConnection,
    ),
    ("bifrost-core/src/cache_db.rs", Typed, 39, OwnConnection),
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
        2,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/jvm_inventory.rs",
        Typed,
        2,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/ruby_signatures.rs",
        Typed,
        4,
        OwnConnection,
    ),
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/db.rs",
        Typed,
        49,
        OwnConnection,
    ),
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/mod.rs",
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
        "bifrost-store/src/analyzer/store/import_graph.rs",
        Typed,
        6,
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
        // mounted_declaration_rows_for_files, each on its own read_conn_for_workspace,
        // listing_fence's one read transaction (#14587), and
        // structural_recovered_blob_inventory's one read transaction (#15246),
        // and #16766's conditional deferred source-read snapshot. Selected
        // inventory callers hold their fenced source_fact_read_lease first.
        // The two publication-readiness queries and semantic-pack active-set
        // reader also use read snapshots. #18919 shares the existing reverse
        // candidate read snapshot with the Java pathless-import inventory.
        // Two bounded path/import collection readers use selected read
        // transactions before file-local attribution.
        // #18909 package-only reads share the existing import hydration transaction.
        // #18909's bounded segment probes share the reverse candidate read transaction.
        // The #19174 batch qualifier reader uses a generation-checked
        // transaction on its own checked-out reader. #21213 pins the
        // non-head proof in one read transaction.
        "bifrost-store/src/analyzer/store/mod.rs",
        Typed,
        89,
        Derivation,
    ),
    (
        "bifrost-analysis/src/analyzer/semantic_model/catalog/store_reader.rs",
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
        // walks and final witness reads in their own snapshots. The scoped
        // fallback rechecks and clears its active attempt in one transaction.
        // Recording a completed head summary attempt takes an immediate write
        // transaction so cancellation is rechecked after lock acquisition and
        // before commit. #21213 adds two read transactions for the
        // head predicate and the combined readiness view.
        "bifrost-store/src/analyzer/store/rust_crates.rs",
        Typed,
        15,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/rust_inventory.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        // The source walk placement index checks out its own reader and pins
        // its walks to one read snapshot. Rolling it back on exit removes the
        // walk's TEMP schema before the reader returns to the pool.
        "bifrost-store/src/analyzer/store/rust_source_placements.rs",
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
        // Repaired version metadata is published in an immediate transaction
        // on the summary pass's writer connection, and one selected read
        // transaction covers completeness and prefix surfaces.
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
        // Includes the demand-publication completeness read and immediate
        // write transaction for source-preserving semantic IR publication,
        // plus snapshot reads that admit the persisted decode reservation.
        "bifrost-store/src/analyzer/store/semantic_ir/mod.rs",
        Typed,
        18,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/revision_pins.rs",
        Typed,
        1,
        OwnConnection,
    ),
    // #21856: the three malformed-word readers share one generation-checked
    // read transaction on a checked-out reader; they never write.
    (
        "bifrost-store/src/analyzer/store/recovered_words.rs",
        Typed,
        1,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/source_facts.rs",
        Typed,
        1,
        Derivation,
    ),
    // The Java and Scala manifest-validator tests build a one-table scratch
    // database and call the crate-private writer in a transaction on it. No
    // inventory shares that connection.
    (
        "bifrost-store/src/analyzer/store/source_facts/java_tests.rs [test-support]",
        Ddl,
        1,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/source_facts/java_tests.rs [test-support]",
        Typed,
        1,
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
        Typed,
        1,
        TestSupport,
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
        6,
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
        // Workspace head adoption also uses the store's writer transaction.
        // Batched selected module anchors use a bounded read transaction.
        "bifrost-store/src/analyzer/store/workspace_inputs.rs",
        Typed,
        3,
        Derivation,
    ),
    (
        // The seed mapping is temporary and belongs to the store writer, not
        // to a reader holding a selection-inventory schema loan.
        "bifrost-store/src/analyzer/store/workspace_seed/common.rs",
        Ddl,
        1,
        OwnConnection,
    ),
    (
        "bifrost-store/src/analyzer/store/workspace_seed/mod.rs",
        Typed,
        1,
        OwnConnection,
    ),
    (
        "bifrost-analysis/src/analyzer/store_support/selection_test_support.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    (
        "bifrost-analysis/src/analyzer/store_support/test_support.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
    // Schema bootstrap (0589-baseline.sql, 0592-0597 and 0599 migrations, and generated current-schema.sql;
    // pre-floor migrations squashed by #15587 M2b). These run while cache_db
    // owns bootstrap, before any inventory borrows the connection. The baseline
    // includes the semantic construction and decode reservation scalars.
    // #28 preserves planner statistics during migration; 0596 and 0597 add migrations.
    // Snapshot planner statistics across table rebuilds on the migration-owned connection.
    // Reloading preserved planner statistics runs ANALYZE sqlite_schema on that connection.
    // Migration 0600 rebuilds the reference-range index on the migration-owned connection.
    // Migration 0601 installs Rust selection epoch triggers on the migration-owned connection.
    // Migration 0602 adds the nullable semantic IR publication summary on that connection.
    // Migration 0603 adds a nullable per-range body count on the owned schema connection.
    // Migration 0604 rebuilds the Rust reverse-gap candidate-name index on the owned schema connection.
    // The populated 0605 upgrade test constructs its predecessor on a test-owned connection.
    // Migration 0607 adds per-procedure Go builtin assumptions.
    // Migration 0608 adds policy-unit product read bytes.
    // Migration 0609 stores the parser-token words of malformed JVM files.
    // Migration 0611 adds the unavailable configuration input relation.
    // Migration 0612 adds reference mutability masks and drops the operator RHS flag.
    // Migration 0623 adds the configuration listing omission relation.
    ("bifrost-core/src/cache_db.rs", Ddl, 29, OwnConnection),
    ("bifrost-mcp/src/revision_record.rs", Transaction, 1, NotSql),
    (
        "bifrost-store/src/analyzer/store/candidate_isolation.rs",
        Typed,
        5,
        Derivation,
    ),
    (
        // Current-baseline fixture mints lineage and stamps its requested version.
        "bifrost-core/src/cache_db.rs [test-support]",
        Typed,
        2,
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
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/db.rs [test-support]",
        Ddl,
        8,
        TestSupport,
    ),
    (
        "bifrost-semantic-model/src/analyzer/semantic_model/catalog/db.rs [test-support]",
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
        4,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/mod.rs [test-support]",
        Typed,
        4,
        TestSupport,
    ),
    // The 0601 migration include_str! and CREATE TRIGGER / BEGIN parser
    // markers register EXPLAIN QUERY PLAN pins; they never execute mutations.
    (
        "bifrost-store/src/analyzer/store/planner_statistics.rs [test-support]",
        Ddl,
        3,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/planner_statistics.rs [test-support]",
        Transaction,
        2,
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
        "bifrost-store/src/analyzer/store/source_publication.rs",
        Pragma,
        2,
        Derivation,
    ),
    (
        "bifrost-store/src/analyzer/store/semantic_ir/mod.rs [test-support]",
        Typed,
        2,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/source_facts.rs [test-support]",
        Typed,
        3,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/surface_relations.rs [test-support]",
        Ddl,
        2,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/surface_relations.rs [test-support]",
        Savepoint,
        3,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/surface_relations.rs [test-support]",
        Typed,
        2,
        TestSupport,
    ),
    (
        "bifrost-store/src/analyzer/store/test_adapters.rs [test-support]",
        Typed,
        1,
        TestSupport,
    ),
];
